import os
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import delete, select, update

from antigravity_proxy.db.models import ApiKey, KeyWorkspaceBinding, Workspace
from antigravity_proxy.services.api_keys import ApiKeyPrincipal, live_key
from antigravity_proxy.services.resources import (
    ResourceError,
    ResourceService,
    require_row,
    required_text,
)


@dataclass(frozen=True)
class ResolvedWorkspace:
    id: str
    name: str
    root: Path
    path: Path


def _directory(path: str | Path) -> Path:
    try:
        candidate = Path(path)
        if candidate.is_absolute():
            resolved = candidate.resolve(strict=True)
            if os.name == "nt" and str(resolved).startswith("\\\\?\\"):
                # Extended DOS and UNC spellings must share one database identity.
                plain = str(resolved)[4:]
                if plain.startswith("UNC\\"):
                    plain = "\\\\" + plain[4:]
                ordinary = Path(plain)
                if not ordinary.is_absolute() or not ordinary.samefile(resolved):
                    raise ResourceError("workspace_denied", 403)
                resolved = ordinary.resolve(strict=True)
            if resolved.is_dir():
                return resolved
    except (OSError, ValueError, RuntimeError):
        pass
    raise ResourceError("workspace_denied", 403)


class WorkspaceService(ResourceService):
    async def create(self, path: str | Path, name: str) -> Workspace:
        async with self.writer() as db:
            row = Workspace(name=required_text(name), path=str(_directory(path)))
            db.add(row)
            await db.flush()
            return row

    async def list_workspaces(self) -> list[Workspace]:
        async with self.factory() as db:
            return list(await db.scalars(select(Workspace).order_by(Workspace.name)))

    async def get(self, workspace_id: str) -> Workspace:
        async with self.factory() as db:
            return await require_row(db, Workspace, workspace_id)

    async def update(
        self,
        workspace_id: str,
        *,
        name: str | None = None,
        path: str | None = None,
        enabled: bool | None = None,
    ) -> Workspace:
        async with self.writer() as db:
            row = await require_row(db, Workspace, workspace_id)
            if name is not None:
                row.name = required_text(name)
            if path is not None:
                row.path = str(_directory(path))
            if enabled is not None:
                row.enabled = enabled
            return row

    async def delete(self, workspace_id: str) -> None:
        async with self.writer() as db:
            row = await require_row(db, Workspace, workspace_id)
            await db.execute(
                delete(KeyWorkspaceBinding).where(
                    KeyWorkspaceBinding.workspace_id == workspace_id
                )
            )
            await db.delete(row)

    async def bindings(self, key_id: str) -> list[KeyWorkspaceBinding]:
        async with self.factory() as db:
            await require_row(db, ApiKey, key_id)
            return list(
                await db.scalars(
                    select(KeyWorkspaceBinding)
                    .where(KeyWorkspaceBinding.api_key_id == key_id)
                    .order_by(KeyWorkspaceBinding.workspace_id)
                )
            )

    async def bind(self, key_id: str, workspace_id: str, default: bool) -> None:
        async with self.writer() as db:
            await require_row(db, ApiKey, key_id)
            await require_row(db, Workspace, workspace_id)
            if default:
                await db.execute(
                    update(KeyWorkspaceBinding)
                    .where(
                        KeyWorkspaceBinding.api_key_id == key_id,
                        KeyWorkspaceBinding.is_default.is_(True),
                    )
                    .values(is_default=False)
                )
            binding = await db.get(KeyWorkspaceBinding, (key_id, workspace_id))
            if binding is None:
                db.add(
                    KeyWorkspaceBinding(
                        api_key_id=key_id, workspace_id=workspace_id, is_default=default
                    )
                )
            else:
                binding.is_default = default

    async def unbind(self, key_id: str, workspace_id: str) -> None:
        async with self.writer() as db:
            row = await db.get(KeyWorkspaceBinding, (key_id, workspace_id))
            if row is None:
                raise ResourceError("resource_not_found", 404)
            await db.delete(row)

    async def resolve(
        self, principal: ApiKeyPrincipal, selector: str | None = None
    ) -> ResolvedWorkspace:
        query = (
            select(Workspace)
            .join(KeyWorkspaceBinding)
            .join(ApiKey)
            .where(ApiKey.id == principal.id, live_key(), Workspace.enabled.is_(True))
        )
        selected_path = None
        if selector is None:
            query = query.where(KeyWorkspaceBinding.is_default.is_(True))
        elif Path(selector).is_absolute():
            selected_path = Path(selector)
        else:
            query = query.where(
                (Workspace.id == selector) | (Workspace.name == selector)
            )
        async with self.factory() as db:
            rows = list(await db.scalars(query))
        if not rows:
            raise ResourceError("workspace_denied", 403)
        if selected_path is not None:
            selected_path = _directory(selected_path)
        # Prefer the most specific bound root if allowed directory trees overlap.
        for row in sorted(rows, key=lambda item: len(item.path), reverse=True):
            try:
                root = _directory(row.path)
            except ResourceError:
                continue
            # Refuse a stored root which has since become a symlink or junction.
            if str(root) != row.path:
                continue
            path = selected_path or root
            # resolve(strict=True) obtains the real component spelling on Windows.
            # Comparing component strings avoids WindowsPath's case folding in
            # case-sensitive directories and rejects sibling prefix matches.
            if path.parts[: len(root.parts)] == root.parts:
                return ResolvedWorkspace(row.id, row.name, root, path)
        raise ResourceError("workspace_denied", 403)
