import asyncio
import os
import stat
import sys
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy import delete, select, update

from antigravity_proxy.db.models import ApiKey, KeyWorkspaceBinding, Workspace
from antigravity_proxy.services.api_keys import ApiKeyPrincipal, live_key, require_key
from antigravity_proxy.services.resources import (
    ResourceError,
    ResourceService,
    require_row,
    required_text,
)

type DirectoryIdentity = tuple[int, int, bytes | None]


def descriptor_mount_id(fd: int) -> bytes | None:
    if sys.platform == "linux":
        try:
            with open(f"/proc/self/fdinfo/{fd}", "rb") as info:
                for line in info:
                    if line.startswith(b"mnt_id:"):
                        return line.split()[1]
        except FileNotFoundError:
            pass
    return None


def _directory_identity(path: Path) -> DirectoryIdentity:
    try:
        if sys.platform == "linux":
            fd = os.open(path, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                info = os.fstat(fd)
                return info.st_dev, info.st_ino, descriptor_mount_id(fd)
            finally:
                os.close(fd)
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or (
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise ResourceError("workspace_denied", 403)
        return info.st_dev, info.st_ino, None
    except (OSError, ValueError):
        raise ResourceError("workspace_denied", 403) from None


@dataclass(frozen=True)
class ResolvedWorkspace:
    id: str
    name: str
    root: Path
    path: Path
    root_identity: DirectoryIdentity | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        # An existing snapshot survives dataclasses.replace with a new selected path.
        if self.root_identity is None:
            object.__setattr__(self, "root_identity", _directory_identity(self.root))


def _ordinary_spelling(path: Path) -> Path:
    value = str(path)
    if os.name == "nt" and value.startswith("\\\\?\\"):
        plain = value[4:]
        if plain[:4].upper() == "UNC\\":
            plain = "\\\\" + plain[4:]
        return Path(plain)
    return path


def _anchored_path(path: Path, root: Path) -> Path | None:
    """Keep the stored prefix and only take the validated suffix from the selector."""
    try:
        suffix = path.relative_to(root)
    except ValueError:
        return None
    if suffix.anchor:
        return None
    depth = 0
    for part in suffix.parts:
        if part == "..":
            if depth == 0:
                return None
            depth -= 1
        else:
            if os.name == "nt" and (
                part.endswith((" ", ".")) or ":" in part or Path(part).is_reserved()
            ):
                return None
            depth += 1
    return root / suffix


def _directory(path: str | Path) -> Path:
    try:
        candidate = Path(path)
        if candidate.is_absolute():
            resolved = candidate.resolve(strict=True)
            ordinary = _ordinary_spelling(resolved)
            if ordinary != resolved:
                # Verify extended and ordinary spellings share a filesystem identity.
                if not ordinary.is_absolute() or not ordinary.samefile(resolved):
                    raise ResourceError("workspace_denied", 403)
                resolved = ordinary.resolve(strict=True)
            if resolved.is_dir():
                return resolved
    except (OSError, ValueError, RuntimeError):
        pass
    raise ResourceError("workspace_denied", 403)


def revalidate_workspace(workspace: ResolvedWorkspace) -> Path:
    """Require the saved canonical root and selected directory to remain valid."""
    root = _directory(workspace.root)
    if (
        root.parts != workspace.root.parts
        or _anchored_path(workspace.path, root) is None
        or _directory_identity(root) != workspace.root_identity
    ):
        raise ResourceError("workspace_denied", 403)
    path = _directory(workspace.path)
    if (
        path.parts != workspace.path.parts
        or path.parts[: len(root.parts)] != root.parts
    ):
        raise ResourceError("workspace_denied", 403)
    return path


@dataclass(frozen=True)
class _WorkspaceRoot:
    id: str
    name: str
    path: str


def _resolve_directory(
    rows: list[_WorkspaceRoot], selected_path: Path | None
) -> ResolvedWorkspace:
    if selected_path is not None:
        lexical_path = _ordinary_spelling(selected_path)
        # WindowsPath equality folds case even for case-sensitive directories.
        # Group by exact spelling and reject ambiguity before touching disk.
        targets: dict[str, list[_WorkspaceRoot]] = {}
        for row in rows:
            anchored = _anchored_path(lexical_path, Path(row.path))
            if anchored is not None:
                targets.setdefault(str(anchored), []).append(row)
        if len(targets) != 1:
            raise ResourceError("workspace_denied", 403)
        target, rows = targets.popitem()
        selected_path = _directory(target)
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


class WorkspaceService(ResourceService):
    async def create(self, path: str | Path, name: str) -> Workspace:
        name = required_text(name)
        directory = await asyncio.to_thread(_directory, path)
        async with self.writer() as db:
            row = Workspace(name=name, path=str(directory))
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
        directory = None
        if path is not None:
            # Check existence before probing a replacement path, then read the
            # current row again under BEGIN IMMEDIATE after validation.
            await self.get(workspace_id)
            directory = await asyncio.to_thread(_directory, path)
        async with self.writer() as db:
            row = await require_row(db, Workspace, workspace_id)
            if name is not None:
                row.name = required_text(name)
            if directory is not None:
                row.path = str(directory)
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
            await require_key(db, key_id)
            return list(
                await db.scalars(
                    select(KeyWorkspaceBinding)
                    .where(KeyWorkspaceBinding.api_key_id == key_id)
                    .order_by(KeyWorkspaceBinding.workspace_id)
                )
            )

    async def bind(self, key_id: str, workspace_id: str, default: bool) -> None:
        async with self.writer() as db:
            await require_key(db, key_id)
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

    async def _candidates(
        self, key_id: str, selector: str | None, selected_path: Path | None
    ) -> list[_WorkspaceRoot]:
        query = (
            select(Workspace)
            .join(KeyWorkspaceBinding)
            .join(ApiKey)
            .where(ApiKey.id == key_id, live_key())
        )
        if selector is None:
            query = query.where(KeyWorkspaceBinding.is_default.is_(True))
        elif selected_path is None:
            # A bound ID is authoritative even if disabled or its root has
            # since been replaced. Never fall back to its namesake.
            exact = Workspace.id == selector
            query = (
                query.where(exact | (Workspace.name == selector))
                .order_by(exact.desc())
                .limit(1)
            )
        async with self.factory() as db:
            rows = await db.scalars(query.order_by(Workspace.id))
            return [
                _WorkspaceRoot(row.id, row.name, row.path)
                for row in rows
                if row.enabled
            ]

    async def resolve(
        self, principal: ApiKeyPrincipal, selector: str | None = None
    ) -> ResolvedWorkspace:
        selected_path = Path(selector) if selector is not None else None
        if selected_path is not None and not selected_path.is_absolute():
            selected_path = None
        roots = await self._candidates(principal.id, selector, selected_path)
        resolved = await asyncio.to_thread(_resolve_directory, roots, selected_path)
        # Revocation, a new default, or a changed bound root can race a slow
        # filesystem. Re-read authorization (including expiry) after the probe.
        if roots != await self._candidates(principal.id, selector, selected_path):
            raise ResourceError("workspace_denied", 403)
        return resolved
