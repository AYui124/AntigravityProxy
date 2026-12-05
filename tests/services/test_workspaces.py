import asyncio
import os
import subprocess
import threading
from pathlib import Path

import pytest

pytestmark = pytest.mark.asyncio


async def test_binding_defaults_ownership_and_canonical_paths(database, tmp_path):
    from antigravity_proxy.services.api_keys import ApiKeyService
    from antigravity_proxy.services.resources import ResourceError
    from antigravity_proxy.services.workspaces import WorkspaceService

    keys = ApiKeyService(database)
    service = WorkspaceService(database)
    owner = await keys.authenticate((await keys.create("owner")).raw_key)
    other = await keys.authenticate((await keys.create("other")).raw_key)
    root = tmp_path / "Project"
    child = root / "child"
    child.mkdir(parents=True)
    outside = tmp_path / "Project-extra"
    outside.mkdir()
    workspace = await service.create(child / "..", "project")
    assert Path(workspace.path) == root.resolve()
    second = await service.create(outside, "second")

    with pytest.raises(ResourceError, match="workspace_denied"):
        await service.resolve(owner, None)
    await service.bind(owner.id, workspace.id, True)
    await service.bind(other.id, second.id, True)
    assert (await service.resolve(owner, None)).id == workspace.id
    assert (await service.resolve(owner, "project")).path == root.resolve()
    assert (await service.resolve(owner, str(child))).path == child.resolve()
    if os.name == "nt":
        extended = "\\\\?\\" + str(child).swapcase()
        assert (await service.resolve(owner, extended)).path == child.resolve()
    assert (await service.resolve(owner, str(child / ".."))).path == root.resolve()
    for selector in (second.id, "second", str(outside), str(child / ".." / "..")):
        with pytest.raises(ResourceError, match="workspace_denied"):
            await service.resolve(owner, selector)
    # A failed replacement must preserve the current default.
    with pytest.raises(ResourceError, match="resource_not_found"):
        await service.bind(owner.id, "missing-workspace", True)
    assert (await service.resolve(owner, None)).id == workspace.id
    await service.bind(owner.id, second.id, True)
    assert (await service.resolve(owner, None)).id == second.id
    assert (await service.resolve(owner, workspace.id)).id == workspace.id
    await service.update(second.id, enabled=False)
    with pytest.raises(ResourceError, match="workspace_denied"):
        await service.resolve(owner, None)
    await keys.set_enabled(owner.id, False)
    with pytest.raises(ResourceError):
        await service.resolve(owner, workspace.id)


async def test_foreign_absolute_selectors_never_probe_filesystem(
    database, tmp_path, monkeypatch
):
    from antigravity_proxy.services.api_keys import ApiKeyService
    from antigravity_proxy.services.resources import ResourceError
    from antigravity_proxy.services.workspaces import WorkspaceService

    keys = ApiKeyService(database)
    owner = await keys.authenticate((await keys.create("bound")).raw_key)
    service = WorkspaceService(database)
    root = tmp_path / "bound"
    root.mkdir()
    workspace = await service.create(root, "bound")
    await service.bind(owner.id, workspace.id, True)
    selectors = [
        tmp_path / "bound-sibling",
        root / ".." / "outside",
        root / ".." / "outside" / ".." / "bound",
    ]
    if os.name == "nt":
        selectors.extend(
            [
                Path(r"\\foreign.invalid\unapproved\path"),
                Path(r"\\?\UNC\foreign.invalid\unapproved\path"),
                root / ".. " / "outside",
            ]
        )

    def forbid_resolution(*args, **kwargs):
        pytest.fail("foreign selector reached filesystem resolution")

    monkeypatch.setattr(Path, "resolve", forbid_resolution)
    monkeypatch.setattr(Path, "stat", forbid_resolution)
    for selector in selectors:
        with pytest.raises(ResourceError, match="workspace_denied"):
            await service.resolve(owner, str(selector))


async def test_service_resolution_captures_the_canonical_root_identity(
    database, tmp_path
):
    from antigravity_proxy.services.api_keys import ApiKeyService
    from antigravity_proxy.services.resources import ResourceError
    from antigravity_proxy.services.workspaces import (
        WorkspaceService,
        revalidate_workspace,
    )

    keys = ApiKeyService(database)
    service = WorkspaceService(database)
    principal = await keys.authenticate((await keys.create("bound")).raw_key)
    root = tmp_path / "bound"
    selected = root / "child"
    selected.mkdir(parents=True)
    row = await service.create(root, "bound")
    await service.bind(principal.id, row.id, True)
    resolved = await service.resolve(principal, str(selected))
    assert revalidate_workspace(resolved) == selected.resolve()
    root.rename(root.with_name("original"))
    selected.mkdir(parents=True)
    with pytest.raises(ResourceError, match="workspace_denied"):
        revalidate_workspace(resolved)
    assert revalidate_workspace(await service.resolve(principal)) == root.resolve()


@pytest.mark.skipif(os.name != "nt", reason="Windows lexical case aliases")
@pytest.mark.parametrize("ambiguous", [False, True], ids=["one-root", "two-roots"])
async def test_case_alias_uses_only_stored_root_spelling(
    database, tmp_path, monkeypatch, ambiguous
):
    from antigravity_proxy.db.models import Workspace
    from antigravity_proxy.services.api_keys import ApiKeyService
    from antigravity_proxy.services.resources import ResourceError
    from antigravity_proxy.services.workspaces import WorkspaceService

    keys = ApiKeyService(database)
    owner = await keys.authenticate((await keys.create("owner")).raw_key)
    service = WorkspaceService(database)
    root = tmp_path / "Project"
    (root / "child").mkdir(parents=True)
    workspace = await service.create(root, "project")
    await service.bind(owner.id, workspace.id, True)
    stored = Path(workspace.path)
    if ambiguous:
        # This pair can coexist on a case-sensitive Windows directory. Seed the
        # second canonical spelling so standard NTFS can exercise the same boundary.
        async with database.begin() as db:
            second = Workspace(path=str(stored.with_name("project")), name="second")
            db.add(second)
            await db.flush()
        await service.bind(owner.id, second.id, False)
    selector = stored.with_name("PROJECT") / "child"
    allowed = {str(stored), str(stored / "child")}

    def guard(method):
        def checked(path, *args, **kwargs):
            if ambiguous or str(path) not in allowed:
                pytest.fail("a non-authorized spelling reached the filesystem")
            return method(path, *args, **kwargs)

        return checked

    with monkeypatch.context() as patch:
        patch.setattr(Path, "resolve", guard(Path.resolve))
        patch.setattr(Path, "stat", guard(Path.stat))
        if ambiguous:
            with pytest.raises(ResourceError, match="workspace_denied"):
                await service.resolve(owner, str(selector))
        else:
            resolved = await service.resolve(owner, str(selector))
            assert str(resolved.path) == str(stored / "child")


def directory_link(link, target):
    if os.name == "nt":
        # Junctions cross directory boundaries without symlink creation privileges.
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True
        )
    else:
        link.symlink_to(target, target_is_directory=True)


async def test_links_cannot_redirect_child_or_registered_root(database, tmp_path):
    from antigravity_proxy.services.api_keys import ApiKeyService
    from antigravity_proxy.services.resources import ResourceError
    from antigravity_proxy.services.workspaces import WorkspaceService

    keys = ApiKeyService(database)
    principal = await keys.authenticate((await keys.create("owner")).raw_key)
    service = WorkspaceService(database)
    root, other = tmp_path / "root", tmp_path / "other"
    root.mkdir()
    other.mkdir()
    ws = await service.create(root, "root")
    await service.bind(principal.id, ws.id, True)
    directory_link(root / "link", other)
    with pytest.raises(ResourceError, match="workspace_denied"):
        await service.resolve(principal, str(root / "link"))
    root.rename(tmp_path / "original")
    directory_link(root, other)
    with pytest.raises(ResourceError, match="workspace_denied"):
        await service.resolve(principal, None)


@pytest.mark.skipif(os.name != "nt", reason="Windows drive and directory casing")
async def test_windows_drive_and_case_alias_is_same_workspace(database, tmp_path):
    from antigravity_proxy.services.resources import ResourceError
    from antigravity_proxy.services.workspaces import WorkspaceService

    root = tmp_path / "MixedCase"
    root.mkdir()
    service = WorkspaceService(database)
    await service.create(root, "one")
    with pytest.raises(ResourceError, match="resource_conflict"):
        await service.create(str(root).swapcase(), "two")
    with pytest.raises(ResourceError, match="resource_conflict"):
        await service.create("\\\\?\\" + str(root), "extended")


@pytest.mark.parametrize("long_id_path", [False, True])
async def test_exact_workspace_id_wins_over_bound_name(
    database, tmp_path, long_id_path
):
    from antigravity_proxy.services.api_keys import ApiKeyService
    from antigravity_proxy.services.resources import ResourceError
    from antigravity_proxy.services.workspaces import WorkspaceService

    keys = ApiKeyService(database)
    owner = await keys.authenticate((await keys.create("owner")).raw_key)
    service = WorkspaceService(database)
    short, long = tmp_path / "s", tmp_path / "longer-directory"
    short.mkdir()
    long.mkdir()
    exact = await service.create(long if long_id_path else short, "exact")
    shadow = await service.create(short if long_id_path else long, exact.id)
    await service.bind(owner.id, shadow.id, True)
    await service.bind(owner.id, exact.id, False)
    assert (await service.resolve(owner, exact.id)).id == exact.id
    await service.update(exact.id, enabled=False)
    with pytest.raises(ResourceError, match="workspace_denied"):
        await service.resolve(owner, exact.id)


@pytest.mark.parametrize("operation", ["create", "update", "resolve"])
async def test_blocked_workspace_probe_allows_other_writer(
    database, tmp_path, monkeypatch, operation
):
    from antigravity_proxy.services import workspaces
    from antigravity_proxy.services.api_keys import ApiKeyService
    from antigravity_proxy.services.resources import ResourceError

    keys = ApiKeyService(database)
    owner = await keys.authenticate((await keys.create("owner")).raw_key)
    service = workspaces.WorkspaceService(database)
    root, other = tmp_path / "root", tmp_path / "other"
    root.mkdir()
    other.mkdir()
    row = await service.create(root, "root")
    await service.bind(owner.id, row.id, True)
    started = asyncio.Event()
    release = threading.Event()
    loop = asyncio.get_running_loop()
    directory = workspaces._directory

    def slow_probe(path):
        loop.call_soon_threadsafe(started.set)
        if not release.wait(5):
            raise TimeoutError("filesystem probe blocked concurrent work")
        return directory(path)

    monkeypatch.setattr(workspaces, "_directory", slow_probe)
    if operation == "create":
        pending = asyncio.create_task(service.create(other, "other"))
    elif operation == "update":
        pending = asyncio.create_task(service.update(row.id, path=str(other)))
    else:
        pending = asyncio.create_task(service.resolve(owner))
    try:
        await asyncio.wait_for(started.wait(), timeout=5)
        # A real independent SQLite writer must finish while the probe is paused.
        await asyncio.wait_for(keys.set_enabled(owner.id, False), timeout=3)
        if operation == "update":
            await asyncio.wait_for(service.delete(row.id), timeout=3)
    finally:
        release.set()
        if operation == "create":
            assert (await pending).name == "other"
        else:
            code = "resource_not_found" if operation == "update" else "workspace_denied"
            with pytest.raises(ResourceError, match=code):
                await pending
