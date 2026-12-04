import asyncio
import os
import sys
from pathlib import Path

import pytest

from antigravity_proxy.api.errors import DomainError

pytestmark = pytest.mark.asyncio


@pytest.mark.parametrize("platform", ["linux", "darwin", "win32"])
async def test_explicit_install_uses_official_private_file_and_isolated_home(
    runtime, platform
):
    locator, manager = runtime.manager(platform)
    assert (await manager.status()).state == "missing"
    assert runtime.downloads == []

    async def install(argv):
        if argv[1] in {"--version", "acp"}:
            return
        script = Path(argv[-1])
        assert script.read_bytes() == b"fixture installer"
        assert script.is_relative_to(runtime.paths.data_dir)
        if os.name != "nt":
            assert script.stat().st_mode & 0o077 == 0
        runtime.binary(locator.managed_executable)

    runtime.hook = install
    progress = []
    status = await manager.install(progress.append)
    assert status.state == "ready"
    assert status.installation.executable == locator.managed_executable
    win = platform == "win32"
    expected = "https://antigravity.google/cli/install." + ("ps1" if win else "sh")
    [(url, script)] = runtime.downloads
    assert url == expected
    assert not script.exists()
    argv = runtime.calls[0][0]
    if win:
        assert Path(argv[0]).name == "powershell.exe"
        assert argv[-2] == "-File"
        assert "-NoProfile" in argv
    else:
        assert argv == ("/bin/sh", str(script))
    assert progress and all("private" not in event for event in progress)
    for _, env, cwd, timeout in runtime.calls:
        assert Path(env["HOME"]) == runtime.paths.cli_home == cwd
        assert Path(env["USERPROFILE"]) == cwd
        assert "GOOGLE_ACCESS_TOKEN" not in env
        assert str(runtime.root / "search") not in env["PATH"]
        assert 0 < timeout <= 300


@pytest.mark.parametrize("stage", ["download", "install", "verification", "update"])
async def test_failure_discards_untrusted_output_and_cleans_temporary_file(
    runtime, stage, caplog
):
    async def failing_download(url, destination):
        runtime.downloads.append((url, destination))
        destination.write_bytes(b"partial")
        raise OSError("unlabeled-private-text")

    if stage == "download":
        loc, manager = runtime.manager(downloader=failing_download)
    else:
        loc, manager = runtime.manager()
    if stage == "install":

        async def fail(argv):
            if argv[0] == "/bin/sh":
                raise OSError("unlabeled-private-text")

        runtime.hook = fail
    if stage == "update":
        runtime.binary(loc.managed_executable)
        runtime.replies[("update",)] = (1, "unlabeled-private-text")
    events = []
    with pytest.raises(DomainError) as error:
        await (manager.update if stage == "update" else manager.install)(events.append)
    assert "unlabeled-private-text" not in str(error.value) + str(events) + caplog.text
    assert all(not path.exists() for _, path in runtime.downloads)


async def test_readonly_exact_allowlist_and_models(runtime):
    loc, manager = runtime.manager()
    path = runtime.binary(loc.managed_executable)
    for args in [
        [],
        ["update"],
        ["models", ";"],
        ["acp"],
        ["login"],
        ["--version", "x"],
    ]:
        with pytest.raises(DomainError):
            await manager.run_readonly(args, 3)
    for timeout in [0, -1, float("nan"), float("inf"), 100000]:
        with pytest.raises(DomainError):
            await manager.run_readonly(["models"], timeout)
    assert not runtime.calls
    assert (await manager.run_readonly(["--version"], 3)).returncode == 0
    assert [m.id for m in await manager.list_models()] == ["gemini-3"]
    assert all(call[0][0] == str(path) for call in runtime.calls)
    runtime.replies[("models",)] = (1, "unlabeled-private-text")
    with pytest.raises(DomainError):
        await manager.list_models()


async def test_concurrent_updates_are_serialized_and_reprobe_same_binary(
    runtime, monkeypatch
):
    loc, manager = runtime.manager()
    path = runtime.binary(loc.managed_executable)
    entered, release = asyncio.Event(), asyncio.Event()
    active = 0

    async def update(argv):
        nonlocal active
        if argv == (str(path), "update"):
            assert active == 0
            active += 1
            entered.set()
            await release.wait()
            runtime.replies[("--version",)] = (0, "agy 1.2.4")
            active -= 1

    runtime.hook = update
    first = asyncio.create_task(manager.update())
    await asyncio.wait_for(entered.wait(), 3)
    _, other = runtime.manager()
    # Remove database scheduling from this interleaving. Once the second
    # task runs, its first possible suspension must be the operation lock.
    from antigravity_proxy.agy.types import AgyInstallation

    async def already_discovered(explicit_path):
        return AgyInstallation(path, "1.2.3")

    monkeypatch.setattr(other.locator, "discover", already_discovered)
    second = asyncio.create_task(other.update())
    await asyncio.sleep(0)
    release.set()
    assert all(
        s.installation.version == "1.2.4" for s in await asyncio.gather(first, second)
    )


async def test_local_fixture_process_caps_output_and_reaps_descendant(tmp_path):
    from antigravity_proxy.agy.commands import run_process

    env = {"HOME": str(tmp_path), "USERPROFILE": str(tmp_path)}
    if "SystemRoot" in os.environ:
        env["SystemRoot"] = os.environ["SystemRoot"]
    python = str(Path(sys.executable).resolve())
    with pytest.raises(ValueError, match="output"):
        await run_process(
            (python, "-I", "-c", "print('x'*200000)"), env=env, cwd=tmp_path, timeout=5
        )
    script = tmp_path / "parent.py"
    script.write_text(
        "import subprocess, sys, time\n"
        "from pathlib import Path\n"
        "code = 'import time; time.sleep(60)'\n"
        "p = subprocess.Popen([sys.executable, '-I', '-c', code])\n"
        "Path('child.pid').write_text(str(p.pid))\n"
        "time.sleep(60)\n"
    )
    with pytest.raises(TimeoutError):
        await run_process((python, "-I", str(script)), env=env, cwd=tmp_path, timeout=1)
    import psutil

    pid = int((tmp_path / "child.pid").read_text())
    assert (
        not psutil.pid_exists(pid)
        or psutil.Process(pid).status() == psutil.STATUS_ZOMBIE
    )


async def test_failed_update_revalidation_invalidates_stale_status(runtime):
    from sqlalchemy import select

    from antigravity_proxy.db.models import CliInstallation

    locator, manager = runtime.manager()
    path = runtime.binary(locator.managed_executable)

    async def update(argv):
        if argv == (str(path), "update"):
            path.unlink()

    runtime.hook = update
    with pytest.raises(DomainError):
        await manager.update()
    async with runtime.sessions() as session:
        row = (await session.scalars(select(CliInstallation))).one()
        assert (row.status, row.executable_path, row.version) == ("missing", None, None)


async def test_nonzero_installer_exit_does_not_publish_existing_binary(runtime):
    locator, manager = runtime.manager()
    runtime.binary(locator.managed_executable)

    async def fail(argv):
        if argv[0] == "/bin/sh":
            runtime.replies[tuple(argv[1:])] = (2, "arbitrary installer output")

    runtime.hook = fail
    events = []
    with pytest.raises(DomainError):
        await manager.install(events.append)
    assert "ready" not in events and "arbitrary installer output" not in str(events)
    assert all(not path.exists() for _, path in runtime.downloads)


async def test_cancellation_during_snapshot_commit_keeps_lock_until_publication(
    runtime, monkeypatch
):
    from sqlalchemy import select

    from antigravity_proxy.db.models import CliInstallation

    loc, manager = runtime.manager()
    runtime.binary(loc.managed_executable)
    entered, release = asyncio.Event(), asyncio.Event()
    save = loc.repository.save

    async def gated(installation):
        if installation and installation.version == "2.0.0":
            entered.set()
            await release.wait()
        await save(installation)

    async def update(argv):
        if argv[-1] == "update":
            runtime.replies[("--version",)] = (0, "agy 2.0.0")

    runtime.hook = update
    monkeypatch.setattr(loc.repository, "save", gated)
    task = asyncio.create_task(manager.update())
    await asyncio.wait_for(entered.wait(), 2)
    task.cancel()
    await asyncio.sleep(0)
    task.cancel()
    await asyncio.sleep(0)
    try:
        assert manager._operation_lock().locked()
    finally:
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
    async with runtime.sessions() as session:
        assert await session.scalar(select(CliInstallation.version)) == "2.0.0"


async def test_progress_disconnect_after_mutation_cannot_leave_old_snapshot(runtime):
    from sqlalchemy import select

    from antigravity_proxy.db.models import CliInstallation

    loc, manager = runtime.manager()
    runtime.binary(loc.managed_executable)

    async def update(argv):
        if argv[-1] == "update":
            runtime.replies[("--version",)] = (0, "agy 2.0.0")

    def disconnected(event):
        if event == "verifying":
            raise ConnectionError("disconnected")

    runtime.hook = update
    try:
        await manager.update(disconnected)
    except ConnectionError:
        pass
    async with runtime.sessions() as session:
        assert await session.scalar(select(CliInstallation.version)) == "2.0.0"


async def test_update_revalidates_managed_link_after_status_persisted_target(runtime):
    from sqlalchemy import select

    from antigravity_proxy.db.models import CliInstallation

    loc, manager = runtime.manager()
    link = loc.managed_executable.parent
    link.parent.mkdir(parents=True, exist_ok=True)
    v1 = runtime.binary(runtime.root / "v1/agy")
    v2 = runtime.binary(runtime.root / "v2/agy")

    def point(target):
        if os.name == "nt":
            import _winapi

            if link.exists():
                link.rmdir()
            _winapi.CreateJunction(str(target.parent), str(link))
        else:
            link.unlink(missing_ok=True)
            link.symlink_to(target.parent, target_is_directory=True)

    point(v1)
    assert (await manager.status()).installation.executable == v1

    async def update(argv):
        if argv[-1] == "update":
            assert argv[0] == str(v1)
            point(v2)

    runtime.hook = update
    runtime.replies[str(v2), ("--version",)] = (0, "agy 2.0.0")
    assert (await manager.update()).installation.executable == v2
    async with runtime.sessions() as session:
        row = (await session.scalars(select(CliInstallation))).one()
        assert (row.executable_path, row.version) == (str(v2), "2.0.0")


@pytest.mark.parametrize("stall", ["headers", "body"])
async def test_production_download_total_deadline_includes_headers_and_body(
    tmp_path, stall
):
    import httpx

    from antigravity_proxy.agy.manager import download_installer

    class Body(httpx.AsyncByteStream):
        async def __aiter__(self):
            await asyncio.Event().wait()
            yield b"unreachable"

    async def handle(request):
        if stall == "headers":
            await asyncio.Event().wait()
        return httpx.Response(200, stream=Body())

    async with asyncio.timeout(1):
        with pytest.raises(TimeoutError):
            await download_installer(
                "https://antigravity.google/cli/install.sh",
                tmp_path / "fixture",
                transport=httpx.MockTransport(handle),
                deadline=0.05,
            )


async def test_cancelling_stalled_download_releases_lock_and_staging(runtime):
    from functools import partial

    import httpx

    from antigravity_proxy.agy.manager import download_installer

    entered = asyncio.Event()

    async def handle(request):
        entered.set()
        await asyncio.Event().wait()

    download = partial(download_installer, transport=httpx.MockTransport(handle))
    _, manager = runtime.manager(downloader=download)
    task = asyncio.create_task(manager.install())
    try:
        await asyncio.wait_for(entered.wait(), 0.5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 0.5)
    finally:
        await asyncio.gather(task, return_exceptions=True)
    assert (await asyncio.wait_for(manager.status(), 0.5)).state == "missing"
    assert not list(runtime.paths.data_dir.rglob("*.sh"))


@pytest.mark.skipif(os.name != "nt", reason="native Windows ACL")
async def test_installer_staging_checks_native_acl_under_permissive_temp(runtime):
    import subprocess

    system = Path(os.environ["SystemRoot"])
    powershell = str(system / "System32/WindowsPowerShell/v1.0/powershell.exe")
    temp = runtime.paths.cli_home / "tmp"
    temp.mkdir(parents=True)
    env = {"SystemRoot": str(system), "HOME": str(runtime.root)}

    def ps(script, path):
        return subprocess.run(
            [powershell, "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            check=True,
            timeout=8,
            cwd=runtime.root,
            env={**env, "TARGET": str(path)},
        ).stdout.strip()

    ps(
        "$a=Get-Acl -LiteralPath $env:TARGET; "
        "$a.SetAccessRule((New-Object "
        "System.Security.AccessControl.FileSystemAccessRule("
        "(New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')), "
        "'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow'))); "
        "Set-Acl -LiteralPath $env:TARGET -AclObject $a",
        temp,
    )

    async def inspect(url, destination):
        for path in (destination.parent, destination):
            sddl = ps("(Get-Acl -LiteralPath $env:TARGET).Sddl", path)
            assert ";;;WD)" not in sddl
            assert ";;;BU)" not in sddl
        assert destination.parent != temp
        destination.write_bytes(b"fixture")

    loc, manager = runtime.manager("win32", downloader=inspect)

    async def install(argv):
        if argv[-2] == "-File":
            runtime.binary(loc.managed_executable)

    runtime.hook = install
    assert (await manager.install()).state == "ready"


@pytest.mark.skipif(os.name != "posix", reason="native POSIX process sessions")
async def test_posix_timeout_reaps_detached_descendant(tmp_path):
    import psutil

    from antigravity_proxy.agy.commands import run_process

    script = tmp_path / "fixture.py"
    script.write_text(
        "import subprocess, sys, time\n"
        "from pathlib import Path\n"
        "cmd = [sys.executable, '-I', '-c', 'import time; time.sleep(30)']\n"
        "child = subprocess.Popen(cmd, "
        "start_new_session=True, stdout=subprocess.DEVNULL)\n"
        "Path('child.pid').write_text(str(child.pid))\n"
        "time.sleep(10)\n"
    )
    with pytest.raises(TimeoutError):
        await run_process(
            (str(Path(sys.executable).resolve()), "-I", str(script)),
            env={"HOME": str(tmp_path)},
            cwd=tmp_path,
            timeout=1,
        )
    pid = int((tmp_path / "child.pid").read_text())
    try:
        assert (
            not psutil.pid_exists(pid)
            or psutil.Process(pid).status() == psutil.STATUS_ZOMBIE
        )
    finally:
        if psutil.pid_exists(pid):
            psutil.Process(pid).kill()


async def test_detached_process_identity_survives_reparenting():
    from antigravity_proxy.agy.commands import DescendantTracker

    class Process:
        def __init__(self):
            self.alive = True
            self.offspring = []

        def is_running(self):
            return self.alive

        def children(self, recursive):
            return list(self.offspring)

        def kill(self):
            self.alive = False

    parent, detached, helper = Process(), Process(), Process()
    parent.offspring = [detached]
    tracker = DescendantTracker(parent)
    tracker.observe()
    parent.alive = False
    parent.offspring = []
    detached.offspring = [helper]
    tracker.observe()
    tracker.kill_children()
    assert not detached.alive and not helper.alive


@pytest.mark.skipif(os.name != "nt", reason="native Windows ACL")
async def test_unverifiable_acl_fails_before_downloader(runtime, monkeypatch):
    from antigravity_proxy.agy import staging

    def reject(handle, sid, directory):
        if not directory:
            raise PermissionError("cannot verify installer file")

    _, manager = runtime.manager()
    monkeypatch.setattr(staging, "_verify_acl", reject)
    with pytest.raises(PermissionError):
        await manager.install()
    assert not runtime.downloads
    assert not list(runtime.paths.cli_home.rglob("install-*"))


@pytest.mark.parametrize(
    ("status", "length", "body", "valid"),
    [
        (200, "4", b"test", True),
        (302, "4", b"test", False),
        (200, "9", b"test", False),
        (200, None, b"x" * (4 * 1024 * 1024 + 1), False),
    ],
)
async def test_production_download_validates_response(
    tmp_path, status, length, body, valid
):
    import httpx

    from antigravity_proxy.agy.manager import download_installer

    class Body(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield body

    async def handle(request):
        assert request.url.host == "antigravity.google"
        return httpx.Response(
            status, headers={"content-length": length} if length else {}, stream=Body()
        )

    dest = tmp_path / "download"
    operation = download_installer(
        "https://antigravity.google/cli/install.sh",
        dest,
        transport=httpx.MockTransport(handle),
    )
    if valid:
        await operation
        assert dest.read_bytes() == b"test"
    else:
        with pytest.raises((OSError, ValueError)):
            await operation
