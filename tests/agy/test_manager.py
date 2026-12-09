import asyncio
import os
import sys
from contextlib import suppress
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


async def test_install_waiting_on_lock_cannot_connect_after_enable_intent(
    runtime, monkeypatch
):
    from managed_proxy.fakes import Rig, config

    from antigravity_proxy.agy import manager as installer
    from antigravity_proxy.agy.environment import AgyEnvironmentProvider
    from antigravity_proxy.managed_proxy.settings import ManagedProxySettingsService
    from antigravity_proxy.managed_proxy.transitions import ConfigTransitions

    rig = Rig(runtime.sessions, runtime.paths.data_dir)
    locator, manager = runtime.manager(downloader=installer.download_installer)
    locator.provider = AgyEnvironmentProvider(rig.manager)
    waiting = asyncio.Event()
    connections = []

    async def accept(reader, writer):
        connections.append(writer.get_extra_info("peername"))
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx")
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    class Lock(asyncio.Lock):
        async def acquire(self):
            if self.locked():
                waiting.set()
            return await super().acquire()

    lock = Lock()
    monkeypatch.setattr(manager, "_operation_lock", lambda: lock)
    await rig.manager.start()
    try:
        async with await asyncio.start_server(accept, "127.0.0.1", 0) as server:
            port = server.sockets[0].getsockname()[1]
            monkeypatch.setattr(
                installer, "POSIX_INSTALLER", f"http://127.0.0.1:{port}/"
            )
            async with lock:
                work = asyncio.create_task(manager.install())
                await asyncio.wait_for(waiting.wait(), 5)
                independent = ConfigTransitions(
                    ManagedProxySettingsService(runtime.sessions)
                )
                await independent.stage(config(), "unchanged", restore_required=False)
            with pytest.raises(DomainError) as error:
                await asyncio.wait_for(work, 5)
        assert connections == []
        assert runtime.calls == []
        assert error.value.code == "proxy_lost"
    finally:
        await rig.manager.close()


async def test_installer_releases_durable_writer_before_response_headers(
    runtime, monkeypatch, tmp_path
):
    from managed_proxy.fakes import Rig

    from antigravity_proxy.agy import manager as installer
    from antigravity_proxy.managed_proxy.settings import ManagedProxySettingsService

    rig = Rig(runtime.sessions, runtime.paths.data_dir)
    request_received, respond = asyncio.Event(), asyncio.Event()

    async def accept(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            request_received.set()
            await respond.wait()
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx")
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    await rig.manager.start()
    try:
        async with (
            await asyncio.start_server(accept, "127.0.0.1", 0) as server,
            rig.manager.acquire("install") as lease,
        ):
            port = server.sockets[0].getsockname()[1]
            url = f"http://127.0.0.1:{port}/"
            monkeypatch.setattr(installer, "POSIX_INSTALLER", url)
            script = tmp_path / "installer.sh"
            async with asyncio.TaskGroup() as tasks:
                tasks.create_task(
                    installer.download_installer(url, script, proxy=None, lease=lease)
                )
                try:
                    await asyncio.wait_for(request_received.wait(), 5)
                    independent = ManagedProxySettingsService(runtime.sessions)
                    await asyncio.wait_for(
                        independent.update({"upstream_port": 1081}), 1
                    )
                finally:
                    respond.set()
            assert script.read_bytes() == b"x"
    finally:
        await rig.manager.close()


async def test_installer_cannot_start_tls_after_proxy_connect_is_superseded(
    runtime, tmp_path
):
    from managed_proxy.fakes import Rig

    from antigravity_proxy.agy import manager as installer
    from antigravity_proxy.managed_proxy.settings import ManagedProxySettingsService
    from antigravity_proxy.managed_proxy.types import ProxyError

    rig = Rig(runtime.sessions, runtime.paths.data_dir)
    connected, respond = asyncio.Event(), asyncio.Event()
    tunneled = asyncio.Queue()

    async def accept(reader, writer):
        try:
            request = await reader.readuntil(b"\r\n\r\n")
            assert request.startswith(b"CONNECT ")
            connected.set()
            await respond.wait()
            writer.write(b"HTTP/1.1 200 OK\r\n\r\n")
            await writer.drain()
            tunneled.put_nowait(await reader.read(1))
        finally:
            writer.close()
            await writer.wait_closed()

    await rig.manager.start()
    try:
        async with (
            await asyncio.start_server(accept, "127.0.0.1", 0) as server,
            rig.manager.acquire("install") as lease,
        ):
            port = server.sockets[0].getsockname()[1]
            worker = asyncio.create_task(
                installer.download_installer(
                    installer.POSIX_INSTALLER,
                    tmp_path / "installer.sh",
                    proxy=f"http://127.0.0.1:{port}",
                    lease=lease,
                )
            )
            try:
                await asyncio.wait_for(connected.wait(), 5)
                await ManagedProxySettingsService(runtime.sessions).update(
                    {"upstream_port": 1081}
                )
                respond.set()
                assert await asyncio.wait_for(tunneled.get(), 5) == b""
                with pytest.raises(ProxyError, match="^proxy_lost$"):
                    await worker
            finally:
                worker.cancel()
                await asyncio.gather(worker, return_exceptions=True)
    finally:
        await rig.manager.close()


@pytest.mark.parametrize("stage", ["download", "install", "verification", "update"])
async def test_failure_discards_untrusted_output_and_cleans_temporary_file(
    runtime, stage, caplog
):
    async def failing_download(url, destination, *, proxy):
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

    async def already_discovered(explicit_path, lease):
        return AgyInstallation(path, "1.2.3")

    monkeypatch.setattr(other.locator, "_discover", already_discovered)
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
    with suppress(psutil.NoSuchProcess):
        assert psutil.Process(pid).status() == psutil.STATUS_ZOMBIE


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
                proxy=None,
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
        "'ReadAndExecute,DeleteSubdirectoriesAndFiles',"
        "'ContainerInherit,ObjectInherit','None','Allow'))); "
        "Set-Acl -LiteralPath $env:TARGET -AclObject $a",
        temp,
    )

    async def inspect(url, destination, *, proxy):
        for path in (destination.parent, destination):
            sddl = ps("(Get-Acl -LiteralPath $env:TARGET).Sddl", path)
            assert ";;;WD)" not in sddl
            assert ";;;BU)" not in sddl
        assert destination.parent != temp
        for path in (destination, destination.parent):
            moved = path.with_name(path.name + "-moved")
            try:
                path.rename(moved)
            except PermissionError as exc:
                assert exc.winerror == 32  # ERROR_SHARING_VIOLATION
            else:
                moved.rename(path)
                pytest.fail("pinned installer path could be renamed")
        with pytest.raises(PermissionError) as error:
            destination.unlink()
        assert error.value.winerror == 32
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
        proxy=None,
        transport=httpx.MockTransport(handle),
    )
    if valid:
        await operation
        assert dest.read_bytes() == b"test"
    else:
        with pytest.raises((OSError, ValueError)):
            await operation


def _replace_directory_link(link, target):
    if os.name == "nt":
        import _winapi

        if link.exists():
            link.rmdir()
        _winapi.CreateJunction(str(target), str(link))
    else:
        link.unlink(missing_ok=True)
        link.symlink_to(target, target_is_directory=True)


@pytest.mark.parametrize("legacy", [False, True])
async def test_restart_does_not_guess_entrypoint_from_ambiguous_aliases(
    runtime, legacy
):
    from sqlalchemy import select

    from antigravity_proxy.db.models import CliInstallation

    chosen = runtime.root / "administrator-link"
    locator, _ = runtime.manager()
    managed = locator.managed_executable.parent
    managed.parent.mkdir(parents=True, exist_ok=True)
    v1, v2, decoy = [
        runtime.binary(runtime.root / v / "agy") for v in ("v1", "v2", "decoy")
    ]
    _replace_directory_link(chosen, v1.parent)
    _replace_directory_link(managed, v1.parent)
    if legacy:
        async with runtime.sessions.begin() as session:
            session.add(
                CliInstallation(
                    id="agy", executable_path=str(v1), version="1.2.3", status="ready"
                )
            )
    else:
        await locator.discover(chosen / "agy")

    async def update(argv):
        if argv == (str(v1), "update"):
            _replace_directory_link(chosen, v2.parent)
            _replace_directory_link(managed, decoy.parent)

    runtime.hook = update
    _, restarted = runtime.manager()
    expected = v1 if legacy else v2
    assert (await restarted.update()).installation.executable == expected
    async with runtime.sessions() as session:
        row = (await session.scalars(select(CliInstallation))).one()
        assert row.executable_path == str(expected)
        assert row.entrypoint_path == str(v1 if legacy else chosen / "agy")


async def test_slow_fallback_cannot_leave_removed_binary_ready(runtime, monkeypatch):
    from sqlalchemy import select

    from antigravity_proxy.db.models import CliInstallation

    active = runtime.binary(runtime.root / "primary")
    _, manager = runtime.manager(explicit=active)
    historical = [runtime.binary(runtime.root / str(i)) for i in range(3)]
    async with runtime.sessions.begin() as session:
        for path in historical:
            session.add(
                CliInstallation(executable_path=str(path), version="1", status="ready")
            )
    visited = []

    async def update(argv):
        if argv == (str(active), "update"):
            active.unlink()
        if argv[-1] == "--version" and Path(argv[0]) in historical:
            visited.append(argv[0])
            if len(visited) > 1:
                await asyncio.Event().wait()
            raise OSError("invalid candidate")

    timeout = asyncio.timeout
    monkeypatch.setattr(asyncio, "timeout", lambda seconds: timeout(min(0.25, seconds)))
    runtime.hook = update
    with pytest.raises((TimeoutError, DomainError)):
        await manager.update()
    assert len(visited) >= 2
    async with runtime.sessions() as session:
        row = (
            await session.scalars(
                select(CliInstallation).where(CliInstallation.id == "agy")
            )
        ).one()
        assert (row.status, row.executable_path, row.version) == ("missing", None, None)


@pytest.mark.skipif(os.name != "nt", reason="Windows SID equivalence")
async def test_network_service_numeric_sid_matches_descriptor_alias():
    from antigravity_proxy.agy import staging

    staging._validate_sddl("O:NSD:P(A;OICI;FA;;;NS)", "S-1-5-20", True)
    with pytest.raises(PermissionError):
        staging._validate_sddl("O:NSD:P(A;OICI;FA;;;LS)", "S-1-5-20", True)


@pytest.mark.skipif(os.name != "posix", reason="native POSIX process groups")
async def test_immediate_launcher_exit_keeps_original_group_owned(
    tmp_path, monkeypatch
):
    import psutil

    from antigravity_proxy.agy.commands import DescendantTracker, run_process

    # Force the gap between observations: cleanup must work with zero sampled children.
    monkeypatch.setattr(DescendantTracker, "observe", lambda self: None)
    python = str(Path(sys.executable).absolute())
    fixture = (
        "import subprocess,sys,psutil; from pathlib import Path; "
        "p=subprocess.Popen([sys.executable,'-I','-c','import time; time.sleep(12)']); "
        "Path('identity').write_text(f'{p.pid} {psutil.Process(p.pid).create_time()}')"
    )
    with pytest.raises(TimeoutError):
        await run_process(
            (python, "-I", "-c", fixture),
            env={"HOME": str(tmp_path)},
            cwd=tmp_path,
            timeout=1,
        )
    pid, born = (tmp_path / "identity").read_text().split()
    try:
        child = psutil.Process(int(pid))
    except psutil.NoSuchProcess:
        return
    if child.create_time() == float(born):
        try:
            assert child.status() == psutil.STATUS_ZOMBIE
        finally:
            if child.is_running():
                child.kill()


async def test_group_cleanup_signals_original_pgid_until_gone_before_reaping():
    from antigravity_proxy.agy.commands import _stop_group

    events = []

    class Launcher:
        pid = 123
        returncode = None

        def poll(self):
            events.append("reaped")
            self.returncode = 0
            return self.returncode

    class EmptyTree:
        group_drained = False

        async def wait_children(self):
            pass

        def observe(self):
            pass

        def kill_children(self):
            events.append("children")

    def kill_group(pgid):
        assert pgid == Launcher.pid
        assert "reaped" not in events
        events.append("signal")
        if len(events) == 2:
            raise ProcessLookupError

    assert (
        await _stop_group(Launcher(), EmptyTree(), kill_group, lambda pgid: True) == 0
    )
    assert events == ["signal", "signal", "children", "reaped"]


async def test_reap_completes_with_saturated_default_executor():
    import threading
    from concurrent.futures import ThreadPoolExecutor

    from antigravity_proxy.agy.commands import _stop_group

    loop = asyncio.get_running_loop()
    loop.set_default_executor(ThreadPoolExecutor(max_workers=1))
    occupied = asyncio.Event()
    release_worker = threading.Event()
    events = []

    def occupy_worker():
        loop.call_soon_threadsafe(occupied.set)
        release_worker.wait(5)

    class Leader:
        pid = 123
        returncode = None

        def poll(self):
            events.append("poll")
            self.returncode = 0
            return 0

        def wait(self, timeout):
            return self.poll()

    class Tree:
        group_drained = False

        async def wait_children(self):
            pass

        def observe(self):
            pass

        def kill_children(self):
            events.append("children")

    blocker = loop.run_in_executor(None, occupy_worker)
    await asyncio.wait_for(occupied.wait(), 2)
    cleanup = asyncio.create_task(
        _stop_group(
            Leader(), Tree(), lambda pgid: events.append("signal"), lambda pgid: False
        )
    )
    try:
        done, _ = await asyncio.wait({cleanup}, timeout=0.5)
        assert done == {cleanup}, "reaping must not queue behind the default executor"
        assert cleanup.result() == 0
        assert events == ["signal", "children", "poll"]
    finally:
        release_worker.set()
        await asyncio.gather(blocker, cleanup, return_exceptions=True)


@pytest.mark.parametrize("signal_fails", [False, True])
async def test_repeated_caller_cancellation_waits_for_one_reap_before_unlock(
    runtime, signal_fails
):
    import threading

    from antigravity_proxy.agy.commands import _reap_posix_on_exit

    locator, manager = runtime.manager()
    path = runtime.binary(locator.managed_executable)
    loop = asyncio.get_running_loop()
    command_started = asyncio.Event()
    entered = asyncio.Event()
    release = threading.Event()
    events = []

    class Leader:
        pid = 321
        returncode = None

        def poll(self):
            entered.set()
            if release.is_set():
                events.append("reaped")
                self.returncode = 0
            return self.returncode

        def wait(self, timeout):
            loop.call_soon_threadsafe(entered.set)
            if release.wait(timeout):
                events.append("reaped")
                self.returncode = 0
            return self.returncode

    class Tree:
        group_drained = False

        async def wait_children(self):
            pass

        def observe(self):
            events.append("observed")

        def kill_children(self):
            events.append("children")

    def kill_group(pgid):
        events.append("signal")
        if signal_fails:
            raise OSError("signal failed")

    async def update(argv):
        if argv == (str(path), "update"):
            watcher = asyncio.create_task(asyncio.Event().wait())
            async with _reap_posix_on_exit(
                Leader(),
                Tree(),
                kill_group,
                lambda pgid: False,
                watcher,
            ):
                if signal_fails:
                    command_started.set()
                    await asyncio.Event().wait()

    runtime.hook = update
    caller = asyncio.create_task(manager.update())
    if signal_fails:
        await asyncio.wait_for(command_started.wait(), 2)
        caller.cancel()
        caller.cancel()
    await asyncio.wait_for(entered.wait(), 2)
    competitor = asyncio.create_task(manager.status())
    try:
        if not signal_fails:
            for _ in range(3):
                caller.cancel()
                await asyncio.sleep(0)
        done, _ = await asyncio.wait({caller, competitor}, timeout=0.15)
        assert not done, "cleanup must own the lifecycle lock while the reap is gated"
        assert events == ["observed", "signal", "children"]
    finally:
        release.set()
        results = await asyncio.gather(caller, competitor, return_exceptions=True)
    assert isinstance(results[0], asyncio.CancelledError)
    assert results[1].state == "ready"
    assert events == ["observed", "signal", "children", "reaped"]
    assert not manager._operation_lock().locked()


async def test_expired_signal_deadline_allows_one_final_nonblocking_reap(monkeypatch):
    from antigravity_proxy.agy import commands

    monkeypatch.setattr(commands, "CLEANUP_TIMEOUT", 0.04, raising=False)
    events = []

    class Leader:
        pid = 123
        returncode = None

        def poll(self):
            events.append("poll")
            return None

    class Tree:
        group_drained = False

        async def wait_children(self):
            pass

        def observe(self):
            pass

        def kill_children(self):
            events.append("children")

    # The outer watchdog is independent of the production cleanup budget.
    async with asyncio.timeout(1):
        with pytest.raises(TimeoutError):
            await commands._stop_group(
                Leader(),
                Tree(),
                lambda pgid: events.append("signal"),
                lambda pgid: True,
            )
    assert events[0] == "signal"
    assert events[-2:] == ["children", "poll"]
    assert events.count("poll") == 1


@pytest.mark.parametrize(
    ("command", "cancel_during", "cleanup_error", "expected"),
    [
        ("cancel", False, TimeoutError(), asyncio.CancelledError),
        ("cancel", False, OSError(), asyncio.CancelledError),
        ("cancel", True, TimeoutError(), asyncio.CancelledError),
        ("ok", True, OSError(), asyncio.CancelledError),
        ("error", True, OSError(), asyncio.CancelledError),
        ("ok", False, TimeoutError(), TimeoutError),
        ("error", False, OSError(), LookupError),
        ("error", False, None, LookupError),
        ("ok", False, None, None),
    ],
)
async def test_posix_cleanup_exception_precedence(
    monkeypatch, command, cancel_during, cleanup_error, expected
):
    from antigravity_proxy.agy import commands

    command_started = asyncio.Event()
    cleanup_started = asyncio.Event()
    release_cleanup = asyncio.Event()
    command_error = LookupError("command")
    events = []

    async def gated_cleanup(*args):
        events.append("cleanup started")
        cleanup_started.set()
        await release_cleanup.wait()
        events.append("cleanup settled")
        if cleanup_error is not None:
            raise cleanup_error
        return 0

    monkeypatch.setattr(commands, "_stop_group", gated_cleanup)

    async def invoke():
        watcher = asyncio.create_task(asyncio.Event().wait())
        async with commands._reap_posix_on_exit(None, None, None, None, watcher):
            command_started.set()
            if command == "cancel":
                await asyncio.Event().wait()
            if command == "error":
                raise command_error

    async with asyncio.timeout(3):
        caller = asyncio.create_task(invoke())
        await command_started.wait()
        if command == "cancel":
            # Both requests arrive before the command can enter its finalizer.
            caller.cancel("command")
            caller.cancel("command")
        await cleanup_started.wait()
        if cancel_during:
            caller.cancel("cleanup")
            await asyncio.sleep(0)
        assert not caller.done()
        release_cleanup.set()
        if expected is None:
            await caller
        else:
            with pytest.raises(expected) as caught:
                await caller
            if expected is asyncio.CancelledError:
                assert caught.value.args == (
                    "command" if command == "cancel" else "cleanup",
                )
            if expected is LookupError:
                assert caught.value is command_error
            if expected is TimeoutError:
                assert caught.value is cleanup_error
            elif cleanup_error is not None:
                assert caught.value.__cause__ is cleanup_error
    assert events == ["cleanup started", "cleanup settled"]


async def test_installer_client_receives_only_explicit_proxy(tmp_path, monkeypatch):
    import httpx

    from antigravity_proxy.agy.manager import POSIX_INSTALLER, download_installer

    observed = {}

    def client(**options):
        observed.update(options)
        raise OSError("stopped at transport")

    monkeypatch.setattr(httpx, "AsyncClient", client)
    monkeypatch.setenv("HTTP_PROXY", "ambient-secret")
    with pytest.raises(OSError):
        await download_installer(
            POSIX_INSTALLER,
            tmp_path / "file",
            proxy="http://test%40user@192.0.2.1:1080",
        )
    assert observed["trust_env"] is False
    assert observed["proxy"] == "http://test%40user@192.0.2.1:1080"


async def test_known_reparented_child_waits_until_exit_after_kill():
    from antigravity_proxy.agy.commands import DescendantTracker, _stop_group

    class Process:
        pid = 10
        returncode = None

        def is_running(self):
            return True

        def children(self, recursive):
            return []

        def poll(self):
            self.returncode = 0
            return 0

    signalled, exited = asyncio.Event(), asyncio.Event()

    class Detached(Process):
        def kill(self):
            signalled.set()

        def status(self):
            return "zombie" if exited.is_set() else "running"

    leader = Process()
    tree = DescendantTracker(leader)
    tree.descendants.add(Detached())
    async with asyncio.timeout(2):
        stop = asyncio.create_task(
            _stop_group(leader, tree, lambda pgid: None, lambda pgid: False)
        )
        await signalled.wait()
        try:
            assert not stop.done()
        finally:
            exited.set()
            await stop


async def test_installer_transport_logs_hide_url_and_reason(tmp_path, caplog):
    import logging

    import httpx

    from antigravity_proxy.agy.manager import POSIX_INSTALLER, download_installer

    reason = b"secret-response-reason"
    url_canary = "secret-debug-proxy-url"

    class Transport(httpx.AsyncBaseTransport):
        async def __aenter__(self):
            logging.getLogger("httpcore.proxy").debug(url_canary)
            return self

        async def handle_async_request(self, request):
            return httpx.Response(502, extensions={"reason_phrase": reason})

        async def __aexit__(self, *args):
            logging.getLogger("httpcore.connection").debug(url_canary)

    with caplog.at_level(logging.DEBUG):
        with pytest.raises(OSError):
            await download_installer(
                POSIX_INSTALLER,
                tmp_path / "download",
                proxy=None,
                transport=Transport(),
            )
        logging.getLogger("httpx").info("unrelated traffic retained")
    assert reason.decode() not in caplog.text
    assert url_canary not in caplog.text
    assert "unrelated traffic retained" in caplog.text
