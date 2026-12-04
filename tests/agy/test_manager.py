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
