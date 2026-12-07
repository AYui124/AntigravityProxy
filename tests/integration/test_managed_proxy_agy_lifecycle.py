"""Exercise the real generation gate at the CLI and installer boundaries."""

import asyncio
import os
from contextlib import asynccontextmanager
from typing import get_args
from uuid import uuid4

import pytest
import pytest_asyncio
from managed_proxy.fakes import Rig, config

from antigravity_proxy.acp import process
from antigravity_proxy.acp.session import AcpRuntimeError
from antigravity_proxy.agy.locator import AgyLocator
from antigravity_proxy.agy.login import AgyLoginSession, LoginSlot
from antigravity_proxy.agy.manager import AgyManager
from antigravity_proxy.agy.repository import InstallationRepository
from antigravity_proxy.agy.types import CommandResult
from antigravity_proxy.api.errors import DomainError
from antigravity_proxy.db.session import create_engine, run_migrations, session_factory
from antigravity_proxy.managed_proxy.types import ProxyErrorCode
from antigravity_proxy.managed_proxy.windows_firewall import (
    PinnedUpstream,
    WindowsGuard,
)
from antigravity_proxy.paths import AppPaths
from antigravity_proxy.settings import Settings

pytestmark = pytest.mark.asyncio
USAGE = ("-p", "/usage", "--output-format", "json")
PROXY = "http://user%2Fname:p%40ss%2Fword@192.0.2.44:1080"


@pytest_asyncio.fixture
async def lifecycle(tmp_path, monkeypatch):
    from antigravity_proxy.agy.environment import AgyEnvironmentProvider
    from antigravity_proxy.agy.process_registry import AgyProcessRegistry

    settings = Settings(data_dir=tmp_path / "app")
    run_migrations(settings.database_url)
    engine = create_engine(settings)
    sessions = session_factory(engine)
    rig = Rig(sessions, tmp_path)
    rig.registry = AgyProcessRegistry()
    rig.rules = []
    from ipaddress import ip_address

    guard = WindowsGuard(
        rig.registry.verified_executable,
        lambda: (1, {1: "TUN", 2: "Ethernet"}),
        rig.registry.descendants_reaped,
        uuid4(),
        lambda action, values: rig.rules.append((action, values)),
        upstream=lambda: PinnedUpstream((ip_address("192.0.2.44"),), 1080),
    )
    stop = rig.platform.stop

    async def restore():
        await guard.remove()
        await stop()

    rig.platform.stop = restore
    rig.provider = AgyEnvironmentProvider(
        rig.manager, registry=rig.registry, guard=lambda: guard
    )
    rig.manager.register(rig.registry)
    rig.calls = []
    rig.generations = []
    acquire = rig.manager.acquire

    @asynccontextmanager
    async def record_lease(purpose):
        async with acquire(purpose) as lease:
            rig.generations.append((purpose, lease.generation))
            yield lease

    monkeypatch.setattr(rig.manager, "acquire", record_lease)
    rig.entered = asyncio.Event()
    rig.draining = asyncio.Event()
    rig.reaped = asyncio.Event()
    rig.block = None

    async def boundary(kind, value):
        rig.calls.append((kind, value))
        if kind == rig.block:
            rig.entered.set()
            try:
                await asyncio.Event().wait()
            finally:
                rig.draining.set()
                await rig.reaped.wait()

    async def runner(argv, *, env, cwd, timeout):
        args = argv[1:]
        kind = "script" if argv[-2] == "-File" else args
        await boundary(kind, env.copy())
        text = {
            ("--version",): "1.2.3",
            ("acp", "--help"): "Usage: agy acp [options]",
        }.get(args, "")
        return CommandResult(0, text)

    async def download(url, dest, *, proxy):
        await boundary("http", proxy)
        dest.write_bytes(b"fixture")

    paths = AppPaths.from_settings(settings)
    rig.locator = AgyLocator(
        paths,
        InstallationRepository(sessions),
        platform="win32",
        environ={
            "SystemRoot": os.environ.get("SystemRoot", str(tmp_path)),
            "hTTp_PrOxY": "ambient-secret",
        },
        runner=runner,
        provider=rig.provider,
    )
    path = rig.locator.managed_executable
    path.parent.mkdir(parents=True)
    path.write_bytes(b"test fixture")
    path.chmod(0o700)
    rig.agy = AgyManager(rig.locator, downloader=download)
    rig.boundary = boundary

    @asynccontextmanager
    async def opener(argv, *, env, cwd):
        await boundary(argv[1:], env.copy())
        raise OSError("fixture terminal ended")
        yield

    rig.login = LoginSlot(rig.agy, opener=opener)
    monkeypatch.setattr(process, "_open_service", opener)
    await rig.manager.start()
    try:
        yield rig
    finally:
        rig.reaped.set()
        await rig.login.shutdown()
        await rig.manager.close()
        await engine.dispose()


async def invoke(rig, kind):
    if kind in {"http", "script"}:
        return await rig.agy.install()
    if kind == ("update",):
        return await rig.agy.update()
    if kind == ("acp", "--login"):
        login = AgyLoginSession(rig.login)
        assert await login.start()
        return [event.value async for event in login.events()][-1]
    if kind == ("acp", "--process-per-session", "--sandbox"):
        installation = (await rig.agy.status()).installation
        acp = process.AcpProcessManager(installation, rig.locator)
        try:
            await acp.start()
        finally:
            await acp.stop()
    return await rig.agy.run_readonly(kind)


@pytest.mark.parametrize("enabled", [False, True])
async def test_every_launch_receives_only_generation_environment(lifecycle, enabled):
    rig = lifecycle
    if enabled:
        assert (
            await rig.manager.apply(config(username="user/name"), "p@ss/word", True)
        ).phase == "ready"
    for kind in ("script", ("update",), ("models",), USAGE, ("acp", "--login")):
        await invoke(rig, kind)
    with pytest.raises(AcpRuntimeError):
        await invoke(rig, ("acp", "--process-per-session", "--sandbox"))
    assert [purpose for purpose, generation in rig.generations] == [
        "install",
        "update",
        "models",
        "usage",
        "login",
        "detect",
        "acp",
    ]
    assert len({generation for purpose, generation in rig.generations}) == 1
    kinds = {kind for kind, _ in rig.calls}
    assert kinds == {
        "http",
        "script",
        ("--version",),
        ("acp", "--help"),
        ("update",),
        ("models",),
        USAGE,
        ("acp", "--login"),
        ("acp", "--process-per-session", "--sandbox"),
    }
    for kind, value in rig.calls:
        if kind == "http":
            assert value == (PROXY if enabled else None)
        else:
            assert value.get("HTTP_PROXY") == (PROXY if enabled else None)
            assert not any("ambient-secret" in s for s in value.values())
    native = [
        entry
        for action, rows in rig.rules
        if action in {"add", "check"}
        for entry in rows
    ]
    assert len(native) == (len(rig.calls) - 2 if enabled else 0)
    assert all(
        entry["AG_PROGRAM"] == str(rig.locator.managed_executable) for entry in native
    )


@pytest.mark.parametrize(
    "kind",
    [
        "http",
        "script",
        ("update",),
        ("models",),
        USAGE,
        ("acp", "--login"),
        ("acp", "--process-per-session", "--sandbox"),
    ],
)
async def test_loss_fences_launch_and_drains_before_guard_removal(lifecycle, kind):
    rig = lifecycle
    assert (
        await rig.manager.apply(config(username="user/name"), "p@ss/word", True)
    ).phase == "ready"
    rig.block = kind
    async with asyncio.timeout(6), rig.provider.acquire("detect") as retained:
        assert PROXY not in repr(retained)
        task = asyncio.create_task(invoke(rig, kind))
        await rig.entered.wait()
        rig.platform.processes[-1].exit.set()
        await rig.draining.wait()
        assert not rig.registry.descendants_reaped()
        assert all(action != "remove" for action, _ in rig.rules)
        with pytest.raises(DomainError, match="proxy_lost"):
            await rig.agy.status()
        rig.reaped.set()
        (result,) = await asyncio.gather(task, return_exceptions=True)
        assert getattr(result, "code", result) == "proxy_lost"
        await rig.phase("suspended")
        assert rig.registry.descendants_reaped()
        assert rig.rules[-1][0] == "remove"
        assert not retained.environment and retained.http_proxy_url is None
        count = len(rig.calls)
        rig.block = None
        assert (await rig.manager.retry()).phase == "ready"
        assert len(rig.calls) == count
        assert (await rig.agy.status()).state == "ready"


@pytest.mark.parametrize("code", get_args(ProxyErrorCode))
async def test_gate_errors_are_public_fixed_codes(code):
    from antigravity_proxy.agy.environment import AgyEnvironmentProvider
    from antigravity_proxy.managed_proxy.types import ProxyError

    class Gate:
        @asynccontextmanager
        async def acquire(self, purpose):
            raise ProxyError(code)
            yield

    async def forbidden(lease):
        pytest.fail("denied work started")

    with pytest.raises(DomainError) as caught:
        await AgyEnvironmentProvider(Gate()).run("detect", forbidden)
    assert caught.value.code == code
    assert caught.value.__context__ is None


async def test_guard_wait_refuses_spawn_after_generation_loss(lifecycle):
    rig = lifecycle
    await rig.enable()
    entering, release = asyncio.Event(), asyncio.Event()
    guard = rig.provider._guard()
    install = guard.install

    async def paused(path):
        await install(path)
        entering.set()
        try:
            await release.wait()
        except asyncio.CancelledError:
            await release.wait()  # a native guard operation can outlive cancellation

    guard.install = paused
    async with asyncio.timeout(4):
        task = asyncio.create_task(rig.agy.status())
        await entering.wait()
        rig.platform.processes[-1].exit.set()
        await rig.phase("degraded")
        release.set()
        with pytest.raises(DomainError, match="proxy_lost"):
            await task
        await rig.phase("suspended")
        assert rig.calls == []


async def test_guard_rejects_replacement_between_probe_and_service(lifecycle):
    rig = lifecycle
    await rig.enable()
    installation = (await rig.agy.status()).installation
    installation.executable.write_bytes(b"replaced executable")
    acp = process.AcpProcessManager(installation, rig.locator)
    try:
        with pytest.raises(AcpRuntimeError) as caught:
            await acp.start()
        assert caught.value.code == "proxy_helper_invalid"
        assert all(
            kind != ("acp", "--process-per-session", "--sandbox")
            for kind, _ in rig.calls
        )
    finally:
        await acp.stop()


@pytest.mark.skipif(os.name != "nt", reason="native Windows job ownership")
async def test_failed_native_tree_confirmation_blocks_guard_until_retry(
    lifecycle, monkeypatch
):
    import shutil

    from antigravity_proxy.agy.commands import run_process
    from antigravity_proxy.managed_proxy.windows_job import WindowsJob

    rig = lifecycle
    await rig.enable()
    path = rig.locator.managed_executable
    shutil.copyfile(
        os.path.join(os.environ["SystemRoot"], "System32", "whoami.exe"), path
    )
    original = WindowsJob.terminate
    fault = True

    def terminate(job):
        if fault:
            raise OSError("private-native-error")
        original(job)

    monkeypatch.setattr(WindowsJob, "terminate", terminate)
    runner = rig.locator.runner
    started = asyncio.Event()

    async def native(argv, *, env, cwd, timeout):
        if argv[1:] != ("models",):
            return await runner(argv, env=env, cwd=cwd, timeout=timeout)
        result = await run_process((str(path),), env=env, cwd=cwd, timeout=5)
        started.set()
        return result

    rig.locator.runner = native
    try:
        with pytest.raises(DomainError) as error:
            await rig.agy.list_models()
        assert "private-native-error" not in repr(error.value)
        assert not started.is_set()
        rig.platform.processes[-1].exit.set()
        await rig.phase("error")
        assert not rig.registry.descendants_reaped()
        assert all(action != "remove" for action, _ in rig.rules)
    finally:
        fault = False
        await rig.manager.close()
    assert rig.registry.descendants_reaped()
    assert rig.rules[-1][0] == "remove"


@pytest.mark.skipif(os.name != "nt", reason="Windows executable identity pin")
async def test_native_spawn_pins_verified_image_until_create_returns(
    lifecycle, monkeypatch
):
    import shutil

    from antigravity_proxy.agy.commands import run_process

    rig = lifecycle
    path = rig.locator.managed_executable
    shutil.copyfile(
        os.path.join(os.environ["SystemRoot"], "System32", "whoami.exe"), path
    )
    await rig.enable()
    seen = []
    spawn = asyncio.create_subprocess_exec

    async def attempt_replace(*args, **kwargs):
        with pytest.raises(PermissionError):
            path.rename(path.with_suffix(".moved"))
        with pytest.raises(PermissionError):
            with path.open("r+b"):
                pass
        seen.append(args[0])
        return await spawn(*args, **kwargs)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", attempt_replace)
    previous = rig.locator.runner

    async def run(argv, *, env, cwd, timeout):
        if argv[1:] == ("models",):
            return await run_process((argv[0],), env=env, cwd=cwd, timeout=timeout)
        return await previous(argv, env=env, cwd=cwd, timeout=timeout)

    rig.locator.runner = run
    assert (await rig.agy.run_readonly(("models",))).returncode == 0
    assert seen == [str(path)]


async def test_download_failure_removes_proxy_from_public_exception_chain(lifecycle):
    rig = lifecycle
    await rig.manager.apply(config(username="user/name"), "p@ss/word", True)

    async def failing(url, destination, *, proxy):
        raise OSError("child output: " + proxy)

    rig.agy.downloader = failing
    with pytest.raises(DomainError) as caught:
        await rig.agy.install()
    assert caught.value.code == "request_failed"
    assert caught.value.__context__ is None
