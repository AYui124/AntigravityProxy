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
        rig.registry.guard_identity,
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


async def test_guard_failure_fences_existing_acp_and_new_install(
    lifecycle, monkeypatch
):
    import sys
    from contextlib import nullcontext
    from pathlib import Path

    from antigravity_proxy.managed_proxy.types import ProxyError

    rig = lifecycle
    await rig.enable()
    installation = (await rig.agy.status()).installation
    fake = Path(__file__).parents[1] / "fixtures" / "fake_acp_agent.py"

    def open_fixture(argv, *, cwd, env):
        return process._open_child(
            (sys.executable, "-I", "-B", str(fake), *argv[1:]),
            cwd=lambda: nullcontext(cwd),
            env=env,
        )

    monkeypatch.setattr(process, "_open_service", open_fixture)
    acp = process.AcpProcessManager(installation, rig.locator)
    await acp.start()
    guard = rig.provider._guard()

    async def broken(path):
        raise ProxyError("proxy_route_failed")

    monkeypatch.setattr(guard, "install", broken)
    try:
        with pytest.raises(DomainError, match="proxy_route_failed"):
            await rig.agy.status()
        with pytest.raises(DomainError, match="proxy_route_failed"):
            await rig.agy.install()
        assert all(kind != "http" for kind, value in rig.calls)
        await rig.phase("suspended")
        assert acp.last_exit.reason == "proxy_route_failed"
        assert rig.registry.descendants_reaped()
    finally:
        await acp.stop()


async def test_native_reap_error_preserves_originating_dns_code(lifecycle):
    from antigravity_proxy.agy.process_registry import reap_owned

    rig = lifecycle
    await rig.enable()
    ran = asyncio.Event()
    fault = True
    runner = rig.locator.runner

    async def fail_reap():
        if fault:
            raise OSError("fixture cleanup private")

    async def hold(argv, **kwargs):
        if argv[1:] != ("models",):
            return await runner(argv, **kwargs)
        ran.set()
        try:
            await asyncio.Event().wait()
        finally:
            await reap_owned(fail_reap)

    rig.locator.runner = hold
    work = asyncio.create_task(rig.agy.list_models())
    try:
        async with asyncio.timeout(6):
            await ran.wait()
            rig.platform.faults["dns"] = "proxy_dns_failed"
            await rig.clock.tick()
            with pytest.raises(DomainError) as caught:
                await work
            assert caught.value.code == "proxy_dns_failed"
            await rig.phase("error")
            assert not rig.registry.descendants_reaped()
            assert all(action != "remove" for action, rows in rig.rules)
    finally:
        fault = False
        await rig.manager.close()


@pytest.mark.parametrize("failed", [("--version",), ("acp", "--help")])
async def test_bad_discovery_candidate_hands_off_to_valid_candidate(
    lifecycle, tmp_path, failed
):
    rig = lifecycle
    await rig.enable()
    bad = tmp_path / "bad" / "agy.exe"
    bad.parent.mkdir()
    bad.write_bytes(b"invalid")
    bad.chmod(0o700)
    previous = rig.locator.runner
    observations = []

    async def run(argv, **kwargs):
        observations.append((argv[0], argv[1:]))
        if argv[0] == str(bad) and argv[1:] == failed:
            return CommandResult(1, "failed private output")
        return await previous(argv, **kwargs)

    rig.locator.runner = run
    found = await rig.locator.discover(bad)
    assert found.executable == rig.locator.managed_executable
    assert observations.count((str(bad), failed)) == 1
    assert rig.registry.verified_executable().path == found.executable
    assert [action for action, _ in rig.rules].count("remove") == 1
    assert rig.generations[-1][1] > rig.generations[0][1]


async def test_successful_update_hands_off_verification_without_replay(lifecycle):
    rig = lifecycle
    await rig.enable()
    previous = rig.locator.runner
    observed = []
    path = rig.locator.managed_executable

    async def update(argv, **kwargs):
        args = argv[1:]
        observed.append((args, rig.generations[-1][1]))
        if args == ("update",):
            path.write_bytes(b"replacement image version two")
        if args == ("--version",) and path.read_bytes().startswith(b"replacement"):
            return CommandResult(0, "2.0.0")
        return await previous(argv, **kwargs)

    rig.locator.runner = update
    status = await rig.agy.update()
    assert status.installation.version == "2.0.0"
    changed = [gen for args, gen in observed if args == ("update",)]
    assert len(changed) == 1 and observed[-1][1] > changed[0]
    assert rig.registry.verified_executable() == status.installation.identity


async def test_concurrent_candidate_rotations_admit_only_one_continuation(
    lifecycle, tmp_path
):
    rig = lifecycle
    await rig.enable()
    bad = tmp_path / "bad" / "agy.exe"
    bad.parent.mkdir()
    bad.write_bytes(b"invalid")
    bad.chmod(0o700)
    entered, release = asyncio.Event(), asyncio.Event()
    attempts = 0
    previous = rig.locator.runner

    async def run(argv, **kwargs):
        nonlocal attempts
        if argv[0] == str(bad):
            attempts += 1
            if attempts == 2:
                entered.set()
            await release.wait()
            return CommandResult(1, "")
        return await previous(argv, **kwargs)

    rig.locator.runner = run
    async with asyncio.timeout(6):
        tasks = [asyncio.create_task(rig.locator.discover(bad)) for _ in range(2)]
        await entered.wait()
        release.set()
        results = await asyncio.gather(*tasks, return_exceptions=True)
    assert (
        sum(
            getattr(result, "executable", None) == rig.locator.managed_executable
            for result in results
        )
        == 1
    )
    assert sum(getattr(result, "code", None) == "proxy_lost" for result in results) == 1
    assert attempts == 2


@pytest.mark.parametrize("interruption", ["cancel", "other_generation", "config"])
async def test_interrupted_update_handoff_cannot_continue(
    lifecycle, monkeypatch, interruption
):
    rig = lifecycle
    await rig.enable()
    path = rig.locator.managed_executable
    previous = rig.locator.runner
    calls = []

    async def run(argv, **kwargs):
        calls.append(argv[1:])
        if argv[1:] == ("update",):
            path.write_bytes(b"replaced once")
        return await previous(argv, **kwargs)

    rig.locator.runner = run
    entered, release = asyncio.Event(), asyncio.Event()
    rotate = rig.manager.rotate_generation

    async def hold(generation):
        entered.set()
        await release.wait()
        return await rotate(generation)

    monkeypatch.setattr(rig.manager, "rotate_generation", hold)
    async with asyncio.timeout(6):
        task = asyncio.create_task(rig.agy.update())
        await entered.wait()
        if interruption == "cancel":
            task.cancel()
        elif interruption == "other_generation":
            await rig.manager.disable()
            await rig.enable()
        else:
            await rig.settings.update({"upstream_port": 1081})
        release.set()
        with pytest.raises((DomainError, asyncio.CancelledError)):
            await task
    assert calls == [("--version",), ("acp", "--help"), ("update",)]
    if interruption == "cancel":
        await rig.phase("suspended")  # an abandoned transition must not strand ready


@pytest.mark.skipif(os.name != "nt", reason="native suspended-spawn image pin")
async def test_native_pin_failure_fences_before_new_install(lifecycle, monkeypatch):
    from contextlib import contextmanager

    from antigravity_proxy.agy.commands import run_process
    from antigravity_proxy.managed_proxy.types import ProxyError
    from antigravity_proxy.managed_proxy.windows_firewall import VerifiedAgy

    rig = lifecycle
    await rig.enable()
    previous = rig.locator.runner

    async def run(argv, **kwargs):
        if argv[1:] == ("models",):
            return await run_process(argv, **kwargs)
        return await previous(argv, **kwargs)

    @contextmanager
    def failed_pin(self):
        raise ProxyError("proxy_helper_invalid")
        yield

    rig.locator.runner = run
    monkeypatch.setattr(VerifiedAgy, "pin_for_spawn", failed_pin)
    with pytest.raises(DomainError, match="proxy_helper_invalid"):
        await rig.agy.list_models()
    with pytest.raises(DomainError, match="proxy_helper_invalid"):
        await rig.agy.install()
    assert all(kind != "http" for kind, value in rig.calls)


async def test_cancel_during_owned_rotation_finishes_native_restore_without_replaying(
    lifecycle,
):
    rig = lifecycle
    await rig.enable()
    path = rig.locator.managed_executable
    calls = []
    previous = rig.locator.runner

    async def update(argv, **kwargs):
        calls.append(argv[1:])
        if argv[1:] == ("update",):
            path.write_bytes(b"new controlled image")
        return await previous(argv, **kwargs)

    rig.locator.runner = update
    rig.platform.preflight_started.clear()
    rig.platform.preflight_release.clear()
    async with asyncio.timeout(6):
        task = asyncio.create_task(rig.agy.update())
        try:
            await rig.platform.preflight_started.wait()
            task.cancel()
            await asyncio.sleep(0)
            assert not task.done()
        finally:
            rig.platform.preflight_release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert (await rig.manager.status()).phase == "ready"
    assert calls == [("--version",), ("acp", "--help"), ("update",)]


async def test_cancelled_provisional_discovery_retires_its_guard(lifecycle):
    rig = lifecycle
    await rig.enable()
    rig.block = ("--version",)
    work = asyncio.create_task(rig.agy.status())
    async with asyncio.timeout(7):
        await rig.entered.wait()
        assert rig.registry.verified_executable() is None
        assert rig.registry.guard_identity() is not None
        work.cancel()
        rig.reaped.set()
        await asyncio.gather(work, return_exceptions=True)
        await rig.phase("suspended")
        assert rig.registry.guard_identity() is None
        assert [action for action, rows in rig.rules][-1] == "remove"
