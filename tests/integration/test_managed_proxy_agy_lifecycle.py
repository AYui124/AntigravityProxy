"""Exercise the real generation gate at the CLI and installer boundaries."""

import asyncio
import os
import sys
from contextlib import asynccontextmanager
from typing import get_args
from uuid import uuid4

import pytest
import pytest_asyncio
from managed_proxy.fakes import Rig, config

from antigravity_proxy.acp import process
from antigravity_proxy.acp.session import AcpRuntimeError
from antigravity_proxy.agy import commands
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


@pytest.mark.skipif(sys.platform != "win32", reason="uses Windows CREATE_SUSPENDED")
async def test_windows_cli_revocation_between_scheduling_and_native_creation(
    lifecycle, tmp_path, monkeypatch
):
    rig = lifecycle
    loop = asyncio.get_running_loop()
    prior_factory = loop.get_task_factory()
    native_create = asyncio.create_subprocess_exec
    children = []

    async def observe_native_create(*argv, **options):
        assert options["creationflags"] == 0x00000004
        child = await native_create(*argv, **options)
        children.append(child)
        return child

    async def operation(lease):
        def fence_before_spawn(loop, coro, context=None):
            if (
                coro.cr_code.co_name == "spawn"
                and coro.cr_code.co_filename == commands.__file__
            ):
                loop.call_soon(
                    rig.manager.fence_generation, lease.generation, "proxy_lost"
                )
            if prior_factory is not None:
                return prior_factory(loop, coro, context=context)
            return asyncio.Task(coro, loop=loop, context=context)

        loop.set_task_factory(fence_before_spawn)
        try:
            return await commands.run_process(
                (sys.executable, "-I", "-c", "pass"),
                cwd=tmp_path,
                env=os.environ.copy(),
                timeout=5,
            )
        finally:
            loop.set_task_factory(prior_factory)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", observe_native_create)
    with pytest.raises(DomainError, match="^proxy_lost$"):
        async with asyncio.timeout(8):
            await rig.provider.run("models", operation)
    assert all(child.returncode is not None for child in children)
    assert not children, "a revoked lease created a suspended Windows process"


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


@pytest.mark.skipif(os.name != "nt", reason="native Windows junction and job ownership")
@pytest.mark.parametrize("boundary", ["create", "resume"])
async def test_native_probe_holds_selected_junction_through_resume(
    lifecycle, monkeypatch, tmp_path, windows_junction_chain, boundary
):
    import _winapi
    import shutil
    from pathlib import Path

    import psutil

    from antigravity_proxy.agy.commands import run_process

    rig = lifecycle
    original = rig.locator.managed_executable
    shutil.copyfile(Path(os.environ["SystemRoot"]) / "System32/whoami.exe", original)
    replacement = tmp_path / "replacement" / original.name
    replacement.parent.mkdir()
    shutil.copyfile(original, replacement)
    selected, intermediate = windows_junction_chain(original.parent)
    entrypoint = selected / original.name
    await rig.enable()

    def open_for_reparse_write(junction):
        # FILE_WRITE_DATA on the junction object, sharing read, write and delete.
        handle = _winapi.CreateFile(str(junction), 2, 7, 0, 3, 0x02200000, 0)
        _winapi.CloseHandle(handle)

    def retarget(junction):
        junction.rmdir()
        _winapi.CreateJunction(str(replacement.parent), str(junction))

    checked = []

    def assert_locked():
        for junction in (selected, intermediate):
            with pytest.raises(PermissionError) as remove:
                retarget(junction)
            assert remove.value.winerror in {5, 32}  # ACCESS_DENIED / SHARING_VIOLATION
            with pytest.raises(PermissionError) as write:
                open_for_reparse_write(junction)
            assert write.value.winerror in {5, 32}
        with pytest.raises(PermissionError), original.open("r+b"):
            pass
        checked.append(boundary)

    create = asyncio.create_subprocess_exec
    resume = psutil.Process.resume
    mapped = []

    async def create_suspended(*argv, **options):
        if boundary == "create":
            await asyncio.to_thread(assert_locked)
        child = await create(*argv, **options)
        mapped.append(Path(psutil.Process(child.pid).exe()))
        return child

    def resume_suspended(child):
        if boundary == "resume":
            assert_locked()
        resume(child)

    runner = rig.locator.runner

    async def probe(argv, **options):
        if argv[1:] == ("--version",):
            result = await run_process((argv[0],), **options)
            assert result.returncode == 0
        return await runner(argv, **options)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", create_suspended)
    monkeypatch.setattr(psutil.Process, "resume", resume_suspended)
    monkeypatch.setattr(rig.locator, "runner", probe)
    assert (await rig.locator.probe(entrypoint)).executable == original
    assert checked == [boundary]
    assert mapped == [original]

    for junction in (intermediate, selected):
        open_for_reparse_write(junction)
        retarget(junction)
        assert entrypoint.resolve(strict=True) == replacement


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
    def failed_pin(self, entrypoint):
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


async def test_initial_capture_failure_on_bound_image_fences_all(
    lifecycle, monkeypatch
):
    from antigravity_proxy.managed_proxy.types import ProxyError
    from antigravity_proxy.managed_proxy.windows_firewall import VerifiedAgy

    rig = lifecycle
    await rig.enable()
    await rig.agy.status()
    rig.block = ("acp", "--login")
    sibling = asyncio.create_task(invoke(rig, rig.block))
    rig.reaped.set()
    async with asyncio.timeout(8):
        try:
            await rig.entered.wait()

            def failed(cls, path):
                raise ProxyError("proxy_helper_invalid")

            monkeypatch.setattr(VerifiedAgy, "capture", classmethod(failed))
            with pytest.raises(DomainError, match="proxy_helper_invalid"):
                await rig.locator.probe(rig.locator.managed_executable)
            with pytest.raises(DomainError, match="proxy_helper_invalid"):
                await rig.agy.install()
            assert all(kind != "http" for kind, value in rig.calls)
            await rig.draining.wait()
        finally:
            rig.reaped.set()
            await rig.manager.close()
            result = await sibling
        assert result == "proxy_helper_invalid"
        assert rig.registry.descendants_reaped()


@pytest.mark.parametrize("state", ["unprobed", "provisional", "old_generation"])
async def test_supplied_image_cannot_promote_without_semantic_proof(lifecycle, state):
    from antigravity_proxy.agy.types import AgyInstallation
    from antigravity_proxy.managed_proxy.windows_firewall import VerifiedAgy

    rig = lifecycle
    await rig.enable()
    path = rig.locator.managed_executable
    installation = AgyInstallation(path, "1.2.3", path, VerifiedAgy.capture(path))
    discovery = None
    try:
        if state == "provisional":
            rig.block = ("acp", "--help")
            discovery = asyncio.create_task(rig.agy.status())
            await asyncio.wait_for(rig.entered.wait(), 4)
        elif state == "old_generation":
            installation = (await rig.agy.status()).installation
            await rig.manager.disable()
            await rig.enable()
        service = process.AcpProcessManager(installation, rig.locator)
        try:
            with pytest.raises(AcpRuntimeError) as caught:
                await service.start()
            assert caught.value.code == "proxy_helper_invalid"
            assert rig.registry.verified_executable() is None
            assert not any(
                kind == ("acp", "--process-per-session", "--sandbox")
                for kind, _ in rig.calls
            )
        finally:
            await service.stop()
    finally:
        if discovery is not None:
            discovery.cancel()
            rig.reaped.set()
            await asyncio.gather(discovery, return_exceptions=True)


@pytest.mark.parametrize("operation", ["install", "update"])
async def test_post_rotation_mutation_holds_shared_lock_through_publication(
    lifecycle, operation, monkeypatch
):
    rig = lifecycle
    await rig.enable()
    await rig.agy.status()  # bind the old image before either mutation
    path = rig.locator.managed_executable
    original_run = rig.locator.runner
    mutated, publishing, release = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def mutate(argv, **kwargs):
        if (argv[1:] == ("update",)) or argv[-2] == "-File":
            path.write_bytes(b"replacement")
            mutated.set()
        return await original_run(argv, **kwargs)

    rig.locator.runner = mutate
    save = rig.locator.repository.save

    async def pause_save(installation):
        if mutated.is_set():
            publishing.set()
            await release.wait()
        await save(installation)

    monkeypatch.setattr(rig.locator.repository, "save", pause_save)
    other = AgyManager(rig.locator, downloader=rig.agy.downloader)
    async with asyncio.timeout(7):
        work = asyncio.create_task(getattr(rig.agy, operation)())
        try:
            await publishing.wait()
            lock = other._operation_lock()
            assert lock.locked()
            waiting = asyncio.Event()
            acquire = lock.acquire

            async def wait_for_lock():
                waiting.set()
                return await acquire()

            monkeypatch.setattr(lock, "acquire", wait_for_lock)
            competitor = asyncio.create_task(other.install())
            try:
                await waiting.wait()
                work.cancel()
                assert not competitor.done()
                assert lock.locked()
                assert [k for k, value in rig.calls].count("http") == (
                    operation == "install"
                )
            finally:
                competitor.cancel()
                release.set()
                await asyncio.gather(competitor, return_exceptions=True)
        finally:
            release.set()
            await asyncio.gather(work, return_exceptions=True)
        assert work.cancelled()


@pytest.mark.parametrize(
    "interloper", ["other_mutation", "different_image", "at_publication"]
)
async def test_handoff_declines_superseded_mutation_or_image(
    lifecycle, monkeypatch, interloper
):
    rig = lifecycle
    await rig.enable()
    previous = rig.locator.runner
    path = rig.locator.managed_executable

    async def run(argv, **kwargs):
        if argv[1:] == ("update",):
            path.write_bytes(b"expected update")
        return await previous(argv, **kwargs)

    rig.locator.runner = run
    rotate = rig.manager.rotate_generation
    fresh, resume = asyncio.Event(), asyncio.Event()

    async def hold(generation):
        new = await rotate(generation)
        fresh.set()
        await resume.wait()
        return new

    monkeypatch.setattr(rig.manager, "rotate_generation", hold)
    async with asyncio.timeout(7):
        old = asyncio.create_task(rig.agy.update())
        await fresh.wait()
        if interloper == "other_mutation":
            # This intentional no-op script preserves *all* file identity fields.
            other = AgyManager(rig.locator, downloader=rig.agy.downloader)
            assert (await other.install()).state == "ready"
        elif interloper == "different_image":
            path.write_bytes(b"different on-disk replacement")
        else:
            publish = rig.agy._publish

            async def replace_before_publication(*args, **kwargs):
                path.write_bytes(b"different before publication worker starts")
                return await publish(*args, **kwargs)

            monkeypatch.setattr(rig.agy, "_publish", replace_before_publication)
        count = len(rig.calls)
        resume.set()
        with pytest.raises(DomainError):
            await old
        assert len(rig.calls) == count


async def test_repeated_discovery_preserves_only_registry_issued_proof(lifecycle):
    from dataclasses import replace

    rig = lifecycle
    await rig.enable()
    first = (await rig.agy.status()).installation
    second = (await rig.agy.status()).installation
    assert first.proof is not None and first.proof is second.proof
    forged = replace(first, proof=replace(first.proof))
    acp = process.AcpProcessManager(forged, rig.locator)
    try:
        with pytest.raises(AcpRuntimeError, match="proxy_helper_invalid"):
            await acp.start()
        assert not any(
            kind == ("acp", "--process-per-session", "--sandbox")
            for kind, _ in rig.calls
        )
    finally:
        await acp.stop()
    await rig.provider.run(
        "models",
        lambda lease: rig.agy._run((str(first.executable), "models"), 5, lease, first),
    )
    assert rig.calls[-1][0] == ("models",)


@pytest.mark.parametrize(
    ("mutation_result", "replace_at"),
    [
        ("present", "capture"),
        ("missing", "capture"),
        ("present", "version"),
        ("present", "help"),
    ],
)
async def test_owned_publication_never_probes_a_replacement_at_locator_capture(
    lifecycle, monkeypatch, mutation_result, replace_at
):
    rig = lifecycle
    await rig.enable()
    path = rig.locator.managed_executable
    run = rig.locator.runner

    async def mutate(argv, **kwargs):
        if argv[1:] == ("update",):
            if mutation_result == "present":
                path.write_bytes(b"image owned by update")
            else:
                path.unlink()
        return await run(argv, **kwargs)

    rig.locator.runner = mutate
    rotate = rig.manager.rotate_generation
    resolve = rig.locator._resolve
    accept = rig.registry.accept_candidate
    save = rig.locator.repository.save
    events = []

    async def arm_after_rotation(generation):
        new = await rotate(generation)

        def replace():
            events.append("replace")
            path.write_bytes(b"external replacement at locator capture")

        def swap_at_resolution(requested):
            # The publication worker has checked the result of the update.
            if replace_at == "capture":
                replace()
            return resolve(requested)

        async def swap_during_probe(argv, **kwargs):
            response = await run(argv, **kwargs)
            if (argv[1:] == ("--version",) and replace_at == "version") or (
                argv[1:] == ("acp", "--help") and replace_at == "help"
            ):
                replace()
            return response

        def record_accept(*args):
            proof = accept(*args)
            events.append("proof")
            return proof

        async def record_save(installation):
            events.append("save")
            await save(installation)

        monkeypatch.setattr(rig.locator, "_resolve", swap_at_resolution)
        monkeypatch.setattr(rig.locator, "runner", swap_during_probe)
        monkeypatch.setattr(rig.registry, "accept_candidate", record_accept)
        monkeypatch.setattr(rig.locator.repository, "save", record_save)
        return new

    monkeypatch.setattr(rig.manager, "rotate_generation", arm_after_rotation)
    with pytest.raises(DomainError) as caught:
        await rig.agy.update()
    probes = [("--version",), ("acp", "--help")]
    completed = {"capture": 0, "version": 1, "help": 2}[replace_at]
    assert [kind for kind, _ in rig.calls] == [
        *probes,
        ("update",),
        *probes[:completed],
    ]
    assert events == ["replace"]
    assert rig.registry.verified_executable() is None
    assert caught.value.code == "proxy_helper_invalid"
    await asyncio.wait_for(rig.phase("suspended"), 4)
    with pytest.raises(DomainError, match="proxy_helper_invalid"):
        await rig.agy.install()
    assert not any(kind == "http" for kind, _ in rig.calls)


@pytest.mark.parametrize("outer_change", ["replaced", "appeared", "removed", "invalid"])
async def test_owned_outer_mismatch_fences_unbound_successor(
    lifecycle, monkeypatch, outer_change
):
    rig = lifecycle
    await rig.enable()
    path = rig.locator.managed_executable
    run = rig.locator.runner

    async def mutate(argv, **kwargs):
        if argv[1:] == ("update",):
            if outer_change == "appeared":
                path.unlink()
            else:
                path.write_bytes(b"owned update result")
        return await run(argv, **kwargs)

    rig.locator.runner = mutate
    rotate = rig.manager.rotate_generation
    proofs, saves = _record_publication(rig, monkeypatch)
    rig.block = "sibling"
    sibling = None

    async def change_after_rotation(generation):
        nonlocal sibling
        new = await rotate(generation)
        assert rig.registry.guard_identity() is None
        if outer_change in {"invalid", "removed"}:
            path.unlink()
            if outer_change == "invalid":
                path.mkdir()
        else:
            path.write_bytes(b"external image before outer capture")
        proofs.clear()
        saves.clear()
        sibling = asyncio.create_task(
            rig.provider.run("detect", lambda lease: rig.boundary("sibling", lease))
        )
        await rig.entered.wait()
        return new

    monkeypatch.setattr(rig.manager, "rotate_generation", change_after_rotation)
    async with asyncio.timeout(8):
        try:
            with pytest.raises(DomainError) as caught:
                await rig.agy.update()
            assert caught.value.code == "proxy_helper_invalid"
            assert [kind for kind, _ in rig.calls] == [
                ("--version",),
                ("acp", "--help"),
                ("update",),
                "sibling",
            ]
            assert rig.calls[-1][1].loss_code == "proxy_helper_invalid"
            with pytest.raises(DomainError, match="proxy_helper_invalid"):
                await rig.agy.install()
            assert not any(kind == "http" for kind, _ in rig.calls)
            assert not proofs and not saves
            await rig.draining.wait()
            assert not rig.registry.descendants_reaped()
            rig.reaped.set()
            with pytest.raises(DomainError, match="proxy_helper_invalid"):
                await sibling
            await rig.phase("suspended")
            assert rig.registry.descendants_reaped()
        finally:
            rig.reaped.set()
            if sibling is not None:
                sibling.cancel()
                await asyncio.gather(sibling, return_exceptions=True)


def _record_publication(rig, monkeypatch):
    accept = rig.registry.accept_candidate
    save = rig.locator.repository.save
    proofs, saves = [], []

    def record_accept(*args):
        proof = accept(*args)
        proofs.append(proof)
        return proof

    async def record_save(installation):
        saves.append(installation)
        await save(installation)

    monkeypatch.setattr(rig.registry, "accept_candidate", record_accept)
    monkeypatch.setattr(rig.locator.repository, "save", record_save)
    return proofs, saves


@pytest.mark.parametrize("retarget_at", ["version", "help_guard", "help", "native"])
async def test_semantic_probe_fences_retargeted_entrypoint(
    lifecycle, monkeypatch, tmp_path, retarget_at
):
    if retarget_at == "native" and os.name != "nt":
        pytest.skip("native Windows image pin")
    rig = lifecycle
    await rig.enable()
    original = rig.locator.managed_executable
    replacement = tmp_path / "replacement" / "agy.exe"
    replacement.parent.mkdir()
    replacement.write_bytes(b"second valid candidate")
    replacement.chmod(0o700)
    link = tmp_path / "current"
    entrypoint = link / "agy.exe"

    def point_to(path):
        if os.name == "nt":
            import _winapi

            if link.exists():
                link.rmdir()
            _winapi.CreateJunction(str(path.parent), str(link))
        else:
            link.unlink(missing_ok=True)
            link.symlink_to(path.parent, target_is_directory=True)

    point_to(original)
    run = rig.locator.runner
    native_creates = []

    async def record_create(*args, **kwargs):
        native_creates.append(args)
        raise OSError("fixture stopped native creation")

    async def probe(argv, **kwargs):
        assert argv[0] == str(original)
        if argv[1:] == ("acp", "--help") and retarget_at == "native":
            from antigravity_proxy.agy.commands import run_process

            point_to(replacement)
            return await run_process(argv, **kwargs)
        result = await run(argv, **kwargs)
        if (argv[1:] == ("--version",) and retarget_at == "version") or (
            argv[1:] == ("acp", "--help") and retarget_at == "help"
        ):
            point_to(replacement)
        return result

    guard = rig.provider._guard()
    install = guard.install

    async def guard_install(path):
        await install(path)
        if retarget_at == "help_guard" and rig.calls:
            point_to(replacement)

    monkeypatch.setattr(guard, "install", guard_install)
    monkeypatch.setattr(rig.locator, "runner", probe)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", record_create)
    proofs, saves = _record_publication(rig, monkeypatch)
    async with rig.provider.acquire("detect") as sibling:
        with pytest.raises(DomainError) as caught:
            await rig.locator.discover(entrypoint)
        assert caught.value.code == "proxy_helper_invalid"
        assert sibling.loss_code == "proxy_helper_invalid"
        with pytest.raises(DomainError, match="proxy_helper_invalid"):
            await rig.agy.install()
    probes = [("--version",), ("acp", "--help")]
    assert [kind for kind, _ in rig.calls] == (
        probes if retarget_at == "help" else probes[:1]
    )
    assert not native_creates and not proofs and not saves
    assert entrypoint.resolve(strict=True) == replacement
    await rig.phase("suspended")
    assert rig.registry.verified_executable() is None
