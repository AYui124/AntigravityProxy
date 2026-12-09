import asyncio
import os
import sys
from contextlib import asynccontextmanager, suppress
from pathlib import Path

import psutil
import pytest

pytestmark = pytest.mark.asyncio

URL = "https://accounts.google.com/o/oauth2/v2/auth?state=private-example"
CODE = "4/test-only-private-example"


def setup_manager(runtime):
    locator, manager = runtime.manager("win32" if os.name == "nt" else "linux")
    runtime.binary(locator.managed_executable)
    return manager


def child(script, calls):
    from antigravity_proxy.agy.login_process import open_terminal

    @asynccontextmanager
    async def open_fake(argv, *, env, cwd):
        calls.append(argv)
        assert argv[1:] == ("acp", "--login") and Path(argv[0]).is_absolute()
        assert env["HOME"] == str(cwd) and "GOOGLE_ACCESS_TOKEN" not in env
        async with open_terminal(
            (sys.executable, "-I", "-u", "-c", script), env=env, cwd=cwd
        ) as terminal:
            yield terminal

    return open_fake


def check_secrets(root, *observations):
    for secret in (URL, CODE, "unlabeled-private-noise"):
        assert all(secret not in str(item) for item in observations)
        assert all(
            secret.encode() not in file.read_bytes()
            for file in root.glob("proxy/*.sqlite3*")
        )


async def test_interactive_typed_events_and_single_submission(runtime, caplog, capsys):
    from antigravity_proxy.agy.login import AgyLoginSession, LoginSlot

    calls = []
    script = f"""
import sys, time
print("unlabeled-private-noise", file=sys.stderr)
print("http://accounts.google.com/o/oauth2/v2/auth?bad=1")
print("https://accounts.google.com.evil.example/o/oauth2/v2/auth")
print("https://accounts.google.com@evil.example/o/oauth2/v2/auth")
print("https://accounts.google.com/elsewhere")
print("Open this URL: <\\033[32m{URL}\\033[0m>", file=sys.stderr)
print("Enter authorization code: ", end="", flush=True)
code = input()
print("unlabeled-private-noise", code)
sys.exit(0 if code == {CODE!r} else 2)
"""
    slot = LoginSlot(setup_manager(runtime), opener=child(script, calls))
    first, other = AgyLoginSession(slot), AgyLoginSession(slot)
    async with asyncio.timeout(8):
        assert await first.start()
        try:
            assert not await other.start()
            assert not await first.submit_code(CODE)
            events = first.events()
            url = await anext(events)
            assert (url.type, url.value) == ("url", URL)
            assert URL not in repr(url)
            prompt = await anext(events)
            assert (prompt.type, prompt.value) == ("prompt", "authorization_code")
            for bad in ("", "a\nb", "a\rb", "a\tb", "a\x00b", "a\u2028b", "a" * 1025):
                assert not await first.submit_code(bad)
            assert await first.submit_code(CODE)
            assert not await first.submit_code(CODE)
            assert [(e.type, e.value) async for e in events] == [
                ("status", "completed")
            ]
            assert not await first.submit_code(CODE)
        finally:
            await first.cancel()
    assert len(calls) == 1
    check_secrets(runtime.root, caplog.text, capsys.readouterr(), first, slot)


@pytest.mark.parametrize("action", ["cancel", "shutdown", "timeout", "leader_exit"])
async def test_all_exits_reap_descendant_and_release_slot(runtime, action):
    from antigravity_proxy.agy.login import AgyLoginSession, LoginSlot

    marker = runtime.root / "child.pid"
    script = f"""
import sys, subprocess, time
from pathlib import Path
child = subprocess.Popen([sys.executable, '-I', '-c', 'import time; time.sleep(30)'])
Path({str(marker)!r}).write_text(str(child.pid))
print("Enter authorization code:", flush=True)
{"pass" if action == "leader_exit" else "time.sleep(30)"}
"""
    slot = LoginSlot(
        setup_manager(runtime),
        opener=child(script, []),
        timeout=1.5 if action == "timeout" else 15,
    )
    first = AgyLoginSession(slot)
    async with asyncio.timeout(8):
        assert await first.start()
        events = first.events()
        try:
            assert (await anext(events)).type == "prompt"
            child_pid = int(marker.read_text())
            if action == "cancel":
                await first.cancel()
            if action == "shutdown":
                await slot.shutdown()
            status = await anext(events)
            assert status.value == {
                "timeout": "timed_out",
                "leader_exit": "completed",
            }.get(action, "cancelled")
            with suppress(psutil.NoSuchProcess):
                assert psutil.Process(child_pid).status() == psutil.STATUS_ZOMBIE
            second = AgyLoginSession(slot)
            if action != "shutdown":
                assert await second.start()
                await second.cancel()
            else:
                assert not await second.start()
        finally:
            await first.cancel()


async def test_noisy_terminal_bounded_without_event_consumer(runtime):
    from antigravity_proxy.agy.login import AgyLoginSession, LoginSlot

    script = "import sys; sys.stdout.write('x'*100_000); sys.stdout.flush()"
    slot = LoginSlot(setup_manager(runtime), opener=child(script, []))
    session = AgyLoginSession(slot)
    async with asyncio.timeout(5):
        assert await session.start()
        assert [(e.type, e.value) async for e in session.events()] == [
            ("status", "output_limit")
        ]


async def test_unrecognized_process_failure_has_fixed_diagnostics(runtime):
    from antigravity_proxy.agy.login import AgyLoginSession, LoginSlot

    @asynccontextmanager
    async def broken(*args, **kwargs):
        raise RuntimeError(CODE)
        yield

    slot = LoginSlot(setup_manager(runtime), opener=broken)
    session = AgyLoginSession(slot)
    assert await session.start()
    assert [(e.type, e.value) async for e in session.events()] == [("status", "failed")]
    # A finished asyncio.Task includes any unhandled exception in its repr.
    assert CODE not in repr(session._task)


async def test_dedicated_keyring_bus_only(runtime):
    from antigravity_proxy.agy.locator import AgyLocator

    locator, _ = runtime.manager()
    expected = "unix:path=" + (runtime.paths.cli_home / ".run" / "bus").as_posix()
    for address in (expected, "unix:path=/run/user/1000/bus", "tcp:host=example.test"):
        instance = AgyLocator(
            runtime.paths,
            locator.repository,
            platform="linux",
            environ={"DBUS_SESSION_BUS_ADDRESS": address},
        )
        assert instance.environment().get("DBUS_SESSION_BUS_ADDRESS") == (
            expected if address == expected else None
        )


async def test_loss_during_native_login_reaps_real_grandchild(runtime):
    from managed_proxy.fakes import Rig

    from antigravity_proxy.agy.environment import AgyEnvironmentProvider
    from antigravity_proxy.agy.login import AgyLoginSession, LoginSlot

    manager = setup_manager(runtime)
    rig = Rig(runtime.sessions, runtime.root)
    provider = AgyEnvironmentProvider(rig.manager)
    manager.locator.provider = provider
    rig.manager.register(provider.registry)
    marker = runtime.root / "identity"
    script = f"""
import sys, subprocess, time
from pathlib import Path
p=subprocess.Popen([sys.executable, '-I', '-c', 'import time; time.sleep(30)'])
Path({str(marker)!r}).write_text(str(p.pid))
print('Enter code:', flush=True)
time.sleep(30)
"""
    session = AgyLoginSession(LoginSlot(manager, opener=child(script, [])))
    await rig.manager.start()
    try:
        async with asyncio.timeout(8):
            assert await session.start()
            events = session.events()
            assert (await anext(events)).type == "prompt"
            proc = psutil.Process(int(marker.read_text()))
            await rig.manager.close()
            assert (await anext(events)).value == "proxy_lost"
            assert not proc.is_running() or proc.status() == psutil.STATUS_ZOMBIE
            assert provider.registry.descendants_reaped()
    finally:
        await session.cancel()
        await rig.manager.close()
