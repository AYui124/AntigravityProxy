"""Read-only bind-mounted test driver inside the one real Docker ASGI lifespan."""

import asyncio
import json
import os
import re
import socket
from contextlib import aclosing, asynccontextmanager, suppress
from ipaddress import ip_address
from pathlib import Path
from uuid import uuid4

import psutil
from sqlalchemy import select

from antigravity_proxy.acp.events import (
    TaskCompleted,
    TaskError,
    ToolResult,
    ToolStarted,
)
from antigravity_proxy.db.models import ApiKey, Task
from antigravity_proxy.managed_proxy.platforms.linux import LinuxKernel
from antigravity_proxy.managed_proxy.probes import lookup_managed_dns, probe_https
from antigravity_proxy.managed_proxy.types import ManagedProxyConfig, ProxyError
from antigravity_proxy.scheduler.models import SchedulerError, TaskSpec
from antigravity_proxy.services.api_keys import ApiKeyPrincipal
from antigravity_proxy.services.workspaces import WorkspaceService
from deploy.docker.asgi import create_app as docker_app

CONTROL = Path("/gate")
ROUTE_LOSS_TARGETS = {
    "route-loss-v4": ip_address("192.0.2.129"),
    "route-loss-v6": ip_address("2001:db8:2022::1"),
}


def record(name, value=""):
    temporary = CONTROL / (name + ".tmp")
    temporary.write_text(value)
    temporary.replace(CONTROL / name)


async def wait_for(name):
    async with asyncio.timeout(240):
        while not (CONTROL / name).exists():
            await asyncio.sleep(0.05)


async def fresh_health(state):
    health = await state.agy_monitor.probe()
    ready = await state.agy_monitor.runtime_readiness()
    assert health.login == "authenticated" and health.usage.state == "available"
    assert ready.runtime_ready and all(
        (ready.helper, ready.dns, ready.route, ready.https)
    )
    assert health.version and re.fullmatch(r"\d+\.\d+\.\d+(?:[-+].*)?", health.version)
    record("agy-version", re.match(r"\d+\.\d+\.\d+", health.version)[0])


async def task_spec(state, text):
    async with state.session_factory() as db:
        key_id = (
            await db.scalars(
                select(ApiKey.id).where(
                    ApiKey.name == "tun-gate",
                    ApiKey.enabled.is_(True),
                    ApiKey.deleted_at.is_(None),
                )
            )
        ).one()
    workspace = await WorkspaceService(state.session_factory).resolve(
        ApiKeyPrincipal(key_id, "tun-gate"), "tun-gate"
    )
    assert workspace.path.is_relative_to("/workspaces")
    return TaskSpec(str(uuid4()), key_id, workspace, "responses", text)


async def fetch(state):
    spec = await task_spec(
        state,
        "Use the built-in web fetch tool to read https://example.com/ and "
        "return its title. Do not use a shell or modify files.",
    )
    task = await state.scheduler.submit(spec)
    fetches = set()
    completed_fetch = False
    async with asyncio.timeout(150):
        async for event in task.events():
            if isinstance(event, ToolStarted) and event.update.kind == "fetch":
                fetches.add(event.update.tool_call_id)
            if isinstance(event, ToolResult) and event.update.tool_call_id in fetches:
                completed_fetch |= event.update.status == "completed"
        result = await task.wait()
    assert (
        completed_fetch
        and isinstance(result, TaskCompleted)
        and result.stop_reason == "end_turn"
    )


async def failed_rows(state, ids):
    async with state.session_factory() as db:
        rows = (await db.scalars(select(Task).where(Task.id.in_(ids)))).all()
        assert len(rows) == 2
        assert all(
            row.status == "failed" and row.error.startswith("proxy_") for row in rows
        )
        assert sum(row.started_at is None for row in rows) == 1


def capabilities(pid):
    status = Path(f"/proc/{pid}/status").read_text()
    return dict(line.split(":", 1) for line in status.splitlines() if ":" in line)


async def measured_probes(platform, resolver, upstream, timeout):
    record("resolver", str(resolver))
    await wait_for("armed")
    async with asyncio.timeout(timeout):
        await platform.route_probe(resolver, 53)
        answers = await lookup_managed_dns("www.google.com", resolver)
        target = next(ip for ip in answers if ip != upstream)
    record("google-target", str(target))
    await wait_for("https-armed")
    async with asyncio.timeout(timeout):
        await platform.route_probe(target, 443)
        await probe_https(
            "https://www.google.com/generate_204",
            target=target,
            proxy=None,
            timeout=timeout,
        )
    record("probed")


@asynccontextmanager
async def active_fetch(handle):
    # Closing a live scheduler event stream disconnects the task. Hold the
    # selected stream until the caller finishes its outage/termination checks.
    async with aclosing(handle.events()) as events:
        async with asyncio.timeout(120):
            async for event in events:
                if isinstance(event, ToolStarted) and event.update.kind == "fetch":
                    break
            else:
                raise AssertionError("Selected turn ended before its fetch started")
        yield


def namespace_processes(proc=Path("/proc")):
    identities = set()
    for entry in proc.iterdir():
        if entry.name.isdecimal():
            try:
                status = (entry / "stat").read_bytes()
            except (FileNotFoundError, ProcessLookupError):
                continue
            # starttime (field 22) and PID survive rename and reparenting. The
            # command (field 2) may itself contain spaces and closing parentheses.
            ticks = int(status.rsplit(b")", 1)[1].split()[19])
            identities.add((int(entry.name), ticks))
    return identities


async def verify_reaped(before, proc=Path("/proc"), timeout=2):
    # Docker's short health execs can overlap a scan. Fail closed if we cannot
    # observe a namespace containing only the pre-application identities.
    deadline = asyncio.get_running_loop().time() + timeout
    while namespace_processes(proc) - before:
        if asyncio.get_running_loop().time() >= deadline:
            raise AssertionError(
                "Post-start processes remain in the Proxy PID namespace"
            )
        await asyncio.sleep(0.05)


@asynccontextmanager
async def route_loss_window(target, manager):
    if target is None:
        yield None
        return

    release, sending = asyncio.Event(), asyncio.Event()

    class DrainBarrier:
        async def proxy_lost(self, code, generation):
            await release.wait()

    unregister = manager.register(DrainBarrier())

    async def send_tcp(address, port):
        with suppress(OSError, TimeoutError):
            async with asyncio.timeout(0.25):
                _, writer = await asyncio.open_connection(str(address), port)
                writer.close()
                await writer.wait_closed()

    async def send_probes():
        family = socket.AF_INET if target.version == 4 else socket.AF_INET6
        with socket.socket(family, socket.SOCK_DGRAM) as udp:
            while True:
                with suppress(OSError):
                    # A syntactically valid A query for the reserved .invalid name.
                    udp.sendto(
                        bytes.fromhex(
                            "00010100000100000000000007696e76616c69640000010001"
                        ),
                        (str(target), 53),
                    )
                sending.set()
                await asyncio.gather(send_tcp(target, 443), send_tcp(target, 53))
                await asyncio.sleep(0.02)

    attempts = asyncio.create_task(send_probes())

    async def finish():
        attempts.cancel()
        await asyncio.gather(attempts, return_exceptions=True)
        release.set()

    try:
        await sending.wait()
        yield finish
    finally:
        await finish()
        unregister()


async def exercise(state, before):
    inputs = json.loads((CONTROL / "inputs").read_text())
    address, port = ip_address(inputs["address"]), inputs["port"]
    manager = state.managed_proxy
    kernel = LinuxKernel()
    mask = 1 << 12
    caps = capabilities(os.getpid())
    assert set(caps["Uid"].split()) == {"1000"}
    assert all(
        int(caps[k], 16) & mask == 0 for k in ("CapEff", "CapInh", "CapAmb", "CapPrm")
    )
    if inputs["phase"] == "default":
        ready = await state.agy_monitor.runtime_readiness()
        assert ready.phase == "disabled" and ready.network_ready
        assert await asyncio.to_thread(kernel.tunnel) is None
        baseline = await asyncio.to_thread(kernel.fingerprint)
        snapshot = await manager.apply(
            ManagedProxyConfig(
                enabled=True, upstream_host=str(address), upstream_port=port
            ),
            None,
            False,
        )
        assert snapshot.error_code == "proxy_privilege_required"
        assert (await state.agy_monitor.runtime_readiness()).network_ready is False
        assert await asyncio.to_thread(kernel.tunnel) is None
        assert await asyncio.to_thread(kernel.fingerprint) == baseline
        record("default-ok")
        return

    config = await manager.desired_config()
    assert config.enabled and config.password_configured
    assert config.upstream_host == str(address) and config.upstream_port == port
    assert config.probe_url == "https://www.google.com/generate_204"
    assert config.probe_interval_seconds == 10 and config.probe_timeout_seconds <= 5
    snapshot = await manager.status()
    assert snapshot.phase == "ready" and snapshot.helper_version == "1.14.8"
    record("helper-version", snapshot.helper_version)
    tunnel = await asyncio.to_thread(kernel.tunnel)
    direct = await asyncio.to_thread(
        kernel.route, address, protocol=socket.IPPROTO_TCP, port=port
    )
    assert tunnel and direct not in (None, tunnel)
    helpers = [p for p in psutil.Process().children() if p.name() == "sing-box"]
    assert len(helpers) == 1 and int(capabilities(helpers[0].pid)["CapEff"], 16) == mask
    if inputs["phase"] in ("recreate", "restart"):
        await fresh_health(state)
        await failed_rows(state, json.loads((CONTROL / "failed-tasks").read_text()))
        record("recreated" if inputs["phase"] == "recreate" else "restarted")
        return

    interface = socket.if_indextoname(tunnel)
    record("interface", interface)
    await measured_probes(
        manager.platform, kernel.nameservers()[0], address, config.probe_timeout_seconds
    )
    await fresh_health(state)
    record("health-ok")
    await fetch(state)
    record("fetch-ok")
    # A long real prompt keeps an ACP turn active while one further task queues.
    spec = await task_spec(
        state,
        "Use the web fetch tool to read the following pages "
        "in sequence: https://example.com/ and https://www.iana.org/domains/example. "
        "Report a detailed comparison. Do not modify files.",
    )
    running = await state.scheduler.submit(spec)
    queued = await state.scheduler.submit(
        await task_spec(state, "Reply with the word ready.")
    )
    fault = inputs["fault"]
    lost = ROUTE_LOSS_TARGETS.get(fault)
    if lost is not None:
        assert address not in ROUTE_LOSS_TARGETS.values()
        for target in ROUTE_LOSS_TARGETS.values():
            assert await asyncio.to_thread(kernel.route, target) == tunnel
    async with (
        active_fetch(running),
        route_loss_window(lost, manager) as finish_attempts,
    ):
        assert (
            running.id in state.scheduler.snapshot().running
            and queued.id in state.scheduler.snapshot().queued
        )
        record("running-queued")
        if fault != "upstream":
            async with asyncio.timeout(10):
                await wait_for("induce-" + fault)
                if fault == "helper-exit":
                    helpers[0].kill()
                    while interface in {name for _, name in socket.if_nameindex()}:
                        await asyncio.sleep(0.05)
                else:
                    assert lost is not None
                    for target in ROUTE_LOSS_TARGETS.values():
                        for protocol, port in (
                            (socket.IPPROTO_TCP, 443),
                            (socket.IPPROTO_TCP, 53),
                            (socket.IPPROTO_UDP, 53),
                        ):
                            route = await asyncio.to_thread(
                                kernel.route, target, protocol=protocol, port=port
                            )
                            if target == lost:
                                assert route not in (
                                    None,
                                    tunnel,
                                    socket.if_nametoindex("lo"),
                                )
                            else:
                                assert route == tunnel
                    assert helpers[0].is_running() and helpers[0].status() != "zombie"
                    try:
                        async with manager.acquire("models"):
                            raise AssertionError("Route loss admitted new work")
                    except ProxyError:
                        pass
            record("fault-observed")
            if finish_attempts is not None:
                await wait_for("route-loss-release")
                await finish_attempts()
        async with asyncio.timeout(30):
            terminal_phases = (
                {"suspended"} if fault == "upstream" else {"suspended", "error"}
            )
            while (await manager.status()).phase not in terminal_phases:
                await asyncio.sleep(0.05)
            for handle in (running, queued):
                event = await handle.wait()
                assert isinstance(event, TaskError) and event.code.startswith("proxy_")
    await verify_reaped(before)
    assert state.agy_manager.locator.provider.registry.descendants_reaped()
    ids = [running.id, queued.id]
    await failed_rows(state, ids)
    record("failed-tasks", json.dumps(ids))
    try:
        await state.scheduler.submit(
            await task_spec(state, "Reply with the word ready.")
        )
    except SchedulerError as exc:
        assert exc.code.startswith("proxy_")
    else:
        raise AssertionError("Outage admitted a new task")
    record("suspended")
    if fault != "upstream":
        return
    await wait_for("reconnected")
    if (await manager.status()).phase == "suspended":
        await manager.retry()
    assert (await manager.status()).phase == "ready"
    await fresh_health(state)
    record("recovery-health-ok")
    await fetch(state)
    await failed_rows(state, ids)
    record("recovered")


def create_app():
    if not __debug__:
        raise RuntimeError("The native gate requires assertions.")
    app = docker_app()
    lifespan = app.router.lifespan_context

    async def run(before):
        try:
            await exercise(app.state, before)
        except Exception:
            # No child output, model text, URLs or exceptions in evidence.
            record("failed")

    @asynccontextmanager
    async def instrument(application):
        phase = json.loads((CONTROL / "inputs").read_text())["phase"]
        assert await asyncio.to_thread(LinuxKernel().tunnel) is None
        record("prestart-" + phase)
        await wait_for("baseline-" + phase)
        before = namespace_processes() if phase == "managed" else set()
        async with lifespan(application):
            gate = asyncio.create_task(run(before))
            try:
                yield
            finally:
                gate.cancel()
                with suppress(asyncio.CancelledError):
                    await gate

    app.router.lifespan_context = instrument
    return app
