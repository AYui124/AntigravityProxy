import asyncio
import shutil
import sqlite3
from collections import defaultdict
from contextlib import aclosing, closing

import pytest
import pytest_asyncio
from acp.schema import PromptResponse
from sqlalchemy import text
from sqlalchemy.exc import TimeoutError as PoolTimeout

from antigravity_proxy.acp.events import (
    TaskCancelled,
    TaskCompleted,
    TaskError,
    TaskStarted,
    UsageEvent,
    WaitingForInput,
)
from antigravity_proxy.acp.session import AcpSession
from antigravity_proxy.db.models import ApiKey, Request, Task, TokenUsage, Workspace
from antigravity_proxy.db.session import create_engine, run_migrations, session_factory
from antigravity_proxy.paths import AppPaths
from antigravity_proxy.scheduler.models import SchedulerError, TaskSpec
from antigravity_proxy.scheduler.repository import TaskRepository
from antigravity_proxy.scheduler.service import Scheduler
from antigravity_proxy.services.workspaces import ResolvedWorkspace
from antigravity_proxy.settings import Settings

pytestmark = pytest.mark.asyncio


class Clock:
    def __init__(self):
        self.now = 0
        self.sleepers = {}

    def time(self):
        return self.now

    async def sleep_until(self, deadline):
        if deadline > self.now:
            sleeper = asyncio.get_running_loop().create_future()
            self.sleepers[sleeper] = deadline
            try:
                await sleeper
            finally:
                del self.sleepers[sleeper]

    def advance(self, seconds):
        self.now += seconds
        for sleeper, deadline in self.sleepers.items():
            if deadline <= self.now and not sleeper.done():
                sleeper.set_result(None)


class Agent:
    def __init__(self):
        self.turns = defaultdict(asyncio.Queue)
        self.prompted = asyncio.Queue()
        self.opening = asyncio.Event()
        self.ready = asyncio.Event()
        self.ready.set()
        self.cancel_ready = asyncio.Event()
        self.cancel_ready.set()
        self.cancelling = asyncio.Event()

    async def create_session(self, cwd, model=None, effort=None):
        self.opening.set()
        await self.ready.wait()

        agent = self

        class Session:
            async def prompt(self, content, *, before_send=None):
                if before_send is not None:
                    async with before_send() as decide:
                        denial = decide()
                    if denial is not None:
                        yield denial
                        return
                self.events = agent.turns[content]
                agent.prompted.put_nowait((content, cwd.id, model, effort))
                yield TaskStarted("session-" + content)
                yield UsageEvent(used=7, size=1000)
                while True:
                    event = await self.events.get()
                    yield event
                    if not isinstance(event, UsageEvent):
                        return

            async def cancel(self):
                agent.cancelling.set()
                await agent.cancel_ready.wait()
                self.events.put_nowait(TaskCancelled())

            async def retire(self):
                pass

        return Session()


@pytest.fixture(scope="session")
def migrated_database(tmp_path_factory):
    settings = Settings(data_dir=tmp_path_factory.mktemp("scheduler-schema"))
    run_migrations(settings.database_url)
    path = AppPaths.from_settings(settings).database
    with closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE finishes (id TEXT)")
        db.execute(
            "CREATE TRIGGER audit AFTER UPDATE OF completed_at ON requests "
            "WHEN NEW.completed_at IS NOT NULL BEGIN "
            "INSERT INTO finishes VALUES (NEW.id); END"
        )
    return path


@pytest_asyncio.fixture
async def runtime(tmp_path, migrated_database):
    settings = Settings(data_dir=tmp_path)
    shutil.copyfile(migrated_database, AppPaths.from_settings(settings).database)
    engine = create_engine(settings)
    factory = session_factory(engine)
    async with factory.begin() as db:
        db.add_all(
            [ApiKey(id=key, name=key, prefix=key, key_hash=key) for key in ("a", "b")]
        )
        db.add(Workspace(id="workspace", name="work", path=str(tmp_path)))
    workspace = ResolvedWorkspace("workspace", "work", tmp_path, tmp_path)
    agent, clock = Agent(), Clock()
    repository = TaskRepository(factory)
    schedulers = []

    def scheduler(**options):
        result = Scheduler(agent, repository, clock=clock, **options)
        schedulers.append(result)
        return result

    def spec(name, key="a", **options):
        return TaskSpec(
            request_id=name,
            api_key_id=key,
            workspace=workspace,
            protocol="responses",
            model="actual",
            effort="high",
            content=name,
            **options,
        )

    try:
        yield scheduler, spec, agent, clock, factory, repository
    finally:
        for instance in schedulers:
            await asyncio.wait_for(
                asyncio.shield(asyncio.create_task(instance.close())), 3
            )
        await engine.dispose()


async def test_failed_retirement_clears_session_and_preserves_terminal_outcome(
    runtime, monkeypatch
):
    make, spec, agent, _, _, _ = runtime
    scheduler = make()
    handle = await scheduler.submit(spec("work"))
    await agent.prompted.get()

    async def fail():
        raise RuntimeError("private-child-output")

    monkeypatch.setattr(handle._session, "retire", fail)
    agent.turns["work"].put_nowait(TaskCompleted("end_turn"))
    assert await handle.wait() == TaskCompleted("end_turn")
    assert handle._session is None
    await asyncio.wait_for(scheduler.close(), 3)


async def test_three_slots_and_next_key_runs_after_a_flood(runtime):
    make, spec, agent, _, _, _ = runtime
    scheduler = make()
    active = [await scheduler.submit(spec(name)) for name in ("1", "2", "3")]
    assert {(await agent.prompted.get())[0] for _ in active} == {"1", "2", "3"}
    fourth = await scheduler.submit(spec("4"))
    other = await scheduler.submit(spec("5", "b"))
    assert set(scheduler.snapshot().running) == {h.id for h in active}
    assert set(scheduler.snapshot().queued) == {fourth.id, other.id}
    agent.turns["1"].put_nowait(TaskCompleted("end_turn"))
    assert await agent.prompted.get() == ("5", "workspace", "actual", "high")
    agent.turns["5"].put_nowait(TaskCompleted("end_turn"))
    assert (await agent.prompted.get())[0] == "4"


async def test_queue_expires_at_ten_minutes_without_free_slot(runtime):
    make, spec, agent, clock, factory, _ = runtime
    scheduler = make(concurrency=1)
    await scheduler.submit(spec("busy"))
    await agent.prompted.get()
    waiting = await scheduler.submit(spec("waiting"))
    clock.advance(599.999)
    assert scheduler.snapshot().queued == (waiting.id,)
    clock.advance(0.001)
    assert [e async for e in waiting.events()] == [TaskError("queue_timeout")]
    assert not scheduler.snapshot().queued and agent.prompted.empty()
    async with factory() as db:
        row = await db.get(Task, waiting.id)
        assert (row.status, row.started_at, row.error) == (
            "failed",
            None,
            "queue_timeout",
        )


async def test_queue_bound_and_queued_disconnect_release_capacity(runtime):
    make, spec, agent, _, _, _ = runtime
    scheduler = make(concurrency=1, queue_limit=1)
    await scheduler.submit(spec("busy"))
    await agent.prompted.get()
    waiting = await scheduler.submit(spec("waiting"))
    with pytest.raises(SchedulerError, match="queue_full"):
        await scheduler.submit(spec("overflow"))
    await waiting.disconnect()
    assert [e async for e in waiting.events()] == [TaskCancelled()]
    replacement = await scheduler.submit(spec("replacement"))
    agent.turns["busy"].put_nowait(TaskCompleted("end_turn"))
    assert (await agent.prompted.get())[0] == "replacement"
    assert replacement.id in scheduler.snapshot().running


@pytest.mark.parametrize("background", [True, False])
async def test_stream_close_applies_disconnect_policy_and_records_usage(
    runtime, background
):
    make, spec, agent, _, factory, _ = runtime
    scheduler = make()
    handle = await scheduler.submit(spec("turn", background=background))
    async with aclosing(handle.events()) as events:
        assert isinstance(await anext(events), TaskStarted)
        assert isinstance(await anext(events), UsageEvent)
    if background:
        assert handle.id in scheduler.snapshot().running
        agent.turns["turn"].put_nowait(TaskCompleted("end_turn"))
    await handle.wait()
    async with factory() as db:
        task = await db.get(Task, handle.id)
        request = await db.get(Request, "turn")
        assert task.background == background
        assert (
            request.status
            == task.status
            == ("completed" if background else "cancelled")
        )
        assert request.error == (None if background else "client_disconnected")
        usage = await db.get(TokenUsage, "turn")
        assert usage.upstream_usage["used"] == 7


async def test_background_disconnect_while_queued_survives(runtime):
    make, spec, agent, _, _, _ = runtime
    scheduler = make(concurrency=1)
    await scheduler.submit(spec("busy"))
    await agent.prompted.get()
    handle = await scheduler.submit(spec("background", background=True))
    await handle.disconnect()
    agent.turns["busy"].put_nowait(TaskCompleted("end_turn"))
    assert (await agent.prompted.get())[0] == "background"
    agent.turns["background"].put_nowait(WaitingForInput("which file?"))
    assert await handle.wait() == WaitingForInput("which file?")


async def test_suspend_during_session_setup_blocks_prompt_and_drains_queue(runtime):
    make, spec, agent, _, _, _ = runtime
    scheduler = make(concurrency=1)
    agent.ready.clear()
    starting = await scheduler.submit(spec("starting"))
    await agent.opening.wait()
    queued = await scheduler.submit(spec("queued"))
    await scheduler.set_suspended("insufficient_quota")
    assert scheduler.snapshot().suspended_reason == "insufficient_quota"
    with pytest.raises(SchedulerError, match="insufficient_quota"):
        await scheduler.submit(spec("rejected"))
    await scheduler.set_suspended(None)
    agent.ready.set()
    assert (
        await starting.wait() == await queued.wait() == TaskError("insufficient_quota")
    )
    await scheduler.submit(spec("fresh"))
    assert (await agent.prompted.get())[0] == "fresh"


async def test_suspension_preserves_started_prompt(runtime):
    make, spec, agent, _, _, _ = runtime
    scheduler = make()
    handle = await scheduler.submit(spec("active"))
    await agent.prompted.get()
    await scheduler.set_suspended("insufficient_quota")
    agent.turns["active"].put_nowait(TaskCompleted("end_turn"))
    assert await handle.wait() == TaskCompleted("end_turn")


async def test_suspension_gates_wire_while_an_admission_commit_holds_lock(
    runtime, monkeypatch
):
    make, spec, agent, _, _, repository = runtime
    scheduler = make()
    agent.ready.clear()
    first = await scheduler.submit(spec("preparing"))
    await agent.opening.wait()
    entered, commit = asyncio.Event(), asyncio.Event()
    enqueue = repository.enqueue

    async def delayed(*args):
        entered.set()
        await commit.wait()
        return await enqueue(*args)

    monkeypatch.setattr(repository, "enqueue", delayed)
    other = asyncio.create_task(scheduler.submit(spec("committing")))
    await entered.wait()
    gate = asyncio.create_task(
        scheduler.set_suspended("insufficient_quota", owner="account")
    )
    await asyncio.sleep(0)
    agent.ready.set()
    try:
        await asyncio.sleep(0)
        assert agent.prompted.empty()
    finally:
        commit.set()
        agent.turns["preparing"].put_nowait(TaskCompleted("end_turn"))
        await gate
    assert (
        await first.wait()
        == await (await other).wait()
        == TaskError("insufficient_quota")
    )


async def test_cancel_completion_race_has_one_event_and_one_durable_finish(runtime):
    make, spec, agent, _, factory, _ = runtime
    scheduler = make()
    handle = await scheduler.submit(spec("racing"))
    await agent.prompted.get()
    cancellation = asyncio.create_task(handle.cancel("admin_cancelled"))
    agent.turns["racing"].put_nowait(TaskCompleted("end_turn"))
    await cancellation
    events = [event async for event in handle.events()]
    assert [e.kind for e in events if e.kind in {"completed", "cancelled"}] in (
        ["completed"],
        ["cancelled"],
    )
    await handle.cancel("late_cancel")
    async with factory() as db:
        task = await db.get(Task, handle.id)
        request = await db.get(Request, "racing")
        assert task.status == request.status == events[-1].kind
        assert task.error == (None if task.status == "completed" else "admin_cancelled")
        assert task.completed_at == request.completed_at
        assert (await db.scalars(text("SELECT id FROM finishes"))).all() == ["racing"]


async def test_independent_database_writers_have_one_terminal_winner(runtime):
    _, spec, _, _, factory, repository = runtime

    await repository.enqueue("t", spec("r"))
    outcomes = await asyncio.gather(
        repository.finish("t", TaskCompleted("max_tokens")),
        TaskRepository(factory).finish("t", TaskCancelled(), "disconnect"),
    )
    assert outcomes[0] == outcomes[1]
    assert outcomes[0] in (TaskCompleted("max_tokens"), TaskCancelled())
    async with factory() as db:
        row = await db.get(Request, "r")
        assert row.status == outcomes[0].kind
        assert (await db.scalars(text("SELECT id FROM finishes"))).all() == ["r"]


async def test_handle_delivers_existing_durable_winner_and_releases_slot(runtime):
    make, spec, agent, _, factory, repository = runtime
    scheduler = make(concurrency=1)
    handle = await scheduler.submit(spec("first"))
    await agent.prompted.get()
    await scheduler.submit(spec("second"))
    assert await repository.finish(handle.id, TaskError("proxy_lost")) == TaskError(
        "proxy_lost"
    )
    agent.turns["first"].put_nowait(TaskCompleted("end_turn"))
    async with asyncio.timeout(0.5):
        assert await handle.wait() == TaskError("proxy_lost")
        assert (await agent.prompted.get())[0] == "second"
    async with factory() as db:
        assert (await db.scalars(text("SELECT id FROM finishes"))).all() == ["first"]


async def test_close_cannot_dispatch_a_preparing_session_while_acp_cancel_drains(
    runtime,
):
    make, spec, agent, _, _, _ = runtime
    scheduler = make()
    await scheduler.submit(spec("active"))
    await agent.prompted.get()
    agent.ready.clear()
    agent.opening.clear()
    preparing = await scheduler.submit(spec("preparing"))
    await agent.opening.wait()
    agent.cancel_ready.clear()
    closing = asyncio.create_task(scheduler.close())
    await agent.cancelling.wait()
    agent.ready.set()
    try:
        await asyncio.sleep(0)
        assert agent.prompted.empty()
    finally:
        agent.cancel_ready.set()
        await closing
    assert await preparing.wait() == TaskError("proxy_stopping")


async def test_queued_disconnect_does_not_wait_for_an_unrelated_acp_cancel(runtime):
    make, spec, agent, _, _, _ = runtime
    scheduler = make(concurrency=1)
    active = await scheduler.submit(spec("active"))
    await agent.prompted.get()
    waiting = await scheduler.submit(spec("waiting"))
    agent.cancel_ready.clear()
    cancelling = asyncio.create_task(active.cancel("admin_cancelled"))
    await agent.cancelling.wait()
    disconnect = asyncio.create_task(waiting.disconnect())
    try:
        async with asyncio.timeout(1):
            await asyncio.shield(disconnect)
        assert not scheduler.snapshot().queued
    finally:
        agent.cancel_ready.set()
        await asyncio.gather(cancelling, disconnect)


async def test_dequeue_skips_a_task_already_finished_by_another_writer(runtime):
    make, spec, agent, _, _, repository = runtime
    scheduler = make(concurrency=1)
    await scheduler.submit(spec("busy"))
    await agent.prompted.get()
    queued = await scheduler.submit(spec("queued"))
    await scheduler.submit(spec("next"))
    await repository.finish(queued.id, TaskCancelled(), "admin_cancelled")
    agent.turns["busy"].put_nowait(TaskCompleted("end_turn"))
    async with asyncio.timeout(1):
        assert await queued.wait() == TaskCancelled()
        assert (await agent.prompted.get())[0] == "next"


@pytest.mark.parametrize("background", [False, True])
async def test_submitter_disconnect_during_admission_does_not_launch_ordinary_prompt(
    runtime, monkeypatch, background
):
    make, spec, agent, _, factory, repository = runtime
    scheduler = make()
    persisted, release = asyncio.Event(), asyncio.Event()
    enqueue = repository.enqueue

    async def enqueue_with_barrier(task_id, task_spec):
        await enqueue(task_id, task_spec)
        persisted.set()
        await release.wait()

    monkeypatch.setattr(repository, "enqueue", enqueue_with_barrier)
    submission = asyncio.create_task(
        scheduler.submit(spec("lost", background=background))
    )
    await persisted.wait()
    submission.cancel()
    await asyncio.sleep(0)
    submission.cancel()
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await submission
    if background:
        assert (await agent.prompted.get())[0] == "lost"
    else:
        assert agent.prompted.empty()
        async with factory() as db:
            request = await db.get(Request, "lost")
            assert (request.status, request.error) == (
                "cancelled",
                "client_disconnected",
            )


@pytest.mark.parametrize("outage", [False, True], ids=["quota", "outage"])
@pytest.mark.parametrize("already_sent", [False, True])
async def test_suspension_at_acp_send_boundary(
    runtime, monkeypatch, already_sent, outage
):
    make, spec, manager, _, _, _ = runtime
    scheduler = make()
    ready_to_send, allow_send = asyncio.Event(), asyncio.Event()
    sent, complete = asyncio.Event(), asyncio.Event()
    observed = []

    class Client:
        async def prompt(self, **params):
            async with session.hold_prompt() as admit:
                if not admit():
                    from antigravity_proxy.acp.client import PromptNotAdmitted

                    raise PromptNotAdmitted()
                observed.append(("prompt", scheduler.snapshot().suspended_reason))
                sent.set()
            await complete.wait()
            return PromptResponse(stopReason="end_turn")

        async def cancel(self, **params):
            observed.append(("cancel", scheduler.snapshot().suspended_reason))
            complete.set()

    class PausedSession(AcpSession):
        async def _send_prompt(self, *args):
            ready_to_send.set()
            await allow_send.wait()
            return await super()._send_prompt(*args)

    async def create(cwd, model, effort):
        nonlocal session
        session = PausedSession("real-session", cwd, Client())
        return session

    session = None

    monkeypatch.setattr(manager, "create_session", create)
    handle = await scheduler.submit(spec("turn"))
    async with asyncio.timeout(3):
        await ready_to_send.wait()
        if already_sent:
            allow_send.set()
            await sent.wait()
        reason = "proxy_lost" if outage else "insufficient_quota"
        suspension = asyncio.create_task(
            scheduler.fail_for_outage(reason, 0)
            if outage
            else scheduler.set_suspended(reason)
        )
        while scheduler.snapshot().suspended_reason is None:
            await asyncio.sleep(0)
        allow_send.set()
        if not outage or not already_sent:
            complete.set()
        await suspension
        outcome = await handle.wait()
    if already_sent and outage:
        assert observed == [("prompt", None), ("cancel", "proxy_lost")]
        assert outcome == TaskError("proxy_lost")
    elif already_sent:
        assert observed == [("prompt", None)]
        assert outcome == TaskCompleted("end_turn")
    else:
        assert observed == []
        assert outcome == TaskError(reason)


@pytest.mark.parametrize("transition", ["enqueue", "start", "finish"])
@pytest.mark.parametrize("committed", [False, True])
async def test_transient_write_failure_reconciles_without_replaying(
    runtime, monkeypatch, transition, committed
):
    make, spec, agent, _, factory, repository = runtime
    scheduler = make(concurrency=1)
    original = getattr(repository, transition)
    fail_once = True

    async def interrupted(*args):
        nonlocal fail_once
        if fail_once:
            fail_once = False
            if committed:
                await original(*args)
            raise sqlite3.OperationalError("database is locked")
        return await original(*args)

    monkeypatch.setattr(repository, transition, interrupted)
    async with asyncio.timeout(2):
        handle = await scheduler.submit(spec("interrupted"))
        assert (await agent.prompted.get())[0] == "interrupted"
        following = await scheduler.submit(spec("following"))
        agent.turns["interrupted"].put_nowait(TaskCompleted("max_tokens"))
        assert await handle.wait() == TaskCompleted("max_tokens")
        assert (await agent.prompted.get())[0] == "following"
        agent.turns["following"].put_nowait(TaskCompleted("end_turn"))
        assert await following.wait() == TaskCompleted("end_turn")
        await scheduler.close()
    assert agent.prompted.empty()
    async with factory() as db:
        assert (await db.scalars(text("SELECT id FROM finishes"))).all() == [
            "interrupted",
            "following",
        ]


@pytest.mark.parametrize("transition", ["start", "finish"])
async def test_unrecoverable_write_settles_and_releases_capacity(
    runtime, monkeypatch, transition
):
    make, spec, agent, _, factory, repository = runtime
    scheduler = make(concurrency=1)
    first = await scheduler.submit(spec("first"))
    await agent.prompted.get()
    failed = await scheduler.submit(spec("failed"))
    following = await scheduler.submit(spec("following"))
    original = getattr(repository, transition)

    async def unavailable(task_id, *args):
        if task_id == failed.id:
            raise sqlite3.OperationalError("disk unavailable")
        return await original(task_id, *args)

    monkeypatch.setattr(repository, transition, unavailable)
    async with asyncio.timeout(2):
        agent.turns["first"].put_nowait(TaskCompleted("end_turn"))
        await first.wait()
        if transition == "finish":
            assert (await agent.prompted.get())[0] == "failed"
            agent.turns["failed"].put_nowait(TaskCompleted("end_turn"))
        assert await failed.wait() == TaskError("task_persistence_failed")
        assert [e async for e in failed.events()][-1] == TaskError(
            "task_persistence_failed"
        )
        assert (await agent.prompted.get())[0] == "following"
        agent.turns["following"].put_nowait(TaskCompleted("end_turn"))
        await following.wait()
        await scheduler.close()
    await repository.interrupt_unfinished()
    async with factory() as db:
        failed_row = await db.get(Task, failed.id)
        assert failed_row.status == (
            "failed" if transition == "start" else "interrupted"
        )


async def test_unavailable_storage_rejects_admission_and_accepts_later_work(
    runtime, monkeypatch
):
    make, spec, agent, _, _, repository = runtime
    scheduler = make()

    async def exhausted_pool(*args):
        raise PoolTimeout("connections unavailable")

    with monkeypatch.context() as patch:
        patch.setattr(repository, "enqueue", exhausted_pool)
        patch.setattr(repository, "state", exhausted_pool)
        with pytest.raises(SchedulerError, match="task_persistence_failed"):
            await scheduler.submit(spec("rejected"))
    assert scheduler.snapshot().running == scheduler.snapshot().queued == ()
    await scheduler.submit(spec("later"))
    assert (await agent.prompted.get())[0] == "later"


@pytest.mark.parametrize("race", ["loss", "complete", "cancel", "timeout", "start"])
async def test_outage_race_settles_each_request_once_and_only_fresh_work_runs(
    runtime, race
):
    make, spec, agent, clock, factory, _ = runtime
    generation = 7
    scheduler = make(concurrency=1, network_admission=lambda: (generation, None))
    if race == "start":
        agent.ready.clear()
    active = await scheduler.submit(spec("active"))
    await agent.opening.wait()
    if race != "start":
        assert (await agent.prompted.get())[0] == "active"
    queued = await scheduler.submit(spec("queued"))
    async with asyncio.timeout(4):
        loss = asyncio.create_task(scheduler.fail_for_outage("proxy_dns_failed", 7))
        match race:
            case "complete":
                agent.turns["active"].put_nowait(TaskCompleted("end_turn"))
            case "cancel":
                await active.cancel("admin_cancelled")
            case "timeout":
                clock.advance(600)
            case "loss":
                agent.cancel_ready.clear()
                try:
                    await agent.cancelling.wait()
                    assert await queued.wait() == TaskError("proxy_dns_failed")
                finally:
                    agent.cancel_ready.set()
        await loss
        active_event, queued_event = await asyncio.gather(active.wait(), queued.wait())
        allowed = [TaskError("proxy_dns_failed")]
        if race == "complete":
            allowed.append(TaskCompleted("end_turn"))
        elif race == "cancel":
            allowed.append(TaskCancelled())
        assert active_event in allowed
        assert queued_event in (
            [TaskError("proxy_dns_failed"), TaskError("queue_timeout")]
            if race == "timeout"
            else [TaskError("proxy_dns_failed")]
        )
        with pytest.raises(SchedulerError, match="proxy_dns_failed"):
            await scheduler.submit(spec("rejected"))
        generation = 8
        agent.ready.set()
        fresh = await scheduler.submit(spec("fresh"))
        assert (await agent.prompted.get())[0] == "fresh"
        await scheduler.fail_for_outage("proxy_lost", 7)
        assert scheduler.snapshot().suspended_reason is None
        agent.turns["fresh"].put_nowait(TaskCompleted("end_turn"))
        assert await fresh.wait() == TaskCompleted("end_turn")
        assert (
            await active.wait() == active_event and await queued.wait() == queued_event
        )
        assert agent.prompted.empty()
        assert not scheduler.snapshot().running and not scheduler.snapshot().queued
    async with factory() as db:
        assert sorted((await db.scalars(text("SELECT id FROM finishes"))).all()) == [
            "active",
            "fresh",
            "queued",
        ]
        for handle, event in ((active, active_event), (queued, queued_event)):
            task = await db.get(Task, handle.id)
            request = await db.get(Request, handle.spec.request_id)
            assert (
                task.status
                == request.status
                == ("failed" if isinstance(event, TaskError) else event.kind)
            )
            assert task.error == request.error
            if isinstance(event, TaskError):
                assert task.error == event.code


async def test_outage_recovery_preserves_account_and_newer_outage(runtime):
    make, spec, _, _, _, _ = runtime
    generation = 2
    scheduler = make(network_admission=lambda: (generation, None))
    await scheduler.set_suspended("insufficient_quota", owner="account")
    await scheduler.fail_for_outage("proxy_lost", 2)
    generation = 3
    with pytest.raises(SchedulerError, match="insufficient_quota"):
        await scheduler.submit(spec("held"))
    await scheduler.fail_for_outage("proxy_route_failed", 3)
    await scheduler.fail_for_outage("proxy_dns_failed", 2)
    await scheduler.set_suspended(None, owner="account")
    assert scheduler.snapshot().suspended_reason == "proxy_route_failed"


async def test_outage_fence_precedes_acp_disconnect_notification(runtime):
    make, spec, agent, _, _, _ = runtime
    denial = None
    scheduler = make(network_admission=lambda: (3, denial))
    active = await scheduler.submit(spec("disconnect"))
    await agent.prompted.get()
    # The manager fences leases synchronously. Child exit and participant
    # notification run concurrently during its subsequent teardown.
    denial = "proxy_dns_failed"
    agent.turns["disconnect"].put_nowait(TaskError("service_lost"))
    assert await active.wait() == TaskError("proxy_dns_failed")


async def test_outage_allocation_can_join_the_manager_rotation_after_callback(
    runtime, monkeypatch
):
    make, spec, manager, _, factory, _ = runtime
    generation = 7
    scheduler = make(
        concurrency=1, queue_limit=0, network_admission=lambda: (generation, None)
    )
    original = manager.create_session
    rotating, callback_done, retired = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def allocate(*args):
        if rotating.is_set():
            return await original(*args)
        session = await original(*args)
        retire = session.retire

        async def observe_retirement():
            await retire()
            retired.set()

        monkeypatch.setattr(session, "retire", observe_retirement)
        rotating.set()
        try:
            await asyncio.Future()
        except asyncio.CancelledError:
            # The upstream allocation already exists. Deliver ownership after
            # rotation returns so the old worker still has to retire it.
            await callback_done.wait()
        return session

    monkeypatch.setattr(manager, "create_session", allocate)
    handle = await scheduler.submit(spec("rotating"))
    await rotating.wait()
    try:
        async with asyncio.timeout(2):
            await scheduler.fail_for_outage("proxy_lost", 7)
            assert await handle.wait() == TaskError("proxy_lost")
            generation = 8
            fresh = await scheduler.submit(spec("fresh"))
            assert (await manager.prompted.get())[0] == "fresh"
            manager.turns["fresh"].put_nowait(TaskCompleted("end_turn"))
            assert await fresh.wait() == TaskCompleted("end_turn")
            assert not scheduler.snapshot().running and not scheduler.snapshot().queued
            closing = asyncio.create_task(scheduler.close())
            while scheduler.snapshot().suspended_reason != "proxy_stopping":
                await asyncio.sleep(0)
            with pytest.raises(TimeoutError):
                await asyncio.wait_for(asyncio.shield(closing), 0.02)
    finally:
        callback_done.set()
    await closing
    assert retired.is_set() and manager.prompted.empty()
    async with factory() as db:
        assert (await db.scalars(text("SELECT id FROM finishes"))).all() == [
            "rotating",
            "fresh",
        ]


async def test_outage_recovery_cannot_admit_request_submitted_while_verifying(runtime):
    make, spec, agent, _, _, _ = runtime
    denial = "proxy_lost"
    scheduler = make(network_admission=lambda: (11, denial))
    async with scheduler._lock:
        rejected = asyncio.create_task(scheduler.submit(spec("old")))
        await asyncio.sleep(0)
        # In the manager the generation advances before network verification,
        # then stays constant when verification succeeds.
        denial = None
    with pytest.raises(SchedulerError, match="proxy_lost"):
        await rejected
    assert agent.prompted.empty()
