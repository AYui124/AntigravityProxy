import asyncio
import json
import logging
from contextlib import asynccontextmanager
from types import SimpleNamespace

import pyotp
import pytest
import pytest_asyncio
from argon2 import PasswordHasher
from sqlalchemy import event, select, text

from antigravity_proxy.db import models
from antigravity_proxy.db.session import create_engine, run_migrations, session_factory
from antigravity_proxy.settings import Settings

pytestmark = pytest.mark.asyncio
PASSWORD = "a local test passphrase"


@pytest_asyncio.fixture
async def auth(tmp_path):
    from antigravity_proxy.services.admin_auth import AdminAuthService, AuthError

    settings = Settings(data_dir=tmp_path)
    run_migrations(settings.database_url)
    engine = create_engine(settings)
    factory = session_factory(engine)
    now = [1800000000]
    tokens = []
    service = AdminAuthService(factory, tmp_path, clock=lambda: now[0])
    try:
        await service.initialize(output_sink=tokens.append)
        yield SimpleNamespace(
            service=service,
            token=tokens[0],
            factory=factory,
            engine=engine,
            now=now,
            error=AuthError,
            directory=tmp_path,
        )
    finally:
        await engine.dispose()


async def enroll(auth):
    enrollment = await auth.service.begin_totp(auth.token)
    otp = pyotp.TOTP(enrollment.secret)
    codes = await auth.service.bootstrap(
        auth.token, "admin", PASSWORD, otp.at(auth.now[0])
    )
    return otp, codes


async def test_bootstrap_protects_credentials_and_is_one_time(auth):
    async with auth.factory() as db:
        settings = (await db.scalars(select(models.SystemSetting))).all()
        assert auth.token not in json.dumps([row.value for row in settings])
    otp, codes = await enroll(auth)
    async with auth.factory() as db:
        admin = (await db.scalars(select(models.Administrator))).one()
        assert admin.password_hash.startswith("$argon2id$")
        assert PasswordHasher().verify(admin.password_hash, PASSWORD)
        row = await db.get(models.TotpEnrollment, admin.id)
        assert otp.secret.encode() not in row.secret_ciphertext
        hashes = (await db.scalars(select(models.RecoveryCode.code_hash))).all()
        assert len(hashes) == len(set(codes)) >= 2
        assert set(hashes).isdisjoint(codes)
    with pytest.raises(auth.error):
        await auth.service.begin_totp(auth.token)
    emitted = []
    await auth.service.initialize(output_sink=emitted.append)
    assert emitted == []


async def test_one_winner_for_concurrent_bootstrap(auth):
    from antigravity_proxy.services.admin_auth import AdminAuthService

    other = AdminAuthService(auth.factory, auth.directory, clock=lambda: auth.now[0])
    otp = pyotp.TOTP((await auth.service.begin_totp(auth.token)).secret)
    results = await asyncio.gather(
        *(
            svc.bootstrap(auth.token, "admin", PASSWORD, otp.at(auth.now[0]))
            for svc in (auth.service, other)
        ),
        return_exceptions=True,
    )
    assert sum(isinstance(result, auth.error) for result in results) == 1
    assert sum(isinstance(result, list) for result in results) == 1


async def test_totp_skew_replay_and_session_expiry(auth):
    otp, _ = await enroll(auth)
    pending = await auth.service.login_password("admin", PASSWORD)
    with pytest.raises(auth.error):
        await auth.service.complete_totp(pending.pending_id, otp.at(auth.now[0]))
    auth.now[0] += 60
    pending = await auth.service.login_password("admin", PASSWORD)
    session = await auth.service.complete_totp(
        pending.pending_id, otp.at(auth.now[0] - 30)
    )
    assert await auth.service.authenticate(session.token)
    with pytest.raises(auth.error):
        await auth.service.complete_totp(pending.pending_id, otp.at(auth.now[0]))
    fresh = await auth.service.login_password("admin", PASSWORD)
    with pytest.raises(auth.error):
        await auth.service.complete_totp(fresh.pending_id, otp.at(auth.now[0] - 30))
    async with auth.factory() as db:
        row = (await db.scalars(select(models.AdminSession))).one()
        assert session.token not in (row.id, row.token_hash)
    auth.now[0] += 86400
    with pytest.raises(auth.error):
        await auth.service.authenticate(session.token)


async def test_expired_challenge_and_single_use_recovery(auth):
    _, codes = await enroll(auth)
    pending = await auth.service.login_password("admin", PASSWORD)
    auth.now[0] += 600
    with pytest.raises(auth.error):
        await auth.service.consume_recovery_code(pending.pending_id, codes[0])
    fresh = await auth.service.login_password("admin", PASSWORD)
    session = await auth.service.consume_recovery_code(fresh.pending_id, codes[0])
    assert await auth.service.authenticate(session.token)
    fresh = await auth.service.login_password("admin", PASSWORD)
    with pytest.raises(auth.error):
        await auth.service.consume_recovery_code(fresh.pending_id, codes[0])


async def test_password_lockout_expires(auth):
    await enroll(auth)
    for _ in range(5):
        with pytest.raises(auth.error):
            await auth.service.login_password("admin", "wrong")
    with pytest.raises(auth.error) as caught:
        await auth.service.login_password("admin", PASSWORD)
    assert caught.value.status_code == 429
    auth.now[0] += 901
    assert await auth.service.login_password("admin", PASSWORD)


async def test_expired_setup_token_requires_local_reset(auth):
    auth.now[0] += 3600
    with pytest.raises(auth.error):
        await auth.service.begin_totp(auth.token)
    emitted = []
    await auth.service.initialize(output_sink=emitted.append)
    assert emitted == []


async def test_unknown_usernames_cannot_lock_out_the_administrator(auth):
    await enroll(auth)
    for index in range(6):
        with pytest.raises(auth.error):
            await auth.service.login_password(f"unknown-{index}", "wrong")
    assert await auth.service.login_password("admin", PASSWORD)


async def test_failed_factor_lockout_survives_new_challenges(auth):
    otp, _ = await enroll(auth)
    auth.now[0] += 60
    for _ in range(5):
        pending = await auth.service.login_password("admin", PASSWORD)
        with pytest.raises(auth.error):
            await auth.service.complete_totp(pending.pending_id, "invalid")
    pending = await auth.service.login_password("admin", PASSWORD)
    with pytest.raises(auth.error) as caught:
        await auth.service.complete_totp(pending.pending_id, otp.at(auth.now[0]))
    assert caught.value.status_code == 429
    auth.now[0] += 901
    pending = await auth.service.login_password("admin", PASSWORD)
    assert await auth.service.complete_totp(pending.pending_id, otp.at(auth.now[0]))


async def test_reset_replaces_and_expires_unfinished_tokens(auth):
    await auth.service.begin_totp(auth.token)
    issued = []
    await auth.service.reset(output_sink=issued.append)
    with pytest.raises(auth.error):
        await auth.service.begin_totp(auth.token)
    assert await auth.service.begin_totp(issued[0])
    auth.now[0] += 901
    with pytest.raises(auth.error):
        await auth.service.begin_totp(issued[0])


async def test_audit_records_outcomes_without_credentials(auth, caplog):
    caplog.set_level(logging.INFO)
    enrollment = await auth.service.begin_totp(auth.token)
    otp = pyotp.TOTP(enrollment.secret)
    setup_code = otp.at(auth.now[0])
    with pytest.raises(auth.error):
        await auth.service.bootstrap(auth.token, "admin", PASSWORD, "invalid-setup")
    codes = await auth.service.bootstrap(auth.token, "admin", PASSWORD, setup_code)
    with pytest.raises(auth.error):
        await auth.service.login_password("admin", "audit-wrong-password")
    challenge = await auth.service.login_password("admin", PASSWORD)
    with pytest.raises(auth.error):
        await auth.service.complete_totp(challenge.pending_id, "audit-wrong-totp")
    challenge = await auth.service.login_password("admin", PASSWORD)
    with pytest.raises(auth.error):
        await auth.service.consume_recovery_code(
            challenge.pending_id, "audit-bad-recovery"
        )
    challenge = await auth.service.login_password("admin", PASSWORD)
    auth.now[0] += 60
    login_code = otp.at(auth.now[0])
    session = await auth.service.complete_totp(challenge.pending_id, login_code)
    await auth.service.logout(session.token)
    challenge = await auth.service.login_password("admin", PASSWORD)
    recovered = await auth.service.consume_recovery_code(challenge.pending_id, codes[0])
    issued = []
    await auth.service.reset(output_sink=issued.append)

    async with auth.factory() as db:
        rows = (
            (await db.execute(text("SELECT * FROM auth_audit_events ORDER BY id")))
            .mappings()
            .all()
        )
    actual = [(row["action"], row["outcome"]) for row in rows]
    assert actual == [
        ("setup_issued", "success"),
        ("enrollment", "success"),
        ("bootstrap", "failure"),
        ("bootstrap", "success"),
        ("password", "failure"),
        ("password", "success"),
        ("login_totp", "failure"),
        ("password", "success"),
        ("login_recovery", "failure"),
        ("password", "success"),
        ("login_totp", "success"),
        ("logout", "success"),
        ("password", "success"),
        ("login_recovery", "success"),
        ("reset", "success"),
    ]
    assert all(row["created_at"] for row in rows)
    recorded = str([dict(row) for row in rows]) + caplog.text
    for credential in (
        auth.token,
        *issued,
        enrollment.secret,
        enrollment.provisioning_uri,
        PASSWORD,
        "invalid-setup",
        "audit-wrong-password",
        "audit-wrong-totp",
        "audit-bad-recovery",
        setup_code,
        login_code,
        *codes,
        challenge.pending_id,
        session.token,
        session.csrf_token,
        recovered.token,
        recovered.csrf_token,
    ):
        assert credential not in recorded


@pytest.mark.parametrize(
    "reset_first", [True, False], ids=["reset-first", "factor-first"]
)
async def test_concurrent_reset_and_completion_leave_no_live_session(
    auth, monkeypatch, reset_first
):
    from antigravity_proxy.services.admin_auth import AdminAuthService

    _, codes = await enroll(auth)
    first_login = await auth.service.login_password("admin", PASSWORD)
    existing = await auth.service.consume_recovery_code(
        first_login.pending_id, codes[0]
    )
    pending = await auth.service.login_password("admin", PASSWORD)
    resetter = AdminAuthService(auth.factory, auth.directory, clock=lambda: auth.now[0])
    lock_held = asyncio.Event()
    competing_begin = asyncio.Event()
    first_service = resetter if reset_first else auth.service
    writer = first_service._writer

    @asynccontextmanager
    async def hold_first_write():
        async with writer() as db:
            lock_held.set()
            await competing_begin.wait()
            yield db

    def before_cursor_execute(
        conn, cursor, statement, parameters, context, executemany
    ):
        if statement == "BEGIN IMMEDIATE":
            competing_begin.set()

    monkeypatch.setattr(first_service, "_writer", hold_first_write)
    reset = resetter.reset(output_sink=lambda _: None)
    complete = auth.service.consume_recovery_code(pending.pending_id, codes[1])
    first, second = (reset, complete) if reset_first else (complete, reset)
    async with asyncio.timeout(5):
        first_task = asyncio.create_task(first)
        await lock_held.wait()
        # The winning writer holds SQLite's lock until the contender actually
        # submits BEGIN IMMEDIATE on its own connection.
        event.listen(
            auth.engine.sync_engine, "before_cursor_execute", before_cursor_execute
        )
        try:
            results = await asyncio.gather(first_task, second, return_exceptions=True)
        finally:
            event.remove(
                auth.engine.sync_engine, "before_cursor_execute", before_cursor_execute
            )
    assert results[0 if reset_first else 1] is None
    completion = results[1 if reset_first else 0]
    if reset_first:
        assert isinstance(completion, auth.error)
    else:
        with pytest.raises(auth.error):
            await auth.service.authenticate(completion.token)
    with pytest.raises(auth.error):
        await auth.service.authenticate(existing.token)
    async with auth.factory() as db:
        assert (
            await db.scalars(
                select(models.AdminSession).where(
                    models.AdminSession.revoked_at.is_(None)
                )
            )
        ).all() == []
