import asyncio
import json
from types import SimpleNamespace

import pyotp
import pytest
import pytest_asyncio
from argon2 import PasswordHasher
from sqlalchemy import select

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
