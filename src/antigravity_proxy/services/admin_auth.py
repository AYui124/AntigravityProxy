import asyncio
import secrets
import time
from collections import OrderedDict
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import pyotp
from sqlalchemy import delete, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from antigravity_proxy.db import models
from antigravity_proxy.security.passwords import hash_password, verify_password
from antigravity_proxy.security.secrets import (
    csrf_token,
    digest,
    new_token,
    totp_cipher,
)
from antigravity_proxy.security.totp import matched_step

SETUP = "admin.setup.token"
ENROLLMENT = "admin.setup.enrollment"
SETUP_SECONDS = 15 * 60
PENDING_SECONDS = 5 * 60
SESSION_SECONDS = 12 * 3600


class AuthError(Exception):
    def __init__(self, status_code: int = 401):
        self.status_code = status_code
        super().__init__("Authentication failed")


@dataclass(frozen=True, repr=False)
class TotpEnrollment:
    secret: str
    provisioning_uri: str


@dataclass(frozen=True, repr=False)
class PendingLogin:
    pending_id: str


@dataclass(frozen=True, repr=False)
class Challenge:
    admin_id: str
    password_hash: str
    expires_at: float


@dataclass(frozen=True, repr=False)
class AdminSession:
    token: str
    csrf_token: str


class AttemptLimit:
    """One bounded bucket per authentication stage, for the single administrator."""

    def __init__(self) -> None:
        self.window_end = 0.0
        self.attempts = 0
        self.failure_expiry = 0.0
        self.failures = 0

    def check(self, now: float) -> None:
        if now >= self.failure_expiry:
            self.failures = 0
        if now >= self.window_end:
            self.attempts = 0
            self.window_end = now + 60
        if self.failures >= 5 or self.attempts >= 60:
            raise AuthError(429)
        self.attempts += 1

    def failed(self, now: float) -> None:
        self.failures += 1
        self.failure_expiry = now + 900

    def succeeded(self) -> None:
        self.failures = 0


def _datetime(timestamp: float) -> datetime:
    return datetime.fromtimestamp(timestamp, UTC).replace(tzinfo=None)


class AdminAuthService:
    def __init__(
        self,
        factory: async_sessionmaker[AsyncSession],
        data_dir: Path,
        *,
        clock: Callable[[], float] = time.time,
        token_generator: Callable[[], str] = new_token,
    ):
        self.factory = factory
        self.data_dir = data_dir
        self.clock = clock
        self.token_generator = token_generator
        self._pending: OrderedDict[str, Challenge] = OrderedDict()
        self._password_limit = AttemptLimit()
        self._unknown_user_limit = AttemptLimit()
        self._factor_limit = AttemptLimit()
        self._password_lock = asyncio.Lock()

    @asynccontextmanager
    async def _writer(self) -> AsyncIterator[AsyncSession]:
        # Reserve the SQLite write lock before reading one-time state. CLI
        # reset and separate application processes participate in the same lock.
        async with self.factory.begin() as db:
            await db.execute(text("BEGIN IMMEDIATE"))
            yield db

    async def _issue_setup(self, db: AsyncSession) -> str:
        token = self.token_generator()
        await db.merge(
            models.SystemSetting(
                key=SETUP,
                value={"hash": digest(token), "expires": self.clock() + SETUP_SECONDS},
            )
        )
        await db.execute(
            delete(models.SystemSetting).where(models.SystemSetting.key == ENROLLMENT)
        )
        return token

    async def initialize(self, *, output_sink: Callable[[str], None] = print) -> None:
        async with self._writer() as db:
            if (await db.scalar(select(models.Administrator.id))) is not None:
                return
            if await db.get(models.SystemSetting, SETUP) is not None:
                return
            token = await self._issue_setup(db)
        output_sink(token)

    async def reset(self, *, output_sink: Callable[[str], None] = print) -> None:
        async with self._writer() as db:
            await db.execute(
                update(models.AdminSession)
                .where(models.AdminSession.revoked_at.is_(None))
                .values(revoked_at=_datetime(self.clock()))
            )
            # Invalidates even password challenges held by another process.
            await db.execute(update(models.Administrator).values(password_hash=None))
            token = await self._issue_setup(db)
        output_sink(token)

    async def _check_setup(self, db: AsyncSession, token: str) -> None:
        row = await db.get(models.SystemSetting, SETUP)
        if (
            row is None
            or self.clock() >= row.value["expires"]
            or not secrets.compare_digest(row.value["hash"], digest(token))
        ):
            raise AuthError()

    async def begin_totp(self, token: str) -> TotpEnrollment:
        async with self._writer() as db:
            await self._check_setup(db, token)
            row = await db.get(models.SystemSetting, ENROLLMENT)
            cipher = totp_cipher(self.data_dir, create=row is None)
            if row is None:
                secret = pyotp.random_base32()
                db.add(
                    models.SystemSetting(
                        key=ENROLLMENT, value=cipher.encrypt(secret.encode()).decode()
                    )
                )
            else:
                secret = cipher.decrypt(row.value.encode()).decode()
        uri = pyotp.TOTP(secret).provisioning_uri(
            "admin", issuer_name="AntigravityProxy"
        )
        return TotpEnrollment(secret, uri)

    async def bootstrap(
        self, token: str, username: str, password: str, totp_code: str
    ) -> list[str]:
        if not (0 < len(username.strip()) <= 128 and 0 < len(password) <= 1024):
            raise AuthError(400)
        async with self._writer() as db:
            await self._check_setup(db, token)
            seed = await db.get(models.SystemSetting, ENROLLMENT)
            if seed is None:
                raise AuthError()
            encrypted = seed.value.encode()
            secret = totp_cipher(self.data_dir).decrypt(encrypted).decode()
            now = self.clock()
            step = matched_step(secret, totp_code, now)
            if step is None:
                raise AuthError()
            admin = await db.scalar(select(models.Administrator))
            if admin is None:
                admin = models.Administrator()
                db.add(admin)
            admin.username = username.strip()
            admin.password_hash = await asyncio.to_thread(hash_password, password)
            await self._check_setup(db, token)
            await db.flush()
            await db.merge(
                models.TotpEnrollment(
                    admin_id=admin.id,
                    secret_ciphertext=encrypted,
                    confirmed_at=_datetime(now),
                    last_used_step=step,
                )
            )
            await db.execute(
                delete(models.RecoveryCode).where(
                    models.RecoveryCode.admin_id == admin.id
                )
            )
            codes = [secrets.token_urlsafe(16) for _ in range(10)]
            db.add_all(
                models.RecoveryCode(admin_id=admin.id, code_hash=digest(code))
                for code in codes
            )
            await db.execute(
                delete(models.SystemSetting).where(
                    models.SystemSetting.key.in_([SETUP, ENROLLMENT])
                )
            )
        return codes

    async def login_password(self, username: str, password: str) -> PendingLogin:
        async with self._password_lock:
            now = self.clock()
            async with self.factory() as db:
                admin = await db.scalar(select(models.Administrator))
            known_user = admin is not None and admin.username == username
            limit = self._password_limit if known_user else self._unknown_user_limit
            limit.check(now)
            if (
                admin is None
                or not admin.password_hash
                or len(password) > 1024
                or not await asyncio.to_thread(
                    verify_password, admin.password_hash, password
                )
                or not known_user
            ):
                limit.failed(now)
                raise AuthError()
            limit.succeeded()
            pending = new_token()
            if len(self._pending) >= 256:
                self._pending.popitem(last=False)
            self._pending[digest(pending)] = Challenge(
                admin.id, admin.password_hash, self.clock() + PENDING_SECONDS
            )
            return PendingLogin(pending)

    async def complete_totp(
        self, pending_id: str, code: str, *, previous_token: str | None = None
    ) -> AdminSession:
        return await self._finish(pending_id, code, False, previous_token)

    async def consume_recovery_code(
        self, pending_id: str, code: str, *, previous_token: str | None = None
    ) -> AdminSession:
        return await self._finish(pending_id, code, True, previous_token)

    async def _finish(
        self, pending_id: str, code: str, recovery: bool, previous_token: str | None
    ) -> AdminSession:
        challenge = self._pending.pop(digest(pending_id), None)
        if challenge is None:
            raise AuthError()
        async with self._writer() as db:
            now = self.clock()
            admin = await db.get(models.Administrator, challenge.admin_id)
            if (
                now >= challenge.expires_at
                or admin is None
                or challenge.password_hash != admin.password_hash
            ):
                raise AuthError()
            self._factor_limit.check(now)
            if recovery:
                row = await db.scalar(
                    select(models.RecoveryCode).where(
                        models.RecoveryCode.admin_id == admin.id,
                        models.RecoveryCode.code_hash == digest(code),
                        models.RecoveryCode.used_at.is_(None),
                    )
                )
                if row is None:
                    self._factor_limit.failed(now)
                    raise AuthError()
                row.used_at = _datetime(now)
            else:
                enrollment = await db.get(models.TotpEnrollment, admin.id)
                if enrollment is None:
                    raise AuthError()
                secret = (
                    totp_cipher(self.data_dir)
                    .decrypt(enrollment.secret_ciphertext)
                    .decode()
                )
                step = matched_step(secret, code, now)
                if step is None or (
                    enrollment.last_used_step is not None
                    and step <= enrollment.last_used_step
                ):
                    self._factor_limit.failed(now)
                    raise AuthError()
                enrollment.last_used_step = step
            self._factor_limit.succeeded()
            if previous_token:
                await self._revoke(db, previous_token)
            token = new_token()
            db.add(
                models.AdminSession(
                    admin_id=admin.id,
                    token_hash=digest(token),
                    expires_at=_datetime(now + SESSION_SECONDS),
                )
            )
        return AdminSession(token, csrf_token(token))

    async def authenticate(self, token: str) -> models.AdminSession:
        async with self.factory() as db:
            row = await db.scalar(
                select(models.AdminSession).where(
                    models.AdminSession.token_hash == digest(token),
                    models.AdminSession.revoked_at.is_(None),
                    models.AdminSession.expires_at > _datetime(self.clock()),
                )
            )
            if row is None:
                raise AuthError()
            return row

    async def _revoke(self, db: AsyncSession, token: str) -> None:
        await db.execute(
            update(models.AdminSession)
            .where(
                models.AdminSession.token_hash == digest(token),
                models.AdminSession.revoked_at.is_(None),
            )
            .values(revoked_at=_datetime(self.clock()))
        )

    async def logout(self, token: str) -> None:
        async with self._writer() as db:
            await self._revoke(db, token)
