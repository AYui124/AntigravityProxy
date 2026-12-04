# AntigravityProxy Foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the secure single-instance FastAPI foundation, persistent schema, administrator authentication, API keys, workspaces and model aliases.

**Architecture:** A `src/` Python package exposes a FastAPI application and uses SQLAlchemy 2 async sessions with SQLite WAL plus Alembic migrations. Domain services own authentication and configuration rules; HTTP routers remain thin. The React application is deferred to Phase 4, so this phase exposes JSON admin APIs and Swagger only.

**Tech Stack:** Python 3.12, uv, FastAPI, Pydantic Settings, SQLAlchemy 2, aiosqlite, Alembic, argon2-cffi, PyOTP, cryptography, pytest, pytest-asyncio, HTTPX, Ruff, mypy.

**Spec:** `docs/superpowers/specs/2026-12-04-antigravity-proxy-design.md`

## Global Constraints

- Single process and single SQLite database; no Redis, PostgreSQL or external queue.
- One administrator; password plus Google Authenticator-compatible TOTP is mandatory after bootstrap.
- Initialization token is emitted only on first start and becomes permanently invalid after bootstrap.
- API key plaintext is shown once; persist only a salted hash and display prefix.
- Complete content retention is 30 days; aggregate usage is retained indefinitely.
- Ordinary logs must never contain passwords, TOTP secrets, recovery codes, API key plaintext, CLI authorization codes or credentials.

## Review Focus

- Concurrent first-run bootstrap attempts: exactly one succeeds and the token cannot be reused (Task 3).
- Restart during a SQLite write: WAL recovery leaves migrations and records consistent (Task 2).
- TOTP replay and clock skew: one code is accepted only within the configured window and cannot be reused for the same login (Task 3).
- Windows path aliases/case/symlinks: workspace identity resolves to one canonical path (Task 4).
- Trusted proxy spoofing: forwarded headers from an untrusted peer are ignored (Task 5).

## File Map

- `pyproject.toml`, `src/antigravity_proxy/main.py`, `settings.py`, `paths.py`: process entry, app factory and filesystem/config contracts.
- `src/antigravity_proxy/db/`, `migrations/`: SQLite engine, entities and schema evolution.
- `src/antigravity_proxy/security/`: secret, password, TOTP, session and workspace primitives.
- `src/antigravity_proxy/services/`: domain rules independent of HTTP.
- `src/antigravity_proxy/api/admin/`: thin authenticated administration routes.
- `src/antigravity_proxy/api/middleware.py`, `logging.py`: cross-cutting request identity, proxy trust and redaction.
- `tests/`: mirrors package responsibility; integration tests cross boundaries only at phase gates.

---

### Task 1: Python service skeleton and configuration

**Files:**
- Create: `pyproject.toml`
- Create: `src/antigravity_proxy/__init__.py`
- Create: `src/antigravity_proxy/main.py`
- Create: `src/antigravity_proxy/settings.py`
- Create: `src/antigravity_proxy/paths.py`
- Create: `tests/conftest.py`
- Create: `tests/test_app.py`

**Interfaces:**
- Produces: `Settings`, `load_settings() -> Settings`, `create_app(settings: Settings | None = None) -> FastAPI`, `AppPaths.from_settings(settings) -> AppPaths`.

- [ ] **Step 1: Write the failing application smoke tests**

```python
def test_create_app_exposes_liveness(client):
    assert client.get("/health/live").json() == {"status": "ok"}

def test_paths_stay_under_configured_data_dir(tmp_path):
    paths = AppPaths.from_data_dir(tmp_path)
    assert paths.database.parent == tmp_path.resolve()
```

- [ ] **Step 2: Run `uv run pytest tests/test_app.py -v` and verify imports or routes fail.**
- [ ] **Step 3: Add locked runtime/dev dependencies and implement the minimal settings, path and app factory interfaces.**
- [ ] **Step 4: Add `ruff`, `mypy` and `pytest` configuration to `pyproject.toml`; run `uv run ruff check .`, `uv run mypy src`, and `uv run pytest tests/test_app.py -v`.**
- [ ] **Step 5: Commit with `git commit -m "chore: scaffold proxy service"`.**

### Task 2: SQLite lifecycle and initial schema

**Files:**
- Create: `alembic.ini`
- Create: `migrations/env.py`
- Create: `migrations/versions/0001_initial.py`
- Create: `src/antigravity_proxy/db/base.py`
- Create: `src/antigravity_proxy/db/session.py`
- Create: `src/antigravity_proxy/db/models.py`
- Create: `tests/db/test_migrations.py`

**Interfaces:**
- Consumes: `Settings.database_url` and `AppPaths.database` from Task 1.
- Produces: `create_engine(settings) -> AsyncEngine`, `session_factory(engine) -> async_sessionmaker[AsyncSession]`, `run_migrations(database_url: str) -> None` and ORM entities named in design section 14.1.

- [ ] **Step 1: Write migration tests that upgrade an empty database, assert every required table exists, assert `PRAGMA journal_mode` is `wal`, then reopen the database and read a committed row.**
- [ ] **Step 2: Run `uv run pytest tests/db/test_migrations.py -v` and verify the migration module is missing.**
- [ ] **Step 3: Implement focused ORM models for admin security, API keys, workspaces, aliases, tasks, requests, responses, items, attachments, tool events, usage rollups and CLI snapshots; create migration `0001_initial`.**
- [ ] **Step 4: Run the migration test plus `uv run alembic upgrade head` against a temporary file and verify both pass.**
- [ ] **Step 5: Commit with `git commit -m "feat: add sqlite persistence schema"`.**

### Task 3: Bootstrap, password, TOTP and sessions

**Files:**
- Create: `src/antigravity_proxy/security/secrets.py`
- Create: `src/antigravity_proxy/security/passwords.py`
- Create: `src/antigravity_proxy/security/totp.py`
- Create: `src/antigravity_proxy/services/admin_auth.py`
- Create: `src/antigravity_proxy/api/admin/auth.py`
- Create: `src/antigravity_proxy/cli.py`
- Create: `tests/security/test_admin_auth.py`
- Create: `tests/api/test_admin_auth.py`
- Create: `tests/test_admin_reset_cli.py`

**Interfaces:**
- Consumes: async session factory from Task 2.
- Produces: `AdminAuthService.bootstrap(token, username, password, totp_code)`, `begin_totp(token) -> TotpEnrollment`, `login_password(username, password) -> PendingLogin`, `complete_totp(pending_id, code) -> AdminSession`, `consume_recovery_code(pending_id, code) -> AdminSession`, admin session dependency `require_admin()`, and server-side `antigravity-proxy admin-reset`.

- [ ] **Step 1: Write failing tests for one-time bootstrap, Argon2id verification, encrypted TOTP secret, TOTP replay rejection, hashed single-use recovery codes, expired pending login and concurrent bootstrap.**
- [ ] **Step 2: Run `uv run pytest tests/security/test_admin_auth.py -v` and verify failures identify missing service methods.**
- [ ] **Step 3: Implement security primitives and `AdminAuthService`; keep the application encryption key in the protected data directory and never log secret-bearing models.**
- [ ] **Step 4: Write API tests for `/admin/api/setup/*`, `/admin/api/auth/login`, `/admin/api/auth/totp`, logout, secure session cookie and CSRF rejection; implement thin routes.**
- [ ] **Step 5: Write CLI tests proving `admin-reset` requires local data-directory access, revokes sessions, emits one short-lived reset token only to stdout and never exposes a public reset route; implement the command.**
- [ ] **Step 6: Run all auth/CLI test files, Ruff and mypy; verify zero failures.**
- [ ] **Step 7: Commit with `git commit -m "feat: secure administrator bootstrap and login"`.**

### Task 4: API keys, workspaces and model aliases

**Files:**
- Create: `src/antigravity_proxy/services/api_keys.py`
- Create: `src/antigravity_proxy/services/workspaces.py`
- Create: `src/antigravity_proxy/services/model_aliases.py`
- Create: `src/antigravity_proxy/services/system_settings.py`
- Create: `src/antigravity_proxy/api/admin/api_keys.py`
- Create: `src/antigravity_proxy/api/admin/workspaces.py`
- Create: `src/antigravity_proxy/api/admin/models.py`
- Create: `src/antigravity_proxy/api/admin/settings.py`
- Create: `tests/services/test_api_keys.py`
- Create: `tests/services/test_workspaces.py`
- Create: `tests/services/test_model_aliases.py`
- Create: `tests/services/test_system_settings.py`

**Interfaces:**
- Consumes: database session and `require_admin()`.
- Produces: `ApiKeyService.create(name) -> IssuedApiKey`, `authenticate(raw_key) -> ApiKeyPrincipal`, `set_enabled(id, enabled)`, `WorkspaceService.create(path, name) -> Workspace`, `bind(key_id, workspace_id, default)`, `resolve(principal, selector) -> ResolvedWorkspace`, `ModelAliasService.resolve(alias) -> ResolvedModel`, and `SystemSettingsService.get()/update(patch)` for global concurrency, queue timeout, probe interval, retention, trusted proxies and log level.

- [ ] **Step 1: Write failing tests asserting key plaintext is returned once, only hash/prefix persists, disabled keys fail, and key/workspace/response ownership cannot cross.**
- [ ] **Step 2: Write failing path tests covering `..`, symlink escape, Windows drive/case aliases, missing default and an allowed child path.**
- [ ] **Step 3: Write failing alias tests for enabled mapping, request effort override, stale upstream model and duplicate alias.**
- [ ] **Step 4: Write settings tests for exact defaults (3 concurrent, 10-minute queue timeout, 15-minute probe, 30-day retention), validation and restart persistence.**
- [ ] **Step 5: Implement the four domain services with normalized domain errors, then run their service tests.**
- [ ] **Step 6: Add authenticated CRUD/settings routers and API tests without exposing key hashes or encrypted fields.**
- [ ] **Step 7: Run `uv run pytest tests/services tests/api -v`, Ruff and mypy.**
- [ ] **Step 8: Commit with `git commit -m "feat: manage proxy resources and settings"`.**

### Task 5: Request middleware, trusted proxies and secret-safe logging

**Files:**
- Create: `src/antigravity_proxy/logging.py`
- Create: `src/antigravity_proxy/api/middleware.py`
- Create: `src/antigravity_proxy/api/errors.py`
- Create: `tests/test_middleware.py`
- Create: `tests/test_logging.py`

**Interfaces:**
- Consumes: `Settings.trusted_proxies` and app factory.
- Produces: correlation ID middleware, trusted forwarded-header resolver, `DomainError` hierarchy and `configure_logging(settings)`.

- [ ] **Step 1: Write failing tests for generated/preserved request IDs, trusted versus untrusted proxy headers, body-size rejection and consistent JSON error envelopes.**
- [ ] **Step 2: Write a parameterized redaction test containing passwords, bearer keys, `x-api-key`, TOTP secrets, recovery codes, cookies and authorization codes; assert none appear in captured logs.**
- [ ] **Step 3: Implement middleware, structured logging filters and exception handlers.**
- [ ] **Step 4: Run middleware/logging tests plus the entire Phase 1 suite; verify all pass.**
- [ ] **Step 5: Commit with `git commit -m "feat: add safe request middleware and logging"`.**

### Task 6: Phase 1 integration gate

**Files:**
- Create: `tests/integration/test_admin_foundation.py`
- Modify: `README.md`

**Interfaces:**
- Consumes: all Phase 1 interfaces.
- Produces: a documented local admin-API development workflow and a stable foundation for Phase 2.

- [ ] **Step 1: Write an integration test that boots a fresh data directory, reads the bootstrap token from the injected sink, enrolls TOTP, logs in, creates a workspace, API key and model alias, restarts the app, and reads them back.**
- [ ] **Step 2: Run the integration test and fix only Phase 1 integration defects until it passes.**
- [ ] **Step 3: Add README development commands for `uv sync`, migrations, startup and tests; do not document unimplemented proxy endpoints.**
- [ ] **Step 4: Run `uv run ruff check .`, `uv run mypy src`, `uv run pytest -v` and `uv run alembic upgrade head`; capture exact versions with `uv lock`.**
- [ ] **Step 5: Commit with `git commit -m "docs: complete foundation phase"`.**
