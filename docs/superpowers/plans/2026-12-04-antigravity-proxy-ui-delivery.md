# AntigravityProxy Admin UI and Delivery Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver the responsive React/Mantine administration console, retention/health operations, Windows single EXE and Linux Docker/Compose packages.

**Architecture:** A Vite-built React SPA calls authenticated `/admin/api` routes and is served by FastAPI with history fallback. Mantine owns layout, responsiveness and light/dark/system themes. Packaging embeds the built SPA and migrations in a Windows artifact, while Docker persists Proxy data, managed `agy`, CLI home and keyring separately.

**Tech Stack:** React, TypeScript, Vite, Mantine, Mantine Charts, TanStack Query, React Router, Tabler Icons, Vitest, Testing Library, Playwright; PyInstaller; Docker BuildKit and Compose.

**Spec:** `docs/superpowers/specs/2026-12-04-antigravity-proxy-design.md`

## Global Constraints

- One responsive information architecture with light, dark and system themes; no separate theme layouts.
- Use Mantine layout primitives and breakpoints; avoid large page-level handwritten CSS.
- Desktop sidebar becomes a drawer on narrow screens; dense tables become cards or controlled horizontal regions.
- App serves HTTP only; a trusted reverse proxy terminates HTTPS.
- Windows delivers one Proxy EXE but keeps data outside the executable; `agy` remains an external managed dependency.
- Docker image does not contain `agy`; backend installation and keyring persistence must survive container recreation.

## Review Focus

- Mobile viewport with long model/path/error text: no page-wide horizontal overflow and actions remain reachable (Tasks 1-5).
- Session expires while a destructive admin modal is open: mutation is rejected and UI returns to login without losing safe form state (Tasks 2-5).
- Windows path contains spaces/non-ASCII and EXE runs from a read-only directory: resources and data still resolve correctly (Task 7).
- Docker is recreated during `agy` update or database migration: previous data remains usable or startup stops with a precise recovery message (Task 8).
- Reverse proxy sends a spoofed scheme/host from an untrusted address: secure cookie and generated links use trusted origin only (Task 9).

## File Map

- `web/src/app`, `layout`, `auth`: SPA bootstrap, routing, theme, responsive shell and session boundary.
- `web/src/pages`, `features`: page-level composition and focused reusable UI; Mantine owns layout primitives.
- `src/antigravity_proxy/api/admin/`: dashboard, request, task and operational JSON endpoints consumed by the SPA.
- `src/antigravity_proxy/jobs/`, `health.py`: retention, rollups and readiness lifecycle.
- `packaging/`: Windows frozen-resource configuration and build scripts.
- `deploy/docker/`, root `Dockerfile` and `compose.yml`: Linux runtime and persistent service wiring.
- `docs/deployment`, `docs/operations.md`, `docs/api-compatibility.md`: operator contract and support matrix.
- `.github/workflows/ci.yml`: release gate across backend, frontend, SDK contracts and packages.

---

### Task 1: Vite/Mantine application shell and responsive theme

**Files:**
- Create: `web/package.json`
- Create: `web/vite.config.ts`
- Create: `web/tsconfig.json`
- Create: `web/src/main.tsx`
- Create: `web/src/app/App.tsx`
- Create: `web/src/app/theme.ts`
- Create: `web/src/layout/AdminShell.tsx`
- Create: `web/src/layout/navigation.tsx`
- Create: `web/src/test/setup.ts`
- Create: `web/src/layout/AdminShell.test.tsx`

**Interfaces:**
- Produces: `App`, `AdminShell`, central route table, `ColorSchemeController` and shared API client boundary.

- [ ] **Step 1: Write component tests for desktop sidebar, mobile drawer, active navigation, light/dark/system theme persistence and keyboard navigation.**
- [ ] **Step 2: Run `npm test --prefix web -- AdminShell` and verify failures.**
- [ ] **Step 3: Scaffold Vite/React/Mantine, implement AppShell with Mantine primitives and theme tokens only; add Tabler icons.**
- [ ] **Step 4: Add 390 px, 768 px and 1440 px Playwright screenshot/overflow checks for the empty shell.**
- [ ] **Step 5: Run lint, typecheck, unit and shell Playwright tests; commit with `git commit -m "feat: add responsive mantine admin shell"`.**

### Task 2: Setup, login, TOTP and session handling

**Files:**
- Create: `web/src/api/client.ts`
- Create: `web/src/auth/AuthProvider.tsx`
- Create: `web/src/pages/SetupPage.tsx`
- Create: `web/src/pages/LoginPage.tsx`
- Create: `web/src/pages/TotpPage.tsx`
- Create: `web/src/auth/auth.test.tsx`
- Create: `tests/e2e/test_admin_login.py`

**Interfaces:**
- Consumes: Phase 1 setup/login/CSRF routes.
- Produces: authenticated route guard, bootstrap/TOTP enrollment, recovery-code acknowledgement and login/logout UX.

- [ ] **Step 1: Write UI tests for invalid/expired bootstrap token, QR enrollment confirmation, recovery-code download acknowledgement, password stage, TOTP stage, recovery login and expired session.**
- [ ] **Step 2: Implement TanStack Query API client with CSRF header and a single 401-to-login path.**
- [ ] **Step 3: Implement accessible forms using Mantine form controls and password manager-compatible autocomplete attributes.**
- [ ] **Step 4: Run component tests and full browser login E2E; commit with `git commit -m "feat: add secure admin authentication ui"`.**

### Task 3: Overview, requests and tasks

**Files:**
- Create: `src/antigravity_proxy/api/admin/dashboard.py`
- Create: `src/antigravity_proxy/api/admin/requests.py`
- Create: `src/antigravity_proxy/api/admin/tasks.py`
- Create: `web/src/pages/DashboardPage.tsx`
- Create: `web/src/pages/RequestsPage.tsx`
- Create: `web/src/pages/RequestDetailPage.tsx`
- Create: `web/src/pages/TasksPage.tsx`
- Create: `web/src/features/requests/ToolTimeline.tsx`
- Create: `web/src/pages/operations.test.tsx`

**Interfaces:**
- Consumes: audit, rollup, scheduler and usage snapshot services.
- Produces: paginated/filterable admin endpoints and responsive operations pages.

- [ ] **Step 1: Write API tests for filters, pagination, full request ownership-independent admin view, tool timeline, response chain, single-record deletion, clear-history confirmation and task cancellation.**
- [ ] **Step 2: Write UI tests for empty/loading/error states, long content, live task updates and cancellation confirmation.**
- [ ] **Step 3: Implement dashboard cards/charts, responsive request list/detail, confirmed delete/clear actions and running/queued task views with Mantine Charts and components.**
- [ ] **Step 4: Add mobile overflow and keyboard E2E tests; run backend/frontend suites.**
- [ ] **Step 5: Commit with `git commit -m "feat: add operations dashboard and audit ui"`.**

### Task 4: Keys, workspaces, aliases and files

**Files:**
- Create: `web/src/pages/ApiKeysPage.tsx`
- Create: `web/src/pages/WorkspacesPage.tsx`
- Create: `web/src/pages/ModelAliasesPage.tsx`
- Create: `web/src/pages/FilesPage.tsx`
- Create: `web/src/features/keys/IssuedKeyModal.tsx`
- Create: `web/src/pages/resources.test.tsx`

**Interfaces:**
- Consumes: Phase 1 admin CRUD and Phase 3 file admin endpoints.
- Produces: management forms, one-time key display/copy flow, directory binding and model refresh/mapping UX.

- [ ] **Step 1: Write tests proving an issued key is shown once, modal close requires acknowledgement, disabled keys/aliases are clear, paths wrap safely and file deletion conflicts are explained.**
- [ ] **Step 2: Implement pages with Mantine forms, modal/drawer patterns, responsive cards/tables and accessible confirmations.**
- [ ] **Step 3: Add E2E flow: create workspace, alias and key; bind default workspace; use key in one fake public request; view its record; disable key.**
- [ ] **Step 4: Run tests and commit with `git commit -m "feat: add proxy resource management ui"`.**

### Task 5: `agy` management and system settings

**Files:**
- Create: `web/src/pages/AgyPage.tsx`
- Create: `web/src/features/agy/InstallProgress.tsx`
- Create: `web/src/features/agy/LoginTerminal.tsx`
- Create: `web/src/pages/SettingsPage.tsx`
- Create: `web/src/pages/agy-settings.test.tsx`

**Interfaces:**
- Consumes: Phase 2 install/update/login/health/usage routes and Phase 1 settings routes.
- Produces: detection/install/update/login UI, quota cards, diagnostics and settings forms.

- [ ] **Step 1: Write UI tests for not-installed, installing, installed, update failure, login URL/code, auth failure, healthy, quota-suspended and restored states.**
- [ ] **Step 2: Implement progress streams and terminal-login form without persisting or logging authorization codes.**
- [ ] **Step 3: Implement settings for concurrency, 10-minute queue timeout, 15-minute usage probe, retention, trusted proxies and log level.**
- [ ] **Step 4: Add E2E tests against fake command/ACP fixtures; run UI suite and commit with `git commit -m "feat: add agy and settings console"`.**

### Task 6: Retention, rollups and readiness operations

**Files:**
- Create: `src/antigravity_proxy/jobs/retention.py`
- Create: `src/antigravity_proxy/jobs/rollups.py`
- Create: `src/antigravity_proxy/jobs/runner.py`
- Create: `src/antigravity_proxy/health.py`
- Create: `tests/jobs/test_retention.py`
- Create: `tests/jobs/test_rollups.py`
- Create: `tests/test_readiness.py`

**Interfaces:**
- Consumes: audit/attachment repositories, task state and Agy monitor.
- Produces: idempotent 30-day cleanup, long-term usage rollups, `/health/ready` details and job status for the UI.

- [ ] **Step 1: Write time-controlled tests for boundary timestamps, response-chain cleanup order, referenced/running attachment preservation, orphan cleanup and rollup idempotency.**
- [ ] **Step 2: Write readiness tests for migrations pending, ACP unavailable, auth expired and quota suspended (ready with suspended detail).**
- [ ] **Step 3: Implement one-process job runner with an SQLite advisory row so jobs never overlap.**
- [ ] **Step 4: Run job/readiness tests and full backend suite; commit with `git commit -m "feat: add retention rollups and readiness"`.**

### Task 7: Windows single EXE

**Files:**
- Create: `packaging/antigravity-proxy.spec`
- Create: `packaging/windows/build.ps1`
- Create: `packaging/windows/install-service.ps1`
- Create: `tests/packaging/test_frozen_paths.py`
- Create: `docs/deployment/windows.md`

**Interfaces:**
- Consumes: built `web/dist`, migrations and `create_app`.
- Produces: one `AntigravityProxy.exe`, external data directory contract and optional Windows service instructions.

- [ ] **Step 1: Write frozen-path tests for embedded SPA/migrations and external data when executable path is read-only, contains spaces and contains non-ASCII.**
- [ ] **Step 2: Configure PyInstaller collection hooks and a reproducible PowerShell build that runs frontend/backend tests first.**
- [ ] **Step 3: Build the EXE on Windows, initialize it, serve the SPA, migrate SQLite and detect a fake `agy.exe`; capture smoke-test commands in the deployment doc.**
- [ ] **Step 4: Verify service-user guidance states that the service and `agy` login must use the same Windows identity.**
- [ ] **Step 5: Commit with `git commit -m "build: package windows single executable"`.**

### Task 8: Linux Docker and Compose

**Files:**
- Create: `Dockerfile`
- Create: `compose.yml`
- Create: `deploy/docker/entrypoint.sh`
- Create: `deploy/docker/healthcheck.py`
- Create: `deploy/docker/README.md`
- Create: `tests/packaging/test_compose.py`

**Interfaces:**
- Consumes: successful Phase 2 keyring spike.
- Produces: non-root image without `agy`, persistent volumes for app/managed binary/CLI home/keyring, workspace bind mounts and health check.

- [ ] **Step 1: Write static Compose tests asserting no bundled `agy`, non-root user, read-only root filesystem, named persistent volumes, explicit workspace mounts and no embedded secrets.**
- [ ] **Step 2: Implement multi-stage frontend/Python build and entrypoint that starts D-Bus/Secret Service before Proxy.**
- [ ] **Step 3: Run integration: compose up, bootstrap, backend-install `agy`, login, fake/real smoke request, compose down/up, verify DB/files/keyring/login persist.**
- [ ] **Step 4: Interrupt install and migration in separate tests; verify restart either recovers or stops with precise instructions.**
- [ ] **Step 5: Commit with `git commit -m "build: add persistent docker deployment"`.**

### Task 9: Reverse proxy, operator docs and release gate

**Files:**
- Create: `docs/deployment/nginx.conf.example`
- Create: `docs/deployment/Caddyfile.example`
- Create: `docs/operations.md`
- Create: `docs/api-compatibility.md`
- Create: `.github/workflows/ci.yml`
- Modify: `README.md`

**Interfaces:**
- Consumes: all phases.
- Produces: supported-field matrix, installation/backup/restore/update/troubleshooting docs and release CI.

- [ ] **Step 1: Document only implemented endpoints/fields, explicit unsupported fields, SDK pins, workspace guardrail limits and reverse-proxy trusted-header rules.**
- [ ] **Step 2: Add Nginx/Caddy examples with SSE buffering disabled, long request timeouts, upload limits and secure headers.**
- [ ] **Step 3: Add backup/restore for SQLite WAL, attachments, app key, managed `agy` and keyring volumes; document credential-sensitive handling.**
- [ ] **Step 4: Configure CI for backend checks, frontend checks, Python/Node SDK contracts, Playwright responsive tests, Docker build and Windows artifact build.**
- [ ] **Step 5: Run the complete release matrix locally/CI and record exact passing commands; perform a secret scan of repository and artifacts.**
- [ ] **Step 6: Commit with `git commit -m "docs: complete deployment and operations guide"`.**
