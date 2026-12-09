# Managed TUN Proxy Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an opt-in, application-managed TUN that forces every `agy` network operation through one configured mixed upstream on Windows single-EXE and Linux Docker deployments, and fails all `agy` work closed when that path is not proven healthy.

**Architecture:** A singleton `ManagedTunnelManager` owns validated settings, an OS credential reference, one pinned `sing-box` process and a platform adapter. It exposes a generation-based `AgyNetworkGate`; every installer, login, read-only CLI and ACP process must acquire a gate lease before spawning, while fail-closed participants terminate existing work on a degraded generation. Platform adapters implement Linux namespace and Windows route/firewall details without leaking them into the state machine.

**Tech Stack:** Python 3.12, FastAPI, Pydantic, SQLAlchemy/SQLite, `keyring`, `httpx`/`socksio`, `sing-box` 1.14.8, Wintun 0.14.1, pytest, Docker Compose, PyInstaller, React/Mantine.

**Spec:** `docs/superpowers/specs/2026-12-07-managed-tun-proxy-design.md`

## Global Constraints

- The feature is disabled by default and must not inspect privileges, open `/dev/net/tun`, extract drivers, start helpers or change routes while disabled.
- Manage exactly one mixed upstream with optional username/password; do not add subscriptions, node selection, fallback upstreams or caller-selectable proxy configuration.
- Pin `sing-box` to `1.14.8`; pin Wintun to `0.14.1` and its official ZIP SHA-256 `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`.
- Treat TUN interface, target route, remote DNS and a proxy-variable-free Google HTTPS probe as independent mandatory checks; a successful explicit proxy request alone is not readiness.
- Persist only non-secret settings, secret references and redacted diagnostics. Never place the upstream password in SQLite plaintext, logs, audit details, exceptions, command lines, API responses or support output.
- Continue rejecting ambient `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY`; only an acquired managed lease may add those variables to an `agy` child.
- Never pass managed proxy variables or credentials to ACP-created Agent terminals.
- Network readiness permits detection, install, update, login repair, model discovery and `/usage`; runtime readiness additionally requires valid account/quota state before an ACP task starts.
- On proxy loss, suspend new spawns first, then terminate every login/read-only/ACP process and fail running plus queued tasks; recovery accepts only new work and never replays inputs.
- Linux TUN affects only the Proxy container network namespace and never mounts the Docker socket. Windows TUN may replace the machine default route, but the kill switch targets only the verified absolute `agy.exe` on non-Wintun interfaces.
- The program excludes only configured upstream IPs from the TUN. It does not discover, control or bypass a local mixed-proxy listener process; the deployer owns that process's anti-loop route.
- Real Linux Docker and Windows VM loss/restart evidence is a release gate. Unit tests and mocked platform tests cannot mark the feature production-ready.

## Review Focus

- An upstream hostname returns IPv4 plus IPv6, later changes answers, or resolves to the TUN/local endpoint: pin only the current validated addresses, rebuild on recovery and reject a loop before changing routes (Tasks 2-5).
- The password/config is replaced while an `agy` spawn, retained lease or reused ACP wire send races with proxy loss: the old generation cannot start a child or write a prompt after suspension, every acquired process is reclaimed and no secret appears in an exception (Tasks 1, 3, 6, 13).
- Windows gains or loses a physical interface while ready: suspend first, reconcile per-program block rules, reverify the route and leave unrelated applications unblocked (Task 5).
- Proxy crashes after writing the private helper config but before deleting it: startup cleanup removes the stale file without logging it and refuses unsafe ownership/ACLs (Tasks 2, 7).
- The app starts disabled on a host without admin rights, `NET_ADMIN`, Secret Service or TUN: ordinary administration still starts cleanly and no privileged operation is attempted (Tasks 1, 3-5, 7).

## File Map

- `src/antigravity_proxy/managed_proxy/`: settings, credential storage, pinned assets, config compiler, probes, state machine and platform adapters.
- `src/antigravity_proxy/agy/`: gate-aware environments, child-process registry and all vendor CLI entry points.
- `src/antigravity_proxy/acp/process.py`: gate lease and fail-closed service-generation shutdown.
- `src/antigravity_proxy/scheduler/`, `src/antigravity_proxy/agy/monitor.py`: tunnel suspension and account/quota composition after Runtime Tasks 5 and 6 exist.
- `src/antigravity_proxy/api/admin/managed_proxy.py`: authenticated, CSRF-protected control and redacted status API.
- `packaging/managed-proxy-assets.lock.json`, `packaging/windows/`: immutable helper inputs and Windows embedding.
- `Dockerfile`, `compose.yml`, `compose.managed-tun.yml`, `deploy/docker/`: safe default container plus explicit TUN override.
- `web/src/features/managedProxy/`: Phase 4 Mantine settings/status UI.

---

### Task 1: Persistent settings, credential store and proxy audit

**Files:**
- Modify: `pyproject.toml`
- Modify: `uv.lock`
- Modify: `src/antigravity_proxy/db/models.py`
- Create: `migrations/versions/0005_managed_proxy_audit.py`
- Create: `src/antigravity_proxy/managed_proxy/__init__.py`
- Create: `src/antigravity_proxy/managed_proxy/types.py`
- Create: `src/antigravity_proxy/managed_proxy/settings.py`
- Create: `src/antigravity_proxy/managed_proxy/credentials.py`
- Create: `src/antigravity_proxy/managed_proxy/audit.py`
- Create: `tests/managed_proxy/test_settings.py`
- Create: `tests/managed_proxy/test_credentials.py`
- Modify: `tests/db/test_migrations.py`

**Interfaces:**
- Produces: strict `ManagedProxyConfig`; `ManagedProxySettingsService.get() -> ManagedProxyConfig`, `update(patch: Mapping[str, object]) -> ManagedProxyConfig`, `set_password(password: str) -> None`, and `clear_password() -> None`.
- Produces: async `CredentialStore.get(ref: str) -> str | None`, `set(ref: str, value: str) -> None`, and `delete(ref: str) -> None`.
- Produces: `ProxyAudit.record(action: ProxyAuditAction, outcome: ProxyAuditOutcome, changed_fields: tuple[str, ...] = (), error_code: ProxyErrorCode | None = None) -> None`; `ProxyAuditEvent` stores only `action`, `outcome`, JSON string-list `changed_fields`, fixed `error_code` and timestamp.
- Persists: one `SystemSetting` JSON value under `managed_proxy.config`; password material lives under keyring service `AntigravityProxy` and item `managed-proxy-upstream`.

- [ ] **Step 1: Write failing validation and persistence tests.** Cover default `enabled=False`; host/IP normalization; ports `1` and `65535`; rejection of empty/control-character hosts, loop-to-TUN values and non-HTTPS DNS/probe URLs; defaults `https://dns.google/dns-query`, `https://www.google.com/generate_204`, probe interval `30`, connect timeout `10` and probe timeout `10` seconds; enforce interval `10..300` and both timeouts `1..30` seconds.
- [ ] **Step 2: Write failing credential tests.** Use a fake keyring backend to prove write/replace/clear, opaque fixed reference storage, `password_configured` without value disclosure, unavailable/locked backend mapping to `proxy_secret_unavailable`, and no plaintext fallback.
- [ ] **Step 3: Write the migration/audit tests.** Assert upgrade/downgrade, fixed action/outcome/error fields, and that config/password mutations never serialize password, proxy userinfo or arbitrary exception text.
- [ ] **Step 4: Run `uv run pytest tests/managed_proxy/test_settings.py tests/managed_proxy/test_credentials.py tests/db/test_migrations.py -q` and verify the new tests fail for missing modules/schema.**
- [ ] **Step 5: Implement the minimal models/services using `keyring` with the Windows Credential Locker backend and Linux Secret Service backend; reject plaintext/fail-back backends explicitly.**
- [ ] **Step 6: Run the focused tests, `uv run ruff check .` and `uv run mypy src`; expect all to pass.**
- [ ] **Step 7: Commit with `git commit -m "feat: persist managed proxy settings securely"`.**

### Task 2: Pinned assets, sing-box compiler and private runtime files

**Files:**
- Modify: `src/antigravity_proxy/paths.py`
- Create: `packaging/managed-proxy-assets.lock.json`
- Create: `src/antigravity_proxy/managed_proxy/assets.py`
- Create: `src/antigravity_proxy/managed_proxy/sing_box.py`
- Create: `src/antigravity_proxy/managed_proxy/runtime_files.py`
- Create: `tests/managed_proxy/test_assets.py`
- Create: `tests/managed_proxy/test_sing_box.py`
- Create: `tests/managed_proxy/test_runtime_files.py`

**Interfaces:**
- Produces: `AssetManifest.load()`, `AssetVerifier.verify(path, asset) -> Path`, and `SingBoxCompiler.compile(config, upstream_ips, platform) -> SecretDocument`.
- Produces: `PrivateRuntimeFiles.write_config(document) -> AsyncContextManager[Path]`, enforcing Windows current-user ACL or POSIX `0600` and unlinking immediately after helper readiness.
- Extends: `AppPaths.managed_proxy_assets`, `managed_proxy_runtime` and `managed_proxy_state` below the private data directory.

- [ ] **Step 1: Write the failing manifest tests.** Pin official `sing-box` `1.14.8` Windows/Linux amd64 sources and SHA-256 values copied from immutable release metadata, Wintun `0.14.1` with the Global Constraints hash, archive member names and expected installed hashes; reject unknown architecture, symlink/reparse point, non-regular file, wrong owner/mode and digest mismatch as `proxy_helper_invalid`.
- [ ] **Step 2: Write failing config-compiler tests.** Define `compile(config: ManagedProxyConfig, password: str | None, upstream_ips: tuple[IPv4Address | IPv6Address, ...], platform: Literal["linux", "win32"]) -> SecretDocument`; assert one TUN inbound, one SOCKS5 mixed-upstream outbound, one direct outbound only for loopback/LAN/management/current upstream IPs, one block outbound, remote DNS through SOCKS, `auto_route=true`, `strict_route=true`, Linux `auto_redirect=true`, and all remaining public traffic through SOCKS.
- [ ] **Step 3: Add compiler cases for percent-encoded username/password, IPv6 literals, multiple pinned answers and rejection of an upstream address equal to the TUN endpoint; assert `repr`, logs and raised errors contain no password or userinfo.**
- [ ] **Step 4: Add crash-recovery tests for stale config deletion, POSIX `0600`, Windows ACL adapter calls, atomic replacement and cleanup after cancellation/helper-ready.**
- [ ] **Step 5: Run `uv run pytest tests/managed_proxy/test_assets.py tests/managed_proxy/test_sing_box.py tests/managed_proxy/test_runtime_files.py -q`; expect missing implementation failures.**
- [ ] **Step 6: Implement the manifest, compiler and private-file lifecycle without downloading at runtime or selecting a latest release.**
- [ ] **Step 7: Run focused tests plus static checks; commit with `git commit -m "feat: pin and compile managed tunnel assets"`.**

### Task 3: Generation-safe tunnel state machine and health probes

**Files:**
- Create: `src/antigravity_proxy/managed_proxy/platforms/__init__.py`
- Create: `src/antigravity_proxy/managed_proxy/platforms/base.py`
- Create: `src/antigravity_proxy/managed_proxy/probes.py`
- Create: `src/antigravity_proxy/managed_proxy/manager.py`
- Create: `tests/managed_proxy/fakes.py`
- Create: `tests/managed_proxy/test_probes.py`
- Create: `tests/managed_proxy/test_manager.py`

**Interfaces:**
- Produces: `TunnelPlatform.preflight/start/route_probe/dns_probe/stop`, `TunnelProcess.wait_ready()/wait()/terminate()`, and `AgyProcessGuard.install(executable)/reconcile()/remove()` protocols.
- Produces: async `ManagedTunnelManager.start() -> None`, `close() -> None`, `status() -> ManagedProxySnapshot`, `test_upstream(candidate: ManagedProxyConfig, password: str | None = None) -> ProbeSummary`, `apply(candidate: ManagedProxyConfig, password: str | None, confirm_global_route: bool) -> ManagedProxySnapshot`, `disable() -> ManagedProxySnapshot`, and `retry() -> ManagedProxySnapshot`.
- Produces: `ManagedTunnelManager.register(participant: FailClosedParticipant) -> Callable[[], None]` and `AgyNetworkGate.acquire(purpose: AgyPurpose) -> AsyncContextManager[AgyExecutionLease]`; `AgyPurpose` is the literal set `detect|install|update|login|models|usage|acp`.
- Consumes: `FailClosedParticipant.proxy_lost(code: ProxyErrorCode, generation: int) -> Awaitable[None]` and waits for every participant before tunnel teardown. The lease contains only redacted generation metadata plus a `repr=False` child environment and explicit HTTP proxy URL.

- [ ] **Step 1: Write deterministic state tests for `disabled -> starting -> verifying -> ready`, startup restoration, idempotent concurrent start/stop/retry, candidate validation failure, secret deletion/replacement, helper exit, privilege failure, route failure, DNS failure, Google failure and route-restore `error`; assert each transition emits the fixed redacted audit action/outcome/error.**
- [ ] **Step 2: Write lease race tests.** A lease acquired before a generation loss is revoked and its registered child is killed; a waiter after suspension receives the fixed proxy error; recovery increments generation and never replays the old callback/input.
- [ ] **Step 3: Write probe tests proving upstream-only test never starts TUN or changes routes; full readiness resolves only the configured hostname before TUN, checks the actual target route, performs DNS evidence and clears all proxy variables for the HTTPS probe.**
- [ ] **Step 4: Pin failure policy tests: helper/route/DNS/TLS/auth/refused failures suspend immediately; a probe timeout gets one retry after two seconds and the second timeout suspends; a candidate-config switch validates before replacement and remains suspended on failure rather than falling back to direct; status exposes only phase, code, timestamps, durations, helper version and boolean subchecks.**
- [ ] **Step 5: Run `uv run pytest tests/managed_proxy/test_probes.py tests/managed_proxy/test_manager.py -q`; expect missing implementation failures.**
- [ ] **Step 6: Implement the singleton state machine, periodic 30-second monitor, generation lock and fail-closed ordering.**
- [ ] **Step 7: Run focused tests 100 times for race stability, then static checks; commit with `git commit -m "feat: supervise managed tunnel state"`.**

### Task 4: Linux network-namespace adapter

**Files:**
- Create: `src/antigravity_proxy/managed_proxy/platforms/linux.py`
- Create: `tests/managed_proxy/test_linux_platform.py`
- Create: `tests/integration/test_managed_tun_linux.py`
- Modify: `pyproject.toml`

**Interfaces:**
- Implements: `TunnelPlatform` for Linux using one `sing-box` child in the Proxy process's network namespace.
- Produces: Linux route/interface evidence and actionable fixed errors for missing `/dev/net/tun`, missing `CAP_NET_ADMIN`, unsafe helper permissions and route cleanup failure.

- [ ] **Step 1: Write failing adapter tests with injected filesystem, capability, command and netlink fakes.** Prove disabled mode performs zero privileged calls; enabled mode validates `/dev/net/tun`, helper identity/capability, pinned upstream exclusions, TUN route and remote-DNS evidence.
- [ ] **Step 2: Add lifecycle tests for helper ready/exit/hang, cancellation, SIGKILL fallback, route cleanup and a hostname whose refreshed answer changes from IPv4 to IPv6.**
- [ ] **Step 3: Add an opt-in `managed_tun_linux` integration mark that enters an isolated network namespace, runs a fake SOCKS5 upstream and proves default traffic uses TUN while the upstream address remains direct.**
- [ ] **Step 4: Run unit tests and verify the opt-in test skips with a precise prerequisite message on ordinary development hosts.**
- [ ] **Step 5: Implement route/interface inspection with `pyroute2` (Linux-only dependency) and fixed `sing-box` argument arrays; never shell-build commands from user input and never mount/connect to the Docker socket.**
- [ ] **Step 6: Run unit/static checks; commit with `git commit -m "feat: add linux managed tun adapter"`.**

### Task 5: Windows route, Wintun and per-program fail-closed adapter

**Files:**
- Create: `src/antigravity_proxy/managed_proxy/platforms/windows.py`
- Create: `src/antigravity_proxy/managed_proxy/windows_firewall.py`
- Create: `src/antigravity_proxy/managed_proxy/windows_job.py`
- Create: `tests/managed_proxy/test_windows_platform.py`
- Create: `tests/managed_proxy/test_windows_firewall.py`
- Create: `tests/integration/test_managed_tun_windows.py`

**Interfaces:**
- Implements: `TunnelPlatform` and `AgyProcessGuard` for Windows; firewall methods accept only a verified absolute `agy.exe`, generated rule-group identifier, Wintun interface LUID and enumerated non-Wintun interface aliases.
- Produces: a Job Object owner for `sing-box`, explicit route restoration evidence and fixed remediation codes without emitting PowerShell/netsh stdout.

- [ ] **Step 1: Write failing pure tests for non-admin preflight, Wintun extraction/hash, default-route capture, upstream/LAN exclusions, `GetBestRoute2` evidence and verified restoration.**
- [ ] **Step 2: Write firewall tests proving block rules target only the canonical `agy.exe`, cover every active non-Wintun interface, stay installed through process-tree termination, and are removed only after all known descendants exit.**
- [ ] **Step 3: Add interface-change tests: a new/renamed/removed physical interface suspends the manager before rule reconciliation and requires full route/DNS/HTTPS reverification; unrelated executable paths never receive rules.**
- [ ] **Step 4: Add opt-in native tests for Wintun creation, route change/restore and Job termination, skipped with explicit admin/VM prerequisites elsewhere.**
- [ ] **Step 5: Implement route, interface and Job Object behavior with typed `ctypes` Windows API wrappers. Implement firewall mutations with the absolute system Windows PowerShell binary and fixed `New-NetFirewallRule`/`Remove-NetFirewallRule` argument arrays using `-NoProfile -NonInteractive`; validate every program path/interface value first and discard command output.**
- [ ] **Step 6: Run Windows unit/static tests; commit with `git commit -m "feat: add windows managed tun guard"`.**

### Task 6: Gate every agy process and installer path

**Files:**
- Create: `src/antigravity_proxy/agy/environment.py`
- Create: `src/antigravity_proxy/agy/process_registry.py`
- Modify: `src/antigravity_proxy/agy/types.py`
- Modify: `src/antigravity_proxy/agy/commands.py`
- Modify: `src/antigravity_proxy/agy/locator.py`
- Modify: `src/antigravity_proxy/agy/manager.py`
- Modify: `src/antigravity_proxy/agy/login.py`
- Modify: `src/antigravity_proxy/acp/process.py`
- Modify: `tests/agy/test_locator.py`
- Modify: `tests/agy/test_manager.py`
- Modify: `tests/agy/test_login.py`
- Modify: `tests/acp/test_process.py`
- Modify: `tests/acp/test_workspace_client.py`
- Create: `tests/integration/test_managed_proxy_agy_lifecycle.py`

**Interfaces:**
- Produces: `AgyEnvironmentProvider.acquire(purpose: AgyPurpose) -> AsyncContextManager[AgyExecutionLease]`, delegating to `AgyNetworkGate`, and async `AgyProcessRegistry.stop_generation(generation: int) -> None`.
- Changes: `download_installer(url, destination, *, proxy: str | None, transport=None, deadline=30)` and keeps `trust_env=False`.
- Changes: locator probe/discovery, install/update/read-only, login and ACP service spawn must all hold a lease until the complete child tree is reaped.

- [ ] **Step 1: Write failing parameterized tests proving `--version`, `acp --help`, installer HTTP, installer script, `update`, `acp --login`, `acp --process-per-session --sandbox`, `models` and `/usage` receive the same managed environment/generation when enabled and no ambient proxy variables when disabled.**
- [ ] **Step 2: Assert URL-encoded credentials appear only in `repr=False` lease fields, `httpx` receives an explicit proxy with `trust_env=False`, and normalized `DomainError` values never include the URL or child output.**
- [ ] **Step 3: Write fail-closed integration races for install/login/read-only/ACP startup versus generation loss; assert the process registry reaps descendants, the Windows guard remains until reap completes and no old task restarts after recovery.**
- [ ] **Step 4: Extend Agent terminal tests to reject inherited ambient or managed proxy variables while preserving the existing reviewed terminal environment behavior.**
- [ ] **Step 5: Run all listed tests and verify they fail before integration.**
- [ ] **Step 6: Implement the provider/registry and refactor every call site; map gate failures to `proxy_disabled`, `proxy_configuration_error`, `proxy_secret_unavailable`, `proxy_privilege_required`, `proxy_helper_invalid`, `proxy_upstream_unreachable`, `proxy_tun_failed`, `proxy_route_failed`, `proxy_dns_failed`, `proxy_google_probe_failed` or `proxy_lost`.**
- [ ] **Step 7: Run `uv run pytest tests/agy tests/acp tests/integration/test_managed_proxy_agy_lifecycle.py -q` plus static checks; commit with `git commit -m "feat: gate agy lifecycle on managed proxy"`.**

### Task 7: Administrative API and application lifecycle

**Files:**
- Create: `src/antigravity_proxy/api/admin/managed_proxy.py`
- Modify: `src/antigravity_proxy/main.py`
- Modify: `src/antigravity_proxy/api/admin/__init__.py`
- Create: `tests/api/test_admin_managed_proxy.py`
- Create: `tests/integration/test_managed_proxy_lifespan.py`
- Modify: `tests/test_logging.py`

**Interfaces:**
- Produces: authenticated `GET /admin/api/managed-proxy`; `PATCH /config`; `PUT /password`; `DELETE /password`; `POST /test`; `POST /enable`; `POST /disable`; and `POST /retry`.
- Returns: `ManagedProxyPublicConfig` plus redacted `ManagedProxySnapshot`; no endpoint returns a password, proxy URL with userinfo, raw probe body, external IP or generated `sing-box` document.
- Lifespan: constructs one manager, registers login/ACP/process participants, restores only when persisted `enabled=true`, and shuts down `agy` before helper/routes.

- [ ] **Step 1: Write failing API tests for admin session/CSRF, strict payloads, one-time password writes, read redaction, upstream-only test, Windows global-route confirmation, enable/disable/retry conflicts and fixed error responses.**
- [ ] **Step 2: Write lifespan tests proving disabled startup works without keyring/privilege/TUN, enabled startup attempts restoration, failed restoration stays suspended, and shutdown preserves Windows guard until all `agy` descendants are gone.**
- [ ] **Step 3: Add logging/caplog tests that seed distinctive username/password/probe text and assert it is absent from responses, logs, exception reprs and audit rows.**
- [ ] **Step 4: Run the focused tests and verify failure before routes/wiring exist.**
- [ ] **Step 5: Implement dependency-injectable platform/store/probe factories in `create_app` for tests while using platform defaults in production.**
- [ ] **Step 6: Run the full backend suite and static checks; commit with `git commit -m "feat: expose managed proxy administration"`.**

### Task 8: Scheduler, monitor and readiness composition

**Prerequisite:** Runtime plan Tasks 5 and 6 must exist first. If `src/antigravity_proxy/scheduler/` or `src/antigravity_proxy/agy/monitor.py` is absent, stop this plan here, execute those two approved runtime tasks, then resume with the same branch.

**Files:**
- Modify: `src/antigravity_proxy/scheduler/service.py`
- Modify: `src/antigravity_proxy/scheduler/models.py`
- Modify: `src/antigravity_proxy/agy/monitor.py`
- Modify: `src/antigravity_proxy/api/admin/agy.py`
- Modify: `tests/scheduler/test_service.py`
- Modify: `tests/agy/test_monitor.py`
- Modify: `tests/integration/test_runtime_gate.py`

**Interfaces:**
- Changes: `Scheduler.fail_for_outage(code: str, generation: int)` atomically fails running and queued tasks using the existing terminal-state compare-and-set, then calls `set_suspended(code)`.
- Produces: `AgyMonitor.runtime_readiness() -> RuntimeReadiness` combining tunnel network state, login state and quota state without treating quota exhaustion as tunnel failure.
- Consumes: manager transitions as a `FailClosedParticipant`; tunnel recovery clears only `proxy_*` suspension for new submissions and never mutates prior terminal rows.

- [ ] **Step 1: Add scheduler race tests for proxy loss versus complete/cancel/timeout; every task reaches one terminal state, all queued work fails immediately, running ACP is stopped and no prompt is replayed.**
- [ ] **Step 2: Add monitor tests for network-ready/auth-expired, network-ready/quota-exhausted, proxy-suspended/auth-unknown and restored network with old failed tasks unchanged.**
- [ ] **Step 3: Add admin/readiness assertions for separate route, DNS, HTTPS, helper, auth and quota subchecks with redacted fixed diagnostics.**
- [ ] **Step 4: Run focused tests, implement the participant and composed gate, then run the scheduler race suite 100 times.**
- [ ] **Step 5: Run the full Phase 2 suite; commit with `git commit -m "feat: suspend runtime on proxy loss"`.**

### Task 9: Mantine managed-proxy settings and status UI

**Prerequisite:** Execute after Phase 4 UI Tasks 1, 2 and 5 have created the shell, authentication client and settings/`agy` pages.

**Files:**
- Create: `web/src/features/managedProxy/api.ts`
- Create: `web/src/features/managedProxy/ManagedProxyPanel.tsx`
- Create: `web/src/features/managedProxy/ManagedProxyStatus.tsx`
- Create: `web/src/features/managedProxy/ManagedProxyPanel.test.tsx`
- Modify: `web/src/pages/SettingsPage.tsx`
- Modify: `web/src/pages/AgyPage.tsx`

**Interfaces:**
- Consumes: Task 7 routes and redacted public types.
- Produces: one responsive Mantine panel for config/password/test/enable/disable/retry plus subcheck status; it never stores a submitted password in TanStack Query cache or browser persistence.

- [ ] **Step 1: Write UI tests for disabled, password absent/present, upstream test failure, enabling, ready, suspended and route-restore error states; assert secret inputs clear after every mutation.**
- [ ] **Step 2: Add a Windows confirmation test whose copy explicitly states whole-machine default-route impact, and a Docker diagnostic test that explains missing `/dev/net/tun`/`NET_ADMIN` without suggesting a direct fallback.**
- [ ] **Step 3: Add 390 px and 1440 px Playwright checks for long hostnames/error codes, keyboard flow, dark/light/system themes and no page-wide overflow.**
- [ ] **Step 4: Implement using Mantine form/layout/status primitives and the shared authenticated API client; do not add page-level handwritten layout CSS.**
- [ ] **Step 5: Run frontend unit/type/lint/browser checks; commit with `git commit -m "feat: add managed proxy settings ui"`.**

### Task 10: Linux Docker delivery and destructive network gate

**Prerequisite:** Coordinate with Phase 4 delivery Task 8. If the base `Dockerfile`, `compose.yml` and `deploy/docker/entrypoint.sh` do not exist, create them according to that task and include its persistence/keyring assertions in this commit rather than creating a second deployment stack.

**Files:**
- Modify: `Dockerfile`
- Modify: `compose.yml`
- Create: `compose.managed-tun.yml`
- Modify: `deploy/docker/entrypoint.sh`
- Create: `deploy/docker/managed-proxy-check.py`
- Modify: `deploy/docker/README.md`
- Create: `tests/packaging/test_managed_tun_compose.py`
- Create: `tests/system/test_managed_tun_docker.py`
- Create: `docs/deployment/evidence/managed-tun-linux.md`

**Interfaces:**
- Default Compose grants no TUN device/capability. The explicit override adds `/dev/net/tun` and `NET_ADMIN` only to the Proxy container, uses the pinned `sing-box` artifact and retains the non-root application UID plus persistent Secret Service/keyring.
- The system test accepts a deployer-supplied mixed upstream address and never discovers or changes the upstream process.

- [ ] **Step 1: Write static tests proving the default compose has no TUN privilege, the override adds only the required device/capability, no Docker socket/real secret/`agy` binary is embedded, the helper version/digest is pinned and all existing DB/CLI/keyring/workspace volumes remain.**
- [ ] **Step 2: Build/start without the override; prove disabled Proxy readiness works and enabling returns `proxy_privilege_required` without route changes.**
- [ ] **Step 3: Build/start with the override and prove only the container namespace route changes, helper capability is unavailable to the Python app process, upstream IP stays direct, DNS/Google probes use TUN, login and `/usage` work, and ACP plus an internal network tool succeed.**
- [ ] **Step 4: Disconnect the mixed upstream and capture sanitized route/traffic counters proving immediate `agy` termination, failed running/queued tasks and no direct public egress; reconnect and prove only a new task runs.**
- [ ] **Step 5: Recreate/restart the container and prove enabled config, proxy secret, keyring login and `/usage` recover; record Docker/Compose/image/helper/agy versions and pass/fail evidence without account or proxy credentials.**
- [ ] **Step 6: Run packaging tests and the full backend suite; commit with `git commit -m "build: add managed tun docker profile"`.**

### Task 11: Windows single-EXE assets, VM gate and recovery documentation

**Prerequisite:** Coordinate with Phase 4 delivery Task 7. Extend its PyInstaller spec/build rather than adding another Windows artifact.

**Files:**
- Modify: `packaging/antigravity-proxy.spec`
- Modify: `packaging/windows/build.ps1`
- Create: `packaging/windows/fetch-managed-proxy-assets.ps1`
- Create: `packaging/windows/Test-ManagedTunnel.ps1`
- Modify: `docs/deployment/windows.md`
- Create: `docs/deployment/evidence/managed-tun-windows.md`
- Create: `tests/packaging/test_managed_proxy_frozen.py`

**Interfaces:**
- Produces: one user-visible `AntigravityProxy.exe` with compressed, hash-verified `sing-box`/Wintun resources; first enable extracts verified ordinary files to the private data directory and requests elevation only for the enable action.
- The VM script accepts an explicit mixed upstream and verified `agy.exe`; it records only sanitized statuses, route/interface identifiers and traffic counts.

- [ ] **Step 1: Add frozen-resource tests for exact manifest versions/hashes, read-only/non-ASCII EXE path, private extraction, tamper rejection and no extraction/elevation while disabled.**
- [ ] **Step 2: Build the EXE, start it unprivileged with proxy disabled and prove ordinary admin/login pages remain available without route/driver changes.**
- [ ] **Step 3: In a clean Windows VM, enable with explicit confirmation and prove Wintun/default route/DNS/Google checks, `agy acp --login`, `/usage`, normal ACP and an internal network tool.**
- [ ] **Step 4: Add/remove a physical interface and disconnect the upstream; prove the per-program rules cover only canonical `agy.exe`, the full known process tree exits, unrelated applications keep network access and no `agy` direct public traffic escapes.**
- [ ] **Step 5: Restore upstream, confirm only new work runs, then restart Proxy and Windows; after user login/start, prove config, proxy secret, CLI login and `/usage` recover. Force a route-restore failure once and verify state remains `error` with documented manual remediation.**
- [ ] **Step 6: Record sanitized OS/build/helper/agy versions and evidence, run Windows packaging/backend checks, secret-scan the EXE/extracted support output, and commit with `git commit -m "build: embed managed tun in windows executable"`.**

### Task 12: Credential binding, clone isolation and downgrade safety

**Prerequisite:** Final whole-plan review and its one fix wave completed through `c7291d5`; Task 12 is the explicitly authorized residual security task for the load-bearing findings that remained after the final re-review.

**Files:**
- Modify: `docs/superpowers/specs/2026-12-07-managed-tun-proxy-design.md`
- Modify: `migrations/versions/0007_proxy_installation.py`
- Modify: `src/antigravity_proxy/managed_proxy/credentials.py`
- Modify: `src/antigravity_proxy/managed_proxy/settings.py`
- Modify: `src/antigravity_proxy/managed_proxy/manager.py`
- Modify as required: `src/antigravity_proxy/main.py`
- Modify: `tests/managed_proxy/test_credentials.py`
- Modify: `tests/managed_proxy/test_manager.py`
- Modify: `tests/db/test_migrations.py`
- Modify: `docs/deployment/windows.md`
- Modify: `deploy/docker/README.md`

**Interfaces:**
- Persists one non-secret `managed_proxy.installation` JSON record containing `installation_id` as a UUID string and `data_dir_fingerprint` as a lowercase full SHA-256 of the canonical data directory.
- The public/private configuration reference remains exactly `managed-proxy-upstream`; the native keyring item is namespaced by the complete installation ID and data-directory fingerprint.
- Produces async `ManagedProxySettingsService.ensure_credential_binding() -> CredentialBinding`, called before configuration writer scopes or secret reads. Secret lookup itself is read-only with respect to SQLite.
- A canonical data-directory mismatch rotates the binding and makes the namespaced password unavailable until explicit password entry. It never reads, copies, claims or deletes the legacy shared item.

- [ ] **Step 1: Write failing binding tests.** Cover two independent data directories, a live database clone, a moved database, case/junction aliases of the same directory, concurrent first start and restart stability. Assert clones/moves cannot read, replace or clear the source secret and remain suspended until password re-entry.
- [ ] **Step 2: Write failing legacy and transaction tests.** Prove an old shared item is never automatically read or deleted, stale databases cannot claim it, and `test_upstream` with an upgraded password reference does not attempt a nested `BEGIN IMMEDIATE` or map a database lock to `proxy_upstream_unreachable`.
- [ ] **Step 3: Write failing migration tests.** Upgrade creates or preserves the binding, downgrade to `0006_task_lifecycle` retains the opaque row, and re-upgrade reuses exactly the same binding. The unknown row must remain harmless to the older schema.
- [ ] **Step 4: Implement canonical data-directory fingerprinting, binding rotation and fully namespaced native keyring items.** Resolve filesystem aliases before hashing, never persist the raw canonical path, and keep all diagnostics fixed and secret-free.
- [ ] **Step 5: Remove ambiguous automatic legacy adoption.** Existing upgraded deployments fail closed with `password_configured=false` until the user explicitly submits the password; document this one-time compatibility action for Windows and Docker.
- [ ] **Step 6: Move binding initialization outside every config writer and network-probe critical section.** Add race tests covering startup, password mutation, `test_upstream`, retry and restore.
- [ ] **Step 7: Run focused tests, then the full backend/frontend/static/offline-lock and packaging/actual-EXE matrix.** Keep real Linux Docker, elevated Windows and vendor-authenticated evidence marked pending.
- [ ] **Step 8: Commit with `git commit -m "fix: harden managed proxy credential binding"`.**

### Task 13: Close durable authority at final side-effect boundaries

**Prerequisite:** Task 12 reached its five-round breaker at `58b37ff`. The user explicitly authorized this residual task for the three real, load-bearing authority findings recorded in the SDD ledger. The Linux parked-descriptor identity fix is retained; native Linux, Docker, elevated Windows and vendor-authenticated gates remain release evidence, not substitutes for this task review.

**Files:**
- Modify: `docs/superpowers/specs/2026-12-07-managed-tun-proxy-design.md`
- Modify: `src/antigravity_proxy/managed_proxy/manager.py`
- Modify: `src/antigravity_proxy/managed_proxy/transitions.py`
- Modify as required: `src/antigravity_proxy/managed_proxy/audit.py`
- Modify: `src/antigravity_proxy/scheduler/service.py`
- Modify: `src/antigravity_proxy/acp/session.py`
- Modify: `src/antigravity_proxy/acp/client.py`
- Modify: `src/antigravity_proxy/main.py`
- Modify: `tests/managed_proxy/test_manager.py`
- Modify: `tests/managed_proxy/test_transitions.py`
- Modify: `tests/scheduler/test_service.py`
- Modify: `tests/acp/test_session.py`
- Modify: `tests/integration/test_managed_proxy_lifespan.py`

**Interfaces:**
- Add `ManagedTunnelManager.hold_admission(expected_generation: int) -> AbstractAsyncContextManager[None]`. It validates the exact admitted `RouteState` plus the expected in-memory generation under `ConfigTransitions.admission(...)` and keeps that writer open until the caller's real side effect has completed.
- `AgyExecutionLease` receives a zero-argument durable-authority context factory bound to its original generation/state. `AgyExecutionLease.child(...)` holds it across `launch()` and registration of the terminate/reap callback; a superseded lease raises the fixed proxy loss error before launch.
- Change `PromptAdmission` from a synchronous cached decision into an async authority context used by `AcpSession`/`_AdmittingWriter`. The context is entered before waiting for the SDK sender lock and remains held until the first prompt frame is written or definitively discarded; scheduler stop checks and `hold_admission(handle.generation)` are both inside it.
- Add `ConfigTransitions.stage_disable(...) -> Transition`, which reads config/generation, derives `enabled=False`, records the baseline and stages the transition in one writer transaction. Manager disable must not read a candidate before entering this operation.
- Add a final publication context on `ConfigTransitions` that validates the exact `RouteState`, adds the success audit event with `add_event(...)`, and yields for in-memory ready/disabled admission while the same writer is held. A superseded attempt writes no success event.

- [ ] **Step 1: Write failing ACP wire and retained-lease tests.** Gate the SDK sender lock, commit a new generation after ACP allocation and prove a reused session sends no prompt frame. Commit a new generation after acquiring a lease and prove `lease.child(...)` never calls `launch`. Cover queued/running terminal uniqueness, sender cancellation and child terminate/reap registration.
- [ ] **Step 2: Run the ACP/scheduler/manager RED set.** Run the named tests in `tests/acp/test_session.py`, `tests/scheduler/test_service.py`, `tests/integration/test_managed_proxy_lifespan.py` and `tests/managed_proxy/test_manager.py`; expect failures showing a stale wire write and stale child launch, not fixture or timeout errors.
- [ ] **Step 3: Implement durable side-effect contexts.** Thread `hold_admission` through `main.py`, scheduler, ACP session/client and `AgyExecutionLease`. Keep the authority context alive while waiting for the SDK sender lock and through the synchronous transport write; release it before awaiting the model response. Preserve the existing sync `network_admission()` only as an early/cached rejection path.
- [ ] **Step 4: Write failing atomic-disable and audit-order tests.** Pause between the old candidate read/stage boundary and commit a direct settings update; assert disable preserves every newer field or fails without overwrite. Supersede enable and disable immediately before success publication; assert the attempt records no success and never produces both success and failure.
- [ ] **Step 5: Run the transitions/manager RED set.** Run the named tests in `tests/managed_proxy/test_transitions.py` and `tests/managed_proxy/test_manager.py`; expect the stale candidate overwrite and premature success audit to fail for the reviewed implementation.
- [ ] **Step 6: Implement atomic stage and publication.** Build the disable candidate and baseline in `stage_disable` under one writer. Move success audit insertion, final exact authority validation and in-memory admission publication into one writer checkpoint. Pre-upgrade transitions without the required baseline remain fail closed and require explicit restaging.
- [ ] **Step 7: Run targeted GREEN and race regressions.** Include ACP reuse, sender-lock cancellation, existing-session allocation, old lease child launch, direct config A→B→A, disable read/stage, success-audit supersession, route restoration, credential repair/journal and Linux/Windows SQLite identity tests.
- [ ] **Step 8: Run the complete backend/packaging matrix with the rebuilt Windows EXE, frontend unit/lint/typecheck, Chrome Playwright, Ruff/format, Windows and Linux-target mypy, offline lock, shell syntax, tracked-secret and artifact/SQLite scans.** Keep native Linux SQLite, real Linux Docker, elevated Windows and vendor-authenticated evidence explicitly pending.
- [ ] **Step 9: Commit with `git commit -m "fix: close managed proxy authority boundaries"`.**

## Final Verification

- [ ] Run `uv run pytest -q`, `uv run ruff check .` and `uv run mypy src` on the completed backend.
- [ ] Run the Phase 4 frontend unit, type, lint and Playwright matrix after Task 9.
- [ ] Run Docker static/package tests on every change; run destructive Linux and Windows gates only in isolated disposable environments with an explicit upstream.
- [ ] Verify `git grep` and artifact/support-bundle scans contain no test canary password, proxy userinfo, OAuth material or generated runtime config.
- [ ] Hand the two evidence documents and exact passing commands to Phase 4 Task 9, which owns `README.md`, `docs/operations.md` and compatibility/deployment release claims; do not mark managed TUN production-ready until both evidence documents pass.
