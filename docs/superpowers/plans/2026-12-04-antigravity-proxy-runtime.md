# AntigravityProxy Runtime Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Drive one installed Antigravity CLI account safely through ACP with installation/login management, three-way concurrency, fair queuing, workspace guards, health and quota suspension.

**Architecture:** An `AgyManager` owns CLI discovery and one ACP supervisor. The official `agent-client-protocol` Python SDK supplies v1 schema and stdio transport; a Proxy ACP client implements filesystem, terminal, permission and elicitation callbacks. A fair in-memory scheduler runs at most three turns while durable task rows describe state.

**Tech Stack:** Phase 1 stack, `agent-client-protocol` v1 stable release, asyncio subprocesses, psutil, pytest fake ACP agent, Docker/D-Bus/Secret Service spike scripts.

**Spec:** `docs/superpowers/specs/2026-12-04-antigravity-proxy-design.md`

## Global Constraints

- One `agy` account; Proxy never reads or stores OAuth tokens.
- CLI calls use an absolute executable path and a dedicated persistent CLI home.
- Default global concurrency is 3; fair per-key FIFO queue timeout is 10 minutes.
- Quota exhaustion rejects new work and fails all queued work immediately; running work continues.
- Directory policy is a trusted-user guardrail, not an adversarial shell sandbox.
- Ordinary requests cancel on disconnect; background Responses are allowed to continue.

## Review Focus

- ACP emits malformed/out-of-order updates or exits mid-turn: one task fails without corrupting siblings (Task 3).
- Cancellation races with normal completion: exactly one terminal state and one audit completion event wins (Task 5).
- One API key floods the queue: another key receives the next available fair slot (Task 5).
- Quota becomes exhausted between dequeue and ACP start: the task fails before the first prompt is sent (Task 6).
- Symlink target changes after validation: permission callbacks re-resolve the path at use time (Task 4).

## File Map

- `src/antigravity_proxy/agy/`: CLI discovery, fixed command construction, install/update/login, parsing and monitor.
- `src/antigravity_proxy/acp/`: official SDK client callbacks, subprocess supervisor, session and normalized runtime events.
- `src/antigravity_proxy/scheduler/`: fair in-memory queue and durable task transitions.
- `src/antigravity_proxy/security/workspace_policy.py`: use-time canonical path guardrail shared by ACP callbacks.
- `src/antigravity_proxy/api/admin/agy*.py`: authenticated lifecycle and diagnostic routes only.
- `deploy/keyring-spike/`: disposable proof that container login survives restart; promoted into Phase 4 only after it passes.
- `tests/agy`, `tests/acp`, `tests/scheduler`: fake-process and deterministic-clock tests; real `agy` remains opt-in.

---

### Task 1: `agy` discovery, status, install and update

**Files:**
- Create: `src/antigravity_proxy/agy/types.py`
- Create: `src/antigravity_proxy/agy/locator.py`
- Create: `src/antigravity_proxy/agy/manager.py`
- Create: `src/antigravity_proxy/agy/commands.py`
- Create: `tests/agy/test_locator.py`
- Create: `tests/agy/test_manager.py`

**Interfaces:**
- Consumes: `AppPaths`, settings and CLI snapshot repository.
- Produces: `AgyLocator.discover(explicit_path) -> AgyInstallation | None`, `AgyManager.status() -> AgyStatus`, `install(progress)`, `update(progress)`, `list_models() -> list[AgyModel]`, `run_readonly(args, timeout) -> CommandResult`.

- [ ] **Step 1: Write locator tests for explicit path, managed path, PATH, Windows/Linux defaults, invalid binary and absolute-path persistence.**
- [ ] **Step 2: Write fake-process tests for `--version`, `acp --help`, install progress, update failure and log redaction.**
- [ ] **Step 3: Implement platform command builders without `shell=True`; download/execute only fixed official installer URLs after admin confirmation.**
- [ ] **Step 4: Run `uv run pytest tests/agy/test_locator.py tests/agy/test_manager.py -v`, Ruff and mypy.**
- [ ] **Step 5: Commit with `git commit -m "feat: manage antigravity cli lifecycle"`.**

### Task 2: Remote login and Docker keyring proof

**Files:**
- Create: `src/antigravity_proxy/agy/login.py`
- Create: `src/antigravity_proxy/api/admin/agy_login.py`
- Create: `tests/agy/test_login.py`
- Create: `deploy/keyring-spike/Dockerfile`
- Create: `deploy/keyring-spike/entrypoint.sh`
- Create: `deploy/keyring-spike/README.md`

**Interfaces:**
- Consumes: absolute `agy` path, admin WebSocket session and persistent CLI home.
- Produces: `AgyLoginSession.start()`, `events() -> AsyncIterator[LoginEvent]`, `submit_code(code)`, `cancel()`, with only URL/prompt/status events exposed.

- [ ] **Step 1: Write PTY/process tests for URL detection, one-time code forwarding, timeout, cancellation, concurrent-login rejection and secret-free logs.**
- [ ] **Step 2: Implement the authenticated WebSocket route and login session state machine; never persist terminal input or OAuth artifacts.**
- [ ] **Step 3: Build the Linux spike with D-Bus and a Secret Service daemon, a persistent keyring volume and a Docker secret for keyring unlock material.**
- [ ] **Step 4: Manually verify `agy acp --login`, container restart and silent authenticated `/usage`; record exact commands and results in the spike README. If this fails, stop Phase 2 and document the blocker rather than adding OAuth storage.**
- [ ] **Step 5: Run login tests and secret scans; commit with `git commit -m "spike: verify persistent agy container login"`.**

### Task 3: ACP process and session manager

**Files:**
- Create: `src/antigravity_proxy/acp/client.py`
- Create: `src/antigravity_proxy/acp/process.py`
- Create: `src/antigravity_proxy/acp/session.py`
- Create: `src/antigravity_proxy/acp/events.py`
- Create: `tests/fixtures/fake_acp_agent.py`
- Create: `tests/acp/test_process.py`
- Create: `tests/acp/test_session.py`

**Interfaces:**
- Consumes: `AgyInstallation.executable`, resolved workspace and official ACP v1 SDK.
- Produces: `AcpProcessManager.start()`, `stop()`, `create_session(cwd, model, effort) -> AcpSession`, `resume_session(id)`, `AcpSession.prompt(content) -> AsyncIterator[RuntimeEvent]`, `cancel()`.

- [ ] **Step 1: Write fake-agent tests for initialize, new/resumed session, text deltas, usage, tool updates, elicitation, cancellation, malformed update and process crash.**
- [ ] **Step 2: Run the ACP tests and verify missing manager failures.**
- [ ] **Step 3: Implement the official SDK client and spawn `agy acp --process-per-session --sandbox`; normalize SDK updates to runtime events.**
- [ ] **Step 4: Add bounded restart/backoff and ensure a crash fails in-flight sessions without replay.**
- [ ] **Step 5: Run ACP tests, Ruff and mypy; commit with `git commit -m "feat: add acp session runtime"`.**

### Task 4: Workspace filesystem, terminal and permission callbacks

**Files:**
- Create: `src/antigravity_proxy/acp/workspace_client.py`
- Create: `src/antigravity_proxy/security/workspace_policy.py`
- Create: `tests/acp/test_workspace_client.py`
- Create: `tests/security/test_workspace_policy.py`

**Interfaces:**
- Consumes: `ResolvedWorkspace` and ACP client callback types.
- Produces: `WorkspacePolicy.resolve(path) -> Path`, `allows(path, operation) -> bool`, `WorkspaceAcpClient.read_text_file`, `write_text_file`, `create_terminal`, `request_permission`, and elicitation-to-assistant event conversion.

- [ ] **Step 1: Write failing tests for read/write inside root, traversal, absolute outside path, symlink swap, Windows case/drive normalization and terminal cwd outside root.**
- [ ] **Step 2: Write permission tests asserting allowed in-root requests auto-approve, outside requests deny, and elicitation produces a terminal assistant question event.**
- [ ] **Step 3: Implement callbacks with use-time realpath checks and bounded terminal output; do not attempt adversarial command parsing.**
- [ ] **Step 4: Run both test files plus ACP session tests; commit with `git commit -m "feat: enforce acp workspace guardrails"`.**

### Task 5: Fair scheduler and task lifecycle

**Files:**
- Create: `src/antigravity_proxy/scheduler/models.py`
- Create: `src/antigravity_proxy/scheduler/fair_queue.py`
- Create: `src/antigravity_proxy/scheduler/service.py`
- Create: `tests/scheduler/test_fair_queue.py`
- Create: `tests/scheduler/test_service.py`

**Interfaces:**
- Consumes: ACP session manager and task repository.
- Produces: `Scheduler.submit(TaskSpec) -> TaskHandle`, `TaskHandle.events()`, `cancel(reason)`, `Scheduler.set_suspended(reason)`, `snapshot() -> SchedulerSnapshot`.

- [ ] **Step 1: Write deterministic-clock tests for three running tasks, fourth queued, per-key round-robin fairness, 10-minute timeout, queued disconnect and bounded queue.**
- [ ] **Step 2: Write race tests for cancel-versus-complete, Proxy restart marking queued/running rows interrupted, and background task surviving client disconnect.**
- [ ] **Step 3: Implement the in-memory fair queue and durable transitions with a single terminal-state compare-and-set.**
- [ ] **Step 4: Run scheduler tests 100 times for race stability, then the Phase 2 suite.**
- [ ] **Step 5: Commit with `git commit -m "feat: schedule agent tasks fairly"`.**

### Task 6: Models, health, usage and quota suspension

**Files:**
- Create: `src/antigravity_proxy/agy/parsers.py`
- Create: `src/antigravity_proxy/agy/monitor.py`
- Create: `src/antigravity_proxy/api/admin/agy.py`
- Create: `tests/agy/test_parsers.py`
- Create: `tests/agy/test_monitor.py`
- Create: `tests/integration/test_runtime_gate.py`

**Interfaces:**
- Consumes: `AgyManager.run_readonly`, scheduler and model alias service.
- Produces: tolerant `parse_models(raw)`, `parse_usage(raw) -> UsageSnapshot`, `AgyMonitor.probe()`, periodic 15-minute probe, manual refresh and scheduler suspension state.

- [ ] **Step 1: Add golden fixtures for current `agy models` and `/usage` JSON plus unknown fields, missing fields, malformed output, auth failure and exhausted/restored quotas.**
- [ ] **Step 2: Implement tolerant parsers that retain raw JSON and structured diagnostics.**
- [ ] **Step 3: Write monitor tests proving exhausted quota fails queued work immediately, blocks dequeue, preserves running work and auto-resumes only new work after reset.**
- [ ] **Step 4: Implement monitor/admin routes and alias stale-state updates.**
- [ ] **Step 5: Add an integration test using the fake ACP agent for queue, prompt, internal tool event, cancellation and quota suspension.**
- [ ] **Step 6: Run all backend checks and an opt-in real-`agy` smoke test; commit with `git commit -m "feat: monitor agy health and quota"`.**
