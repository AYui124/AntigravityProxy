# AntigravityProxy Compatibility APIs Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Expose the approved OpenAI Responses, Chat Completions, Files/Models and Anthropic Messages surfaces on top of the shared Agent runtime.

**Architecture:** Protocol routers parse vendor request models into one normalized request and stream one normalized event sequence back through vendor-specific encoders. A durable audit/Response store records full content for 30 days and aggregate usage indefinitely. Official SDK contract tests are the compatibility authority.

**Tech Stack:** Phase 1/2 stack, official OpenAI Python and Node SDKs, official Anthropic Python and TypeScript SDKs, SSE-Starlette or FastAPI streaming responses, Pillow/filetype for attachment validation, HTTPX hardened downloader.

**Spec:** `docs/superpowers/specs/2026-12-04-antigravity-proxy-design.md`

## Global Constraints

- Client-defined tools/functions are rejected explicitly and never sent to `agy`.
- Responses state is retained 30 days by default; `store:false` disables API retrieval/continuation but not local 30-day admin audit.
- Chat Completions and Anthropic Messages remain stateless from the protocol perspective.
- Attachments and Response objects are owned by one API key and cannot cross keys.
- Internal Agent tools are audit events, never client-executable tool calls.
- Contract baseline is OpenAI Python/Node and Anthropic Python/TypeScript SDKs pinned at implementation time.

## Review Focus

- Client disconnect occurs between final delta and terminal event: no duplicate completion and ordinary work is canceled (Tasks 4-6).
- `previous_response_id` chain forks and crosses API keys: valid forks work, cross-key references fail (Task 4).
- Remote attachment redirects from public to private IP: every hop is blocked (Task 3).
- Invalid UTF-8, oversized SSE event or binary tool output: stream emits a protocol error and audit remains valid (Tasks 1, 4-6).
- Usage arrives only in the final ACP event: SDK responses still expose correct totals and output-limit behavior is documented/tested (Tasks 4-7).

## File Map

- `src/antigravity_proxy/core/`: vendor-neutral content, request and event types.
- `src/antigravity_proxy/services/audit.py`: durable request/Response/tool/usage recording.
- `src/antigravity_proxy/files/`: key-owned storage, URL hardening and attachment materialization.
- `src/antigravity_proxy/protocols/openai/`: Responses and Chat schema/adapter code, without HTTP dependencies.
- `src/antigravity_proxy/protocols/anthropic/`: Messages schema/adapter code, without HTTP dependencies.
- `src/antigravity_proxy/api/public/`: authentication, errors and thin vendor endpoints.
- `tests/contracts/`: official SDK black-box contracts; adapter unit tests live under `tests/protocols/`.

---

### Task 1: Normalized requests, events and audit store

**Files:**
- Create: `src/antigravity_proxy/core/content.py`
- Create: `src/antigravity_proxy/core/requests.py`
- Create: `src/antigravity_proxy/core/events.py`
- Create: `src/antigravity_proxy/services/audit.py`
- Create: `tests/core/test_normalized_models.py`
- Create: `tests/services/test_audit.py`

**Interfaces:**
- Consumes: runtime `TaskSpec`, `RuntimeEvent` and Phase 1 repositories.
- Produces: `NormalizedRequest`, `ContentBlock`, `NormalizedEvent`, `AuditService.start(request) -> AuditHandle`, `append(event)`, `finish(result)`, and `UsageTotals`.

- [ ] **Step 1: Write model round-trip tests for text, image, file, developer/system messages, metadata and unknown content rejection.**
- [ ] **Step 2: Write audit tests for full content, tool timeline, usage, interrupted tasks, idempotent finish and API-key ownership.**
- [ ] **Step 3: Implement immutable Pydantic domain models and transactional audit methods.**
- [ ] **Step 4: Run core/audit tests, Ruff and mypy; commit with `git commit -m "feat: normalize requests and audit events"`.**

### Task 2: Public API authentication, models and vendor errors

**Files:**
- Create: `src/antigravity_proxy/api/public/dependencies.py`
- Create: `src/antigravity_proxy/api/public/models.py`
- Create: `src/antigravity_proxy/api/public/errors.py`
- Create: `tests/api/public/test_auth_models_errors.py`

**Interfaces:**
- Consumes: API key and model alias services.
- Produces: `require_openai_key`, `require_anthropic_key`, `RequestContext`, `GET /v1/models`, and `encode_openai_error`/`encode_anthropic_error`.

- [ ] **Step 1: Write tests for Bearer and `x-api-key`, disabled/unknown keys, request ID propagation, enabled aliases and stale alias errors.**
- [ ] **Step 2: Implement dependencies, models route and normalized error mapping including `insufficient_quota`, queue timeout and upstream auth failure.**
- [ ] **Step 3: Run tests and snapshot the exact vendor error JSON; commit with `git commit -m "feat: add public auth models and errors"`.**

### Task 3: Files, multimodal input and hardened download

**Files:**
- Create: `src/antigravity_proxy/files/storage.py`
- Create: `src/antigravity_proxy/files/downloader.py`
- Create: `src/antigravity_proxy/files/service.py`
- Create: `src/antigravity_proxy/api/public/files.py`
- Create: `tests/files/test_storage.py`
- Create: `tests/files/test_downloader.py`
- Create: `tests/api/public/test_files.py`

**Interfaces:**
- Consumes: API key principal, workspace attachment path and audit repository.
- Produces: `FileService.create`, `get`, `list`, `delete`, `materialize(ContentBlock) -> LocalAttachment`, plus `/v1/files` routes.

- [ ] **Step 1: Write storage/API tests for upload/list/get/delete, filename traversal, 50 MiB per-file and 200 MiB per-request defaults, running-task reference conflict and cross-key access.**
- [ ] **Step 2: Write downloader tests for schemes, DNS rebinding, IPv4/IPv6 private/loopback/link-local/metadata addresses, redirect hop validation, timeout and size overflow.**
- [ ] **Step 3: Implement content-addressed attachment storage under each key's isolated directory and hardened streaming download.**
- [ ] **Step 4: Add converters for Responses/Chat/Anthropic image and document blocks and validate MIME using content, not only extension.**
- [ ] **Step 5: Run file tests and commit with `git commit -m "feat: support isolated multimodal files"`.**

### Task 4: OpenAI Responses API

**Files:**
- Create: `src/antigravity_proxy/protocols/openai/responses_models.py`
- Create: `src/antigravity_proxy/protocols/openai/responses_adapter.py`
- Create: `src/antigravity_proxy/api/public/responses.py`
- Create: `tests/protocols/openai/test_responses_adapter.py`
- Create: `tests/api/public/test_responses.py`

**Interfaces:**
- Consumes: normalized models, scheduler, audit, files and model aliases.
- Produces: create/retrieve/delete/cancel Responses endpoints, `ResponseAdapter.to_normalized`, `encode_event`, and durable Response chain service.

- [ ] **Step 1: Write request tests for text/multimodal input, instructions/developer history, metadata, model/effort, supported output limit, unsupported parameter and client tools rejection.**
- [ ] **Step 2: Write state tests for default store, `store:false`, retrieve/delete, background polling/cancel, 30-day expiry, chain, fork and cross-key parent rejection.**
- [ ] **Step 3: Write SSE golden tests for created/in-progress/content delta/completed, error, cancellation and disconnect; assert internal tool events never become function calls.**
- [ ] **Step 4: Implement adapter, chain repository and routes; enforce output limit by canceling the turn and returning a length reason.**
- [ ] **Step 5: Run Responses tests and commit with `git commit -m "feat: implement openai responses compatibility"`.**

### Task 5: OpenAI Chat Completions API

**Files:**
- Create: `src/antigravity_proxy/protocols/openai/chat_models.py`
- Create: `src/antigravity_proxy/protocols/openai/chat_adapter.py`
- Create: `src/antigravity_proxy/api/public/chat.py`
- Create: `tests/protocols/openai/test_chat_adapter.py`
- Create: `tests/api/public/test_chat.py`

**Interfaces:**
- Consumes: normalized runtime services.
- Produces: `POST /v1/chat/completions`, sync completion encoder and SSE chunk encoder ending in `[DONE]`.

- [ ] **Step 1: Write tests for complete client history, roles, images, sync output, `finish_reason`, usage and unsupported tool/sampling/structured-output fields.**
- [ ] **Step 2: Write SSE golden tests for role chunk, text chunks, final usage option, `[DONE]`, cancellation and upstream error.**
- [ ] **Step 3: Implement the stateless adapter and route without server conversation extensions.**
- [ ] **Step 4: Run Chat tests and commit with `git commit -m "feat: implement chat completions compatibility"`.**

### Task 6: Anthropic Messages API

**Files:**
- Create: `src/antigravity_proxy/protocols/anthropic/messages_models.py`
- Create: `src/antigravity_proxy/protocols/anthropic/messages_adapter.py`
- Create: `src/antigravity_proxy/api/public/messages.py`
- Create: `tests/protocols/anthropic/test_messages_adapter.py`
- Create: `tests/api/public/test_messages.py`

**Interfaces:**
- Consumes: normalized runtime services.
- Produces: `POST /v1/messages`, Anthropic sync response and message/content-block SSE sequence.

- [ ] **Step 1: Write tests for system/messages, required `max_tokens`, image/document blocks, usage, stop reason and rejection of tools/extended thinking/unsupported sampling fields.**
- [ ] **Step 2: Write SSE golden tests for `message_start`, content block start/delta/stop, `message_delta`, `message_stop`, errors and disconnect cancellation.**
- [ ] **Step 3: Implement adapter and route without server-side Messages session state.**
- [ ] **Step 4: Run Anthropic tests and commit with `git commit -m "feat: implement anthropic messages compatibility"`.**

### Task 7: Official SDK contract gate

**Files:**
- Create: `tests/contracts/python/test_openai_sdk.py`
- Create: `tests/contracts/python/test_anthropic_sdk.py`
- Create: `tests/contracts/node/package.json`
- Create: `tests/contracts/node/openai.test.mjs`
- Create: `tests/contracts/node/anthropic.test.mjs`
- Create: `tests/contracts/README.md`

**Interfaces:**
- Consumes: all public routes and a fake runtime fixture.
- Produces: pinned compatibility matrix and executable contract suite.

- [ ] **Step 1: Pin current official SDK versions and record them in the contract README.**
- [ ] **Step 2: Add Python SDK tests for sync/stream text, image/file, auth/model errors, Responses continuation/background/cancel and Files CRUD.**
- [ ] **Step 3: Add Node/TypeScript SDK tests for the same supported surfaces and Anthropic event stream.**
- [ ] **Step 4: Run `uv run pytest tests/contracts/python -v` and `npm test --prefix tests/contracts/node`; fix adapter defects, not SDK tests, until both pass.**
- [ ] **Step 5: Run the full backend suite, Ruff and mypy; commit with `git commit -m "test: verify official sdk compatibility"`.**
