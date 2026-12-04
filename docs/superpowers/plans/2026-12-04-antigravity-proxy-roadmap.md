# AntigravityProxy Implementation Roadmap

**Spec:** `docs/superpowers/specs/2026-12-04-antigravity-proxy-design.md`

The approved design is intentionally split into four implementation plans. Execute them in order; each phase ends with a working, reviewable system and an explicit gate before the next phase.

1. [Foundation and administration](2026-12-04-antigravity-proxy-foundation.md) — Python service, SQLite, secure bootstrap/admin auth, API keys, workspaces, model aliases.
2. [Antigravity runtime](2026-12-04-antigravity-proxy-runtime.md) — `agy` lifecycle, Docker keyring spike, ACP client, workspace policy, scheduler, health and quota.
3. [Compatibility APIs](2026-12-04-antigravity-proxy-protocols.md) — normalized events, audit, Files, Responses, Chat Completions, Anthropic Messages and official SDK contracts.
4. [Admin UI and delivery](2026-12-04-antigravity-proxy-ui-delivery.md) — React/Mantine console, retention jobs, Windows EXE, Docker/Compose and operator documentation.

## Phase gates

- Phase 1 gate: authenticated admin APIs work against migrated SQLite and all secrets are redacted.
- Phase 2 gate: a fake ACP agent passes all runtime tests, and a real `agy` smoke test plus Docker keyring restart spike is documented.
- Phase 3 gate: pinned OpenAI Python/Node and Anthropic Python/TypeScript contract suites pass.
- Phase 4 gate: responsive UI, Windows artifact and Docker deployment pass release verification.

Do not begin a later phase while an earlier phase gate is red. Do not replay interrupted Agent tasks automatically at any phase.
