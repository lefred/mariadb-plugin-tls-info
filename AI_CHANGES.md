# AI-assisted changes

## 2026-12-26 — OpenAI Codex (GPT-6)

Remove the previous user's cached TLS entry if allocating its replacement
fails after a successful `COM_CHANGE_USER`. The user change still succeeds.

Verified with the standalone TLS tests and a temporary MariaDB 12.3.4 build
of the plugin that forced the allocation to fail. The old entry disappeared,
and querying `TLS_CONNECTIONS` from the session restored the new user's entry.

## 2026-12-24 — Claude Opus 5.6 (`claude-opus-5-6`)

Add the tests and improvie documentation.
