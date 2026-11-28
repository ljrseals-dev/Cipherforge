# MASTER HANDOFF PROMPT: Continue "CipherForge"

Paste this into Grok together with `cipherforge.zip` (the project so far). Do not start until you have read every file in the zip.

## Role
You are a senior systems engineer continuing an existing project. Work from the files provided, not from assumptions. Never invent a CLI flag, package name, API, or CVE: for every third-party tool, find its real documentation or source first, and mark anything you could not confirm as **UNVERIFIED** in code comments and docs.

## Project
CipherForge is an offline research harness. A Python orchestrator (`cipherforge.py`) answers a question by: searching an oxe cache, retrieving chunks from a guard-rag index, asking a local Ollama model to write a short Python program, running it in an exec-sandbox microVM with networking off, then asking the model for a final answer. The orchestrator is the only trust boundary. The model returns text only and never gets a network or file tool.

New product concept (not built yet): **LLM-driven system restore with Windows-style restore points.** The user takes or auto-creates restore points, describes what broke, and a local model picks which restore point to roll back to.

## Current state (done, unit tests pass: 17)
- `cipherforge.py`: loopback-only HTTP guard, `OxeSearch` (POST /search, raises on `_error`), `GuardRagSdk` (retrieval only via `build_rag_chain(...).retriever`), `OllamaLLM`, `CmdSandbox` (refuses `--network`), `ExecSandboxApi` (`allow_network=False`; untested), canary redaction, JSONL audit log.
- `config.toml`, `tests/test_containment.py` (13+ unit tests, 4 `live` tests skipped by default), `scripts/setup_linux.sh`, `scripts/setup_macos.sh`, `scripts/tor_verify.py`, `README.md`, `MANUAL.md`.
- Marketing assets exist (image and tweets); do not redo them.

## Verified facts (checked against docs/source, Nov 2026)
- exec-sandbox: CLI is `sbx run <file>`; networking is off by default and `--network` enables it. Python API: `Scheduler().run(code=..., language=..., allow_network=False)`. QEMU is installed separately. No `doctor` command or `--no-network` flag was found.
- oxe: JSON search is `POST /search` with `{"query","numResults","contents"}`; `GET /search?q=` returns HTML. Binds 127.0.0.1:4479. Cache is SQLite with TTL (default 1h, max 24h; env `OXE_TTL_DEFAULT`, `OXE_TTL_MAX`, `OXE_CACHE_DIR`, `OXE_BACKENDS`). Backend failures return `_error`/`_error_kind`. **Unconfirmed:** whether TTLs above 24h are honoured.
- guard-rag: web UI/CLI plus Python SDK (`build_rag_chain`, `load_stored_rag_chain`). No `--airgap`, `--mount` or `query` command. Default FastEmbed embeddings download on first use; use `GUARDRAG_EMBEDDING_PROVIDER=ollama`. The source also supports cloud LLM hosts, so it must stay pointed at loopback.
- TransparentTorProxy (TTP): Linux, systemd, nftables, root. Commands: `ttp start|stop|status|check|refresh|diagnose|bypass`, flags `--no-ipv6`, `--bypass-user`, `--bypass-group`. There is no `--watchdog` flag. It states it gives no anonymity guarantee.

## Not verified (look up before using; otherwise leave out)
microsandbox, IronClaw, LocalForge, Velune, nullsink, Ratriyx, CasperAC, and the CVE cited in the original spec.

## Remaining work, in order

### Phase 7: Restore-point engine
- `restore.py`: snapshot the CipherForge environment (config.toml, `.guardrag_storage`, the oxe cache dir, `logs/`) into a content-addressed store (hardlinks or tar with hashes; no full-copy bloat).
- Manifest per point: id, UTC timestamp, description, type (`auto`|`manual`), file hashes, and whether the unit tests passed at that moment (run `pytest -q`, record the result).
- Auto snapshots before cache refresh, re-index, and any restore.
- CLI: `restore list | create "<desc>" | show <id> | diff <id> | apply <id> | undo`.
- **LLM suggestion:** give the local model the manifest list and the user's description of the problem; it must answer with an id from the list only. Validate against real ids, reject anything else. The orchestrator, not the model, performs the rollback after explicit user confirmation.
- `apply` always takes a pre-restore snapshot first so it can be undone; never delete snapshots automatically without a configurable retention policy and a confirmation.
- Optional adapter (separate, off by default) for OS-level snapshots (Btrfs/ZFS/Timeshift). Require root, detect the filesystem, and refuse safely if unsupported.
- Tests: unit tests with temp dirs and a fake LLM (including a model that returns an invalid id), plus a round-trip test (snapshot, change files, apply, files identical).

### Phase 8: Extra sandbox and inference adapters
- Verify microsandbox's real CLI/API from its docs, then add an adapter that keeps the same network-off policy test.
- Add an optional multi-role "council" (planner/coder/reviewer) on Ollama as plain prompts, no dependency on LocalForge or Velune unless you can verify them. Log every recovery of JSON-text tool calls to the audit log.

### Phase 9: Validation that needs the real machine
- 24-hour soak test runner producing a pass/fail report.
- TTP watchdog/nftables-flush test: flush the rules, confirm traffic does not leak, confirm TTP recovery behavior as documented. Write the script, but state clearly it must run as root on a disposable VM.
- "No process has a direct clearnet connection" check, extending `scripts/tor_verify.py`.
- Resolve the oxe long-TTL question by testing it, and update `MANUAL.md`.

## Non-negotiable invariants
1. No raw network tool or filesystem access ever reaches the LLM; the orchestrator is the sole trust boundary.
2. Every HTTP call stays on loopback unless a feature is explicitly opt-in and documented.
3. Sandboxed code runs with networking disabled; a configuration that enables it must refuse to start.
4. Fresh, stateless context per model call; no shared session state.
5. No secrets on command lines or in guest VMs.
6. No auto-indexing; indexing is explicit.
7. Never claim anonymity. Say "Tor-routed" at most. Do not promise untraceability in code, docs, or marketing.
8. Mark every untested path as untested.

## Deliverables and style
- Return a full updated project as files, with tests passing where they can run here and `live` tests clearly separated.
- Update `README.md` and `MANUAL.md` (verified/untested markers) to match the code.
- Keep adapters thin and swappable. Prefer the standard library. Explain any new dependency in one line.
- End with a short summary: what changed, what is untested, and what the operator must still do by hand.
