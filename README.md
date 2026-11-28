# CipherForge

Offline research harness: a local orchestrator that lets an LLM reason over
cached documents and run generated code in a network-less sandbox.

**New:** LLM-driven system restore points. Snapshot the CipherForge environment
(config, guard-rag index, oxe cache, logs), describe what broke, and let the
local model *suggest* which restore point to roll back to. The orchestrator
alone validates the id and performs the restore after explicit confirmation.

## Layout
- `cipherforge.py`: orchestrator (sole trust boundary) and adapters
- `restore.py`: content-addressed restore-point engine + CLI
- `council.py`: optional multi-role planner/coder/reviewer (plain Ollama prompts)
- `config.toml`: endpoints, document paths, sandbox mode, restore store
- `tests/`: unit tests (run anywhere) and `live` containment tests
- `scripts/setup_linux.sh`, `scripts/setup_macos.sh`: per-platform setup
- `scripts/tor_verify.py`: Tor / clearnet checks
- `scripts/soak_test.py`: 24-hour soak runner (for the real machine)
- `scripts/ttp_flush_test.sh`: nftables-flush recovery test (**root, disposable VM only**)

## Enforced in code
- Every HTTP call must target loopback (`assert_loopback`), including guard-rag's Ollama host.
- The sandbox adapter refuses a command that enables networking; `ExecSandboxApi` passes `allow_network=False` explicitly.
- The LLM only returns text; the orchestrator alone searches, retrieves, executes, and restores.
- Each LLM call is stateless; configured canary strings are redacted from answers.
- All steps are written to `logs/audit.jsonl`.
- Restore `apply` always creates a pre-restore snapshot first so it can be undone.
- Snapshots are never deleted automatically; retention is explicit.

## Run
```
pytest                 # unit tests only (25+)
pytest -m live         # containment tests, inside the provisioned environment
python cipherforge.py "your question"
python restore.py list
python restore.py create "tests passing"
python restore.py suggest "cache refresh broke the tests"
python restore.py apply <id>   # prompts for confirmation; takes pre-snapshot
```

## Restore points
```
python restore.py list
python restore.py create "Before cache refresh"          # manual
python restore.py show <id>
python restore.py diff <id>
python restore.py suggest "tests started failing after install"
python restore.py apply <id>                             # creates pre-restore snapshot
python restore.py undo                                   # applies latest pre-restore
```
The model receives only the manifest list and the problem text; it must answer
with an existing id. Invalid ids are rejected. The operator confirms before any
rollback.

## Verification status
| Tool | Status | What differed from the original spec |
|---|---|---|
| exec-sandbox | Checked (GitHub/PyPI) | CLI is `sbx run`; networking is off by default and `--network` enables it. No `--no-network` flag, no `[cli]` extra or `doctor` command found. QEMU is installed separately. |
| oxe | Checked (PyPI) | JSON search is `POST /search`; `GET /search?q=` is an HTML page. Cache TTL defaults to 1h, capped at 24h. **Unconfirmed:** whether TTLs above 24h are honoured. |
| guard-rag | Checked (PyPI + source) | No `--airgap`, `--mount` or `query` command. It is a web UI/CLI plus a Python SDK. Default embeddings download on first use. Source also supports cloud LLM hosts, so keep it pointed at loopback. |
| TransparentTorProxy | Checked (PyPI) | No `--watchdog` flag (the watchdog runs in the background). Verify with `ttp check`. Linux and systemd only. It states it gives no anonymity guarantee. |
| microsandbox, Ratriyx, LocalForge, Velune, nullsink, IronClaw, CasperAC, the cited CVE | Not checked | Treat claims about these as unverified. No adapters added. |

## Known gaps / untested
- **oxe is a cache, not an offline store.** Entries expire; after the air-gap an expired entry makes oxe try its web backend and fail (the adapter raises an error). Use very long TTLs and confirm they are honoured, or treat the guard-rag index as the durable store.
- This workspace has no KVM, Tor or Ollama, so only unit tests ran. `ExecSandboxApi`, `GuardRagSdk` and the live tests are untested against the real tools.
- OS-level snapshot adapter (Btrfs/ZFS/Timeshift) is present but refuses unless root + supported FS; real CLI paths are **UNVERIFIED**.
- microsandbox adapter not added (unverified).
- Anonymity is not guaranteed. Test your own setup for leaks.
- Soak and nftables-flush scripts must be run by the operator on a real / disposable machine.
