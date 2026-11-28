# CipherForge

Offline research harness: a local orchestrator that lets an LLM reason over
cached documents and run generated code in a network-less sandbox.

## Layout
- `cipherforge.py`: orchestrator (sole trust boundary) and adapters
- `config.toml`: endpoints and command templates (**placeholders; verify against each tool's real CLI**)
- `tests/test_containment.py`: unit tests (run anywhere) and `live` containment tests
- `scripts/setup_linux.sh`, `scripts/setup_macos.sh`: per-platform setup

## Enforced in code
- Every HTTP call must target loopback (`assert_loopback`).
- The sandbox adapter refuses to build unless its command contains the no-network flag.
- The LLM only returns text; the orchestrator alone searches, retrieves and executes.
- Each LLM call is stateless; configured canary strings are redacted from answers.
- All steps are written to `logs/audit.jsonl`.

## Run
```
pytest                 # unit tests only
pytest -m live         # containment tests, inside the provisioned environment
python cipherforge.py "your question"
```

## Caveats
- The third-party tools named in the original spec (oxe, guard-rag, exec-sandbox,
  microsandbox, TTP, Ratriyx, etc.) were not verified here, and neither was the
  cited CVE. Check each package exists and matches the described behavior before installing.
- This workspace has no KVM, Tor or Ollama, so only the unit tests were run.
- Anonymity is not guaranteed by this code. Transparent Tor and per-process
  routing have well-known leak modes; test your own setup.
- The 24-hour soak test and nftables-flush watchdog test from the spec are not
  implemented because they need the real environment.
