# CipherForge Operator Manual

Steps marked **[verified]** match the tool's own docs or source as of Nov 2026. Steps marked **[untested]** are written but have not been run against the real tool.

## 0. What you are running
A local orchestrator (`cipherforge.py`) that, for each question: searches oxe's cache, retrieves chunks from your guard-rag index, asks a local Ollama model to write a short Python program, runs it in an exec-sandbox microVM with no network, and asks the model for a final answer. The model never gets a network or file tool.

## 1. Prerequisites
- Python 3.11+ (uses `tomllib`), `uv`, and Ollama.
- QEMU (`apt install qemu-system` or `brew install qemu`). Linux needs `/dev/kvm`; macOS uses HVF. Without hardware virtualization QEMU falls back to slow emulation.
- Linux with systemd and nftables for TTP. macOS has no TTP.
- A dedicated machine with full-disk encryption is recommended.

## 2. Install (online) [verified]
```
scripts/setup_linux.sh content      # oxe + guard-rag
scripts/setup_linux.sh sandbox      # qemu + exec-sandbox, runs a test
scripts/setup_linux.sh llm          # ollama pulls: llama3.2, nomic-embed-text
```
On macOS run `scripts/setup_macos.sh` instead.

## 3. Build the content cache (while still online)
**3a. oxe search cache [verified]**
```
OXE_TTL_DEFAULT=31536000 OXE_TTL_MAX=31536000 oxe &
curl -s -X POST http://127.0.0.1:4479/search -H 'Content-Type: application/json' \
  -d '{"query":"your topic","numResults":5,"contents":{"text":true}}'
curl -s http://127.0.0.1:4479/cache/stats
```
Run every query you will need. oxe's documented default TTL is 1 hour with a 24-hour cap. Whether it honours the larger values above is **unconfirmed**, so test: warm an entry, wait past 24 hours, and repeat the query while disconnected.

**3b. guard-rag index [verified from source]**
Put documents (PDF, DOCX, TXT, MD, CSV, JSON) in `./papers`, make sure Ollama is running, then:
```
GUARDRAG_EMBEDDING_PROVIDER=ollama python3 -c "
import cipherforge as cf
cf.GuardRagSdk(['./papers'], 'http://127.0.0.1:11434', 'llama3.2', '.guardrag_storage')"
```
This builds the FAISS index in `.guardrag_storage`, keyed by file contents. Re-run it whenever the documents change.

**3c. Canary** Put the string from `[canaries]` in `config.toml` inside one cached document. If it ever appears in an answer, the orchestrator redacts it and logs `canary_blocked`.

## 4. Configure
Edit `config.toml`: `[rag] paths/storage_dir`, `[llm] model`, and `[sandbox] kind`. Use `kind = "api"` to pass `allow_network=False` in code **[untested]**, or `kind = "cli"` with `sbx run {file}`. Never add `--network` to the template; the orchestrator refuses to start if you do.

## 5. Tor (optional, for any online step)
Linux **[verified]**: `scripts/setup_linux.sh tor`, then `python3 scripts/tor_verify.py`. This runs `sudo ttp start --no-ipv6`, `ttp status`, and `ttp check`. If network rules get stuck, run `sudo ./scripts/restore-network.sh` from the TTP repo.
macOS: `scripts/setup_macos.sh` installs Homebrew `tor` (SOCKS on 127.0.0.1:9050). Only programs you point at the proxy use Tor. Check it with `python3 scripts/tor_verify.py --socks`.
Do not use Tor Browser while TTP is active (double hop). A passing check does not prove anonymity.

## 6. Go offline
1. Confirm steps 3a and 3b finished.
2. Stop oxe, then restart it **without** network access (firewall it or disconnect the machine).
3. Keep Ollama running. Confirm `curl http://127.0.0.1:4479/health` and an Ollama request both work offline.

## 7. Run
```
python3 cipherforge.py "your research question"
```
Each run appends to `logs/audit.jsonl` (query, search count, rag count, sandbox start/finish, canary hits).

## 8. Test
```
pytest              # 17 unit tests; run anywhere
pytest -m live      # 4 containment tests: sandbox DNS, TCP to 1.1.1.1, host file and home reads
```
Run the live tests on the provisioned machine. Not implemented: the 24-hour soak test and the nftables-flush watchdog test.

## 9. Troubleshooting
| Symptom | Likely cause |
|---|---|
| `oxe backend error` | Cache entry expired or missing and oxe has no web access. Re-warm the cache online. |
| `PolicyViolation: non-loopback host` | An endpoint in `config.toml` is not `127.0.0.1`/`localhost`. This is intentional. |
| `PolicyViolation ... enables networking` | The sandbox command contains `--network`. Remove it. |
| guard-rag tries to download a model | `GUARDRAG_EMBEDDING_PROVIDER` is not `ollama`, or `nomic-embed-text` is not pulled. |
| `sbx` very slow | No KVM/HVF, so QEMU is emulating. |
| No network after `ttp stop` | Run TTP's `restore-network.sh`. |

## 10. Not covered
microsandbox, IronClaw, LocalForge, Velune, nullsink, Ratriyx and the CVE in the original spec were not verified and have no adapters here.
