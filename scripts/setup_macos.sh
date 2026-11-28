#!/usr/bin/env bash
# CipherForge setup: macOS (HVF). Ratriyx was NOT verified against its docs.
set -euo pipefail

[[ "$(uname)" == "Darwin" ]] || { echo "macOS only"; exit 1; }

brew install qemu ollama
uv tool install oxe
pip install guard-rag exec-sandbox
sbx run 'print("sandbox ok")'     # networking is off by default; do NOT pass --network
ollama pull llama3.2
ollama pull nomic-embed-text

brew install tor
brew services start tor            # SOCKS proxy on 127.0.0.1:9050
python3 scripts/tor_verify.py --socks

cat <<'EOF'
See setup_linux.sh phase_content for the cache steps (OXE_TTL_*, guard-rag prefetch).
TTP is Linux-only, so on macOS only programs you point at the SOCKS proxy use Tor
(e.g. curl --socks5-hostname 127.0.0.1:9050). Nothing is forced through it, and
tor_verify.py only tests that one path. Ratriyx was not verified; check its docs
before relying on it. The sandbox's disabled networking is the real egress barrier.
EOF
