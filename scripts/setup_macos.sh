#!/usr/bin/env bash
# CipherForge setup: macOS (HVF + Ratriyx per-process Tor).
# Package names come from the original spec and are UNVERIFIED.
set -euo pipefail

[[ "$(uname)" == "Darwin" ]] || { echo "macOS only"; exit 1; }

uv tool install oxe
pip install guard-rag 'exec-sandbox[cli]'
exec-sandbox doctor            # confirms HVF availability
brew install ollama
ollama pull llama3.2
ollama pull nomic-embed-text

cat <<'EOF'
Run the orchestrator through Ratriyx:
  ratriyx run -- python cipherforge.py "your question"
Ratriyx has no strict firewall, so the sandbox's no-network flag is the
real egress barrier. Do NOT use IronClaw on macOS.
EOF
