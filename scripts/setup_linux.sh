#!/usr/bin/env bash
# CipherForge setup: Linux (KVM + TransparentTorProxy).
# Package names come from the original spec and are UNVERIFIED: check each
# against its real project page before running.
set -euo pipefail

PHASE="${1:-all}"

phase_sandbox() {
  [[ -e /dev/kvm ]] || echo "WARN: no /dev/kvm; exec-sandbox would fall back to slow TCG emulation."
  pip install --user 'exec-sandbox[cli]'
  exec-sandbox doctor
}

phase_llm() {
  command -v ollama >/dev/null || { echo "Install Ollama first (https://ollama.com)"; exit 1; }
  ollama pull llama3.2
  ollama pull nomic-embed-text
}

phase_content() {
  uv tool install oxe
  pip install --user guard-rag
  echo "Populate caches on a connected machine, THEN disconnect. Disable oxe's web backend."
}

phase_tor() {
  pip install --user transparent-tor-proxy
  sudo ttp start --watchdog
  echo "Verify exit IP:  curl -s https://check.torproject.org/api/ip"
  echo "Verify DNS:      dig TXT test   (should return nothing)"
}

case "$PHASE" in
  sandbox) phase_sandbox ;;
  llm) phase_llm ;;
  content) phase_content ;;
  tor) phase_tor ;;
  all) phase_content; phase_sandbox; phase_llm; phase_tor ;;
  *) echo "usage: $0 [sandbox|llm|content|tor|all]"; exit 2 ;;
esac
