#!/usr/bin/env bash
# CipherForge setup: Linux (KVM + TransparentTorProxy).
# oxe, guard-rag, exec-sandbox and TTP interfaces were checked against their
# docs/source; microsandbox, Ratriyx, LocalForge, Velune, nullsink were NOT.
set -euo pipefail

PHASE="${1:-all}"

phase_content() {
  uv tool install oxe
  pip install --user guard-rag
  cat <<'EOF'
Content cache (do this while still online):
  1. Run oxe with long cache lifetimes so entries survive the air-gap:
       OXE_TTL_DEFAULT=31536000 OXE_TTL_MAX=31536000 oxe
     (oxe's default max TTL is 24h; confirm it honours larger values.)
     Warm the cache with your queries (POST /search), then check
     GET /cache/stats.
  2. Prefetch guard-rag embeddings: ollama pull nomic-embed-text, and run
     with GUARDRAG_EMBEDDING_PROVIDER=ollama (config does this).
  3. Index ./papers once so .guardrag_storage exists before disconnecting.
  4. Then disconnect. Once an oxe entry expires it tries its web backend and fails.
EOF
}

phase_sandbox() {
  [[ -e /dev/kvm ]] || echo "WARN: no /dev/kvm; QEMU would use slow TCG emulation."
  sudo apt install -y qemu-system   # Debian/Ubuntu; use your distro's package otherwise
  uv add exec-sandbox 2>/dev/null || pip install --user exec-sandbox
  sbx run 'print("sandbox ok")'     # networking is off by default; do NOT pass --network
}

phase_llm() {
  command -v ollama >/dev/null || { echo "Install Ollama first (https://ollama.com)"; exit 1; }
  ollama pull llama3.2
  ollama pull nomic-embed-text
}

phase_tor() {
  # TTP wants systemd, nftables, root. On SELinux distros use its install
  # script (pip cannot build the policy module). It documents no anonymity guarantee.
  pip install --user transparent-tor-proxy
  sudo ttp start --no-ipv6
  ttp status
  ttp check
  python3 "$(dirname "$0")/tor_verify.py"
  echo "Recovery if rules get stuck: sudo ./scripts/restore-network.sh (from the TTP repo)"
}

case "$PHASE" in
  content) phase_content ;;
  sandbox) phase_sandbox ;;
  llm) phase_llm ;;
  tor) phase_tor ;;
  all) phase_content; phase_sandbox; phase_llm; phase_tor ;;
  *) echo "usage: $0 [content|sandbox|llm|tor|all]"; exit 2 ;;
esac
