#!/usr/bin/env bash
# TTP / nftables-flush recovery test.
#
# MUST be run as root on a disposable VM. This script deliberately flushes
# nftables rules to confirm that (a) clearnet traffic does not leak while
# TTP is expected to be active, and (b) TTP recovery behaves as documented.
#
# CipherForge does not claim anonymity. A pass only means the checks below
# succeeded on this machine at this time.
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "REFUSE: must run as root on a disposable VM" >&2
  exit 1
fi

echo "== baseline ttp status =="
ttp status || true
ttp check || true

echo "== flushing nftables (intentional) =="
nft flush ruleset || true

echo "== probe: does clearnet work after flush? =="
if curl -s --max-time 5 https://1.1.1.1 >/dev/null 2>&1; then
  echo "LEAK: clearnet reachable after nft flush"
  LEAK=1
else
  echo "OK: clearnet still blocked (or no route)"
  LEAK=0
fi

echo "== attempt TTP recovery =="
ttp start --no-ipv6 || true
ttp refresh || true
ttp check || true

echo "== post-recovery probe =="
python3 "$(dirname "$0")/tor_verify.py" || true

echo "Done. Review output. LEAK flag was $LEAK."
echo "If rules remain broken: run TTP's own restore-network.sh from its repo."
