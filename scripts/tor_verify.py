#!/usr/bin/env python3
"""Check that this machine's traffic really exits through Tor.

Modes:
  python tor_verify.py                 Linux with TTP running (all traffic transparently routed)
  python tor_verify.py --socks         macOS/other: Homebrew `tor` on 127.0.0.1:9050, checked via curl

Checks: exit status via check.torproject.org, resolver config, and a list of
established non-loopback connections for you to review. It cannot prove
anonymity; a pass only means "this check saw Tor".
"""
import argparse
import json
import subprocess
import sys
import urllib.request

API = "https://check.torproject.org/api/ip"


def via_transparent() -> dict:
    with urllib.request.urlopen(API, timeout=60) as r:
        return json.loads(r.read().decode())


def via_socks(proxy: str) -> dict:
    # socks5h = DNS resolved by Tor, not locally.
    p = subprocess.run(
        ["curl", "-s", "--max-time", "60", "--socks5-hostname", proxy, API],
        capture_output=True, text=True,
    )
    if p.returncode != 0:
        raise RuntimeError(f"curl failed ({p.returncode}): {p.stderr.strip()[:200]}")
    return json.loads(p.stdout)


def resolvers() -> list[str]:
    try:
        with open("/etc/resolv.conf") as f:
            return [l.split()[1] for l in f if l.startswith("nameserver")]
    except OSError:
        return []


def direct_connections() -> list[str]:
    for cmd in (["ss", "-tnH", "state", "established"], ["netstat", "-an"]):
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout
        except (OSError, subprocess.TimeoutExpired):
            continue
        lines = [l for l in out.splitlines() if "ESTAB" in l or "ss" == cmd[0]]
        return [l for l in lines if "127.0.0.1" not in l and "::1" not in l]
    return ["(could not run ss/netstat)"]


def no_clearnet_processes(exclude_loopback: bool = True) -> list[str]:
    """List processes that appear to have non-loopback TCP connections.

    Heuristic only (uses ss -tpn when available). Does not prove anonymity.
    Operator must review the list.
    """
    suspects: list[str] = []
    try:
        out = subprocess.run(
            ["ss", "-tpnH", "state", "established"],
            capture_output=True, text=True, timeout=10,
        ).stdout
        for line in out.splitlines():
            if exclude_loopback and ("127.0.0.1" in line or "[::1]" in line):
                continue
            suspects.append(line.strip())
    except (OSError, subprocess.TimeoutExpired):
        pass
    return suspects


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--socks", action="store_true")
    ap.add_argument("--proxy", default="127.0.0.1:9050")
    a = ap.parse_args()

    ok = True
    try:
        res = via_socks(a.proxy) if a.socks else via_transparent()
    except Exception as e:  # noqa: BLE001
        print(f"FAIL  could not reach check.torproject.org: {e}")
        return 1
    if res.get("IsTor"):
        print(f"PASS  exit is Tor (exit IP {res.get('IP')})")
    else:
        print(f"FAIL  NOT Tor; this request left from {res.get('IP')}")
        ok = False

    print(f"INFO  resolvers: {resolvers() or 'unknown'}  (should be Tor/loopback, not your ISP)")
    conns = direct_connections()
    print(f"INFO  {len(conns)} established non-loopback connection(s); review for anything not Tor:")
    for c in conns[:20]:
        print("      " + c)
    suspects = no_clearnet_processes()
    print(f"INFO  process-level non-loopback established sockets (ss -tpn): {len(suspects)}")
    for s in suspects[:15]:
        print("      " + s)
    if not suspects:
        print("INFO  no non-loopback process sockets reported by ss")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
