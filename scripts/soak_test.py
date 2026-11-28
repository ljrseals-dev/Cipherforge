#!/usr/bin/env python3
"""24-hour soak test runner for CipherForge (stub for the real machine).

Produces a simple pass/fail report. Intended to be run on the provisioned
air-gapped host. Does not start services itself; assumes oxe / Ollama /
sandbox are already available.

Usage:
  python scripts/soak_test.py --hours 24 --interval 300
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


def run_once(project: Path) -> dict:
    t0 = time.time()
    try:
        r = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "--tb=no"],
            cwd=project,
            capture_output=True,
            text=True,
            timeout=180,
        )
        return {
            "ts": datetime.now(timezone.utc).isoformat(),
            "ok": r.returncode == 0,
            "seconds": round(time.time() - t0, 2),
            "stdout_tail": (r.stdout or "")[-500:],
        }
    except Exception as e:
        return {
            "ts": datetime.now(timezone.utc).isoformat(),
            "ok": False,
            "seconds": round(time.time() - t0, 2),
            "error": str(e),
        }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--hours", type=float, default=24.0)
    ap.add_argument("--interval", type=int, default=300, help="seconds between checks")
    ap.add_argument("--project", default=".")
    ap.add_argument("--report", default="logs/soak_report.jsonl")
    args = ap.parse_args()

    project = Path(args.project).resolve()
    report = Path(args.report)
    report.parent.mkdir(parents=True, exist_ok=True)

    deadline = time.time() + args.hours * 3600
    passed = failed = 0
    print(f"soak start, run until {datetime.fromtimestamp(deadline, tz=timezone.utc)}")
    while time.time() < deadline:
        rec = run_once(project)
        with report.open("a") as f:
            f.write(json.dumps(rec) + "\n")
        if rec["ok"]:
            passed += 1
            print(f"PASS  {rec['ts']}  {rec['seconds']}s")
        else:
            failed += 1
            print(f"FAIL  {rec['ts']}  {rec.get('error', rec.get('stdout_tail', ''))[:120]}")
        remaining = deadline - time.time()
        if remaining <= 0:
            break
        time.sleep(min(args.interval, remaining))

    print(f"\nsoak done: passed={passed} failed={failed}")
    print(f"report: {report}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
