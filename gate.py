from __future__ import annotations

import json
import os
import sys

def load(path: str) -> dict | None:
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None

def bandit_high(report: dict) -> int:
    return sum(1 for r in report.get("results", [])
               if r.get("issue_severity") == "HIGH")

def _fingerprints(semgrep: dict) -> set[tuple[str, str, int]]:
    out = set()
    for r in semgrep.get("results", []):
        out.add((r.get("check_id", ""), r.get("path", ""), r.get("start", {}).get("line", 0)))
    return out

def new_findings(current: dict, baseline: dict | None) -> set[tuple[str, str, int]]:
    base = _fingerprints(baseline) if baseline else set()
    return _fingerprints(current) - base

def main() -> int:
    bandit = load("bandit.json")
    if bandit is None:
        print("::error::Quality gate: звіт bandit.json відсутній або пошкоджений — складання заблоковано")
        return 1
    print(f"Знахідок Bandit рівня HIGH: {bandit_high(bandit)}")

    current = load("semgrep.json")
    if current is None:
        print("::error::Quality gate: звіт semgrep.json відсутній або пошкоджений — складання заблоковано")
        return 1
    baseline = load("baseline.json")
    if baseline is None:
        print("::warning::Базова лінія baseline.json відсутня — усі знахідки вважаються новими")
    diff = new_findings(current, baseline)
    if diff:
        print(f"::error::Quality gate: виявлено {len(diff)} нових знахідок SAST відносно базової лінії")
        for check, path, line in sorted(diff):
            print(f"  + {check.split('.')[-1]}  {path}:{line}")
        return 1
    print("Quality gate: пройдено — нових знахідок відносно базової лінії немає")
    return 0

if __name__ == "__main__":
    sys.exit(main())
