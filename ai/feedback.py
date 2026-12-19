"""Human feedback loop.

Reviewers record verdicts in a JSONL file, one object per line:
{"finding_id": "...", "resource": "device-1", "field": "screen_lock_minutes",
 "verdict": "false_positive" | "accepted_risk" | "confirmed",
 "severity_override": "low", "reviewer": "name", "note": "..."}

Effects, all logged:
- false_positive or accepted_risk on a resource+field adds an allowlist
  entry, so later runs suppress that exact drift and count it separately.
- severity_override changes the severity of matching findings in later runs.
- confirmed verdicts are kept for eval reporting.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Feedback:
    allowlist: set[tuple[str, str]]
    severity_overrides: dict[tuple[str, str], str]
    verdicts: list[dict]


def load_feedback(path: str | Path | None) -> Feedback:
    allowlist: set[tuple[str, str]] = set()
    overrides: dict[tuple[str, str], str] = {}
    verdicts: list[dict] = []
    if path is None:
        return Feedback(allowlist, overrides, verdicts)
    p = Path(path)
    if not p.exists():
        return Feedback(allowlist, overrides, verdicts)
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        entry = json.loads(line)
        verdicts.append(entry)
        key = (str(entry.get("resource", "")), str(entry.get("field", "")))
        if entry.get("verdict") in ("false_positive", "accepted_risk"):
            allowlist.add(key)
        override = entry.get("severity_override")
        if override:
            overrides[key] = str(override)
    return Feedback(allowlist, overrides, verdicts)
