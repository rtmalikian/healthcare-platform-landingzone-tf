"""Guardrails for drift findings and remediation.

Rules, enforced in code and in tests:
1. The system never remediates on its own. auto_remediate is always False.
2. A finding below the confidence threshold needs human review before it
   can enter a remediation plan.
3. Critical and high severity findings always need explicit human approval.
4. A remediation plan is produced only when a valid approval record
   exists. Without one, the request is blocked and the block is logged.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .findings import Finding

CONFIDENCE_THRESHOLD = 0.80
APPROVAL_REQUIRED_SEVERITIES = ("critical", "high")


@dataclass
class GuardrailDecision:
    finding_id: str
    disposition: str  # plan_eligible | needs_human_review | needs_human_approval
    reasons: list[str] = field(default_factory=list)
    auto_remediate: bool = False


class GuardrailEngine:
    def __init__(self, confidence_threshold: float = CONFIDENCE_THRESHOLD):
        self.confidence_threshold = confidence_threshold

    def evaluate(self, finding: Finding) -> GuardrailDecision:
        reasons: list[str] = []
        if finding.confidence < self.confidence_threshold:
            reasons.append(
                f"confidence {finding.confidence:.2f} is below threshold {self.confidence_threshold:.2f}"
            )
            return GuardrailDecision(finding.finding_id, "needs_human_review", reasons)
        if finding.severity in APPROVAL_REQUIRED_SEVERITIES:
            reasons.append(f"severity {finding.severity} requires human approval")
            return GuardrailDecision(finding.finding_id, "needs_human_approval", reasons)
        reasons.append("eligible for a human-approved remediation plan")
        return GuardrailDecision(finding.finding_id, "plan_eligible", reasons)

    def evaluate_all(self, findings: list[Finding]) -> list[GuardrailDecision]:
        return [self.evaluate(f) for f in findings]


@dataclass
class Approval:
    approver: str
    timestamp: str
    scope: str = "all"

    def validate(self) -> list[str]:
        errors: list[str] = []
        if not self.approver or len(self.approver.strip()) < 2:
            errors.append("approver must be a non-empty name")
        try:
            parsed = datetime.fromisoformat(self.timestamp.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            if parsed > datetime.now(timezone.utc):
                errors.append("approval timestamp is in the future")
        except ValueError:
            errors.append("timestamp must be ISO 8601")
        return errors


def load_approval(path: str | Path | None) -> tuple[Approval | None, list[str]]:
    if path is None:
        return None, ["no approval file provided"]
    p = Path(path)
    if not p.exists():
        return None, [f"approval file not found: {p}"]
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return None, [f"approval file is not valid JSON: {exc}"]
    approval = Approval(
        approver=str(data.get("approver", "")),
        timestamp=str(data.get("timestamp", "")),
        scope=str(data.get("scope", "all")),
    )
    errors = approval.validate()
    if errors:
        return None, errors
    return approval, []
