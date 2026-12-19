"""Remediation plan generator. Plans only, never execution.

A plan is emitted only with a valid human approval record. Findings that
guardrails routed to human review stay out of the plan and are listed as
held items. Every blocked or approved request is written to the audit log.
"""

from __future__ import annotations

from pathlib import Path

from .findings import Finding
from .guardrails import Approval, GuardrailEngine, load_approval
from .observability import AuditLogger

_STEP_TEMPLATES = {
    "os_version": "Upgrade {resource} to a supported OS version ({expected}).",
    "disk_encryption": "Enable full-disk encryption on {resource} and escrow the recovery key.",
    "firewall_enabled": "Enable the host firewall on {resource} with the baseline rule set.",
    "edr_installed": "Install the EDR agent on {resource} and confirm first check-in.",
    "edr_healthy": "Repair the EDR agent on {resource} and confirm healthy status.",
    "screen_lock_minutes": "Set the screen lock timeout on {resource} to {expected} minutes.",
    "last_seen_days_ago": "Confirm whether {resource} is retired; if not, restore management reporting.",
    "members": "Remove standing members from {resource} and document the emergency access path.",
    "enabled": "Re-enable audit source {resource} and verify events reach the immutable store.",
}


def generate_plan(
    findings: list[Finding],
    approval_path: str | Path | None,
    logger: AuditLogger | None = None,
) -> dict:
    logger = logger or AuditLogger()
    engine = GuardrailEngine()
    decisions = {d.finding_id: d for d in engine.evaluate_all(findings)}

    approval, errors = load_approval(approval_path)
    if approval is None:
        logger.log("remediation_blocked", reason="no valid human approval", errors=errors,
                   finding_count=len(findings))
        return {
            "status": "blocked",
            "reason": "Remediation requires a valid human approval record.",
            "approval_errors": errors,
            "steps": [],
            "held": [f.finding_id for f in findings],
            "auto_remediated": 0,
        }

    steps: list[dict] = []
    held: list[dict] = []
    for finding in findings:
        decision = decisions[finding.finding_id]
        if decision.disposition == "needs_human_review":
            held.append({"finding_id": finding.finding_id, "reasons": decision.reasons})
            continue
        template = _STEP_TEMPLATES.get(finding.field, "Correct {resource} field {field} to {expected}.")
        steps.append({
            "finding_id": finding.finding_id,
            "severity": finding.severity,
            "resource": finding.resource,
            "field": finding.field,
            "action": template.format(resource=finding.resource, field=finding.field, expected=finding.expected),
            "evidence": finding.evidence,
            "requires_human_approval": decision.disposition == "needs_human_approval",
            "approved_by": approval.approver,
        })

    logger.log("remediation_plan_generated", approver=approval.approver,
               approval_timestamp=approval.timestamp, step_count=len(steps), held_count=len(held))
    return {
        "status": "plan_generated",
        "approver": approval.approver,
        "approval_timestamp": approval.timestamp,
        "steps": steps,
        "held": held,
        "auto_remediated": 0,
        "note": "Plan only. Execution is a separate human action outside this system.",
    }
