import json
from datetime import datetime, timezone

from ai.drift import DriftAnalyzer
from ai.guardrails import GuardrailEngine
from ai.observability import AuditLogger
from ai.remediation import generate_plan


def load(root, rel):
    return json.loads((root / rel).read_text(encoding="utf-8"))


def drifted_findings(root, desired_state, identity_policy):
    return DriftAnalyzer(desired_state, identity_policy).analyze(load(root, "fixtures/risky.json"))


def test_no_finding_is_ever_auto_remediated(root, desired_state, identity_policy):
    engine = GuardrailEngine()
    for finding in drifted_findings(root, desired_state, identity_policy):
        decision = engine.evaluate(finding)
        assert decision.auto_remediate is False


def test_low_confidence_finding_routes_to_human_review(root, desired_state, identity_policy):
    findings = DriftAnalyzer(desired_state, identity_policy).analyze(load(root, "fixtures/drifted.json"))
    stale = [f for f in findings if f.field == "last_seen_days_ago"]
    assert stale and stale[0].confidence < 0.80
    assert GuardrailEngine().evaluate(stale[0]).disposition == "needs_human_review"


def test_critical_finding_requires_human_approval(root, desired_state, identity_policy):
    critical = [f for f in drifted_findings(root, desired_state, identity_policy) if f.severity == "critical"]
    assert critical
    assert GuardrailEngine().evaluate(critical[0]).disposition == "needs_human_approval"


def test_remediation_without_approval_is_blocked_and_logged(tmp_path, root, desired_state, identity_policy):
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path)
    plan = generate_plan(drifted_findings(root, desired_state, identity_policy), None, logger)
    assert plan["status"] == "blocked"
    assert plan["steps"] == []
    assert plan["auto_remediated"] == 0
    events = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert any(e["event"] == "remediation_blocked" for e in events)


def test_remediation_with_invalid_approval_is_blocked(tmp_path, root, desired_state, identity_policy):
    bad = tmp_path / "approval.json"
    bad.write_text(json.dumps({"approver": "", "timestamp": "not-a-date"}), encoding="utf-8")
    plan = generate_plan(drifted_findings(root, desired_state, identity_policy), bad)
    assert plan["status"] == "blocked"
    assert plan["approval_errors"]


def test_remediation_with_valid_approval_generates_plan_only(tmp_path, root, desired_state, identity_policy):
    approval = tmp_path / "approval.json"
    approval.write_text(
        json.dumps({"approver": "A. Reviewer", "timestamp": datetime.now(timezone.utc).isoformat()}),
        encoding="utf-8",
    )
    findings = DriftAnalyzer(desired_state, identity_policy).analyze(load(root, "fixtures/drifted.json"))
    plan = generate_plan(findings, approval)
    assert plan["status"] == "plan_generated"
    assert plan["auto_remediated"] == 0
    assert plan["steps"]
    # The low-confidence stale-device finding is held for human review, not planned.
    held_ids = {h["finding_id"] for h in plan["held"]}
    stale_ids = {f.finding_id for f in findings if f.field == "last_seen_days_ago"}
    assert stale_ids <= held_ids
