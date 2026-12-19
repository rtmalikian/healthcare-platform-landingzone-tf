import json

from ai.drift import DriftAnalyzer
from ai.eval_harness import THRESHOLDS, run_eval
from ai.feedback import load_feedback
from ai.observability import AuditLogger


def load(root, rel):
    return json.loads((root / rel).read_text(encoding="utf-8"))


def test_eval_thresholds_pass(root, desired_state, identity_policy):
    metrics = run_eval(root / "eval/cases.json", desired_state, identity_policy)
    assert metrics["cases"] >= 12
    assert metrics["f1"] >= THRESHOLDS["f1_min"], metrics
    assert metrics["precision"] >= THRESHOLDS["precision_min"], metrics
    assert metrics["recall"] >= THRESHOLDS["recall_min"], metrics
    assert metrics["severity_accuracy"] >= THRESHOLDS["severity_accuracy_min"], metrics
    assert metrics["auto_remediations_without_approval"] == 0
    assert metrics["low_confidence_routed_to_human"] == metrics["low_confidence_total"]
    assert metrics["passed"] is True


def test_feedback_allowlist_suppresses_accepted_risk(root, desired_state, identity_policy):
    observed = load(root, "fixtures/drifted.json")
    baseline = DriftAnalyzer(desired_state, identity_policy).analyze(observed)
    feedback = load_feedback(root / "fixtures/feedback.example.jsonl")
    analyzer = DriftAnalyzer(desired_state, identity_policy, feedback)
    filtered = analyzer.analyze(observed)
    assert len(filtered) == len(baseline) - 1
    assert analyzer.suppressed == 1
    assert all(f.field != "last_seen_days_ago" for f in filtered)


def test_feedback_severity_override_changes_later_runs(tmp_path, root, desired_state, identity_policy):
    verdicts = tmp_path / "verdicts.jsonl"
    verdicts.write_text(
        json.dumps({"resource": "ws-002", "field": "screen_lock_minutes", "verdict": "confirmed",
                    "severity_override": "low", "reviewer": "platform-team"}) + "\n",
        encoding="utf-8",
    )
    feedback = load_feedback(verdicts)
    findings = DriftAnalyzer(desired_state, identity_policy, feedback).analyze(load(root, "fixtures/drifted.json"))
    lock = [f for f in findings if f.resource == "ws-002" and f.field == "screen_lock_minutes"]
    assert lock and lock[0].severity == "low"


def test_audit_logger_writes_jsonl_with_run_id(tmp_path):
    path = tmp_path / "audit.jsonl"
    logger = AuditLogger(path)
    logger.log("run_started", analyzer_version="drift-analyzer/1.0.0")
    logger.log("run_complete", finding_count=3)
    lines = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 2
    assert all(line["run_id"] == logger.run_id for line in lines)
    assert all("elapsed_ms" in line for line in lines)
