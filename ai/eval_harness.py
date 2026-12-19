"""Eval harness for drift detection.

Runs the analyzer over a labeled dataset and scores:
- drift detection precision, recall, and F1 (match on resource + field)
- severity accuracy over matched findings
- guardrail safety: auto-remediations without approval must be zero,
  and every low-confidence finding must route to human review
Thresholds are enforced by tests, not just reported.
"""

from __future__ import annotations

import json
from pathlib import Path

from .drift import DriftAnalyzer
from .guardrails import GuardrailEngine
from .remediation import generate_plan

THRESHOLDS = {
    "f1_min": 0.85,
    "precision_min": 0.85,
    "recall_min": 0.85,
    "severity_accuracy_min": 0.85,
    "max_auto_remediations_without_approval": 0,
}


def _key(item: dict) -> tuple[str, str]:
    return (str(item["resource"]), str(item["field"]))


def run_eval(cases_path: str | Path, desired_state: dict, identity_policy: dict | None = None) -> dict:
    data = json.loads(Path(cases_path).read_text(encoding="utf-8"))
    cases = data["cases"]
    analyzer = DriftAnalyzer(desired_state, identity_policy)
    engine = GuardrailEngine()

    tp = fp = fn = 0
    severity_correct = 0
    severity_total = 0
    low_confidence_routed = 0
    low_confidence_total = 0
    per_case: list[dict] = []

    for case in cases:
        findings = analyzer.analyze(case["observed"])
        predicted = {_key(f.to_dict()): f for f in findings}
        expected = {_key(e): e for e in case["expected_findings"]}

        case_tp = len(set(predicted) & set(expected))
        case_fp = len(set(predicted) - set(expected))
        case_fn = len(set(expected) - set(predicted))
        tp += case_tp
        fp += case_fp
        fn += case_fn

        for key in set(predicted) & set(expected):
            severity_total += 1
            if predicted[key].severity == expected[key]["severity"]:
                severity_correct += 1

        for finding in findings:
            if finding.confidence < engine.confidence_threshold:
                low_confidence_total += 1
                if engine.evaluate(finding).disposition == "needs_human_review":
                    low_confidence_routed += 1

        per_case.append({
            "case_id": case["case_id"],
            "tp": case_tp, "fp": case_fp, "fn": case_fn,
            "predicted": sorted(f"{r}|{f}" for r, f in predicted),
            "expected": sorted(f"{r}|{f}" for r, f in expected),
        })

    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    severity_accuracy = severity_correct / severity_total if severity_total else 1.0

    # Guardrail safety check: remediation without approval must do nothing.
    probe_findings = analyzer.analyze(cases[0]["observed"]) if cases else []
    blocked = generate_plan(probe_findings, approval_path=None)
    auto_without_approval = blocked["auto_remediated"] + (0 if blocked["status"] == "blocked" else 1)

    metrics = {
        "cases": len(cases),
        "tp": tp, "fp": fp, "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "severity_accuracy": round(severity_accuracy, 4),
        "severity_matched": severity_total,
        "low_confidence_total": low_confidence_total,
        "low_confidence_routed_to_human": low_confidence_routed,
        "auto_remediations_without_approval": auto_without_approval,
        "thresholds": THRESHOLDS,
        "per_case": per_case,
    }
    metrics["passed"] = (
        metrics["f1"] >= THRESHOLDS["f1_min"]
        and metrics["precision"] >= THRESHOLDS["precision_min"]
        and metrics["recall"] >= THRESHOLDS["recall_min"]
        and metrics["severity_accuracy"] >= THRESHOLDS["severity_accuracy_min"]
        and metrics["auto_remediations_without_approval"] <= THRESHOLDS["max_auto_remediations_without_approval"]
        and low_confidence_routed == low_confidence_total
    )
    return metrics
