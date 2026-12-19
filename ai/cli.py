"""Command line entry point.

Examples:
  python -m ai.cli analyze --policy artifacts/device-compliance-policy.json \
      --identity artifacts/identity-policy.json \
      --observed fixtures/drifted.json --audit-log artifacts/audit.jsonl
  python -m ai.cli analyze ... --approval approval.json --plan-out plan.json
  python -m ai.cli eval --cases eval/cases.json --policy ... --identity ...
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import ANALYZER_VERSION
from .drift import DriftAnalyzer
from .eval_harness import run_eval
from .feedback import load_feedback
from .guardrails import GuardrailEngine
from .llm_adapter import LLMAdapter
from .observability import AuditLogger
from .remediation import generate_plan
from .validator import load_json


def _load_desired(policy_path: str) -> dict:
    policy = load_json(policy_path)
    return policy["desired_state"]


def cmd_analyze(args) -> int:
    logger = AuditLogger(args.audit_log)
    logger.log("run_started", analyzer_version=ANALYZER_VERSION, observed=args.observed)
    desired = _load_desired(args.policy)
    identity = load_json(args.identity) if args.identity else None
    observed = load_json(args.observed)
    feedback = load_feedback(args.feedback)
    if feedback.verdicts:
        logger.log("feedback_loaded", verdict_count=len(feedback.verdicts),
                   allowlisted=len(feedback.allowlist))

    analyzer = DriftAnalyzer(desired, identity, feedback)
    findings = analyzer.analyze(observed)
    adapter = LLMAdapter()
    findings = adapter.explain_all(findings)
    logger.log("analysis_complete", finding_count=len(findings),
               suppressed_by_feedback=analyzer.suppressed, llm_route=adapter.last_route)

    engine = GuardrailEngine()
    decisions = [vars(d) for d in engine.evaluate_all(findings)]
    by_severity: dict[str, int] = {}
    for f in findings:
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
    logger.log("guardrails_evaluated", by_severity=by_severity)

    plan = generate_plan(findings, args.approval, logger)
    result = {
        "run_id": logger.run_id,
        "analyzer_version": ANALYZER_VERSION,
        "snapshot_id": observed.get("snapshot_id"),
        "finding_count": len(findings),
        "by_severity": by_severity,
        "suppressed_by_feedback": analyzer.suppressed,
        "findings": [f.to_dict() for f in findings],
        "guardrail_decisions": decisions,
        "remediation": plan,
        "audit": logger.summary(),
    }
    logger.log("run_complete", finding_count=len(findings), remediation_status=plan["status"])
    text = json.dumps(result, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


def cmd_eval(args) -> int:
    desired = _load_desired(args.policy)
    identity = load_json(args.identity) if args.identity else None
    metrics = run_eval(args.cases, desired, identity)
    print(json.dumps(metrics, indent=2))
    return 0 if metrics["passed"] else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ai.cli")
    sub = parser.add_subparsers(dest="command", required=True)

    p_analyze = sub.add_parser("analyze")
    p_analyze.add_argument("--policy", required=True)
    p_analyze.add_argument("--identity")
    p_analyze.add_argument("--observed", required=True)
    p_analyze.add_argument("--approval")
    p_analyze.add_argument("--feedback")
    p_analyze.add_argument("--audit-log")
    p_analyze.add_argument("--out")
    p_analyze.set_defaults(func=cmd_analyze)

    p_eval = sub.add_parser("eval")
    p_eval.add_argument("--cases", required=True)
    p_eval.add_argument("--policy", required=True)
    p_eval.add_argument("--identity")
    p_eval.set_defaults(func=cmd_eval)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
