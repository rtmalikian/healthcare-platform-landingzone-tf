"""LLM-assisted explanation layer with a deterministic local fallback.

Design:
- The drift decision itself never depends on a hosted model. The
  deterministic analyzer in ai.drift produces findings from policy clauses.
- This adapter adds a plain-language explanation to each finding.
- Routing: if an operator configures a local model endpoint through the
  DRIFT_LLM_ENDPOINT environment variable, the adapter would call it and
  validate the structured reply. In this repository the endpoint call is a
  stub that always falls back to the local explainer, so tests and CI need
  no network and no API key. The fallback is recorded in the audit log.
- Every explanation is checked: it must mention the cited policy clause,
  otherwise it is dropped and replaced by the local explanation.
"""

from __future__ import annotations

import os

from .findings import Finding, validate_finding_dict


class LocalExplainer:
    name = "local-deterministic-explainer/1.0.0"

    def explain(self, finding: Finding) -> str:
        return (
            f"{finding.resource} field {finding.field} is {finding.observed!r}; "
            f"policy clause {finding.evidence} requires {finding.expected!r}. "
            f"Severity is {finding.severity} with confidence {finding.confidence:.2f}."
        )


class LLMAdapter:
    """Optional LLM adapter. Falls back to LocalExplainer in all local runs."""

    def __init__(self, endpoint: str | None = None):
        self.endpoint = endpoint if endpoint is not None else os.environ.get("DRIFT_LLM_ENDPOINT", "")
        self.local = LocalExplainer()
        self.last_route = "local-fallback"

    def _call_remote_stub(self, finding: Finding) -> dict | None:
        # A real deployment would POST a structured prompt here and parse a
        # JSON reply. Returning None keeps this repository self-contained
        # and forces the audited local fallback path.
        return None

    def explain(self, finding: Finding) -> Finding:
        errors = validate_finding_dict(finding.to_dict())
        if errors:
            raise ValueError(f"Refusing to explain invalid finding: {errors}")
        remote = self._call_remote_stub(finding) if self.endpoint else None
        if remote is not None:
            remote_errors = validate_finding_dict(remote)
            text = str(remote.get("explanation", ""))
            if not remote_errors and finding.evidence in text:
                finding.explanation = text
                finding.source = "llm-adapter"
                self.last_route = "llm"
                return finding
            # Unverified model output is dropped, never presented as fact.
        finding.explanation = self.local.explain(finding)
        finding.source = "deterministic+local-explainer"
        self.last_route = "local-fallback"
        return finding

    def explain_all(self, findings: list[Finding]) -> list[Finding]:
        return [self.explain(f) for f in findings]
