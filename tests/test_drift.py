import json

from ai.drift import DriftAnalyzer, version_lt
from ai.findings import validate_finding_dict
from ai.llm_adapter import LLMAdapter


def load(root, rel):
    return json.loads((root / rel).read_text(encoding="utf-8"))


def test_version_comparison():
    assert version_lt("14.0", "14.4")
    assert version_lt("10.0.19045", "10.0.22631")
    assert not version_lt("14.5", "14.4")
    assert not version_lt("22.04", "22.04")


def test_compliant_fixture_has_no_findings(root, desired_state, identity_policy):
    findings = DriftAnalyzer(desired_state, identity_policy).analyze(load(root, "fixtures/compliant.json"))
    assert findings == []


def test_drifted_fixture_findings_cite_policy_clauses(root, desired_state, identity_policy):
    findings = DriftAnalyzer(desired_state, identity_policy).analyze(load(root, "fixtures/drifted.json"))
    assert findings
    for finding in findings:
        assert validate_finding_dict(finding.to_dict()) == []
        assert "." in finding.evidence
    fields = {(f.resource, f.field) for f in findings}
    assert ("ws-002", "os_version") in fields
    assert ("mac-002", "firewall_enabled") in fields
    assert ("lnx-002", "last_seen_days_ago") in fields


def test_risky_fixture_has_critical_findings(root, desired_state, identity_policy):
    findings = DriftAnalyzer(desired_state, identity_policy).analyze(load(root, "fixtures/risky.json"))
    severities = {f.severity for f in findings}
    assert "critical" in severities
    assert ("group:break-glass-admins", "members") in {(f.resource, f.field) for f in findings}


def test_llm_adapter_falls_back_locally_and_grounds_explanation(root, desired_state, identity_policy):
    findings = DriftAnalyzer(desired_state, identity_policy).analyze(load(root, "fixtures/drifted.json"))
    adapter = LLMAdapter(endpoint="")
    explained = adapter.explain_all(findings)
    assert adapter.last_route == "local-fallback"
    for finding in explained:
        assert finding.evidence in finding.explanation
        assert finding.source == "deterministic+local-explainer"
