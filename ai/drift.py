"""Deterministic config drift analyzer.

Compares desired state (rendered by Terraform policy artifacts) with an
observed state snapshot. Every finding cites the policy clause it came
from, carries a confidence score, and is validated as structured data
before it leaves the analyzer. Direct field mismatches score 0.95 to 1.0.
Heuristic signals (stale reporting) score lower so guardrails can route
them to a human.
"""

from __future__ import annotations

from .feedback import Feedback, load_feedback
from .findings import Finding


def _version_tuple(version: str) -> tuple[int, ...]:
    parts = []
    for chunk in str(version).replace("-", ".").split("."):
        digits = "".join(c for c in chunk if c.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts)


def version_lt(observed: str, minimum: str) -> bool:
    a, b = _version_tuple(observed), _version_tuple(minimum)
    width = max(len(a), len(b))
    a = a + (0,) * (width - len(a))
    b = b + (0,) * (width - len(b))
    return a < b


class DriftAnalyzer:
    def __init__(self, desired_state: dict, identity_policy: dict | None = None,
                 feedback: Feedback | None = None):
        self.desired = desired_state
        self.identity = identity_policy or {}
        self.feedback = feedback or load_feedback(None)
        self.suppressed = 0

    def _add(self, findings: list[Finding], finding: Finding) -> None:
        key = (finding.resource, finding.field)
        if key in self.feedback.allowlist:
            self.suppressed += 1
            return
        override = self.feedback.severity_overrides.get(key)
        if override:
            finding.severity = override
        findings.append(finding)

    def analyze(self, observed: dict) -> list[Finding]:
        findings: list[Finding] = []
        self.suppressed = 0
        d = self.desired
        min_os = d.get("min_os_versions", {})

        for device in observed.get("devices", []):
            rid = str(device.get("device_id", "unknown-device"))
            platform = str(device.get("platform", "")).lower()

            minimum = min_os.get(platform)
            if minimum and version_lt(str(device.get("os_version", "0")), minimum):
                major_behind = _version_tuple(str(device.get("os_version", "0")))[0] < _version_tuple(minimum)[0]
                self._add(findings, Finding(
                    severity="high" if major_behind else "medium",
                    resource=rid, field="os_version",
                    expected=f">= {minimum}", observed=device.get("os_version"),
                    evidence="device.os_version.minimum", confidence=0.98,
                ))

            if d.get("disk_encryption_required") and device.get("disk_encryption") is not True:
                self._add(findings, Finding(
                    severity="critical", resource=rid, field="disk_encryption",
                    expected=True, observed=device.get("disk_encryption"),
                    evidence="device.disk_encryption.required", confidence=1.0,
                ))

            if d.get("firewall_required") and device.get("firewall_enabled") is not True:
                self._add(findings, Finding(
                    severity="high", resource=rid, field="firewall_enabled",
                    expected=True, observed=device.get("firewall_enabled"),
                    evidence="device.firewall.required", confidence=1.0,
                ))

            if d.get("edr_required") and device.get("edr_installed") is not True:
                self._add(findings, Finding(
                    severity="critical", resource=rid, field="edr_installed",
                    expected=True, observed=device.get("edr_installed"),
                    evidence="device.edr.healthy", confidence=1.0,
                ))
            elif d.get("edr_healthy_required") and device.get("edr_healthy") is not True:
                self._add(findings, Finding(
                    severity="high", resource=rid, field="edr_healthy",
                    expected=True, observed=device.get("edr_healthy"),
                    evidence="device.edr.healthy", confidence=0.95,
                ))

            lock_max = d.get("screen_lock_max_minutes")
            lock = device.get("screen_lock_minutes")
            if lock_max is not None and isinstance(lock, (int, float)) and lock > lock_max:
                self._add(findings, Finding(
                    severity="medium", resource=rid, field="screen_lock_minutes",
                    expected=f"<= {lock_max}", observed=lock,
                    evidence="device.screen_lock.maximum", confidence=0.97,
                ))

            seen_max = d.get("last_seen_max_days", 30)
            seen = device.get("last_seen_days_ago")
            if isinstance(seen, (int, float)) and seen > seen_max:
                # Heuristic signal: a silent device may be retired, so
                # confidence is lower and guardrails will ask a human.
                self._add(findings, Finding(
                    severity="low", resource=rid, field="last_seen_days_ago",
                    expected=f"<= {seen_max}", observed=seen,
                    evidence="device.last_seen.freshness", confidence=0.62,
                ))

        groups = self.identity.get("groups", {})
        memberships = observed.get("group_memberships", {}) or {}
        for group_name, spec in groups.items():
            max_members = spec.get("max_members")
            members = memberships.get(group_name, [])
            if max_members is not None and len(members) > max_members:
                self._add(findings, Finding(
                    severity="critical", resource=f"group:{group_name}", field="members",
                    expected=f"<= {max_members} standing members", observed=members,
                    evidence="identity.groups.break_glass.standing_membership", confidence=1.0,
                ))

        logging_obs = observed.get("logging") or {}
        for source, enabled in (logging_obs.get("sources") or {}).items():
            if enabled is not True:
                self._add(findings, Finding(
                    severity="high", resource=f"logging:{source}", field="enabled",
                    expected=True, observed=enabled,
                    evidence="logging.audit.enabled", confidence=0.99,
                ))

        return findings
