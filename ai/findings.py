from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")


@dataclass
class Finding:
    severity: str
    resource: str
    field: str
    expected: object
    observed: object
    evidence: str  # policy clause citation, for example device.disk_encryption.required
    confidence: float
    explanation: str = ""
    source: str = "deterministic"
    finding_id: str = field(default="")

    def __post_init__(self):
        if self.severity not in SEVERITIES:
            raise ValueError(f"severity must be one of {SEVERITIES}, got {self.severity!r}")
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("confidence must be between 0 and 1")
        if not self.evidence or "." not in self.evidence:
            raise ValueError("evidence must cite a policy clause, for example device.firewall.required")
        if not self.finding_id:
            raw = json.dumps(
                [self.resource, self.field, str(self.expected), str(self.observed), self.evidence],
                sort_keys=True,
            )
            self.finding_id = hashlib.sha256(raw.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        return cls(**data)


def validate_finding_dict(data: dict) -> list[str]:
    """Hand-rolled structured-output validation. Returns a list of errors, empty means valid."""
    errors: list[str] = []
    required = ["severity", "resource", "field", "expected", "observed", "evidence", "confidence"]
    for key in required:
        if key not in data:
            errors.append(f"missing required field: {key}")
    if errors:
        return errors
    if data["severity"] not in SEVERITIES:
        errors.append(f"severity must be one of {SEVERITIES}")
    conf = data["confidence"]
    if not isinstance(conf, (int, float)) or not 0.0 <= float(conf) <= 1.0:
        errors.append("confidence must be a number between 0 and 1")
    if not isinstance(data["evidence"], str) or "." not in data["evidence"]:
        errors.append("evidence must cite a policy clause containing a dot")
    for key in ("resource", "field"):
        if not isinstance(data[key], str) or not data[key]:
            errors.append(f"{key} must be a non-empty string")
    return errors
