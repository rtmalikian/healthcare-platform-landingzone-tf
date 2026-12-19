import copy
import json

import pytest

from ai.validator import PolicyValidationError, load_json, validate_against_schema, validate_policy_file


def test_device_compliance_example_is_valid(root):
    policy = validate_policy_file(
        root / "policies/examples/device-compliance.example.json",
        root / "policies/schemas/device-compliance.schema.json",
    )
    assert policy["policy_id"].endswith("device-compliance")


def test_identity_example_is_valid(root):
    validate_policy_file(
        root / "policies/examples/identity.example.json",
        root / "policies/schemas/identity.schema.json",
    )


def test_observed_fixtures_are_valid(root):
    schema = load_json(root / "policies/schemas/observed-state.schema.json")
    for name in ("compliant.json", "drifted.json", "risky.json"):
        observed = load_json(root / "fixtures" / name)
        assert validate_against_schema(observed, schema) == [], name


def test_invalid_policy_missing_desired_state_fails_with_clear_error(root):
    schema = load_json(root / "policies/schemas/device-compliance.schema.json")
    bad = {"policy_id": "x-policy", "rules": [{"id": "DC-001", "clause": "a.b", "description": "Valid description."}]}
    errors = validate_against_schema(bad, schema)
    assert errors
    assert any("desired_state" in e for e in errors)


def test_invalid_policy_bad_rule_id_and_screen_lock_fail(root):
    schema = load_json(root / "policies/schemas/device-compliance.schema.json")
    policy = load_json(root / "policies/examples/device-compliance.example.json")
    bad = copy.deepcopy(policy)
    bad["rules"][0]["id"] = "RULE-1"
    bad["desired_state"]["screen_lock_max_minutes"] = 120
    errors = validate_against_schema(bad, schema)
    assert len(errors) >= 2


def test_validate_policy_file_raises_on_invalid(tmp_path, root):
    bad_path = tmp_path / "bad.json"
    bad_path.write_text(json.dumps({"policy_id": "x"}), encoding="utf-8")
    with pytest.raises(PolicyValidationError, match="failed schema validation"):
        validate_policy_file(bad_path, root / "policies/schemas/device-compliance.schema.json")


def test_terraform_rendered_policy_validates_when_present(root):
    rendered = root / "artifacts/device-compliance-policy.json"
    if not rendered.exists():
        pytest.skip("terraform apply has not rendered artifacts yet")
    validate_policy_file(rendered, root / "policies/schemas/device-compliance.schema.json")
    identity = root / "artifacts/identity-policy.json"
    validate_policy_file(identity, root / "policies/schemas/identity.schema.json")
