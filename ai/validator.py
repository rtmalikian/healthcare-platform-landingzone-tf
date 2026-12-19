from __future__ import annotations

import json
from pathlib import Path


class PolicyValidationError(ValueError):
    pass


def load_json(path: str | Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def validate_against_schema(instance: dict, schema: dict) -> list[str]:
    """Validate with jsonschema when available, else a small hand-rolled subset.

    Returns a list of human-readable errors. Empty list means valid.
    """
    try:
        import jsonschema  # type: ignore

        validator_cls = jsonschema.validators.validator_for(schema)
        validator = validator_cls(schema)
        errors = sorted(validator.iter_errors(instance), key=lambda e: list(e.path))
        return [f"{'.'.join(str(p) for p in e.path) or '<root>'}: {e.message}" for e in errors]
    except ImportError:
        return _hand_rolled(instance, schema)


def _hand_rolled(instance, schema, path="<root>") -> list[str]:
    errors: list[str] = []
    expected_type = schema.get("type")
    type_map = {"object": dict, "array": list, "string": str, "boolean": bool, "number": (int, float), "integer": int}
    if expected_type and expected_type in type_map:
        py = type_map[expected_type]
        if expected_type in ("number", "integer") and isinstance(instance, bool):
            errors.append(f"{path}: expected {expected_type}")
            return errors
        if not isinstance(instance, py):
            errors.append(f"{path}: expected type {expected_type}")
            return errors
    if isinstance(instance, dict):
        for key in schema.get("required", []):
            if key not in instance:
                errors.append(f"{path}: missing required property '{key}'")
        props = schema.get("properties", {})
        for key, subschema in props.items():
            if key in instance:
                errors.extend(_hand_rolled(instance[key], subschema, f"{path}.{key}"))
        if schema.get("additionalProperties") is False:
            for key in instance:
                if key not in props:
                    errors.append(f"{path}: additional property '{key}' is not allowed")
        if "minProperties" in schema and len(instance) < schema["minProperties"]:
            errors.append(f"{path}: needs at least {schema['minProperties']} properties")
    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append(f"{path}: needs at least {schema['minItems']} items")
        item_schema = schema.get("items")
        if item_schema:
            for i, item in enumerate(instance):
                errors.extend(_hand_rolled(item, item_schema, f"{path}[{i}]"))
    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(f"{path}: shorter than minLength {schema['minLength']}")
        if "pattern" in schema:
            import re

            if not re.search(schema["pattern"], instance):
                errors.append(f"{path}: does not match pattern {schema['pattern']}")
    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: below minimum {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            errors.append(f"{path}: above maximum {schema['maximum']}")
    return errors


def validate_policy_file(policy_path: str | Path, schema_path: str | Path) -> dict:
    policy = load_json(policy_path)
    schema = load_json(schema_path)
    errors = validate_against_schema(policy, schema)
    if errors:
        raise PolicyValidationError(
            f"Policy {policy_path} failed schema validation:\n- " + "\n- ".join(errors)
        )
    return policy
