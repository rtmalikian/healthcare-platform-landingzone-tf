import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def load(rel: str) -> dict:
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def root() -> Path:
    return ROOT


@pytest.fixture(scope="session")
def desired_state() -> dict:
    return load("policies/examples/device-compliance.example.json")["desired_state"]


@pytest.fixture(scope="session")
def identity_policy() -> dict:
    return load("policies/examples/identity.example.json")
