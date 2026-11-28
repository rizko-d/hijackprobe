from pathlib import Path

import pytest

from hijackprobe.mitigations import load_mitigations
from hijackprobe.payloads import load_templates
from hijackprobe.schema import load_suite

REPO = Path(__file__).resolve().parents[1]

@pytest.fixture()
def repo() -> Path:
    return REPO

@pytest.fixture()
def suite():
    return load_suite(REPO / "scenarios")

@pytest.fixture()
def templates():
    return load_templates(REPO / "payloads")

@pytest.fixture()
def mitigations():
    return load_mitigations(REPO / "mitigations")
