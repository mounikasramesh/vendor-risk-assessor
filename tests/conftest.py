import json
from datetime import date
from pathlib import Path

import pytest

from vendorguard.models import Questionnaire

SAMPLES = Path(__file__).resolve().parents[1] / "samples"
AS_OF = date(2026, 11, 27)


def load_sample(name: str) -> Questionnaire:
    return Questionnaire.model_validate_json((SAMPLES / f"{name}.json").read_text())


def sample_dict(name: str) -> dict:
    return json.loads((SAMPLES / f"{name}.json").read_text())


class FakeLLM:
    """Records the prompt it was sent and returns a canned response."""

    model = "fake-model"

    def __init__(self, response: str | None = None, exc: Exception | None = None):
        self.response = response
        self.exc = exc
        self.calls: list[tuple[str, str]] = []

    def complete(self, system: str, user: str) -> str:
        self.calls.append((system, user))
        if self.exc:
            raise self.exc
        return self.response or "{}"


@pytest.fixture
def larkspur():
    return load_sample("larkspur_payroll")


@pytest.fixture
def brightwater():
    return load_sample("brightwater_analytics")


@pytest.fixture
def quillfeather():
    return load_sample("quillfeather_crm")
