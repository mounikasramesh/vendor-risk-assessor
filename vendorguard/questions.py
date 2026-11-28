"""Loads and validates the question bank."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal, Optional, Union

import yaml
from pydantic import BaseModel, Field, model_validator

from . import catalog

BANK_PATH = Path(__file__).parent / "data" / "question_bank.yaml"


class Question(BaseModel):
    id: str
    title: str
    domain: str
    question: str
    impact: int = Field(ge=1, le=5)
    iso: list[str] = Field(default_factory=list)
    isms: list[str] = Field(default_factory=list)
    soc2: list[str] = Field(default_factory=list)
    applies_to: Union[Literal["all"], list[str]] = "all"
    evidence: bool = False
    na_allowed: bool = False
    remediation: str
    contract_clause: Optional[str] = None

    @model_validator(mode="after")
    def check_refs(self) -> "Question":
        bad = [c for c in self.iso if not catalog.is_valid_annex_a(c)]
        bad += [c for c in self.isms if not catalog.is_valid_isms_clause(c)]
        bad += [c for c in self.soc2 if not catalog.is_valid_soc2(c)]
        if bad:
            raise ValueError(f"{self.id}: unknown control references {bad}")
        return self

    def applies(self, data_types: list[str]) -> bool:
        if self.applies_to == "all":
            return True
        return bool(set(self.applies_to) & set(data_types))


class QuestionBank(BaseModel):
    version: str
    domains: dict[str, str]
    questions: list[Question]

    @model_validator(mode="after")
    def check(self) -> "QuestionBank":
        ids = [q.id for q in self.questions]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate question ids")
        for q in self.questions:
            if q.domain not in self.domains:
                raise ValueError(f"{q.id}: unknown domain {q.domain}")
        return self

    def by_id(self) -> dict[str, Question]:
        return {q.id: q for q in self.questions}


@lru_cache(maxsize=1)
def load_bank(path: Optional[str] = None) -> QuestionBank:
    p = Path(path) if path else BANK_PATH
    with p.open(encoding="utf-8") as fh:
        return QuestionBank.model_validate(yaml.safe_load(fh))
