"""Data models for questionnaires, findings and assessments."""

from __future__ import annotations

from datetime import date, datetime, timezone
from enum import Enum
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# --------------------------------------------------------------------------
# Questionnaire (input)
# --------------------------------------------------------------------------

DataType = Literal["PII", "PHI", "payment", "credentials", "internal", "public"]
Answer = Literal["yes", "no", "partial", "na"]


class Contact(BaseModel):
    name: str
    email: Optional[str] = None
    role: Optional[str] = None


class VendorProfile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=200)
    service: str = Field(min_length=1, max_length=500)
    data_types: list[DataType] = Field(default_factory=list)
    data_classification: Literal["public", "internal", "confidential", "restricted"] = "confidential"
    business_criticality: Literal["low", "medium", "high", "critical"] = "medium"
    access_level: Literal["none", "read", "read_write", "admin"] = "read"
    record_volume: Literal["<1k", "1k-100k", "100k-1m", ">1m"] = "1k-100k"
    hosting: Optional[str] = None
    regions: list[str] = Field(default_factory=list)
    subprocessors: list[str] = Field(default_factory=list)
    contacts: list[Contact] = Field(default_factory=list)


class Certification(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["ISO27001", "SOC2"]
    # ISO 27001
    standard_version: Optional[str] = None  # e.g. "2022" or "2013"
    certificate_id: Optional[str] = None
    certification_body: Optional[str] = None
    issued: Optional[date] = None
    expires: Optional[date] = None
    scope: Optional[str] = None
    scope_covers_service: Optional[bool] = None  # does the cert scope include the assessed service?
    # SOC 2
    report_type: Optional[Literal["Type I", "Type II"]] = None
    period_start: Optional[date] = None
    period_end: Optional[date] = None
    auditor: Optional[str] = None
    trust_criteria: list[str] = Field(default_factory=list)
    qualified_opinion: bool = False
    exceptions_noted: int = 0


class Response(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    answer: Answer
    comment: str = Field(default="", max_length=4000)
    evidence: list[str] = Field(default_factory=list)


class Questionnaire(BaseModel):
    model_config = ConfigDict(extra="forbid")

    questionnaire_version: str = "2026.11"
    submitted: Optional[date] = None
    vendor: VendorProfile
    certifications: list[Certification] = Field(default_factory=list)
    responses: list[Response] = Field(default_factory=list)

    @field_validator("responses")
    @classmethod
    def unique_ids(cls, v: list[Response]) -> list[Response]:
        seen: set[str] = set()
        for r in v:
            if r.id in seen:
                raise ValueError(f"duplicate response id {r.id}")
            seen.add(r.id)
        return v


# --------------------------------------------------------------------------
# Findings and assessment (output)
# --------------------------------------------------------------------------

class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


SEVERITY_ORDER = {s: i for i, s in enumerate(
    [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO])}

REMEDIATION_DAYS = {
    Severity.CRITICAL: 30,
    Severity.HIGH: 60,
    Severity.MEDIUM: 90,
    Severity.LOW: 180,
    Severity.INFO: None,
}


class Disposition(str, Enum):
    PENDING = "pending"
    ACCEPTED = "accepted"
    MODIFIED = "modified"
    DISMISSED = "dismissed"


class Remediation(BaseModel):
    action: str
    target_days: Optional[int] = None
    compensating_control: Optional[str] = None
    contract_clause: Optional[str] = None


class Finding(BaseModel):
    id: str
    question_id: Optional[str] = None
    title: str
    gap_type: Literal[
        "control_missing",
        "control_partial",
        "unanswered",
        "evidence_missing",
        "inconsistent_response",
        "certification",
        "invalid_na",
        "ai_observation",
        "integrity",
    ]
    domain: str
    severity: Severity
    risk_score: float  # 0-25 (impact x likelihood, adjusted)
    rationale: str
    vendor_answer: Optional[str] = None
    vendor_comment: Optional[str] = None
    iso_controls: list[str] = Field(default_factory=list)
    isms_clauses: list[str] = Field(default_factory=list)
    soc2_criteria: list[str] = Field(default_factory=list)
    remediation: Remediation
    source: Literal["rules", "ai"] = "rules"
    ai_rationale: Optional[str] = None
    # Human review
    disposition: Disposition = Disposition.PENDING
    reviewer_note: Optional[str] = None
    reviewed_by: Optional[str] = None


class ControlStatus(BaseModel):
    control_id: str
    name: str
    theme: str
    status: Literal["met", "partial", "gap", "not_assessed"]
    questions: list[str] = Field(default_factory=list)


class CertificationStatus(BaseModel):
    iso27001: Literal["valid", "expired", "outdated_version", "scope_mismatch", "none"] = "none"
    soc2: Literal["type2_current", "type2_stale", "type1_only", "qualified", "none"] = "none"
    summary: str = ""
    reliance: Literal["full_mapping", "reduced_mapping"] = "full_mapping"
    details: list[str] = Field(default_factory=list)


class ReviewEvent(BaseModel):
    at: str = Field(default_factory=utcnow)
    actor: str
    action: str
    note: Optional[str] = None


class AssessmentState(str, Enum):
    DRAFT = "draft"
    IN_REVIEW = "in_review"
    CHANGES_REQUESTED = "changes_requested"
    APPROVED = "approved"
    PUBLISHED = "published"


class Assessment(BaseModel):
    id: str
    created_at: str = Field(default_factory=utcnow)
    created_by: str
    vendor_name: str
    questionnaire: Questionnaire
    inherent_risk: Literal["Low", "Moderate", "High", "Critical"]
    inherent_score: int
    residual_score: int  # 0-100, higher = riskier
    residual_rating: Literal["Low", "Moderate", "High", "Critical"]
    certification: CertificationStatus
    findings: list[Finding]
    iso_mapping: list[ControlStatus]
    isms_readiness: list[ControlStatus]
    executive_summary: str
    engine: dict = Field(default_factory=dict)  # which engines ran, model, redaction stats
    state: AssessmentState = AssessmentState.DRAFT
    submitted_by: Optional[str] = None
    approved_by: Optional[str] = None
    published_at: Optional[str] = None
    published_hash: Optional[str] = None
    history: list[ReviewEvent] = Field(default_factory=list)
    revision: int = 1
