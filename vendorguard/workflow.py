"""Human-in-the-loop review workflow.

    draft ──submit──▶ in_review ──approve──▶ approved ──publish──▶ published
      ▲                  │
      └──request changes─┘ (changes_requested → resubmit)

Guardrails enforced in code (not just in the UI):
  * Only reviewers/admins can disposition findings, approve or publish.
  * Separation of duties: the approver cannot be the person who created
    or submitted the assessment (ISO/IEC 27001:2022 A.5.3).
  * Every finding must be dispositioned before approval. AI-sourced findings
    must be dispositioned one by one: they are excluded from "accept all".
  * Dismissing or modifying a finding requires a written justification.
  * Publishing freezes a canonical snapshot and records its SHA-256 hash.
    A published assessment can no longer be edited, only superseded by a new revision.
"""

from __future__ import annotations

import copy
import uuid
from typing import Optional

from .engine import rules_summary
from .models import (
    REMEDIATION_DAYS,
    Assessment,
    AssessmentState,
    Disposition,
    ReviewEvent,
    Severity,
    utcnow,
)
from .redaction import redact_text
from .security import AuditLog, EncryptedStore, User, canonical_hash


class WorkflowError(Exception):
    """Illegal state transition or incomplete review."""


class PermissionDenied(WorkflowError):
    """User lacks the role required for an action."""


def _require(user: User, perm: str) -> None:
    if not user.can(perm):
        raise PermissionDenied(f"{user.username} ({user.role}) is not permitted to {perm}")


def _require_state(a: Assessment, *states: AssessmentState) -> None:
    if a.state not in states:
        allowed = ", ".join(s.value for s in states)
        raise WorkflowError(f"action not allowed in state '{a.state.value}' (requires: {allowed})")


def _event(a: Assessment, user: User, action: str, note: Optional[str] = None) -> None:
    a.history.append(ReviewEvent(actor=user.username, action=action, note=note))


class ReviewService:
    def __init__(self, store: EncryptedStore, audit: AuditLog):
        self.store = store
        self.audit = audit

    def _commit(self, a: Assessment, user: User, action: str, detail: str = "") -> Assessment:
        self.store.save(a)
        self.audit.record(user.username, action, a.id, detail)
        return a

    # ---- creation -------------------------------------------------------
    def create(self, a: Assessment, user: User) -> Assessment:
        _require(user, "create")
        _event(a, user, "created", f"engine: ai={a.engine.get('ai')}")
        return self._commit(a, user, "assessment.created",
                            f"findings={len(a.findings)} ai={a.engine.get('ai')}")

    # ---- analyst ---------------------------------------------------------
    def submit(self, a: Assessment, user: User, note: Optional[str] = None) -> Assessment:
        _require(user, "submit")
        _require_state(a, AssessmentState.DRAFT, AssessmentState.CHANGES_REQUESTED)
        a.state = AssessmentState.IN_REVIEW
        a.submitted_by = user.username
        _event(a, user, "submitted for review", note)
        return self._commit(a, user, "assessment.submitted")

    # ---- reviewer --------------------------------------------------------
    def disposition(self, a: Assessment, finding_id: str, user: User, disposition: Disposition,
                    note: Optional[str] = None, new_severity: Optional[Severity] = None,
                    new_action: Optional[str] = None) -> Assessment:
        _require(user, "review")
        _require_state(a, AssessmentState.IN_REVIEW)
        f = next((x for x in a.findings if x.id == finding_id), None)
        if f is None:
            raise WorkflowError(f"unknown finding {finding_id}")
        if disposition == Disposition.PENDING:
            raise WorkflowError("cannot reset a finding to pending")
        if disposition in (Disposition.DISMISSED, Disposition.MODIFIED) and not (note and note.strip()):
            raise WorkflowError("a justification is required to dismiss or modify a finding")
        before = f.severity.value
        if disposition == Disposition.MODIFIED:
            if new_severity:
                f.severity = new_severity
                f.remediation.target_days = REMEDIATION_DAYS[new_severity]
            if new_action and new_action.strip():
                f.remediation.action = new_action.strip()
        f.disposition = disposition
        f.reviewer_note = (note or "").strip() or None
        f.reviewed_by = user.username
        _event(a, user, f"{disposition.value} {finding_id}", note)
        return self._commit(a, user, "finding.dispositioned",
                            f"{finding_id} {disposition.value} severity {before}->{f.severity.value}")

    def accept_remaining_rules_findings(self, a: Assessment, user: User) -> int:
        _require(user, "review")
        _require_state(a, AssessmentState.IN_REVIEW)
        n = 0
        for f in a.findings:
            if f.source == "rules" and f.disposition == Disposition.PENDING:
                f.disposition = Disposition.ACCEPTED
                f.reviewed_by = user.username
                n += 1
        _event(a, user, f"bulk-accepted {n} rules findings")
        self._commit(a, user, "finding.bulk_accept", f"count={n} (AI findings excluded)")
        return n

    def request_changes(self, a: Assessment, user: User, note: str) -> Assessment:
        _require(user, "review")
        _require_state(a, AssessmentState.IN_REVIEW)
        if not note or not note.strip():
            raise WorkflowError("explain what needs to change")
        a.state = AssessmentState.CHANGES_REQUESTED
        _event(a, user, "changes requested", note)
        return self._commit(a, user, "assessment.changes_requested")

    def approve(self, a: Assessment, user: User, note: Optional[str] = None) -> Assessment:
        _require(user, "approve")
        _require_state(a, AssessmentState.IN_REVIEW)
        if user.username in {a.created_by, a.submitted_by}:
            raise PermissionDenied("separation of duties: you cannot approve an assessment you created or submitted")
        pending = [f.id for f in a.findings if f.disposition == Disposition.PENDING]
        if pending:
            raise WorkflowError(f"{len(pending)} finding(s) still need a disposition: {', '.join(pending[:8])}")
        # Re-derive the summary if the AI did not write it, so it reflects dismissals/changes
        if a.engine.get("ai") != "ok":
            a.executive_summary = rules_summary(a)
        a.state = AssessmentState.APPROVED
        a.approved_by = user.username
        _event(a, user, "approved", note)
        return self._commit(a, user, "assessment.approved")

    def publish(self, a: Assessment, user: User) -> Assessment:
        _require(user, "publish")
        _require_state(a, AssessmentState.APPROVED)
        a.state = AssessmentState.PUBLISHED
        a.published_at = utcnow()
        _event(a, user, "published")
        snapshot = published_view(a)
        a.published_hash = canonical_hash(snapshot)
        self.store.save_published_snapshot(a, {**snapshot, "sha256": a.published_hash})
        return self._commit(a, user, "assessment.published", f"sha256={a.published_hash}")

    def new_revision(self, a: Assessment, user: User) -> Assessment:
        """Start a reassessment from a published report (the original stays frozen)."""
        _require(user, "create")
        _require_state(a, AssessmentState.PUBLISHED)
        b = copy.deepcopy(a)
        b.id = uuid.uuid4().hex[:12]
        b.revision = a.revision + 1
        b.state = AssessmentState.DRAFT
        b.created_by = user.username
        b.submitted_by = b.approved_by = b.published_at = b.published_hash = None
        for f in b.findings:
            f.disposition, f.reviewer_note, f.reviewed_by = Disposition.PENDING, None, None
        b.history = []
        _event(b, user, f"revision {b.revision} created from {a.id}")
        return self._commit(b, user, "assessment.revision_created", f"from={a.id}")


def published_view(a: Assessment) -> dict:
    """The content that goes into a published report.

    Data minimization: vendor contacts, evidence file names, dismissed findings
    and internal engine metadata are left out, and secrets/identifiers in vendor
    comments are masked.
    """
    v = a.questionnaire.vendor
    return {
        "assessment_id": a.id,
        "revision": a.revision,
        "vendor": {"name": v.name, "service": v.service, "data_types": v.data_types,
                   "data_classification": v.data_classification,
                   "business_criticality": v.business_criticality},
        "inherent_risk": {"rating": a.inherent_risk, "score": a.inherent_score},
        "residual_risk": {"rating": a.residual_rating, "score": a.residual_score},
        "certification": a.certification.model_dump(),
        "executive_summary": a.executive_summary,
        "findings": [
            {
                "id": f.id, "title": f.title, "severity": f.severity.value, "domain": f.domain,
                "source": f.source, "disposition": f.disposition.value, "rationale": f.rationale,
                "question_id": f.question_id, "vendor_answer": f.vendor_answer,
                # secrets, emails, phone numbers and IPs are masked even in internal reports
                "vendor_comment": redact_text(f.vendor_comment) if f.vendor_comment else None,
                "ai_rationale": f.ai_rationale, "iso_controls": f.iso_controls,
                "isms_clauses": f.isms_clauses, "soc2_criteria": f.soc2_criteria,
                "remediation": f.remediation.model_dump(), "reviewer_note": f.reviewer_note,
            }
            for f in a.findings if f.disposition != Disposition.DISMISSED
        ],
        "iso_mapping": [c.model_dump() for c in a.iso_mapping if c.status != "not_assessed"],
        "isms_readiness": [c.model_dump() for c in a.isms_readiness],
        "created_by": a.created_by,
        "approved_by": a.approved_by,
        "published_at": a.published_at,
        "ai_assisted": a.engine.get("ai") == "ok",
    }
