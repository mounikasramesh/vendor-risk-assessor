import json

import pytest

from vendorguard import llm
from vendorguard.engine import analyze
from vendorguard.models import AssessmentState, Disposition, Severity
from vendorguard.security import AuditLog, EncryptedStore, User, canonical_hash
from vendorguard.workflow import PermissionDenied, ReviewService, WorkflowError, published_view

from .conftest import AS_OF, FakeLLM

ALICE = User("alice", "analyst", "Alice")
BOB = User("bob", "reviewer", "Bob")
CAROL = User("carol", "admin", "Carol")
DAVE = User("dave", "viewer", "Dave")


@pytest.fixture
def svc(tmp_path):
    return ReviewService(EncryptedStore(tmp_path), AuditLog(tmp_path / "audit.log"))


@pytest.fixture
def draft(svc, brightwater):
    a = analyze(brightwater, created_by="alice", as_of=AS_OF)
    resp = json.dumps({"executive_summary": "ok", "finding_notes": [], "additional_findings": [
        {"question_id": None, "title": "AI extra", "severity": "Medium", "rationale": "r", "iso_controls": [], "remediation": "fix"}]})
    llm.enrich(a, FakeLLM(resp))
    return svc.create(a, ALICE)


def test_happy_path_to_publish(svc, draft):
    svc.submit(draft, ALICE)
    n = svc.accept_remaining_rules_findings(draft, BOB)
    assert n == len(draft.findings) - 1  # AI finding excluded
    with pytest.raises(WorkflowError, match="still need a disposition"):
        svc.approve(draft, BOB)
    ai = next(f for f in draft.findings if f.source == "ai")
    svc.disposition(draft, ai.id, BOB, Disposition.DISMISSED, "not supported by evidence")
    svc.approve(draft, BOB)
    svc.publish(draft, BOB)
    assert draft.state == AssessmentState.PUBLISHED
    view = published_view(draft)
    assert draft.published_hash == canonical_hash(view)
    assert ai.id not in [f["id"] for f in view["findings"]]  # dismissed findings are not published
    snap = svc.store.load_published_snapshot(draft.id, draft.revision)
    assert snap["sha256"] == draft.published_hash
    assert svc.audit.verify()[0]


def test_separation_of_duties(svc, brightwater):
    a = svc.create(analyze(brightwater, created_by="carol", as_of=AS_OF), CAROL)
    svc.submit(a, CAROL)
    svc.accept_remaining_rules_findings(a, CAROL)
    with pytest.raises(PermissionDenied, match="separation of duties"):
        svc.approve(a, CAROL)
    svc.approve(a, BOB)  # a different reviewer can


def test_role_permissions(svc, draft):
    with pytest.raises(PermissionDenied):
        svc.submit(draft, DAVE)          # viewers are read-only
    with pytest.raises(PermissionDenied):
        svc.create(draft, BOB)           # reviewers do not author assessments
    svc.submit(draft, ALICE)
    with pytest.raises(PermissionDenied):
        svc.approve(draft, ALICE)        # analysts cannot approve
    with pytest.raises(PermissionDenied):
        svc.accept_remaining_rules_findings(draft, ALICE)


def test_dismiss_and_modify_require_justification(svc, draft):
    svc.submit(draft, ALICE)
    fid = draft.findings[0].id
    with pytest.raises(WorkflowError, match="justification"):
        svc.disposition(draft, fid, BOB, Disposition.DISMISSED, "")
    with pytest.raises(WorkflowError, match="justification"):
        svc.disposition(draft, fid, BOB, Disposition.MODIFIED, None, Severity.LOW)
    svc.disposition(draft, fid, BOB, Disposition.MODIFIED, "compensating control verified", Severity.LOW)
    assert draft.findings[0].severity == Severity.LOW and draft.findings[0].remediation.target_days == 180


def test_cannot_publish_without_approval(svc, draft):
    with pytest.raises(WorkflowError):
        svc.publish(draft, BOB)
    svc.submit(draft, ALICE)
    with pytest.raises(WorkflowError):
        svc.publish(draft, BOB)


def test_published_is_frozen_and_revisable(svc, draft):
    svc.submit(draft, ALICE)
    for f in draft.findings:
        svc.disposition(draft, f.id, BOB, Disposition.ACCEPTED)
    svc.approve(draft, BOB)
    svc.publish(draft, BOB)
    with pytest.raises(WorkflowError):
        svc.disposition(draft, draft.findings[0].id, BOB, Disposition.DISMISSED, "x")
    with pytest.raises(WorkflowError):
        svc.submit(draft, ALICE)
    with pytest.raises(FileExistsError):
        svc.store.save_published_snapshot(draft, {})
    b = svc.new_revision(draft, ALICE)
    assert b.revision == 2 and b.state == AssessmentState.DRAFT
    assert all(f.disposition == Disposition.PENDING for f in b.findings)


def test_request_changes_round_trip(svc, draft):
    svc.submit(draft, ALICE)
    with pytest.raises(WorkflowError):
        svc.request_changes(draft, BOB, "  ")
    svc.request_changes(draft, BOB, "verify MFA evidence")
    assert draft.state == AssessmentState.CHANGES_REQUESTED
    svc.submit(draft, ALICE)
    assert draft.state == AssessmentState.IN_REVIEW
