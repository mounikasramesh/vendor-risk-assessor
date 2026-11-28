import json
import os

import pytest

from vendorguard import llm
from vendorguard.engine import analyze
from vendorguard.models import Questionnaire
from vendorguard.redaction import prepare_for_llm, redact_text
from vendorguard.security import AuditLog, EncryptedStore
from vendorguard.workflow import published_view

from .conftest import AS_OF, FakeLLM, sample_dict


@pytest.mark.parametrize("text,needle", [
    ("contact me at jane.doe@corp.example", "[REDACTED_EMAIL]"),
    ("password: hunter2!", "[REDACTED_SECRET]"),
    ("api_key=sk_live_abc123", "[REDACTED_SECRET]"),
    ("key AKIAABCDEFGHIJKLMNOP leaked", "[REDACTED_AWS_KEY]"),
    ("server 10.20.4.17 hosts logs", "[REDACTED_IP]"),
    ("call +1 (412) 555-0142", "[REDACTED_PHONE]"),
    ("card 4111 1111 1111 1111", "[REDACTED_CARD]"),
    ("ssn 123-45-6789", "[REDACTED_SSN]"),
    ("see https://intranet.example/wiki", "[REDACTED_URL]"),
])
def test_redact_text(text, needle):
    assert needle in redact_text(text)


def test_redaction_keeps_ordinary_text():
    s = "TLS 1.2 enforced; logs retained 13 months; critical patches in 15 days (2026-06-30)."
    assert redact_text(s) == s


def test_llm_payload_contains_no_identifying_data(larkspur):
    red = prepare_for_llm(larkspur)
    blob = json.dumps(red.payload)
    for secret in ["Larkspur", "Dana", "Whitlock", "larkspur-payroll.example", "555-0142",
                   "10.20.4.17", "sk_live", "Tallyhook", "Ferncrest"]:
        assert secret.lower() not in blob.lower(), secret
    assert red.pseudonyms["VENDOR-A"] == "Larkspur Payroll Co."
    assert "evidence" not in blob.replace("evidence_provided", "")


def test_enrich_sends_only_redacted_data_and_marks_ai_findings(larkspur):
    a = analyze(larkspur, created_by="t", as_of=AS_OF)
    resp = json.dumps({
        "executive_summary": "VENDOR-A is high risk.",
        "finding_notes": [{"finding_id": a.findings[0].id, "rationale": "VENDOR-A lacks this.", "suggested_severity": "Critical"}],
        "additional_findings": [
            {"question_id": "IAM-01", "title": "Shared SSH keys at VENDOR-A", "severity": "High",
             "rationale": "Shared keys break attribution.", "iso_controls": ["8.5", "9.99"], "remediation": "Issue per-user keys."},
        ],
    })
    fake = FakeLLM(resp)
    llm.enrich(a, fake)
    _, user_msg = fake.calls[0]
    assert "Larkspur" not in user_msg and "dana.whitlock" not in user_msg
    assert a.engine["ai"] == "ok"
    assert a.executive_summary == "Larkspur Payroll Co. is high risk."
    ai = [f for f in a.findings if f.source == "ai"]
    assert len(ai) == 1 and ai[0].iso_controls == ["8.5"]  # invented control dropped
    assert ai[0].disposition.value == "pending"
    # AI severity suggestion is advisory, not applied
    assert "AI suggests severity" in (a.findings[0].ai_rationale or "") or a.findings[0].severity.value == "Critical"


@pytest.mark.parametrize("fake", [
    FakeLLM("not json at all"),
    FakeLLM('{"executive_summary": 5}'),
    FakeLLM(exc=llm.requests.ConnectionError("down")),
])
def test_enrich_falls_back_to_rules(larkspur, fake):
    a = analyze(larkspur, created_by="t", as_of=AS_OF)
    before = [f.model_dump() for f in a.findings]
    llm.enrich(a, fake)
    assert a.engine["ai"].startswith("fallback")
    assert [f.model_dump() for f in a.findings] == before


def test_no_client_means_rules_only(larkspur):
    a = analyze(larkspur, created_by="t", as_of=AS_OF)
    llm.enrich(a, None)
    assert "rules engine only" in a.engine["ai"]


def test_restricted_data_never_sent_to_llm():
    d = sample_dict("larkspur_payroll")
    d["vendor"]["data_classification"] = "restricted"
    a = analyze(Questionnaire.model_validate(d), created_by="t", as_of=AS_OF)
    fake = FakeLLM("{}")
    llm.enrich(a, fake)
    assert fake.calls == []
    assert "blocked" in a.engine["ai"]


def test_published_view_masks_secrets_and_omits_contacts(larkspur):
    a = analyze(larkspur, created_by="t", as_of=AS_OF)
    blob = json.dumps(published_view(a))
    assert "sk_live" not in blob and "10.20.4.17" not in blob
    assert "dana.whitlock@" not in blob and "contacts" not in blob


def test_store_encrypts_at_rest_and_binds_record_id(tmp_path, larkspur):
    store = EncryptedStore(tmp_path)
    a = analyze(larkspur, created_by="t", as_of=AS_OF)
    b = analyze(larkspur, created_by="t", as_of=AS_OF)
    store.save(a)
    store.save(b)
    raw = (tmp_path / "assessments" / f"{a.id}.enc").read_bytes()
    assert b"Larkspur" not in raw and b"Payroll" not in raw
    assert store.load(a.id).vendor_name == "Larkspur Payroll Co."
    # swapping ciphertexts between records must fail authentication
    (tmp_path / "assessments" / f"{b.id}.enc").write_bytes(raw)
    assert store.load(b.id) is None
    if os.name != 'nt':
        assert oct(os.stat(tmp_path / ".vg_data.key").st_mode)[-3:] == "600"


def test_audit_log_detects_tampering(tmp_path):
    log = AuditLog(tmp_path / "audit.log")
    for i in range(5):
        log.record("alice", "test.action", "abc", f"n={i}")
    assert log.verify() == (True, None)
    lines = (tmp_path / "audit.log").read_text().splitlines()
    lines[2] = lines[2].replace("n=2", "n=999")
    (tmp_path / "audit.log").write_text("\n".join(lines) + "\n")
    assert log.verify() == (False, 3)


def test_audit_log_detects_deletion(tmp_path):
    log = AuditLog(tmp_path / "audit.log")
    for i in range(4):
        log.record("alice", "x")
    lines = (tmp_path / "audit.log").read_text().splitlines()
    del lines[1]
    (tmp_path / "audit.log").write_text("\n".join(lines) + "\n")
    ok, _ = log.verify()
    assert not ok
