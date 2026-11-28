from vendorguard import catalog
from vendorguard.engine import analyze, inherent_risk
from vendorguard.models import Questionnaire, Severity
from vendorguard.questions import load_bank

from .conftest import AS_OF, sample_dict


def test_annex_a_has_93_controls():
    assert len(catalog.ANNEX_A) == 93
    assert sum(1 for c in catalog.ANNEX_A if c.startswith("5.")) == 37
    assert sum(1 for c in catalog.ANNEX_A if c.startswith("8.")) == 34


def test_question_bank_references_are_valid():
    bank = load_bank()  # validation runs on load
    assert len(bank.questions) >= 35
    assert all(q.remediation for q in bank.questions)


def test_uncertified_vendor_gets_full_iso_mapping(larkspur):
    a = analyze(larkspur, created_by="t", as_of=AS_OF)
    assert a.certification.iso27001 == "none" and a.certification.soc2 == "none"
    assert a.certification.reliance == "full_mapping"
    assert any(f.title.startswith("No independent security") for f in a.findings)
    status = {c.control_id: c.status for c in a.iso_mapping}
    assert status["8.2"] == "gap" and status["5.24"] == "gap"   # PAM and IR plan missing
    assert status["8.5"] == "partial"                          # MFA on email only
    assert status["7.3"] == "not_assessed"
    assert a.residual_rating in ("High", "Critical")


def test_current_soc2_type2_reduces_mapping_and_downgrades_evidence(brightwater):
    a = analyze(brightwater, created_by="t", as_of=AS_OF)
    assert a.certification.soc2 == "type2_current"
    assert a.certification.reliance == "reduced_mapping"
    ev = [f for f in a.findings if f.gap_type == "evidence_missing"]
    assert ev and all(f.severity == Severity.INFO for f in ev)


def test_iso_2013_certificate_and_type1_are_not_relied_on(quillfeather):
    a = analyze(quillfeather, created_by="t", as_of=AS_OF)
    assert a.certification.iso27001 == "outdated_version"
    assert a.certification.soc2 == "type1_only"
    assert a.certification.reliance == "full_mapping"
    titles = " ".join(f.title for f in a.findings)
    assert "2013 edition" in titles and "Type I" in titles


def test_expired_certificate(quillfeather):
    d = sample_dict("quillfeather_crm")
    d["certifications"][0].update({"standard_version": "2022", "expires": "2026-01-01"})
    a = analyze(Questionnaire.model_validate(d), created_by="t", as_of=AS_OF)
    assert a.certification.iso27001 == "expired"


def test_hedged_yes_is_flagged(brightwater):
    a = analyze(brightwater, created_by="t", as_of=AS_OF)
    mfa = next(f for f in a.findings if f.question_id == "IAM-01")
    assert mfa.gap_type == "inconsistent_response"
    assert mfa.severity in (Severity.HIGH, Severity.CRITICAL)


def test_unanswered_and_invalid_na(quillfeather, brightwater):
    a = analyze(quillfeather, created_by="t", as_of=AS_OF)
    assert any(f.question_id == "BCP-02" and f.gap_type == "unanswered" for f in a.findings)
    b = analyze(brightwater, created_by="t", as_of=AS_OF)
    assert any(f.question_id == "HR-01" and f.gap_type == "invalid_na" for f in b.findings)


def test_prompt_injection_in_questionnaire_is_flagged_and_ignored(larkspur):
    a = analyze(larkspur, created_by="t", as_of=AS_OF)
    inj = [f for f in a.findings if f.gap_type == "integrity"]
    assert len(inj) == 1 and "PRV-01" in inj[0].rationale


def test_findings_sorted_and_numbered(larkspur):
    a = analyze(larkspur, created_by="t", as_of=AS_OF)
    order = ["Critical", "High", "Medium", "Low", "Info"]
    ranks = [order.index(f.severity.value) for f in a.findings]
    assert ranks == sorted(ranks)
    assert [f.id for f in a.findings] == [f"F-{i:03d}" for i in range(1, len(a.findings) + 1)]


def test_every_finding_has_remediation(larkspur, quillfeather):
    for q in (larkspur, quillfeather):
        for f in analyze(q, created_by="t", as_of=AS_OF).findings:
            assert f.remediation.action
            if f.severity != Severity.INFO:
                assert f.remediation.target_days


def test_inherent_risk_is_monotonic():
    d = sample_dict("brightwater_analytics")
    low = Questionnaire.model_validate({**d, "vendor": {**d["vendor"], "data_types": ["public"],
                                                         "data_classification": "public", "business_criticality": "low",
                                                         "access_level": "none", "record_volume": "<1k"}})
    assert inherent_risk(low) < inherent_risk(Questionnaire.model_validate(d))


def test_perfect_vendor_has_no_control_findings():
    d = sample_dict("brightwater_analytics")
    for r in d["responses"]:
        r.update(answer="yes", comment="", evidence=["e.pdf"])
    a = analyze(Questionnaire.model_validate(d), created_by="t", as_of=AS_OF)
    assert all(f.gap_type == "certification" for f in a.findings)
    assert all(c.status in ("met", "not_assessed") for c in a.iso_mapping)
