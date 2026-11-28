"""Evaluates the vendor's independent assurance (ISO 27001 certificate, SOC 2 report).

The result decides how much the assessment can rely on third-party assurance:

* valid ISO 27001:2022 certificate covering the service, or a current,
  unqualified SOC 2 Type II report  ->  "reduced_mapping"
  (self-reported gaps are still raised, but missing evidence is accepted as
  covered by the audit, and the ISO view focuses on gaps only)
* anything else  ->  "full_mapping"
  (every finding is mapped to ISO/IEC 27001:2022 Annex A and ISMS clauses so
  the vendor gets a certification-readiness view)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, timedelta
from typing import Optional

from .models import Certification, CertificationStatus, Questionnaire

# ISO/IEC 27001:2013 certificates had to transition to the 2022 edition by this date.
ISO_2013_TRANSITION_DEADLINE = date(2025, 10, 31)
SOC2_MAX_AGE = timedelta(days=365)


@dataclass
class CertIssue:
    title: str
    severity: str  # Critical/High/Medium/Low/Info
    rationale: str
    remediation: str
    isms: list[str] = field(default_factory=list)
    soc2: list[str] = field(default_factory=list)


def _evaluate_iso(cert: Certification, as_of: date, issues: list[CertIssue]) -> str:
    if cert.expires and cert.expires < as_of:
        issues.append(CertIssue(
            title="ISO 27001 certificate has expired",
            severity="High",
            rationale=f"The certificate expired on {cert.expires.isoformat()}, so it gives no current assurance.",
            remediation="Request the current certificate or evidence of the recertification audit. Until it is provided, treat the vendor as uncertified.",
            isms=["9.2", "9.3"],
        ))
        return "expired"
    if (cert.standard_version or "2022").startswith("2013") and as_of > ISO_2013_TRANSITION_DEADLINE:
        issues.append(CertIssue(
            title="ISO 27001 certificate is against the superseded 2013 edition",
            severity="Medium",
            rationale="The transition deadline to ISO/IEC 27001:2022 (31 Oct 2025) has passed, so a 2013-edition certificate is no longer valid.",
            remediation="Request a certificate issued against ISO/IEC 27001:2022 and the updated Statement of Applicability.",
            isms=["6.1.3"],
        ))
        return "outdated_version"
    if cert.scope_covers_service is False:
        issues.append(CertIssue(
            title="ISO 27001 certificate scope does not cover the assessed service",
            severity="Medium",
            rationale=f"The certificate scope ('{cert.scope or 'not stated'}') does not include the service being procured.",
            remediation="Ask the vendor to extend the ISMS scope to the service, or assess the service's controls directly.",
            isms=["4.3"],
        ))
        return "scope_mismatch"
    if cert.scope_covers_service is None:
        issues.append(CertIssue(
            title="Confirm ISO 27001 certificate scope",
            severity="Low",
            rationale="The vendor did not state whether the certificate scope includes the assessed service.",
            remediation="Obtain the certificate and Statement of Applicability, and confirm that the scope statement names the service.",
            isms=["4.3"],
        ))
    return "valid"


def _evaluate_soc2(cert: Certification, as_of: date, issues: list[CertIssue]) -> str:
    if cert.report_type == "Type I":
        issues.append(CertIssue(
            title="Only a SOC 2 Type I report is available",
            severity="Medium",
            rationale="A Type I report covers control design at a single point in time and does not test whether controls operated effectively.",
            remediation="Request a SOC 2 Type II report, or a committed date for one, and supplement with targeted evidence requests.",
            soc2=["CC4.1"],
        ))
        return "type1_only"
    if cert.qualified_opinion:
        issues.append(CertIssue(
            title="SOC 2 report carries a qualified opinion",
            severity="High",
            rationale="The auditor qualified the opinion, meaning one or more controls did not meet the criteria.",
            remediation="Review the qualified areas and request the vendor's management response and remediation evidence.",
            soc2=["CC4.1"],
        ))
        return "qualified"
    status = "type2_current"
    if cert.period_end and as_of - cert.period_end > SOC2_MAX_AGE:
        issues.append(CertIssue(
            title="SOC 2 Type II report is more than 12 months old",
            severity="Medium",
            rationale=f"The report period ended {cert.period_end.isoformat()}; assurance for the time since then is missing.",
            remediation="Request the latest report or a bridge letter covering the gap period.",
            soc2=["CC4.1"],
        ))
        status = "type2_stale"
    if cert.exceptions_noted:
        issues.append(CertIssue(
            title=f"SOC 2 report notes {cert.exceptions_noted} testing exception(s)",
            severity="Low",
            rationale="Exceptions noted in testing may indicate controls that did not operate consistently.",
            remediation="Review each exception and the vendor's response, and confirm the affected controls are relevant to your use of the service.",
            soc2=["CC4.1"],
        ))
    return status


def evaluate(q: Questionnaire, as_of: Optional[date] = None) -> tuple[CertificationStatus, list[CertIssue]]:
    as_of = as_of or date.today()
    issues: list[CertIssue] = []
    iso_status, soc_status = "none", "none"

    isos = [c for c in q.certifications if c.type == "ISO27001"]
    socs = [c for c in q.certifications if c.type == "SOC2"]
    if isos:
        # pick the most recent certificate
        iso = max(isos, key=lambda c: c.expires or date.min)
        iso_status = _evaluate_iso(iso, as_of, issues)
    if socs:
        soc = max(socs, key=lambda c: c.period_end or date.min)
        soc_status = _evaluate_soc2(soc, as_of, issues)

    reliable = iso_status == "valid" or soc_status == "type2_current"

    if not isos and not socs:
        issues.append(CertIssue(
            title="No independent security certification or attestation",
            severity="High" if q.vendor.data_classification in ("confidential", "restricted") else "Medium",
            rationale="The vendor holds neither an ISO/IEC 27001 certificate nor a SOC 2 report, so every control claim is self-attested.",
            remediation="Ask for a roadmap to ISO/IEC 27001:2022 certification or a SOC 2 Type II report. In the meantime, require contractual audit rights, a recent penetration-test summary and evidence for high-impact controls.",
            isms=["9.2"],
            soc2=["CC4.1"],
        ))
    elif not reliable:
        issues.append(CertIssue(
            title="Independent assurance cannot be relied on",
            severity="Medium",
            rationale="The vendor's certifications/reports are not current or not sufficient, so the assessment treats the vendor as uncertified.",
            remediation="Resolve the certification issues above. Until then, the ISO 27001 gap mapping in this report applies in full.",
            isms=["9.2"],
        ))

    labels = {
        "valid": "ISO 27001: valid", "expired": "ISO 27001: expired",
        "outdated_version": "ISO 27001: 2013 edition (superseded)",
        "scope_mismatch": "ISO 27001: scope excludes service", "none": "ISO 27001: none",
    }
    soc_labels = {
        "type2_current": "SOC 2: Type II current", "type2_stale": "SOC 2: Type II stale",
        "type1_only": "SOC 2: Type I only", "qualified": "SOC 2: qualified opinion", "none": "SOC 2: none",
    }
    status = CertificationStatus(
        iso27001=iso_status,
        soc2=soc_status,
        reliance="reduced_mapping" if reliable else "full_mapping",
        summary=f"{labels[iso_status]}; {soc_labels[soc_status]}",
        details=[i.title for i in issues],
    )
    return status, issues
