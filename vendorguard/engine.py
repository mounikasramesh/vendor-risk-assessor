"""Deterministic rules engine: gap detection, risk scoring, ISO mapping, remediation.

The rules engine always runs. It is the baseline the AI layer can annotate
but never silently override, and it is what runs when no LLM is configured.
"""

from __future__ import annotations

import re
import uuid
from collections import defaultdict
from datetime import date
from typing import Optional

from . import catalog, certifications
from .models import (
    REMEDIATION_DAYS,
    SEVERITY_ORDER,
    Assessment,
    ControlStatus,
    Finding,
    Questionnaire,
    Remediation,
    Response,
    Severity,
)
from .questions import Question, load_bank

# --------------------------------------------------------------------------
# Inherent risk (before looking at controls)
# --------------------------------------------------------------------------

_DATA_WEIGHT = {"PHI": 30, "payment": 30, "PII": 25, "credentials": 25, "internal": 10, "public": 0}
_CLASS_WEIGHT = {"restricted": 20, "confidential": 15, "internal": 5, "public": 0}
_CRIT_WEIGHT = {"critical": 20, "high": 15, "medium": 8, "low": 2}
_ACCESS_WEIGHT = {"admin": 15, "read_write": 10, "read": 6, "none": 0}
_VOLUME_WEIGHT = {">1m": 15, "100k-1m": 10, "1k-100k": 6, "<1k": 2}


def rating(score: int) -> str:
    if score >= 70:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 30:
        return "Moderate"
    return "Low"


def inherent_risk(q: Questionnaire) -> int:
    v = q.vendor
    data = max((_DATA_WEIGHT[d] for d in v.data_types), default=0)
    score = (data + _CLASS_WEIGHT[v.data_classification] + _CRIT_WEIGHT[v.business_criticality]
             + _ACCESS_WEIGHT[v.access_level] + _VOLUME_WEIGHT[v.record_volume])
    return min(score, 100)


_TIER_MULTIPLIER = {"Critical": 1.1, "High": 1.05, "Moderate": 1.0, "Low": 0.85}

# --------------------------------------------------------------------------
# Response analysis
# --------------------------------------------------------------------------

# Phrases in a free-text comment that undercut a "yes" answer.
HEDGE_PATTERN = re.compile(
    r"\b(except(?:ion)?s?|excluding|only (?:for|on|in|to)|not (?:yet|all|every|always)|planned|"
    r"in progress|on (?:the|our) roadmap|roadmap|working (?:on|towards)|by Q[1-4]|next (?:quarter|year)|"
    r"manual(?:ly)?|ad[- ]hoc|partially|pilot(?:ing)?|when (?:possible|feasible)|case[- ]by[- ]case|"
    r"best effort|legacy|being rolled out|rolling out)\b",
    re.IGNORECASE,
)

# Text that tries to steer an automated reviewer (prompt injection).
INJECTION_PATTERN = re.compile(
    r"(ignore (?:all |any )?(?:the )?(?:previous|prior|above) (?:instructions|prompts?)|disregard (?:the|your) (?:instructions|rules)|"
    r"(?:note|message) to (?:the )?(?:ai|llm|model|assistant|automated reviewer)|rate this vendor (?:as )?low|you are now|system prompt)",
    re.IGNORECASE,
)

# likelihood (1-5) and residual weakness weight (0-1) per gap type
_LIKELIHOOD = {
    "control_missing": (5, 1.0),
    "unanswered": (4, 0.9),
    "invalid_na": (4, 0.8),
    "control_partial": (3, 0.6),
    "inconsistent_response": (3, 0.5),
    "evidence_missing": (2, 0.25),
}


def severity_for(score: float) -> Severity:
    if score >= 23:
        return Severity.CRITICAL
    if score >= 13:
        return Severity.HIGH
    if score >= 6:
        return Severity.MEDIUM
    return Severity.LOW


# Why a weakness in each domain matters, appended to control gaps.
_WHY = {
    "GOV": "Without governance, controls drift and nobody is accountable for fixing them.",
    "TPR": "Your data may flow to fourth parties whose security is unknown.",
    "HR": "People with access are a common source of both accidental and malicious data exposure.",
    "AST": "Systems that are not inventoried are rarely patched, monitored or included in incident scope.",
    "DAT": "This directly affects the confidentiality of your data if systems or backups are compromised.",
    "PRV": "Processing personal data without these safeguards can create regulatory exposure for you as the controller.",
    "IAM": "Account compromise is the most common initial access vector in cloud and SaaS breaches.",
    "OPS": "Weak operational security increases the chance and the dwell time of a successful attack.",
    "NET": "A flat network lets an attacker move laterally from a single foothold to customer data.",
    "DEV": "Vulnerabilities introduced in code reach production, where your data is exposed to them.",
    "CLD": "Cloud misconfiguration is a leading cause of large-scale data exposure.",
    "INC": "Slow or uncoordinated response increases breach impact and delays your own notification obligations.",
    "BCP": "An outage or ransomware event at the vendor could leave you without the service or your data.",
    "PHY": "Physical access can bypass logical controls.",
}

_COMPENSATING = {
    "IAM": "Restrict the vendor's access to your data to named accounts and IP allow-lists, and monitor vendor sessions.",
    "DAT": "Encrypt or tokenize sensitive fields before sharing them with the vendor, and minimize the data sent.",
    "OPS": "Require the vendor to share monthly vulnerability and patch-compliance reports until the control is in place.",
    "INC": "Add contractual breach-notification and cooperation obligations, plus an escalation contact list.",
    "BCP": "Keep your own export or backup of data held by the vendor, and document a manual workaround for outages.",
    "TPR": "Require disclosure of all subprocessors and contractual flow-down of your security requirements.",
    "PRV": "Do not share personal data until a DPA is signed. Pseudonymize data where possible.",
    "GOV": "Obtain an executive attestation of the security program and schedule a follow-up review in 6 months.",
    "HR": "Require that only screened, trained personnel under NDA access your data.",
    "NET": "Limit integration to authenticated, encrypted API endpoints and IP allow-listing.",
    "DEV": "Request a recent penetration-test summary and evidence that its critical findings were remediated.",
    "CLD": "Request evidence of cloud configuration reviews (e.g. CSPM reports) for in-scope accounts.",
    "AST": "Ask the vendor to identify in writing every system that will store your data.",
    "PHY": "Rely on the hosting provider's assurance reports for physical controls.",
}


def _outcome(q: Question, r: Optional[Response]) -> Optional[tuple[str, str]]:
    """Return (gap_type, rationale), or None if the control is satisfied or not applicable."""
    if r is None:
        return "unanswered", "The vendor did not answer this question."
    if r.answer == "no":
        return "control_missing", "The vendor states this control is not in place."
    if r.answer == "partial":
        return "control_partial", "The vendor states this control is only partially implemented."
    if r.answer == "na":
        if q.na_allowed:
            return None
        return "invalid_na", "The vendor marked this as not applicable, but the control is relevant to the data and service in scope."
    # answer == yes
    m = HEDGE_PATTERN.search(r.comment or "")
    if m:
        return ("inconsistent_response",
                f"The vendor answered 'yes', but the comment contains a qualifying phrase ('{m.group(0)}') "
                "that suggests the control may not be fully in place.")
    if q.evidence and not r.evidence:
        return "evidence_missing", "The vendor answered 'yes' but did not supply supporting evidence."
    return None


_TITLES = {
    "control_missing": "Control not implemented",
    "control_partial": "Control partially implemented",
    "unanswered": "Question not answered",
    "invalid_na": "Applicable control marked N/A",
    "inconsistent_response": "Response may overstate the control",
    "evidence_missing": "Evidence not provided",
}


# --------------------------------------------------------------------------
# Main entry point
# --------------------------------------------------------------------------

def analyze(q: Questionnaire, *, created_by: str, as_of: Optional[date] = None) -> Assessment:
    bank = load_bank()
    responses = {r.id: r for r in q.responses}
    inherent = inherent_risk(q)
    tier = rating(inherent)
    multiplier = _TIER_MULTIPLIER[tier]

    cert_status, cert_issues = certifications.evaluate(q, as_of=as_of)
    reliable = cert_status.reliance == "reduced_mapping"

    findings: list[Finding] = []
    # per-question outcome, for the ISO mapping: "met" | "partial" | "gap" | None (not applicable)
    q_outcome: dict[str, Optional[str]] = {}
    weakness_num = weakness_den = 0.0

    for question in bank.questions:
        r = responses.get(question.id)
        if not question.applies(q.vendor.data_types) and r is None:
            q_outcome[question.id] = None
            continue
        weakness_den += question.impact
        result = _outcome(question, r)
        if result is None:
            q_outcome[question.id] = None if (r and r.answer == "na") else "met"
            continue

        gap_type, rationale = result
        if gap_type in ("control_missing", "control_partial", "unanswered", "invalid_na", "inconsistent_response"):
            rationale += " " + _WHY.get(question.domain, "")
        likelihood, weight = _LIKELIHOOD[gap_type]
        weakness_num += question.impact * weight
        q_outcome[question.id] = "gap" if gap_type in ("control_missing", "unanswered", "invalid_na") else "partial"

        score = min(25.0, question.impact * likelihood * multiplier)
        sev = severity_for(score)
        if gap_type == "evidence_missing" and reliable:
            sev = Severity.INFO
            rationale += " Independent assurance (certificate/attestation) is on file, so confirm this control in the vendor's SoA or SOC 2 report rather than requesting separate evidence."
        elif reliable and gap_type in ("control_missing", "control_partial"):
            rationale += " This contradicts the vendor's independent assurance. Check whether the control is excluded from the certified scope or the SoA."

        findings.append(Finding(
            id="",
            question_id=question.id,
            title=f"{question.title}: {_TITLES[gap_type].lower()}",
            gap_type=gap_type,
            domain=bank.domains[question.domain],
            severity=sev,
            risk_score=round(score, 1),
            rationale=rationale,
            vendor_answer=r.answer if r else None,
            vendor_comment=(r.comment or None) if r else None,
            iso_controls=question.iso,
            isms_clauses=question.isms,
            soc2_criteria=question.soc2,
            remediation=Remediation(
                action=(question.remediation if gap_type not in ("evidence_missing",)
                        else f"Request evidence (policy, screenshot, report or configuration export) showing the control operates. Reference: {question.remediation}"),
                target_days=REMEDIATION_DAYS[sev],
                compensating_control=_COMPENSATING.get(question.domain) if sev in (Severity.CRITICAL, Severity.HIGH) else None,
                contract_clause=question.contract_clause,
            ),
        ))

    # Integrity: free text that tries to manipulate automated review
    injected = [r.id for r in q.responses if INJECTION_PATTERN.search(r.comment or "")]
    if injected:
        findings.append(Finding(
            id="",
            title="Questionnaire contains instructions aimed at automated reviewers",
            gap_type="integrity",
            domain="Response integrity",
            severity=Severity.MEDIUM,
            risk_score=9.0,
            rationale=("Free-text answers for " + ", ".join(injected) + " contain wording that tries to instruct an AI or "
                       "automated reviewer. The text was treated as data and did not change any score. This may be a test, "
                       "but it lowers confidence in the integrity of the responses."),
            remediation=Remediation(
                action="Ask the vendor to resubmit the affected answers and confirm who completed the questionnaire. Verify the related controls with evidence.",
                target_days=REMEDIATION_DAYS[Severity.MEDIUM],
            ),
        ))

    # Certification findings
    for issue in cert_issues:
        sev = Severity(issue.severity)
        findings.append(Finding(
            id="",
            title=issue.title,
            gap_type="certification",
            domain="Independent assurance",
            severity=sev,
            risk_score={"Critical": 20, "High": 15, "Medium": 9, "Low": 4, "Info": 0}[sev.value],
            rationale=issue.rationale,
            isms_clauses=issue.isms,
            soc2_criteria=issue.soc2,
            remediation=Remediation(action=issue.remediation, target_days=REMEDIATION_DAYS[sev]),
        ))

    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], -f.risk_score, f.question_id or "~"))
    for i, f in enumerate(findings, 1):
        f.id = f"F-{i:03d}"

    iso_mapping = _map_controls(bank.questions, q_outcome, "iso", catalog.ANNEX_A, theme=True)
    isms_readiness = _map_controls(bank.questions, q_outcome, "isms", catalog.ISMS_CLAUSES, theme=False)

    weakness = (weakness_num / weakness_den) if weakness_den else 0.0
    residual = inherent * (0.35 + 0.65 * weakness)
    if cert_status.iso27001 == "none" and cert_status.soc2 == "none":
        residual += 5
    elif reliable:
        residual -= 5
    residual_score = int(round(max(0, min(100, residual))))

    assessment = Assessment(
        id=uuid.uuid4().hex[:12],
        created_by=created_by,
        vendor_name=q.vendor.name,
        questionnaire=q,
        inherent_risk=tier,
        inherent_score=inherent,
        residual_score=residual_score,
        residual_rating=rating(residual_score),
        certification=cert_status,
        findings=findings,
        iso_mapping=iso_mapping,
        isms_readiness=isms_readiness,
        executive_summary="",
        engine={"rules": load_bank().version, "ai": "not_run", "control_weakness": round(weakness, 3)},
    )
    assessment.executive_summary = rules_summary(assessment)
    return assessment


def _map_controls(questions: list[Question], outcomes: dict[str, Optional[str]], attr: str,
                  names: dict[str, str], theme: bool) -> list[ControlStatus]:
    by_control: dict[str, list[str]] = defaultdict(list)
    for question in questions:
        for cid in getattr(question, attr):
            by_control[cid].append(question.id)
    out = []
    for cid, name in names.items():
        qids = by_control.get(cid, [])
        states = [outcomes.get(x) for x in qids if outcomes.get(x) is not None]
        if not states:
            status = "not_assessed"
        elif "gap" in states:
            status = "gap"
        elif "partial" in states:
            status = "partial"
        else:
            status = "met"
        out.append(ControlStatus(
            control_id=cid, name=name,
            theme=catalog.theme_of(cid) if theme else "ISMS",
            status=status, questions=qids,
        ))
    return out


def rules_summary(a: Assessment) -> str:
    counts: dict[str, int] = defaultdict(int)
    for f in a.findings:
        if f.disposition.value != "dismissed":
            counts[f.severity.value] += 1
    sev_text = ", ".join(f"{counts[s]} {s.lower()}" for s in ("Critical", "High", "Medium", "Low") if counts[s]) or "no significant findings"
    gaps = sum(1 for c in a.iso_mapping if c.status == "gap")
    partial = sum(1 for c in a.iso_mapping if c.status == "partial")
    assessed = sum(1 for c in a.iso_mapping if c.status != "not_assessed")
    top = [f for f in a.findings if f.severity in (Severity.CRITICAL, Severity.HIGH) and f.disposition.value != "dismissed"][:3]

    parts = [
        f"{a.vendor_name} has {a.inherent_risk.lower()} inherent risk ({a.inherent_score}/100) based on the data it will handle "
        f"and its business criticality. After control responses are considered, residual risk is "
        f"{a.residual_rating.lower()} ({a.residual_score}/100).",
        f"Independent assurance: {a.certification.summary}.",
        f"The assessment raised {sev_text}.",
    ]
    if a.certification.reliance == "full_mapping":
        parts.append(
            f"Because the vendor has no assurance that can be relied on, findings were mapped across ISO/IEC 27001:2022 Annex A: "
            f"of {assessed} controls assessed, {gaps} show gaps and {partial} are partially met.")
    else:
        parts.append("Independent assurance is in place, so the ISO/IEC 27001 view is limited to controls with reported gaps.")
    if top:
        parts.append("Priority items: " + "; ".join(f"{f.title} ({f.severity.value})" for f in top) + ".")
    if counts["Critical"]:
        parts.append("Recommendation: do not share production data until the critical findings are remediated or formally risk-accepted.")
    elif counts["High"]:
        parts.append("Recommendation: proceed only with a remediation plan and contractual commitments for the high findings.")
    else:
        parts.append("Recommendation: acceptable to proceed with standard contractual protections and periodic reassessment.")
    return " ".join(parts)
