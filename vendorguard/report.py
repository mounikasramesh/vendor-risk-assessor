"""Report rendering (Markdown and JSON). The web UI renders HTML from the same view."""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import date
from typing import Optional

from . import llm
from .engine import analyze
from .models import Assessment, AssessmentState, Questionnaire
from .workflow import published_view

SEV_ORDER = ["Critical", "High", "Medium", "Low", "Info"]


def build_assessment(raw: str | bytes | dict, created_by: str, use_ai: bool = True,
                     client: Optional[llm.LLMClient] = None, as_of: Optional[date] = None) -> Assessment:
    q = Questionnaire.model_validate(raw) if isinstance(raw, dict) else Questionnaire.model_validate_json(raw)
    a = analyze(q, created_by=created_by, as_of=as_of)
    if use_ai:
        llm.enrich(a, client if client is not None else llm.client_from_env())
    else:
        a.engine["ai"] = "disabled by user: rules engine only"
    return a


def remediation_plan(view: dict) -> dict[str, list[dict]]:
    buckets: dict[str, list[dict]] = defaultdict(list)
    for f in view["findings"]:
        days = f["remediation"].get("target_days")
        if f["severity"] == "Critical":
            key = "Before contract signature / data sharing (≤30 days)"
        elif days:
            key = f"Within {days} days"
        else:
            key = "Track at next periodic review"
        buckets[key].append(f)
    order = sorted(buckets, key=lambda k: (0 if k.startswith("Before") else 2 if k.startswith("Track") else 1,
                                            int("".join(c for c in k if c.isdigit()) or 0)))
    return {k: buckets[k] for k in order}


def to_markdown(a: Assessment) -> str:
    v = published_view(a)
    draft = a.state != AssessmentState.PUBLISHED
    L: list[str] = []
    L.append("> **CONFIDENTIAL**: vendor security assessment. Internal use only; do not forward outside the organization.")
    if draft:
        L.append(f"> **DRAFT, NOT APPROVED** (state: {a.state.value}). Findings have not completed human review.")
    L.append("")
    L.append(f"# Vendor Security Assessment: {v['vendor']['name']}")
    L.append("")
    L.append(f"- **Service:** {v['vendor']['service']}")
    L.append(f"- **Data in scope:** {', '.join(v['vendor']['data_types']) or 'n/a'} ({v['vendor']['data_classification']})")
    L.append(f"- **Inherent risk:** {v['inherent_risk']['rating']} ({v['inherent_risk']['score']}/100)")
    L.append(f"- **Residual risk:** {v['residual_risk']['rating']} ({v['residual_risk']['score']}/100)")
    L.append(f"- **Independent assurance:** {v['certification']['summary']}")
    L.append(f"- **Assessment:** {v['assessment_id']} rev {v['revision']}, prepared by {v['created_by']}"
             + (f", approved by {v['approved_by']}, published {v['published_at']}" if not draft else ""))
    L.append(f"- **AI assistance:** {'yes (reviewed by a human)' if v['ai_assisted'] else 'no, rules engine only'}")
    if a.published_hash:
        L.append(f"- **Integrity (SHA-256):** `{a.published_hash}`")
    L.append("")
    L.append("## Executive summary")
    L.append("")
    L.append(v["executive_summary"])
    L.append("")

    counts = defaultdict(int)
    for f in v["findings"]:
        counts[f["severity"]] += 1
    L.append("## Findings overview")
    L.append("")
    L.append("| " + " | ".join(SEV_ORDER) + " |")
    L.append("|" + "---|" * len(SEV_ORDER))
    L.append("| " + " | ".join(str(counts[s]) for s in SEV_ORDER) + " |")
    L.append("")

    L.append("## Findings")
    L.append("")
    for f in v["findings"]:
        tag = " · AI-identified" if f["source"] == "ai" else ""
        L.append(f"### {f['id']} · {f['severity']} · {f['title']}{tag}")
        L.append("")
        L.append(f"*Domain:* {f['domain']}  ")
        if f["iso_controls"]:
            L.append(f"*ISO/IEC 27001:2022 Annex A:* {', '.join('A.' + c for c in f['iso_controls'])}  ")
        if f["isms_clauses"]:
            L.append(f"*ISMS clauses:* {', '.join(f['isms_clauses'])}  ")
        if f["soc2_criteria"]:
            L.append(f"*SOC 2 TSC:* {', '.join(f['soc2_criteria'])}  ")
        L.append(f"*Review:* {f['disposition']}" + (f" ({f['reviewer_note']})" if f.get("reviewer_note") else ""))
        L.append("")
        if f.get("vendor_answer"):
            c = f' "{f["vendor_comment"]}"' if f.get("vendor_comment") else ""
            L.append(f"*Vendor response ({f['question_id']}):* **{f['vendor_answer']}**{c}")
            L.append("")
        L.append(f["rationale"])
        if f.get("ai_rationale"):
            L.append("")
            L.append(f"_AI analysis:_ {f['ai_rationale']}")
        L.append("")
        r = f["remediation"]
        L.append(f"**Remediation{' (target ' + str(r['target_days']) + ' days)' if r.get('target_days') else ''}:** {r['action']}")
        if r.get("compensating_control"):
            L.append(f"  \n**Interim compensating control:** {r['compensating_control']}")
        if r.get("contract_clause"):
            L.append(f"  \n**Suggested contract clause:** _{r['contract_clause']}_")
        L.append("")

    L.append("## Remediation plan")
    L.append("")
    for bucket, items in remediation_plan(v).items():
        L.append(f"**{bucket}**")
        L.append("")
        for f in items:
            L.append(f"- [ ] {f['id']}: {f['title']}")
        L.append("")

    if a.certification.reliance == "full_mapping":
        L.append("## ISO/IEC 27001:2022 gap mapping")
        L.append("")
        L.append("The vendor has no independent assurance that can be relied on, so its responses were mapped to Annex A to show certification readiness. "
                 "Controls not covered by the questionnaire are omitted.")
        L.append("")
        L.append("| Control | Name | Theme | Status |")
        L.append("|---|---|---|---|")
        for c in v["iso_mapping"]:
            L.append(f"| A.{c['control_id']} | {c['name']} | {c['theme']} | {c['status']} |")
        L.append("")
        L.append("### ISMS (clauses 4–10) readiness")
        L.append("")
        L.append("| Clause | Requirement area | Status |")
        L.append("|---|---|---|")
        for c in v["isms_readiness"]:
            L.append(f"| {c['control_id']} | {c['name']} | {c['status'].replace('_', ' ')} |")
        L.append("")
    else:
        L.append("## ISO/IEC 27001:2022 cross-reference")
        L.append("")
        L.append("Independent assurance is in place. Only controls with reported gaps are listed; verify them against the vendor's Statement of Applicability or SOC 2 report.")
        L.append("")
        for c in v["iso_mapping"]:
            if c["status"] in ("gap", "partial"):
                L.append(f"- A.{c['control_id']} {c['name']}: **{c['status']}**")
        L.append("")

    L.append("---")
    L.append("_Control references use ISO/IEC 27001:2022 identifiers and short names only. Consult the licensed standard for requirement text. "
             "Questionnaire answers are self-reported by the vendor._")
    return "\n".join(L) + "\n"


def to_json(a: Assessment) -> str:
    v = published_view(a)
    v["state"] = a.state.value
    v["sha256"] = a.published_hash
    return json.dumps(v, indent=2)
