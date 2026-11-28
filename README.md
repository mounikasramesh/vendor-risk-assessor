# VendorGuard: AI-assisted vendor security assessment

**Live demo:** https://mounikasramesh.github.io/vendor-risk-assessor/demo/

VendorGuard is a third-party risk management (TPRM) tool. It takes a vendor security questionnaire and:

1. **identifies control gaps**: missing, partial, unanswered, unsupported, or "yes, but…" answers
2. **scores risk**: inherent risk (what's at stake) and residual risk (after controls)
3. **checks independent assurance**: validity of the ISO/IEC 27001 certificate and SOC 2 report
4. **maps findings to ISO/IEC 27001:2022**: a full Annex A and ISMS-clause readiness view when the vendor has no certification you can rely on
5. **generates remediation recommendations**: an action, a target date, interim compensating controls and suggested contract clauses
6. **requires human review before anything is published**: role-based, with separation of duties, written justifications, and a hash-sealed final report

The AI layer is optional and advisory. A deterministic rules engine always runs, and the AI can only annotate its output. A human reviewer must disposition every AI-identified finding.

> All vendors, people and questionnaires in this repository are fictional.

---

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# CLI: draft report from a sample questionnaire (no data leaves your machine)
python -m vendorguard assess samples/larkspur_payroll.json --no-ai -o report.md

# Web app with the review workflow
python -m vendorguard web          # http://127.0.0.1:5000
```

Demo accounts (password `demo`, or set `VG_DEMO_PASSWORD`):

| User  | Role     | Can do |
|-------|----------|--------|
| alice | analyst  | run assessments, submit for review |
| bob   | reviewer | disposition findings, approve, publish |
| carol | admin    | everything + audit log |
| dave  | viewer   | read **published** reports only |

**Try the flow:** sign in as alice → *New assessment* → pick a sample → *Submit for review* → sign out → sign in as bob → disposition findings → *Approve* → *Publish*. Then sign in as dave and confirm that only the published report is visible.

### Enabling the AI layer

```bash
export ANTHROPIC_API_KEY=sk-ant-...
export VG_LLM_MODEL=claude-sonnet-5-5   # optional
```

Without a key, or if the API call fails or returns invalid output, VendorGuard falls back to the rules engine and records why.

---

## Sample questionnaires

| File | Scenario | What it demonstrates |
|------|----------|----------------------|
| `samples/larkspur_payroll.json` | Payroll SaaS, **no certifications**, PII + payment data | Full ISO 27001 gap mapping; many gaps; secrets/IPs/phone numbers in comments (redaction); a **prompt-injection attempt** in a comment |
| `samples/brightwater_analytics.json` | Analytics SaaS with a **current SOC 2 Type II** | Reduced mapping; missing evidence downgraded to Info; "yes, except legacy admin console" caught as an inconsistent response; invalid N/A |
| `samples/quillfeather_crm.json` | CRM with an **ISO 27001:2013** cert whose scope excludes the service, plus a **SOC 2 Type I** | Assurance that looks fine but can't be relied on; unanswered questions |

Example generated reports are in [`examples/`](examples/).

### Browser demo (no install)

`demo/index.html` is a single self-contained page that runs the same rules engine in the browser. It's a JavaScript port fed by the same question bank, and `demo/parity_test.js` checks that it produces identical findings, scores and summaries to the Python engine. It also simulates the analyst/reviewer workflow and shows the redacted payload the LLM would receive. Rebuild it after changing the bank with `cd demo && python build_demo.py`.

---

## How it works

```
questionnaire.json
      │  (pydantic schema validation, 1 MB limit)
      ▼
┌──────────────────────┐   ┌──────────────────────────────┐
│ Rules engine          │   │ Certification evaluator       │
│ • 38-question bank    │   │ • ISO 27001: expiry, 2013→2022│
│ • gap detection       │   │   transition, scope           │
│ • hedge-phrase check  │   │ • SOC 2: Type I/II, age,      │
│ • injection check     │   │   qualified opinion, exceptions│
│ • impact × likelihood │   └──────────────┬───────────────┘
└──────────┬───────────┘                  │
           └───────────────┬──────────────┘
                           ▼
           findings + ISO/IEC 27001:2022 mapping + remediation
                           │
                           ▼  (optional)
┌─────────────────────────────────────────────────────────┐
│ AI enrichment                                            │
│ redact + pseudonymize → LLM → strict JSON schema         │
│ validation → drop unknown controls → re-hydrate names    │
│ adds rationale, severity *suggestions*, extra findings   │
│ (source="ai"), and a draft executive summary             │
└──────────────────────────┬──────────────────────────────┘
                           ▼
   DRAFT ─► IN REVIEW ─► APPROVED ─► PUBLISHED (frozen, SHA-256)
              │  ▲
              ▼  │ changes requested
```

### Risk scoring

* **Inherent risk (0–100)** comes from data sensitivity, classification, business criticality, access level and record volume.
* **Per-finding score (0–25)** is `impact (1–5) × likelihood (1–5) × tier multiplier`. Likelihood depends on the answer type: *no* = 5, *unanswered* = 4, *invalid N/A* = 4, *partial* = 3, *hedged yes* = 3, *yes without evidence* = 2.
* **Severity:** Critical ≥ 23, High ≥ 13, Medium ≥ 6, otherwise Low. Remediation targets are 30, 60, 90 and 180 days respectively.
* **Residual risk** is `inherent × (0.35 + 0.65 × control weakness)`, ±5 for independent assurance.

### When ISO 27001 mapping is "full" vs "reduced"

| Vendor assurance | Mapping | Effect |
|---|---|---|
| None, expired, 2013 edition, scope excludes service, SOC 2 Type I, qualified SOC 2 | **Full** | Every response is mapped to Annex A (93 controls) and ISMS clauses 4–10 as a certification-readiness view |
| Valid ISO 27001:2022 covering the service, or current unqualified SOC 2 Type II | **Reduced** | Gaps are still raised, and flagged as contradicting the assurance. Missing evidence becomes *Info* ("verify in SoA/report") |

---

## Human review and governance

Every rule below is enforced in `vendorguard/workflow.py`, not only in the UI, and has a test:

* Only reviewers and admins can disposition findings, approve, or publish.
* **Separation of duties:** whoever created or submitted an assessment cannot approve it.
* **Every finding needs a disposition** (accept / modify / dismiss) before approval.
* **AI findings can't be bulk-accepted.** A human must look at each one.
* Dismissing or modifying a finding **requires a written justification**.
* Publishing **freezes a canonical snapshot**, stores its SHA-256 hash, and writes an encrypted immutable copy. Changes require a new revision.
* Every action goes to a **hash-chained audit log**. Editing or deleting a line is detected (`python -m vendorguard verify-audit`).

## Data confidentiality

See [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for details.

* **Before the LLM:** the vendor, contact and subprocessor names are pseudonymized (`VENDOR-A`, `CONTACT-1`…). Emails, phone numbers, IPs, URLs, API keys, AWS keys, private keys, card numbers (Luhn-checked) and SSNs are masked. Contacts and evidence file names are dropped. The pseudonym map never leaves the process.
* **Policy gate:** `restricted`-classification questionnaires are never sent to an LLM, unless an operator explicitly sets `VG_ALLOW_AI_FOR_RESTRICTED=1`.
* **Prompt-injection defense:** vendor text is wrapped as untrusted data, the model output must match a strict schema, invented control IDs are dropped, and the AI cannot change severities or publish. A separate rules-based detector flags injection attempts as an integrity finding.
* **At rest:** assessments are encrypted with **AES-256-GCM**, with the record ID bound as associated data. The key comes from `VG_DATA_KEY` (KMS / secrets manager) or a `0600` local key file for demos.
* **In the UI and reports:** secrets in vendor comments are masked even for staff. Published reports exclude contacts, evidence names and dismissed findings, and carry a CONFIDENTIAL banner. Viewers can't tell whether drafts exist (they get a 404).
* **Web hardening:** CSRF tokens, strict CSP, `SameSite=Strict` HttpOnly cookies, login lockout, open-redirect protection, 1 MB upload cap, no-store caching.

---

## Project layout

```
vendorguard/
  catalog.py          ISO/IEC 27001:2022 Annex A (IDs + short names), ISMS clauses, SOC 2 TSC
  data/question_bank.yaml   38 questions → controls, impact, remediation, contract clauses
  questions.py        bank loader (validates every control reference)
  models.py           pydantic models: questionnaire, findings, assessment
  certifications.py   ISO 27001 / SOC 2 assurance evaluation
  engine.py           rules engine: gaps, scoring, mapping, remediation, summary
  redaction.py        redaction + pseudonymization for the LLM boundary
  llm.py              optional LLM enrichment with strict validation and fallback
  workflow.py         human review state machine + published view
  security.py         users/roles, AES-256-GCM store, hash-chained audit log
  report.py           Markdown / JSON reports and remediation plan
  web/                Flask UI (templates, CSS; no inline JS)
samples/              fictional vendor questionnaires
tests/                pytest suite (engine, confidentiality, workflow, web)
docs/                 architecture, threat model, questionnaire format
```

## Tests

```bash
pytest -q
```

## Limitations and next steps

* The demo user store should be replaced with SSO (OIDC/SAML) and the local key file with a KMS.
* Evidence files are referenced by name but not ingested. The next step is document parsing so that "yes, see policy.pdf" can be checked against the evidence itself.
* The question bank is a compact baseline. Real programs tier questionnaires by vendor risk and often use SIG or CAIQ content.
* Scoring weights are transparent but uncalibrated. In production they would be tuned against historical assessments and incidents.

## Disclaimer

The control catalog contains ISO/IEC 27001:2022 control **identifiers and short names only**. It doesn't reproduce text from the standard; consult your licensed copy for the requirements. This is a portfolio project, not a certification tool, and its output supports the judgment of a qualified assessor rather than replacing it.

## License

MIT
