# Questionnaire format

Questionnaires are JSON. The schema is enforced by `vendorguard/models.py` (`Questionnaire`), and unknown fields are rejected.

```jsonc
{
  "questionnaire_version": "2026.11",
  "submitted": "2026-11-02",
  "vendor": {
    "name": "Example Vendor Inc.",
    "service": "What is being procured",
    "data_types": ["PII", "PHI", "payment", "credentials", "internal", "public"],
    "data_classification": "public | internal | confidential | restricted",
    "business_criticality": "low | medium | high | critical",
    "access_level": "none | read | read_write | admin",
    "record_volume": "<1k | 1k-100k | 100k-1m | >1m",
    "hosting": "free text",
    "regions": ["US"],
    "subprocessors": ["Name"],
    "contacts": [{"name": "...", "email": "...", "role": "..."}]
  },
  "certifications": [
    {"type": "ISO27001", "standard_version": "2022", "certificate_id": "...", "certification_body": "...",
     "issued": "2025-01-01", "expires": "2028-01-01", "scope": "...", "scope_covers_service": true},
    {"type": "SOC2", "report_type": "Type II", "period_start": "2025-07-01", "period_end": "2026-06-30",
     "auditor": "...", "trust_criteria": ["Security"], "qualified_opinion": false, "exceptions_noted": 0}
  ],
  "responses": [
    {"id": "IAM-01", "answer": "yes | no | partial | na", "comment": "free text", "evidence": ["file.pdf"]}
  ]
}
```

* Response IDs refer to `vendorguard/data/question_bank.yaml`. If a question is missing from `responses`, it is treated as **unanswered**.
* Every question is phrased so that **yes** is the secure answer.
* A "yes" whose comment contains a qualifying phrase ("except", "planned", "manually", "only for"…) is flagged as a possibly overstated response.
* `na` is accepted only where the question sets `na_allowed: true`.

## Customizing the question bank

Add or edit entries in `question_bank.yaml`. Each control reference is validated against the catalog when the bank loads, so a typo such as `"8.55"` fails fast.
