> **CONFIDENTIAL**: vendor security assessment. Internal use only; do not forward outside the organization.
> **DRAFT, NOT APPROVED** (state: draft). Findings have not completed human review.

# Vendor Security Assessment: Brightwater Analytics

- **Service:** Product analytics SaaS that ingests customer usage events
- **Data in scope:** PII, internal (confidential)
- **Inherent risk:** High (69/100)
- **Residual risk:** Low (22/100)
- **Independent assurance:** ISO 27001: none; SOC 2: Type II current
- **Assessment:** b6d4dde2c217 rev 1, prepared by analyst
- **AI assistance:** no, rules engine only

## Executive summary

Brightwater Analytics has high inherent risk (69/100) based on the data it will handle and its business criticality. After control responses are considered, residual risk is low (22/100). Independent assurance: ISO 27001: none; SOC 2: Type II current. The assessment raised 1 high, 2 medium, 1 low. Independent assurance is in place, so the ISO/IEC 27001 view is limited to controls with reported gaps. Priority items: Multi-factor authentication: response may overstate the control (High). Recommendation: proceed only with a remediation plan and contractual commitments for the high findings.

## Findings overview

| Critical | High | Medium | Low | Info |
|---|---|---|---|---|
| 0 | 1 | 2 | 1 | 2 |

## Findings

### F-001 · High · Multi-factor authentication: response may overstate the control

*Domain:* Identity & access management  
*ISO/IEC 27001:2022 Annex A:* A.8.5, A.5.17  
*SOC 2 TSC:* CC6.1  
*Review:* pending

*Vendor response (IAM-01):* **yes** "Enforced via SSO for all staff, except the legacy billing admin console, which is migrating by Q1."

The vendor answered 'yes', but the comment contains a qualifying phrase ('except') that suggests the control may not be fully in place. Account compromise is the most common initial access vector in cloud and SaaS breaches.

**Remediation (target 60 days):** Enforce phishing-resistant MFA (FIDO2/WebAuthn preferred) through the identity provider for all workforce accounts, with no exceptions for administrators or service consoles.
  
**Interim compensating control:** Restrict the vendor's access to your data to named accounts and IP allow-lists, and monitor vendor sessions.

### F-002 · Medium · Personnel background screening: applicable control marked n/a

*Domain:* People security  
*ISO/IEC 27001:2022 Annex A:* A.6.1  
*SOC 2 TSC:* CC1.4  
*Review:* pending

*Vendor response (HR-01):* **na** "Not required in all jurisdictions."

The vendor marked this as not applicable, but the control is relevant to the data and service in scope. People with access are a common source of both accidental and malicious data exposure.

**Remediation (target 90 days):** Introduce risk-based pre-employment screening for roles with access to customer data, in line with local law, and record completion before access is granted.

### F-003 · Medium · Data loss prevention: control partially implemented

*Domain:* Data protection & cryptography  
*ISO/IEC 27001:2022 Annex A:* A.8.12  
*SOC 2 TSC:* C1.1  
*Review:* pending

*Vendor response (DAT-07):* **partial** "DLP on email and endpoints; cloud storage DLP is being rolled out."

The vendor states this control is only partially implemented. This directly affects the confidentiality of your data if systems or backups are compromised. This contradicts the vendor's independent assurance. Check whether the control is excluded from the certified scope or the SoA.

**Remediation (target 90 days):** Deploy DLP for email, endpoints and cloud storage tuned to customer data patterns, with alerting to the security team.

### F-004 · Low · SOC 2 report notes 2 testing exception(s)

*Domain:* Independent assurance  
*SOC 2 TSC:* CC4.1  
*Review:* pending

Exceptions noted in testing may indicate controls that did not operate consistently.

**Remediation (target 180 days):** Review each exception and the vendor's response, and confirm the affected controls are relevant to your use of the service.

### F-005 · Info · Business continuity and DR testing: evidence not provided

*Domain:* Resilience & continuity  
*ISO/IEC 27001:2022 Annex A:* A.5.29, A.5.30, A.8.14  
*SOC 2 TSC:* A1.3, CC9.1  
*Review:* pending

*Vendor response (BCP-02):* **yes** "DR test performed annually; last test in March 2026."

The vendor answered 'yes' but did not supply supporting evidence. Independent assurance (certificate/attestation) is on file, so confirm this control in the vendor's SoA or SOC 2 report rather than requesting separate evidence.

**Remediation:** Request evidence (policy, screenshot, report or configuration export) showing the control operates. Reference: Define RTO/RPO per service, design redundancy across availability zones, and run an annual DR test with documented results and follow-up actions.

### F-006 · Info · Centralized logging and monitoring: evidence not provided

*Domain:* Security operations  
*ISO/IEC 27001:2022 Annex A:* A.8.15, A.8.16, A.8.17  
*SOC 2 TSC:* CC7.2  
*Review:* pending

*Vendor response (OPS-04):* **yes** "Logs retained 13 months in an immutable bucket."

The vendor answered 'yes' but did not supply supporting evidence. Independent assurance (certificate/attestation) is on file, so confirm this control in the vendor's SoA or SOC 2 report rather than requesting separate evidence.

**Remediation:** Request evidence (policy, screenshot, report or configuration export) showing the control operates. Reference: Centralize audit and security logs in a SIEM with immutable storage, retain for at least 12 months, define detection use cases and route alerts to an on-call responder.

## Remediation plan

**Within 60 days**

- [ ] F-001: Multi-factor authentication: response may overstate the control

**Within 90 days**

- [ ] F-002: Personnel background screening: applicable control marked n/a
- [ ] F-003: Data loss prevention: control partially implemented

**Within 180 days**

- [ ] F-004: SOC 2 report notes 2 testing exception(s)

**Track at next periodic review**

- [ ] F-005: Business continuity and DR testing: evidence not provided
- [ ] F-006: Centralized logging and monitoring: evidence not provided

## ISO/IEC 27001:2022 cross-reference

Independent assurance is in place. Only controls with reported gaps are listed; verify them against the vendor's Statement of Applicability or SOC 2 report.

- A.5.17 Authentication information: **partial**
- A.5.29 Information security during disruption: **partial**
- A.5.30 ICT readiness for business continuity: **partial**
- A.6.1 Screening: **gap**
- A.8.5 Secure authentication: **partial**
- A.8.12 Data leakage prevention: **partial**
- A.8.14 Redundancy of information processing facilities: **partial**
- A.8.15 Logging: **partial**
- A.8.16 Monitoring activities: **partial**
- A.8.17 Clock synchronization: **partial**

---
_Control references use ISO/IEC 27001:2022 identifiers and short names only. Consult the licensed standard for requirement text. Questionnaire answers are self-reported by the vendor._
