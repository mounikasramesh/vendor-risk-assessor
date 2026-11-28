> **CONFIDENTIAL**: vendor security assessment. Internal use only; do not forward outside the organization.
> **DRAFT, NOT APPROVED** (state: draft). Findings have not completed human review.

# Vendor Security Assessment: Quillfeather CRM

- **Service:** Customer relationship management platform for the sales team
- **Data in scope:** PII (confidential)
- **Inherent risk:** Critical (75/100)
- **Residual risk:** Moderate (34/100)
- **Independent assurance:** ISO 27001: 2013 edition (superseded); SOC 2: Type I only
- **Assessment:** 8a2f00daee6e rev 1, prepared by analyst
- **AI assistance:** no, rules engine only

## Executive summary

Quillfeather CRM has critical inherent risk (75/100) based on the data it will handle and its business criticality. After control responses are considered, residual risk is moderate (34/100). Independent assurance: ISO 27001: 2013 edition (superseded); SOC 2: Type I only. The assessment raised 8 high, 3 medium. Because the vendor has no assurance that can be relied on, findings were mapped across ISO/IEC 27001:2022 Annex A: of 73 controls assessed, 7 show gaps and 11 are partially met. Priority items: Cloud posture monitoring: control not implemented (High); Business continuity and DR testing: question not answered (High); 72-hour breach notification: control partially implemented (High). Recommendation: proceed only with a remediation plan and contractual commitments for the high findings.

## Findings overview

| Critical | High | Medium | Low | Info |
|---|---|---|---|---|
| 0 | 8 | 3 | 0 | 0 |

## Findings

### F-001 · High · Cloud posture monitoring: control not implemented

*Domain:* Cloud security  
*ISO/IEC 27001:2022 Annex A:* A.5.23, A.8.9  
*SOC 2 TSC:* CC7.1  
*Review:* pending

*Vendor response (CLD-01):* **no**

The vendor states this control is not in place. Cloud misconfiguration is a leading cause of large-scale data exposure.

**Remediation (target 60 days):** Enable a CSPM tool or native cloud security services across all accounts, document the shared-responsibility split with each cloud provider, and remediate high-severity misconfigurations within 7 days.
  
**Interim compensating control:** Request evidence of cloud configuration reviews (e.g. CSPM reports) for in-scope accounts.

### F-002 · High · Business continuity and DR testing: question not answered

*Domain:* Resilience & continuity  
*ISO/IEC 27001:2022 Annex A:* A.5.29, A.5.30, A.8.14  
*SOC 2 TSC:* A1.3, CC9.1  
*Review:* pending

The vendor did not answer this question. An outage or ransomware event at the vendor could leave you without the service or your data.

**Remediation (target 60 days):** Define RTO/RPO per service, design redundancy across availability zones, and run an annual DR test with documented results and follow-up actions.
  
**Interim compensating control:** Keep your own export or backup of data held by the vendor, and document a manual workaround for outages.

### F-003 · High · 72-hour breach notification: control partially implemented

*Domain:* Incident management  
*ISO/IEC 27001:2022 Annex A:* A.5.24, A.5.26, A.6.8  
*SOC 2 TSC:* CC2.3, P6.0  
*Review:* pending

*Vendor response (INC-02):* **partial** "Our standard contract commits to notification within 5 business days."

The vendor states this control is only partially implemented. Slow or uncoordinated response increases breach impact and delays your own notification obligations.

**Remediation (target 60 days):** Commit contractually to notify affected customers within 72 hours of confirming an incident, and maintain customer contact lists and notification templates.
  
**Interim compensating control:** Add contractual breach-notification and cooperation obligations, plus an escalation contact list.
  
**Suggested contract clause:** _Vendor shall notify Customer without undue delay, and in any case within 72 hours, after becoming aware of a Security Incident affecting Customer Data._

### F-004 · High · Data loss prevention: question not answered

*Domain:* Data protection & cryptography  
*ISO/IEC 27001:2022 Annex A:* A.8.12  
*SOC 2 TSC:* C1.1  
*Review:* pending

The vendor did not answer this question. This directly affects the confidentiality of your data if systems or backups are compromised.

**Remediation (target 60 days):** Deploy DLP for email, endpoints and cloud storage tuned to customer data patterns, with alerting to the security team.
  
**Interim compensating control:** Encrypt or tokenize sensitive fields before sharing them with the vendor, and minimize the data sent.

### F-005 · High · Secure development life cycle: response may overstate the control

*Domain:* Secure development  
*ISO/IEC 27001:2022 Annex A:* A.8.25, A.8.26, A.8.28, A.8.29  
*SOC 2 TSC:* CC8.1  
*Review:* pending

*Vendor response (DEV-01):* **yes** "SAST in CI; dependency scanning only on the main repo."

The vendor answered 'yes', but the comment contains a qualifying phrase ('only on') that suggests the control may not be fully in place. Vulnerabilities introduced in code reach production, where your data is exposed to them.

**Remediation (target 60 days):** Embed SAST, software composition analysis and secret scanning in CI, block merges on critical findings, and train developers on secure coding annually.
  
**Interim compensating control:** Request a recent penetration-test summary and evidence that its critical findings were remediated.

### F-006 · High · Least privilege and access reviews: control partially implemented

*Domain:* Identity & access management  
*ISO/IEC 27001:2022 Annex A:* A.5.15, A.5.18, A.8.3  
*SOC 2 TSC:* CC6.2, CC6.3  
*Review:* pending

*Vendor response (IAM-03):* **partial** "Access reviews are annual, not quarterly."

The vendor states this control is only partially implemented. Account compromise is the most common initial access vector in cloud and SaaS breaches.

**Remediation (target 60 days):** Implement role-based access aligned to job function and run quarterly access reviews signed off by system owners, removing unused access.
  
**Interim compensating control:** Restrict the vendor's access to your data to named accounts and IP allow-lists, and monitor vendor sessions.

### F-007 · High · Annual penetration test: response may overstate the control

*Domain:* Security operations  
*ISO/IEC 27001:2022 Annex A:* A.8.29, A.5.35  
*SOC 2 TSC:* CC4.1  
*Review:* pending

*Vendor response (OPS-02):* **yes** "Penetration test planned for next quarter; last test was 2024."

The vendor answered 'yes', but the comment contains a qualifying phrase ('planned') that suggests the control may not be fully in place. Weak operational security increases the chance and the dwell time of a successful attack.

**Remediation (target 60 days):** Commission an annual third-party penetration test of the application and infrastructure, track findings to closure, and share an executive summary with customers.
  
**Interim compensating control:** Require the vendor to share monthly vulnerability and patch-compliance reports until the control is in place.

### F-008 · High · Security terms in subprocessor contracts: question not answered

*Domain:* Supply chain & subprocessors  
*ISO/IEC 27001:2022 Annex A:* A.5.20  
*SOC 2 TSC:* CC9.2  
*Review:* pending

The vendor did not answer this question. Your data may flow to fourth parties whose security is unknown.

**Remediation (target 60 days):** Add a standard security schedule to subprocessor agreements covering confidentiality, minimum controls, audit rights and breach notification timelines.
  
**Interim compensating control:** Require disclosure of all subprocessors and contractual flow-down of your security requirements.

### F-009 · Medium · ISO 27001 certificate is against the superseded 2013 edition

*Domain:* Independent assurance  
*ISMS clauses:* 6.1.3  
*Review:* pending

The transition deadline to ISO/IEC 27001:2022 (31 Oct 2025) has passed, so a 2013-edition certificate is no longer valid.

**Remediation (target 90 days):** Request a certificate issued against ISO/IEC 27001:2022 and the updated Statement of Applicability.

### F-010 · Medium · Only a SOC 2 Type I report is available

*Domain:* Independent assurance  
*SOC 2 TSC:* CC4.1  
*Review:* pending

A Type I report covers control design at a single point in time and does not test whether controls operated effectively.

**Remediation (target 90 days):** Request a SOC 2 Type II report, or a committed date for one, and supplement with targeted evidence requests.

### F-011 · Medium · Independent assurance cannot be relied on

*Domain:* Independent assurance  
*ISMS clauses:* 9.2  
*Review:* pending

The vendor's certifications/reports are not current or not sufficient, so the assessment treats the vendor as uncertified.

**Remediation (target 90 days):** Resolve the certification issues above. Until then, the ISO 27001 gap mapping in this report applies in full.

## Remediation plan

**Within 60 days**

- [ ] F-001: Cloud posture monitoring: control not implemented
- [ ] F-002: Business continuity and DR testing: question not answered
- [ ] F-003: 72-hour breach notification: control partially implemented
- [ ] F-004: Data loss prevention: question not answered
- [ ] F-005: Secure development life cycle: response may overstate the control
- [ ] F-006: Least privilege and access reviews: control partially implemented
- [ ] F-007: Annual penetration test: response may overstate the control
- [ ] F-008: Security terms in subprocessor contracts: question not answered

**Within 90 days**

- [ ] F-009: ISO 27001 certificate is against the superseded 2013 edition
- [ ] F-010: Only a SOC 2 Type I report is available
- [ ] F-011: Independent assurance cannot be relied on

## ISO/IEC 27001:2022 gap mapping

The vendor has no independent assurance that can be relied on, so its responses were mapped to Annex A to show certification readiness. Controls not covered by the questionnaire are omitted.

| Control | Name | Theme | Status |
|---|---|---|---|
| A.5.1 | Policies for information security | Organizational | met |
| A.5.2 | Information security roles and responsibilities | Organizational | met |
| A.5.3 | Segregation of duties | Organizational | met |
| A.5.4 | Management responsibilities | Organizational | met |
| A.5.7 | Threat intelligence | Organizational | met |
| A.5.8 | Information security in project management | Organizational | met |
| A.5.9 | Inventory of information and other associated assets | Organizational | met |
| A.5.10 | Acceptable use of information and other associated assets | Organizational | met |
| A.5.11 | Return of assets | Organizational | met |
| A.5.12 | Classification of information | Organizational | met |
| A.5.13 | Labelling of information | Organizational | met |
| A.5.14 | Information transfer | Organizational | met |
| A.5.15 | Access control | Organizational | partial |
| A.5.16 | Identity management | Organizational | met |
| A.5.17 | Authentication information | Organizational | met |
| A.5.18 | Access rights | Organizational | partial |
| A.5.19 | Information security in supplier relationships | Organizational | met |
| A.5.20 | Addressing information security within supplier agreements | Organizational | gap |
| A.5.21 | Managing information security in the ICT supply chain | Organizational | met |
| A.5.22 | Monitoring, review and change management of supplier services | Organizational | met |
| A.5.23 | Information security for use of cloud services | Organizational | gap |
| A.5.24 | Information security incident management planning and preparation | Organizational | partial |
| A.5.25 | Assessment and decision on information security events | Organizational | met |
| A.5.26 | Response to information security incidents | Organizational | partial |
| A.5.27 | Learning from information security incidents | Organizational | met |
| A.5.28 | Collection of evidence | Organizational | met |
| A.5.29 | Information security during disruption | Organizational | gap |
| A.5.30 | ICT readiness for business continuity | Organizational | gap |
| A.5.31 | Legal, statutory, regulatory and contractual requirements | Organizational | met |
| A.5.33 | Protection of records | Organizational | met |
| A.5.34 | Privacy and protection of PII | Organizational | met |
| A.5.35 | Independent review of information security | Organizational | partial |
| A.5.36 | Compliance with policies, rules and standards for information security | Organizational | met |
| A.6.1 | Screening | People | met |
| A.6.2 | Terms and conditions of employment | People | met |
| A.6.3 | Information security awareness, education and training | People | met |
| A.6.5 | Responsibilities after termination or change of employment | People | met |
| A.6.6 | Confidentiality or non-disclosure agreements | People | met |
| A.6.8 | Information security event reporting | People | partial |
| A.7.1 | Physical security perimeters | Physical | met |
| A.7.2 | Physical entry | Physical | met |
| A.7.4 | Physical security monitoring | Physical | met |
| A.7.5 | Protecting against physical and environmental threats | Physical | met |
| A.7.14 | Secure disposal or re-use of equipment | Physical | met |
| A.8.1 | User endpoint devices | Technological | met |
| A.8.2 | Privileged access rights | Technological | met |
| A.8.3 | Information access restriction | Technological | partial |
| A.8.4 | Access to source code | Technological | met |
| A.8.5 | Secure authentication | Technological | met |
| A.8.7 | Protection against malware | Technological | met |
| A.8.8 | Management of technical vulnerabilities | Technological | met |
| A.8.9 | Configuration management | Technological | gap |
| A.8.10 | Information deletion | Technological | met |
| A.8.11 | Data masking | Technological | met |
| A.8.12 | Data leakage prevention | Technological | gap |
| A.8.13 | Information backup | Technological | met |
| A.8.14 | Redundancy of information processing facilities | Technological | gap |
| A.8.15 | Logging | Technological | met |
| A.8.16 | Monitoring activities | Technological | met |
| A.8.17 | Clock synchronization | Technological | met |
| A.8.18 | Use of privileged utility programs | Technological | met |
| A.8.19 | Installation of software on operational systems | Technological | met |
| A.8.20 | Networks security | Technological | met |
| A.8.21 | Security of network services | Technological | met |
| A.8.22 | Segregation of networks | Technological | met |
| A.8.24 | Use of cryptography | Technological | met |
| A.8.25 | Secure development life cycle | Technological | partial |
| A.8.26 | Application security requirements | Technological | partial |
| A.8.28 | Secure coding | Technological | partial |
| A.8.29 | Security testing in development and acceptance | Technological | partial |
| A.8.31 | Separation of development, test and production environments | Technological | met |
| A.8.32 | Change management | Technological | met |
| A.8.33 | Test information | Technological | met |

### ISMS (clauses 4–10) readiness

| Clause | Requirement area | Status |
|---|---|---|
| 4.3 | Scope of the ISMS | not assessed |
| 5.1 | Leadership and commitment | met |
| 5.2 | Information security policy | met |
| 6.1.2 | Information security risk assessment | met |
| 6.1.3 | Information security risk treatment (incl. Statement of Applicability) | met |
| 7.2 | Competence | met |
| 9.2 | Internal audit | met |
| 9.3 | Management review | met |
| 10.2 | Nonconformity and corrective action | met |

---
_Control references use ISO/IEC 27001:2022 identifiers and short names only. Consult the licensed standard for requirement text. Questionnaire answers are self-reported by the vendor._
