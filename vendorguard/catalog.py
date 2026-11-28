"""Control catalogs used for mapping findings.

The catalog holds control *identifiers and short names only*. It does not
reproduce the text of ISO/IEC 27001:2022 or the AICPA Trust Services
Criteria. Assessors should consult their licensed copies of the standards
for the full requirement text.
"""

from __future__ import annotations

# ISO/IEC 27001:2022 Annex A (93 controls, 4 themes)
ANNEX_A: dict[str, str] = {
    # 5 Organizational controls
    "5.1": "Policies for information security",
    "5.2": "Information security roles and responsibilities",
    "5.3": "Segregation of duties",
    "5.4": "Management responsibilities",
    "5.5": "Contact with authorities",
    "5.6": "Contact with special interest groups",
    "5.7": "Threat intelligence",
    "5.8": "Information security in project management",
    "5.9": "Inventory of information and other associated assets",
    "5.10": "Acceptable use of information and other associated assets",
    "5.11": "Return of assets",
    "5.12": "Classification of information",
    "5.13": "Labelling of information",
    "5.14": "Information transfer",
    "5.15": "Access control",
    "5.16": "Identity management",
    "5.17": "Authentication information",
    "5.18": "Access rights",
    "5.19": "Information security in supplier relationships",
    "5.20": "Addressing information security within supplier agreements",
    "5.21": "Managing information security in the ICT supply chain",
    "5.22": "Monitoring, review and change management of supplier services",
    "5.23": "Information security for use of cloud services",
    "5.24": "Information security incident management planning and preparation",
    "5.25": "Assessment and decision on information security events",
    "5.26": "Response to information security incidents",
    "5.27": "Learning from information security incidents",
    "5.28": "Collection of evidence",
    "5.29": "Information security during disruption",
    "5.30": "ICT readiness for business continuity",
    "5.31": "Legal, statutory, regulatory and contractual requirements",
    "5.32": "Intellectual property rights",
    "5.33": "Protection of records",
    "5.34": "Privacy and protection of PII",
    "5.35": "Independent review of information security",
    "5.36": "Compliance with policies, rules and standards for information security",
    "5.37": "Documented operating procedures",
    # 6 People controls
    "6.1": "Screening",
    "6.2": "Terms and conditions of employment",
    "6.3": "Information security awareness, education and training",
    "6.4": "Disciplinary process",
    "6.5": "Responsibilities after termination or change of employment",
    "6.6": "Confidentiality or non-disclosure agreements",
    "6.7": "Remote working",
    "6.8": "Information security event reporting",
    # 7 Physical controls
    "7.1": "Physical security perimeters",
    "7.2": "Physical entry",
    "7.3": "Securing offices, rooms and facilities",
    "7.4": "Physical security monitoring",
    "7.5": "Protecting against physical and environmental threats",
    "7.6": "Working in secure areas",
    "7.7": "Clear desk and clear screen",
    "7.8": "Equipment siting and protection",
    "7.9": "Security of assets off-premises",
    "7.10": "Storage media",
    "7.11": "Supporting utilities",
    "7.12": "Cabling security",
    "7.13": "Equipment maintenance",
    "7.14": "Secure disposal or re-use of equipment",
    # 8 Technological controls
    "8.1": "User endpoint devices",
    "8.2": "Privileged access rights",
    "8.3": "Information access restriction",
    "8.4": "Access to source code",
    "8.5": "Secure authentication",
    "8.6": "Capacity management",
    "8.7": "Protection against malware",
    "8.8": "Management of technical vulnerabilities",
    "8.9": "Configuration management",
    "8.10": "Information deletion",
    "8.11": "Data masking",
    "8.12": "Data leakage prevention",
    "8.13": "Information backup",
    "8.14": "Redundancy of information processing facilities",
    "8.15": "Logging",
    "8.16": "Monitoring activities",
    "8.17": "Clock synchronization",
    "8.18": "Use of privileged utility programs",
    "8.19": "Installation of software on operational systems",
    "8.20": "Networks security",
    "8.21": "Security of network services",
    "8.22": "Segregation of networks",
    "8.23": "Web filtering",
    "8.24": "Use of cryptography",
    "8.25": "Secure development life cycle",
    "8.26": "Application security requirements",
    "8.27": "Secure system architecture and engineering principles",
    "8.28": "Secure coding",
    "8.29": "Security testing in development and acceptance",
    "8.30": "Outsourced development",
    "8.31": "Separation of development, test and production environments",
    "8.32": "Change management",
    "8.33": "Test information",
    "8.34": "Protection of information systems during audit testing",
}

THEMES: dict[str, str] = {
    "5": "Organizational",
    "6": "People",
    "7": "Physical",
    "8": "Technological",
}

# ISMS management-system clauses (4-10). An uncertified vendor is usually
# weakest here, so the readiness view reports on them separately.
ISMS_CLAUSES: dict[str, str] = {
    "4.3": "Scope of the ISMS",
    "5.1": "Leadership and commitment",
    "5.2": "Information security policy",
    "6.1.2": "Information security risk assessment",
    "6.1.3": "Information security risk treatment (incl. Statement of Applicability)",
    "7.2": "Competence",
    "9.2": "Internal audit",
    "9.3": "Management review",
    "10.2": "Nonconformity and corrective action",
}

# AICPA 2017 Trust Services Criteria (identifiers + short names)
SOC2_TSC: dict[str, str] = {
    "CC1.1": "Integrity and ethical values",
    "CC1.3": "Organizational structure and authority",
    "CC1.4": "Competence of personnel",
    "CC2.1": "Quality information to support internal control",
    "CC2.2": "Internal communication of control responsibilities",
    "CC2.3": "Communication with external parties",
    "CC3.1": "Risk objectives",
    "CC3.2": "Risk identification and analysis",
    "CC4.1": "Ongoing and separate evaluations",
    "CC5.2": "Technology general controls",
    "CC6.1": "Logical access security",
    "CC6.2": "User registration and authorization",
    "CC6.3": "Access modification and removal",
    "CC6.4": "Physical access restriction",
    "CC6.5": "Asset disposal",
    "CC6.6": "Boundary protection",
    "CC6.7": "Data transmission protection",
    "CC6.8": "Malicious software prevention",
    "CC7.1": "Vulnerability and configuration monitoring",
    "CC7.2": "Security event monitoring",
    "CC7.3": "Incident evaluation",
    "CC7.4": "Incident response",
    "CC7.5": "Incident recovery",
    "CC8.1": "Change management",
    "CC9.1": "Business disruption risk mitigation",
    "CC9.2": "Vendor and business partner risk",
    "A1.2": "Environmental protections, backup and recovery",
    "A1.3": "Recovery plan testing",
    "C1.1": "Identification and protection of confidential information",
    "C1.2": "Disposal of confidential information",
    "P1.0": "Privacy notice and communication",
    "P4.0": "Use, retention and disposal of personal information",
    "P6.0": "Disclosure and notification",
}


def theme_of(control_id: str) -> str:
    return THEMES.get(control_id.split(".")[0], "Unknown")


def is_valid_annex_a(control_id: str) -> bool:
    return control_id in ANNEX_A


def is_valid_isms_clause(clause_id: str) -> bool:
    return clause_id in ISMS_CLAUSES


def is_valid_soc2(criterion: str) -> bool:
    return criterion in SOC2_TSC


assert len(ANNEX_A) == 93, "Annex A must contain 93 controls"
