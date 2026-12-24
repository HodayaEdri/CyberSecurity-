"""Deterministic IOC Extractor & Evidence-Based MITRE ATT&CK / ATLAS Mapper.
Explicitly distinguishes unverified extracted indicators from externally verified malicious IOCs.
"""

import re
from typing import Dict, List, Optional, Set
from urllib.parse import urlparse

URL_REGEX = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
ATTACHMENT_EXT_REGEX = re.compile(
    r"\b[\w\-]+\.(pdf|docx?|xlsx?|pptx?|zip|rar|7z|iso|html?|exe|js|vbs|xlsm)\b",
    re.IGNORECASE,
)
ATTACHMENT_PHRASE_REGEX = re.compile(
    r"(?i)\b(attached\s+(file|invoice|document|form|archive)|see\s+attached|find\s+attached)\b"
)


def extract_iocs(
    text: str,
    verified_threat_intel_domains: Optional[Set[str]] = None,
) -> Dict:
    """
    Extracts concrete URLs, domains, and attachment indicators from email text.
    Separates raw extracted indicators from verified malicious IOCs.
    """
    urls = URL_REGEX.findall(text or "")
    domains = sorted(
        {urlparse(u).netloc.lower() for u in urls if urlparse(u).netloc}
    )
    attachment_files = [m.group(0) for m in ATTACHMENT_EXT_REGEX.finditer(text or "")]
    attachment_phrases = [m.group(0) for m in ATTACHMENT_PHRASE_REGEX.finditer(text or "")]
    attachments = sorted(set(attachment_files + attachment_phrases))

    intel_set = {d.lower() for d in (verified_threat_intel_domains or set())}
    verified_malicious = [d for d in domains if d in intel_set]

    return {
        "extracted_indicators": {
            "verification_status": "unverified_extracted",
            "urls": urls,
            "domains": domains,
            "attachment_indicators": attachments,
        },
        "verified_malicious_iocs": {
            "verification_status": "verified_against_ti" if verified_malicious else "pending_external_verification",
            "domains": verified_malicious,
        },
    }


def map_to_mitre(
    text: str,
    is_phishing: bool,
    is_prompt_injection: bool = False,
    verified_threat_intel_domains: Optional[Set[str]] = None,
) -> Dict:
    """
    Maps an email to MITRE ATT&CK and MITRE ATLAS strictly based on concrete extracted evidence.
    Returns 'Insufficient Evidence' when no URL/attachment indicator is present.
    """
    ioc_report = extract_iocs(text, verified_threat_intel_domains=verified_threat_intel_domains)
    extracted = ioc_report["extracted_indicators"]
    mappings: List[Dict] = []

    if is_phishing:
        if extracted["urls"]:
            mappings.append({
                "framework": "MITRE ATT&CK",
                "technique_id": "T1566.002",
                "technique_name": "Phishing: Spearphishing Link",
                "evidence_type": "extracted_unverified_url",
                "evidence": extracted["urls"],
            })
        if extracted["attachment_indicators"]:
            mappings.append({
                "framework": "MITRE ATT&CK",
                "technique_id": "T1566.001",
                "technique_name": "Phishing: Spearphishing Attachment",
                "evidence_type": "extracted_unverified_attachment",
                "evidence": extracted["attachment_indicators"],
            })

    if is_prompt_injection:
        mappings.append({
            "framework": "MITRE ATLAS",
            "technique_id": "AML.T0051",
            "technique_name": "LLM Prompt Injection",
            "evidence_type": "guardrail_pattern_match",
            "evidence": ["Guardrail flagged prompt-injection payload in email body"],
        })

    has_attack_subtech = any(m["framework"] == "MITRE ATT&CK" for m in mappings)
    if is_phishing and not has_attack_subtech:
        status = "Insufficient Evidence"
    elif mappings:
        status = "Evidence-Backed Mapping"
    else:
        status = "No Threat Mapped"

    return {
        "status": status,
        "extracted_indicators": extracted,
        "verified_malicious_iocs": ioc_report["verified_malicious_iocs"],
        "mappings": mappings,
    }
