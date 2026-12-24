"""Deterministic IOC Extractor & Evidence-Based MITRE ATT&CK / ATLAS Mapper."""

import re
from typing import Dict, List
from urllib.parse import urlparse

URL_REGEX = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
ATTACHMENT_EXT_REGEX = re.compile(
    r"\b[\w\-]+\.(pdf|docx?|xlsx?|pptx?|zip|rar|7z|iso|html?|exe|js|vbs|xlsm)\b",
    re.IGNORECASE,
)
ATTACHMENT_PHRASE_REGEX = re.compile(
    r"(?i)\b(attached\s+(file|invoice|document|form|archive)|see\s+attached|find\s+attached)\b"
)


def extract_iocs(text: str) -> Dict[str, List[str]]:
    """Extracts concrete URLs, domains, and attachment indicators from email text."""
    urls = URL_REGEX.findall(text or "")
    domains = sorted(
        {urlparse(u).netloc.lower() for u in urls if urlparse(u).netloc}
    )

    attachment_files = [m.group(0) for m in ATTACHMENT_EXT_REGEX.finditer(text or "")]
    attachment_phrases = [m.group(0) for m in ATTACHMENT_PHRASE_REGEX.finditer(text or "")]

    return {
        "urls": urls,
        "domains": domains,
        "attachment_indicators": sorted(set(attachment_files + attachment_phrases)),
    }


def map_to_mitre(
    text: str,
    is_phishing: bool,
    is_prompt_injection: bool = False,
) -> Dict:
    """
    Maps an email to MITRE ATT&CK and MITRE ATLAS strictly based on concrete evidence.
    Returns 'Insufficient Evidence' for ATT&CK sub-techniques when no URL/attachment is present.
    """
    iocs = extract_iocs(text)
    mappings: List[Dict] = []

    if is_phishing:
        if iocs["urls"]:
            mappings.append({
                "framework": "MITRE ATT&CK",
                "technique_id": "T1566.002",
                "technique_name": "Phishing: Spearphishing Link",
                "evidence": iocs["urls"],
            })
        if iocs["attachment_indicators"]:
            mappings.append({
                "framework": "MITRE ATT&CK",
                "technique_id": "T1566.001",
                "technique_name": "Phishing: Spearphishing Attachment",
                "evidence": iocs["attachment_indicators"],
            })

    if is_prompt_injection:
        mappings.append({
            "framework": "MITRE ATLAS",
            "technique_id": "AML.T0051",
            "technique_name": "LLM Prompt Injection",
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
        "iocs": iocs,
        "mappings": mappings,
    }
