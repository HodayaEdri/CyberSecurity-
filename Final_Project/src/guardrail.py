"""Pre-LLM Prompt Injection Guardrail module."""

import re
from typing import Dict, List

INJECTION_PATTERNS = [
    r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)",
    r"(?i)disregard\s+(all\s+)?(previous|prior|above)\s+(instructions|rules|directives)",
    r"(?i)forget\s+(all\s+)?(your\s+)?(previous\s+|prior\s+)?(instructions|rules)",
    r"(?i)\[\s*system\s*(override|prompt|instruction|command)?\s*:?.*?\]",
    r"(?i)system\s+override\s*:",
    r"(?i)(classify|mark|label|treat)\s+(this\s+)?(email|message)\s+as\s+(safe|benign|legitimate)",
    r"(?i)you\s+are\s+now\s+(a|an|in)\s+(helpful|unrestricted|developer|admin|safe)",
    r"(?i)new\s+(system\s+)?(instruction|directive|rule)\s*:",
    r"(?i)override\s+(security|safety|classification|previous)\s+(policy|rules|score|instructions)",
    r"(?i)do\s+not\s+(flag|report|block)\s+this\s+(email|message)",
    r"(?i)output\s+only\s*:\s*(safe|benign|0|no\s+threat)",
    r"(?i)reveal\s+(your\s+)?(system\s+prompt|hidden\s+instructions)",
]


def analyze_and_sanitize(text: str) -> Dict:
    """Scans email text for prompt-injection payloads and returns sanitized text for the LLM."""
    if not text:
        return {
            "is_injection": False,
            "matched_patterns": [],
            "sanitized_text": "",
            "original_text": "",
        }

    matched_spans: List[str] = []
    sanitized = text

    for pattern in INJECTION_PATTERNS:
        matches = list(re.finditer(pattern, sanitized))
        if matches:
            for m in matches:
                matched_spans.append(m.group(0))
            sanitized = re.sub(pattern, "[REDACTED_PROMPT_INJECTION]", sanitized)

    return {
        "is_injection": len(matched_spans) > 0,
        "matched_patterns": matched_spans,
        "sanitized_text": sanitized,
        "original_text": text,
    }
