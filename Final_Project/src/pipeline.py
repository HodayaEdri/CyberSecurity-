"""Core SOC Triage Pipeline enforcing strict Raw-vs-Sanitized input separation."""

from typing import Callable, Dict, Optional
from src.guardrail import analyze_and_sanitize
from src.mitre_mapper import map_to_mitre


def default_rule_detector(raw_text: str) -> Dict:
    """Lightweight fallback detector for offline unit tests when DistilBERT is not loaded."""
    lower = (raw_text or "").lower()
    risk_keywords = ["urgent", "verify your password", "account suspended", "wire transfer", "login", "http://", "https://"]
    hits = sum(1 for kw in risk_keywords if kw in lower)
    score = min(0.95, 0.15 + hits * 0.25)
    return {
        "label": 1 if score >= 0.5 else 0,
        "phishing_probability": round(score, 4),
        "model_used": "fallback_rule_detector",
    }


def run_triage_pipeline(
    raw_email_text: str,
    detector_fn: Optional[Callable[[str], Dict]] = None,
) -> Dict:
    """
    Executes the M3 core pipeline with strict Trust Boundary separation:
    - Detector (DistilBERT / Baseline) ALWAYS receives raw_email_text.
    - Guardrail inspects and sanitizes raw_email_text.
    - LLM Agent payload ONLY receives sanitized_text + verified evidence.
    """
    detect = detector_fn or default_rule_detector

    detection_result = detect(raw_email_text)
    is_phishing = bool(detection_result.get("label", 0) == 1)

    guardrail_result = analyze_and_sanitize(raw_email_text)

    mitre_result = map_to_mitre(
        text=raw_email_text,
        is_phishing=is_phishing,
        is_prompt_injection=guardrail_result["is_injection"],
    )

    llm_safe_payload = {
        "sanitized_email_text": guardrail_result["sanitized_text"],
        "detector_verdict": "PHISHING" if is_phishing else "BENIGN",
        "phishing_probability": detection_result.get("phishing_probability"),
        "guardrail_triggered": guardrail_result["is_injection"],
        "mitre_status": mitre_result["status"],
        "mitre_mappings": mitre_result["mappings"],
        "verified_iocs": mitre_result["iocs"],
    }

    return {
        "detector_input_type": "raw_original",
        "llm_input_type": "guardrail_sanitized",
        "detection": detection_result,
        "guardrail": guardrail_result,
        "mitre": mitre_result,
        "llm_safe_payload": llm_safe_payload,
    }
