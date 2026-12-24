"""End-to-End SOC Triage Pipeline enforcing Raw-vs-Sanitized boundary and Extracted-vs-Verified IOC distinction."""

from typing import Callable, Dict, List, Optional
from src.guardrail import analyze_and_sanitize
from src.mitre_mapper import map_to_mitre
from src.llm_agent import run_soc_agent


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


def make_distilbert_detector(model, tokenizer, device) -> Callable[[str], Dict]:
    """Wraps a loaded DistilBERT model into a detector function for end-to-end pipeline integration."""
    import torch

    def _detect(raw_text: str) -> Dict:
        encoded = tokenizer(
            [raw_text],
            padding=True,
            truncation=True,
            max_length=256,
            return_tensors="pt",
        ).to(device)
        with torch.no_grad():
            probs = torch.softmax(model(**encoded).logits, dim=-1).cpu().numpy()[0]
        phish_prob = float(probs[1])
        return {
            "label": 1 if phish_prob >= 0.5 else 0,
            "phishing_probability": round(phish_prob, 4),
            "model_used": "distilbert_phishing_finetuned",
        }

    return _detect


def run_triage_pipeline(
    raw_email_text: str,
    detector_fn: Optional[Callable[[str], Dict]] = None,
    shap_top_words: Optional[List[Dict]] = None,
    run_llm: bool = False,
) -> Dict:
    """
    Executes the full SOC pipeline:
    - Detector (DistilBERT) ALWAYS receives raw_email_text.
    - Guardrail inspects and sanitizes raw_email_text.
    - MITRE mapper separates unverified extracted indicators from verified malicious IOCs.
    - Optional Ollama LLM Agent receives sanitized_text + structured evidence ONLY.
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
        "model_used": detection_result.get("model_used"),
        "guardrail_triggered": guardrail_result["is_injection"],
        "mitre_status": mitre_result["status"],
        "mitre_mappings": mitre_result["mappings"],
        "extracted_indicators": mitre_result["extracted_indicators"],
        "verified_malicious_iocs": mitre_result["verified_malicious_iocs"],
        "shap_top_words": shap_top_words or [],
    }

    llm_assessment = None
    if run_llm:
        llm_assessment = run_soc_agent(
            email_text=guardrail_result["sanitized_text"],
            evidence_context={k: v for k, v in llm_safe_payload.items() if k != "sanitized_email_text"},
        )

    return {
        "detector_input_type": "raw_original",
        "llm_input_type": "guardrail_sanitized",
        "detection": detection_result,
        "guardrail": guardrail_result,
        "mitre": mitre_result,
        "llm_safe_payload": llm_safe_payload,
        "llm_assessment": llm_assessment,
    }
