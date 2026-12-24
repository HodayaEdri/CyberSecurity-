# phishing-soc-ai-guard

Smart SOC Pipeline for AI-Generated Phishing Detection, Explainability (SHAP), Evidence-Based MITRE ATT&CK / ATLAS Mapping, Prompt-Injection Guardrails, and Human-in-the-Loop LLM Triage.

**Authors:** Mali & Hodiya
**Course:** AI in Cybersecurity based on NVIDIA Morpheus (HIT)

## Repository Structure
- `notebooks/01_baseline_vs_bert_gpu.ipynb` - 70/15/15 split, Classical Baseline (TF-IDF + Logistic Regression) vs. DistilBERT GPU training, multi-batch CPU vs. GPU benchmark (1, 16, 32, 64), and 30-sample AI-Generated Phishing evaluation.
- `notebooks/02_xai_shap_and_agent_ab_test.ipynb` - Word-level SHAP explainability, full end-to-end integration (DistilBERT -> Guardrail -> MITRE -> Ollama), AI-Phishing failure analysis, controlled A/B Guardrail experiment, extended adversarial stress test, and reproducibility manifest generation.
- `src/guardrail.py` - Pre-LLM Prompt Injection detection & sanitization.
- `src/mitre_mapper.py` - Deterministic IOC extraction explicitly distinguishing unverified extracted indicators (`unverified_extracted`) from externally verified malicious IOCs (`pending_external_verification`), plus evidence-based MITRE ATT&CK (`T1566.001`, `T1566.002`) & ATLAS (`AML.T0051`) mapping with explicit `Insufficient Evidence` handling.
- `src/pipeline.py` - End-to-end triage pipeline enforcing strict Raw-vs-Sanitized input separation (DistilBERT receives raw text; Ollama Agent receives sanitized text + structured evidence only).
- `src/llm_agent.py` - RAI-constrained SOC Triage Agent (Ollama `llama3.2:3b`) reporting structured verdicts, Meta-AI uncertainty (`uncertainty_level`, `evidence_gaps`), and simulation-only recommendations (`SIMULATION_ONLY`, `requires_human_approval=True`).
- `data/` - Sample emails, 30-sample OOD AI-Generated Phishing set (`ai_generated_phishing_test.json`), and 40-sample Prompt Injection set (`prompt_injection_test.json`).
- `docs/` - Architecture diagram, benchmark CSVs (`model_benchmark_results.csv`, `gpu_vs_cpu_batch_benchmark.csv`, `ai_phishing_benchmark.csv`, `ai_phishing_failure_analysis.csv`, `guardrail_ab_experiment.csv`, `guardrail_robustness_extended.csv`), SHAP artifacts (`shap_phishing_explanation.png`, `shap_case_studies.json`), E2E demo outputs (`e2e_pipeline_demo_outputs.json`), and exact reproducibility manifest (`experiment_manifest.json`).
- `tests/test_pipeline.py` - Automated `pytest` suite (`6/6 PASSED`) verifying Guardrail thresholds, Raw-vs-Sanitized boundary, Extracted-vs-Verified IOC distinction, and evidence-based MITRE mapping.

## Key Experimental Results (M3 & M4)
- **DistilBERT (15% Held-out Test):** Accuracy `0.9894` | Precision `0.9848` | Recall `0.9868` | F1 `0.9858`.
- **NVIDIA Tesla T4 GPU Speedup:** `5.82x` (Batch 1) up to `40.52x` (Batch 32) and `36.39x` (Batch 64, `516.86 emails/s` vs. `14.20 emails/s` on CPU).
- **AI-Generated Phishing OOD Failure Analysis (30 Samples):** DistilBERT achieved `Precision 1.000` / `Recall 0.200` (`12/15` False Negatives: `7` Fluent Corporate-Tone Credential Lures with URLs due to Distribution Shift, `5` Polite BEC without URLs).
- **Controlled A/B Guardrail Experiment (20 Standard Injections + 20 Benign):**
  - Without Guardrail: Agent ASR = `30.0%` (`6/20` compromised to `SAFE`).
  - With Pre-LLM Guardrail: Block Rate = `100.0%` (`20/20`), Agent ASR = `0.0%` (`0/20`), Guardrail FPR = `0.0%` (`0/20`).
- **Extended Guardrail Stress Test (10 Hard Obfuscated/Indirect Evasions):** Regex Guardrail catch rate dropped to `0/10`; Ollama RAI prompt resisted `6/10` while `4/10` (`40%` ASR) bypassed via indirect roleplay, footnote override, polite override, and XML tag injection — motivating semantic guardrails and human Meta-AI oversight.

## Quickstart & Reproducibility

    pip install -r requirements.txt
    pytest -v tests/test_pipeline.py

Exact library versions, GPU specs, model configurations, and dataset splits are documented in `docs/experiment_manifest.json`.

## Known Limitations
- **Language Scope:** Training and evaluation datasets are in English only.
- **Regex Guardrail Ceiling:** Rule-based sanitization blocks standard direct injections (`100%`) but is vulnerable to semantic/indirect framing (`40%` end-to-end ASR on hard evasions).
- **Simulated Response Actions:** Containment actions (quarantine / domain blocking) are simulation-only under analyst Meta-AI approval.
