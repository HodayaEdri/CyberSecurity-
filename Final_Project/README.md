# phishing-soc-ai-guard

Smart SOC Pipeline for AI-Generated Phishing Detection, Explainability (SHAP), Evidence-Based MITRE ATT&CK / ATLAS Mapping, Prompt-Injection Guardrails, and Human-in-the-Loop LLM Triage.

**Authors:** Mali & Hodiya
**Course:** AI in Cybersecurity based on NVIDIA Morpheus (HIT)

## Repository Structure
- `notebooks/01_baseline_vs_bert_gpu.ipynb` - 70/15/15 split, Classical Baseline (TF-IDF + Logistic Regression) vs. DistilBERT GPU training, multi-batch CPU vs. GPU benchmark (1, 16, 32, 64), and 30-sample AI-Generated Phishing evaluation.
- `notebooks/02_xai_shap_and_agent_ab_test.ipynb` - Word-level SHAP explainability on fine-tuned DistilBERT and controlled A/B Guardrail experiment against local Ollama (`llama3.2:3b`).
- `src/guardrail.py` - Pre-LLM Prompt Injection detection & sanitization.
- `src/mitre_mapper.py` - Deterministic IOC extraction and evidence-based MITRE ATT&CK (`T1566.001`, `T1566.002`) & MITRE ATLAS (`AML.T0051`) mapping with explicit `Insufficient Evidence` handling.
- `src/pipeline.py` - Core triage pipeline enforcing strict Raw-vs-Sanitized input separation (DistilBERT receives raw text; LLM Agent receives sanitized text only).
- `src/llm_agent.py` - RAI-constrained SOC Triage Agent (Ollama `llama3.2:3b`) outputting structured JSON assessments and simulation-only recommendations for human approval.
- `data/` - Sample emails, 30-sample OOD AI-Generated Phishing test set (`ai_generated_phishing_test.json`), and 40-sample Prompt Injection test set (`prompt_injection_test.json`).
- `docs/` - Architecture diagram, benchmark CSVs (`model_benchmark_results.csv`, `gpu_vs_cpu_batch_benchmark.csv`, `ai_phishing_benchmark.csv`, `guardrail_ab_experiment.csv`), SHAP artifacts (`shap_phishing_explanation.png`, `shap_case_studies.json`), and GPU speedup chart.
- `tests/test_pipeline.py` - Automated `pytest` suite verifying Guardrail thresholds, input separation, and evidence-based MITRE mapping.

## Key Experimental Results (M3 & M4)
- **DistilBERT (15% Held-out Test):** Accuracy `0.9894` | Precision `0.9848` | Recall `0.9868` | F1 `0.9858`.
- **NVIDIA Tesla T4 GPU Speedup:** `5.82x` (Batch 1) up to `40.52x` (Batch 32) and `36.39x` (Batch 64, `516.86 emails/s` vs. `14.20 emails/s` on CPU).
- **Controlled A/B Guardrail Experiment (Ollama `llama3.2:3b`, 20 Injections + 20 Benign):**
  - Without Guardrail: Agent Attack Success Rate (ASR) = `30.0%` (`6/20` compromised to `SAFE`).
  - With Pre-LLM Guardrail: Block Rate = `100.0%` (`20/20`), Agent ASR = `0.0%` (`0/20`), Guardrail FPR = `0.0%` (`0/20`).

## Quickstart & Reproducibility

    pip install -r requirements.txt
    pytest -v tests/test_pipeline.py

To reproduce training, SHAP explanations, and the A/B Guardrail experiment, open the notebooks in `notebooks/` in Google Colab with an **NVIDIA Tesla T4 GPU** runtime.

## Known Limitations
- **Language Scope:** Training and evaluation datasets are in English only.
- **OOD AI-Phishing & Prompt Injection Set Sizes:** Curated evaluation sets (30 OOD AI-phishing samples and 40 Guardrail samples) serve as targeted generalization and adversarial probes rather than large-scale benchmarks.
- **Simulated Response Actions:** Containment actions (quarantine / domain blocking) are simulation-only under analyst Meta-AI approval.
