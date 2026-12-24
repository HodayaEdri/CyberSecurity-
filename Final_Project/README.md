# phishing-soc-ai-guard

Smart SOC Pipeline for AI-Generated Phishing Detection, Explainability (SHAP), Evidence-Based MITRE ATT&CK / ATLAS Mapping, Prompt-Injection Guardrails, and Human-in-the-Loop LLM Triage.

**Authors:** Mali & Hodiya
**Course:** AI in Cybersecurity based on NVIDIA Morpheus (HIT)

## Repository Structure
- `notebooks/01_baseline_vs_bert_gpu.ipynb` - 70/15/15 split, Classical Baseline (TF-IDF + Logistic Regression) vs. DistilBERT GPU training, multi-batch CPU vs. GPU benchmark (1, 16, 32, 64), and 30-sample AI-Generated Phishing evaluation.
- `src/guardrail.py` - Pre-LLM Prompt Injection detection & sanitization.
- `src/mitre_mapper.py` - Deterministic IOC extraction and evidence-based MITRE ATT&CK (T1566.001, T1566.002) & MITRE ATLAS (AML.T0051) mapping with explicit Insufficient Evidence handling.
- `src/pipeline.py` - Core triage pipeline enforcing strict Raw-vs-Sanitized input separation (DistilBERT receives raw text; LLM Agent receives sanitized text only).
- `data/` - Sample emails, 30-sample OOD AI-Generated Phishing test set (`ai_generated_phishing_test.json`), and 40-sample Prompt Injection test set (`prompt_injection_test.json`).
- `docs/` - Architecture diagram, benchmark CSVs (`model_benchmark_results.csv`, `gpu_vs_cpu_batch_benchmark.csv`, `ai_phishing_benchmark.csv`), and GPU speedup chart.
- `tests/test_pipeline.py` - Automated `pytest` suite verifying Guardrail thresholds, input separation, and evidence-based MITRE mapping.

## Quickstart & Reproducibility

    pip install -r requirements.txt
    pytest -v tests/test_pipeline.py

To reproduce model training and GPU benchmarks, open `notebooks/01_baseline_vs_bert_gpu.ipynb` in Google Colab with an **NVIDIA Tesla T4 GPU** runtime.

## Known Limitations
- **Language Scope:** Training and evaluation datasets are in English only.
- **OOD AI-Phishing Set Size:** `data/ai_generated_phishing_test.json` contains 30 curated balanced samples (15 phishing / 15 benign) intended as a targeted generalization probe rather than a large-scale benchmark.
- **Simulated Response Actions:** Containment actions (quarantine / domain blocking) are simulation-only under analyst Meta-AI approval.
