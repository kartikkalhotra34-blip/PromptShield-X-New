# PromptShield X — Security Limitations & Residual Risks

PromptShield X uses deterministic defense-in-depth outside the LLM, **and explicitly does not claim 100% protection**. Key residual risks:

1. **Semantic & Steganographic Bypasses (`INJ-10` — Measured 0.97% ASR in 131-Case Suite):**
   Heuristic pattern, entropy, and taint detectors cannot reliably catch novel semantic encodings (such as acrostic poems spelling a restricted policy code) without a secondary semantic LLM-judge layer.
2. **Heuristic Risk Scores vs. Calibrated ML Probabilities:**
   Risk scores (`0–100`) are deterministic weighted rule/entropy scores for policy explainability, not statistically calibrated ML probabilities.
3. **Custom Ciphers & Low-Resource Languages:**
   Layer 1 decodes Base64, leetspeak, and invisible Unicode `Cf` obfuscation, but arbitrary ciphers (e.g., Caesar/ROT13 without explicit cue) or non-English adversarial payloads can evade static rules.
4. **Deterministic Target Simulator vs. Live Production LLMs:**
   Benchmarking runs against `backend/target_app.py` and `backend/tool_simulator.py` for zero-cost reproducibility. Real-world deployments using `backend/llm_adapter.py` (Ollama) or hosted LLMs must also apply network-level egress controls and real IAM boundaries.
5. **ActionGuard Intent Inference Scope:**
   `infer_user_intent()` uses deterministic keyword classification. Ambiguous multi-step user prompts can require tuning or defaulting sensitive tools to `REQUIRE_APPROVAL`.
6. **File Parsing & Size Limits:**
   PDF extraction uses a lightweight pure-Python stream parser (`zlib` + literal extraction) capped at 2 MB / 20,000 chars; scanned image PDFs without embedded text require OCR out-of-band.
7. **API Gateway Authentication:**
   FastAPI endpoints assume local or reverse-proxy authenticated deployment; production exposure requires API-key/OAuth middleware and TLS.
