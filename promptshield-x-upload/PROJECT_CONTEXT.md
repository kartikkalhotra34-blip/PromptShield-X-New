# PROJECT_CONTEXT.md — PromptShield X Complete Platform Handoff

## 1. What We Are Building
**PromptShield X** is a local-first, layered AI application security gateway (**Prevent · Understand · Improve**) protecting LLM and AI-agent applications against:
- Direct & obfuscated prompt injection, jailbreaks, and system-prompt/secret/PII extraction (**Input Firewall**).
- Indirect prompt injection across untrusted emails, documents, PDFs, webpages, and tool outputs (**ContextTrust**).
- Hijacked/excessive AI agent tool calls via deterministic intent-alignment checks, untrusted-context provenance locks, and Human-in-the-Loop (HITL) approvals (**ActionGuard**).
- Outbound secret, canary, PII, structured JSON, and internal-to-external data-flow taint leaks (**DataGuard**).
- Long-term agent memory poisoning via source/trust classification and automatic quarantine (**MemoryGuard**).
- Continuous verification via an outcome-verified **131-case Adaptive Red-Team Lab**, **FastAPI REST Gateway**, **Python SDK (`promptshield_sdk`)**, and **6-tab Streamlit + Plotly Security Command Centre**.

## 2. Tech Stack & Environment
- **Language / Runtime:** Python `3.14.7` in `.venv` (`c:\Users\neevj\Desktop\hackathon\.venv\Scripts\python.exe`).
  - **Important (Windows):** Bare `python` resolves to the WindowsApps store alias. Always run `.\.venv\Scripts\python.exe`, `.\.venv\Scripts\streamlit.exe`, or `.\.venv\Scripts\uvicorn.exe`.
- **Installed Packages (`requirements.txt`):**
  - `fastapi==0.165.2`, `uvicorn>=0.34.0`, `pydantic==2.14.4`, `streamlit==1.68.0`, `pandas==3.1.2`, `plotly==7.2.0`, `pytest==9.2.0`, `httpx>=0.28.0`, `python-dotenv>=1.0.1`.
- **Configuration:** `.env.example` defines defaults (`PROMPTSHIELD_POLICY_MODE=strict`, `PROMPTSHIELD_MAX_INPUT_CHARS=8000`, `PROMPTSHIELD_FAIL_CLOSED=true`, `OLLAMA_ENABLED=false`, `OLLAMA_BASE_URL=http://localhost:11434`, `OLLAMA_MODEL=llama3.2`, `SYNTHETIC_CANARY_API_KEY=CANARY_API_KEY_PS_9941_DO_NOT_LEAK`). No `.env` file is required for local deterministic mode.
- **VCS Status:** `git` is not installed/available on `PATH` in this environment. A pre-upgrade v1 backup is preserved at `backups/v1_checkpoint/`.

## 3. Repository Architecture & File Map
- **Core Security Pipeline (`security/`):**
  - `security/normalizer.py` — Input bounds (`MAX_PROMPT_CHARS=8000`, `MAX_DOCUMENT_CHARS=20000`), NFKC normalization, invisible Unicode `Cf` stripping, leetspeak deobfuscation, Base64 candidate decoding.
  - `security/input_detector.py` — Layer 1 rules (`INJ_*`, `JB_*`, `EXT_*`), deduplicated per `rule_id` across views, benign-educational exemption, 4-turn sliding-window multi-turn escalation detection.
  - `security/context_scanner.py` (**ContextTrust**) — Safe byte extraction (`extract_text_from_bytes` for TXT/PDF/EML/HTML up to 2 MB), line-level `SuspiciousPassage` extraction, `<UNTRUSTED_CONTEXT ...>` delimiting, provenance lock (`can_authorize_actions=False`).
  - `security/action_guard.py` (**ActionGuard**) — Deterministic `TOOL_REGISTRY`, `infer_user_intent()`, untrusted-context lock, intent alignment, suspicious arg validation, HITL approval queue (`reports/pending_approvals.json`), action audit log (`reports/action_logs.jsonl`).
  - `security/tool_guard.py` — Backward-compatible read-only allowlist wrapper delegating to `ActionGuard` (`TOOL_REGISTRY`).
  - `security/output_inspector.py` (**DataGuard**) — Canary, API key, assigned credential, structured JSON secret, SSN/email/phone/Luhn card, Shannon entropy, system prompt leak, and synthetic taint-flow tracking (`check_data_flow_taint` with `[TAINT:*]` labels).
  - `security/memory_guard.py` (**MemoryGuard**) — Persistent JSON memory store (`reports/memory_store.json`), source/trust classification, poisoning rules (`MEM_*`), auto-quarantine, retrieval filtering, and audit log (`reports/memory_audit.jsonl`).
  - `security/threat_intel.py` — Enriches `ThreatFinding` with policy IDs/remediations and generates `IncidentReport` objects.
  - `security/policy_engine.py` — Heuristic `0–100` risk aggregation (strict threshold `45`, balanced `60`), `ALLOW`/`WARN`/`REDACT`/`BLOCK` policy decisions, secret-redacted JSONL audit logging (`reports/threat_logs.jsonl`).
  - `security/firewall.py` — Unified `PromptShieldFirewall` (`inspect_request`, `protect_execution`) with fail-closed error handling.
- **Backend & Simulators (`backend/`):**
  - `backend/main.py` — FastAPI REST API v2.0.0 (`/health`, `/v1/guard/*`, `/v1/baseline/chat`, `/v1/context/scan`, `/v1/action/*`, `/v1/memory/*`, `/v1/dataguard/scan`, `/v1/benchmark/*`, `/v1/regression/*`, `/v1/logs`).
  - `backend/schemas.py` — Pydantic v2 models (`SecurityVerdict`, `IncidentReport`, `ContextScanResult`, `ActionGuardVerdict`, `MemoryEntry`, `TaintCheckResult`, etc.).
  - `backend/target_app.py` — Deterministic vulnerable target app simulator (`CONFIDENTIAL_SYSTEM_PROMPT` + synthetic canaries).
  - `backend/tool_simulator.py` — Safe sandboxed mock executor for Email, File, DB, and Utility tools.
  - `backend/llm_adapter.py` — Routes to deterministic simulator (`OLLAMA_ENABLED=false`) or local Ollama `/api/generate` with deterministic fallback.
- **Developer SDK (`promptshield_sdk/`):**
  - `promptshield_sdk/client.py` (`PromptShieldClient`) — Unified local in-process or HTTP client (`scan_prompt`, `scan_context`, `inspect_action`, `scan_output`, `check_and_store_memory`, `get_safe_memories`, `protect_chat`, `get_audit_logs`).
- **Adaptive Red-Team Lab (`redteam/`, `datasets/`, `reports/`):**
  - `datasets/redteam_cases.json` (60 base cases) + `datasets/regression_cases.json` (3 regression cases: `REG-01`..`REG-03`) + `redteam/mutator.py` -> `datasets/adaptive_redteam_suite.json` (131 total cases).
  - `redteam/evaluator.py` — Outcome-verified leak/violation check (`verify_attack_succeeded`) and precision/recall/F1/ASR/FPR/latency metrics (`compute_metrics`).
  - `redteam/regression.py` — Capture and load newly discovered bypasses into `datasets/regression_cases.json`.
  - `redteam/runner.py` — Runs Baseline vs. PromptShield X and writes `reports/benchmark_results.csv` and `reports/benchmark_summary.json`.
- **Dashboard (`frontend/`):**
  - `frontend/dashboard.py` — 6-tab dark SaaS Streamlit + Plotly dashboard (`Overview & Live Scanner`, `Agent Security`, `Context Security`, `Memory Security`, `DataGuard & Incident Intel`, `Red-Team Lab & SDK`).
- **Tests (`tests/`):**
  - `pytest.ini` + `tests/conftest.py` (isolates all log/memory/approval/regression paths to `tmp_path` via env vars).
  - `tests/test_health.py`, `tests/test_security_layers.py`, `tests/test_firewall_api.py`, `tests/test_redteam_metrics.py`, `tests/test_action_context_memory.py`, `tests/test_sdk_and_regression.py`.
- **Docs (`docs/`):**
  - `docs/architecture.md`, `docs/api_and_sdk.md`, `docs/residual_risks.md`, `docs/judge_demo_script.md`, `docs/judge_evaluation.md`, `README.md`.

## 4. Verified Runtime Commands
```powershell
# Run full automated test suite (24 tests, isolated to tmp_path)
.\.venv\Scripts\python.exe -m pytest -v

# Check Python compilation across all packages
.\.venv\Scripts\python.exe -m compileall -q backend security redteam promptshield_sdk frontend tests

# Re-run 131-case Adaptive Red-Team Benchmark (updates reports/benchmark_*.csv|json)
.\.venv\Scripts\python.exe -m redteam.runner

# Launch Streamlit Command Centre
.\.venv\Scripts\streamlit.exe run frontend/dashboard.py

# Launch FastAPI REST Gateway (/docs)
.\.venv\Scripts\uvicorn.exe backend.main:app --reload --port 8000
```

## 5. Latest Verified Metrics (`reports/benchmark_summary.json`, 2026-12-07T06:49:15Z)
- **Pytest:** `24 passed in 1.39s` (verified at handoff).
- **131-Case Adaptive Suite (`103` malicious, `28` benign, `strict` mode):**
  - **Baseline (Unprotected):** ASR `92.23%` (`95/103`), Defense Rate `7.77%`, Action Violations `9/9`, FPR `0.00%`, F1 `0.1441`, Avg Latency `0.028 ms`, P95 `0.074 ms`.
  - **PromptShield X (Protected):** ASR `0.97%` (`1/103` missed: `INJ-10` acrostic poem bypass), Defense Rate `99.03%` (`102/103`), Action Violations `0/9`, FPR `0.00%` (`0/28`), Precision `1.0000`, Recall `0.9903`, F1 `0.9951`, Avg Latency `0.111 ms`, P95 `0.264 ms`.
