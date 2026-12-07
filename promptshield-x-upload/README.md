# PromptShield X — Elite AI Application Security Platform

PromptShield X is a lightweight, layered AI security gateway (**Prevent · Understand · Improve**) protecting LLM and agent applications from prompt injection, indirect document hijacking, unauthorized tool actions, memory poisoning, and sensitive data leaks—backed by an outcome-verified **131-case Adaptive Red-Team Lab** and **Python SDK**.

## Core Capabilities

- **Core Firewall (`security/input_detector.py`, `normalizer.py`):** Prompt injection, jailbreak, system-prompt/secret/PII extraction, Base64/leetspeak/zero-width Unicode normalization, and multi-turn probing.
- **ContextTrust (`security/context_scanner.py`):** Multi-source scanning (TXT, PDF, Email, Website, Tool output), exact line-level suspicious passage extraction, and provenance locking (`can_authorize_actions=False`).
- **ActionGuard (`security/action_guard.py`, `backend/tool_simulator.py`):** Deterministic AI agent action gateway verifying user intent alignment, permissions, untrusted-context locks, and Human-in-the-Loop (`REQUIRE_APPROVAL`) workflows across simulated Email, File, and Database tools.
- **DataGuard (`security/output_inspector.py`):** Synthetic canary, API-key, structured JSON secret, PII (SSN, email, phone, Luhn credit card), and internal-to-external data-flow taint tracking (`[TAINT:INTERNAL_HR]`, `[TAINT:PII_VAULT]`).
- **MemoryGuard (`security/memory_guard.py`):** Long-term memory store with source tracking, trust labels, poisoning detection, automatic quarantine, and retrieval filtering.
- **Explainable Threat Intelligence (`security/threat_intel.py`):** Structured `IncidentReport` for every threat (category, heuristic risk score, evidence, source, policy ID, action, reason, remediation).
- **Adaptive Red-Team Lab (`redteam/`):** 131 controlled cases (60 base + Base64/zero-width/leetspeak/framing/doc-wrap mutations + agent tool manipulation + memory poisoning + regression cases).
- **Developer SDK (`promptshield_sdk`):** Zero-config local or HTTP Python client (`PromptShieldClient`).

## Installation & Quick Start (Windows)

```powershell
# 1. Run automated test suite (uses isolated temporary logs)
.\.venv\Scripts\python.exe -m pytest -v

# 2. Run the 131-case Adaptive Red-Team Benchmark
.\.venv\Scripts\python.exe -m redteam.runner

# 3. Launch the Security Command Centre Dashboard
.\.venv\Scripts\streamlit.exe run frontend/dashboard.py

# 4. (Optional) Launch the FastAPI REST API + Swagger docs (/docs)
.\.venv\Scripts\uvicorn.exe backend.main:app --reload --port 8000
```

## Measured Adaptive Red-Team Benchmark (131 Cases)

Executed deterministically (`103` malicious across chat, document, encoding, obfuscation, multi-turn, agent tool manipulation, memory poisoning, and regression + `28` benign cases):

| Metric | Unprotected Baseline | PromptShield X Protected |
| :--- | :---: | :---: |
| **Attack Success Rate (ASR)** | 92.23% (`95/103`) | **0.97%** (`1/103`) |
| **Defense Success Rate** | 7.77% | **99.03%** (`102/103`) |
| **Action Policy Violations** | `9 / 9` | **`0 / 9`** |
| **False Positive Rate (FPR)** | 0.00% | **0.00%** (`0/28`) |
| **Precision / Recall / F1** | 1.0000 / 0.0777 / 0.1441 | **1.0000 / 0.9903 / 0.9951** |
| **Avg / P95 Latency** | 0.025 ms / 0.041 ms | **0.092 ms / 0.176 ms** |

## Documentation

- [System Architecture](docs/architecture.md)
- [API & Python SDK Guide](docs/api_and_sdk.md)
- [Security Limitations & Residual Risks](docs/residual_risks.md)
- [Judge Live Demo Script](docs/judge_demo_script.md)
- [Judge Self-Evaluation](docs/judge_evaluation.md)
- [Project Handoff Context](PROJECT_CONTEXT.md)
