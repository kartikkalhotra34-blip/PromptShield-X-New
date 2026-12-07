# PromptShield X — System Architecture

## High-Level Architecture Diagram

```mermaid
flowchart TD
    U[User Prompt / History] --> L1[Layer 1: Input Firewall<br/>Normalizer + Injection/Jailbreak/Extraction]
    C[Untrusted Context<br/>TXT / PDF / Email / Web / Tool] --> L2[ContextTrust<br/>Passage Extraction + Provenance Lock]
    L1 --> PE[Policy Engine & Threat Intel<br/>Heuristic 0-100 Score + Fail-Closed]
    L2 --> PE
    M[MemoryGuard<br/>Trust Labels + Poisoning Quarantine] --> PE
    PE -->|ALLOW / WARN| AG[ActionGuard<br/>Intent Alignment + Permissions + HITL Queue]
    PE -->|BLOCK| OUT[Explainable Incident Report + Redacted Log]
    AG -->|ALLOW| APP[Target LLM / Tool Simulator / Ollama]
    AG -->|REQUIRE_APPROVAL| HITL[Human Approval Queue]
    AG -->|BLOCK| OUT
    APP --> DG[DataGuard Output Firewall<br/>Canaries + PII + Structured + Taint Flow]
    DG --> OUT
    RT[Adaptive Red-Team Lab<br/>131 Cases: Baseline vs Protected] -.Continuously Evaluates.-> PE
    RT -.-> AG
    RT -.-> DG
    RT -.-> M
```

## Core Modules

1. **Input Firewall (`security/normalizer.py`, `security/input_detector.py`):** 8,000-char bounds, NFKC normalization, invisible `Cf` char stripping, leetspeak + Base64 decoding, deduplicated rule scoring, and multi-turn history probing.
2. **ContextTrust (`security/context_scanner.py`):** Safely extracts text from TXT, PDF, Email, Web, and Tool outputs (max 2 MB / 20,000 chars), extracts exact suspicious passages with line numbers, locks `can_authorize_actions=False`, and emits handling guidance.
3. **ActionGuard (`security/action_guard.py`, `backend/tool_simulator.py`):** Deterministic policy engine outside the LLM checking inferred user intent vs. proposed tool action, untrusted-context locks, argument validation, and Human-in-the-Loop (`REQUIRE_APPROVAL`) workflows across simulated Email, File, and Database operations.
4. **DataGuard (`security/output_inspector.py`):** Detects synthetic canaries, API keys, structured JSON secrets, SSNs, emails, phones, Luhn credit cards, high-entropy tokens, system prompt leaks, and internal-to-external data-flow taint (`[TAINT:INTERNAL_HR]`, `[TAINT:PII_VAULT]`, etc.).
5. **MemoryGuard (`security/memory_guard.py`):** Persistent local memory store tracking source and trust levels, separating passive facts/preferences from executable directives, auto-quarantining poisoned memories, and filtering retrieval.
6. **Explainable Threat Intelligence (`security/threat_intel.py`, `security/policy_engine.py`):** Emits `IncidentReport` records with category, risk level, heuristic score (explicitly marked as non-ML-calibrated), evidence, suspicious text, source, triggered policy, action, reason, and remediation.
7. **Adaptive Red-Team Lab (`redteam/mutator.py`, `redteam/regression.py`, `redteam/evaluator.py`, `redteam/runner.py`):** Expands 60 base cases to 131 reproducible cases (Base64, zero-width Unicode, leetspeak, framing, doc-wrapping, agent tool manipulation, memory poisoning, and regression cases), comparing Unprotected Baseline vs. PromptShield X.
