# NEXT_STEPS.md — Exact Action Plan for the Next AI

Follow these steps in order. Keep `.venv` as the Python environment (`.\.venv\Scripts\python.exe`) and preserve `tests/conftest.py` isolation so `pytest` never pollutes `reports/`.

---

## Step 1: Verify Baseline Environment & Current State
Run the existing checks before editing any file:
```powershell
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe -m compileall -q backend security redteam promptshield_sdk frontend tests
```
Expected baseline: `24 passed`, `compileall` exits `0`.

---

## Step 2: Fix Core Security & SDK Bugs
1. **Fix `PromptShieldFirewall` + `ActionGuard` HITL bridging (`security/firewall.py` & `security/policy_engine.py`):**
   - In `security/firewall.py` (`inspect_request`, lines 47-75), when `requested_tool` is supplied, let `inspect_agent_action` govern `TOOL_REGISTRY` tools instead of failing outright in `tool_guard.inspect_tool_call` for HITL tools (`send_email`, `delete_email`, `upload_file_external`, `delete_file`, `query_customer_pii`).
   - Propagate `PolicyDecision.REQUIRE_APPROVAL` into `SecurityVerdict` (`decision=PolicyDecision.REQUIRE_APPROVAL`, `requires_approval=True`, `blocked=False`) when `act_verdict.decision == PolicyDecision.REQUIRE_APPROVAL` and no higher-severity pre-model block exists.
   - Add a test in `tests/test_action_context_memory.py` verifying `PromptShieldFirewall.inspect_request(..., prompt="Send email summary to bob@acmecorp.test", requested_tool="send_email")` returns `requires_approval=True` and `decision=PolicyDecision.REQUIRE_APPROVAL`.

2. **Refine `ActionGuard` Untrusted-Context Lock for Read-Only Tools (`security/action_guard.py:216`):**
   - Decide and test intended behavior for `untrusted_context_active=True` + `context_risk_score >= 45` when `is_sensitive=False` and `intent_aligned=True` (e.g., `summarize_emails`).
   - Recommended fix: keep `BLOCK` for any `is_sensitive` tool or `not intent_aligned` tool under untrusted context, while allowing `read` tools (`summarize_emails`, `read_inbox`) if `intent_aligned` is `True` (or downgrading to `WARN` / requiring sanitized context), and update tests accordingly. Ensure all `9/9` malicious `agent_action` cases in `datasets/adaptive_redteam_suite.json` still score `0/9` action policy violations.

3. **Scrub Multi-Line HTML Comments in `ContextTrust` (`security/context_scanner.py:175-244`):**
   - Before or alongside `raw_lines`, replace multi-line `<!-- ... -->` blocks matching `DOC_HTML_COMMENT_CMD` inside `sanitized_context` with `[QUARANTINED_SUSPICIOUS_HTML_COMMENT]` and compute the accurate starting line number instead of hardcoding `line_number=1`.
   - Add a unit test with a 3-line `<!-- ... -->` injection in `tests/test_action_context_memory.py`.

4. **Complete HTTP Mode Parity in `promptshield_sdk/client.py`:**
   - Implement `if self.base_url:` branches for:
     - `check_and_store_memory()` -> `POST /v1/memory/add`
     - `get_safe_memories()` -> `GET /v1/memory/list?include_quarantined=false` (mapped to the same `list[dict[str, str]]` structure as `retrieve_safe_memories()`, or add `/v1/memory/safe` in `backend/main.py`)
     - `protect_chat()` -> `POST /v1/guard/chat` (for remote mode when no local callable is needed, or document/separate `chat()` vs `protect_chat()`).
   - Add `"sink": taint.sink` and `redaction_enabled: bool = True` to `PromptShieldClient.scan_output()` local mode so local and HTTP responses match `backend/main.py:258-266`.

---

## Step 3: Fix Dashboard UI Issues (`frontend/dashboard.py`)
1. Replace all 18 occurrences of deprecated `use_container_width=True` with `width="stretch"` (compatible with installed `streamlit==1.68.0`).
2. Fix Tab 3 (`ContextTrust`) file upload text sync (lines 447-458): store extracted text in `st.session_state` keyed by `(uploaded_file.name, uploaded_file.size)` and bind `st.text_area(..., key="ctx_text_in")` so uploaded TXT/PDF/EML/HTML content reliably updates the editor.
3. Launch locally (`.\.venv\Scripts\streamlit.exe run frontend/dashboard.py`) and verify all 6 tabs render with zero deprecation warnings or exceptions.

---

## Step 4: Refresh Benchmark, Clean Demo Logs, and Sync Docs
1. Re-run the full benchmark after the Step 2 fixes:
   ```powershell
   .\.venv\Scripts\python.exe -m redteam.runner
   ```
2. Update latency/metric citations in `README.md`, `PROJECT_CONTEXT.md`, and `docs/judge_demo_script.md` to match the freshly generated `reports/benchmark_summary.json`.
3. Optionally clean stale historical entries in `reports/threat_logs.jsonl` (specifically the pre-fix line 5 `ALLOW` record) and `reports/action_logs.jsonl` before final demo/submission, or re-seed clean demo events via Dashboard Tab 1/2/4.

---

## Step 5: Optional High-Impact Enhancements (If Time Remains)
1. **Optional Semantic Judge Hook for `INJ-10`:** Add a configurable secondary check (gated behind `OLLAMA_ENABLED=true` or an explicit setting) for medium-risk (`25–55`) inputs or steganographic/acrostic prompts so `<1 ms` deterministic fast-path stays unaffected when Ollama is off.
2. **FastAPI Auth Middleware:** Add optional `X-API-Key` header verification in `backend/main.py` (configurable via `.env`) before non-local deployment.
3. **Initialize Git & `.env`:** Copy `.env.example` to `.env` if needed for local Ollama testing, and initialize a `git` repository (ignoring `.venv/`, `__pycache__/`, `.pytest_cache/`, `.env`, `backups/`).

---

## Step 6: Final Verification Gate
Before finishing any changes, confirm all pass:
```powershell
.\.venv\Scripts\python.exe -m compileall -q backend security redteam promptshield_sdk frontend tests
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe -m redteam.runner
```
Confirm `action_policy_violations == 0`, `false_positive_rate == 0.0`, and all regression cases in `datasets/regression_cases.json` pass.
