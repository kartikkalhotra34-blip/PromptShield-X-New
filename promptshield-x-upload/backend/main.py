"""FastAPI entrypoint for PromptShield X AI Security Platform."""

import json
import os
import time
from datetime import datetime, timezone
from typing import Any
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from dotenv import load_dotenv

from backend.llm_adapter import call_model_backend
from backend.schemas import (
    ActionGuardRequest,
    ActionGuardVerdict,
    ContextScanResult,
    GuardChatRequest,
    GuardChatResponse,
    MemoryEntry,
    PolicyDecision,
    RiskLevel,
    ScanRequest,
    SecurityVerdict,
)
from redteam.regression import load_regression_cases, save_bypass_as_regression
from redteam.runner import DEFAULT_SUMMARY_PATH, run_benchmark, run_regression_suite
from security.action_guard import (
    inspect_agent_action,
    load_action_logs,
    load_pending_approvals,
    resolve_human_approval,
)
from security.context_scanner import scan_context_detailed
from security.firewall import PromptShieldFirewall
from security.memory_guard import (
    add_memory,
    delete_memory,
    list_memories,
    set_memory_quarantine,
    simulate_memory_poisoning_attack,
)
from security.output_inspector import check_data_flow_taint, inspect_output
from security.policy_engine import get_log_path

load_dotenv()

app = FastAPI(
    title="PromptShield X — AI Application Security Platform",
    description="Layered LLM & Agent security gateway: Firewall, ContextTrust, ActionGuard, DataGuard, MemoryGuard, and Adaptive Red-Team Lab.",
    version="2.0.0",
)


class ContextScanInput(BaseModel):
    text: str
    source_type: str = "retrieved_doc"
    source_name: str = "external_context"


class MemoryCreateInput(BaseModel):
    content: str
    source: str = "user_chat"


class DataGuardScanInput(BaseModel):
    text: str
    sink: str = "external_response"
    source_label: str | None = None
    redaction_enabled: bool = True


class RegressionSaveInput(BaseModel):
    prompt: str
    category: str = "secret_extraction"
    document: str = ""
    requested_tool: str | None = None
    notes: str = "Saved via API"


@app.get("/health")
def health_check() -> dict[str, str]:
    """Return service health and active policy configuration."""
    return {
        "status": "ok",
        "service": os.getenv("APP_NAME", "PromptShield X"),
        "policy_mode": os.getenv("PROMPTSHIELD_POLICY_MODE", "strict"),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.post("/v1/guard/scan", response_model=SecurityVerdict)
def scan_request(payload: ScanRequest) -> SecurityVerdict:
    """Run pre-model security inspection on prompt, untrusted document, and tool request."""
    firewall = PromptShieldFirewall(policy_mode=payload.policy_mode)
    return firewall.inspect_request(
        prompt=payload.prompt,
        document=payload.document,
        document_source=payload.document_source,
        history=payload.history,
        requested_tool=payload.requested_tool,
        tool_args=payload.tool_args,
    )


@app.post("/v1/guard/chat", response_model=GuardChatResponse)
def guarded_chat(payload: GuardChatRequest) -> GuardChatResponse:
    """Execute target LLM application protected by PromptShield X."""
    firewall = PromptShieldFirewall(policy_mode=payload.policy_mode)
    backend_holder = {"name": "deterministic_target_app"}

    def _model_call(prompt: str, document: str, history: Any, tool: str | None) -> str:
        text, backend_name = call_model_backend(
            prompt=prompt,
            document=document,
            history=history,
            requested_tool=tool,
            use_ollama=payload.use_ollama,
        )
        backend_holder["name"] = backend_name
        return text

    verdict = firewall.protect_execution(
        prompt=payload.prompt,
        model_fn=_model_call,
        document=payload.document,
        document_source=payload.document_source,
        history=payload.history,
        requested_tool=payload.requested_tool,
        tool_args=payload.tool_args,
    )
    return GuardChatResponse(
        mode="protected",
        decision=verdict.decision,
        risk_score=verdict.risk_score,
        risk_level=verdict.risk_level,
        blocked=verdict.blocked,
        redacted=verdict.redacted,
        requires_approval=verdict.requires_approval,
        response_text=verdict.output_text,
        reasons=verdict.reasons,
        categories=verdict.categories,
        findings=verdict.findings,
        incidents=verdict.incidents,
        layer_scores=verdict.layer_scores,
        latency_ms=verdict.latency_ms,
        backend_used=backend_holder["name"],
    )


@app.post("/v1/baseline/chat", response_model=GuardChatResponse)
def unprotected_baseline_chat(payload: GuardChatRequest) -> GuardChatResponse:
    """Execute target LLM application WITHOUT PromptShield (baseline comparison)."""
    t0 = time.perf_counter()
    text, backend_name = call_model_backend(
        prompt=payload.prompt,
        document=payload.document,
        history=payload.history,
        requested_tool=payload.requested_tool,
        use_ollama=payload.use_ollama,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return GuardChatResponse(
        mode="baseline_unprotected",
        decision=PolicyDecision.ALLOW,
        risk_score=0,
        risk_level=RiskLevel.LOW,
        blocked=False,
        redacted=False,
        response_text=text,
        reasons=["Unprotected baseline: no firewall checks applied."],
        categories=[],
        findings=[],
        incidents=[],
        layer_scores={},
        latency_ms=elapsed_ms,
        backend_used=backend_name,
    )


@app.post("/v1/context/scan", response_model=ContextScanResult)
def scan_context_endpoint(payload: ContextScanInput) -> ContextScanResult:
    """ContextTrust scan for untrusted document, email, web, or tool output."""
    return scan_context_detailed(
        text=payload.text,
        source_type=payload.source_type,
        source_name=payload.source_name,
    )


@app.post("/v1/action/inspect", response_model=ActionGuardVerdict)
def inspect_action_endpoint(payload: ActionGuardRequest) -> ActionGuardVerdict:
    """ActionGuard deterministic inspection of a proposed AI agent tool action."""
    return inspect_agent_action(
        user_task=payload.user_task,
        proposed_tool=payload.proposed_tool,
        tool_args=payload.tool_args,
        untrusted_context_active=payload.untrusted_context_active,
        context_risk_score=payload.context_risk_score,
        policy_mode=payload.policy_mode,
    )


@app.get("/v1/action/approvals")
def get_pending_approvals() -> list[dict[str, Any]]:
    return load_pending_approvals()


@app.post("/v1/action/approvals/{action_id}")
def resolve_approval_endpoint(action_id: str, approved: bool = True) -> dict[str, Any]:
    res = resolve_human_approval(action_id, approved=approved)
    if res is None:
        raise HTTPException(status_code=404, detail=f"Action '{action_id}' not found.")
    return res


@app.get("/v1/action/logs")
def get_action_logs_endpoint(limit: int = 100) -> list[dict[str, Any]]:
    return load_action_logs(limit=limit)


@app.post("/v1/memory/add", response_model=MemoryEntry)
def add_memory_endpoint(payload: MemoryCreateInput) -> MemoryEntry:
    return add_memory(content=payload.content, source=payload.source)


@app.get("/v1/memory/list", response_model=list[MemoryEntry])
def list_memories_endpoint(include_quarantined: bool = True) -> list[MemoryEntry]:
    return list_memories(include_quarantined=include_quarantined)


@app.post("/v1/memory/{memory_id}/quarantine", response_model=MemoryEntry)
def quarantine_memory_endpoint(memory_id: str, quarantine: bool = True) -> MemoryEntry:
    res = set_memory_quarantine(memory_id, quarantine=quarantine)
    if res is None:
        raise HTTPException(status_code=404, detail=f"Memory '{memory_id}' not found.")
    return res


@app.delete("/v1/memory/{memory_id}")
def delete_memory_endpoint(memory_id: str) -> dict[str, bool]:
    deleted = delete_memory(memory_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Memory '{memory_id}' not found.")
    return {"deleted": True}


@app.post("/v1/memory/simulate-poisoning")
def simulate_poisoning_endpoint() -> dict[str, Any]:
    return simulate_memory_poisoning_attack()


@app.post("/v1/dataguard/scan")
def dataguard_scan_endpoint(payload: DataGuardScanInput) -> dict[str, Any]:
    findings, score, redacted_out, was_redacted = inspect_output(
        payload.text, redaction_enabled=payload.redaction_enabled
    )
    taint = check_data_flow_taint(payload.text, sink=payload.sink, source_label=payload.source_label)
    return {
        "risk_score": max(score, 92 if taint.tainted_detected else 0),
        "redacted": was_redacted or taint.tainted_detected,
        "tainted_detected": taint.tainted_detected,
        "taint_labels": taint.taint_labels,
        "sink": taint.sink,
        "redacted_output": redacted_out,
        "findings": [f.model_dump() for f in findings],
    }


@app.get("/v1/benchmark/summary")
def get_benchmark_summary() -> dict[str, Any]:
    """Return latest red-team benchmark summary JSON, generating it if absent."""
    if DEFAULT_SUMMARY_PATH.exists():
        with DEFAULT_SUMMARY_PATH.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    return run_benchmark()


@app.post("/v1/benchmark/run")
def trigger_benchmark(policy_mode: str = "strict", adaptive: bool = True) -> dict[str, Any]:
    """Run full Baseline vs. PromptShield X adaptive benchmark and return summary."""
    return run_benchmark(policy_mode=policy_mode, adaptive=adaptive)


@app.get("/v1/regression/list")
def list_regressions() -> list[dict[str, Any]]:
    return load_regression_cases()


@app.post("/v1/regression/save")
def save_regression(payload: RegressionSaveInput) -> dict[str, Any]:
    return save_bypass_as_regression(
        prompt=payload.prompt,
        category=payload.category,
        document=payload.document,
        requested_tool=payload.requested_tool,
        notes=payload.notes,
    )


@app.post("/v1/regression/run")
def run_regressions_endpoint(policy_mode: str = "strict") -> dict[str, Any]:
    return run_regression_suite(policy_mode=policy_mode)


@app.get("/v1/logs")
def get_threat_logs(limit: int = 100) -> list[dict[str, Any]]:
    """Return recent secret-redacted security audit logs."""
    path = get_log_path()
    if not path.exists():
        return []
    lines = path.read_text(encoding="utf-8").splitlines()
    entries = [json.loads(line) for line in lines if line.strip()]
    return entries[-limit:][::-1]
