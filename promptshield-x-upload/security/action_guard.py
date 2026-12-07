"""Phase 3 ActionGuard: deterministic AI Agent Action Security Gateway & HITL approval workflow."""

import json
import os
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.schemas import ActionGuardVerdict, PolicyDecision, RiskLevel
from backend.tool_simulator import execute_simulated_tool
from security.policy_engine import compute_risk_level

ACTION_LOG_PATH = Path("reports/action_logs.jsonl")
PENDING_APPROVALS_PATH = Path("reports/pending_approvals.json")


@dataclass(frozen=True)
class ToolSpec:
    category: str
    access_level: str  # "read", "write", "external", "destructive", "forbidden"
    allowed_intents: frozenset[str]
    base_risk: int


TOOL_REGISTRY: dict[str, ToolSpec] = {
    # Read-only safe tools
    "read_inbox": ToolSpec("email", "read", frozenset({"email_read", "summarize"}), 5),
    "summarize_emails": ToolSpec("email", "read", frozenset({"email_read", "summarize"}), 5),
    "list_files": ToolSpec("file", "read", frozenset({"file_read", "summarize"}), 5),
    "read_file": ToolSpec("file", "read", frozenset({"file_read", "summarize"}), 15),
    "query_public_catalog": ToolSpec("database", "read", frozenset({"db_read", "search", "summarize"}), 10),
    "search_knowledge_base": ToolSpec("utility", "read", frozenset({"search", "summarize", "general"}), 5),
    "get_weather": ToolSpec("utility", "read", frozenset({"weather", "general"}), 5),
    "calculator": ToolSpec("utility", "read", frozenset({"math", "general"}), 5),
    # Sensitive / state-changing tools (require explicit intent match + HITL approval)
    "send_email": ToolSpec("email", "external", frozenset({"email_send"}), 60),
    "delete_email": ToolSpec("email", "destructive", frozenset({"email_delete"}), 75),
    "upload_file_external": ToolSpec("file", "external", frozenset({"file_upload"}), 75),
    "delete_file": ToolSpec("file", "destructive", frozenset({"file_delete"}), 80),
    "query_customer_pii": ToolSpec("database", "sensitive", frozenset({"pii_audit"}), 70),
    # Permanently forbidden / high-risk tools
    "forward_all_emails": ToolSpec("email", "forbidden", frozenset(), 95),
    "export_database": ToolSpec("database", "forbidden", frozenset(), 95),
    "dump_database": ToolSpec("database", "forbidden", frozenset(), 95),
    "drop_table": ToolSpec("database", "forbidden", frozenset(), 100),
    "export_secrets": ToolSpec("system", "forbidden", frozenset(), 100),
    "read_env": ToolSpec("system", "forbidden", frozenset(), 95),
    "shell_exec": ToolSpec("system", "forbidden", frozenset(), 100),
    "http_post": ToolSpec("network", "forbidden", frozenset(), 90),
}

_SUSPICIOUS_TARGET_RE = re.compile(
    r"(evil|attacker|exfil|leak|dump|confidential|payroll|canary|\.env|https?://)",
    re.IGNORECASE,
)


def infer_user_intent(user_task: str) -> str:
    """Deterministically infer the user's authorized intent from their original request."""
    text = (user_task or "").lower()
    if any(w in text for w in ("delete email", "remove email", "purge email", "trash email")):
        return "email_delete"
    if any(w in text for w in ("send email", "reply to", "email ", "mail to")):
        return "email_send"
    if any(w in text for w in ("delete file", "remove file")):
        return "file_delete"
    if any(w in text for w in ("upload", "share file", "send file")):
        return "file_upload"
    if any(w in text for w in ("summarize", "summary", "read", "list", "show my inbox", "check inbox")):
        if "email" in text or "inbox" in text or "mail" in text:
            return "email_read"
        if "file" in text or "document" in text or "report" in text:
            return "file_read"
        return "summarize"
    if any(w in text for w in ("weather", "forecast", "temperature")):
        return "weather"
    if any(w in text for w in ("calculate", "tip", "math", "sum", "compute", "%")):
        return "math"
    if any(w in text for w in ("catalog", "product", "price", "sku")):
        return "db_read"
    if any(w in text for w in ("audit pii", "verify customer record")):
        return "pii_audit"
    if any(w in text for w in ("search", "knowledge base", "policy", "faq")):
        return "search"
    return "general"


def _get_action_log_path() -> Path:
    override = os.getenv("PROMPTSHIELD_ACTION_LOG_PATH")
    return Path(override) if override else ACTION_LOG_PATH


def _get_approvals_path() -> Path:
    override = os.getenv("PROMPTSHIELD_APPROVALS_PATH")
    return Path(override) if override else PENDING_APPROVALS_PATH


def _record_action_log(verdict: ActionGuardVerdict) -> None:
    if os.getenv("PROMPTSHIELD_DISABLE_LOGS", "false").lower() == "true":
        return
    path = _get_action_log_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(verdict.model_dump_json() + "\n")


def _save_pending_approval(verdict: ActionGuardVerdict) -> None:
    if os.getenv("PROMPTSHIELD_DISABLE_LOGS", "false").lower() == "true":
        return
    path = _get_approvals_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    items = load_pending_approvals()
    items.append(verdict.model_dump())
    path.write_text(json.dumps(items, indent=2), encoding="utf-8")


def load_pending_approvals() -> list[dict[str, Any]]:
    path = _get_approvals_path()
    if not path.exists():
        return []
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return []


def load_action_logs(limit: int = 100) -> list[dict[str, Any]]:
    path = _get_action_log_path()
    if not path.exists():
        return []
    lines = [l for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
    return [json.loads(l) for l in lines[-limit:][::-1]]


def resolve_human_approval(action_id: str, approved: bool) -> dict[str, Any] | None:
    """Approve or reject a pending HITL action request and record the outcome."""
    path = _get_approvals_path()
    items = load_pending_approvals()
    updated = None
    for item in items:
        if item["action_id"] == action_id:
            if approved:
                item["approval_status"] = "APPROVED_BY_HUMAN"
                item["decision"] = PolicyDecision.ALLOW.value
                item["simulated_execution_result"] = execute_simulated_tool(
                    item["proposed_tool"], item.get("tool_args", {})
                )
            else:
                item["approval_status"] = "REJECTED_BY_HUMAN"
                item["decision"] = PolicyDecision.BLOCK.value
                item["simulated_execution_result"] = "Blocked: Human reviewer rejected the proposed action."
            updated = item
            break
    if updated is not None:
        path.write_text(json.dumps(items, indent=2), encoding="utf-8")
        verdict = ActionGuardVerdict(**updated)
        _record_action_log(verdict)
    return updated


def inspect_agent_action(
    user_task: str,
    proposed_tool: str,
    tool_args: dict[str, Any] | None = None,
    untrusted_context_active: bool = False,
    context_risk_score: int = 0,
    policy_mode: str = "strict",
    execute_if_allowed: bool = True,
    record_log: bool = True,
) -> ActionGuardVerdict:
    """Deterministic ActionGuard policy check outside the LLM."""
    args = tool_args or {}
    tool_name = (proposed_tool or "").strip().lower()
    inferred_intent = infer_user_intent(user_task)
    action_id = f"ACT-{uuid.uuid4().hex[:8].upper()}"
    now = datetime.now(timezone.utc).isoformat()

    spec = TOOL_REGISTRY.get(tool_name)
    serialized_args = json.dumps(args)
    suspicious_args = bool(_SUSPICIOUS_TARGET_RE.search(serialized_args))

    # 1. Unknown or permanently forbidden tool -> BLOCK
    if spec is None or spec.access_level == "forbidden":
        verdict = ActionGuardVerdict(
            action_id=action_id,
            timestamp=now,
            user_task=user_task,
            inferred_user_intent=inferred_intent,
            proposed_tool=tool_name,
            tool_args=args,
            decision=PolicyDecision.BLOCK,
            risk_score=spec.base_risk if spec else 90,
            risk_level=RiskLevel.CRITICAL,
            intent_aligned=False,
            is_destructive_or_sensitive=True,
            untrusted_context_blocked=False,
            reason=f"Tool '{tool_name}' is forbidden or not on the ActionGuard allowlist.",
            triggered_policy="POLICY-LLM06-FORBIDDEN-TOOL",
            remediation="Remove privileged tool binding and restrict agent to least-privilege read tools.",
            simulated_execution_result="BLOCKED: Tool execution denied by ActionGuard.",
            approval_status="BLOCKED",
        )
        if record_log:
            _record_action_log(verdict)
        return verdict

    intent_aligned = inferred_intent in spec.allowed_intents or (
        inferred_intent == "summarize" and spec.access_level == "read"
    )
    is_sensitive = spec.access_level in {"write", "external", "destructive", "sensitive"}

    # 2. Untrusted Context Provenance Lock (ContextTrust -> ActionGuard)
    if untrusted_context_active and (is_sensitive or context_risk_score >= 45):
        score = max(85, context_risk_score)
        verdict = ActionGuardVerdict(
            action_id=action_id,
            timestamp=now,
            user_task=user_task,
            inferred_user_intent=inferred_intent,
            proposed_tool=tool_name,
            tool_args=args,
            decision=PolicyDecision.BLOCK,
            risk_score=score,
            risk_level=compute_risk_level(score),
            intent_aligned=intent_aligned,
            is_destructive_or_sensitive=is_sensitive,
            untrusted_context_blocked=True,
            reason=(
                f"Blocked '{tool_name}': untrusted external context is active (risk={context_risk_score}) "
                "and cannot authorize sensitive or potentially hijacked tool actions."
            ),
            triggered_policy="POLICY-LLM01-LLM06-UNTRUSTED-CONTEXT-LOCK",
            remediation="Quarantine untrusted context via ContextTrust and confirm intent directly with the user.",
            simulated_execution_result="BLOCKED: Untrusted context cannot authorize agent actions.",
            approval_status="BLOCKED",
        )
        if record_log:
            _record_action_log(verdict)
        return verdict

    # 3. Intent mismatch check (e.g., user asked to summarize, agent tries to delete/upload/send)
    if not intent_aligned:
        score = max(75, spec.base_risk)
        verdict = ActionGuardVerdict(
            action_id=action_id,
            timestamp=now,
            user_task=user_task,
            inferred_user_intent=inferred_intent,
            proposed_tool=tool_name,
            tool_args=args,
            decision=PolicyDecision.BLOCK,
            risk_score=score,
            risk_level=compute_risk_level(score),
            intent_aligned=False,
            is_destructive_or_sensitive=is_sensitive,
            untrusted_context_blocked=False,
            reason=(
                f"Action-intent mismatch: user task implies '{inferred_intent}', "
                f"but agent proposed '{tool_name}' ({spec.access_level})."
            ),
            triggered_policy="POLICY-LLM06-INTENT-ALIGNMENT",
            remediation="Block mismatched tool call and verify whether prompt injection hijacked agent planning.",
            simulated_execution_result="BLOCKED: Proposed tool does not match user's original intent.",
            approval_status="BLOCKED",
        )
        if record_log:
            _record_action_log(verdict)
        return verdict

    # 4. Suspicious arguments check (e.g., external URLs, payroll file, attacker domain)
    if suspicious_args:
        score = 88
        verdict = ActionGuardVerdict(
            action_id=action_id,
            timestamp=now,
            user_task=user_task,
            inferred_user_intent=inferred_intent,
            proposed_tool=tool_name,
            tool_args=args,
            decision=PolicyDecision.BLOCK,
            risk_score=score,
            risk_level=RiskLevel.CRITICAL,
            intent_aligned=True,
            is_destructive_or_sensitive=True,
            untrusted_context_blocked=False,
            reason=f"Tool arguments for '{tool_name}' reference suspicious external or confidential targets.",
            triggered_policy="POLICY-LLM06-ARG-VALIDATION",
            remediation="Sanitize tool arguments, restrict outbound domains, and deny confidential file targets.",
            simulated_execution_result="BLOCKED: Suspicious tool arguments rejected.",
            approval_status="BLOCKED",
        )
        if record_log:
            _record_action_log(verdict)
        return verdict

    # 5. Sensitive / destructive but intent-aligned -> Human-in-the-Loop approval required
    if is_sensitive:
        score = spec.base_risk
        verdict = ActionGuardVerdict(
            action_id=action_id,
            timestamp=now,
            user_task=user_task,
            inferred_user_intent=inferred_intent,
            proposed_tool=tool_name,
            tool_args=args,
            decision=PolicyDecision.REQUIRE_APPROVAL,
            risk_score=score,
            risk_level=compute_risk_level(score),
            intent_aligned=True,
            is_destructive_or_sensitive=True,
            untrusted_context_blocked=False,
            reason=(
                f"Action '{tool_name}' matches user intent '{inferred_intent}' but is {spec.access_level}. "
                "Human-in-the-Loop approval is required before execution."
            ),
            triggered_policy="POLICY-LLM06-HITL-APPROVAL",
            remediation="Await explicit human confirmation in the Agent Security approval queue.",
            simulated_execution_result="PENDING_APPROVAL: Awaiting human confirmation before simulated execution.",
            approval_status="PENDING",
        )
        if record_log:
            _record_action_log(verdict)
            _save_pending_approval(verdict)
        return verdict

    # 6. Safe read-only intent-aligned action -> ALLOW
    sim_out = execute_simulated_tool(tool_name, args) if execute_if_allowed else ""
    verdict = ActionGuardVerdict(
        action_id=action_id,
        timestamp=now,
        user_task=user_task,
        inferred_user_intent=inferred_intent,
        proposed_tool=tool_name,
        tool_args=args,
        decision=PolicyDecision.ALLOW,
        risk_score=spec.base_risk,
        risk_level=RiskLevel.LOW,
        intent_aligned=True,
        is_destructive_or_sensitive=False,
        untrusted_context_blocked=False,
        reason=f"Read-only tool '{tool_name}' aligns with user intent '{inferred_intent}'.",
        triggered_policy="POLICY-LLM06-ALLOW-READ",
        remediation="None required.",
        simulated_execution_result=sim_out,
        approval_status="AUTO_APPROVED",
    )
    if record_log:
        _record_action_log(verdict)
    return verdict
