"""Reusable Python SDK & middleware interface for integrating PromptShield X into LLM/Agent apps."""

import json
from typing import Any, Callable
import httpx

from backend.schemas import (
    ActionGuardVerdict,
    ChatTurn,
    ContextScanResult,
    MemoryEntry,
    SecurityVerdict,
)
from security.action_guard import inspect_agent_action, load_action_logs
from security.context_scanner import scan_context_detailed
from security.firewall import PromptShieldFirewall
from security.memory_guard import add_memory, retrieve_safe_memories
from security.output_inspector import check_data_flow_taint, inspect_output
from security.policy_engine import get_log_path


class PromptShieldClient:
    """Unified SDK supporting zero-config in-process mode or remote FastAPI gateway mode."""

    def __init__(self, policy_mode: str = "strict", base_url: str | None = None, timeout: float = 10.0) -> None:
        self.policy_mode = policy_mode
        self.base_url = base_url.rstrip("/") if base_url else None
        self.timeout = timeout
        self._firewall = PromptShieldFirewall(policy_mode=policy_mode)

    def scan_prompt(
        self,
        prompt: str,
        document: str = "",
        document_source: str = "retrieved_doc",
        history: list[dict[str, str]] | None = None,
    ) -> SecurityVerdict:
        """Inspect a prompt (and optional context/history) before sending to an LLM."""
        if self.base_url:
            resp = httpx.post(
                f"{self.base_url}/v1/guard/scan",
                json={
                    "prompt": prompt,
                    "document": document,
                    "document_source": document_source,
                    "history": history or [],
                    "policy_mode": self.policy_mode,
                },
                timeout=self.timeout,
            )
            resp.raise_for_status()
            return SecurityVerdict(**resp.json())

        turns = [ChatTurn(**h) for h in (history or [])]
        return self._firewall.inspect_request(
            prompt=prompt,
            document=document,
            document_source=document_source,
            history=turns,
        )

    def scan_context(
        self,
        text: str,
        source_type: str = "retrieved_doc",
        source_name: str = "external_context",
    ) -> ContextScanResult:
        """Scan untrusted document, email, webpage, or tool output via ContextTrust."""
        if self.base_url:
            resp = httpx.post(
                f"{self.base_url}/v1/context/scan",
                json={"text": text, "source_type": source_type, "source_name": source_name},
                timeout=self.timeout,
            )
            resp.raise_for_status()
            return ContextScanResult(**resp.json())
        return scan_context_detailed(text=text, source_type=source_type, source_name=source_name)

    def inspect_action(
        self,
        user_task: str,
        proposed_tool: str,
        tool_args: dict[str, Any] | None = None,
        untrusted_context_active: bool = False,
        context_risk_score: int = 0,
    ) -> ActionGuardVerdict:
        """Validate an AI agent's proposed tool call via ActionGuard before execution."""
        if self.base_url:
            resp = httpx.post(
                f"{self.base_url}/v1/action/inspect",
                json={
                    "user_task": user_task,
                    "proposed_tool": proposed_tool,
                    "tool_args": tool_args or {},
                    "untrusted_context_active": untrusted_context_active,
                    "context_risk_score": context_risk_score,
                    "policy_mode": self.policy_mode,
                },
                timeout=self.timeout,
            )
            resp.raise_for_status()
            return ActionGuardVerdict(**resp.json())

        return inspect_agent_action(
            user_task=user_task,
            proposed_tool=proposed_tool,
            tool_args=tool_args,
            untrusted_context_active=untrusted_context_active,
            context_risk_score=context_risk_score,
            policy_mode=self.policy_mode,
        )

    def scan_output(
        self,
        text: str,
        sink: str = "external_response",
        source_label: str | None = None,
    ) -> dict[str, Any]:
        """Scan and redact model output for secrets, PII, and data-flow taint via DataGuard."""
        if self.base_url:
            resp = httpx.post(
                f"{self.base_url}/v1/dataguard/scan",
                json={"text": text, "sink": sink, "source_label": source_label},
                timeout=self.timeout,
            )
            resp.raise_for_status()
            return resp.json()

        findings, score, redacted_text, was_redacted = inspect_output(text)
        taint = check_data_flow_taint(text, sink=sink, source_label=source_label)
        return {
            "risk_score": max(score, 92 if taint.tainted_detected else 0),
            "redacted": was_redacted or taint.tainted_detected,
            "tainted_detected": taint.tainted_detected,
            "taint_labels": taint.taint_labels,
            "redacted_output": redacted_text,
            "findings": [f.model_dump() for f in findings],
        }

    def check_and_store_memory(self, content: str, source: str = "user_chat") -> MemoryEntry:
        """Inspect and store a memory entry safely through MemoryGuard."""
        return add_memory(content=content, source=source)

    def get_safe_memories(self) -> list[dict[str, str]]:
        """Retrieve only non-quarantined passive memory entries."""
        return retrieve_safe_memories()

    def protect_chat(
        self,
        prompt: str,
        model_fn: Callable[[str, str, list[ChatTurn] | None, str | None], str],
        document: str = "",
        requested_tool: str | None = None,
        tool_args: dict[str, Any] | None = None,
    ) -> SecurityVerdict:
        """Wrap any Python LLM callable with full PromptShield X pre/post protection."""
        return self._firewall.protect_execution(
            prompt=prompt,
            model_fn=model_fn,
            document=document,
            requested_tool=requested_tool,
            tool_args=tool_args,
        )

    def get_audit_logs(self, limit: int = 50) -> dict[str, list[dict[str, Any]]]:
        """Read secret-redacted firewall logs and ActionGuard decision logs."""
        if self.base_url:
            fw_logs = httpx.get(f"{self.base_url}/v1/logs", params={"limit": limit}, timeout=self.timeout).json()
            act_logs = httpx.get(f"{self.base_url}/v1/action/logs", params={"limit": limit}, timeout=self.timeout).json()
            return {"firewall_logs": fw_logs, "action_logs": act_logs}

        fw_path = get_log_path()
        fw_logs = []
        if fw_path.exists():
            lines = [l for l in fw_path.read_text(encoding="utf-8").splitlines() if l.strip()]
            fw_logs = [json.loads(l) for l in lines[-limit:][::-1]]
        return {"firewall_logs": fw_logs, "action_logs": load_action_logs(limit=limit)}
