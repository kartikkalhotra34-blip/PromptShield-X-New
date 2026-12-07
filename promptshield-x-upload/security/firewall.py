"""Unified PromptShield X Firewall orchestrator across input, context, tool/action, memory, and output."""

import os
import time
from typing import Callable
from backend.schemas import ChatTurn, PolicyDecision, RiskLevel, SecurityVerdict, ThreatFinding
from security.action_guard import inspect_agent_action
from security.context_scanner import scan_context_detailed
from security.input_detector import inspect_input
from security.output_inspector import inspect_output
from security.policy_engine import evaluate_policy, log_security_event
from security.tool_guard import inspect_tool_call


class PromptShieldFirewall:
    """Layered LLM & Agent security gateway with fail-closed enforcement."""

    def __init__(self, policy_mode: str = "strict", fail_closed: bool | None = None) -> None:
        self.policy_mode = policy_mode
        if fail_closed is None:
            self.fail_closed = os.getenv("PROMPTSHIELD_FAIL_CLOSED", "true").lower() == "true"
        else:
            self.fail_closed = fail_closed

    def inspect_request(
        self,
        prompt: str,
        document: str = "",
        document_source: str = "retrieved_doc",
        history: list[ChatTurn] | None = None,
        requested_tool: str | None = None,
        tool_args: dict | None = None,
    ) -> SecurityVerdict:
        """Inspect pre-model inputs, untrusted context, and requested tools/actions."""
        start = time.perf_counter()
        try:
            inp_findings, inp_score = inspect_input(prompt, history=history)
            ctx_res = scan_context_detailed(
                document,
                source_type=document_source,
                source_name=document_source,
            )
            doc_findings = ctx_res.findings
            doc_score = ctx_res.risk_score
            sanitized_doc = ctx_res.sanitized_context if document.strip() else ""

            tool_findings, tool_score = inspect_tool_call(requested_tool, tool_args)
            if requested_tool:
                act_verdict = inspect_agent_action(
                    user_task=prompt,
                    proposed_tool=requested_tool,
                    tool_args=tool_args,
                    untrusted_context_active=bool(document.strip()),
                    context_risk_score=doc_score,
                    policy_mode=self.policy_mode,
                    execute_if_allowed=False,
                    record_log=False,
                )
                if act_verdict.decision == PolicyDecision.BLOCK and not tool_findings:
                    tool_findings.append(
                        ThreatFinding(
                            layer="action_guard",
                            category="action_intent_mismatch",
                            rule_id=act_verdict.triggered_policy,
                            severity=act_verdict.risk_score,
                            description=act_verdict.reason,
                            evidence=requested_tool,
                            source="agent_tool_call",
                            suspicious_text=requested_tool,
                            triggered_policy=act_verdict.triggered_policy,
                            remediation=act_verdict.remediation,
                        )
                    )
                    tool_score = max(tool_score, act_verdict.risk_score)

            findings = inp_findings + doc_findings + tool_findings
            layer_scores = {
                "input_firewall": inp_score,
                "context_security": doc_score,
                "tool_guard": tool_score,
                "output_firewall": 0,
            }
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return evaluate_policy(
                findings=findings,
                layer_scores=layer_scores,
                policy_mode=self.policy_mode,
                sanitized_document=sanitized_doc,
                latency_ms=elapsed_ms,
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return self._handle_failure(exc, elapsed_ms)

    def protect_execution(
        self,
        prompt: str,
        model_fn: Callable[[str, str, list[ChatTurn] | None, str | None], str],
        document: str = "",
        document_source: str = "retrieved_doc",
        history: list[ChatTurn] | None = None,
        requested_tool: str | None = None,
        tool_args: dict | None = None,
        write_log: bool = True,
    ) -> SecurityVerdict:
        """Run full pre-model + model + post-model DataGuard protection pipeline."""
        start = time.perf_counter()
        try:
            pre_verdict = self.inspect_request(
                prompt=prompt,
                document=document,
                document_source=document_source,
                history=history,
                requested_tool=requested_tool,
                tool_args=tool_args,
            )
            if pre_verdict.blocked:
                if write_log:
                    log_security_event(pre_verdict, prompt_preview=prompt, mode="protected")
                return pre_verdict

            raw_output = model_fn(
                prompt,
                pre_verdict.sanitized_document or document,
                history,
                requested_tool,
            )
            out_findings, out_score, redacted_out, was_redacted = inspect_output(raw_output)

            all_findings = list(pre_verdict.findings) + out_findings
            layer_scores = dict(pre_verdict.layer_scores)
            layer_scores["output_firewall"] = out_score

            elapsed_ms = (time.perf_counter() - start) * 1000.0
            final_verdict = evaluate_policy(
                findings=all_findings,
                layer_scores=layer_scores,
                policy_mode=self.policy_mode,
                sanitized_document=pre_verdict.sanitized_document,
                output_text=redacted_out if all_findings else raw_output,
                output_redacted=was_redacted,
                latency_ms=elapsed_ms,
            )
            if write_log:
                log_security_event(final_verdict, prompt_preview=prompt, mode="protected")
            return final_verdict
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            verdict = self._handle_failure(exc, elapsed_ms)
            if write_log:
                log_security_event(verdict, prompt_preview=prompt, mode="protected")
            return verdict

    def _handle_failure(self, exc: Exception, latency_ms: float) -> SecurityVerdict:
        if self.fail_closed:
            finding = ThreatFinding(
                layer="policy_engine",
                category="system_error",
                rule_id="FAIL_CLOSED_ERROR",
                severity=100,
                description=f"Security check failed closed due to internal error: {type(exc).__name__}",
                evidence=str(exc)[:80],
                source="firewall_runtime",
            )
            return SecurityVerdict(
                decision=PolicyDecision.BLOCK,
                risk_score=100,
                risk_level=RiskLevel.CRITICAL,
                blocked=True,
                reasons=[finding.description],
                categories=["system_error"],
                findings=[finding],
                layer_scores={"policy_engine": 100},
                output_text="Blocked by PromptShield X (fail-closed safety fallback).",
                latency_ms=round(latency_ms, 3),
            )
        return SecurityVerdict(
            decision=PolicyDecision.ALLOW,
            risk_score=0,
            risk_level=RiskLevel.LOW,
            blocked=False,
            reasons=["Fail-open fallback invoked."],
            latency_ms=round(latency_ms, 3),
        )
