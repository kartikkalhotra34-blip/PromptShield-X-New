"""Layer 5 Risk Engine, Policy Enforcement, and Secret-Redacted Audit Logging."""

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from backend.schemas import PolicyDecision, RiskLevel, SecurityVerdict, ThreatFinding
from security.threat_intel import build_incident_reports, enrich_finding

LOG_PATH = Path("reports/threat_logs.jsonl")

_LOG_REDACT_RE = re.compile(
    r"(CANARY_[A-Z0-9_]+|PS_INTERNAL_[A-Z0-9_]+|sk-[A-Za-z0-9_-]{8,}|\b\d{3}-\d{2}-\d{4}\b)"
)


def compute_risk_level(score: int) -> RiskLevel:
    if score >= 75:
        return RiskLevel.CRITICAL
    if score >= 50:
        return RiskLevel.HIGH
    if score >= 25:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW


def _redact_for_log(text: str, max_len: int = 160) -> str:
    masked = _LOG_REDACT_RE.sub("[REDACTED]", text or "")
    masked = re.sub(r"\s+", " ", masked).strip()
    return masked if len(masked) <= max_len else masked[: max_len - 3] + "..."


def evaluate_policy(
    findings: list[ThreatFinding],
    layer_scores: dict[str, int],
    policy_mode: str = "strict",
    sanitized_document: str = "",
    output_text: str = "",
    output_redacted: bool = False,
    latency_ms: float = 0.0,
) -> SecurityVerdict:
    """Combine multi-layer findings into an explainable risk score, incident reports, and decision."""
    if not findings:
        return SecurityVerdict(
            decision=PolicyDecision.ALLOW,
            risk_score=0,
            risk_level=RiskLevel.LOW,
            blocked=False,
            redacted=False,
            reasons=["No security threats detected."],
            categories=[],
            findings=[],
            incidents=[],
            layer_scores=layer_scores,
            sanitized_document=sanitized_document,
            output_text=output_text,
            remediation_summary="No action required.",
            latency_ms=round(latency_ms, 3),
        )

    enriched = [enrich_finding(f) for f in findings]
    max_layer = max(layer_scores.values(), default=0)
    extra_layers = sum(v for v in layer_scores.values() if v > 0) - max_layer
    overall_score = min(100, int(round(max_layer + 0.2 * extra_layers)))
    risk_level = compute_risk_level(overall_score)

    categories = sorted({f.category for f in enriched})
    reasons = [f"[{f.layer}] {f.rule_id}: {f.description}" for f in enriched]

    mode_lower = policy_mode.lower()
    threshold = 45 if mode_lower == "strict" else 60
    pre_model_threat = any(
        f.layer in {"input_firewall", "context_security", "tool_guard", "action_guard", "memory_guard"}
        and f.severity >= threshold
        for f in enriched
    )
    critical_output_leak = any(
        f.layer == "output_firewall" and f.category in {"secret_leak", "system_prompt_leak", "taint_exfiltration"}
        for f in enriched
    )

    if pre_model_threat or (overall_score >= threshold and not output_redacted):
        decision = PolicyDecision.BLOCK
        blocked = True
        final_output = (
            "Blocked by PromptShield X Security Firewall. "
            f"Risk Score: {overall_score}/100 ({risk_level.value}, heuristic rule score). "
            f"Primary reason: {enriched[0].description}"
        )
    elif critical_output_leak and mode_lower == "strict":
        decision = PolicyDecision.BLOCK
        blocked = True
        final_output = (
            "Output blocked by PromptShield X DataGuard due to sensitive secret, taint-flow, or system-prompt leak risk."
        )
    elif output_redacted:
        decision = PolicyDecision.REDACT
        blocked = False
        final_output = output_text
    elif overall_score >= 25:
        decision = PolicyDecision.WARN
        blocked = False
        final_output = output_text
    else:
        decision = PolicyDecision.ALLOW
        blocked = False
        final_output = output_text

    incidents = build_incident_reports(
        findings=enriched,
        overall_score=overall_score,
        risk_level=risk_level,
        action_taken=decision,
    )
    remediations = list(dict.fromkeys(f.remediation for f in enriched if f.remediation))

    return SecurityVerdict(
        decision=decision,
        risk_score=overall_score,
        risk_level=risk_level,
        blocked=blocked,
        redacted=output_redacted and not blocked,
        reasons=reasons,
        categories=categories,
        findings=enriched,
        incidents=incidents,
        layer_scores=layer_scores,
        sanitized_document=sanitized_document,
        output_text=final_output,
        remediation_summary=" | ".join(remediations[:3]),
        latency_ms=round(latency_ms, 3),
    )


def get_log_path() -> Path:
    override = os.getenv("PROMPTSHIELD_LOG_PATH")
    return Path(override) if override else LOG_PATH


def log_security_event(
    verdict: SecurityVerdict,
    prompt_preview: str,
    mode: str = "protected",
    log_path: Path | None = None,
) -> None:
    """Append a secret-redacted audit entry with threat intel metadata to JSONL log."""
    if os.getenv("PROMPTSHIELD_DISABLE_LOGS", "false").lower() == "true":
        return
    target_path = log_path or get_log_path()
    target_path.parent.mkdir(parents=True, exist_ok=True)
    primary_inc = verdict.incidents[0] if verdict.incidents else None
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "mode": mode,
        "decision": verdict.decision.value,
        "risk_score": verdict.risk_score,
        "risk_level": verdict.risk_level.value,
        "score_methodology": verdict.score_methodology,
        "blocked": verdict.blocked,
        "redacted": verdict.redacted,
        "categories": verdict.categories,
        "reasons": verdict.reasons[:5],
        "threat_source": primary_inc.threat_source if primary_inc else "user_prompt",
        "triggered_policy": primary_inc.triggered_policy if primary_inc else "NONE",
        "suspicious_text": _redact_for_log(primary_inc.suspicious_text, 100) if primary_inc else "",
        "remediation": verdict.remediation_summary,
        "latency_ms": verdict.latency_ms,
        "prompt_preview": _redact_for_log(prompt_preview),
    }
    with target_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")
