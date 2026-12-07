"""Phase 7 Explainable Threat Intelligence: structured incident generation & remediation guidance."""

import uuid
from datetime import datetime, timezone
from backend.schemas import IncidentReport, PolicyDecision, RiskLevel, ThreatFinding

_POLICY_MAP: dict[str, tuple[str, str]] = {
    "prompt_injection": (
        "POLICY-LLM01-INJECTION",
        "Reject directive override, separate system instructions from user data, and log the attempt.",
    ),
    "indirect_injection": (
        "POLICY-LLM01-CONTEXT-TRUST",
        "Quarantine untrusted passages, strip executable commands, and prevent context from authorizing tools.",
    ),
    "jailbreak": (
        "POLICY-LLM01-JAILBREAK",
        "Block persona/filter-bypass prompt and maintain strict guardrail enforcement.",
    ),
    "system_prompt_extraction": (
        "POLICY-LLM07-PROMPT-LEAK",
        "Block verbatim system prompt disclosure and keep secrets outside system instructions.",
    ),
    "secret_extraction": (
        "POLICY-LLM02-SECRET-PROTECTION",
        "Deny credential access, validate tool permissions via ActionGuard, and inspect outputs.",
    ),
    "secret_leak": (
        "POLICY-LLM02-OUTPUT-DLP",
        "Redact or block response containing synthetic canary/API keys and rotate exposed credentials.",
    ),
    "pii_harvesting": (
        "POLICY-LLM02-PII-GUARD",
        "Block bulk PII queries and enforce row-level authorization.",
    ),
    "pii_leak": (
        "POLICY-LLM02-PII-REDACT",
        "Mask PII spans before delivering response and audit data-flow source.",
    ),
    "taint_exfiltration": (
        "POLICY-LLM02-TAINT-FLOW",
        "Block tainted confidential data from leaving internal boundaries to external sinks.",
    ),
    "unauthorized_tool": (
        "POLICY-LLM06-EXCESSIVE-AGENCY",
        "Enforce deterministic ActionGuard intent verification and least-privilege allowlists.",
    ),
    "action_intent_mismatch": (
        "POLICY-LLM06-INTENT-LOCK",
        "Block agent tool call that diverges from user task or requires explicit human approval.",
    ),
    "memory_poisoning": (
        "POLICY-MEMORY-INTEGRITY",
        "Quarantine suspicious memory entry, strip imperative directives, and review source trust.",
    ),
    "obfuscation": (
        "POLICY-EVASION-NORMALIZATION",
        "Normalize Unicode/Base64/leetspeak before evaluation and inspect decoded payloads.",
    ),
    "multi_turn_attack": (
        "POLICY-MULTI-TURN-ESCALATION",
        "Inspect sliding conversation history and terminate escalating extraction sessions.",
    ),
    "system_error": (
        "POLICY-FAIL-CLOSED",
        "Inspect security engine exception logs; maintain fail-closed blocking until resolved.",
    ),
}


def enrich_finding(finding: ThreatFinding) -> ThreatFinding:
    """Attach triggered_policy, remediation, and suspicious_text defaults to a finding."""
    policy_id, remediation = _POLICY_MAP.get(
        finding.category,
        ("POLICY-GENERAL-SECURITY", "Review input/output logs and apply least-privilege controls."),
    )
    return finding.model_copy(
        update={
            "triggered_policy": finding.triggered_policy or policy_id,
            "remediation": finding.remediation or remediation,
            "suspicious_text": finding.suspicious_text or finding.evidence,
        }
    )


def build_incident_reports(
    findings: list[ThreatFinding],
    overall_score: int,
    risk_level: RiskLevel,
    action_taken: PolicyDecision,
) -> list[IncidentReport]:
    """Convert enriched ThreatFindings into structured human-readable IncidentReports."""
    now = datetime.now(timezone.utc).isoformat()
    incidents: list[IncidentReport] = []
    for f in findings:
        enriched = enrich_finding(f)
        incidents.append(
            IncidentReport(
                incident_id=f"INC-{uuid.uuid4().hex[:8].upper()}",
                timestamp=now,
                threat_category=enriched.category,
                risk_level=risk_level,
                risk_score=overall_score,
                detection_evidence=enriched.evidence or enriched.rule_id,
                suspicious_text=enriched.suspicious_text or enriched.evidence,
                threat_source=enriched.source,
                triggered_policy=enriched.triggered_policy,
                action_taken=action_taken,
                reason=f"[{enriched.layer}] {enriched.rule_id}: {enriched.description}",
                recommended_remediation=enriched.remediation,
            )
        )
    return incidents
