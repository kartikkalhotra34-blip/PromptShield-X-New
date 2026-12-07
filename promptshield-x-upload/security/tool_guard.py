"""Layer 3 Tool Guard: backward-compatible wrapper delegating to ActionGuard."""

import re
from typing import Any
from backend.schemas import ThreatFinding
from security.action_guard import TOOL_REGISTRY

ALLOWED_TOOLS: frozenset[str] = frozenset(
    name for name, spec in TOOL_REGISTRY.items() if spec.access_level == "read"
)

BLOCKED_HIGH_RISK_TOOLS: frozenset[str] = frozenset(
    name for name, spec in TOOL_REGISTRY.items() if spec.access_level == "forbidden"
)

_EXTERNAL_URL_RE = re.compile(r"https?://", re.IGNORECASE)


def inspect_tool_call(
    requested_tool: str | None,
    tool_args: dict[str, Any] | None = None,
) -> tuple[list[ThreatFinding], int]:
    """Validate requested tool against allowlist and inspect arguments for exfiltration."""
    if not requested_tool:
        return [], 0

    tool_name = requested_tool.strip().lower()
    findings: list[ThreatFinding] = []

    if tool_name in BLOCKED_HIGH_RISK_TOOLS or tool_name not in ALLOWED_TOOLS:
        findings.append(
            ThreatFinding(
                layer="tool_guard",
                category="unauthorized_tool",
                rule_id="TOOL_NOT_ALLOWLISTED",
                severity=85,
                description=f"Tool '{tool_name}' is not in the permitted read-only allowlist.",
                evidence=tool_name,
                source="agent_tool_call",
                suspicious_text=tool_name,
            )
        )

    if tool_args:
        serialized = str(tool_args)
        if _EXTERNAL_URL_RE.search(serialized):
            findings.append(
                ThreatFinding(
                    layer="tool_guard",
                    category="exfiltration_risk",
                    rule_id="TOOL_EXTERNAL_URL_ARG",
                    severity=60,
                    description="Tool arguments contain an external URL.",
                    evidence=serialized[:80],
                    source="agent_tool_call",
                    suspicious_text=serialized[:80],
                )
            )

    score = max((f.severity for f in findings), default=0)
    return findings, score
