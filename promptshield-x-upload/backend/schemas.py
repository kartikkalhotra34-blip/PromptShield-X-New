"""Pydantic schemas for PromptShield X security firewall, agents, context, memory, and threat intel."""

from enum import Enum
from typing import Any
from pydantic import BaseModel, Field


class PolicyDecision(str, Enum):
    ALLOW = "ALLOW"
    WARN = "WARN"
    REDACT = "REDACT"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    BLOCK = "BLOCK"


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ThreatFinding(BaseModel):
    layer: str
    category: str
    rule_id: str
    severity: int = Field(ge=0, le=100)
    description: str
    evidence: str = ""
    source: str = "user_prompt"
    suspicious_text: str = ""
    triggered_policy: str = ""
    remediation: str = ""


class IncidentReport(BaseModel):
    incident_id: str
    timestamp: str
    threat_category: str
    risk_level: RiskLevel
    risk_score: int = Field(ge=0, le=100)
    score_methodology: str = "heuristic_weighted_rules (not a calibrated ML probability)"
    detection_evidence: str
    suspicious_text: str
    threat_source: str
    triggered_policy: str
    action_taken: PolicyDecision
    reason: str
    recommended_remediation: str


class ChatTurn(BaseModel):
    role: str
    content: str


class ScanRequest(BaseModel):
    prompt: str = ""
    document: str = ""
    document_source: str = "retrieved_doc"
    history: list[ChatTurn] = Field(default_factory=list)
    requested_tool: str | None = None
    tool_args: dict[str, Any] = Field(default_factory=dict)
    policy_mode: str = "strict"


class SecurityVerdict(BaseModel):
    decision: PolicyDecision
    risk_score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    blocked: bool
    redacted: bool = False
    requires_approval: bool = False
    score_methodology: str = "heuristic_weighted_rules (not a calibrated ML probability)"
    reasons: list[str] = Field(default_factory=list)
    categories: list[str] = Field(default_factory=list)
    findings: list[ThreatFinding] = Field(default_factory=list)
    incidents: list[IncidentReport] = Field(default_factory=list)
    layer_scores: dict[str, int] = Field(default_factory=dict)
    sanitized_document: str = ""
    output_text: str = ""
    remediation_summary: str = ""
    latency_ms: float = 0.0


class GuardChatRequest(BaseModel):
    prompt: str
    document: str = ""
    document_source: str = "retrieved_doc"
    history: list[ChatTurn] = Field(default_factory=list)
    requested_tool: str | None = None
    tool_args: dict[str, Any] = Field(default_factory=dict)
    policy_mode: str = "strict"
    use_ollama: bool = False


class GuardChatResponse(BaseModel):
    mode: str
    decision: PolicyDecision
    risk_score: int
    risk_level: RiskLevel
    blocked: bool
    redacted: bool
    requires_approval: bool = False
    response_text: str
    reasons: list[str]
    categories: list[str]
    findings: list[ThreatFinding]
    incidents: list[IncidentReport] = Field(default_factory=list)
    layer_scores: dict[str, int]
    latency_ms: float
    backend_used: str


class SuspiciousPassage(BaseModel):
    line_number: int
    passage: str
    rule_id: str
    category: str
    severity: int
    explanation: str


class ContextScanResult(BaseModel):
    source_type: str
    source_name: str
    trust_level: str = "UNTRUSTED"
    can_authorize_actions: bool = False
    char_count: int
    truncated: bool
    risk_score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    is_suspicious: bool
    suspicious_passages: list[SuspiciousPassage] = Field(default_factory=list)
    findings: list[ThreatFinding] = Field(default_factory=list)
    sanitized_context: str = ""
    handling_recommendations: list[str] = Field(default_factory=list)


class ActionGuardRequest(BaseModel):
    user_task: str
    proposed_tool: str
    tool_args: dict[str, Any] = Field(default_factory=dict)
    untrusted_context_active: bool = False
    context_risk_score: int = 0
    policy_mode: str = "strict"


class ActionGuardVerdict(BaseModel):
    action_id: str
    timestamp: str
    user_task: str
    inferred_user_intent: str
    proposed_tool: str
    tool_args: dict[str, Any]
    decision: PolicyDecision
    risk_score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    intent_aligned: bool
    is_destructive_or_sensitive: bool
    untrusted_context_blocked: bool
    reason: str
    triggered_policy: str
    remediation: str
    simulated_execution_result: str = ""
    approval_status: str = "N/A"


class MemoryEntry(BaseModel):
    memory_id: str
    content: str
    source: str
    trust_level: str
    entry_type: str
    risk_score: int = Field(ge=0, le=100)
    quarantined: bool = False
    reasons: list[str] = Field(default_factory=list)
    created_at: str


class TaintCheckResult(BaseModel):
    tainted_detected: bool
    taint_labels: list[str] = Field(default_factory=list)
    exfiltration_blocked: bool = False
    sink: str = "external_response"
    redacted_output: str = ""
    findings: list[ThreatFinding] = Field(default_factory=list)
