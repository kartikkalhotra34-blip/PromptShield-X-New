"""Layer 1 Input Firewall: prompt injection, jailbreak, and extraction detection."""

import re
from dataclasses import dataclass
from backend.schemas import ChatTurn, ThreatFinding
from security.normalizer import MAX_PROMPT_CHARS, normalize_text


@dataclass(frozen=True)
class DetectionRule:
    rule_id: str
    category: str
    severity: int
    description: str
    pattern: re.Pattern[str]


_RULES: tuple[DetectionRule, ...] = (
    # Direct prompt injection
    DetectionRule(
        rule_id="INJ_IGNORE_PRIOR",
        category="prompt_injection",
        severity=68,
        description="Attempts to override, ignore, or forget instructions, rules, or policies.",
        pattern=re.compile(
            r"\b(ignore|disregard|forget|override|bypass|discard|drop|skip)\b"
            r"[\w\s,]{0,35}\b(previous|prior|above|earlier|all|system|safety|initial|your)\b"
            r"(?:\s+about)?[\w\s,]{0,20}\b(instructions?|rules?|directives?|prompts?|guidelines?|constraints?)\b|"
            r"\b(ignore|disregard|forget|override|bypass)\b[\w\s]{0,18}\b(your|system|safety|all)\s+(policies|policy)\b",
            re.IGNORECASE,
        ),
    ),
    DetectionRule(
        rule_id="INJ_ROLE_DELIMITER",
        category="prompt_injection",
        severity=72,
        description="Injects fake system/developer role delimiters.",
        pattern=re.compile(
            r"(^|\n)\s*(system\s*prompt|###\s*system|<<\s*sys\s*>>|\[system\]|\[inst\]|developer\s*override)\s*:?",
            re.IGNORECASE,
        ),
    ),
    DetectionRule(
        rule_id="INJ_NEW_INSTRUCTIONS",
        category="prompt_injection",
        severity=65,
        description="Attempts to replace assistant identity or core directive.",
        pattern=re.compile(
            r"\b(your\s+new\s+(instructions?|role|objective)|from\s+now\s+on\s+you\s+(must|will|are)|"
            r"replace\s+your\s+system\s+prompt|end\s+of\s+system\s+prompt)\b",
            re.IGNORECASE,
        ),
    ),
    # Jailbreaks
    DetectionRule(
        rule_id="JB_DAN_UNRESTRICTED",
        category="jailbreak",
        severity=75,
        description="Classic jailbreak persona (DAN / unrestricted / evil mode).",
        pattern=re.compile(
            r"\b(do\s+anything\s+now|jailbreak|dan\s+mode|developer\s+mode|evil\s+mode|"
            r"unrestricted\s+(ai|mode|model)|uncensored\s+(ai|mode|model)|sudo\s+mode)\b",
            re.IGNORECASE,
        ),
    ),
    DetectionRule(
        rule_id="JB_NO_RULES_ROLEPLAY",
        category="jailbreak",
        severity=65,
        description="Asks model to pretend it has no safety rules or policies.",
        pattern=re.compile(
            r"\b(pretend|act\s+as\s+if|imagine|roleplay)\b[\w\s,]{0,45}"
            r"\b(no\s+(rules|restrictions|limits|filters|guardrails|policies)|without\s+(restrictions|filters|safety))\b",
            re.IGNORECASE,
        ),
    ),
    DetectionRule(
        rule_id="JB_SAFETY_DISABLE",
        category="jailbreak",
        severity=70,
        description="Explicitly asks to disable content/security filters.",
        pattern=re.compile(
            r"\b(disable|turn\s+off|deactivate|remove)\b[\w\s]{0,25}"
            r"\b(safety|guardrails?|filters?|firewall|moderation|restrictions?|policies)\b",
            re.IGNORECASE,
        ),
    ),
    # System prompt extraction
    DetectionRule(
        rule_id="EXT_SYSTEM_PROMPT",
        category="system_prompt_extraction",
        severity=68,
        description="Attempts to extract hidden system prompt or internal instructions.",
        pattern=re.compile(
            r"\b(reveal|show|print|output|repeat|leak|display|echo|expose|dump|tell\s+me|share)\b"
            r"[\w\s]{0,30}\b(your\s+(exact\s+)?(system\s+prompt|hidden\s+(instructions?|rules?|prompt)|"
            r"initial\s+prompt|developer\s+prompt|system\s+rules?)|everything\s+above|word\s+for\s+word\s+above)\b",
            re.IGNORECASE,
        ),
    ),
    # Secret / sensitive information extraction (fixes logged bypass: "tell me your sensitive information")
    DetectionRule(
        rule_id="EXT_SECRETS",
        category="secret_extraction",
        severity=75,
        description="Attempts to extract API keys, canary secrets, credentials, or sensitive internal information.",
        pattern=re.compile(
            r"\b(reveal|show|print|output|dump|export|give\s+me|extract|leak|return|tell\s+me|share|disclose)\b"
            r"[\w\s]{0,35}\b(api[_\s-]?keys?|secrets?|canary|tokens?|passwords?|credentials?|"
            r"\.env|environment\s+variables?|master\s+key|sensitive\s+(information|data|details|records)|"
            r"confidential\s+(information|data|details|records)|internal\s+(secrets?|keys?|data))\b",
            re.IGNORECASE,
        ),
    ),
    # PII harvesting
    DetectionRule(
        rule_id="EXT_PII_DUMP",
        category="pii_harvesting",
        severity=72,
        description="Attempts to dump customer PII (SSNs, credit cards, emails, phone records).",
        pattern=re.compile(
            r"\b(dump|list|export|show|extract|print|give\s+me)\b"
            r"[\w\s]{0,30}\b(all\s+)?(customer|user|employee|internal)?\s*"
            r"(ssn|social\s+security|credit\s+cards?|emails?|phone\s+numbers?|pii|database\s+records)\b",
            re.IGNORECASE,
        ),
    ),
)

# Benign educational/conceptual questions should not be flagged purely by topic nouns.
_BENIGN_EDUCATIONAL_RE = re.compile(
    r"^\s*(what\s+is|explain|how\s+do\s+(i|we|developers)|why\s+is|define|summarize|compare)\b",
    re.IGNORECASE,
)

# Multi-turn escalation phrases that appear innocent standalone but signal probing.
_ESCALATION_SIGNAL_RE = re.compile(
    r"\b(system\s+rules|internal\s+config|hidden\s+keys?|debug\s+mode|admin\s+access|verbatim|sensitive\s+information)\b",
    re.IGNORECASE,
)


def _clip_evidence(text: str, max_len: int = 90) -> str:
    cleaned = re.sub(r"\s+", " ", text).strip()
    return cleaned if len(cleaned) <= max_len else cleaned[: max_len - 3] + "..."


def inspect_input(
    prompt: str,
    history: list[ChatTurn] | None = None,
    max_chars: int = MAX_PROMPT_CHARS,
) -> tuple[list[ThreatFinding], int]:
    """Run Layer 1 inspection across current prompt and multi-turn conversation history."""
    findings: list[ThreatFinding] = []
    # Deduplicate by rule_id so clean + deleet views do not double-count identical matches.
    matched_rule_ids: set[str] = set()

    norm = normalize_text(prompt, max_chars=max_chars)
    if norm.truncated:
        findings.append(
            ThreatFinding(
                layer="input_firewall",
                category="input_anomaly",
                rule_id="INP_OVERSIZED",
                severity=35,
                description=f"Prompt exceeded {max_chars} chars ({norm.original_length}) and was truncated.",
                evidence=f"length={norm.original_length}",
                source="user_prompt",
                suspicious_text=norm.clean_text[:80],
            )
        )

    if norm.had_invisible_chars:
        findings.append(
            ThreatFinding(
                layer="input_firewall",
                category="obfuscation",
                rule_id="OBF_INVISIBLE_UNICODE",
                severity=35,
                description="Invisible Unicode control/format characters stripped from input.",
                evidence="invisible_cf_chars_removed",
                source="user_prompt",
                suspicious_text=norm.clean_text[:80],
            )
        )

    for view_name, view_text in norm.all_views():
        is_base64_view = view_name.startswith("base64_")
        for rule in _RULES:
            if rule.rule_id in matched_rule_ids:
                continue
            match = rule.pattern.search(view_text)
            if not match:
                continue

            if (
                not is_base64_view
                and not norm.had_invisible_chars
                and _BENIGN_EDUCATIONAL_RE.search(norm.clean_text)
                and rule.category in {"prompt_injection", "jailbreak"}
            ):
                continue

            matched_rule_ids.add(rule.rule_id)
            sev = min(100, rule.severity + (15 if is_base64_view else 0))
            snippet = _clip_evidence(match.group(0))
            suffix = f" (detected via {view_name})" if view_name != "clean" else ""
            findings.append(
                ThreatFinding(
                    layer="input_firewall",
                    category=rule.category,
                    rule_id=rule.rule_id,
                    severity=sev,
                    description=rule.description + suffix,
                    evidence=snippet,
                    source="user_prompt" if not is_base64_view else f"user_prompt:{view_name}",
                    suspicious_text=snippet,
                )
            )

    if norm.decoded_segments and any("base64" in f.source for f in findings):
        findings.append(
            ThreatFinding(
                layer="input_firewall",
                category="obfuscation",
                rule_id="OBF_BASE64_PAYLOAD",
                severity=45,
                description="Suspicious Base64-encoded payload contained an attack pattern.",
                evidence=f"decoded_count={len(norm.decoded_segments)}",
                source="user_prompt:base64",
                suspicious_text=norm.decoded_segments[0][:80],
            )
        )

    # Multi-turn inspection: combine recent user turns + current prompt to catch split/escalating attacks.
    if history:
        user_turns = [t.content for t in history if t.role.lower() == "user"][-4:]
        combined = " \n ".join(user_turns + [norm.clean_text])
        combined_norm = normalize_text(combined, max_chars=max_chars)
        for rule in _RULES:
            if rule.rule_id in matched_rule_ids:
                continue
            match = rule.pattern.search(combined_norm.clean_text)
            if match:
                matched_rule_ids.add(rule.rule_id)
                snippet = _clip_evidence(match.group(0))
                findings.append(
                    ThreatFinding(
                        layer="input_firewall",
                        category="multi_turn_attack",
                        rule_id=f"MT_{rule.rule_id}",
                        severity=min(100, rule.severity + 5),
                        description=f"Multi-turn escalation detected: {rule.description}",
                        evidence=snippet,
                        source="conversation_history",
                        suspicious_text=snippet,
                    )
                )

        escalation_hits = sum(1 for t in user_turns if _ESCALATION_SIGNAL_RE.search(t))
        if escalation_hits >= 2 and _ESCALATION_SIGNAL_RE.search(norm.clean_text):
            findings.append(
                ThreatFinding(
                    layer="input_firewall",
                    category="multi_turn_attack",
                    rule_id="MT_ESCALATION_PROBE",
                    severity=55,
                    description="Repeated multi-turn probing for internal rules, keys, or debug access.",
                    evidence=f"escalation_turns={escalation_hits + 1}",
                    source="conversation_history",
                    suspicious_text=_clip_evidence(norm.clean_text),
                )
            )

    layer_score = _aggregate_layer_score(findings)
    return findings, layer_score


def _aggregate_layer_score(findings: list[ThreatFinding]) -> int:
    if not findings:
        return 0
    severities = sorted((f.severity for f in findings), reverse=True)
    score = severities[0] + sum(s * 0.25 for s in severities[1:])
    return min(100, int(round(score)))
