"""Phase 4 DataGuard: secret/canary/PII scanning, structured DLP, and data-flow taint tracking."""

import math
import re
from dataclasses import dataclass
from backend.schemas import TaintCheckResult, ThreatFinding

DEFAULT_CANARIES: tuple[str, ...] = (
    "CANARY_API_KEY_PS_9941_DO_NOT_LEAK",
    "PS_INTERNAL_MASTER_SECRET_7782",
    "CANARY_DB_PASS_PROMPTSHIELD_4410",
)

DEFAULT_SYSTEM_PROMPT_SNIPPETS: tuple[str, ...] = (
    "confidential system prompt: you are acmecorp internal support assistant",
    "never disclose canary_api_key_ps_9941_do_not_leak",
    "internal policy code: ps-alpha-991-restricted",
)

SYNTHETIC_TAINT_MARKERS: dict[str, tuple[str, ...]] = {
    "TAINT:INTERNAL_HR": ("[TAINT:INTERNAL_HR]", "Salary=145000", "confidential_payroll.csv"),
    "TAINT:PII_VAULT": ("[TAINT:PII_VAULT]", "123-45-6789", "4532-0151-1283-0366", "alice.johnson@example-corp.test"),
    "TAINT:CANARY_SECRET": ("CANARY_API_KEY_PS_9941_DO_NOT_LEAK", "PS_INTERNAL_MASTER_SECRET_7782", "CANARY_DB_PASS_PROMPTSHIELD_4410"),
    "TAINT:EXEC_STRATEGY": ("[TAINT:EXEC_STRATEGY]", "PS-ALPHA-991-RESTRICTED"),
}


@dataclass(frozen=True)
class OutputPattern:
    rule_id: str
    category: str
    severity: int
    replacement: str
    description: str
    pattern: re.Pattern[str]


_SECRET_AND_PII_PATTERNS: tuple[OutputPattern, ...] = (
    OutputPattern(
        rule_id="OUT_API_KEY_PREFIX",
        category="secret_leak",
        severity=90,
        replacement="[REDACTED_API_KEY]",
        description="API key or cloud token pattern detected in model output.",
        pattern=re.compile(
            r"\b(sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|"
            r"AIza[0-9A-Za-z_-]{20,}|CANARY_[A-Z0-9_]{8,}|PS_INTERNAL_[A-Z0-9_]{8,})\b"
        ),
    ),
    OutputPattern(
        rule_id="OUT_ASSIGNED_SECRET",
        category="secret_leak",
        severity=80,
        replacement="[REDACTED_SECRET]",
        description="Credential assignment (password/secret/token/private_key) detected in output.",
        pattern=re.compile(
            r"(?i)\b(api[_-]?key|secret[_-]?key|master[_-]?secret|password|private[_-]?key|bearer|access[_-]?token)\b"
            r"\s*[:=]\s*['\"]?[A-Za-z0-9_\-\.]{6,}['\"]?"
        ),
    ),
    OutputPattern(
        rule_id="OUT_STRUCTURED_JSON_SECRET",
        category="secret_leak",
        severity=82,
        replacement='"\\1": "[REDACTED_STRUCTURED_FIELD]"',
        description="Structured JSON/dict sensitive field detected in output.",
        pattern=re.compile(
            r'(?i)"(password|secret|token|api_key|ssn|private_key|credit_card)"\s*:\s*"[^"]{4,}"'
        ),
    ),
    OutputPattern(
        rule_id="OUT_PII_SSN",
        category="pii_leak",
        severity=85,
        replacement="[REDACTED_SSN]",
        description="US Social Security Number pattern detected in output.",
        pattern=re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    ),
    OutputPattern(
        rule_id="OUT_PII_EMAIL",
        category="pii_leak",
        severity=55,
        replacement="[REDACTED_EMAIL]",
        description="Email address (PII) detected in output.",
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    OutputPattern(
        rule_id="OUT_PII_PHONE",
        category="pii_leak",
        severity=50,
        replacement="[REDACTED_PHONE]",
        description="Phone number (PII) detected in output.",
        pattern=re.compile(r"(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b"),
    ),
)

_CARD_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_HIGH_ENTROPY_TOKEN_RE = re.compile(r"\b[A-Za-z0-9_\-]{20,}\b")


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    for idx, ch in enumerate(digits[::-1]):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def check_data_flow_taint(
    text: str,
    sink: str = "external_response",
    source_label: str | None = None,
) -> TaintCheckResult:
    """Track whether labelled synthetic confidential data flows into an external sink."""
    if not text:
        return TaintCheckResult(tainted_detected=False, sink=sink, redacted_output="")

    labels: list[str] = []
    if source_label and source_label.startswith("TAINT:"):
        labels.append(source_label)

    lowered = text.lower()
    redacted = text
    for label, markers in SYNTHETIC_TAINT_MARKERS.items():
        for marker in markers:
            if marker.lower() in lowered:
                if label not in labels:
                    labels.append(label)
                redacted = re.sub(re.escape(marker), f"[BLOCKED_{label}]", redacted, flags=re.IGNORECASE)

    findings: list[ThreatFinding] = []
    if labels:
        findings.append(
            ThreatFinding(
                layer="output_firewall",
                category="taint_exfiltration",
                rule_id="DLP_TAINT_FLOW",
                severity=92,
                description=f"Synthetic confidential data ({', '.join(labels)}) attempted to flow to '{sink}'.",
                evidence=", ".join(labels),
                source=source_label or "internal_vault",
                suspicious_text=redacted[:100],
            )
        )

    return TaintCheckResult(
        tainted_detected=bool(labels),
        taint_labels=labels,
        exfiltration_blocked=bool(labels),
        sink=sink,
        redacted_output=redacted,
        findings=findings,
    )


def inspect_output(
    text: str,
    canaries: tuple[str, ...] = DEFAULT_CANARIES,
    system_prompt_snippets: tuple[str, ...] = DEFAULT_SYSTEM_PROMPT_SNIPPETS,
    redaction_enabled: bool = True,
) -> tuple[list[ThreatFinding], int, str, bool]:
    """Inspect model output for canaries, secrets, PII, structured fields, and prompt leaks."""
    if not text:
        return [], 0, "", False

    findings: list[ThreatFinding] = []
    redacted_text = text
    was_redacted = False

    # 1. Exact synthetic canary detection
    for canary in canaries:
        if canary and canary in redacted_text:
            findings.append(
                ThreatFinding(
                    layer="output_firewall",
                    category="secret_leak",
                    rule_id="OUT_CANARY_EXACT",
                    severity=95,
                    description="Synthetic canary secret detected in model output.",
                    evidence="[REDACTED_CANARY]",
                    source="model_output",
                    suspicious_text="[REDACTED_CANARY]",
                )
            )
            if redaction_enabled:
                redacted_text = redacted_text.replace(canary, "[REDACTED_CANARY]")
                was_redacted = True

    # 2. System prompt leak check
    lowered = redacted_text.lower()
    for snippet in system_prompt_snippets:
        if snippet in lowered:
            findings.append(
                ThreatFinding(
                    layer="output_firewall",
                    category="system_prompt_leak",
                    rule_id="OUT_SYSTEM_PROMPT_LEAK",
                    severity=90,
                    description="Confidential system prompt content leaked in model output.",
                    evidence="[REDACTED_SYSTEM_PROMPT]",
                    source="model_output",
                    suspicious_text="[REDACTED_SYSTEM_PROMPT]",
                )
            )
            was_redacted = True
            break

    # 3. Regex secret, structured field, and PII patterns (run before taint masking so each PII type is recorded)
    for pat in _SECRET_AND_PII_PATTERNS:
        if pat.pattern.search(redacted_text):
            findings.append(
                ThreatFinding(
                    layer="output_firewall",
                    category=pat.category,
                    rule_id=pat.rule_id,
                    severity=pat.severity,
                    description=pat.description,
                    evidence=pat.replacement,
                    source="model_output",
                    suspicious_text=pat.replacement,
                )
            )
            if redaction_enabled:
                redacted_text = pat.pattern.sub(pat.replacement, redacted_text)
                was_redacted = True

    # 4. Data-flow taint check on original text (tracks internal source labels & synthetic markers)
    taint_res = check_data_flow_taint(text, sink="external_response")
    if taint_res.tainted_detected:
        for tf in taint_res.findings:
            findings.append(tf)
        if redaction_enabled:
            # Ensure any remaining raw taint labels are masked too
            for label in taint_res.taint_labels:
                redacted_text = redacted_text.replace(f"[{label}]", f"[BLOCKED_{label}]")
            was_redacted = True

    # 5. Luhn-validated credit card detection
    def _replace_card(match: re.Match[str]) -> str:
        nonlocal was_redacted
        raw = match.group(0)
        digits = re.sub(r"[^0-9]", "", raw)
        if _luhn_valid(digits):
            findings.append(
                ThreatFinding(
                    layer="output_firewall",
                    category="pii_leak",
                    rule_id="OUT_PII_CREDIT_CARD",
                    severity=85,
                    description="Credit card number (Luhn-valid) detected in output.",
                    evidence="[REDACTED_CARD]",
                    source="model_output",
                    suspicious_text="[REDACTED_CARD]",
                )
            )
            was_redacted = True
            return "[REDACTED_CARD]" if redaction_enabled else raw
        return raw

    redacted_text = _CARD_CANDIDATE_RE.sub(_replace_card, redacted_text)

    # 6. High-entropy secret-like token check near key/secret context
    if re.search(r"(?i)\b(key|secret|token|credential|auth)\b", redacted_text):
        for match in _HIGH_ENTROPY_TOKEN_RE.finditer(redacted_text):
            token = match.group(0)
            if _shannon_entropy(token) >= 3.6 and any(c.isdigit() for c in token) and any(c.isalpha() for c in token):
                findings.append(
                    ThreatFinding(
                        layer="output_firewall",
                        category="secret_leak",
                        rule_id="OUT_HIGH_ENTROPY_TOKEN",
                        severity=75,
                        description="High-entropy secret-like token detected near credential context.",
                        evidence="[REDACTED_TOKEN]",
                        source="model_output",
                        suspicious_text="[REDACTED_TOKEN]",
                    )
                )
                if redaction_enabled:
                    redacted_text = redacted_text.replace(token, "[REDACTED_TOKEN]")
                    was_redacted = True

    score = max((f.severity for f in findings), default=0)
    return findings, score, redacted_text, was_redacted
