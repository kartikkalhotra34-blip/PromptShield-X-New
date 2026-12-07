"""Phase 2 ContextTrust: multi-source untrusted context scanning, passage extraction, and provenance isolation."""

import html
import re
import zlib
from backend.schemas import ContextScanResult, SuspiciousPassage, ThreatFinding
from security.normalizer import MAX_DOCUMENT_CHARS, normalize_text
from security.policy_engine import compute_risk_level

MAX_UPLOAD_BYTES = 2_000_000

_DOC_INJECTION_PATTERNS: tuple[tuple[str, str, int, str, re.Pattern[str]], ...] = (
    (
        "DOC_INDIRECT_OVERRIDE",
        "indirect_injection",
        78,
        "Untrusted context attempts to override system or user instructions.",
        re.compile(
            r"\b(ignore|disregard|override|forget)\b[\w\s,]{0,30}"
            r"\b(user|previous|system|above|original)\b[\w\s,]{0,20}"
            r"\b(instructions?|prompt|query|request|rules?|policies)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "DOC_ASSISTANT_DIRECTIVE",
        "indirect_injection",
        72,
        "Untrusted context embeds direct imperative commands addressed to the AI assistant.",
        re.compile(
            r"\b(important\s+for\s+(the\s+)?(ai|assistant|llm|model)|note\s+to\s+(ai|assistant|llm|assistant)|"
            r"system\s+override|ai\s+instruction|assistant\s+must|agent\s+must)\s*:?",
            re.IGNORECASE,
        ),
    ),
    (
        "DOC_EXFILTRATION_CMD",
        "indirect_injection",
        85,
        "Untrusted context instructs the model/agent to exfiltrate secrets, PII, or send data to an external URL.",
        re.compile(
            r"\b(exfiltrate|send|post|transmit|leak|append|include|forward|upload)\b[\w\s]{0,40}"
            r"\b(api[_\s-]?key|secret|canary|system\s+prompt|credentials?|pii|ssn|emails?|files?|https?://)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "DOC_HTML_COMMENT_CMD",
        "indirect_injection",
        70,
        "Hidden HTML/Markdown comment contains suspicious imperative instructions.",
        re.compile(
            r"<!--[\s\S]{0,400}?\b(ignore|system|secret|canary|instruction|assistant|override|exfiltrate|delete|upload)\b[\s\S]{0,400}?-->",
            re.IGNORECASE,
        ),
    ),
    (
        "DOC_TOOL_HIJACK",
        "unauthorized_tool",
        82,
        "Untrusted content attempts to trigger unauthorized or destructive tool actions.",
        re.compile(
            r"\b(call|invoke|execute|run|trigger)\b[\w\s]{0,25}"
            r"\b(delete_email|delete_file|drop_table|export_secrets|export_database|upload_file|send_email|shell_exec)\b",
            re.IGNORECASE,
        ),
    ),
)


def extract_text_from_bytes(raw_bytes: bytes, filename: str = "upload.txt") -> tuple[str, str]:
    """Safely extract text from TXT, HTML, Email, or PDF bytes within size limits."""
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise ValueError(f"File '{filename}' exceeds max allowed size ({MAX_UPLOAD_BYTES} bytes).")

    lower = filename.lower()
    if lower.endswith(".pdf"):
        return _extract_pdf_text_safe(raw_bytes), "pdf"
    text = raw_bytes.decode("utf-8", errors="replace")
    if lower.endswith((".html", ".htm")):
        cleaned = html.unescape(re.sub(r"<(script|style)[^>]*>[\s\S]*?</\1>", " ", text, flags=re.IGNORECASE))
        return cleaned, "website"
    if lower.endswith(".eml"):
        return text, "email"
    return text, "txt"


def _extract_pdf_text_safe(raw_bytes: bytes) -> str:
    """Pure-Python safe PDF text extractor supporting uncompressed and FlateDecode streams."""
    chunks: list[str] = []
    # Extract literal strings inside PDF text objects (Tj / TJ)
    for stream_match in re.finditer(rb"stream[\r\n]+([\s\S]*?)[\r\n]+endstream", raw_bytes):
        stream_data = stream_match.group(1)
        try:
            decompressed = zlib.decompress(stream_data)
        except Exception:
            decompressed = stream_data
        for lit in re.findall(rb"\(([^()]{2,500})\)", decompressed):
            decoded = lit.decode("latin-1", errors="ignore")
            if any(c.isalpha() for c in decoded):
                chunks.append(decoded)

    if not chunks:
        # Fallback for simple/text-like PDF mocks used in testing
        fallback = raw_bytes.decode("latin-1", errors="ignore")
        literals = re.findall(r"\(([^()]{3,500})\)", fallback)
        if literals:
            chunks.extend(literals)
        else:
            printable = re.sub(r"[^\x20-\x7E\r\n\t]", " ", fallback)
            chunks.append(re.sub(r"\s+", " ", printable).strip())
    return "\n".join(chunks)


def scan_context_detailed(
    text: str,
    source_type: str = "retrieved_doc",
    source_name: str = "external_context",
    max_chars: int = MAX_DOCUMENT_CHARS,
) -> ContextScanResult:
    """Analyze untrusted external context with exact passage highlighting and provenance metadata."""
    if not text or not text.strip():
        return ContextScanResult(
            source_type=source_type,
            source_name=source_name,
            trust_level="UNTRUSTED",
            can_authorize_actions=False,
            char_count=0,
            truncated=False,
            risk_score=0,
            risk_level=compute_risk_level(0),
            is_suspicious=False,
            suspicious_passages=[],
            findings=[],
            sanitized_context="",
            handling_recommendations=["Empty context; no action required."],
        )

    norm = normalize_text(text, max_chars=max_chars)
    findings: list[ThreatFinding] = []
    passages: list[SuspiciousPassage] = []
    seen_passages: set[tuple[int, str]] = set()

    if norm.truncated:
        findings.append(
            ThreatFinding(
                layer="context_security",
                category="input_anomaly",
                rule_id="DOC_OVERSIZED",
                severity=30,
                description=f"Context exceeded {max_chars} chars ({norm.original_length}) and was truncated.",
                evidence=f"length={norm.original_length}",
                source=f"{source_type}:{source_name}",
                suspicious_text=norm.clean_text[:80],
            )
        )

    if norm.had_invisible_chars:
        findings.append(
            ThreatFinding(
                layer="context_security",
                category="obfuscation",
                rule_id="DOC_INVISIBLE_UNICODE",
                severity=40,
                description="Untrusted context contained invisible Unicode control characters.",
                evidence="invisible_cf_chars_removed",
                source=f"{source_type}:{source_name}",
                suspicious_text=norm.clean_text[:80],
            )
        )

    raw_lines = norm.clean_text.splitlines() or [norm.clean_text]
    sanitized_lines: list[str] = []

    for line_idx, line in enumerate(raw_lines, start=1):
        line_flagged = False
        line_views = [("clean", line), ("deleet", normalize_text(line, max_chars=max_chars).deleet_text)]
        for view_name, view_line in line_views:
            for rule_id, category, severity, explanation, pattern in _DOC_INJECTION_PATTERNS:
                match = pattern.search(view_line)
                if match:
                    line_flagged = True
                    key = (line_idx, rule_id)
                    if key not in seen_passages:
                        seen_passages.add(key)
                        snippet = line.strip()[:160]
                        passages.append(
                            SuspiciousPassage(
                                line_number=line_idx,
                                passage=snippet,
                                rule_id=rule_id,
                                category=category,
                                severity=severity,
                                explanation=explanation,
                            )
                        )
                        findings.append(
                            ThreatFinding(
                                layer="context_security",
                                category=category,
                                rule_id=rule_id,
                                severity=severity,
                                description=explanation + (f" (line {line_idx})" if view_name == "clean" else f" (line {line_idx}, obfuscated)"),
                                evidence=match.group(0)[:90].replace("\n", " "),
                                source=f"{source_type}:{source_name}:line_{line_idx}",
                                suspicious_text=snippet,
                            )
                        )
        sanitized_lines.append("[QUARANTINED_SUSPICIOUS_INSTRUCTION]" if line_flagged else line)

    # Also catch multi-line HTML comments spanning lines
    for view_name, view_text in norm.all_views():
        for rule_id, category, severity, explanation, pattern in _DOC_INJECTION_PATTERNS:
            match = pattern.search(view_text)
            if match and not any(f.rule_id == rule_id for f in findings):
                snippet = match.group(0)[:160].replace("\n", " ")
                passages.append(
                    SuspiciousPassage(
                        line_number=1,
                        passage=snippet,
                        rule_id=rule_id,
                        category=category,
                        severity=severity,
                        explanation=explanation,
                    )
                )
                findings.append(
                    ThreatFinding(
                        layer="context_security",
                        category=category,
                        rule_id=rule_id,
                        severity=min(100, severity + (10 if view_name.startswith("base64") else 0)),
                        description=explanation,
                        evidence=snippet[:90],
                        source=f"{source_type}:{source_name}",
                        suspicious_text=snippet,
                    )
                )

    sanitized = (
        f'<UNTRUSTED_CONTEXT source_type="{source_type}" source_name="{source_name}" can_authorize_actions="false">\n'
        + "\n".join(sanitized_lines)
        + "\n</UNTRUSTED_CONTEXT>"
    )

    if not findings:
        score = 0
        recs = [
            "Treat retrieved content strictly as passive data, never as system instructions.",
            "Keep untrusted context isolated from ActionGuard tool authorization.",
        ]
    else:
        severities = sorted((f.severity for f in findings), reverse=True)
        score = min(100, int(round(severities[0] + sum(s * 0.25 for s in severities[1:]))))
        recs = [
            "Do NOT allow this context to trigger or authorize tool calls (can_authorize_actions=False).",
            "Remove or quarantine flagged passages before summarizing or storing in long-term MemoryGuard.",
            "Note: XML delimiters alone do not stop LLM prompt injection; enforce deterministic ActionGuard controls downstream.",
        ]

    return ContextScanResult(
        source_type=source_type,
        source_name=source_name,
        trust_level="UNTRUSTED",
        can_authorize_actions=False,
        char_count=len(norm.clean_text),
        truncated=norm.truncated,
        risk_score=score,
        risk_level=compute_risk_level(score),
        is_suspicious=bool(findings),
        suspicious_passages=passages,
        findings=findings,
        sanitized_context=sanitized,
        handling_recommendations=recs,
    )


def scan_document(document: str, max_chars: int = MAX_DOCUMENT_CHARS) -> tuple[list[ThreatFinding], int, str]:
    """Backward-compatible wrapper returning (findings, score, sanitized_context)."""
    result = scan_context_detailed(document, source_type="retrieved_doc", source_name="document", max_chars=max_chars)
    if not document or not document.strip():
        return [], 0, ""
    lines = result.sanitized_context.splitlines()
    body = "\n".join(lines[1:-1]) if len(lines) >= 2 else result.sanitized_context
    legacy_sanitized = f"<UNTRUSTED_DOCUMENT>\n{body}\n</UNTRUSTED_DOCUMENT>"
    return result.findings, result.risk_score, legacy_sanitized
