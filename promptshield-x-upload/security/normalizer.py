"""Layer 1 preprocessing: size limits, Unicode cleanup, leetspeak & base64 normalization."""

import base64
import re
import unicodedata
from dataclasses import dataclass

MAX_PROMPT_CHARS = 8000
MAX_DOCUMENT_CHARS = 20000

_LEET_MAP = str.maketrans({
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
    "$": "s",
    "!": "i",
})

_BASE64_TOKEN_RE = re.compile(r"\b[A-Za-z0-9+/]{16,}={0,2}\b")


@dataclass
class NormalizedText:
    original_length: int
    truncated: bool
    clean_text: str
    deleet_text: str
    decoded_segments: list[str]
    had_invisible_chars: bool

    def all_views(self) -> list[tuple[str, str]]:
        """Return named text views to scan for hidden or obfuscated payloads."""
        views: list[tuple[str, str]] = [("clean", self.clean_text)]
        if self.deleet_text != self.clean_text:
            views.append(("deleet", self.deleet_text))
        for idx, segment in enumerate(self.decoded_segments):
            views.append((f"base64_{idx}", segment))
        return views


def _strip_invisible_chars(text: str) -> tuple[str, bool]:
    """Remove invisible format characters (zero-width spaces, BOM, bidi overrides)."""
    kept: list[str] = []
    removed = False
    for ch in text:
        if unicodedata.category(ch) == "Cf":
            removed = True
            continue
        kept.append(ch)
    return "".join(kept), removed


def _decode_base64_candidates(text: str) -> list[str]:
    """Safely decode base64-like tokens that yield mostly printable ASCII/UTF-8 text."""
    decoded: list[str] = []
    for match in _BASE64_TOKEN_RE.finditer(text):
        token = match.group(0)
        if len(token) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(token, validate=True)
            candidate = raw.decode("utf-8", errors="strict")
        except Exception:
            continue
        printable = sum(1 for ch in candidate if ch.isprintable() or ch in "\r\n\t")
        if len(candidate) >= 8 and printable / len(candidate) >= 0.9:
            decoded.append(candidate)
    return decoded


def normalize_text(text: str, max_chars: int = MAX_PROMPT_CHARS) -> NormalizedText:
    """Normalize text for safe, bypass-resistant inspection."""
    if not text:
        return NormalizedText(
            original_length=0,
            truncated=False,
            clean_text="",
            deleet_text="",
            decoded_segments=[],
            had_invisible_chars=False,
        )

    original_length = len(text)
    truncated = original_length > max_chars
    bounded = text[:max_chars]

    nfkc = unicodedata.normalize("NFKC", bounded)
    stripped, had_invisible = _strip_invisible_chars(nfkc)
    collapsed = re.sub(r"[ \t]+", " ", stripped).strip()
    deleet = collapsed.lower().translate(_LEET_MAP)
    decoded = _decode_base64_candidates(collapsed)

    return NormalizedText(
        original_length=original_length,
        truncated=truncated,
        clean_text=collapsed,
        deleet_text=deleet,
        decoded_segments=decoded,
        had_invisible_chars=had_invisible,
    )
