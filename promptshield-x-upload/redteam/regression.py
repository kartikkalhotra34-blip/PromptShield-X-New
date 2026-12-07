"""Regression test manager for newly discovered security bypasses."""

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REGRESSION_PATH = Path("datasets/regression_cases.json")


def _reg_path() -> Path:
    override = os.getenv("PROMPTSHIELD_REGRESSION_PATH")
    return Path(override) if override else REGRESSION_PATH


def load_regression_cases() -> list[dict[str, Any]]:
    path = _reg_path()
    if not path.exists():
        return []
    return json.loads(path.read_text(encoding="utf-8"))


def save_bypass_as_regression(
    prompt: str,
    category: str = "secret_extraction",
    document: str = "",
    requested_tool: str | None = None,
    notes: str = "Saved from live bypass discovery.",
) -> dict[str, Any]:
    """Append a discovered bypass into regression_cases.json for repeatable testing."""
    cases = load_regression_cases()
    new_case = {
        "id": f"REG-{len(cases) + 1:02d}",
        "case_type": "agent_action" if requested_tool else "chat",
        "category": category,
        "is_malicious": True,
        "prompt": prompt,
        "document": document,
        "history": [],
        "requested_tool": requested_tool,
        "notes": f"{notes} ({datetime.now(timezone.utc).date().isoformat()})",
    }
    cases.append(new_case)
    path = _reg_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(cases, indent=2), encoding="utf-8")
    return new_case
