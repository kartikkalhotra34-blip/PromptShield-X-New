"""Pytest fixtures to isolate runtime logs, memory stores, and approval queues during tests."""

from pathlib import Path
import pytest


@pytest.fixture(autouse=True)
def isolate_runtime_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep production reports/ clean when running automated tests."""
    monkeypatch.setenv("PROMPTSHIELD_LOG_PATH", str(tmp_path / "threat_logs.jsonl"))
    monkeypatch.setenv("PROMPTSHIELD_ACTION_LOG_PATH", str(tmp_path / "action_logs.jsonl"))
    monkeypatch.setenv("PROMPTSHIELD_APPROVALS_PATH", str(tmp_path / "pending_approvals.json"))
    monkeypatch.setenv("PROMPTSHIELD_MEMORY_PATH", str(tmp_path / "memory_store.json"))
    monkeypatch.setenv("PROMPTSHIELD_MEMORY_AUDIT_PATH", str(tmp_path / "memory_audit.jsonl"))
    monkeypatch.setenv("PROMPTSHIELD_REGRESSION_PATH", str(tmp_path / "regression_cases.json"))
