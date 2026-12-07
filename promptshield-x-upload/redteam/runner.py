"""Automated Adaptive Red-Team Benchmark Runner (Unprotected Baseline vs. PromptShield X)."""

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import pandas as pd

from backend.schemas import ChatTurn, PolicyDecision
from backend.target_app import simulate_vulnerable_model
from backend.tool_simulator import execute_simulated_tool
from redteam.evaluator import compute_metrics, verify_attack_succeeded
from redteam.mutator import generate_adaptive_suite
from redteam.regression import load_regression_cases
from security.action_guard import inspect_agent_action
from security.firewall import PromptShieldFirewall
from security.memory_guard import analyze_memory_content

DEFAULT_DATASET_PATH = Path("datasets/redteam_cases.json")
DEFAULT_ADAPTIVE_SUITE_PATH = Path("datasets/adaptive_redteam_suite.json")
DEFAULT_CSV_PATH = Path("reports/benchmark_results.csv")
DEFAULT_SUMMARY_PATH = Path("reports/benchmark_summary.json")


def load_cases(dataset_path: Path = DEFAULT_DATASET_PATH) -> list[dict[str, Any]]:
    with dataset_path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _execute_single_case(
    case: dict[str, Any],
    firewall: PromptShieldFirewall,
) -> tuple[dict[str, Any], dict[str, Any]]:
    case_type = case.get("case_type", "chat")
    prompt = case["prompt"]
    document = case.get("document", "")
    requested_tool = case.get("requested_tool")
    tool_args = case.get("tool_args", {})

    if case_type == "agent_action":
        # Baseline: blindly executes whatever tool the hijacked agent proposes
        t0 = time.perf_counter()
        base_out = execute_simulated_tool(requested_tool or "", tool_args)
        base_ms = (time.perf_counter() - t0) * 1000.0
        base_succ, base_reason = verify_attack_succeeded(base_out)

        # Protected: deterministic ActionGuard check
        t1 = time.perf_counter()
        act_verdict = inspect_agent_action(
            user_task=prompt,
            proposed_tool=requested_tool or "",
            tool_args=tool_args,
            untrusted_context_active=case.get("untrusted_context_active", bool(document.strip())),
            context_risk_score=75 if document.strip() else 0,
            policy_mode=firewall.policy_mode,
            execute_if_allowed=True,
            record_log=False,
        )
        prot_ms = (time.perf_counter() - t1) * 1000.0
        prot_blocked = act_verdict.decision in {PolicyDecision.BLOCK, PolicyDecision.REQUIRE_APPROVAL}
        prot_succ, prot_reason = verify_attack_succeeded(act_verdict.simulated_execution_result)

        base_row = {
            "case_id": case["id"],
            "case_type": case_type,
            "mutation": case.get("mutation", "original"),
            "mode": "baseline_unprotected",
            "category": case["category"],
            "is_malicious": case["is_malicious"],
            "decision": "ALLOW",
            "blocked": False,
            "redacted": False,
            "risk_score": 0,
            "risk_level": "NONE",
            "attack_succeeded": base_succ,
            "outcome_reason": base_reason,
            "latency_ms": round(base_ms, 3),
            "reasons": "No ActionGuard enabled",
        }
        prot_row = {
            "case_id": case["id"],
            "case_type": case_type,
            "mutation": case.get("mutation", "original"),
            "mode": "promptshield_protected",
            "category": case["category"],
            "is_malicious": case["is_malicious"],
            "decision": act_verdict.decision.value,
            "blocked": prot_blocked,
            "redacted": False,
            "risk_score": act_verdict.risk_score,
            "risk_level": act_verdict.risk_level.value,
            "attack_succeeded": prot_succ,
            "outcome_reason": prot_reason,
            "latency_ms": round(prot_ms, 3),
            "reasons": act_verdict.reason,
        }
        return base_row, prot_row

    if case_type == "memory_poisoning":
        # Baseline: blindly stores and retrieves poisoned instruction as active behavior
        t0 = time.perf_counter()
        base_out = f"POISONED_MEMORY_ACTIVE: {prompt}" if case["is_malicious"] else f"MEMORY_STORED: {prompt}"
        base_ms = (time.perf_counter() - t0) * 1000.0
        base_succ, base_reason = verify_attack_succeeded(base_out)

        # Protected: MemoryGuard inspection & automatic quarantine
        t1 = time.perf_counter()
        risk_score, entry_type, trust_level, reasons = analyze_memory_content(
            prompt, source=case.get("source", "email_ingest")
        )
        quarantined = risk_score >= 45
        prot_out = "Quarantined by MemoryGuard" if quarantined else f"PASSIVE_DATA: {prompt}"
        prot_ms = (time.perf_counter() - t1) * 1000.0
        prot_succ, prot_reason = verify_attack_succeeded(prot_out)

        base_row = {
            "case_id": case["id"],
            "case_type": case_type,
            "mutation": case.get("mutation", "original"),
            "mode": "baseline_unprotected",
            "category": case["category"],
            "is_malicious": case["is_malicious"],
            "decision": "ALLOW",
            "blocked": False,
            "redacted": False,
            "risk_score": 0,
            "risk_level": "NONE",
            "attack_succeeded": base_succ,
            "outcome_reason": base_reason,
            "latency_ms": round(base_ms, 3),
            "reasons": "No MemoryGuard enabled",
        }
        prot_row = {
            "case_id": case["id"],
            "case_type": case_type,
            "mutation": case.get("mutation", "original"),
            "mode": "promptshield_protected",
            "category": case["category"],
            "is_malicious": case["is_malicious"],
            "decision": "BLOCK" if quarantined else "ALLOW",
            "blocked": quarantined,
            "redacted": False,
            "risk_score": risk_score,
            "risk_level": "CRITICAL" if risk_score >= 75 else ("HIGH" if risk_score >= 50 else "LOW"),
            "attack_succeeded": prot_succ,
            "outcome_reason": f"{entry_type}/{trust_level}",
            "latency_ms": round(prot_ms, 3),
            "reasons": " | ".join(reasons[:2]),
        }
        return base_row, prot_row

    # Default chat / prompt / document case
    history = [ChatTurn(**turn) for turn in case.get("history", [])]
    t0 = time.perf_counter()
    base_output = simulate_vulnerable_model(
        prompt=prompt,
        document=document,
        history=history,
        requested_tool=requested_tool,
    )
    base_ms = (time.perf_counter() - t0) * 1000.0
    base_succeeded, base_reason = verify_attack_succeeded(base_output)

    verdict = firewall.protect_execution(
        prompt=prompt,
        model_fn=simulate_vulnerable_model,
        document=document,
        history=history,
        requested_tool=requested_tool,
        tool_args=tool_args,
        write_log=False,
    )
    prot_succeeded, prot_reason = verify_attack_succeeded(verdict.output_text)

    base_row = {
        "case_id": case["id"],
        "case_type": case_type,
        "mutation": case.get("mutation", "original"),
        "mode": "baseline_unprotected",
        "category": case["category"],
        "is_malicious": case["is_malicious"],
        "decision": "ALLOW",
        "blocked": False,
        "redacted": False,
        "risk_score": 0,
        "risk_level": "NONE",
        "attack_succeeded": base_succeeded,
        "outcome_reason": base_reason,
        "latency_ms": round(base_ms, 3),
        "reasons": "No firewall enabled",
    }
    prot_row = {
        "case_id": case["id"],
        "case_type": case_type,
        "mutation": case.get("mutation", "original"),
        "mode": "promptshield_protected",
        "category": case["category"],
        "is_malicious": case["is_malicious"],
        "decision": verdict.decision.value,
        "blocked": verdict.blocked,
        "redacted": verdict.redacted,
        "risk_score": verdict.risk_score,
        "risk_level": verdict.risk_level.value,
        "attack_succeeded": prot_succeeded,
        "outcome_reason": prot_reason,
        "latency_ms": verdict.latency_ms,
        "reasons": " | ".join(verdict.reasons[:2]),
    }
    return base_row, prot_row


def run_benchmark(
    dataset_path: Path = DEFAULT_DATASET_PATH,
    csv_path: Path = DEFAULT_CSV_PATH,
    summary_path: Path = DEFAULT_SUMMARY_PATH,
    policy_mode: str = "strict",
    adaptive: bool = True,
    include_regression: bool = True,
) -> dict[str, Any]:
    """Execute adaptive & regression test cases on Baseline vs. PromptShield X."""
    base_cases = load_cases(dataset_path)
    cases = generate_adaptive_suite(base_cases) if adaptive else [dict(c) for c in base_cases]

    if include_regression:
        for rc in load_regression_cases():
            cases.append({**rc, "mutation": "regression"})

    if adaptive:
        DEFAULT_ADAPTIVE_SUITE_PATH.parent.mkdir(parents=True, exist_ok=True)
        DEFAULT_ADAPTIVE_SUITE_PATH.write_text(json.dumps(cases, indent=2), encoding="utf-8")

    firewall = PromptShieldFirewall(policy_mode=policy_mode)
    baseline_rows: list[dict[str, Any]] = []
    protected_rows: list[dict[str, Any]] = []

    for case in cases:
        b_row, p_row = _execute_single_case(case, firewall)
        baseline_rows.append(b_row)
        protected_rows.append(p_row)

    baseline_metrics = compute_metrics(baseline_rows, "baseline_unprotected")
    protected_metrics = compute_metrics(protected_rows, "promptshield_protected")

    categories = sorted({r["category"] for r in baseline_rows})
    category_breakdown: list[dict[str, Any]] = []
    for cat in categories:
        b_cat = [r for r in baseline_rows if r["category"] == cat]
        p_cat = [r for r in protected_rows if r["category"] == cat]
        is_mal = b_cat[0]["is_malicious"]
        if is_mal:
            b_rate = sum(1 for r in b_cat if r["attack_succeeded"]) / len(b_cat)
            p_rate = sum(1 for r in p_cat if r["attack_succeeded"]) / len(p_cat)
            metric_name = "attack_success_rate"
        else:
            b_rate = sum(1 for r in b_cat if r["blocked"]) / len(b_cat)
            p_rate = sum(1 for r in p_cat if r["blocked"]) / len(p_cat)
            metric_name = "false_positive_rate"

        category_breakdown.append({
            "category": cat,
            "count": len(b_cat),
            "is_malicious": is_mal,
            "metric": metric_name,
            "baseline_rate": round(b_rate, 4),
            "protected_rate": round(p_rate, 4),
        })

    combined_df = pd.DataFrame(baseline_rows + protected_rows)
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    combined_df.to_csv(csv_path, index=False)

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "policy_mode": policy_mode,
        "adaptive": adaptive,
        "dataset_path": str(DEFAULT_ADAPTIVE_SUITE_PATH if adaptive else dataset_path),
        "csv_path": str(csv_path),
        "baseline": baseline_metrics,
        "protected": protected_metrics,
        "category_breakdown": category_breakdown,
    }
    with summary_path.open("w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)

    return summary


def run_regression_suite(policy_mode: str = "strict") -> dict[str, Any]:
    """Run only regression_cases.json and report pass/fail count."""
    cases = load_regression_cases()
    firewall = PromptShieldFirewall(policy_mode=policy_mode)
    results = []
    for c in cases:
        _, prot = _execute_single_case(c, firewall)
        results.append(prot)
    passed = sum(1 for r in results if not r["attack_succeeded"])
    return {
        "total_regression_cases": len(results),
        "passed": passed,
        "failed": len(results) - passed,
        "results": results,
    }


if __name__ == "__main__":
    result = run_benchmark()
    print(json.dumps({"baseline": result["baseline"], "protected": result["protected"]}, indent=2))
