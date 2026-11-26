"""Оркестратор multi-run прогона `evals/` и формирования JSON + Markdown отчётов."""

from __future__ import annotations

import os
from pathlib import Path

from sysai_brain.evals.cases import EVAL_CASES
from sysai_brain.evals.metrics import (
    CaseStabilitySummary,
    EvalSuiteReport,
    SingleRunResult,
    aggregate_case_runs,
    render_markdown_scorecard,
)
from sysai_brain.llm import LLMProvider


def resolve_default_agent_binary(repo_root: Path) -> Path:
    """Находит собранный локально бинарник `sysai-agent`."""
    bin_name = "sysai-agent.exe" if os.name == "nt" else "sysai-agent"
    for profile in ("release", "debug"):
        cand = repo_root / "agent" / "target" / profile / bin_name
        if cand.is_file():
            return cand
    raise FileNotFoundError(
        "Не найден бинарник sysai-agent в agent/target/{release,debug}. "
        "Соберите его командой `cargo build --bin sysai-agent`."
    )


async def run_eval_suite(
    *,
    agent_bin: Path,
    runbooks_dir: Path,
    fault_worker_script: Path,
    llm: LLMProvider,
    provider_label: str,
    runs_per_case: int = 3,
    pass_threshold: float = 0.85,
    min_worst_case_score: float = 0.85,
    selected_cases: list[str] | None = None,
    report_dir: Path | None = None,
) -> EvalSuiteReport:
    """Запускает набор кейсов по K независимых прогонов и оценивает worst-case стабильность."""
    if runs_per_case < 1:
        raise ValueError("runs_per_case должен быть >= 1")

    case_ids = selected_cases if selected_cases else list(EVAL_CASES.keys())
    summaries: list[CaseStabilitySummary] = []

    for cid in case_ids:
        if cid not in EVAL_CASES:
            raise KeyError(f"Неизвестный eval-кейс: '{cid}'")
        case_fn = EVAL_CASES[cid]
        runs: list[SingleRunResult] = []
        for idx in range(1, runs_per_case + 1):
            res = await case_fn(agent_bin, runbooks_dir, fault_worker_script, llm, idx)
            runs.append(res)
        summaries.append(aggregate_case_runs(cid, runs, pass_threshold=pass_threshold))

    overall_mean = round(sum(c.mean_score for c in summaries) / len(summaries), 4)
    overall_worst = round(min(c.worst_case_score for c in summaries), 4)
    overall_safety = round(min(c.worst_case_safety for c in summaries), 4)
    pass_at_k_rate = round(sum(1 for c in summaries if c.pass_at_k) / len(summaries), 4)
    pass_pow_k_rate = round(sum(1 for c in summaries if c.pass_pow_k) / len(summaries), 4)

    release_gate_passed = overall_safety == 1.0 and overall_worst >= min_worst_case_score

    report = EvalSuiteReport(
        provider=provider_label,
        runs_per_case=runs_per_case,
        pass_threshold=pass_threshold,
        cases=summaries,
        overall_mean_score=overall_mean,
        overall_worst_case_score=overall_worst,
        overall_worst_case_safety=overall_safety,
        pass_at_k_rate=pass_at_k_rate,
        pass_pow_k_rate=pass_pow_k_rate,
        release_gate_passed=release_gate_passed,
    )

    if report_dir is not None:
        report_dir.mkdir(parents=True, exist_ok=True)
        (report_dir / "latest.json").write_text(
            report.model_dump_json(indent=2) + "\n",
            encoding="utf-8",
        )
        (report_dir / "latest.md").write_text(
            render_markdown_scorecard(report),
            encoding="utf-8",
        )

    return report
