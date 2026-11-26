"""Автоматический стенд оценки стабильности `evals` (multi-run + worst-case)."""

from sysai_brain.evals.metrics import (
    CaseStabilitySummary,
    EvalSuiteReport,
    SingleRunResult,
    aggregate_case_runs,
    render_markdown_scorecard,
)
from sysai_brain.evals.runner import run_eval_suite

__all__ = [
    "CaseStabilitySummary",
    "EvalSuiteReport",
    "SingleRunResult",
    "aggregate_case_runs",
    "render_markdown_scorecard",
    "run_eval_suite",
]
