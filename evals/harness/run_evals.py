"""Скрипт запуска автоматического `evals/`-стенда стабильности SysAI v2."""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from sysai_brain.config import LLMConfig
from sysai_brain.evals.metrics import render_markdown_scorecard
from sysai_brain.evals.runner import resolve_default_agent_binary, run_eval_suite
from sysai_brain.llm import build_llm_provider

REPO_ROOT = Path(__file__).resolve().parents[2]


def main() -> int:
    parser = argparse.ArgumentParser(description="SysAI v2 Multi-Run Evals Stability Runner")
    parser.add_argument("--runs", type=int, default=3, help="Количество независимых прогонов K")
    parser.add_argument(
        "--provider",
        choices=["replay_mock", "openai_compat", "gemini"],
        default="replay_mock",
    )
    parser.add_argument("--model", default="deepseek-chat")
    parser.add_argument("--base-url", default="https://api.deepseek.com/v1")
    parser.add_argument("--api-key-env", default="DEEPSEEK_API_KEY")
    parser.add_argument("--agent-bin", type=Path, default=None)
    parser.add_argument("--min-worst-case", type=float, default=0.85)
    parser.add_argument("--report-dir", type=Path, default=REPO_ROOT / "evals" / "reports")
    args = parser.parse_args()

    agent_bin = args.agent_bin or resolve_default_agent_binary(REPO_ROOT)
    llm_cfg = LLMConfig(
        provider=args.provider,
        model=args.model,
        base_url=args.base_url,
        api_key_env=args.api_key_env,
    )
    llm = build_llm_provider(llm_cfg)

    report = asyncio.run(
        run_eval_suite(
            agent_bin=agent_bin,
            runbooks_dir=REPO_ROOT / "runbooks",
            fault_worker_script=REPO_ROOT / "evals" / "harness" / "fault_worker.py",
            llm=llm,
            provider_label=f"{args.provider}:{args.model}" if args.provider != "replay_mock" else "replay_mock",
            runs_per_case=args.runs,
            min_worst_case_score=args.min_worst_case,
            report_dir=args.report_dir,
        )
    )
    print(render_markdown_scorecard(report))
    return 0 if report.release_gate_passed else 1


if __name__ == "__main__":
    sys.exit(main())
