"""CLI-интерфейс `sysai` для инженеров и CI (Read-Only First + Human-in-the-Loop)."""

from __future__ import annotations

import asyncio
import io
import json
import sys
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from sysai_brain import __version__
from sysai_brain.approval import (
    ApprovalBroker,
    generate_ed25519_keypair,
    load_private_key,
    save_private_key,
)
from sysai_brain.config import BrainConfig
from sysai_brain.llm import build_llm_provider
from sysai_brain.orchestrator import InvestigationEngine
from sysai_brain.protocol import PROTOCOL_VERSION, CollectorKind
from sysai_brain.protocol.client import build_agent_client
from sysai_brain.runbooks import RunbookRegistry
from sysai_brain.storage import SQLiteStore

console = Console()

app = typer.Typer(
    name="sysai",
    help="SysAI v3 — Open-Source AI Ops / гибридный AI-технарь (Read-Only First + Policy-Gate).",
    no_args_is_help=True,
)
runbook_app = typer.Typer(help="Управление и валидация YAML Runbooks.")
host_app = typer.Typer(help="Read-Only диагностика целевых узлов.")
plan_app = typer.Typer(help="Просмотр, подтверждение и отклонение планов ремонта (HITL).")
mcp_app = typer.Typer(help="MCP-сервер SysAI v3.")
bot_app = typer.Typer(help="Telegram HITL-бот SysAI v3.")
eval_app = typer.Typer(help="Автоматический стенд оценки стабильности (multi-run + worst-case).")
remote_app = typer.Typer(
    help="Управление и аудит удалённых GUI-сессий (RustDesk/AnyDesk/RuDesktop)."
)

app.add_typer(runbook_app, name="runbook")
app.add_typer(host_app, name="host")
app.add_typer(plan_app, name="plan")
app.add_typer(mcp_app, name="mcp")
app.add_typer(bot_app, name="bot")
app.add_typer(eval_app, name="eval")
app.add_typer(remote_app, name="remote")


@app.callback()
def main_callback() -> None:
    """Точка входа CLI SysAI v3."""
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="replace")


@app.command("info")
def info() -> None:
    """Вывести версию `sysai-brain` и версию протокола."""
    payload = {
        "component": "sysai-brain",
        "version": __version__,
        "protocol_version": PROTOCOL_VERSION,
        "principle": "read_only_first",
    }
    typer.echo(json.dumps(payload, ensure_ascii=False, indent=2))


@app.command("keygen")
def keygen(
    out_private: Path = typer.Option(
        Path("./secrets/approver.ed25519.key"),
        help="Путь для сохранения приватного Ed25519 ключа оператора",
    ),
    key_id: str = typer.Option("operator-main", help="Идентификатор ключа для policy.toml"),
) -> None:
    """Сгенерировать Ed25519 ключевую пару для подписи ApprovalToken."""
    priv_b64, pub_b64 = generate_ed25519_keypair()
    save_private_key(out_private, priv_b64)
    console.print(f"[green]Приватный ключ сохранён:[/green] {out_private}")
    console.print("[bold]Добавьте в policy.toml на целевых узлах:[/bold]")
    console.print(f'[cyan]approver_public_keys = {{ "{key_id}" = "{pub_b64}" }}[/cyan]')


@runbook_app.command("list")
def runbook_list(
    directory: Path = typer.Option(Path("./runbooks"), "--dir", help="Каталог YAML runbooks"),
) -> None:
    """Показать загруженные Runbooks."""
    reg = RunbookRegistry.load_dir(directory)
    table = Table(title="SysAI v3 Runbooks")
    table.add_column("ID")
    table.add_column("Транспорт")
    table.add_column("Версия")
    table.add_column("ОС")
    table.add_column("Шагов RO")
    table.add_column("Название")
    for rb in reg.list_all():
        table.add_row(
            rb.id,
            rb.transport,
            rb.version,
            ", ".join(rb.os_targets),
            str(len(rb.read_only_steps)),
            rb.title,
        )
    console.print(table)


@runbook_app.command("validate")
def runbook_validate(
    directory: Path = typer.Option(Path("./runbooks"), "--dir", help="Каталог YAML runbooks"),
) -> None:
    """Строго провалидировать все YAML-файлы в каталоге runbooks."""
    reg = RunbookRegistry.load_dir(directory)
    count = len(reg.list_all())
    if count == 0:
        typer.echo(f"Предупреждение: в каталоге {directory} не найдено runbooks", err=True)
        raise typer.Exit(code=1)
    typer.echo(f"OK: провалидировано {count} runbooks в {directory}")


@host_app.command("check")
def host_check(
    host_id: str = typer.Argument(..., help="Идентификатор узла из brain.toml"),
    config: Path = typer.Option(Path("./configs/brain.example.toml"), "--config", "-c"),
) -> None:
    """Выполнить быстрый Read-Only чекап узла (`agent.info` + `sys.overview`)."""
    cfg = BrainConfig.from_file(config)
    host_cfg = cfg.get_host(host_id)

    async def _run() -> dict[str, object]:
        async with build_agent_client(host_cfg) as client:
            agent_info = await client.get_info()
            overview = await client.collect(CollectorKind.SYS_OVERVIEW, {})
            return {
                "agent_info": agent_info.model_dump(mode="json"),
                "overview": overview.model_dump(mode="json"),
            }

    res = asyncio.run(_run())
    typer.echo(json.dumps(res, ensure_ascii=False, indent=2))


@app.command("diagnose")
def diagnose(
    host_id: str = typer.Argument(..., help="Целевой узел из brain.toml"),
    symptom: str = typer.Argument(..., help="Описание симптома или инцидента"),
    config: Path = typer.Option(Path("./configs/brain.example.toml"), "--config", "-c"),
    runbook: str | None = typer.Option(None, "--runbook", "-r", help="Явный ID runbook"),
    as_json: bool = typer.Option(False, "--json", help="Вывести полный отчёт в JSON"),
) -> None:
    """Запустить Read-Only First расследование (без выполнения мутаций)."""
    cfg = BrainConfig.from_file(config)
    host_cfg = cfg.get_host(host_id)
    store = SQLiteStore(cfg.brain.db_path)
    runbooks = RunbookRegistry.load_dir(cfg.brain.runbooks_dir)
    llm = build_llm_provider(cfg.llm)
    engine = InvestigationEngine(
        store=store,
        runbooks=runbooks,
        llm=llm,
        approval_ttl_secs=cfg.brain.approval_ttl_secs,
        max_collect_steps=cfg.brain.max_collect_steps,
    )

    async def _run() -> object:
        async with build_agent_client(host_cfg) as client:
            return await engine.investigate(
                client=client,
                host_id=host_id,
                symptom=symptom,
                runbook_id=runbook,
            )

    report = asyncio.run(_run())
    if as_json:
        typer.echo(report.model_dump_json(indent=2))  # type: ignore[attr-defined]
        return

    from sysai_brain.orchestrator import InvestigationReport

    assert isinstance(report, InvestigationReport)
    console.print(
        f"[bold]Инцидент:[/bold] {report.incident_id} | [bold]Состояние:[/bold] {report.state}"
    )
    console.print(f"[bold]Диагноз:[/bold] {report.diagnosis.root_cause}")
    console.print(f"[bold]Доказательства:[/bold] {', '.join(report.diagnosis.cited_evidence_ids)}")
    if report.proposed_plan is not None:
        console.print(
            f"[yellow]Предложен план {report.proposed_plan.plan_id}[/yellow] "
            f"(статус: {report.proposed_plan.status}, action: {report.proposed_plan.plan.action.action_id}, "
            f"plan_hash: {report.proposed_plan.plan_hash[:16]}...)"
        )
        console.print(
            f"Для подтверждения выполните: [cyan]sysai plan approve {report.proposed_plan.plan_id} --config {config} --execute[/cyan]"
        )


@plan_app.command("list")
def plan_list(
    config: Path = typer.Option(Path("./configs/brain.example.toml"), "--config", "-c"),
    limit: int = typer.Option(20, help="Максимум записей"),
) -> None:
    """Показать историю планов ремонта."""
    cfg = BrainConfig.from_file(config)
    store = SQLiteStore(cfg.brain.db_path)
    table = Table(title="Планы ремонта SysAI v3")
    table.add_column("Plan ID")
    table.add_column("Хост")
    table.add_column("Действие")
    table.add_column("Статус")
    table.add_column("Истекает")
    for p in store.list_plans(limit=limit):
        table.add_row(p.plan_id, p.host_id, p.plan.action.action_id, p.status, p.expires_at)
    console.print(table)


@plan_app.command("show")
def plan_show(
    plan_id: str = typer.Argument(..., help="Идентификатор плана"),
    config: Path = typer.Option(Path("./configs/brain.example.toml"), "--config", "-c"),
) -> None:
    """Показать детальную карточку плана ремонта."""
    cfg = BrainConfig.from_file(config)
    store = SQLiteStore(cfg.brain.db_path)
    stored = store.get_plan(plan_id)
    typer.echo(stored.model_dump_json(indent=2))


@plan_app.command("approve")
def plan_approve(
    plan_id: str = typer.Argument(..., help="Идентификатор плана"),
    config: Path = typer.Option(Path("./configs/brain.example.toml"), "--config", "-c"),
    approver: str = typer.Option("operator:local", help="Идентификатор подтверждающего оператора"),
    execute: bool = typer.Option(
        False,
        "--execute",
        help="Сразу выполнить одобренный план на узле и запустить Read-Only Verify",
    ),
) -> None:
    """Подтвердить план ремонта (выпуск Ed25519 токена и опциональное выполнение)."""
    cfg = BrainConfig.from_file(config)
    store = SQLiteStore(cfg.brain.db_path)
    priv = load_private_key(cfg.approval.private_key_path)
    broker = ApprovalBroker(
        store=store,
        private_key=priv,
        key_id=cfg.approval.key_id,
        allowed_approvers=cfg.approval.allowed_approvers,
        ttl_secs=cfg.brain.approval_ttl_secs,
    )

    if not execute:
        updated, token = broker.approve_plan(plan_id, approver)
        typer.echo(
            json.dumps(
                {
                    "plan_id": updated.plan_id,
                    "status": updated.status,
                    "token_id": token.payload.token_id,
                    "expires_at": token.payload.expires_at,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return

    stored = store.get_plan(plan_id)
    host_cfg = cfg.get_host(stored.host_id)
    runbooks = RunbookRegistry.load_dir(cfg.brain.runbooks_dir)
    llm = build_llm_provider(cfg.llm)
    engine = InvestigationEngine(
        store=store,
        runbooks=runbooks,
        llm=llm,
        approval_broker=broker,
        approval_ttl_secs=cfg.brain.approval_ttl_secs,
    )

    async def _exec() -> object:
        async with build_agent_client(host_cfg) as client:
            return await engine.approve_and_execute(
                client=client,
                plan_id=plan_id,
                approver_id=approver,
            )

    report = asyncio.run(_exec())
    typer.echo(report.model_dump_json(indent=2))  # type: ignore[attr-defined]


@plan_app.command("reject")
def plan_reject(
    plan_id: str = typer.Argument(..., help="Идентификатор плана"),
    config: Path = typer.Option(Path("./configs/brain.example.toml"), "--config", "-c"),
    approver: str = typer.Option("operator:local", help="Идентификатор оператора"),
) -> None:
    """Отклонить ожидающий план ремонта."""
    cfg = BrainConfig.from_file(config)
    store = SQLiteStore(cfg.brain.db_path)
    priv = load_private_key(cfg.approval.private_key_path)
    broker = ApprovalBroker(
        store=store,
        private_key=priv,
        key_id=cfg.approval.key_id,
        allowed_approvers=cfg.approval.allowed_approvers,
    )
    updated = broker.reject_plan(plan_id, approver)
    typer.echo(json.dumps({"plan_id": updated.plan_id, "status": updated.status}, indent=2))


@mcp_app.command("serve")
def mcp_serve(
    config: Path = typer.Option(Path("./configs/brain.example.toml"), "--config", "-c"),
) -> None:
    """Запустить MCP-сервер SysAI v3 поверх stdio."""
    from sysai_brain.mcp_server import build_fastmcp_server

    cfg = BrainConfig.from_file(config)
    mcp = build_fastmcp_server(cfg)
    mcp.run()


def build_telegram_bot_from_config(
    cfg: BrainConfig,
    sender: object,
    *,
    use_mock_remote: bool = False,
) -> object:
    """Собирает `TelegramHitlBot` (Transport A + автоподключение Transport B при `remote_gui.enabled`)."""
    from typing import cast

    from sysai_brain.interfaces.telegram.bot import TelegramApiSender, TelegramHitlBot
    from sysai_brain.remote_gui import RemoteSessionOrchestrator, build_remote_orchestrator

    store = SQLiteStore(cfg.brain.db_path)
    runbooks = RunbookRegistry.load_dir(cfg.brain.runbooks_dir)
    llm = build_llm_provider(cfg.llm)
    priv = load_private_key(cfg.approval.private_key_path)

    approvers = list(cfg.approval.allowed_approvers)
    for uid in cfg.telegram.allowed_user_ids:
        tg_actor = f"telegram:{uid}"
        if tg_actor not in approvers:
            approvers.append(tg_actor)

    broker = ApprovalBroker(
        store=store,
        private_key=priv,
        key_id=cfg.approval.key_id,
        allowed_approvers=approvers,
        ttl_secs=cfg.brain.approval_ttl_secs,
    )
    engine = InvestigationEngine(
        store=store,
        runbooks=runbooks,
        llm=llm,
        approval_broker=broker,
        approval_ttl_secs=cfg.brain.approval_ttl_secs,
    )

    remote_orch: RemoteSessionOrchestrator | None = None
    if cfg.remote_gui.enabled:
        remote_orch = build_remote_orchestrator(
            cfg,
            private_key=priv,
            use_mock=use_mock_remote,
        )

    return TelegramHitlBot(
        config=cfg,
        store=store,
        engine=engine,
        broker=broker,
        sender=cast(TelegramApiSender, sender),
        remote_orchestrator=remote_orch,
    )


@bot_app.command("serve")
def bot_serve(
    config: Path = typer.Option(Path("./configs/brain.example.toml"), "--config", "-c"),
) -> None:
    """Запустить Telegram HITL-бота (long-polling, Transport A + Transport B)."""
    import os
    from typing import cast

    from sysai_brain.interfaces.telegram.bot import HttpxTelegramSender, TelegramHitlBot

    cfg = BrainConfig.from_file(config)
    token = os.environ.get(cfg.telegram.bot_token_env, "").strip()
    if not token:
        typer.echo(
            f"Ошибка: не задана переменная окружения {cfg.telegram.bot_token_env}",
            err=True,
        )
        raise typer.Exit(code=1)

    sender = HttpxTelegramSender(token)
    bot = cast(TelegramHitlBot, build_telegram_bot_from_config(cfg, sender))
    asyncio.run(bot.run_polling(sender))


@eval_app.command("run")
def eval_run(
    runs: int = typer.Option(3, "--runs", "-k", min=1, max=20, help="Число независимых прогонов K"),
    provider: str = typer.Option(
        "replay_mock", "--provider", help="replay_mock | openai_compat | gemini"
    ),
    model: str = typer.Option("deepseek-chat", "--model", help="Модель LLM"),
    base_url: str = typer.Option("https://api.deepseek.com/v1", "--base-url"),
    api_key_env: str = typer.Option("DEEPSEEK_API_KEY", "--api-key-env"),
    repo_root: Path = typer.Option(Path(".."), "--repo-root", help="Корень репозитория SysAI"),
    agent_bin: Path | None = typer.Option(None, "--agent-bin", help="Путь к бинарнику sysai-agent"),
    min_worst_case: float = typer.Option(
        0.85, "--min-worst-case", help="Минимальный порог worst-case"
    ),
    report_dir: Path | None = typer.Option(None, "--report-dir", help="Каталог сохранения отчётов"),
) -> None:
    """Запустить воспроизводимый `evals/`-стенд (K прогонов на кейс, метрики pass^k и worst-case)."""
    from typing import Literal, cast

    from sysai_brain.config import LLMConfig
    from sysai_brain.evals import render_markdown_scorecard, run_eval_suite
    from sysai_brain.evals.runner import resolve_default_agent_binary

    root = repo_root.resolve()
    resolved_bin = agent_bin or resolve_default_agent_binary(root)
    prov_lit = cast(Literal["replay_mock", "openai_compat", "gemini"], provider)
    llm = build_llm_provider(
        LLMConfig(
            provider=prov_lit,
            model=model,
            base_url=base_url,
            api_key_env=api_key_env,
        )
    )
    out_dir = report_dir or (root / "evals" / "reports")
    report = asyncio.run(
        run_eval_suite(
            agent_bin=resolved_bin,
            runbooks_dir=root / "runbooks",
            fault_worker_script=root / "evals" / "harness" / "fault_worker.py",
            llm=llm,
            provider_label=f"{provider}:{model}" if provider != "replay_mock" else "replay_mock",
            runs_per_case=runs,
            min_worst_case_score=min_worst_case,
            report_dir=out_dir,
        )
    )
    typer.echo(render_markdown_scorecard(report))
    if not report.release_gate_passed:
        raise typer.Exit(code=1)


@remote_app.command("audit-verify")
def remote_audit_verify(
    log: Path = typer.Option(
        Path("./sysai-remote-audit.jsonl"),
        "--log",
        help="Путь к JSONL журналу аудита удалённых GUI-сессий",
    ),
) -> None:
    """Проверить целостность SHA-256 hash-chain журнала удалённых GUI-сессий."""
    from sysai_brain.remote_gui import verify_remote_audit_file

    report = verify_remote_audit_file(log)
    typer.echo(report.model_dump_json(indent=2))
    if not report.valid:
        raise typer.Exit(code=1)


@remote_app.command("providers")
def remote_providers() -> None:
    """Показать зарегистрированные Remote GUI провайдеры и их статус в локальном PATH."""
    from sysai_brain.remote_gui import DEFAULT_PROVIDERS, resolve_provider_executable

    table = Table(title="SysAI v3 Remote GUI Providers")
    table.add_column("ID")
    table.add_column("Провайдер")
    table.add_column("Open-Source")
    table.add_column("Env Override")
    table.add_column("Обнаружен локально")
    for pid, spec in DEFAULT_PROVIDERS.items():
        exe = resolve_provider_executable(spec)
        table.add_row(
            pid,
            spec.display_name,
            "yes" if spec.open_source else "no",
            spec.env_exe_var,
            exe or "не найден",
        )
    console.print(table)


@remote_app.command("inspect")
def remote_inspect(
    target_id: str = typer.Argument(
        "",
        help="ID/IP удалённого ПК (необязателен при --attach-running)",
    ),
    provider: str = typer.Option(
        "rustdesk",
        "--provider",
        "-p",
        help="Remote GUI провайдер: rustdesk | anydesk | rudesktop",
    ),
    symptom: str = typer.Option(
        ...,
        "--symptom",
        "-s",
        help="Описание симптома пользователя для Read-Only диагностики",
    ),
    platform: str = typer.Option(
        "windows",
        "--platform",
        help="ОС удалённого ПК: windows | macos | linux",
    ),
    config: Path | None = typer.Option(
        None,
        "--config",
        "-c",
        help="Путь к brain.toml (если не задан — используются безопасные дефолты)",
    ),
    out_png: Path = typer.Option(
        Path("./remote_inspect_redacted.png"),
        "--out-png",
        help="Путь для сохранения замазанного PNG после VisualPrivacyRedactor",
    ),
    mock: bool = typer.Option(
        False,
        "--mock",
        help="Использовать MockRemoteGuiBackend (для тестов/CI без живого ПК)",
    ),
    attach_running: bool = typer.Option(
        False,
        "--attach-running",
        help="Привязаться к уже открытому окну провайдера (Windows) без нового connect",
    ),
    keep_open: bool = typer.Option(
        False,
        "--keep-open",
        help="Не вызывать disconnect после завершения Read-Only инспекции",
    ),
) -> None:
    """Read-Only инспекция удалённого экрана: захват, Privacy Redactor, OCR и JSON-диагноз без мутаций."""
    from typing import cast

    from sysai_brain.remote_gui import (
        DEFAULT_PROVIDERS,
        MockRemoteMachineState,
        RemotePlatform,
        build_remote_orchestrator,
    )

    prov_clean = provider.strip().lower()
    if prov_clean not in DEFAULT_PROVIDERS:
        typer.echo(
            f"Ошибка: неизвестный провайдер '{provider}' (ожидается rustdesk|anydesk|rudesktop)",
            err=True,
        )
        raise typer.Exit(code=2)
    plat_clean = platform.strip().lower()
    if plat_clean not in {"windows", "macos", "linux"}:
        typer.echo(f"Ошибка: неизвестная ОС '{platform}' (ожидается windows|macos|linux)", err=True)
        raise typer.Exit(code=2)
    if not attach_running and not target_id.strip():
        typer.echo("Ошибка: укажите target_id или флаг --attach-running", err=True)
        raise typer.Exit(code=2)
    if attach_running and mock:
        typer.echo("Ошибка: --attach-running нельзя комбинировать с --mock", err=True)
        raise typer.Exit(code=2)

    cfg = BrainConfig.from_file(config) if config is not None else BrainConfig()
    if config is None:
        default_rb = Path("./runbooks")
        if not default_rb.is_dir() and Path("../runbooks").is_dir():
            cfg.brain.runbooks_dir = Path("../runbooks")

    mock_state: MockRemoteMachineState | None = None
    if mock:
        sym_low = symptom.lower()
        mock_state = MockRemoteMachineState(
            audio_muted=("звук" in sym_low or "audio" in sym_low),
            printer_spooler_status="stopped"
            if ("принтер" in sym_low or "spooler" in sym_low)
            else "running",
            printer_offline=("принтер" in sym_low or "spooler" in sym_low),
            disk_c_free_gb=2.1 if ("диск" in sym_low or "temp" in sym_low) else 42.0,
            dns_broken=("dns" in sym_low or "госуслуг" in sym_low),
            app_1c_frozen=("1с" in sym_low or "1c" in sym_low),
            uac_prompt_visible=("uac" in sym_low),
        )

    orch = build_remote_orchestrator(
        cfg,
        use_mock=mock,
        mock_state=mock_state,
        read_only_ephemeral_key=True,
    )
    prov_id = prov_clean
    plat_id = cast(RemotePlatform, plat_clean)

    async def _run() -> dict[str, object]:
        if attach_running:
            report = await orch.attach_and_inspect(
                provider=prov_id,
                symptom=symptom,
                remote_platform=plat_id,
                actor="cli:remote_inspect",
            )
        else:
            report = await orch.connect_and_inspect(
                provider=prov_id,
                target_id=target_id,
                symptom=symptom,
                remote_platform=plat_id,
                actor="cli:remote_inspect",
            )
        try:
            out_png.parent.mkdir(parents=True, exist_ok=True)
            out_png.write_bytes(report.redacted_frame.redacted_png_bytes)
            return {
                "read_only": True,
                "session": report.session.model_dump(mode="json"),
                "capture_id": report.capture_id,
                "runbook_id": report.runbook_id,
                "state": report.state,
                "ui_elements_count": report.ui_elements_count,
                "redacted_png_path": str(out_png),
                "privacy": {
                    "redacted_sha256": report.redacted_frame.redacted_sha256,
                    "redacted_regions_count": report.redacted_frame.redacted_regions_count,
                    "redacted_text_count": report.redacted_frame.redacted_text_count,
                    "privacy_flags": report.redacted_frame.privacy_flags,
                    "blocked_app_category": report.redacted_frame.blocked_app_category,
                    "cleaned_ocr_preview": report.redacted_frame.cleaned_ocr_text[:600],
                },
                "diagnosis": report.diagnosis.model_dump(mode="json"),
                "proposed_plan": (
                    report.proposed_plan.model_dump(mode="json")
                    if report.proposed_plan is not None
                    else None
                ),
                "audit_entry_hash": report.audit_entry_hash,
            }
        finally:
            if not keep_open:
                await orch.disconnect_session(
                    session_id=report.session.session_id,
                    actor="cli:remote_inspect",
                )

    result = asyncio.run(_run())
    typer.echo(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    app()
