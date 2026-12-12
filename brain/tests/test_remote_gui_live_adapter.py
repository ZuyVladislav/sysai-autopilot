"""Юнит-тесты живого OS-адаптера Transport B (Win32 DPI/SendInput, WinRT OCR, CLI, bot serve, MCP)."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path
from typing import Any, cast

import pytest
from PIL import Image, ImageDraw, ImageFont
from typer.testing import CliRunner

from sysai_brain.approval import generate_ed25519_keypair, save_private_key
from sysai_brain.cli import app as cli_app
from sysai_brain.cli import build_telegram_bot_from_config
from sysai_brain.config import (
    ApprovalConfig,
    BrainConfig,
    BrainCoreConfig,
    RemoteGuiConfig,
    TelegramConfig,
)
from sysai_brain.interfaces.telegram.bot import TelegramHitlBot
from sysai_brain.llm import ReplayMockProvider
from sysai_brain.mcp_server import SysAIMcpToolset, build_fastmcp_server
from sysai_brain.remote_gui import (
    BoundWindow,
    GuiClickAction,
    GuiPressKeyAction,
    GuiRecipeAction,
    GuiTypeTextAction,
    LocalCliRemoteGuiBackend,
    MockRemoteGuiBackend,
    MockRemoteMachineState,
    ScreenRect,
    ViewportBox,
    extract_local_ocr_text,
    parse_key_combo_to_vks,
    run_windows_winrt_ocr,
    sanitize_window_title,
    screen_xy_to_sendinput_abs,
    verify_remote_audit_file,
    viewport_uv_to_screen_xy,
)
from sysai_brain.runbooks import RunbookRegistry
from sysai_brain.storage import SQLiteStore

REPO_ROOT = Path(__file__).resolve().parents[2]
RUNBOOKS_DIR = REPO_ROOT / "runbooks"


def _make_sample_png(
    width: int = 640,
    height: int = 360,
    *,
    bg: tuple[int, int, int] = (235, 240, 248),
    accent: tuple[int, int, int] = (40, 90, 160),
    letterbox: bool = True,
) -> bytes:
    img = Image.new("RGB", (width, height), (8, 8, 8) if letterbox else bg)
    draw = ImageDraw.Draw(img)
    px, py = (40, 28) if letterbox else (0, 0)
    draw.rectangle([px, py, width - px - 1, height - py - 1], fill=bg)
    draw.rectangle([px + 30, py + 30, px + 240, py + 85], fill=accent, outline=(20, 20, 20))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


class FakeWin32Driver:
    """Тестовый двойник `Win32DesktopDriver` для проверки fail-closed логики на любой ОС."""

    def __init__(self, bound: BoundWindow) -> None:
        self.bound = bound
        self.window_valid = True
        self.focus_ok = True
        self.fail_capture_after_calls: int | None = None
        self.capture_calls = 0
        self.clicks: list[tuple[int, int, str, bool]] = []
        self.scrolls: list[tuple[int, int, int, int]] = []
        self.keys: list[str] = []
        self.texts: list[str] = []

    def list_provider_windows(
        self,
        process_names: tuple[str, ...],
        *,
        preferred_pid: int | None = None,
        min_width: int = 320,
        min_height: int = 240,
    ) -> list[BoundWindow]:
        _ = (process_names, preferred_pid, min_width, min_height)
        return [self.bound] if self.window_valid else []

    def validate_window(self, bound: BoundWindow) -> BoundWindow | None:
        _ = bound
        return self.bound if self.window_valid else None

    def capture_window_png(self, bound: BoundWindow) -> tuple[bytes, ScreenRect, str]:
        self.capture_calls += 1
        if (
            self.fail_capture_after_calls is not None
            and self.capture_calls >= self.fail_capture_after_calls
        ):
            raise RuntimeError("Имитация обрыва GDI-захвата после ввода")
        accent = (30, 170, 60) if self.capture_calls > 1 else (200, 40, 40)
        return _make_sample_png(accent=accent), bound.client_rect, "print_window"

    def focus_window_and_verify(self, target_hwnd: int) -> bool:
        _ = target_hwnd
        return self.focus_ok

    def send_mouse_click(
        self,
        screen_x: int,
        screen_y: int,
        *,
        button: str = "left",
        double_click: bool = False,
    ) -> None:
        self.clicks.append((screen_x, screen_y, button, double_click))

    def send_mouse_scroll(self, screen_x: int, screen_y: int, delta_x: int, delta_y: int) -> None:
        self.scrolls.append((screen_x, screen_y, delta_x, delta_y))

    def send_key_combo(self, key_spec: str) -> None:
        self.keys.append(key_spec)

    def send_unicode_text(self, text: str) -> None:
        self.texts.append(text)


class RecordingTelegramSender:
    def __init__(self) -> None:
        self.messages: list[tuple[int, str, dict[str, Any] | None]] = []
        self.photos: list[tuple[int, bytes, str, dict[str, Any] | None]] = []
        self.callbacks: list[tuple[str, str]] = []

    async def send_message(
        self,
        chat_id: int,
        text: str,
        reply_markup: dict[str, Any] | None = None,
    ) -> None:
        self.messages.append((chat_id, text, reply_markup))

    async def send_photo(
        self,
        chat_id: int,
        photo_bytes: bytes,
        caption: str = "",
        reply_markup: dict[str, Any] | None = None,
    ) -> None:
        self.photos.append((chat_id, photo_bytes, caption, reply_markup))

    async def answer_callback(self, callback_query_id: str, text: str = "") -> None:
        self.callbacks.append((callback_query_id, text))


def test_dpi_viewport_uv_mapping_clamping_and_title_sanitization() -> None:
    # 150% DPI: кадр 960x540 с letterboxing, физическое окно 1440x810 со смещением (150, 120)
    client_rect = ScreenRect(left=150, top=120, width=1440, height=810)
    viewport = ViewportBox(
        x=60,
        y=40,
        width=840,
        height=460,
        u=60 / 960,
        v=40 / 540,
        norm_width=840 / 960,
        norm_height=460 / 540,
        has_letterboxing=True,
    )

    cx, cy = viewport_uv_to_screen_xy(
        u=0.5,
        v=0.5,
        viewport=viewport,
        frame_width=960,
        frame_height=540,
        client_rect=client_rect,
    )
    # Центр viewport в кадре: (480, 270) -> ровно (0.5, 0.5) от client_rect
    assert abs(cx - (150 + 720)) <= 1
    assert abs(cy - (120 + 405)) <= 1

    # Выход за [0, 1] жёстко ограничивается границами клиентской области окна
    min_x, max_y = viewport_uv_to_screen_xy(
        u=-0.5,
        v=1.8,
        viewport=viewport,
        frame_width=960,
        frame_height=540,
        client_rect=client_rect,
    )
    assert client_rect.left <= min_x <= client_rect.left + client_rect.width - 1
    assert client_rect.top <= max_y <= client_rect.top + client_rect.height - 1

    # Мультимониторный виртуальный экран с отрицательным left
    vd = ScreenRect(left=-1920, top=0, width=3840, height=1080)
    ax, ay = screen_xy_to_sendinput_abs(0, 540, vd)
    assert 32000 <= ax <= 33500
    assert 32000 <= ay <= 33500

    # Маскирование 9-значного ID в заголовке окна
    assert (
        sanitize_window_title("RuDesktop - 123 456 789 (Office PC)")
        == "RuDesktop - [ID] (Office PC)"
    )

    # Белый список клавиш Win32
    assert parse_key_combo_to_vks("win+r") == [0x5B, 0x52]
    assert parse_key_combo_to_vks("Return") == [0x0D]
    with pytest.raises(ValueError):
        parse_key_combo_to_vks("ctrl+z")

    # Детектор пустого/однотонного кадра (чёрный или однотонный белый D2D/Sciter кадр)
    from sysai_brain.remote_gui.win32_native import is_blank_png

    white_buf = io.BytesIO()
    Image.new("RGB", (320, 240), (255, 255, 255)).save(white_buf, format="PNG")
    assert is_blank_png(white_buf.getvalue()) is True
    assert is_blank_png(_make_sample_png()) is False


@pytest.mark.asyncio
async def test_local_cli_backend_fail_closed_when_foreground_mismatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    bound = BoundWindow(
        hwnd=10042,
        pid=5050,
        process_name="rudesktop.exe",
        class_name="RuDesktopWin",
        safe_title="RuDesktop - [ID]",
        client_rect=ScreenRect(left=200, top=100, width=1280, height=720),
    )
    fake_driver = FakeWin32Driver(bound)
    fake_driver.focus_ok = False  # foreground != target_hwnd!

    backend = LocalCliRemoteGuiBackend(
        win32_driver=cast(Any, fake_driver),
        after_action_delay_secs=0.0,
    )
    sess = await backend.attach_running_window(provider="rudesktop")
    frame = await backend.capture_frame(sess.session_id)

    res = await backend.execute_action(
        sess.session_id,
        frame.capture_id,
        GuiClickAction(u=0.5, v=0.5),
    )
    assert res.outcome == "not_sent"
    assert fake_driver.clicks == []
    assert "foreground" in res.summary.lower() or "фокус" in res.summary.lower()


@pytest.mark.asyncio
async def test_local_cli_backend_win32_input_recipes_and_unknown_freeze(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    bound = BoundWindow(
        hwnd=20088,
        pid=6060,
        process_name="rustdesk.exe",
        class_name="FlutterWindow",
        safe_title="RustDesk",
        client_rect=ScreenRect(left=100, top=50, width=1280, height=720),
    )
    fake_driver = FakeWin32Driver(bound)
    backend = LocalCliRemoteGuiBackend(
        win32_driver=cast(Any, fake_driver),
        after_action_delay_secs=0.0,
    )
    sess = await backend.attach_running_window(provider="rustdesk")

    # 1. Клик + одноразовый capture_id + визуальное изменение
    f1 = await backend.capture_frame(sess.session_id)
    r_click = await backend.execute_action(
        sess.session_id,
        f1.capture_id,
        GuiClickAction(u=0.5, v=0.5),
    )
    assert r_click.outcome == "sent"
    assert r_click.visual_changed is True
    assert len(fake_driver.clicks) == 1
    cx, cy, btn, dbl = fake_driver.clicks[0]
    assert 100 <= cx <= 1379 and 50 <= cy <= 769
    assert btn == "left" and dbl is False

    # Повтор с уже потреблённым capture_id -> fail-closed not_sent
    r_replay = await backend.execute_action(
        sess.session_id,
        f1.capture_id,
        GuiClickAction(u=0.5, v=0.5),
    )
    assert r_replay.outcome == "not_sent"
    assert len(fake_driver.clicks) == 1

    # 2. Ввод кириллицы + комбинация клавиш + безопасный рецепт service_resurrect
    f2 = await backend.capture_frame(sess.session_id)
    r_type = await backend.execute_action(
        sess.session_id,
        f2.capture_id,
        GuiTypeTextAction(text="Привет 1С", submit=True),
    )
    assert r_type.outcome == "sent"
    assert fake_driver.texts[-1] == "Привет 1С"
    assert fake_driver.keys[-1] == "Return"

    f3 = await backend.capture_frame(sess.session_id)
    r_key = await backend.execute_action(
        sess.session_id,
        f3.capture_id,
        GuiPressKeyAction(key="ctrl+v"),
    )
    assert r_key.outcome == "sent"
    assert fake_driver.keys[-1] == "ctrl+v"

    f4 = await backend.capture_frame(sess.session_id)
    r_spooler = await backend.execute_action(
        sess.session_id,
        f4.capture_id,
        GuiRecipeAction(recipe_id="service_resurrect", params={"service_name": "Spooler"}),
    )
    assert r_spooler.outcome == "sent"
    assert "Spooler" in fake_driver.texts[-1]

    # 3. Неподдерживаемый без локального агента рецепт app_restart -> честный not_sent
    f5 = await backend.capture_frame(sess.session_id)
    prev_keys = len(fake_driver.keys)
    r_unsupported = await backend.execute_action(
        sess.session_id,
        f5.capture_id,
        GuiRecipeAction(recipe_id="app_restart", params={"app_name": "1cv8"}),
    )
    assert r_unsupported.outcome == "not_sent"
    assert len(fake_driver.keys) == prev_keys

    # 4. Сбой после отправки ввода -> outcome="unknown" и заморозка сессии frozen_unknown
    f6 = await backend.capture_frame(sess.session_id)
    fake_driver.fail_capture_after_calls = fake_driver.capture_calls + 1
    r_unknown = await backend.execute_action(
        sess.session_id,
        f6.capture_id,
        GuiPressKeyAction(key="F5"),
    )
    assert r_unknown.outcome == "unknown"
    assert sess.status == "frozen_unknown"

    # Последующая попытка в замороженной сессии -> not_sent
    r_frozen = await backend.execute_action(
        sess.session_id,
        f6.capture_id,
        GuiPressKeyAction(key="F5"),
    )
    assert r_frozen.outcome == "not_sent"


@pytest.mark.asyncio
async def test_ocr_fallback_chain_and_winrt_routing(monkeypatch: pytest.MonkeyPatch) -> None:
    import sysai_brain.remote_gui.ocr as ocr_mod

    png = _make_sample_png()

    # Если tesseract есть и возвращает текст -> используется tesseract
    monkeypatch.setattr(ocr_mod.shutil, "which", lambda name: "/usr/bin/tesseract")

    async def _fake_tess(png_bytes: bytes, **kwargs: Any) -> str:
        _ = (png_bytes, kwargs)
        return "Tesseract detected: Spooler Stopped"

    monkeypatch.setattr(ocr_mod, "run_tesseract_ocr", _fake_tess)
    text, engine = await extract_local_ocr_text(png)
    assert engine == "tesseract"
    assert "Spooler" in text

    # Если tesseract отсутствует, но мы на win32 -> срабатывает WinRT OCR
    monkeypatch.setattr(ocr_mod.shutil, "which", lambda name: None)
    monkeypatch.setattr(ocr_mod.sys, "platform", "win32")

    async def _fake_winrt(png_bytes: bytes, **kwargs: Any) -> str:
        _ = (png_bytes, kwargs)
        return "Windows OCR: Сбербанк Онлайн"

    monkeypatch.setattr(ocr_mod, "run_windows_winrt_ocr", _fake_winrt)
    text2, engine2 = await extract_local_ocr_text(png)
    assert engine2 == "winrt_ocr"
    assert "Сбербанк" in text2


@pytest.mark.skipif(
    sys.platform != "win32", reason="Нативный WinRT OCR доступен только на Windows 10/11"
)
@pytest.mark.asyncio
async def test_live_windows_winrt_ocr_reads_rendered_png() -> None:
    """Живой тест нативного Windows.Media.Ocr.OcrEngine без установки Tesseract."""
    img = Image.new("RGB", (760, 220), (255, 255, 255))
    draw = ImageDraw.Draw(img)

    font: ImageFont.FreeTypeFont | ImageFont.ImageFont = ImageFont.load_default()
    for candidate in (
        Path(r"C:\Windows\Fonts\arial.ttf"),
        Path(r"C:\Windows\Fonts\segoeui.ttf"),
        Path(r"C:\Windows\Fonts\tahoma.ttf"),
    ):
        if candidate.is_file():
            font = ImageFont.truetype(str(candidate), 40)
            break

    draw.text((30, 35), "PRINTER SPOOLER ERROR", fill=(0, 0, 0), font=font)
    draw.text((30, 115), "AUDIO MUTED 404", fill=(0, 0, 0), font=font)

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    text = await run_windows_winrt_ocr(buf.getvalue())
    low = text.lower()
    assert "spooler" in low or "printer" in low or "audio" in low, (
        f"OCR не распознал текст: {text!r}"
    )


@pytest.mark.asyncio
async def test_bot_serve_builder_attaches_remote_orchestrator_when_enabled(tmp_path: Path) -> None:
    priv_b64, _ = generate_ed25519_keypair()
    key_path = tmp_path / "bot.key"
    save_private_key(key_path, priv_b64)

    owner_uid = 424242
    cfg_enabled = BrainConfig(
        brain=BrainCoreConfig(db_path=tmp_path / "b1.db", runbooks_dir=RUNBOOKS_DIR),
        approval=ApprovalConfig(
            key_id="op-bot",
            private_key_path=key_path,
            allowed_approvers=["operator:local"],
        ),
        telegram=TelegramConfig(enabled=True, allowed_user_ids=[owner_uid]),
        remote_gui=RemoteGuiConfig(
            enabled=True,
            default_provider="rudesktop",
            audit_log_path=tmp_path / "remote-audit.jsonl",
            replay_db_path=tmp_path / "remote-nonces.jsonl",
        ),
    )
    sender = RecordingTelegramSender()
    bot_on = cast(
        TelegramHitlBot,
        build_telegram_bot_from_config(cfg_enabled, sender, use_mock_remote=True),
    )
    assert bot_on._remote is not None

    # Сквозной /remote в Telegram через собранного бота (Read-Only -> фото + кнопка)
    await bot_on.handle_update(
        {
            "message": {
                "from": {"id": owner_uid},
                "chat": {"id": 9001},
                "text": "/remote 123456789 нет звука на компе",
            }
        }
    )
    assert len(sender.photos) == 1
    _, photo_bytes, caption, markup = sender.photos[0]
    assert photo_bytes.startswith(b"\x89PNG")
    assert "rudesktop" in caption.lower()
    assert markup is not None

    # При remote_gui.enabled = False оркестратор не подключается
    cfg_disabled = cfg_enabled.model_copy(update={"remote_gui": RemoteGuiConfig(enabled=False)})
    bot_off = cast(
        TelegramHitlBot,
        build_telegram_bot_from_config(cfg_disabled, RecordingTelegramSender()),
    )
    assert bot_off._remote is None


def test_cli_remote_inspect_mock_saves_redacted_png_and_outputs_json(tmp_path: Path) -> None:
    audit_path = tmp_path / "cli-remote-audit.jsonl"
    nonces_path = tmp_path / "cli-remote-nonces.jsonl"
    out_png = tmp_path / "redacted_out.png"
    cfg_path = tmp_path / "brain_test.toml"

    # Экранируем пути как POSIX для чистого TOML на любой ОС
    cfg_path.write_text(
        "\n".join(
            [
                "[brain]",
                f'db_path = "{(tmp_path / "brain.db").as_posix()}"',
                f'runbooks_dir = "{RUNBOOKS_DIR.as_posix()}"',
                "",
                "[remote_gui]",
                "enabled = true",
                'default_provider = "rudesktop"',
                f'audit_log_path = "{audit_path.as_posix()}"',
                f'replay_db_path = "{nonces_path.as_posix()}"',
                "",
            ]
        ),
        encoding="utf-8",
    )

    runner = CliRunner()
    res = runner.invoke(
        cli_app,
        [
            "remote",
            "inspect",
            "123456789",
            "--provider",
            "rudesktop",
            "--symptom",
            "нет звука на компьютере",
            "--config",
            str(cfg_path),
            "--out-png",
            str(out_png),
            "--mock",
        ],
    )
    assert res.exit_code == 0, res.output
    data = json.loads(res.stdout)
    assert data["read_only"] is True
    assert data["state"] == "AWAIT_APPROVAL"
    assert data["proposed_plan"]["plan"]["action"]["action_id"] == "gui.fix_audio"
    assert out_png.is_file()
    assert out_png.read_bytes().startswith(b"\x89PNG")

    audit_report = verify_remote_audit_file(audit_path)
    assert audit_report.valid is True
    assert audit_report.entries_checked >= 3  # connect + inspect_ro + disconnect


@pytest.mark.asyncio
async def test_mcp_remote_gui_tools_are_strictly_read_only(tmp_path: Path) -> None:
    cfg = BrainConfig(
        brain=BrainCoreConfig(db_path=tmp_path / "mcp.db", runbooks_dir=RUNBOOKS_DIR),
        remote_gui=RemoteGuiConfig(
            enabled=True,
            default_provider="rudesktop",
            audit_log_path=tmp_path / "mcp-remote-audit.jsonl",
            replay_db_path=tmp_path / "mcp-remote-nonces.jsonl",
        ),
    )
    state = MockRemoteMachineState(printer_spooler_status="stopped", printer_offline=True)
    toolset = SysAIMcpToolset(
        config=cfg,
        store=SQLiteStore(cfg.brain.db_path),
        runbooks=RunbookRegistry.load_dir(RUNBOOKS_DIR),
        llm=ReplayMockProvider(),
        remote_backend_factory=lambda: MockRemoteGuiBackend(machine_state=state),
    )

    providers = toolset.remote_providers()
    assert {p["provider_id"] for p in providers} == {"rustdesk", "anydesk", "rudesktop"}

    inspect_out = await toolset.remote_inspect(
        target_id="987654321",
        symptom="не печатает принтер, очередь печати зависла",
    )
    assert inspect_out["read_only"] is True
    assert inspect_out["state"] == "AWAIT_APPROVAL"
    assert inspect_out["proposed_plan"]["plan"]["action"]["recipe_id"] == "service_resurrect"
    # Гарантия Read-Only: ни одной мутации в MockRemoteMachineState не выполнено!
    assert state.executed_actions == []

    # FastMCP сервер успешно регистрирует Read-Only инструменты при remote_gui.enabled=True
    mcp_srv = build_fastmcp_server(cfg)
    assert mcp_srv is not None

    # При отключённом remote_gui -> fail-closed PermissionError
    cfg_off = cfg.model_copy(update={"remote_gui": RemoteGuiConfig(enabled=False)})
    toolset_off = SysAIMcpToolset(
        config=cfg_off,
        store=SQLiteStore(tmp_path / "mcp_off.db"),
        runbooks=RunbookRegistry.load_dir(RUNBOOKS_DIR),
        llm=ReplayMockProvider(),
    )
    with pytest.raises(PermissionError):
        await toolset_off.remote_inspect(target_id="987654321", symptom="принтер")
