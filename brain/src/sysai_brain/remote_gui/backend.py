"""Абстракция `RemoteGuiBackend`, живой кроссплатформенный `LocalCliRemoteGuiBackend` и `MockRemoteGuiBackend`."""

from __future__ import annotations

import asyncio
import hashlib
import io
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw

from sysai_brain.remote_gui.models import (
    GuiClickAction,
    GuiFixAudioAction,
    GuiHandleUacAction,
    GuiPressKeyAction,
    GuiRecipeAction,
    GuiSafeRebootAction,
    GuiScrollAction,
    GuiTypeTextAction,
    RemoteFrame,
    RemoteGuiAction,
    RemotePlatform,
    RemoteProviderId,
    RemoteSessionInfo,
    RemoteStepResult,
    ViewportBox,
)
from sysai_brain.remote_gui.ocr import extract_local_ocr_text
from sysai_brain.remote_gui.providers import (
    SingleConnectLatch,
    get_provider_spec,
    mask_target_id,
    normalize_target_id,
    resolve_provider_executable,
)
from sysai_brain.remote_gui.vision_geometry import (
    detect_ui_elements,
    detect_viewport,
    embed_png_text_chunk,
    frames_visually_changed,
)
from sysai_brain.remote_gui.win32_native import (
    BoundWindow,
    Win32DesktopDriver,
    viewport_uv_to_screen_xy,
)

_SAFE_RECIPE_ARG_RE = re.compile(r"^[a-zA-Z0-9._-]{1,80}$")

# Статические типизированные команды для разрешённых рецептов (без произвольной shell-интерполяции)
_STATIC_WIN_RECIPES: dict[str, str] = {
    "host_health_audit": (
        'powershell -NoProfile -Command "Get-CimInstance Win32_OperatingSystem | '
        'Select-Object CSName,LastBootUpTime,FreePhysicalMemory | ConvertTo-Json -Compress"'
    ),
    "emergency_disk_clean": (
        'powershell -NoProfile -Command "Remove-Item -Path $env:TEMP\\* -Recurse -Force '
        '-ErrorAction SilentlyContinue; Clear-RecycleBin -Force -ErrorAction SilentlyContinue"'
    ),
    "printer_spooler_reset": (
        'powershell -NoProfile -Command "Restart-Service -Name Spooler -Force -ErrorAction SilentlyContinue"'
    ),
    "network_flush_diagnostics": 'cmd /c "ipconfig /flushdns && ping -n 2 1.1.1.1"',
    "event_log_dump": (
        "powershell -NoProfile -Command \"Get-WinEvent -FilterHashtable @{LogName='System';Level=1,2} "
        '-MaxEvents 5 | Format-Table TimeCreated,Id,Message -AutoSize"'
    ),
}


class RemoteGuiError(RuntimeError):
    """Ошибка подключения или управления удалённой GUI-сессией."""


def _utc_iso(dt: datetime | None = None) -> str:
    base = dt or datetime.now(UTC)
    return base.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _build_safe_recipe_command(action: GuiRecipeAction) -> str | None:
    """Строит команду для белого списка Windows-рецептов без произвольной интерполяции."""
    if action.recipe_id in _STATIC_WIN_RECIPES:
        return _STATIC_WIN_RECIPES[action.recipe_id]

    if action.recipe_id == "service_resurrect":
        svc = action.params.get("service_name", "Spooler").strip()
        if not _SAFE_RECIPE_ARG_RE.match(svc):
            return None
        return (
            f"powershell -NoProfile -Command \"Restart-Service -Name '{svc}' "
            f'-Force -ErrorAction SilentlyContinue"'
        )

    if action.recipe_id == "winget_silent_install":
        pkg = action.params.get("package_id", "").strip()
        if not _SAFE_RECIPE_ARG_RE.match(pkg):
            return None
        return (
            f"winget install --id {pkg} --silent "
            "--accept-package-agreements --accept-source-agreements"
        )

    return None


@dataclass
class _CaptureContext:
    session_id: str
    png_bytes: bytes
    width: int
    height: int
    viewport: ViewportBox


class RemoteGuiBackend(ABC):
    """Единый интерфейс управления удалёнными GUI-сессиями для RustDesk / AnyDesk / RuDesktop."""

    @abstractmethod
    async def connect(
        self,
        *,
        provider: RemoteProviderId,
        target_id: str,
        remote_platform: RemotePlatform = "windows",
        session_timeout_secs: int = 900,
    ) -> RemoteSessionInfo:
        """Однократно подключается к удалённому ПК через `SingleConnectLatch`."""

    @abstractmethod
    async def capture_frame(self, session_id: str) -> RemoteFrame:
        """Снимает один Read-Only кадр удалённого экрана с геометрией, UI-контурами и OCR."""

    @abstractmethod
    async def execute_action(
        self,
        session_id: str,
        capture_id: str,
        action: RemoteGuiAction,
    ) -> RemoteStepResult:
        """Выполняет ОДИН типизированный GUI-шаг (вызывается строго после `RemotePolicyGate`)."""

    @abstractmethod
    async def disconnect(self, session_id: str) -> bool:
        """Гарантированно завершает удалённую сессию и освобождает ресурсы."""


class LocalCliRemoteGuiBackend(RemoteGuiBackend):
    """Живой кроссплатформенный Remote GUI бэкенд (RustDesk / AnyDesk / RuDesktop).

    - Windows 10/11: нативный Win32 `ctypes` драйвер (DPI-aware, поиск окна по PID/процессу,
      `PrintWindow` + `BitBlt` fallback, проверка foreground-окна перед `SendInput`, Unicode ввод,
      локальный OCR через Tesseract + нативный Windows WinRT OCR).
    - Linux/macOS: Read-Only захват через `grim`/`scrot`/`import`/`screencapture` (если доступен
      дисплей) и честный fail-closed `not_sent` для GUI-инъекции ввода.
    """

    def __init__(
        self,
        *,
        latch: SingleConnectLatch | None = None,
        explicit_exe_paths: dict[RemoteProviderId, str] | None = None,
        win32_driver: Win32DesktopDriver | None = None,
        window_bind_timeout_secs: float = 8.0,
        after_action_delay_secs: float = 0.45,
    ) -> None:
        self._latch = latch or SingleConnectLatch()
        self._explicit_exe_paths = explicit_exe_paths or {}
        self._win32 = win32_driver or Win32DesktopDriver()
        self._window_bind_timeout_secs = window_bind_timeout_secs
        self._after_action_delay_secs = after_action_delay_secs

        self._sessions: dict[str, RemoteSessionInfo] = {}
        self._procs: dict[str, subprocess.Popen[bytes]] = {}
        self._fingerprints: dict[str, str] = {}
        self._bound_windows: dict[str, BoundWindow] = {}
        self._captures: dict[str, _CaptureContext] = {}

    async def attach_running_window(
        self,
        *,
        provider: RemoteProviderId,
        remote_platform: RemotePlatform = "windows",
        session_timeout_secs: int = 900,
    ) -> RemoteSessionInfo:
        """Привязывается к уже открытому окну провайдера без запуска нового `connect` (удобно для Read-Only smoke-теста)."""
        if sys.platform != "win32":
            raise RemoteGuiError("attach_running_window поддерживается только на Windows 10/11")
        spec = get_provider_spec(provider)
        windows = self._win32.list_provider_windows(spec.process_names)
        if not windows:
            raise RemoteGuiError(
                f"Не найдено видимое окно провайдера {spec.display_name} ({', '.join(spec.process_names)}). "
                "Убедитесь, что клиент запущен и не свёрнут."
            )
        chosen = windows[0]
        now = datetime.now(UTC)
        session_id = f"rsess-{uuid.uuid4().hex[:12]}"
        fp = self._latch.fingerprint(provider, f"attached:{chosen.hwnd}")
        info = RemoteSessionInfo(
            session_id=session_id,
            provider=provider,
            target_id_masked="attached-window",
            target_hmac=fp,
            remote_platform=remote_platform,
            connected_at=_utc_iso(now),
            expires_at=_utc_iso(now + timedelta(seconds=session_timeout_secs)),
            status="connected",
        )
        self._sessions[session_id] = info
        self._bound_windows[session_id] = chosen
        return info

    async def connect(
        self,
        *,
        provider: RemoteProviderId,
        target_id: str,
        remote_platform: RemotePlatform = "windows",
        session_timeout_secs: int = 900,
    ) -> RemoteSessionInfo:
        normalized = normalize_target_id(target_id)
        spec = get_provider_spec(provider)
        exe = resolve_provider_executable(spec, self._explicit_exe_paths.get(provider))
        if exe is None:
            raise RemoteGuiError(
                f"Клиент {spec.display_name} не найден в PATH и не задан через {spec.env_exe_var}"
            )

        fp = self._latch.claim(provider, normalized)
        args = [exe, *spec.build_connect_args(normalized)]
        try:
            proc = subprocess.Popen(
                args,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                shell=False,
            )
        except OSError as exc:
            raise RemoteGuiError(f"Не удалось запустить {spec.display_name}: {exc}") from exc

        self._latch.mark_connected(fp)
        now = datetime.now(UTC)
        session_id = f"rsess-{uuid.uuid4().hex[:12]}"
        info = RemoteSessionInfo(
            session_id=session_id,
            provider=provider,
            target_id_masked=mask_target_id(normalized),
            target_hmac=fp,
            remote_platform=remote_platform,
            connected_at=_utc_iso(now),
            expires_at=_utc_iso(now + timedelta(seconds=session_timeout_secs)),
            status="connected",
        )
        self._sessions[session_id] = info
        self._procs[session_id] = proc
        self._fingerprints[session_id] = fp

        # На Windows сразу пробуем найти и привязать окно сессии провайдера
        if sys.platform == "win32":
            bound = await self._wait_and_bind_window(provider, preferred_pid=proc.pid)
            if bound is not None:
                self._bound_windows[session_id] = bound

        return info

    async def _wait_and_bind_window(
        self,
        provider: RemoteProviderId,
        *,
        preferred_pid: int | None = None,
    ) -> BoundWindow | None:
        spec = get_provider_spec(provider)
        deadline = asyncio.get_running_loop().time() + self._window_bind_timeout_secs
        while asyncio.get_running_loop().time() < deadline:
            candidates = self._win32.list_provider_windows(
                spec.process_names,
                preferred_pid=preferred_pid,
            )
            if candidates:
                return candidates[0]
            await asyncio.sleep(0.25)
        return None

    async def capture_frame(self, session_id: str) -> RemoteFrame:
        info = self._sessions.get(session_id)
        if info is None or info.status == "disconnected":
            raise RemoteGuiError(f"Сессия '{session_id}' не найдена или отключена")

        window_hints: list[str] = []
        if sys.platform == "win32":
            bound = self._bound_windows.get(session_id)
            if bound is None:
                proc = self._procs.get(session_id)
                bound = await self._wait_and_bind_window(
                    info.provider,
                    preferred_pid=proc.pid if proc else None,
                )
            if bound is None:
                raise RemoteGuiError(
                    f"Не удалось привязать окно провайдера '{info.provider}' для сессии '{session_id}'"
                )
            fresh_bound = self._win32.validate_window(bound)
            if fresh_bound is None:
                raise RemoteGuiError(
                    f"Окно провайдера '{info.provider}' закрыто или свёрнуто (fail-closed)"
                )
            self._bound_windows[session_id] = fresh_bound
            try:
                png_bytes, captured_rect, capture_method = self._win32.capture_window_png(
                    fresh_bound
                )
            except RuntimeError as exc:
                raise RemoteGuiError(str(exc)) from exc
            self._bound_windows[session_id] = BoundWindow(
                hwnd=fresh_bound.hwnd,
                pid=fresh_bound.pid,
                process_name=fresh_bound.process_name,
                class_name=fresh_bound.class_name,
                safe_title=fresh_bound.safe_title,
                client_rect=captured_rect,
            )
            if fresh_bound.safe_title:
                window_hints.append(fresh_bound.safe_title)
            if fresh_bound.class_name:
                window_hints.append(f"class:{fresh_bound.class_name}")
            window_hints.append(f"capture:{capture_method}")
        else:
            png_bytes = self._capture_posix_fallback()

        viewport = detect_viewport(png_bytes)
        elements = detect_ui_elements(png_bytes)
        ocr_text, ocr_engine = await extract_local_ocr_text(png_bytes)
        if ocr_engine != "none":
            window_hints.append(f"ocr:{ocr_engine}")

        img = Image.open(io.BytesIO(png_bytes))
        w, h = img.size
        digest = hashlib.sha256(png_bytes).hexdigest()
        capture_id = f"cap-{uuid.uuid4().hex[:12]}"
        self._captures[capture_id] = _CaptureContext(
            session_id=session_id,
            png_bytes=png_bytes,
            width=w,
            height=h,
            viewport=viewport,
        )
        info.last_capture_id = capture_id

        return RemoteFrame(
            capture_id=capture_id,
            session_id=session_id,
            provider=info.provider,
            captured_at=_utc_iso(),
            width=w,
            height=h,
            sha256=digest,
            png_bytes=png_bytes,
            viewport=viewport,
            ui_elements=elements,
            ocr_text=ocr_text,
            window_hints=window_hints,
        )

    @staticmethod
    def _capture_posix_fallback() -> bytes:
        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tmp:
            tmp_path = Path(tmp.name)
        try:
            cmds: list[list[str]] = []
            if sys.platform == "darwin" and shutil.which("screencapture"):
                cmds.append(["screencapture", "-x", str(tmp_path)])
            else:
                if shutil.which("grim"):
                    cmds.append(["grim", str(tmp_path)])
                if shutil.which("scrot"):
                    cmds.append(["scrot", "-o", str(tmp_path)])
                if shutil.which("import"):
                    cmds.append(["import", "-window", "root", str(tmp_path)])

            for cmd in cmds:
                res = subprocess.run(cmd, capture_output=True, check=False, timeout=8)
                if res.returncode == 0 and tmp_path.is_file() and tmp_path.stat().st_size > 0:
                    return tmp_path.read_bytes()

            raise RemoteGuiError(
                "Не удалось захватить экран на Linux/macOS: не найдены утилиты "
                "(grim/scrot/import/screencapture) или отсутствует активная GUI-сессия."
            )
        finally:
            tmp_path.unlink(missing_ok=True)

    async def execute_action(
        self,
        session_id: str,
        capture_id: str,
        action: RemoteGuiAction,
    ) -> RemoteStepResult:
        info = self._sessions.get(session_id)
        if info is None or info.status == "disconnected":
            return RemoteStepResult(
                outcome="not_sent",
                action_id=action.action_id,
                summary=f"Сессия '{session_id}' не активна; ввод не отправлялся.",
            )
        if info.status == "frozen_unknown":
            return RemoteStepResult(
                outcome="not_sent",
                action_id=action.action_id,
                summary="Сессия заморожена после outcome=unknown; слепые повторы запрещены.",
            )

        cap_ctx = self._captures.pop(capture_id, None)
        if cap_ctx is None or cap_ctx.session_id != session_id:
            return RemoteStepResult(
                outcome="not_sent",
                action_id=action.action_id,
                summary=f"Контекст capture_id '{capture_id}' просрочен, не принадлежит сессии или уже использован.",
            )

        if sys.platform != "win32":
            return RemoteStepResult(
                outcome="not_sent",
                action_id=action.action_id,
                summary=(
                    "Живая инъекция GUI-ввода в LocalCliRemoteGuiBackend реализована нативно для Windows 10/11; "
                    "на Linux/macOS ввод не отправлялся (fail-closed: not_sent)."
                ),
            )

        bound = self._bound_windows.get(session_id)
        fresh = self._win32.validate_window(bound) if bound is not None else None
        if fresh is None:
            return RemoteStepResult(
                outcome="not_sent",
                action_id=action.action_id,
                summary="Окно удалённой сессии закрыто или свёрнуто; ввод не отправлялся.",
            )
        self._bound_windows[session_id] = fresh

        # Предварительная проверка составных действий, недоступных без локального агента
        if isinstance(action, GuiRecipeAction) and _build_safe_recipe_command(action) is None:
            return RemoteStepResult(
                outcome="not_sent",
                action_id=action.action_id,
                summary=(
                    f"Рецепт '{action.recipe_id}' недоступен в безопасном GUI-режиме без "
                    "локального агента (fail-closed: not_sent)."
                ),
            )

        # Аккуратно переводим фокус и строго проверяем, что foreground == целевое окно
        if not self._win32.focus_window_and_verify(fresh.hwnd):
            return RemoteStepResult(
                outcome="not_sent",
                action_id=action.action_id,
                summary=(
                    "Не удалось подтвердить фокус целевого окна удалённой сессии "
                    "(возможно, фокус перехватило чужое окно); ввод НЕ отправлялся."
                ),
            )

        input_possibly_sent = False
        try:
            input_possibly_sent = True
            summary = await self._dispatch_win32_action(fresh, cap_ctx, action)
        except Exception as exc:
            if input_possibly_sent:
                info.status = "frozen_unknown"
                return RemoteStepResult(
                    outcome="unknown",
                    action_id=action.action_id,
                    summary=f"Ошибка во время отправки ввода (сессия заморожена): {exc}",
                )
            return RemoteStepResult(
                outcome="not_sent",
                action_id=action.action_id,
                summary=f"Ввод не отправлен: {exc}",
            )

        await asyncio.sleep(self._after_action_delay_secs)

        try:
            after_frame = await self.capture_frame(session_id)
            changed = frames_visually_changed(cap_ctx.png_bytes, after_frame.png_bytes)
        except Exception as exc:
            info.status = "frozen_unknown"
            return RemoteStepResult(
                outcome="unknown",
                action_id=action.action_id,
                summary=f"Ввод был отправлен, но не удалось снять after-кадр (outcome=unknown): {exc}",
            )

        return RemoteStepResult(
            outcome="sent",
            action_id=action.action_id,
            summary=summary,
            visual_changed=changed,
            after_frame=after_frame,
            details={"hwnd": fresh.hwnd, "capture_consumed": capture_id},
        )

    async def _dispatch_win32_action(
        self,
        fresh: BoundWindow,
        cap_ctx: _CaptureContext,
        action: RemoteGuiAction,
    ) -> str:
        if isinstance(action, GuiClickAction):
            sx, sy = viewport_uv_to_screen_xy(
                u=action.u,
                v=action.v,
                viewport=cap_ctx.viewport,
                frame_width=cap_ctx.width,
                frame_height=cap_ctx.height,
                client_rect=fresh.client_rect,
            )
            self._win32.send_mouse_click(
                sx,
                sy,
                button=action.button,
                double_click=action.double_click,
            )
            return (
                f"Клик ({action.button}, double={action.double_click}) по "
                f"({action.u:.3f}, {action.v:.3f}) -> экран ({sx}, {sy})"
            )

        if isinstance(action, GuiScrollAction):
            sx, sy = viewport_uv_to_screen_xy(
                u=action.u,
                v=action.v,
                viewport=cap_ctx.viewport,
                frame_width=cap_ctx.width,
                frame_height=cap_ctx.height,
                client_rect=fresh.client_rect,
            )
            self._win32.send_mouse_scroll(sx, sy, action.delta_x, action.delta_y)
            return f"Прокрутка ({action.delta_x}, {action.delta_y}) в ({sx}, {sy})"

        if isinstance(action, GuiPressKeyAction):
            self._win32.send_key_combo(action.key)
            return f"Отправлена клавиша '{action.key}'"

        if isinstance(action, GuiTypeTextAction):
            self._win32.send_unicode_text(action.text)
            if action.submit:
                await asyncio.sleep(0.05)
                self._win32.send_key_combo("Return")
            return f"Отправлен Unicode-ввод ({len(action.text)} симв., submit={action.submit})"

        if isinstance(action, GuiHandleUacAction):
            if action.decision == "accept":
                self._win32.send_key_combo("alt+y")
                await asyncio.sleep(0.08)
                self._win32.send_key_combo("Return")
                return "Отправлено подтверждение UAC (Alt+Y + Return)"
            self._win32.send_key_combo("Escape")
            return "Отправлен отказ UAC (Escape)"

        if isinstance(action, GuiFixAudioAction):
            cmd = (
                "powershell -NoProfile -Command "
                '"$ws = New-Object -ComObject WScript.Shell; '
                '1..25 | ForEach-Object { $ws.SendKeys([char]175) }"'
            )
            await self._run_via_win_r(cmd)
            return f"Отправлена команда включения/поднятия громкости аудио (target={action.volume_pct}%)"

        if isinstance(action, GuiSafeRebootAction):
            cmd = f"shutdown /r /t {action.delay_secs}"
            await self._run_via_win_r(cmd)
            return f"Отправлена команда безопасной перезагрузки через {action.delay_secs} с"

        if isinstance(action, GuiRecipeAction):
            recipe_cmd = _build_safe_recipe_command(action)
            assert recipe_cmd is not None
            await self._run_via_win_r(recipe_cmd)
            return f"Запущен типизированный рецепт '{action.recipe_id}' через Win+R"

        raise RuntimeError(f"Неподдерживаемое действие: {action.action_id}")

    async def _run_via_win_r(self, command: str) -> None:
        self._win32.send_key_combo("win+r")
        await asyncio.sleep(0.35)
        self._win32.send_unicode_text(command)
        await asyncio.sleep(0.1)
        self._win32.send_key_combo("Return")

    async def disconnect(self, session_id: str) -> bool:
        info = self._sessions.pop(session_id, None)
        proc = self._procs.pop(session_id, None)
        fp = self._fingerprints.pop(session_id, None)
        self._bound_windows.pop(session_id, None)
        for cid in [k for k, v in self._captures.items() if v.session_id == session_id]:
            self._captures.pop(cid, None)
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
        if fp is not None:
            self._latch.release_on_proven_disconnect(fp)
        return info is not None


@dataclass
class MockRemoteMachineState:
    """Симулируемое состояние удалённого ПК для CI, unit-тестов и воспроизводимых Evals v3."""

    title_banner: str = "Windows 11 Desktop"
    ocr_lines: list[str] = field(default_factory=list)
    window_hints: list[str] = field(default_factory=list)
    audio_muted: bool = False
    audio_device: str = "Speakers (Realtek)"
    audio_volume: int = 75
    printer_spooler_status: str = "running"
    printer_offline: bool = False
    disk_c_free_gb: float = 42.0
    temp_junk_mb: int = 0
    dns_broken: bool = False
    app_1c_frozen: bool = False
    uac_prompt_visible: bool = False
    reboot_scheduled: bool = False
    installed_packages: list[str] = field(default_factory=list)
    with_letterboxing: bool = True
    force_unknown_next_action: bool = False
    executed_actions: list[dict[str, Any]] = field(default_factory=list)


def _render_mock_desktop_png(state: MockRemoteMachineState) -> bytes:
    """Генерирует реальный PNG-снимок экрана (640x360) с UI-кнопками, letterboxing и `tEXt` OCR."""
    w, h = 640, 360
    bg_color = (10, 10, 10) if state.with_letterboxing else (235, 240, 248)
    img = Image.new("RGB", (w, h), bg_color)
    draw = ImageDraw.Draw(img)

    pad_x, pad_y = (40, 28) if state.with_letterboxing else (0, 0)
    draw.rectangle([pad_x, pad_y, w - pad_x - 1, h - pad_y - 1], fill=(235, 240, 248))
    draw.rectangle([pad_x + 20, pad_y + 20, w - pad_x - 20, pad_y + 56], fill=(40, 82, 140))
    draw.rectangle(
        [pad_x + 40, pad_y + 90, pad_x + 320, pad_y + 126],
        fill=(255, 255, 255),
        outline=(70, 70, 70),
    )
    draw.rectangle(
        [pad_x + 40, pad_y + 150, pad_x + 170, pad_y + 190],
        fill=(34, 139, 34),
        outline=(10, 60, 10),
    )
    draw.rectangle(
        [pad_x + 200, pad_y + 150, pad_x + 330, pad_y + 190],
        fill=(180, 50, 50),
        outline=(80, 15, 15),
    )

    if state.uac_prompt_visible:
        draw.rectangle(
            [pad_x + 120, pad_y + 80, w - pad_x - 120, h - pad_y - 70],
            fill=(255, 244, 214),
            outline=(200, 120, 0),
        )

    status_color = (30, 160, 60)
    if (
        state.audio_muted
        or state.printer_offline
        or state.printer_spooler_status != "running"
        or state.disk_c_free_gb < 5.0
        or state.dns_broken
        or state.app_1c_frozen
    ):
        status_color = (210, 45, 45)
    draw.rectangle([pad_x + 380, pad_y + 95, pad_x + 510, pad_y + 185], fill=status_color)

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    png_bytes = buf.getvalue()

    lines = [f"Window: {state.title_banner}", *state.ocr_lines]
    if state.audio_muted:
        lines.append(f"Audio: MUTED | Device: {state.audio_device} | Volume: {state.audio_volume}%")
    else:
        lines.append(f"Audio: OK | Device: {state.audio_device} | Volume: {state.audio_volume}%")
    if state.printer_spooler_status != "running" or state.printer_offline:
        lines.append(
            f"Printer Spooler: {state.printer_spooler_status} | Offline={state.printer_offline} | Очередь печати зависла"
        )
    if state.temp_junk_mb > 0:
        lines.append(
            f"Disk C: free={state.disk_c_free_gb:.1f} GB | %TEMP% junk={state.temp_junk_mb} MB"
        )
    if state.dns_broken:
        lines.append("Network: DNS_PROBE_FINISHED_NXDOMAIN | Не открываются сайты / Госуслуги")
    if state.app_1c_frozen:
        lines.append("1C:Enterprise — Не отвечает (Not Responding)")
    if state.uac_prompt_visible:
        lines.append("Контроль учетных записей (UAC): Разрешить приложению вносить изменения?")

    return embed_png_text_chunk(png_bytes, "SysAI-OCR", "\n".join(lines))


class MockRemoteGuiBackend(RemoteGuiBackend):
    """Полностью детерминированный Remote GUI бэкенд для CI, тестов и воспроизводимых evals v3."""

    def __init__(
        self,
        *,
        machine_state: MockRemoteMachineState | None = None,
        latch: SingleConnectLatch | None = None,
    ) -> None:
        self.state = machine_state or MockRemoteMachineState()
        self._latch = latch or SingleConnectLatch()
        self._sessions: dict[str, RemoteSessionInfo] = {}
        self._fingerprints: dict[str, str] = {}
        self._valid_captures: dict[str, bytes] = {}

    async def connect(
        self,
        *,
        provider: RemoteProviderId,
        target_id: str,
        remote_platform: RemotePlatform = "windows",
        session_timeout_secs: int = 900,
    ) -> RemoteSessionInfo:
        normalized = normalize_target_id(target_id)
        fp = self._latch.claim(provider, normalized)
        self._latch.mark_connected(fp)
        now = datetime.now(UTC)
        session_id = f"rsess-{uuid.uuid4().hex[:12]}"
        info = RemoteSessionInfo(
            session_id=session_id,
            provider=provider,
            target_id_masked=mask_target_id(normalized),
            target_hmac=fp,
            remote_platform=remote_platform,
            connected_at=_utc_iso(now),
            expires_at=_utc_iso(now + timedelta(seconds=session_timeout_secs)),
            status="connected",
        )
        self._sessions[session_id] = info
        self._fingerprints[session_id] = fp
        return info

    async def capture_frame(self, session_id: str) -> RemoteFrame:
        info = self._sessions.get(session_id)
        if info is None or info.status == "disconnected":
            raise RemoteGuiError(f"Сессия '{session_id}' не активна")

        png_bytes = _render_mock_desktop_png(self.state)
        viewport = detect_viewport(png_bytes)
        elements = detect_ui_elements(png_bytes)
        digest = hashlib.sha256(png_bytes).hexdigest()
        capture_id = f"cap-{uuid.uuid4().hex[:12]}"
        self._valid_captures[capture_id] = png_bytes
        info.last_capture_id = capture_id

        from sysai_brain.vision.analyzer import LocalOcrVisionAnalyzer

        ocr_text = LocalOcrVisionAnalyzer._extract_png_text_chunks(png_bytes)
        img = Image.open(io.BytesIO(png_bytes))
        w, h = img.size
        return RemoteFrame(
            capture_id=capture_id,
            session_id=session_id,
            provider=info.provider,
            captured_at=_utc_iso(),
            width=w,
            height=h,
            sha256=digest,
            png_bytes=png_bytes,
            viewport=viewport,
            ui_elements=elements,
            ocr_text=ocr_text,
            window_hints=[self.state.title_banner, *self.state.window_hints],
        )

    async def execute_action(
        self,
        session_id: str,
        capture_id: str,
        action: RemoteGuiAction,
    ) -> RemoteStepResult:
        info = self._sessions.get(session_id)
        if info is None or info.status == "disconnected":
            return RemoteStepResult(
                outcome="not_sent",
                action_id=action.action_id,
                summary="Сессия отключена; ввод не отправлен.",
            )
        if info.status == "frozen_unknown":
            return RemoteStepResult(
                outcome="not_sent",
                action_id=action.action_id,
                summary="Сессия заморожена после outcome=unknown; слепые повторы запрещены.",
            )

        before_png = self._valid_captures.pop(capture_id, None)
        if before_png is None:
            return RemoteStepResult(
                outcome="not_sent",
                action_id=action.action_id,
                summary=f"Контекст capture_id '{capture_id}' просрочен или уже использован.",
            )

        if self.state.force_unknown_next_action:
            self.state.force_unknown_next_action = False
            info.status = "frozen_unknown"
            return RemoteStepResult(
                outcome="unknown",
                action_id=action.action_id,
                summary="Не удалось доказать восстановление окна после отправки ввода (outcome=unknown).",
            )

        self.state.executed_actions.append(action.model_dump(mode="json"))
        summary = self._apply_mock_effect(action)
        after_frame = await self.capture_frame(session_id)
        changed = frames_visually_changed(before_png, after_frame.png_bytes)

        return RemoteStepResult(
            outcome="sent",
            action_id=action.action_id,
            summary=summary,
            visual_changed=changed,
            after_frame=after_frame,
            details={"provider": info.provider, "capture_consumed": capture_id},
        )

    def _apply_mock_effect(self, action: RemoteGuiAction) -> str:
        if isinstance(action, GuiFixAudioAction):
            self.state.audio_muted = False
            self.state.audio_device = (
                action.device_hint or "Speakers (Realtek High Definition Audio)"
            )
            self.state.audio_volume = action.volume_pct
            return f"Звук включён ({self.state.audio_device}, громкость {self.state.audio_volume}%)"
        if isinstance(action, GuiHandleUacAction):
            self.state.uac_prompt_visible = False
            return f"UAC-диалог обработан: {action.decision}"
        if isinstance(action, GuiSafeRebootAction):
            self.state.reboot_scheduled = True
            return f"Запланирована безопасная перезагрузка через {action.delay_secs} с"
        if isinstance(action, GuiRecipeAction):
            if action.recipe_id in {"service_resurrect", "printer_spooler_reset"}:
                svc = action.params.get("service_name", "Spooler")
                if svc.lower() == "spooler" or action.recipe_id == "printer_spooler_reset":
                    self.state.printer_spooler_status = "running"
                    self.state.printer_offline = False
                return f"Рецепт {action.recipe_id} выполнен для службы {svc}"
            if action.recipe_id == "emergency_disk_clean":
                freed = self.state.temp_junk_mb
                self.state.disk_c_free_gb = round(self.state.disk_c_free_gb + freed / 1024.0, 2)
                self.state.temp_junk_mb = 0
                return f"Очистка temp/корзины завершена: освобождено {freed} МБ"
            if action.recipe_id == "network_flush_diagnostics":
                self.state.dns_broken = False
                return "DNS-кэш сброшен, связь восстановлена"
            if action.recipe_id == "winget_silent_install":
                pkg = action.params.get("package_id", "unknown")
                self.state.installed_packages.append(pkg)
                return f"Пакет {pkg} установлен через Winget"
            if action.recipe_id == "app_restart":
                self.state.app_1c_frozen = False
                return "Зависшее офисное приложение безопасно перезапущено"
            return f"Read-only рецепт {action.recipe_id} выполнен"
        if isinstance(action, GuiClickAction):
            return f"Клик ({action.button}) по ({action.u:.3f}, {action.v:.3f}) [{action.target_label}]"
        if isinstance(action, GuiTypeTextAction):
            return f"Введён текст ({len(action.text)} симв., submit={action.submit})"
        if isinstance(action, GuiPressKeyAction):
            return f"Нажата клавиша '{action.key}'"
        if isinstance(action, GuiScrollAction):
            return (
                f"Прокрутка ({action.delta_x}, {action.delta_y}) в ({action.u:.3f}, {action.v:.3f})"
            )
        return "Действие выполнено"

    async def disconnect(self, session_id: str) -> bool:
        info = self._sessions.get(session_id)
        if info is None:
            return False
        info.status = "disconnected"
        self._valid_captures.clear()
        fp = self._fingerprints.pop(session_id, None)
        if fp is not None:
            self._latch.release_on_proven_disconnect(fp)
        return True
