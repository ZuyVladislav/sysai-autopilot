"""Нативный Win32-адаптер захвата окон, DPI-маппинга и fail-closed SendInput на стандартном `ctypes`."""

from __future__ import annotations

import contextlib
import ctypes
import io
import os
import re
import sys
import time
from dataclasses import dataclass
from typing import Any

from PIL import Image

from sysai_brain.remote_gui.models import ViewportBox

# Флаги и константы Win32 API
_DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = ctypes.c_void_p(-4)
_GW_OWNER = 4
_GA_ROOT = 2
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_PW_CLIENTONLY = 0x00000001
_PW_RENDERFULLCONTENT = 0x00000002
_SRCCOPY = 0x00CC0020
_DIB_RGB_COLORS = 0

_SM_XVIRTUALSCREEN = 76
_SM_YVIRTUALSCREEN = 77
_SM_CXVIRTUALSCREEN = 78
_SM_CYVIRTUALSCREEN = 79

_INPUT_MOUSE = 0
_INPUT_KEYBOARD = 1

_MOUSEEVENTF_MOVE = 0x0001
_MOUSEEVENTF_LEFTDOWN = 0x0002
_MOUSEEVENTF_LEFTUP = 0x0004
_MOUSEEVENTF_RIGHTDOWN = 0x0008
_MOUSEEVENTF_RIGHTUP = 0x0010
_MOUSEEVENTF_MIDDLEDOWN = 0x0020
_MOUSEEVENTF_MIDDLEUP = 0x0040
_MOUSEEVENTF_WHEEL = 0x0800
_MOUSEEVENTF_HWHEEL = 0x1000
_MOUSEEVENTF_VIRTUALDESK = 0x4000
_MOUSEEVENTF_ABSOLUTE = 0x8000

_KEYEVENTF_KEYUP = 0x0002
_KEYEVENTF_UNICODE = 0x0004

_WHEEL_DELTA = 120

_RAW_ID_RE = re.compile(r"\b(?:\d[ -]?){5,20}\b")

# Виртуальные коды клавиш Windows строго для безопасного белого списка
VK_MAP: dict[str, int] = {
    "return": 0x0D,
    "enter": 0x0D,
    "escape": 0x1B,
    "esc": 0x1B,
    "tab": 0x09,
    "space": 0x20,
    "backspace": 0x08,
    "up": 0x26,
    "down": 0x28,
    "left": 0x25,
    "right": 0x27,
    "f4": 0x73,
    "f5": 0x74,
    "ctrl": 0x11,
    "alt": 0x12,
    "shift": 0x10,
    "win": 0x5B,
    "super": 0x5B,
    "c": 0x43,
    "v": 0x56,
    "r": 0x52,
    "y": 0x59,
}


@dataclass(frozen=True)
class ScreenRect:
    """Физический прямоугольник на экране (пиксели с учётом DPI)."""

    left: int
    top: int
    width: int
    height: int


@dataclass(frozen=True)
class BoundWindow:
    """Привязанное окно удалённой сессии (HWND + PID + физическая клиентская область)."""

    hwnd: int
    pid: int
    process_name: str
    class_name: str
    safe_title: str
    client_rect: ScreenRect


def sanitize_window_title(raw_title: str) -> str:
    """Маскирует возможные числовые target ID (5–20 цифр) в заголовке окна перед передачей в hints."""
    cleaned = raw_title.strip()
    if not cleaned:
        return ""
    return _RAW_ID_RE.sub("[ID]", cleaned)[:120]


def viewport_uv_to_screen_xy(
    *,
    u: float,
    v: float,
    viewport: ViewportBox,
    frame_width: int,
    frame_height: int,
    client_rect: ScreenRect,
) -> tuple[int, int]:
    """Преобразует нормализованные `(u, v)` относительно `viewport` в физические координаты окна.

    Учитывает отсечённый letterboxing (`viewport.x/y/width/height`) и возможное DPI-масштабирование
    между пикселями снятого кадра и физическим `client_rect`. Всегда ограничивает точку внутри окна.
    """
    clamped_u = max(0.0, min(1.0, u))
    clamped_v = max(0.0, min(1.0, v))
    fw = max(1, frame_width)
    fh = max(1, frame_height)

    px_in_frame = viewport.x + clamped_u * viewport.width
    py_in_frame = viewport.y + clamped_v * viewport.height

    rel_x = max(0.0, min(1.0, px_in_frame / fw))
    rel_y = max(0.0, min(1.0, py_in_frame / fh))

    sx = client_rect.left + round(rel_x * max(0, client_rect.width - 1))
    sy = client_rect.top + round(rel_y * max(0, client_rect.height - 1))

    sx = max(client_rect.left, min(client_rect.left + client_rect.width - 1, sx))
    sy = max(client_rect.top, min(client_rect.top + client_rect.height - 1, sy))
    return sx, sy


def screen_xy_to_sendinput_abs(
    screen_x: int,
    screen_y: int,
    virtual_desktop: ScreenRect,
) -> tuple[int, int]:
    """Конвертирует физические координаты виртуального рабочего стола в шкалу `0..65535` SendInput."""
    vw = max(1, virtual_desktop.width - 1)
    vh = max(1, virtual_desktop.height - 1)
    ax = round(((screen_x - virtual_desktop.left) * 65535) / vw)
    ay = round(((screen_y - virtual_desktop.top) * 65535) / vh)
    return max(0, min(65535, ax)), max(0, min(65535, ay))


def is_blank_png(
    png_bytes: bytes,
    *,
    min_nonblack_ratio: float = 0.005,
    min_luma_std: float = 1.5,
) -> bool:
    """Проверяет, является ли снятый кадр пустым (чёрным или однотонным, как D2D/GPU при PrintWindow)."""
    if not png_bytes:
        return True
    try:
        img = Image.open(io.BytesIO(png_bytes)).convert("RGB").resize((64, 36))
    except Exception:
        return True
    raw = img.tobytes()
    total = len(raw) // 3
    if total == 0:
        return True

    nonblack = 0
    luma_sum = 0.0
    luma_sq_sum = 0.0
    unique_samples: set[tuple[int, int, int]] = set()
    for idx in range(0, len(raw), 3):
        r, g, b = raw[idx], raw[idx + 1], raw[idx + 2]
        if r > 6 or g > 6 or b > 6:
            nonblack += 1
        luma = 0.299 * r + 0.587 * g + 0.114 * b
        luma_sum += luma
        luma_sq_sum += luma * luma
        if len(unique_samples) < 4:
            unique_samples.add((r, g, b))

    if (nonblack / total) < min_nonblack_ratio:
        return True
    mean = luma_sum / total
    variance = max(0.0, (luma_sq_sum / total) - (mean * mean))
    # Одноцветный белый/серый экран (например, Sciter/Direct2D при PrintWindow) -> считаем пустым
    return len(unique_samples) <= 2 and (variance**0.5) < min_luma_std


def parse_key_combo_to_vks(key_spec: str) -> list[int]:
    """Разбирает строку клавиши/комбинации (`ctrl+v`, `win+r`, `Return`) в список Win32 VK-кодов."""
    parts = [p.strip().lower() for p in key_spec.split("+") if p.strip()]
    if not parts:
        raise ValueError(f"Пустая комбинация клавиш: '{key_spec}'")
    vks: list[int] = []
    for part in parts:
        vk = VK_MAP.get(part)
        if vk is None:
            raise ValueError(f"Неподдерживаемая клавиша '{part}' в '{key_spec}'")
        vks.append(vk)
    return vks


# --- ctypes структуры и Win32-вызовы (изолированы для безопасности импорта на Linux/macOS) ---


class _POINT(ctypes.Structure):
    _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]


class _RECT(ctypes.Structure):
    _fields_ = [
        ("left", ctypes.c_long),
        ("top", ctypes.c_long),
        ("right", ctypes.c_long),
        ("bottom", ctypes.c_long),
    ]


class _BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", ctypes.c_uint32),
        ("biWidth", ctypes.c_int32),
        ("biHeight", ctypes.c_int32),
        ("biPlanes", ctypes.c_uint16),
        ("biBitCount", ctypes.c_uint16),
        ("biCompression", ctypes.c_uint32),
        ("biSizeImage", ctypes.c_uint32),
        ("biXPelsPerMeter", ctypes.c_int32),
        ("biYPelsPerMeter", ctypes.c_int32),
        ("biClrUsed", ctypes.c_uint32),
        ("biClrImportant", ctypes.c_uint32),
    ]


class _BITMAPINFO(ctypes.Structure):
    _fields_ = [("bmiHeader", _BITMAPINFOHEADER), ("bmiColors", ctypes.c_uint32 * 3)]


_ULONG_PTR = ctypes.c_uint64 if ctypes.sizeof(ctypes.c_void_p) == 8 else ctypes.c_uint32


class _MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", ctypes.c_long),
        ("dy", ctypes.c_long),
        ("mouseData", ctypes.c_uint32),
        ("dwFlags", ctypes.c_uint32),
        ("time", ctypes.c_uint32),
        ("dwExtraInfo", _ULONG_PTR),
    ]


class _KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", ctypes.c_uint16),
        ("wScan", ctypes.c_uint16),
        ("dwFlags", ctypes.c_uint32),
        ("time", ctypes.c_uint32),
        ("dwExtraInfo", _ULONG_PTR),
    ]


class _HARDWAREINPUT(ctypes.Structure):
    _fields_ = [
        ("uMsg", ctypes.c_uint32),
        ("wParamL", ctypes.c_uint16),
        ("wParamH", ctypes.c_uint16),
    ]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [("mi", _MOUSEINPUT), ("ki", _KEYBDINPUT), ("hi", _HARDWAREINPUT)]


class _INPUT(ctypes.Structure):
    _fields_ = [("type", ctypes.c_uint32), ("union", _INPUT_UNION)]


_WIN32_LIBS_CONFIGURED = False


def _configure_win32_signatures(user32: Any, gdi32: Any, kernel32: Any) -> None:
    """Задаёт строгие 64-битные argtypes/restype, чтобы ctypes не обрезал HWND/HDC/HBITMAP на x64."""
    global _WIN32_LIBS_CONFIGURED
    if _WIN32_LIBS_CONFIGURED:
        return

    user32.GetSystemMetrics.argtypes = [ctypes.c_int]
    user32.GetSystemMetrics.restype = ctypes.c_int
    user32.GetDC.argtypes = [ctypes.c_void_p]
    user32.GetDC.restype = ctypes.c_void_p
    user32.ReleaseDC.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    user32.ReleaseDC.restype = ctypes.c_int
    user32.PrintWindow.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]
    user32.PrintWindow.restype = ctypes.c_bool
    user32.GetForegroundWindow.argtypes = []
    user32.GetForegroundWindow.restype = ctypes.c_void_p
    user32.GetAncestor.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    user32.GetAncestor.restype = ctypes.c_void_p
    user32.SetForegroundWindow.argtypes = [ctypes.c_void_p]
    user32.SetForegroundWindow.restype = ctypes.c_bool
    user32.IsWindow.argtypes = [ctypes.c_void_p]
    user32.IsWindow.restype = ctypes.c_bool
    user32.IsWindowVisible.argtypes = [ctypes.c_void_p]
    user32.IsWindowVisible.restype = ctypes.c_bool
    user32.IsIconic.argtypes = [ctypes.c_void_p]
    user32.IsIconic.restype = ctypes.c_bool
    user32.GetWindow.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    user32.GetWindow.restype = ctypes.c_void_p
    user32.GetClientRect.argtypes = [ctypes.c_void_p, ctypes.POINTER(_RECT)]
    user32.GetClientRect.restype = ctypes.c_bool
    user32.GetWindowRect.argtypes = [ctypes.c_void_p, ctypes.POINTER(_RECT)]
    user32.GetWindowRect.restype = ctypes.c_bool
    user32.ClientToScreen.argtypes = [ctypes.c_void_p, ctypes.POINTER(_POINT)]
    user32.ClientToScreen.restype = ctypes.c_bool
    user32.GetWindowThreadProcessId.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
    user32.GetWindowThreadProcessId.restype = ctypes.c_uint32
    user32.GetWindowTextW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_int]
    user32.GetWindowTextW.restype = ctypes.c_int
    user32.GetClassNameW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_int]
    user32.GetClassNameW.restype = ctypes.c_int
    user32.SendInput.argtypes = [ctypes.c_uint32, ctypes.c_void_p, ctypes.c_int]
    user32.SendInput.restype = ctypes.c_uint32
    with contextlib.suppress(AttributeError):
        user32.SetProcessDpiAwarenessContext.argtypes = [ctypes.c_void_p]
        user32.SetProcessDpiAwarenessContext.restype = ctypes.c_bool

    gdi32.CreateCompatibleDC.argtypes = [ctypes.c_void_p]
    gdi32.CreateCompatibleDC.restype = ctypes.c_void_p
    gdi32.CreateCompatibleBitmap.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
    gdi32.CreateCompatibleBitmap.restype = ctypes.c_void_p
    gdi32.SelectObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    gdi32.SelectObject.restype = ctypes.c_void_p
    gdi32.BitBlt.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_uint32,
    ]
    gdi32.BitBlt.restype = ctypes.c_bool
    gdi32.GetDIBits.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.POINTER(_BITMAPINFO),
        ctypes.c_uint32,
    ]
    gdi32.GetDIBits.restype = ctypes.c_int
    gdi32.DeleteObject.argtypes = [ctypes.c_void_p]
    gdi32.DeleteObject.restype = ctypes.c_bool
    gdi32.DeleteDC.argtypes = [ctypes.c_void_p]
    gdi32.DeleteDC.restype = ctypes.c_bool

    kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_bool, ctypes.c_uint32]
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.QueryFullProcessImageNameW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_wchar_p,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    kernel32.QueryFullProcessImageNameW.restype = ctypes.c_bool
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_bool

    _WIN32_LIBS_CONFIGURED = True


def _get_win32_libs() -> tuple[Any, Any, Any]:
    if sys.platform != "win32":
        raise RuntimeError("Win32 API доступны только на Windows")
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        raise RuntimeError("ctypes.windll недоступен")
    user32, gdi32, kernel32 = windll.user32, windll.gdi32, windll.kernel32
    _configure_win32_signatures(user32, gdi32, kernel32)
    return user32, gdi32, kernel32


class Win32DesktopDriver:
    """Живой Win32 драйвер окна удалённой сессии (DPI-aware, PrintWindow+BitBlt, Foreground-checked SendInput)."""

    def __init__(self) -> None:
        self._dpi_initialized = False

    def ensure_dpi_awareness(self) -> None:
        if sys.platform != "win32" or self._dpi_initialized:
            return
        user32, _, _ = _get_win32_libs()
        try:
            user32.SetProcessDpiAwarenessContext(_DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2)
        except Exception:
            with contextlib.suppress(Exception):
                user32.SetProcessDPIAware()
        self._dpi_initialized = True

    def get_virtual_desktop_rect(self) -> ScreenRect:
        self.ensure_dpi_awareness()
        user32, _, _ = _get_win32_libs()
        return ScreenRect(
            left=int(user32.GetSystemMetrics(_SM_XVIRTUALSCREEN)),
            top=int(user32.GetSystemMetrics(_SM_YVIRTUALSCREEN)),
            width=max(1, int(user32.GetSystemMetrics(_SM_CXVIRTUALSCREEN))),
            height=max(1, int(user32.GetSystemMetrics(_SM_CYVIRTUALSCREEN))),
        )

    def get_client_screen_rect(self, hwnd: int) -> ScreenRect | None:
        self.ensure_dpi_awareness()
        user32, _, _ = _get_win32_libs()
        rect = _RECT()
        if not user32.GetClientRect(ctypes.c_void_p(hwnd), ctypes.byref(rect)):
            return None
        w = int(rect.right - rect.left)
        h = int(rect.bottom - rect.top)
        if w <= 0 or h <= 0:
            return None
        pt = _POINT(0, 0)
        if not user32.ClientToScreen(ctypes.c_void_p(hwnd), ctypes.byref(pt)):
            return None
        return ScreenRect(left=int(pt.x), top=int(pt.y), width=w, height=h)

    def _get_process_basename(self, pid: int) -> str:
        _, _, kernel32 = _get_win32_libs()
        handle = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return ""
        try:
            buf_len = ctypes.c_uint32(512)
            buf = ctypes.create_unicode_buffer(512)
            ok = kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(buf_len))
            if not ok:
                return ""
            return os.path.basename(buf.value).lower()
        finally:
            kernel32.CloseHandle(handle)

    def _get_window_title_and_class(self, hwnd: int) -> tuple[str, str]:
        user32, _, _ = _get_win32_libs()
        tbuf = ctypes.create_unicode_buffer(256)
        user32.GetWindowTextW(ctypes.c_void_p(hwnd), tbuf, 256)
        cbuf = ctypes.create_unicode_buffer(128)
        user32.GetClassNameW(ctypes.c_void_p(hwnd), cbuf, 128)
        return sanitize_window_title(tbuf.value), cbuf.value.strip()

    def list_provider_windows(
        self,
        process_names: tuple[str, ...],
        *,
        preferred_pid: int | None = None,
        min_width: int = 320,
        min_height: int = 240,
    ) -> list[BoundWindow]:
        """Ищет видимые, не свёрнутые top-level окна провайдера (RustDesk / RuDesktop / AnyDesk)."""
        self.ensure_dpi_awareness()
        user32, _, _ = _get_win32_libs()
        allowed = {name.lower() for name in process_names}
        allowed.update(
            {name[:-4] for name in allowed if name.endswith(".exe")}
            | {f"{name}.exe" for name in allowed if not name.endswith(".exe")}
        )
        found: list[BoundWindow] = []

        winfunctype = getattr(ctypes, "WINFUNCTYPE", None)
        if winfunctype is None:
            return []
        enum_proc_type = winfunctype(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)

        def _callback(hwnd_val: int, _lparam: int) -> bool:
            hwnd = int(hwnd_val)
            if not user32.IsWindowVisible(ctypes.c_void_p(hwnd)):
                return True
            if user32.IsIconic(ctypes.c_void_p(hwnd)):
                return True
            # Пропускаем диалоги/дочерние окна с owner
            if user32.GetWindow(ctypes.c_void_p(hwnd), _GW_OWNER):
                return True

            pid_c = ctypes.c_uint32(0)
            user32.GetWindowThreadProcessId(ctypes.c_void_p(hwnd), ctypes.byref(pid_c))
            pid = int(pid_c.value)
            if pid <= 0:
                return True

            proc_name = self._get_process_basename(pid)
            if proc_name not in allowed:
                return True

            rect = self.get_client_screen_rect(hwnd)
            if rect is None or rect.width < min_width or rect.height < min_height:
                return True

            safe_title, class_name = self._get_window_title_and_class(hwnd)
            found.append(
                BoundWindow(
                    hwnd=hwnd,
                    pid=pid,
                    process_name=proc_name,
                    class_name=class_name,
                    safe_title=safe_title,
                    client_rect=rect,
                )
            )
            return True

        cb = enum_proc_type(_callback)
        user32.EnumWindows(cb, 0)

        # Сортируем: приоритет окну сессии (не «настройки»), совпадение preferred_pid, затем наибольшая площадь
        def _rank(win: BoundWindow) -> tuple[int, int, int]:
            low = win.safe_title.lower()
            is_settings = 1 if ("настройк" in low or "settings" in low) else 0
            pid_match = 0 if (preferred_pid is not None and win.pid == preferred_pid) else 1
            area = win.client_rect.width * win.client_rect.height
            return (is_settings, pid_match, -area)

        found.sort(key=_rank)
        return found

    def validate_window(self, bound: BoundWindow) -> BoundWindow | None:
        """Проверяет, что привязанное окно всё ещё живо, видимо, не свёрнуто и принадлежит тому же PID."""
        self.ensure_dpi_awareness()
        user32, _, _ = _get_win32_libs()
        hwnd_ptr = ctypes.c_void_p(bound.hwnd)
        if not user32.IsWindow(hwnd_ptr) or not user32.IsWindowVisible(hwnd_ptr):
            return None
        if user32.IsIconic(hwnd_ptr):
            return None

        pid_c = ctypes.c_uint32(0)
        user32.GetWindowThreadProcessId(hwnd_ptr, ctypes.byref(pid_c))
        if int(pid_c.value) != bound.pid:
            return None

        rect = self.get_client_screen_rect(bound.hwnd)
        if rect is None or rect.width < 100 or rect.height < 100:
            return None

        safe_title, class_name = self._get_window_title_and_class(bound.hwnd)
        return BoundWindow(
            hwnd=bound.hwnd,
            pid=bound.pid,
            process_name=bound.process_name,
            class_name=class_name,
            safe_title=safe_title,
            client_rect=rect,
        )

    def get_window_screen_rect(self, hwnd: int) -> ScreenRect | None:
        self.ensure_dpi_awareness()
        user32, _, _ = _get_win32_libs()
        rect = _RECT()
        if not user32.GetWindowRect(ctypes.c_void_p(hwnd), ctypes.byref(rect)):
            return None
        w = int(rect.right - rect.left)
        h = int(rect.bottom - rect.top)
        if w <= 0 or h <= 0:
            return None
        return ScreenRect(left=int(rect.left), top=int(rect.top), width=w, height=h)

    def capture_window_png(self, bound: BoundWindow) -> tuple[bytes, ScreenRect, str]:
        """Снимает окно через `PrintWindow` (client -> full window) с fallback на `BitBlt`."""
        fresh = self.validate_window(bound)
        if fresh is None:
            raise RuntimeError("Окно удалённой сессии недоступно, закрыто или свёрнуто")

        rect = fresh.client_rect
        png_pw = self._capture_gdi(
            fresh.hwnd,
            rect,
            use_print_window=True,
            pw_flags=_PW_CLIENTONLY | _PW_RENDERFULLCONTENT,
        )
        if png_pw is not None and not is_blank_png(png_pw):
            return png_pw, rect, "print_window"

        # GPU/Direct2D/Sciter-окна (например, RuDesktop H-SMILE-FRAME) часто игнорируют PW_CLIENTONLY,
        # но корректно рендерятся через полный PrintWindow(PW_RENDERFULLCONTENT)
        wrect = self.get_window_screen_rect(fresh.hwnd)
        if wrect is not None:
            png_full = self._capture_gdi(
                fresh.hwnd,
                wrect,
                use_print_window=True,
                pw_flags=_PW_RENDERFULLCONTENT,
            )
            if png_full is not None and not is_blank_png(png_full):
                # Пробуем вырезать клиентскую область; если она сама не пустая — возвращаем её
                dx = max(0, rect.left - wrect.left)
                dy = max(0, rect.top - wrect.top)
                if dx + rect.width <= wrect.width and dy + rect.height <= wrect.height:
                    cropped_img = Image.open(io.BytesIO(png_full)).crop(
                        (dx, dy, dx + rect.width, dy + rect.height)
                    )
                    cbuf = io.BytesIO()
                    cropped_img.save(cbuf, format="PNG")
                    cropped_bytes = cbuf.getvalue()
                    if not is_blank_png(cropped_bytes):
                        return cropped_bytes, rect, "print_window_cropped"
                return png_full, wrect, "print_window_full"

        png_blt = self._capture_gdi(fresh.hwnd, rect, use_print_window=False)
        if png_blt is not None and not is_blank_png(png_blt):
            return png_blt, rect, "bitblt"

        raise RuntimeError(
            "Захват окна вернул пустой/чёрный кадр (PrintWindow и BitBlt не получили изображение)"
        )

    def _capture_gdi(
        self,
        hwnd: int,
        rect: ScreenRect,
        *,
        use_print_window: bool,
        pw_flags: int = _PW_CLIENTONLY | _PW_RENDERFULLCONTENT,
    ) -> bytes | None:
        user32, gdi32, _ = _get_win32_libs()
        w, h = rect.width, rect.height
        src_dc = user32.GetDC(ctypes.c_void_p(0))
        if not src_dc:
            return None
        mem_dc = gdi32.CreateCompatibleDC(src_dc)
        bmp = gdi32.CreateCompatibleBitmap(src_dc, w, h)
        old_obj = gdi32.SelectObject(mem_dc, bmp)
        try:
            if use_print_window:
                ok = bool(
                    user32.PrintWindow(
                        ctypes.c_void_p(hwnd),
                        mem_dc,
                        pw_flags,
                    )
                )
            else:
                ok = bool(
                    gdi32.BitBlt(
                        mem_dc,
                        0,
                        0,
                        w,
                        h,
                        src_dc,
                        rect.left,
                        rect.top,
                        _SRCCOPY,
                    )
                )
            if not ok:
                return None

            bmi = _BITMAPINFO()
            bmi.bmiHeader.biSize = ctypes.sizeof(_BITMAPINFOHEADER)
            bmi.bmiHeader.biWidth = w
            bmi.bmiHeader.biHeight = -h  # top-down DIB
            bmi.bmiHeader.biPlanes = 1
            bmi.bmiHeader.biBitCount = 32
            bmi.bmiHeader.biCompression = 0  # BI_RGB

            buf = ctypes.create_string_buffer(w * h * 4)
            lines = gdi32.GetDIBits(
                mem_dc,
                bmp,
                0,
                h,
                buf,
                ctypes.byref(bmi),
                _DIB_RGB_COLORS,
            )
            if lines != h:
                return None

            img = Image.frombuffer("RGB", (w, h), buf.raw, "raw", "BGRX", 0, 1)
            out = io.BytesIO()
            img.save(out, format="PNG")
            return out.getvalue()
        finally:
            gdi32.SelectObject(mem_dc, old_obj)
            gdi32.DeleteObject(bmp)
            gdi32.DeleteDC(mem_dc)
            user32.ReleaseDC(ctypes.c_void_p(0), src_dc)

    def get_foreground_hwnd(self) -> int:
        user32, _, _ = _get_win32_libs()
        return int(user32.GetForegroundWindow() or 0)

    def is_target_foreground(self, target_hwnd: int) -> bool:
        user32, _, _ = _get_win32_libs()
        fg = self.get_foreground_hwnd()
        if fg == target_hwnd:
            return True
        if fg == 0:
            return False
        fg_root = int(user32.GetAncestor(ctypes.c_void_p(fg), _GA_ROOT) or 0)
        tgt_root = int(user32.GetAncestor(ctypes.c_void_p(target_hwnd), _GA_ROOT) or 0)
        return fg_root != 0 and fg_root == tgt_root

    def focus_window_and_verify(self, target_hwnd: int) -> bool:
        """Переводит фокус в окно сессии и строго проверяет, что оно стало foreground."""
        user32, _, _ = _get_win32_libs()
        user32.SetForegroundWindow(ctypes.c_void_p(target_hwnd))
        for _ in range(6):
            if self.is_target_foreground(target_hwnd):
                return True
            time.sleep(0.025)
        return self.is_target_foreground(target_hwnd)

    def _dispatch_inputs(self, inputs: list[_INPUT]) -> None:
        if not inputs:
            return
        user32, _, _ = _get_win32_libs()
        arr_type = _INPUT * len(inputs)
        arr = arr_type(*inputs)
        sent = int(user32.SendInput(len(inputs), ctypes.byref(arr), ctypes.sizeof(_INPUT)))
        if sent != len(inputs):
            raise RuntimeError(
                f"SendInput отправил {sent} из {len(inputs)} событий (возможна блокировка UIPI)"
            )

    def send_mouse_click(
        self,
        screen_x: int,
        screen_y: int,
        *,
        button: str = "left",
        double_click: bool = False,
    ) -> None:
        vd = self.get_virtual_desktop_rect()
        ax, ay = screen_xy_to_sendinput_abs(screen_x, screen_y, vd)
        move_flags = _MOUSEEVENTF_MOVE | _MOUSEEVENTF_ABSOLUTE | _MOUSEEVENTF_VIRTUALDESK

        if button == "right":
            down_flag, up_flag = _MOUSEEVENTF_RIGHTDOWN, _MOUSEEVENTF_RIGHTUP
        elif button == "middle":
            down_flag, up_flag = _MOUSEEVENTF_MIDDLEDOWN, _MOUSEEVENTF_MIDDLEUP
        else:
            down_flag, up_flag = _MOUSEEVENTF_LEFTDOWN, _MOUSEEVENTF_LEFTUP

        events: list[_INPUT] = [
            _INPUT(
                type=_INPUT_MOUSE,
                union=_INPUT_UNION(mi=_MOUSEINPUT(dx=ax, dy=ay, dwFlags=move_flags)),
            )
        ]
        clicks = 2 if double_click else 1
        for _ in range(clicks):
            events.append(
                _INPUT(
                    type=_INPUT_MOUSE,
                    union=_INPUT_UNION(mi=_MOUSEINPUT(dx=ax, dy=ay, dwFlags=down_flag)),
                )
            )
            events.append(
                _INPUT(
                    type=_INPUT_MOUSE,
                    union=_INPUT_UNION(mi=_MOUSEINPUT(dx=ax, dy=ay, dwFlags=up_flag)),
                )
            )
        self._dispatch_inputs(events)

    def send_mouse_scroll(self, screen_x: int, screen_y: int, delta_x: int, delta_y: int) -> None:
        vd = self.get_virtual_desktop_rect()
        ax, ay = screen_xy_to_sendinput_abs(screen_x, screen_y, vd)
        move_flags = _MOUSEEVENTF_MOVE | _MOUSEEVENTF_ABSOLUTE | _MOUSEEVENTF_VIRTUALDESK
        events: list[_INPUT] = [
            _INPUT(
                type=_INPUT_MOUSE,
                union=_INPUT_UNION(mi=_MOUSEINPUT(dx=ax, dy=ay, dwFlags=move_flags)),
            )
        ]
        if delta_y != 0:
            # В Windows положительный WHEEL — вверх, отрицательный — вниз (delta_y > 0 = скролл вниз)
            amount = ctypes.c_uint32((-delta_y * _WHEEL_DELTA) & 0xFFFFFFFF).value
            events.append(
                _INPUT(
                    type=_INPUT_MOUSE,
                    union=_INPUT_UNION(
                        mi=_MOUSEINPUT(mouseData=amount, dwFlags=_MOUSEEVENTF_WHEEL)
                    ),
                )
            )
        if delta_x != 0:
            amount_x = ctypes.c_uint32((delta_x * _WHEEL_DELTA) & 0xFFFFFFFF).value
            events.append(
                _INPUT(
                    type=_INPUT_MOUSE,
                    union=_INPUT_UNION(
                        mi=_MOUSEINPUT(mouseData=amount_x, dwFlags=_MOUSEEVENTF_HWHEEL)
                    ),
                )
            )
        self._dispatch_inputs(events)

    def send_key_combo(self, key_spec: str) -> None:
        vks = parse_key_combo_to_vks(key_spec)
        events: list[_INPUT] = []
        for vk in vks:
            events.append(
                _INPUT(type=_INPUT_KEYBOARD, union=_INPUT_UNION(ki=_KEYBDINPUT(wVk=vk, dwFlags=0)))
            )
        for vk in reversed(vks):
            events.append(
                _INPUT(
                    type=_INPUT_KEYBOARD,
                    union=_INPUT_UNION(ki=_KEYBDINPUT(wVk=vk, dwFlags=_KEYEVENTF_KEYUP)),
                )
            )
        self._dispatch_inputs(events)

    def send_unicode_text(self, text: str) -> None:
        """Отправляет UTF-16LE символы через `KEYEVENTF_UNICODE` (корректная кириллица и латиница)."""
        raw_utf16 = text.encode("utf-16-le")
        events: list[_INPUT] = []
        for idx in range(0, len(raw_utf16), 2):
            code_unit = int.from_bytes(raw_utf16[idx : idx + 2], "little")
            events.append(
                _INPUT(
                    type=_INPUT_KEYBOARD,
                    union=_INPUT_UNION(
                        ki=_KEYBDINPUT(wVk=0, wScan=code_unit, dwFlags=_KEYEVENTF_UNICODE)
                    ),
                )
            )
            events.append(
                _INPUT(
                    type=_INPUT_KEYBOARD,
                    union=_INPUT_UNION(
                        ki=_KEYBDINPUT(
                            wVk=0,
                            wScan=code_unit,
                            dwFlags=_KEYEVENTF_UNICODE | _KEYEVENTF_KEYUP,
                        )
                    ),
                )
            )
        # Отправляем батчами, чтобы не переполнить очередь ввода
        chunk_size = 64
        for offset in range(0, len(events), chunk_size):
            self._dispatch_inputs(events[offset : offset + chunk_size])
            time.sleep(0.01)
