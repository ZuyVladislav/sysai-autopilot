"""Декларативный реестр провайдеров (RustDesk / AnyDesk / RuDesktop) и Single-Connect Latch."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import shutil
import threading
from dataclasses import dataclass
from typing import Literal

from sysai_brain.remote_gui.models import RemoteProviderId

NUMERIC_ID_RE = re.compile(r"^\d{5,20}$")


class DuplicateConnectError(RuntimeError):
    """Блокировка повторного connect по тому же target в рамках одного процесса (Single-Connect Latch)."""


@dataclass(frozen=True)
class ProviderSpec:
    """Декларативное описание клиента удалённого доступа (без закрытых локальных путей)."""

    provider_id: RemoteProviderId
    display_name: str
    open_source: bool
    process_names: tuple[str, ...]
    env_exe_var: str
    cli_candidates: tuple[str, ...]
    connect_flag: str | None = None

    def build_connect_args(self, normalized_target: str) -> list[str]:
        if self.connect_flag:
            return [self.connect_flag, normalized_target]
        return [normalized_target]


DEFAULT_PROVIDERS: dict[RemoteProviderId, ProviderSpec] = {
    "rustdesk": ProviderSpec(
        provider_id="rustdesk",
        display_name="RustDesk (Open-Source Default)",
        open_source=True,
        process_names=("rustdesk", "rustdesk.exe"),
        env_exe_var="SYSAI_RUSTDESK_EXE",
        cli_candidates=("rustdesk", "rustdesk.exe"),
        connect_flag="--connect",
    ),
    "anydesk": ProviderSpec(
        provider_id="anydesk",
        display_name="AnyDesk",
        open_source=False,
        process_names=("anydesk", "anydesk.exe"),
        env_exe_var="SYSAI_ANYDESK_EXE",
        cli_candidates=("anydesk", "AnyDesk.exe"),
        connect_flag=None,
    ),
    "rudesktop": ProviderSpec(
        provider_id="rudesktop",
        display_name="RuDesktop",
        open_source=False,
        process_names=("rudesktop", "rudesktop.exe"),
        env_exe_var="SYSAI_RUDESKTOP_EXE",
        cli_candidates=("rudesktop", "rudesktop.exe"),
        connect_flag="--connect",
    ),
}


def get_provider_spec(provider_id: RemoteProviderId) -> ProviderSpec:
    """Возвращает декларативную спецификацию провайдера."""
    return DEFAULT_PROVIDERS[provider_id]


def normalize_target_id(raw_target: str) -> str:
    """Валидирует и нормализует целевой адрес: строго IPv4 или 5–20 цифр (защита от flag/shell injection)."""
    cleaned = raw_target.strip()
    if not cleaned:
        raise ValueError("Пустой target ID")
    if any(ch in cleaned for ch in ("\x00", "\n", "\r", ";", "|", "&", "$", "`", '"', "'")):
        raise ValueError("Недопустимые спецсимволы в target ID")
    if cleaned.startswith("-"):
        raise ValueError("Target ID не может начинаться с дефиса (защита от CLI flag injection)")

    # 1. Проверка валидного IPv4
    try:
        ipv4 = ipaddress.IPv4Address(cleaned)
        return str(ipv4)
    except ipaddress.AddressValueError:
        pass

    # 2. Проверка 5–20 цифр (после удаления пробелов и дефисов, как в RustDesk/AnyDesk/RuDesktop)
    compact = re.sub(r"[\s-]+", "", cleaned)
    if NUMERIC_ID_RE.match(compact):
        return compact

    raise ValueError(
        f"Невалидный target ID '{raw_target}': допускается только 5–20 цифр или IPv4-адрес"
    )


def mask_target_id(normalized_target: str) -> str:
    """Маскирует target ID для безопасного отображения в логах и уведомлениях."""
    if "." in normalized_target:
        parts = normalized_target.split(".")
        return f"{parts[0]}.{parts[1]}.*.*"
    if len(normalized_target) <= 4:
        return "****"
    return f"{normalized_target[:3]}***{normalized_target[-2:]}"


def resolve_provider_executable(spec: ProviderSpec, explicit_path: str | None = None) -> str | None:
    """Находит исполняемый файл провайдера через явный конфиг, переменную окружения или PATH."""
    if explicit_path and os.path.isfile(explicit_path):
        return explicit_path

    env_val = os.environ.get(spec.env_exe_var, "").strip()
    if env_val and os.path.isfile(env_val):
        return env_val

    for candidate in spec.cli_candidates:
        found = shutil.which(candidate)
        if found:
            return found
    return None


LatchState = Literal["dispatching_or_unknown", "connected"]


class SingleConnectLatch:
    """Per-process HMAC-SHA256 защёлка против слепых повторных подключений к одному и тому же target."""

    MAX_ENTRIES = 64

    def __init__(self, secret_key: bytes | None = None) -> None:
        self._key = secret_key or secrets.token_bytes(32)
        self._lock = threading.Lock()
        self._entries: dict[str, LatchState] = {}

    def fingerprint(self, provider: RemoteProviderId, normalized_target: str) -> str:
        msg = f"{provider}:{normalized_target}".encode()
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def claim(self, provider: RemoteProviderId, normalized_target: str) -> str:
        """Атомарно занимает слот ДО вызова launcher'а; при дубле поднимает DuplicateConnectError."""
        fp = self.fingerprint(provider, normalized_target)
        with self._lock:
            if fp in self._entries:
                raise DuplicateConnectError(
                    f"duplicate-request-blocked: повторный connect к {provider} "
                    f"({mask_target_id(normalized_target)}) запрещён политикой Single-Connect Latch"
                )
            if len(self._entries) >= self.MAX_ENTRIES:
                oldest = next(iter(self._entries))
                del self._entries[oldest]
            self._entries[fp] = "dispatching_or_unknown"
        return fp

    def mark_connected(self, fp: str) -> None:
        with self._lock:
            if fp in self._entries:
                self._entries[fp] = "connected"

    def release_on_proven_disconnect(self, fp: str) -> None:
        """Снимает защёлку ТОЛЬКО после подтверждённого разрыва сессии."""
        with self._lock:
            self._entries.pop(fp, None)

    def get_state(self, fp: str) -> LatchState | None:
        with self._lock:
            return self._entries.get(fp)
