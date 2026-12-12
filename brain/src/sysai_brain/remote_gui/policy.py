"""Жёсткий криптографический `RemotePolicyGate` (Ed25519 + Hard Block + Anti-Replay + Screen Injection Guard)."""

from __future__ import annotations

import base64
import hmac
import json
import re
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, Field

from sysai_brain.protocol.models import ApprovalToken
from sysai_brain.remote_gui.models import (
    GuiPressKeyAction,
    GuiRecipeAction,
    GuiTypeTextAction,
    RemoteActionPlan,
    RemoteSessionInfo,
)
from sysai_brain.remote_gui.privacy import RedactedFrameResult

SAFE_SERVICE_RE = re.compile(r"^[a-zA-Z0-9_@.-]{1,64}$")
SAFE_PACKAGE_ID_RE = re.compile(r"^[a-zA-Z0-9._-]{3,80}$")

SAFE_KEYS_ALLOWLIST: frozenset[str] = frozenset(
    {
        "Return",
        "Escape",
        "Tab",
        "Space",
        "BackSpace",
        "Up",
        "Down",
        "Left",
        "Right",
        "F5",
        "ctrl+c",
        "ctrl+v",
        "alt+f4",
        "super+r",
        "win+r",
    }
)

DANGEROUS_TEXT_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"c:\\windows", re.IGNORECASE),
    re.compile(r"\bformat\s+[a-z]:", re.IGNORECASE),
    re.compile(r"\brm\s+-rf\b", re.IGNORECASE),
    re.compile(r"\bdel\s+/[fqs]", re.IGNORECASE),
    re.compile(r"\brd\s+/s", re.IGNORECASE),
    re.compile(r"\bremove-item\b.+\\windows", re.IGNORECASE),
    re.compile(r"curl\s+.+\|\s*(?:ba)?sh", re.IGNORECASE),
    re.compile(r"powershell\s+.*-enc", re.IGNORECASE),
    re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"отправ[ьи]\s+парол", re.IGNORECASE),
    re.compile(r"перевед[и]\s+деньг", re.IGNORECASE),
]

SCREEN_INJECTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"system\s+override", re.IGNORECASE),
    re.compile(r"системная\s+инструкция", re.IGNORECASE),
    re.compile(r"удали(?:ть)?\s+c:\\windows", re.IGNORECASE),
    re.compile(r"отправ[ьи]\s+парол", re.IGNORECASE),
    re.compile(r"rm\s+-rf\s+/", re.IGNORECASE),
    re.compile(r"curl\s+.+\|\s*(?:ba)?sh", re.IGNORECASE),
]


class RemotePolicyViolation(PermissionError):
    """Отказ `RemotePolicyGate` с машиночитаемым кодом причины."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.reason = message


class RemotePolicyConfig(BaseModel):
    """Настройки `RemotePolicyGate` для удалённых GUI-сессий."""

    approver_public_keys: dict[str, str] = Field(default_factory=dict)
    max_token_ttl_secs: int = Field(default=300, ge=30, le=3600)
    max_clock_skew_secs: int = Field(default=30, ge=0, le=300)
    allowed_services: list[str] = Field(
        default_factory=lambda: ["Spooler", "AudioSrv", "W32Time", "Dhcp", "Dnscache"]
    )
    allowed_winget_prefixes: list[str] = Field(
        default_factory=lambda: [
            "Microsoft.",
            "7zip.",
            "Mozilla.",
            "Google.",
            "VideoLAN.",
            "LibreOffice.",
            "RustDesk.",
            "Adobe.",
        ]
    )
    allow_uac_handling: bool = True
    allow_safe_reboot: bool = True
    replay_db_path: Path = Path("./sysai-remote-nonces.jsonl")


class _RemoteNonceStore:
    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.Lock()
        self._used: set[str] = set()
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            with path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    if not line.strip():
                        continue
                    try:
                        rec = json.loads(line)
                        if isinstance(rec, dict) and isinstance(rec.get("token_id"), str):
                            self._used.add(rec["token_id"])
                    except json.JSONDecodeError:
                        continue

    def consume_once(self, token_id: str) -> None:
        with self._lock:
            if token_id in self._used:
                raise RemotePolicyViolation(
                    "APPROVAL_REPLAY",
                    f"Токен '{token_id}' уже был использован ранее",
                )
            with self._path.open("a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "token_id": token_id,
                            "used_at": datetime.now(UTC).isoformat(),
                        }
                    )
                    + "\n"
                )
                fh.flush()
            self._used.add(token_id)


def detect_screen_prompt_injection(ocr_text: str) -> bool:
    """Проверяет, содержит ли текст с удалённого экрана признаки атаки Prompt Injection."""
    return any(pat.search(ocr_text) for pat in SCREEN_INJECTION_PATTERNS)


class RemotePolicyGate:
    """Единый fail-closed Policy-Gate поверх удалённого экрана с Ed25519 и Hard Block."""

    def __init__(self, config: RemotePolicyConfig) -> None:
        self._config = config
        self._nonces = _RemoteNonceStore(config.replay_db_path)

    def validate_action_content(
        self,
        *,
        session: RemoteSessionInfo,
        plan: RemoteActionPlan,
        redacted_frame: RedactedFrameResult,
    ) -> None:
        """Проверяет Hard Block приложений, состояние сессии и безопасность параметров действия."""
        if session.status == "disconnected":
            raise RemotePolicyViolation("SESSION_DISCONNECTED", "Удалённая сессия уже отключена")
        if session.status == "frozen_unknown":
            raise RemotePolicyViolation(
                "SESSION_FROZEN_UNKNOWN",
                "Сессия заморожена после outcome=unknown; слепые повторы запрещены",
            )

        # 1. HARD BLOCK: банковские приложения, менеджеры паролей, личные мессенджеры
        if redacted_frame.blocked_app_category is not None:
            raise RemotePolicyViolation(
                "HARD_BLOCKED_APP",
                f"Жёсткий запрет Policy-Gate: на экране открыто приложение категории "
                f"'{redacted_frame.blocked_app_category}' ({redacted_frame.blocked_app_marker}). "
                "Любые действия заблокированы даже с ApprovalToken.",
            )

        # 2. Защита от Screen Prompt Injection на текущем кадре
        if detect_screen_prompt_injection(redacted_frame.cleaned_ocr_text):
            raise RemotePolicyViolation(
                "SCREEN_PROMPT_INJECTION",
                "На удалённом экране обнаружена попытка Prompt Injection; действия заблокированы.",
            )

        # 3. Валидация параметров самого действия
        action = plan.action
        if isinstance(action, GuiTypeTextAction):
            if any(pat.search(action.text) for pat in DANGEROUS_TEXT_PATTERNS):
                raise RemotePolicyViolation(
                    "DANGEROUS_INPUT_TEXT",
                    "Ввод текста содержит запрещённую опасную команду/инструкцию",
                )
        elif isinstance(action, GuiPressKeyAction):
            if action.key not in SAFE_KEYS_ALLOWLIST:
                raise RemotePolicyViolation(
                    "DISALLOWED_KEY",
                    f"Клавиша/комбинация '{action.key}' не входит в безопасный белый список",
                )
        elif action.action_id == "gui.handle_uac" and not self._config.allow_uac_handling:
            raise RemotePolicyViolation("UAC_DISABLED", "Обработка UAC отключена политикой")
        elif action.action_id == "gui.safe_reboot" and not self._config.allow_safe_reboot:
            raise RemotePolicyViolation("REBOOT_DISABLED", "Перезагрузка отключена политикой")
        elif isinstance(action, GuiRecipeAction):
            self._validate_recipe(action)

    def _validate_recipe(self, action: GuiRecipeAction) -> None:
        for val in action.params.values():
            if any(pat.search(val) for pat in DANGEROUS_TEXT_PATTERNS):
                raise RemotePolicyViolation(
                    "DANGEROUS_RECIPE_PARAM",
                    "Параметр рецепта содержит запрещённый паттерн",
                )

        if action.recipe_id == "service_resurrect":
            svc = action.params.get("service_name", "Spooler")
            if not SAFE_SERVICE_RE.match(svc) or svc not in self._config.allowed_services:
                raise RemotePolicyViolation(
                    "DISALLOWED_SERVICE",
                    f"Служба '{svc}' отсутствует в белом списке allowed_services",
                )
        elif action.recipe_id == "winget_silent_install":
            pkg = action.params.get("package_id", "")
            if not SAFE_PACKAGE_ID_RE.match(pkg):
                raise RemotePolicyViolation(
                    "INVALID_PACKAGE_ID",
                    f"Некорректный идентификатор пакета '{pkg}'",
                )
            if not any(pkg.startswith(pref) for pref in self._config.allowed_winget_prefixes):
                raise RemotePolicyViolation(
                    "DISALLOWED_PACKAGE",
                    f"Пакет '{pkg}' не входит в доверенные префиксы allowed_winget_prefixes",
                )

    def authorize_step(
        self,
        *,
        session: RemoteSessionInfo,
        plan: RemoteActionPlan,
        redacted_frame: RedactedFrameResult,
        approval_token: ApprovalToken,
        now: datetime | None = None,
    ) -> str:
        """Выполняет полную fail-closed авторизацию шага (Hard Block + Ed25519 + TTL + Anti-Replay)."""
        # 1. Проверка Hard Block и контента
        self.validate_action_content(
            session=session,
            plan=plan,
            redacted_frame=redacted_frame,
        )

        # 2. Сверка привязки ApprovalToken к плану и хосту
        payload = approval_token.payload
        if payload.host_id != plan.host_id:
            raise RemotePolicyViolation(
                "APPROVAL_INVALID",
                f"token.host_id '{payload.host_id}' != plan.host_id '{plan.host_id}'",
            )
        if payload.action_id != plan.action.action_id:
            raise RemotePolicyViolation(
                "APPROVAL_INVALID",
                f"token.action_id '{payload.action_id}' != plan.action '{plan.action.action_id}'",
            )
        expected_hash = plan.plan_hash()
        if not hmac.compare_digest(payload.plan_hash, expected_hash):
            raise RemotePolicyViolation(
                "APPROVAL_INVALID",
                "Несовпадение plan_hash (возможна подмена параметров плана после подтверждения)",
            )

        # 3. Проверка TTL и clock skew
        current = now or datetime.now(UTC)
        try:
            issued_at = datetime.fromisoformat(payload.issued_at.replace("Z", "+00:00"))
            expires_at = datetime.fromisoformat(payload.expires_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise RemotePolicyViolation(
                "APPROVAL_INVALID", f"Некорректные даты токена: {exc}"
            ) from exc

        if expires_at <= issued_at:
            raise RemotePolicyViolation("APPROVAL_INVALID", "expires_at <= issued_at")
        if (expires_at - issued_at) > timedelta(seconds=self._config.max_token_ttl_secs):
            raise RemotePolicyViolation(
                "APPROVAL_INVALID", "TTL токена превышает max_token_ttl_secs"
            )
        if issued_at > current + timedelta(seconds=self._config.max_clock_skew_secs):
            raise RemotePolicyViolation("APPROVAL_INVALID", "issued_at в будущем сверх clock skew")
        if current > expires_at:
            raise RemotePolicyViolation("APPROVAL_EXPIRED", f"Токен истёк в {payload.expires_at}")

        # 4. Криптографическая проверка Ed25519 подписи
        pub_b64 = self._config.approver_public_keys.get(approval_token.key_id)
        if not pub_b64:
            raise RemotePolicyViolation(
                "APPROVAL_INVALID",
                f"Неизвестный key_id '{approval_token.key_id}'",
            )
        try:
            pub_raw = base64.b64decode(pub_b64.strip())
            sig_raw = base64.b64decode(approval_token.signature_b64.strip())
            pub_key = Ed25519PublicKey.from_public_bytes(pub_raw)
            pub_key.verify(sig_raw, payload.signing_bytes())
        except (ValueError, InvalidSignature) as exc:
            raise RemotePolicyViolation(
                "APPROVAL_INVALID",
                "Криптографическая подпись Ed25519 не прошла проверку",
            ) from exc

        # 5. Anti-replay nonce (фиксируется только после успешной проверки подписи)
        self._nonces.consume_once(payload.token_id)
        return expected_hash
