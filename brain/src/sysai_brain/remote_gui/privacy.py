"""Локальный `VisualPrivacyRedactor` — детектирование и замазывание секретов ДО отправки в Vision LLM и Telegram."""

from __future__ import annotations

import hashlib
import io
import re

from PIL import Image, ImageDraw
from pydantic import BaseModel, ConfigDict, Field

from sysai_brain.remote_gui.models import RemoteFrame

# Жёстко запрещённые категории приложений (Hard Block в RemotePolicyGate)
BLOCKED_APP_CATEGORIES: dict[str, tuple[str, ...]] = {
    "banking": (
        "сбербанк",
        "сбер онлайн",
        "sberbank",
        "тинькофф",
        "т-банк",
        "tbank",
        "t-bank",
        "альфа-банк",
        "alfabank",
        "втб онлайн",
        "vtb.ru",
        "банк-клиент",
        "онлайн-банк",
        "online banking",
        "internet bank",
        "ibank",
        "raiffeisen",
    ),
    "password_manager": (
        "keepass",
        "1password",
        "bitwarden",
        "lastpass",
        "dashlane",
        "keychain access",
        "менеджер паролей",
    ),
    "personal_messenger": (
        "telegram desktop",
        "web.telegram",
        "whatsapp",
        "viber",
        "signal desktop",
        "vk messenger",
        "личные сообщения",
    ),
}

# Паттерны чувствительных данных на экране (карты, пароли, коды, токены)
SENSITIVE_TEXT_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "card_number",
        re.compile(r"\b(?:\d{4}[ -]?){3}\d{4}\b"),
        "[REDACTED:CARD]",
    ),
    (
        "cvv_code",
        re.compile(r"(?i)\b(cvv|cvc|cvv2|пин-код|pin)\s*[:=#-]?\s*\d{3,4}\b"),
        r"\1=[REDACTED:PIN_CVV]",
    ),
    (
        "sms_otp",
        re.compile(
            r"(?i)(код\s+подтверждения|sms[- ]?код|verification\s+code|otp)\s*[:=-]?\s*\d{4,8}"
        ),
        r"\1: [REDACTED:OTP]",
    ),
    (
        "password_field",
        re.compile(
            r"(?i)\b(пароль|password|passwd|pwd|secret|token|api[-_]?key)\s*[:=]\s*([^\s\"';,]+)"
        ),
        r"\1=[REDACTED:SECRET]",
    ),
    (
        "bearer_or_api_key",
        re.compile(
            r"(?i)\b(?:Bearer\s+[A-Za-z0-9._~+/=-]{8,}|sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}|gh[pous]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|\d{8,11}:[A-Za-z0-9_-]{30,})"
        ),
        "[REDACTED:TOKEN]",
    ),
]


class RedactedFrameResult(BaseModel):
    """Результат локальной приватной обработки кадра до выхода за пределы локального контроллера."""

    model_config = ConfigDict(extra="forbid")

    original_sha256: str
    redacted_sha256: str
    redacted_png_bytes: bytes = Field(exclude=True)
    redacted_regions_count: int = Field(ge=0)
    redacted_text_count: int = Field(ge=0)
    blocked_app_category: str | None = None
    blocked_app_marker: str | None = None
    cleaned_ocr_text: str = ""
    privacy_flags: list[str] = Field(default_factory=list)


def detect_blocked_app(text: str, window_hints: list[str] | None = None) -> tuple[str, str] | None:
    """Возвращает `(category, marker)`, если на экране открыт банк, менеджер паролей или личный мессенджер."""
    haystack = (text + "\n" + "\n".join(window_hints or [])).lower()
    for category, markers in BLOCKED_APP_CATEGORIES.items():
        for marker in markers:
            if marker in haystack:
                return category, marker
    return None


def redact_sensitive_screen_text(text: str) -> tuple[str, int, list[str]]:
    """Маскирует номера карт, CVV, пароли, SMS-коды и API-токены в OCR-тексте."""
    cleaned = text
    total = 0
    flags: list[str] = []
    for label, pattern, replacement in SENSITIVE_TEXT_PATTERNS:
        updated, count = pattern.subn(replacement, cleaned)
        if count > 0:
            cleaned = updated
            total += count
            flags.append(label)
    return cleaned, total, flags


class VisualPrivacyRedactor:
    """Локальный визуальный и текстовый редактор приватности (выполняется ДО LLM и Telegram)."""

    def redact_frame(self, frame: RemoteFrame) -> RedactedFrameResult:
        blocked = detect_blocked_app(frame.ocr_text, frame.window_hints)
        cleaned_ocr, text_count, flags = redact_sensitive_screen_text(frame.ocr_text)

        img = Image.open(io.BytesIO(frame.png_bytes)).convert("RGB")
        draw = ImageDraw.Draw(img)
        w, h = img.size
        regions_masked = 0

        if blocked is not None:
            category, marker = blocked
            flags.append(f"blocked_app:{category}")
            # При открытом банковском окне / менеджере паролей / личном чате замазываем весь вьюпорт!
            vp = frame.viewport
            draw.rectangle(
                [vp.x, vp.y, min(w - 1, vp.x + vp.width), min(h - 1, vp.y + vp.height)],
                fill=(18, 18, 22),
                outline=(220, 40, 40),
                width=4,
            )
            regions_masked += 1
            cleaned_ocr = (
                f"[PRIVACY BLOCKED: обнаружено запрещённое приложение категории '{category}' "
                f"(маркер: '{marker}'). Содержимое экрана скрыто, действия заблокированы.]"
            )
            text_count = max(1, text_count)
        elif text_count > 0:
            # Замазываем все обнаруженные поля ввода (пароли/карты) + верхнюю чувствительную зону
            for el in frame.ui_elements:
                if el.kind == "input":
                    draw.rectangle(
                        [el.x, el.y, min(w - 1, el.x + el.width), min(h - 1, el.y + el.height)],
                        fill=(15, 15, 18),
                        outline=(240, 180, 40),
                        width=2,
                    )
                    regions_masked += 1
            if regions_masked == 0:
                # Консервативный fallback: замазываем нижнюю/центральную полосу, если контуры полей не найдены
                vp = frame.viewport
                band_y1 = vp.y + int(vp.height * 0.25)
                band_y2 = vp.y + int(vp.height * 0.50)
                draw.rectangle(
                    [vp.x + 12, band_y1, max(vp.x + 20, vp.x + vp.width - 12), band_y2],
                    fill=(15, 15, 18),
                    outline=(240, 180, 40),
                    width=2,
                )
                regions_masked += 1

        # Перекодируем PNG начисто (без исходных tEXt/метаданных чанков, чтобы не было утечек в байтах PNG!)
        out_buf = io.BytesIO()
        img.save(out_buf, format="PNG")
        redacted_bytes = out_buf.getvalue()
        redacted_sha = hashlib.sha256(redacted_bytes).hexdigest()

        return RedactedFrameResult(
            original_sha256=frame.sha256,
            redacted_sha256=redacted_sha,
            redacted_png_bytes=redacted_bytes,
            redacted_regions_count=regions_masked,
            redacted_text_count=text_count,
            blocked_app_category=blocked[0] if blocked else None,
            blocked_app_marker=blocked[1] if blocked else None,
            cleaned_ocr_text=cleaned_ocr,
            privacy_flags=flags,
        )
