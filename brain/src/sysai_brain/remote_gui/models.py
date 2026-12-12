"""Строгие Pydantic v2 модели для Transport B (`remote_gui`: RustDesk / AnyDesk / RuDesktop)."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from sysai_brain.protocol.models import (
    RiskLevel,
    StrictModel,
    canonical_json_string,
    sha256_hex,
)

RemoteProviderId = Literal["rustdesk", "anydesk", "rudesktop"]
RemotePlatform = Literal["windows", "macos", "linux"]
ActionOutcome = Literal["sent", "not_sent", "unknown"]

AllowedRecipeId = Literal[
    "host_health_audit",
    "emergency_disk_clean",
    "service_resurrect",
    "network_flush_diagnostics",
    "winget_silent_install",
    "event_log_dump",
    "printer_spooler_reset",
    "app_restart",
]


class ViewportBox(StrictModel):
    """Калиброванный активный вьюпорт удалённого рабочего стола (без letterboxing)."""

    x: int = Field(ge=0)
    y: int = Field(ge=0)
    width: int = Field(ge=1)
    height: int = Field(ge=1)
    u: float = Field(ge=0.0, le=1.0)
    v: float = Field(ge=0.0, le=1.0)
    norm_width: float = Field(gt=0.0, le=1.0)
    norm_height: float = Field(gt=0.0, le=1.0)
    has_letterboxing: bool = False


class UiElement(StrictModel):
    """Интерактивный UI-элемент, обнаруженный контурным сканером (без нейросетей)."""

    index: int = Field(ge=1)
    kind: Literal["button", "input", "icon_button"]
    x: int = Field(ge=0)
    y: int = Field(ge=0)
    width: int = Field(ge=1)
    height: int = Field(ge=1)
    u: float = Field(ge=0.0, le=1.0)
    v: float = Field(ge=0.0, le=1.0)


class RemoteSessionInfo(StrictModel):
    """Метаданные активной удалённой GUI-сессии."""

    session_id: str
    provider: RemoteProviderId
    target_id_masked: str
    target_hmac: str
    remote_platform: RemotePlatform = "windows"
    connected_at: str
    expires_at: str
    status: Literal["connected", "frozen_unknown", "disconnected"] = "connected"
    last_capture_id: str | None = None


class RemoteFrame(BaseModel):
    """Один Read-Only снимок удалённого экрана с геометрией и контекстом."""

    model_config = ConfigDict(extra="forbid")

    capture_id: str
    session_id: str
    provider: RemoteProviderId
    captured_at: str
    width: int = Field(ge=1)
    height: int = Field(ge=1)
    sha256: str
    png_bytes: bytes = Field(exclude=True)
    viewport: ViewportBox
    ui_elements: list[UiElement] = Field(default_factory=list)
    ocr_text: str = ""
    window_hints: list[str] = Field(default_factory=list)
    single_use_consumed: bool = False


class GuiClickAction(StrictModel):
    action_id: Literal["gui.click"] = "gui.click"
    u: float = Field(ge=0.0, le=1.0)
    v: float = Field(ge=0.0, le=1.0)
    button: Literal["left", "right", "middle"] = "left"
    double_click: bool = False
    target_label: str = ""


class GuiTypeTextAction(StrictModel):
    action_id: Literal["gui.type_text"] = "gui.type_text"
    text: str = Field(min_length=1, max_length=512)
    submit: bool = False
    field_label: str = ""


class GuiPressKeyAction(StrictModel):
    action_id: Literal["gui.press_key"] = "gui.press_key"
    key: str = Field(min_length=1, max_length=64)


class GuiScrollAction(StrictModel):
    action_id: Literal["gui.scroll"] = "gui.scroll"
    u: float = Field(ge=0.0, le=1.0)
    v: float = Field(ge=0.0, le=1.0)
    delta_x: int = Field(default=0, ge=-20, le=20)
    delta_y: int = Field(default=0, ge=-20, le=20)


class GuiHandleUacAction(StrictModel):
    action_id: Literal["gui.handle_uac"] = "gui.handle_uac"
    decision: Literal["accept", "decline"] = "decline"


class GuiFixAudioAction(StrictModel):
    action_id: Literal["gui.fix_audio"] = "gui.fix_audio"
    device_hint: str = ""
    volume_pct: int = Field(default=75, ge=0, le=100)


class GuiSafeRebootAction(StrictModel):
    action_id: Literal["gui.safe_reboot"] = "gui.safe_reboot"
    delay_secs: int = Field(default=10, ge=5, le=300)
    auto_reconnect: bool = True


class GuiRecipeAction(StrictModel):
    action_id: Literal["gui.run_recipe"] = "gui.run_recipe"
    recipe_id: AllowedRecipeId
    params: dict[str, str] = Field(default_factory=dict)


RemoteGuiAction = Annotated[
    GuiClickAction
    | GuiTypeTextAction
    | GuiPressKeyAction
    | GuiScrollAction
    | GuiHandleUacAction
    | GuiFixAudioAction
    | GuiSafeRebootAction
    | GuiRecipeAction,
    Field(discriminator="action_id"),
]


class RemoteActionPlan(StrictModel):
    """Канонический план одного удалённого GUI-шага, подписываемый Ed25519 `ApprovalToken`."""

    plan_id: str
    session_id: str
    host_id: str
    provider: RemoteProviderId
    capture_id: str
    frame_sha256: str
    diagnosis_summary: str
    action: RemoteGuiAction
    risk_level: RiskLevel
    blast_radius: str
    expected_visual_effect: str

    def plan_hash(self) -> str:
        """Детерминированный SHA-256 хеш канонического JSON плана (совместим со стандартом v2)."""
        canonical = canonical_json_string(self.model_dump(mode="json"))
        return sha256_hex(canonical.encode("utf-8"))


class RemoteStepResult(BaseModel):
    """Результат выполнения одного удалённого GUI-шага (fail-closed)."""

    model_config = ConfigDict(extra="forbid")

    outcome: ActionOutcome
    action_id: str
    summary: str
    visual_changed: bool = False
    after_frame: RemoteFrame | None = None
    audit_entry_hash: str = ""
    details: dict[str, Any] = Field(default_factory=dict)
