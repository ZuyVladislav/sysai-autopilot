"""Брокер подтверждений (`ApprovalBroker`) с Ed25519 подписью, совместимой с Rust `sysai-policy`."""

from __future__ import annotations

import base64
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from sysai_brain.protocol.models import ApprovalToken, ApprovalTokenPayload
from sysai_brain.storage.sqlite_store import SQLiteStore, StoredPlan


class ApprovalError(RuntimeError):
    """Ошибка процесса утверждения плана ремонта."""


def generate_ed25519_keypair() -> tuple[str, str]:
    """Генерирует пару Ed25519 ключей в формате Base64 raw 32 bytes (priv_b64, pub_b64)."""
    private_key = Ed25519PrivateKey.generate()
    priv_raw = private_key.private_bytes(
        encoding=Encoding.Raw,
        format=PrivateFormat.Raw,
        encryption_algorithm=NoEncryption(),
    )
    pub_raw = private_key.public_key().public_bytes(
        encoding=Encoding.Raw,
        format=PublicFormat.Raw,
    )
    return (
        base64.b64encode(priv_raw).decode("ascii"),
        base64.b64encode(pub_raw).decode("ascii"),
    )


def save_private_key(path: Path, priv_b64: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(priv_b64.strip() + "\n", encoding="utf-8")


def load_private_key(path: Path) -> Ed25519PrivateKey:
    raw = base64.b64decode(path.read_text(encoding="utf-8").strip())
    if len(raw) != 32:
        raise ApprovalError("Приватный ключ Ed25519 должен содержать ровно 32 байта")
    return Ed25519PrivateKey.from_private_bytes(raw)


def public_key_b64(private_key: Ed25519PrivateKey) -> str:
    pub_raw = private_key.public_key().public_bytes(
        encoding=Encoding.Raw,
        format=PublicFormat.Raw,
    )
    return base64.b64encode(pub_raw).decode("ascii")


class ApprovalBroker:
    """Управляет жизненным циклом подтверждений и выпуском одноразовых Ed25519 токенов."""

    def __init__(
        self,
        *,
        store: SQLiteStore,
        private_key: Ed25519PrivateKey,
        key_id: str,
        allowed_approvers: list[str],
        ttl_secs: int = 300,
    ) -> None:
        self._store = store
        self._private_key = private_key
        self._key_id = key_id
        self._allowed_approvers = set(allowed_approvers)
        self._ttl_secs = ttl_secs

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def public_key_base64(self) -> str:
        return public_key_b64(self._private_key)

    def approve_plan(self, plan_id: str, approver_id: str) -> tuple[StoredPlan, ApprovalToken]:
        """Подтверждает ожидающий план и выпускает одноразовый Ed25519 `ApprovalToken`."""
        if approver_id not in self._allowed_approvers:
            raise ApprovalError(f"Оператор '{approver_id}' не входит в список allowed_approvers")

        stored = self._store.get_plan(plan_id)
        if stored.status != "PENDING_APPROVAL":
            raise ApprovalError(
                f"План '{plan_id}' имеет статус '{stored.status}', ожидался PENDING_APPROVAL"
            )

        now = datetime.now(UTC).replace(microsecond=0)
        plan_expires = datetime.fromisoformat(stored.expires_at.replace("Z", "+00:00"))
        if now > plan_expires:
            self._store.update_plan_status(plan_id, status="EXPIRED")
            raise ApprovalError(f"Срок действия плана '{plan_id}' истёк ({stored.expires_at})")

        token_expires = min(now + timedelta(seconds=self._ttl_secs), plan_expires)
        payload = ApprovalTokenPayload(
            token_id=f"tok-{uuid.uuid4()}",
            host_id=stored.host_id,
            action_id=stored.plan.action.action_id,
            plan_hash=stored.plan.plan_hash(),
            approver_id=approver_id,
            issued_at=now.isoformat().replace("+00:00", "Z"),
            expires_at=token_expires.isoformat().replace("+00:00", "Z"),
        )

        signature = self._private_key.sign(payload.signing_bytes())
        token = ApprovalToken(
            payload=payload,
            key_id=self._key_id,
            signature_b64=base64.b64encode(signature).decode("ascii"),
        )

        updated = self._store.update_plan_status(
            plan_id,
            status="APPROVED",
            approver_id=approver_id,
            approval_token=token,
        )
        return updated, token

    def reject_plan(self, plan_id: str, approver_id: str) -> StoredPlan:
        """Отклоняет ожидающий план ремонта."""
        if approver_id not in self._allowed_approvers:
            raise ApprovalError(f"Оператор '{approver_id}' не входит в список allowed_approvers")
        stored = self._store.get_plan(plan_id)
        if stored.status != "PENDING_APPROVAL":
            raise ApprovalError(f"План '{plan_id}' уже в статусе '{stored.status}'")
        return self._store.update_plan_status(
            plan_id,
            status="REJECTED",
            approver_id=approver_id,
        )
