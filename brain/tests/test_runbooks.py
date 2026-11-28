"""Тесты валидации всех YAML Runbooks (5 v2 Agent + 5 v3 Remote GUI) и маршрутизации симптомов."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from sysai_brain.runbooks import Runbook, RunbookRegistry

REPO_ROOT = Path(__file__).resolve().parents[2]
RUNBOOKS_DIR = REPO_ROOT / "runbooks"


def test_all_repository_runbooks_are_valid() -> None:
    reg = RunbookRegistry.load_dir(RUNBOOKS_DIR)
    all_rb = reg.list_all()
    assert len(all_rb) >= 10
    ids = {rb.id for rb in all_rb}

    # 5 серверных/агентных runbooks v2
    assert {
        "host-health-triage",
        "disk-space-exhaustion",
        "service-failure-recovery",
        "network-dns-degradation",
        "runaway-process-triage",
    }.issubset(ids)

    # 5 семейных/офисных Remote GUI runbooks v3
    assert {
        "remote-audio-fix",
        "remote-printer-fix",
        "remote-disk-cleanup",
        "remote-network-browser",
        "remote-app-install",
    }.issubset(ids)


def test_symptom_matching_routes_to_expected_runbooks_by_transport() -> None:
    reg = RunbookRegistry.load_dir(RUNBOOKS_DIR)

    # Transport A (agent)
    disk_rb = reg.match_symptom(
        "Ошибка: No space left on device на диске", os_target="linux", transport="agent"
    )
    assert disk_rb is not None and disk_rb.id == "disk-space-exhaustion"

    svc_rb = reg.match_symptom(
        "Упал сервис nginx, service failed", os_target="linux", transport="agent"
    )
    assert svc_rb is not None and svc_rb.id == "service-failure-recovery"

    net_rb = reg.match_symptom(
        "Could not resolve host, проблемы с DNS", os_target="windows", transport="agent"
    )
    assert net_rb is not None and net_rb.id == "network-dns-degradation"

    proc_rb = reg.match_symptom("100% CPU, runaway process", os_target="linux", transport="agent")
    assert proc_rb is not None and proc_rb.id == "runaway-process-triage"

    # Transport B (remote_gui)
    audio_rb = reg.match_symptom(
        "Пропал звук на ноутбуке, audio muted", os_target="windows", transport="remote_gui"
    )
    assert audio_rb is not None and audio_rb.id == "remote-audio-fix"

    printer_rb = reg.match_symptom(
        "Не печатает принтер, зависла очередь печати", os_target="windows", transport="remote_gui"
    )
    assert printer_rb is not None and printer_rb.id == "remote-printer-fix"

    rdisk_rb = reg.match_symptom(
        "Закончилось место на диске C", os_target="windows", transport="remote_gui"
    )
    assert rdisk_rb is not None and rdisk_rb.id == "remote-disk-cleanup"

    rnet_rb = reg.match_symptom(
        "Не открываются Госуслуги и КриптоПро в браузере",
        os_target="windows",
        transport="remote_gui",
    )
    assert rnet_rb is not None and rnet_rb.id == "remote-network-browser"

    rapp_rb = reg.match_symptom(
        "Зависла 1С: не отвечает, требуется перезапуск", os_target="windows", transport="remote_gui"
    )
    assert rapp_rb is not None and rapp_rb.id == "remote-app-install"


def test_runbook_schema_rejects_arbitrary_shell_action() -> None:
    with pytest.raises(ValidationError):
        Runbook.model_validate(
            {
                "id": "bad-shell-rb",
                "version": "1.0",
                "title": "Forbidden",
                "transport": "remote_gui",
                "os_targets": ["windows"],
                "symptoms": ["test"],
                "read_only_steps": [{"id": "s1", "collector": "screen.capture", "params": {}}],
                "allowed_remediations": [
                    {
                        "action_id": "shell.exec",
                        "when": "never",
                        "verify_steps": [{"collector": "screen.capture", "assertion": "ok"}],
                        "rollback_note": "none",
                    }
                ],
            }
        )
