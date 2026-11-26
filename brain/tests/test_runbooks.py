"""Тесты валидации всех YAML Runbooks и подбора по симптомам."""

from __future__ import annotations

from pathlib import Path

from sysai_brain.runbooks import RunbookRegistry

REPO_ROOT = Path(__file__).resolve().parents[2]
RUNBOOKS_DIR = REPO_ROOT / "runbooks"


def test_all_repository_runbooks_are_valid() -> None:
    reg = RunbookRegistry.load_dir(RUNBOOKS_DIR)
    all_rb = reg.list_all()
    assert len(all_rb) >= 5
    ids = {rb.id for rb in all_rb}
    assert {
        "host-health-triage",
        "disk-space-exhaustion",
        "service-failure-recovery",
        "network-dns-degradation",
        "runaway-process-triage",
    }.issubset(ids)


def test_symptom_matching_routes_to_expected_runbooks() -> None:
    reg = RunbookRegistry.load_dir(RUNBOOKS_DIR)

    disk_rb = reg.match_symptom("Ошибка: No space left on device на диске", os_target="linux")
    assert disk_rb is not None and disk_rb.id == "disk-space-exhaustion"

    svc_rb = reg.match_symptom("Упал сервис nginx, service failed", os_target="linux")
    assert svc_rb is not None and svc_rb.id == "service-failure-recovery"

    net_rb = reg.match_symptom("Could not resolve host, проблемы с DNS", os_target="windows")
    assert net_rb is not None and net_rb.id == "network-dns-degradation"

    proc_rb = reg.match_symptom("100% CPU, runaway process", os_target="linux")
    assert proc_rb is not None and proc_rb.id == "runaway-process-triage"
