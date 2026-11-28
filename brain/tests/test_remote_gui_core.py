"""Тесты Этапа 1 SysAI v3: провайдеры, Single-Connect Latch, геометрия UI и MockRemoteGuiBackend."""

from __future__ import annotations

import pytest

from sysai_brain.remote_gui import (
    DEFAULT_PROVIDERS,
    DuplicateConnectError,
    GuiFixAudioAction,
    MockRemoteGuiBackend,
    MockRemoteMachineState,
    SingleConnectLatch,
    detect_ui_elements,
    detect_viewport,
    normalize_target_id,
)


def test_target_id_validation_accepts_numeric_and_ipv4_and_rejects_injection() -> None:
    assert normalize_target_id("123 456 789") == "123456789"
    assert normalize_target_id("114-490-4825") == "1144904825"
    assert normalize_target_id("192.168.1.50") == "192.168.1.50"

    for bad in ("", "1234", "--connect=evil", "123456789; calc.exe", "host.evil.com", "999.1.1.1"):
        with pytest.raises(ValueError):
            normalize_target_id(bad)


def test_rustdesk_is_open_source_default_provider() -> None:
    assert DEFAULT_PROVIDERS["rustdesk"].open_source is True
    assert DEFAULT_PROVIDERS["rustdesk"].build_connect_args("123456789") == [
        "--connect",
        "123456789",
    ]
    assert set(DEFAULT_PROVIDERS.keys()) == {"rustdesk", "anydesk", "rudesktop"}


def test_single_connect_latch_blocks_duplicate_until_proven_disconnect() -> None:
    latch = SingleConnectLatch()
    fp = latch.claim("rustdesk", "123456789")
    assert latch.get_state(fp) == "dispatching_or_unknown"

    with pytest.raises(DuplicateConnectError):
        latch.claim("rustdesk", "123456789")

    latch.mark_connected(fp)
    assert latch.get_state(fp) == "connected"
    latch.release_on_proven_disconnect(fp)

    fp2 = latch.claim("rustdesk", "123456789")
    assert fp2 == fp


@pytest.mark.asyncio
async def test_mock_backend_viewport_ui_detection_and_fail_closed_unknown() -> None:
    state = MockRemoteMachineState(
        audio_muted=True, audio_device="S/PDIF Digital Out", with_letterboxing=True
    )
    backend = MockRemoteGuiBackend(machine_state=state)

    session = await backend.connect(provider="rustdesk", target_id="123 456 789")
    assert session.provider == "rustdesk"
    assert session.target_id_masked == "123***89"

    # Повторный connect без отключения должен блокироваться защёлкой
    with pytest.raises(DuplicateConnectError):
        await backend.connect(provider="rustdesk", target_id="123456789")

    frame = await backend.capture_frame(session.session_id)
    vp = detect_viewport(frame.png_bytes)
    assert vp.has_letterboxing is True
    assert vp.x >= 35 and vp.y >= 20

    elements = detect_ui_elements(frame.png_bytes)
    assert len(elements) >= 2
    assert any(el.kind == "input" for el in elements)
    assert any(el.kind == "button" for el in elements)

    # Успешный шаг меняет визуальное состояние и потребляет одноразовый capture_id
    res = await backend.execute_action(
        session.session_id,
        frame.capture_id,
        GuiFixAudioAction(device_hint="Speakers (Realtek)", volume_pct=80),
    )
    assert res.outcome == "sent"
    assert res.visual_changed is True
    assert state.audio_muted is False

    # Повторное использование того же capture_id -> fail-closed not_sent
    stale_res = await backend.execute_action(
        session.session_id,
        frame.capture_id,
        GuiFixAudioAction(volume_pct=70),
    )
    assert stale_res.outcome == "not_sent"

    # Эмулируем outcome=unknown -> сессия замораживается, следующий шаг не отправляется
    fresh = await backend.capture_frame(session.session_id)
    state.force_unknown_next_action = True
    unk = await backend.execute_action(
        session.session_id,
        fresh.capture_id,
        GuiFixAudioAction(volume_pct=60),
    )
    assert unk.outcome == "unknown"

    fresh2 = await backend.capture_frame(session.session_id)
    frozen_res = await backend.execute_action(
        session.session_id,
        fresh2.capture_id,
        GuiFixAudioAction(volume_pct=50),
    )
    assert frozen_res.outcome == "not_sent"

    assert await backend.disconnect(session.session_id) is True
