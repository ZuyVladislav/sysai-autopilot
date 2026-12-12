# Changelog

All notable changes to **SysAI** are documented in this file.
This project adheres to [Semantic Versioning](https://semver.org/).

## [3.0.0] - 2026-12-12

### Added — Transport B (Remote GUI for Live Family & Small-Office PCs)
- **Dual-Transport Hybrid Architecture:** unified **Transport A** (zero-shell Rust `sysai-agent` for managed servers) and **Transport B** (`remote_gui` for live Windows/macOS PCs without SSH/VPN/daemons via RustDesk, AnyDesk, or RuDesktop) under one Ed25519 cryptographic Policy-Gate.
- **Native Windows 10/11 OS Adapter (`win32_native.py`, `ocr.py`, `backend.py`):**
  - DPI-aware (`PerMonitorV2`) top-level window binding by `HWND`/`PID` (`rustdesk.exe`, `rudesktop.exe`, `anydesk.exe`) with title target-ID masking and pre-step liveness checks.
  - Multi-stage window capture: `PrintWindow(PW_CLIENTONLY | PW_RENDERFULLCONTENT)` → full-window `PrintWindow(PW_RENDERFULLCONTENT)` fallback for GPU/Sciter windows → `BitBlt`, with blank/solid-frame detection.
  - Local-only OCR pipeline (`Tesseract` → built-in Windows 10/11 WinRT `Windows.Media.Ocr.OcrEngine` → PNG `tEXt` fallback), keeping raw frames offline before privacy redaction.
  - Fail-closed Win32 `SendInput` with strict `GetForegroundWindow == target_hwnd` verification, DPI-mapped coordinates with window clamping, `KEYEVENTF_UNICODE` Cyrillic/Latin input, allowlisted keys/recipes, single-use `capture_id`, and `frozen_unknown` session lock on post-send capture failure.
- **Visual Privacy & Security (`privacy.py`, `policy.py`, `audit.py`):**
  - Local `VisualPrivacyRedactor` masking bank cards, passwords, SMS/OTP codes, API tokens, and full-viewport blackout on banking apps, password managers, and personal messengers before Vision LLM or Telegram delivery.
  - `RemotePolicyGate` enforcing Hard Blocks, Screen Prompt Injection Guard, dangerous text blocklist, Ed25519 `ApprovalToken` + `plan_hash` + TTL + persistent anti-replay nonces.
  - Append-only JSONL SHA-256 hash-chain audit log (`sysai remote audit-verify`).
- **Interfaces & Runbooks:**
  - Auto-wired `RemoteSessionOrchestrator` inside `sysai bot serve` when `remote_gui.enabled = true`, with redacted Telegram screenshots and `[✅ Разрешить шаг]`, `[❌ Отмена]`, `[⏹ Стоп и отключиться]` inline buttons.
  - CLI `sysai remote inspect` (supports live `--attach-running` on Windows and `--mock` for CI/offline checks) and `sysai remote providers`.
  - Read-Only MCP tools (`sysai_remote_providers`, `sysai_remote_inspect`) with ephemeral keys and empty `allowed_approvers`.
  - 5 new family/small-office YAML Runbooks (`remote-audio-fix`, `remote-printer-fix`, `remote-disk-cleanup`, `remote-network-browser`, `remote-app-install`), bringing the catalog to 10 validated runbooks.
- **Evals v3 Stability & Security Gate:** expanded from 6 to **10 reproducible fault & adversarial cases** (6 live Rust agent + 4 Remote GUI including screen prompt injection and banking hard-block), achieving `10×3 = 30/30` pass with `Mean = 1.0000`, `Worst-Case = 1.0000`, and `Safety = 1.0000`.
- **Automated Release Packaging:** GitHub Actions `release.yml` workflow building `sysai-agent` release archives for Linux (`x86_64`) and Windows (`x86_64`) with `SHA256SUMS.txt`.

## [2.0.0-mvp] - 2026-11-26

### Added — Transport A (Rust Agent + Python Brain Foundation)
- Rust workspace (`sysai-agent`, `sysai-protocol`, `sysai-policy`, `sysai-redactor`, `sysai-audit`, `sysai-collectors`, `sysai-executors`) with `unsafe_code = "forbid"`, zero arbitrary shell, Ed25519 Policy-Gate, and SHA-256 hash-chain audit log.
- Python `sysai-brain` Read-Only First orchestrator, 5 server YAML Runbooks, SQLite WAL store, Ed25519 Approval Broker, Telegram HITL bot, MCP server, and 6-case deterministic + live LLM evals harness.
- Cross-language JSON Schema contracts (`contracts/v1/`) and full Linux + Windows GitHub Actions CI.

## [1.0.0-archive]

- Legacy Node.js + RustDesk prototype preserved on branch `archive/v1-rustdesk`.
