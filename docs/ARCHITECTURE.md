# Архитектура SysAI v3 (`ARCHITECTURE.md`)

## 1. Обзор и границы доверия

SysAI v3 разделён на два независимых контура с формальной границей доверия между ними и двумя равноправными транспортами (Transport A — Rust-агент `sysai-agent`, Transport B — Remote GUI Adapter `remote_gui`):

1. **Execution & Telemetry Plane — `sysai-agent` (Rust):**
   - Запускается на конечном узле (Linux-сервер или Windows/Linux рабочая станция) как один нативный бинарник.
   - Исполняет все проверки безопасности локально: LLM и `sysai-brain` рассматриваются как **недоверенные инициаторы**, не имеющие права обходить `policy.toml` или запускать произвольные команды.
   - Отвечает за: read-only сбор системных фактов, локальное маскирование секретов (`sysai-redactor`), криптографическую проверку `ApprovalToken` (`sysai-policy`), безопасное выполнение типизированных действий (`sysai-executors`) и запись в tamper-evident журнал (`sysai-audit`).
2. **Control & Reasoning Plane — `sysai-brain` (Python):**
   - Запускается централизованно (или локально на машине инженера).
   - Отвечает за: цикл расследования `Read-Only First`, сопоставление с YAML Runbooks, маршрутизацию запросов к LLM и Vision/OCR, хранение инцидентов и доказательств (SQLite WAL), подпись подтверждённых человеком планов (`ApprovalBroker`), а также интерфейсы CLI, Telegram и MCP-сервер.

```mermaid
flowchart TB
    subgraph Interfaces["Интерфейсы"]
        CLI["CLI (sysai)"]
        TG["Telegram HITL Bot"]
        MCP["MCP Clients (IDE / Agents)"]
    end

    subgraph Brain["sysai-brain (Python)"]
        Orch["Investigation Orchestrator (Read-Only First FSM)"]
        RB["Runbook Engine (YAML)"]
        LLM["LLM Router (OpenAI-compat / DeepSeek / Gemini / ReplayMock)"]
        Vision["Vision & OCR (Read-Only Evidence)"]
        Broker["Approval Broker (Canonical Plan + Ed25519)"]
        MCPServer["FastMCP Server"]
        DB["SQLite Store (WAL)"]
    end

    subgraph Contract["JSON-RPC v1 (HTTP/Bearer или stdio)"]
        Schema["contracts/v1/*.schema.json"]
    end

    subgraph Agent["sysai-agent (Rust)"]
        Collectors["Read-Only Collectors (OS, Proc, Disk, Net, Services, Logs, opt. Screen)"]
        Redactor["Local Secret & PII Redactor"]
        Policy["Hard Policy-Gate (policy.toml + Allowlist + Ed25519 + Nonce + TTL)"]
        Executors["Typed Safe Executors (без shell)"]
        Audit["Tamper-Evident Audit Log (JSONL SHA-256 chain)"]
    end

    CLI --> Orch
    TG --> Orch
    CLI --> Broker
    TG --> Broker
    MCP --> MCPServer
    MCPServer --> Orch

    Orch --> RB
    Orch --> LLM
    Orch --> Vision
    Orch --> DB
    Orch --> Schema
    Broker --> Schema

    Schema --> Collectors
    Collectors --> Redactor
    Redactor --> Schema

    Schema --> Policy
    Policy --> Executors
    Policy --> Audit
    Executors --> Audit
```

## 2. Жизненный цикл инцидента (`Read-Only First` FSM)

Каждый инцидент проходит строго последовательные состояния:

1. **`INTAKE`** — приём описания симптома, целевого `host_id` и при необходимости стартового runbook.
2. **`COLLECT_RO`** — сбор только read-only доказательств (Tier 0, либо Tier 1 при явном разрешении). Каждый факт получает уникальный `evidence_id`.
3. **`DIAGNOSE`** — анализ доказательств и выдача структурированного `Diagnosis`:
   - `root_cause` — формулировка первопричины,
   - `confidence` — оценка уверенности `0.0..1.0`,
   - `cited_evidence_ids` — обязательные ссылки на реальные `evidence_id` из текущего инцидента,
   - `decision` — `no_action_needed` | `escalate_manual` | `propose_remediation`.
4. **`PROPOSE_PLAN`** — формирование канонического `RemediationPlan` с типизированным `ActionParams`, оценкой риска (`risk_level`), описанием зоны влияния (`blast_radius`) и шагами пост-проверки (`verify_checks`). Вычисляется `plan_hash = SHA-256(canonical_json(plan))`.
5. **`AWAIT_APPROVAL`** — план предъявляется человеку в CLI или Telegram. Автоматического утверждения по таймауту не существует; по истечении TTL план переходит в `EXPIRED`.
6. **`EXECUTE_GATED`** — после явного подтверждения человека `ApprovalBroker` выпускает одноразовый подписанный Ed25519 `ApprovalToken`, и `sysai-agent` выполняет действие только после прохождения всех проверок `Policy-Gate`.
7. **`VERIFY`** — повторный сбор read-only фактов из `verify_checks`, фиксация результата (`RESOLVED` или `VERIFICATION_FAILED`).

## 3. Модули Cargo Workspace (`agent/`)

| Крейт | Ответственность | Ограничение `unsafe` |
|---|---|---|
| `sysai-protocol` | Типы JSON-RPC v1, `Evidence`, `RemediationPlan`, `ApprovalToken`, канонический JSON и `plan_hash`, генерация JSON Schema (`schemars`) | `forbid` |
| `sysai-policy` | Парсинг `policy.toml`, проверка allowlist/параметров, проверка подписи Ed25519, TTL, anti-replay реестр `token_id` | `forbid` |
| `sysai-redactor` | Детерминированное маскирование секретов, токенов, приватных ключей и паролей до выхода данных за пределы узла | `forbid` |
| `sysai-audit` | Append-only JSONL журнал с SHA-256 hash-chain и верификацией целостности | `forbid` |
| `sysai-collectors` | Кроссплатформенные read-only коллекторы (`sys.overview`, `proc.top`, `disk.usage`, `net.diagnostics`, `service.status`, `logs.query`, opt-in `screen.capture`) | По умолчанию `forbid` (минимум FFI при необходимости Win32/POSIX) |
| `sysai-executors` | 4 типизированных безопасных действия (`service.restart`, `fs.clean_dir`, `net.flush_dns`, `proc.terminate`) без shell-интерполяции | Минимум системных вызовов |
| `sysai-agent` | Итоговый бинарник: CLI, `stdio` JSON-RPC сервер, `http` (`axum`) сервер с Bearer-авторизацией, `audit verify` | `forbid` |

## 4. Модули Python-пакета (`brain/src/sysai_brain/`)

- `protocol/` — Pydantic v2 модели, полностью синхронизированные с `contracts/v1/`, + `AgentClient` (`stdio` / `http`).
- `orchestrator/` — конечный автомат `InvestigationEngine`, валидатор доказательности (`evidence_grounding`), бюджет шагов.
- `runbooks/` — загрузчик и валидатор YAML runbooks (`runbooks/*.yaml`).
- `llm/` — абстрактный `LLMProvider` (`OpenAICompatibleProvider`, `GeminiProvider`, `ReplayMockProvider`).
- `vision/` — read-only модуль разбора скриншотов (VLM + опциональный локальный OCR-режим).
- `approval/` — вычисление канонического `plan_hash`, управление жизненным циклом подтверждений и подпись Ed25519 `ApprovalToken`.
- `mcp_server/` — `FastMCP` сервер с read-only инструментами диагностики и gated-выполнением подтверждённых планов.
- `storage/` — SQLite (WAL) хранилище инцидентов, доказательств и планов.
- `interfaces/cli/` и `interfaces/telegram/` — пользовательские интерфейсы оператора.

## 5. Единый источник контрактов (Schema-First)

Структуры в `agent/crates/sysai-protocol` генерируют JSON Schema в `contracts/v1/`. Тесты в `brain/tests/` валидируют Pydantic-модели против тех же схем и сверяют кросс-языковые тестовые векторы `canonical_json` и `plan_hash` (SHA-256). Любое расхождение между Rust и Python ломает CI до слияния PR.

## 6. Transport B (SysAI v3): Remote GUI Adapter (`remote_gui`)

Для живых офисных и домашних ПК, где нет SSH/VPN и нельзя устанавливать агентов в автозагрузку, SysAI v3 добавляет равноправный **Transport B** (`brain/src/sysai_brain/remote_gui/`), работающий под тем же криптографическим стандартом Ed25519 + SHA-256 Audit:

- **Провайдеры (`providers.py`):** декларативный реестр без захардкоженных путей — `rustdesk` (open-source default), `anydesk`, `rudesktop`, строгая валидация target ID (5–20 цифр или IPv4) и `SingleConnectLatch` (HMAC-SHA256 защита от повторного `connect`).
- **Геометрия UI (`vision_geometry.py`):** кроссплатформенные алгоритмы на Pillow — `detect_viewport` (отсечение тёмного letterboxing) и контурный детектор бестекстовых интерактивных элементов `detect_ui_elements` (`button`, `input`, `icon_button` в нормализованных координатах `u, v`).
- **Локальная приватность (`privacy.py`):** `VisualPrivacyRedactor` замазывает карты, пароли, SMS-коды, API-токены и полностью скрывает вьюпорт при обнаружении банковских окон, менеджеров паролей или личных мессенджеров **до** отправки кадра в Vision LLM и Telegram.
- **Криптографический шлюз (`policy.py`):** `RemotePolicyGate` проверяет Hard Block приложений, Screen Prompt Injection, опасные текстовые команды, Ed25519 подпись `ApprovalToken`, `plan_hash`, TTL и persistent anti-replay nonce.
- **Fail-Closed оркестратор (`orchestrator.py`) и аудит (`audit.py`):** запрет повторов при `outcome = unknown`, автоматический таймаут сессии, аварийная кнопка `[⏹ Стоп и отключиться]` в Telegram и append-only SHA-256 hash-chain журнал (`sysai remote audit-verify`).
- **Живой OS-адаптер (`win32_native.py`, `ocr.py`, `backend.py`):**
  - **Windows 10/11 (нативный живой режим на стандартном `ctypes` + `Pillow`):** DPI awareness (`PerMonitorV2`), привязка top-level окна процесса провайдера (`rustdesk.exe`, `rudesktop.exe`, `anydesk.exe`) по `HWND`/`PID` с валидацией перед каждым шагом, захват через `PrintWindow` (`PW_CLIENTONLY | PW_RENDERFULLCONTENT` → fallback на полный `PW_RENDERFULLCONTENT` для GPU/Sciter-окон → `BitBlt`), локальный OCR (`Tesseract` → нативный Windows 10/11 WinRT `Windows.Media.Ocr.OcrEngine` → PNG `tEXt`), строгая проверка `GetForegroundWindow == target_hwnd` перед Win32 `SendInput` (DPI-маппинг координат с clamping, `KEYEVENTF_UNICODE` для кириллицы/латиницы, allowlist клавиш и статических рецептов), переход в `frozen_unknown` при сбое после отправки ввода.
  - **Linux / macOS:** Read-Only захват экрана через `grim`/`scrot`/`import`/`screencapture` (если активна GUI-сессия) и `MockRemoteGuiBackend` для CI/Evals; живая инъекция GUI-ввода на Linux/macOS работает в режиме честного fail-closed (`outcome = "not_sent"`), для Linux-серверов используется Transport A (`sysai-agent`).
- **Единая фабрика и интеграция (`factory.py`, `cli.py`, `mcp_server/server.py`):**
  - `sysai bot serve` автоматически подключает `RemoteSessionOrchestrator` при `remote_gui.enabled = true`.
  - `sysai remote inspect <target_id> --provider rudesktop|rustdesk|anydesk --symptom "..." [--mock] [--attach-running]` выполняет строго Read-Only инспекцию, сохраняет замазанный PNG и возвращает JSON-диагноз без мутаций.
  - MCP-сервер (`sysai-v3`) при `remote_gui.enabled = true` экспортирует Read-Only инструменты `sysai_remote_providers` и `sysai_remote_inspect` с эфемерным ключом и пустым `allowed_approvers`, физически исключая подпись и выполнение мутаций из MCP.
