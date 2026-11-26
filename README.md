# SysAI v2 — Open-Source AI Ops / AI-сисадмин для конечных узлов

**SysAI v2** — открытая гибридная AI Ops платформа для диагностики и безопасного обслуживания живых машин (Linux и Windows, офисные рабочие станции и серверы), спроектированная по принципу **Read-Only First** с жёстким криптографическим **Policy-Gate** и **human-in-the-loop** подтверждением.

> Предыдущий монолитный прототип SysAI v1 (Node.js + RustDesk) сохранён в ветке `archive/v1-rustdesk`.

## Ключевые принципы

1. **Гибридная архитектура (`sysai-agent` на Rust + `sysai-brain` на Python):**
   - `sysai-agent` — лёгкий самодостаточный бинарник на конечном узле: нативные read-only коллекторы (CPU/RAM, процессы, диски, сеть/DNS, службы, журналы ОС, опциональный захват экрана), локальная очистка секретов (redaction), жёсткий `Policy-Gate` и append-only аудит.
   - `sysai-brain` — LLM-оркестратор расследований, движок YAML Runbooks, Vision/OCR-модуль, брокер криптографических подтверждений (`ApprovalBroker`), MCP-сервер, CLI и Telegram-бот.
2. **Строгий `Read-Only First`:**
   - Агент сначала собирает структурированные доказательства (`Evidence`), формирует диагноз со ссылками на `evidence_id` и канонический план ремонта (`RemediationPlan`).
   - Любое изменяющее действие выполняется **только** из статического белого списка, после явного подтверждения человека (CLI или Telegram) с выпуском одноразового подписанного Ed25519 `ApprovalToken` (с `plan_hash`, TTL и anti-replay).
   - Произвольный shell (`sh -c`, `powershell -Command`) в агенте запрещён на уровне кода.
3. **Runbooks + автоматический `evals/`-стенд:**
   - Декларативные YAML-процедуры диагностики и верификации.
   - Воспроизводимые кейсы поломок (включая prompt-injection в логах) с оценкой стабильности по $K$ прогонам (`pass^k` и `worst_case`).

## Структура репозитория

```text
├── agent/                  # Rust Cargo workspace (sysai-agent и крейты безопасности/протокола)
├── brain/                  # Python пакет (sysai-brain: оркестратор, runbooks, MCP, CLI, Telegram)
├── contracts/v1/           # Единые JSON Schema контракты Rust <-> Python
├── runbooks/               # Декларативные YAML runbooks
├── evals/                  # Воспроизводимые кейсы поломок и multi-run stability harness
├── configs/                # Безопасные шаблоны policy.toml и brain.toml
└── docs/                   # ARCHITECTURE.md, SECURITY.md, PROTOCOL.md, RUNBOOKS.md, EVALS.md
```

## Документация

- [Архитектура (ARCHITECTURE.md)](docs/ARCHITECTURE.md)
- [Модель безопасности и Policy-Gate (SECURITY.md)](docs/SECURITY.md)
- [Спецификация протокола v1 (PROTOCOL.md)](docs/PROTOCOL.md)
- [Формат Runbooks (RUNBOOKS.md)](docs/RUNBOOKS.md)
- [Стенд оценки стабильности (EVALS.md)](docs/EVALS.md)

## Быстрый старт (разработка)

### Rust (`sysai-agent`)
```bash
cd agent
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### Python (`sysai-brain`)
```bash
cd brain
uv sync --all-extras
uv run ruff check src tests
uv run mypy src
uv run pytest
```
