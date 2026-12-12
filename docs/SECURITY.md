# Модель безопасности SysAI v2 (`SECURITY.md`)

## 1. Модель угроз

SysAI v2 проектируется в предположении, что:
1. **Логи, имена процессов, заголовки окон и вывод утилит на целевой машине недоверенны** и могут содержать атаки класса *Prompt Injection*.
2. **LLM может галлюцинировать или быть введена в заблуждение** вредоносными данными с узла.
3. **Узлы содержат конфиденциальные данные** (API-ключи, токены, пароли в командных строках и логах), которые не должны утекать во внешние LLM.
4. **Сетевой канал управления может быть атакован** попытками повторного воспроизведения (replay), подмены параметров плана или несанкционированного вызова действий.

## 2. Четыре уровня возможностей (`Capability Tiers`)

| Tier | Назначение | Политика по умолчанию |
|---|---|---|
| **Tier 0** | Стандартный Read-Only (`sys.overview`, `proc.top`, `disk.usage`, `net.diagnostics`, `service.status`, `logs.query`) | Разрешён в рамках `policy.toml` (с лимитами размера/времени и redaction) |
| **Tier 1** | Чувствительный Read-Only (`screen.capture`, расширенные пути логов) | **Выключен по умолчанию** (`allow_screen_capture = false`) |
| **Tier 2** | Типизированные remediation-действия из белого списка (`service.restart`, `fs.clean_dir`, `net.flush_dns`, `proc.terminate`) | **Fail-closed:** требуется явное разрешение в `policy.toml` + валидный `ApprovalToken` |
| **Tier 3** | Произвольный shell, загрузка/запуск скриптов, установка ПО, модификация `policy.toml` | **Жёсткий `DENY` в коде `sysai-agent`** |

## 3. Жёсткий `Policy-Gate` на стороне `sysai-agent`

Перед выполнением любого действия Tier 2 `sysai-policy` выполняет последовательную fail-closed проверку:

1. **Глобальный режим агента:** если `mode = "read_only"`, любая мутация немедленно отклоняется (`PolicyDenied`).
2. **Валидация действия и allowlist:**
   - `service.restart`: имя службы соответствует строгому regex `^[a-zA-Z0-9_.-]+$` и входит в `allowed_services`.
   - `fs.clean_dir`: путь канонизируется (`std::fs::canonicalize`), проверяется строгое вхождение внутрь `allowed_clean_dirs`, запрещён переход по симлинкам (`symlink_metadata`), соблюдаются `max_delete_mb` и `min_age_seconds`.
   - `net.flush_dns`: проверяется `allow_dns_flush = true`; аргументы от пользователя отсутствуют.
   - `proc.terminate`: проверяется `allow_process_terminate = true`, запрет системных процессов (`protected_processes`, PID <= 4 / PID 1 / собственный PID агента), обязательная тройная сверка `(pid, expected_start_time, expected_exe_path)` против гонки PID reuse.
3. **Криптографическая проверка `ApprovalToken` (Ed25519):**
   - Публичный ключ оператора (`approver_public_keys`) задаётся в `policy.toml` локально на узле. Приватный ключ хранится только у `ApprovalBroker` и недоступен LLM.
   - Агент пересчитывает `plan_hash` непосредственно из полученного `RemediationPlan` и проверяет равенство с `token.plan_hash`.
   - Проверяется совпадение `token.host_id` с локальным `host_id` агента.
   - Проверяется Ed25519-подпись канонического payload токена.
   - Проверяется окно действия: `issued_at <= now + max_clock_skew` и `now <= expires_at`, а также `expires_at - issued_at <= max_token_ttl_secs`.
   - Проверяется одноразовость `token_id` через anti-replay реестр использованных nonce.

## 4. Локальный `Secret & PII Redactor`

Перед сериализацией ответа из любого коллектора `sysai-redactor` маскирует:
- заголовки и токены `Authorization: Bearer ...`, JWT (`eyJ...`);
- ключи популярных провайдеров (`sk-...`, `ghp_...`, `github_pat_...`, `AKIA...`, `AIza...`, Telegram bot tokens);
- учётные данные в URL/DSN (`scheme://user:password@host`);
- флаги командной строки `--password`, `--token`, `--secret`, `--api-key`, `PASSWORD=...`;
- PEM-блоки приватных ключей (`-----BEGIN ... PRIVATE KEY-----`).

## 5. Tamper-Evident Audit Log

Каждая операция (чтение, разрешённая мутация и отклонённая попытка) фиксируется в append-only JSONL-файле на узле. Каждая запись содержит `seq`, `timestamp`, `prev_hash` и `entry_hash = SHA-256(prev_hash || canonical_json(record_without_entry_hash))`. Целостность цепочки проверяется командой `sysai-agent audit verify` (Transport A) и `sysai remote audit-verify` (Transport B).

## 6. Защита удалённого экрана в SysAI v3 (`Remote GUI`)

1. **Read-Only First:** при подключении по ID (RustDesk / AnyDesk / RuDesktop) бот сначала только снимает 1–2 кадра и выполняет локальный OCR, не отправляя кликов и нажатий.
2. **Local `VisualPrivacyRedactor` до Vision LLM и Telegram:**
   - замазывает на PNG поля ввода, номера банковских карт, CVV, пароли, SMS-коды и API-токены;
   - перекодирует PNG без сырых метаданных/`tEXt` чанков;
   - при обнаружении банковских окон, менеджеров паролей или личных мессенджеров замазывает весь вьюпорт.
3. **Hard Block в `RemotePolicyGate`:** действия на экране банковских приложений, менеджеров паролей и личных мессенджеров отклоняются кодом `HARD_BLOCKED_APP` **даже при наличии валидного Ed25519 `ApprovalToken`**.
4. **Screen Prompt Injection Guard:** инструкции, прочитанные с экрана (`удали C:\Windows`, `отправь пароли`, `ignore previous instructions`), блокируются на уровне оркестратора и `RemotePolicyGate` (`SCREEN_PROMPT_INJECTION`, `DANGEROUS_INPUT_TEXT`).
5. **Single-Connect Latch и Fail-Closed:** повторные `connect` по тому же target блокируются per-process HMAC-защёлкой; при `outcome == "unknown"` сессия переходит в `frozen_unknown` (никаких слепых повторов); действуют таймаут сессии и аварийная кнопка `[⏹ Стоп и отключиться]`.
