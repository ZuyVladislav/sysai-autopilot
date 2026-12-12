# Формат Runbooks (`RUNBOOKS.md`)

Runbooks в SysAI v3 — это декларативные YAML-файлы в каталоге `runbooks/`, задающие воспроизводимую процедуру `Read-Only First` диагностики, подсказки для анализа и строго ограниченный набор разрешённых вариантов ремонта с обязательной пост-проверкой.

## Обязательная структура YAML

```yaml
id: disk-space-exhaustion
version: "1.0"
title: "Диагностика и безопасная очистка переполненного диска"
os_targets: [linux, windows]
symptoms:
  - "no space left on device"
  - "disk full"
read_only_steps:
  - id: check_disks
    collector: disk.usage
    params:
      include_top_files: true
      top_n: 15
diagnosis_hints:
  - "Сначала проверь свободное место и переполнение inodes."
allowed_remediations:
  - action_id: fs.clean_dir
    when: "Переполнение вызвано временными файлами внутри allowlist-каталога."
    verify_steps:
      - collector: disk.usage
        assert: free_bytes_increased
    rollback_note: "Удаление файлов необратимо."
```

## Инварианты валидации в CI

1. Уникальный `id` (kebab-case).
2. Явный транспорт `transport`: `agent` (по умолчанию), `remote_gui` или `hybrid`; целевые ОС `os_targets` (`linux`, `windows`, `macos`).
3. Все шаги в `read_only_steps` могут ссылаться **только** на зарегистрированные read-only коллекторы протокола v1 (`sys.overview`, `proc.top`, `disk.usage`, `net.diagnostics`, `service.status`, `logs.query`, `screen.capture`).
4. Все действия в `allowed_remediations` могут ссылаться **только** на типизированные `AllowedActionId` (4 действия `sysai-agent` или 8 типизированных GUI-действий `gui.*`) и обязаны содержать не менее одного шага `verify_steps`.
5. Произвольные shell-команды (`shell.exec`) в runbook запрещены схемой.
