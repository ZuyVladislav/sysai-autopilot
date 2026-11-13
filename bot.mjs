import { exec } from 'node:child_process';
import { promisify } from 'node:util';
import fs from 'node:fs/promises';

const execAsync = promisify(exec);

// SysAI Configuration
const BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN;
const OWNER_ID = Number.parseInt(process.env.OWNER_TELEGRAM_ID || '', 10);
const DEFAULT_TARGET_ID = process.env.DEFAULT_TARGET_ID || '';
const DEEPSEEK_API_KEY = process.env.DEEPSEEK_API_KEY || '';
const GEMINI_API_KEY = process.env.GEMINI_API_KEY || '';
const DISPLAY = process.env.DISPLAY || ':99';
const RUSTDESK_HOST = process.env.RUSTDESK_HOST || '127.0.0.1';
const RUSTDESK_KEY = process.env.RUSTDESK_KEY || '';

console.log(`[SysAI] Initializing Virtual System Administrator. Display: ${DISPLAY}, Server: ${RUSTDESK_HOST}`);

// System Admin Recipes registry
const RECIPES = {
  host_health_audit: {
    title: 'Аудит здоровья хоста',
    command: `powershell -NoProfile -Command "Get-CimInstance Win32_OperatingSystem | Select-Object CSName,Caption,OSArchitecture,@{N='Uptime';E={(Get-Date)-$_.LastBootUpTime}},@{N='FreeGB';E={[math]::Round($_.FreePhysicalMemory/1MB,2)}} | ConvertTo-Json -Compress"`
  },
  emergency_disk_clean: {
    title: 'Экстренная очистка диска',
    command: `powershell -NoProfile -Command "Remove-Item -Path $env:TEMP\\* -Recurse -Force -ErrorAction SilentlyContinue; Clear-RecycleBin -Force -ErrorAction SilentlyContinue; [math]::Round((Get-PSDrive C).Free/1GB,2)"`
  },
  service_resurrect: {
    title: 'Перезапуск ключевых служб',
    command: `powershell -NoProfile -Command "Restart-Service -Name Spooler,W32Time,Dhcp -Force -ErrorAction SilentlyContinue; 'Services refreshed'"`
  },
  network_flush_diagnostics: {
    title: 'Сброс DNS и сетевая диагностика',
    command: `cmd /c "ipconfig /flushdns && ping -n 2 1.1.1.1"`
  },
  winget_silent_install: {
    title: 'Тихая установка утилит Sysinternals',
    command: `powershell -NoProfile -Command "winget install --id Microsoft.Sysinternals.Suite --silent --accept-source-agreements --accept-package-agreements"`
  },
  event_log_dump: {
    title: 'Экспорт критических ошибок Event Log',
    command: `powershell -NoProfile -Command "Get-WinEvent -FilterHashtable @{LogName='System'; Level=1,2} -MaxEvents 5 | Select-Object TimeCreated,Id,Message | ConvertTo-Json -Compress"`
  }
};

// State
let activeTargetId = null;
let isBusy = false;

// Helpers
async function runCmd(cmd, options = {}) {
  try {
    const env = { ...process.env, DISPLAY, ...options.env };
    const { stdout, stderr } = await execAsync(cmd, { env, timeout: options.timeout || 15000 });
    return { success: true, stdout: stdout.trim(), stderr: stderr.trim() };
  } catch (err) {
    return { success: false, error: err.message, stderr: err.stderr?.trim() || '' };
  }
}

async function takeScreenshot() {
  const filePath = `/tmp/screen_${Date.now()}.png`;
  let res = await runCmd(`maim -u ${filePath}`);
  if (!res.success) {
    res = await runCmd(`import -window root ${filePath}`);
  }
  if (!res.success) {
    throw new Error(`Failed to capture screenshot: ${res.error || res.stderr}`);
  }
  return filePath;
}

async function getClipboard() {
  const res = await runCmd('xclip -o -selection clipboard');
  return res.success ? res.stdout : '';
}

async function setClipboard(text) {
  const safeText = text.replace(/'/g, "'\\''");
  await runCmd(`printf '%s' '${safeText}' | xclip -i -selection clipboard`);
}

async function mouseClick(x, y, button = 1) {
  return await runCmd(`xdotool mousemove --sync ${x} ${y} click ${button}`);
}

async function typeText(text) {
  const safe = text.replace(/"/g, '\\"');
  return await runCmd(`xdotool type --delay 5 --clearmodifiers -- "${safe}"`);
}

async function pressKey(key) {
  return await runCmd(`xdotool key --clearmodifiers "${key}"`);
}

async function getLocalRustDeskId() {
  const res = await runCmd('rustdesk --get-id');
  return res.success ? res.stdout : 'ожидание';
}

async function connectRustDesk(targetId, password = '') {
  activeTargetId = targetId;
  console.log(`[SysAI] Connecting to target ${targetId}...`);
  if (password) {
    runCmd(`rustdesk --connect ${targetId} --password "${password}"`);
  } else {
    runCmd(`rustdesk --connect ${targetId}`);
  }
  await new Promise((r) => setTimeout(r, 2500));
  
  // Максимизируем открывшееся окно сессии на весь экран Xvfb
  const winList = await runCmd('wmctrl -lG');
  if (winList.success) {
    const lines = winList.stdout.split('\n');
    for (const line of lines) {
      if (line.toLowerCase().includes('rustdesk') && !line.includes('1920 1061')) {
        const winId = line.split(/\s+/)[0];
        await runCmd(`wmctrl -i -r ${winId} -b add,maximized_vert,maximized_horz`);
        break;
      }
    }
  }
}

async function disconnectRustDesk() {
  activeTargetId = null;
  console.log('[SysAI] Closing RustDesk remote session...');
  await runCmd(`killall -9 rustdesk 2>/dev/null || true`);
  await new Promise((r) => setTimeout(r, 600));
  await runCmd(`rustdesk --service >/dev/null 2>&1 &`);
  await new Promise((r) => setTimeout(r, 1000));
  await runCmd(`runuser -u sysai -- env DISPLAY=:99 rustdesk >/dev/null 2>&1 &`);
  await new Promise((r) => setTimeout(r, 1500));
}

// SysAdmin Recipe executor
async function executeRecipe(recipeKey) {
  const recipe = RECIPES[recipeKey];
  if (!recipe) throw new Error(`Unknown recipe: ${recipeKey}`);

  await setClipboard('');
  await pressKey('super+r');
  await new Promise((r) => setTimeout(r, 500));

  const runPayload = `cmd /c "${recipe.command} | clip"`;
  await typeText(runPayload);
  await new Promise((r) => setTimeout(r, 200));
  await pressKey('Return');

  let output = '';
  for (let i = 0; i < 15; i++) {
    await new Promise((r) => setTimeout(r, 600));
    output = await getClipboard();
    if (output && output.length > 0) break;
  }

  return output || 'Команда выполнена (вывод в буфере пуст или превысил таймаут)';
}

// Vision with Gemini
async function analyzeScreenshotWithGemini(imagePath, promptText) {
  try {
    const fileBytes = await fs.readFile(imagePath);
    const base64Data = fileBytes.toString('base64');

    const url = `https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key=${GEMINI_API_KEY}`;
    const payload = {
      contents: [
        {
          parts: [
            {
              text: `Ты — AI-модуль компьютерного зрения SysAI Autopilot (экран 1920x1080). Задача: "${promptText}".
Кратко опиши активное окно, текст и координаты элементов в формате JSON:
[{"name": "...", "x": 100, "y": 200, "type": "button|input"}]`
            },
            {
              inline_data: {
                mime_type: 'image/png',
                data: base64Data
              }
            }
          ]
        }
      ],
      generationConfig: {
        temperature: 0.1,
        maxOutputTokens: 600
      }
    };

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 4000);

    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: controller.signal
    });
    clearTimeout(timeoutId);

    if (res.ok) {
      const data = await res.json();
      return data.candidates?.[0]?.content?.parts?.[0]?.text || 'Экран проанализирован';
    }
  } catch (err) {
    // fast fallback
  }
  return 'Экран зафиксирован';
}

// DeepSeek Planner
async function planNextActionWithDeepSeek(userGoal, screenAnalysis, history = []) {
  try {
    const url = 'https://api.deepseek.com/chat/completions';
    const systemPrompt = `Ты — старший системный администратор и быстрый автономный агент SysAI Autopilot (экран 1920x1080).
Определи следующее действие строго в JSON:
{
  "thought": "рассуждение",
  "action": "click|type|key|recipe|wait|done|need_human",
  "x": 100,
  "y": 200,
  "text": "текст",
  "key": "Return",
  "recipe": "host_health_audit",
  "ms": 1000
}`;

    const res = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${DEEPSEEK_API_KEY}`
      },
      body: JSON.stringify({
        model: 'deepseek-chat',
        temperature: 0.1,
        response_format: { type: 'json_object' },
        messages: [
          { role: 'system', content: systemPrompt },
          { role: 'user', content: `Цель: "${userGoal}". Анализ экрана:\n${screenAnalysis}\nИстория: ${JSON.stringify(history)}` }
        ]
      })
    });

    if (res.ok) {
      const json = await res.json();
      return JSON.parse(json.choices[0].message.content);
    }
  } catch (err) {
    // fallback
  }
  return { thought: 'Завершено', action: 'done' };
}

// Telegram Bot Engine
class SysAIBot {
  constructor(token) {
    this.token = token;
    this.baseUrl = `https://api.telegram.org/bot${token}`;
    this.offset = 0;
  }

  async sendMessage(chatId, text, replyMarkup = null) {
    try {
      const payload = {
        chat_id: chatId,
        text,
        parse_mode: 'HTML',
        reply_markup: replyMarkup
      };
      await fetch(`${this.baseUrl}/sendMessage`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
    } catch (err) {
      console.error('[Telegram] Send error:', err.message);
    }
  }

  async sendPhoto(chatId, filePath, caption = '', replyMarkup = null) {
    try {
      const fileBytes = await fs.readFile(filePath);
      const formData = new FormData();
      formData.append('chat_id', chatId);
      if (caption) {
        formData.append('caption', caption);
        formData.append('parse_mode', 'HTML');
      }
      if (replyMarkup) {
        formData.append('reply_markup', JSON.stringify(replyMarkup));
      }
      const blob = new Blob([fileBytes], { type: 'image/png' });
      formData.append('photo', blob, 'screen.png');

      await fetch(`${this.baseUrl}/sendPhoto`, {
        method: 'POST',
        body: formData
      });
    } catch (err) {
      console.error('[Telegram] SendPhoto error:', err.message);
    }
  }

  getMainKeyboard() {
    return {
      inline_keyboard: [
        [
          { text: DEFAULT_TARGET_ID ? `🔗 Подключить ПК (${DEFAULT_TARGET_ID})` : '🔗 Подключить ПК', callback_data: 'cmd_connect_default' }
        ],
        [
          { text: '🔄 Скриншот', callback_data: 'cmd_screenshot' },
          { text: '📋 Буфер обмена', callback_data: 'cmd_clip' }
        ],
        [
          { text: '⌨ Win+R', callback_data: 'cmd_winr' },
          { text: '⚡ SysAdmin Рецепты', callback_data: 'cmd_recipes' }
        ],
        [
          { text: 'ℹ Инфо о сервере SysAI', callback_data: 'cmd_info' },
          { text: '❌ Разорвать сессию', callback_data: 'cmd_disconnect' }
        ]
      ]
    };
  }

  getRecipesKeyboard() {
    return {
      inline_keyboard: [
        [{ text: '🩺 Аудит здоровья хоста', callback_data: 'recipe_host_health_audit' }],
        [{ text: '🧹 Экстренная очистка диска', callback_data: 'recipe_emergency_disk_clean' }],
        [{ text: '🔄 Перезапуск служб (Spooler/Time)', callback_data: 'recipe_service_resurrect' }],
        [{ text: '🌐 Сброс DNS + Ping тест', callback_data: 'recipe_network_flush_diagnostics' }],
        [{ text: '📦 Тихий winget Sysinternals', callback_data: 'recipe_winget_silent_install' }],
        [{ text: '⚠️ Дамп ошибок Event Log', callback_data: 'recipe_event_log_dump' }],
        [{ text: '⬅️ Назад в меню', callback_data: 'cmd_menu' }]
      ]
    };
  }

  async startPolling() {
    console.log('[SysAI] High-speed polling active on dedicated Telegram bot...');
    while (true) {
      try {
        const res = await fetch(`${this.baseUrl}/getUpdates?offset=${this.offset}&timeout=10&allowed_updates=["message","callback_query"]`);
        if (!res.ok) {
          await new Promise((r) => setTimeout(r, 2000));
          continue;
        }
        const data = await res.json();
        if (data.ok && Array.isArray(data.result)) {
          for (const update of data.result) {
            this.offset = update.update_id + 1;
            await this.handleUpdate(update);
          }
        }
      } catch (err) {
        await new Promise((r) => setTimeout(r, 2000));
      }
    }
  }

  async handleUpdate(update) {
    if (update.callback_query) {
      const cq = update.callback_query;
      const userId = cq.from.id;
      const chatId = cq.message.chat.id;

      if (userId !== OWNER_ID) return;
      await this.handleCallback(chatId, cq.data);
      return;
    }

    if (!update.message || !update.message.text) return;

    const msg = update.message;
    const userId = msg.from.id;
    const chatId = msg.chat.id;
    const text = msg.text.trim();

    if (userId !== OWNER_ID) {
      await this.sendMessage(chatId, '⛔ Доступ запрещён.');
      return;
    }

    console.log(`[SysAI] Owner command: "${text}"`);
    await this.handleUserText(chatId, text);
  }

  async handleCallback(chatId, data) {
    if (data === 'cmd_connect_default') {
      const target = DEFAULT_TARGET_ID;
      if (!target) {
        await this.sendMessage(chatId, 'Укажите ID: отправьте <code>/connect 123456789</code>');
        return;
      }
      await this.sendMessage(chatId, `🔄 Подключаюсь к вашему ПК <code>${target}</code> через приватный RustDesk...`);
      await connectRustDesk(target);
      await this.sendScreen(chatId, `Сессия RustDesk: ${target}`);
    } else if (data === 'cmd_screenshot') {
      await this.sendScreen(chatId, 'Текущее состояние экрана');
    } else if (data === 'cmd_clip') {
      const clip = await getClipboard();
      await this.sendMessage(chatId, `📋 <b>Буфер обмена:</b>\n<code>${clip || '(пусто)'}</code>`);
    } else if (data === 'cmd_winr') {
      await pressKey('super+r');
      await this.sendMessage(chatId, '⌨ Отправлена комбинация <b>Win+R</b>');
      await new Promise((r) => setTimeout(r, 500));
      await this.sendScreen(chatId);
    } else if (data === 'cmd_recipes') {
      await this.sendMessage(chatId, '⚡ <b>Выберите готовый системный рецепт:</b>', this.getRecipesKeyboard());
    } else if (data === 'cmd_info') {
      const myId = await getLocalRustDeskId();
      const infoText = `🛡 <b>Приватная инфраструктура SysAI:</b>
• Сервер ретрансляции: <code>${RUSTDESK_HOST}</code>
• Публичный ключ: <code>${RUSTDESK_KEY}</code>
• Локальный ID агента: <code>${myId}</code>
• Лимиты лицензий: <b>Отключены навсегда (Self-Hosted)</b>`;
      await this.sendMessage(chatId, infoText, this.getMainKeyboard());
    } else if (data === 'cmd_menu') {
      await this.sendMessage(chatId, '🎛 <b>Главное меню SysAI Autopilot:</b>', this.getMainKeyboard());
    } else if (data === 'cmd_disconnect') {
      await this.sendMessage(chatId, '⏳ Завершаю сессию RustDesk...');
      await disconnectRustDesk();
      await this.sendScreen(chatId, '❌ Сессия завершена. Интерфейс готов к новым задачам.');
    } else if (data.startsWith('recipe_')) {
      const recipeKey = data.replace('recipe_', '');
      await this.executeAndReportRecipe(chatId, recipeKey);
    }
  }

  async sendScreen(chatId, caption = '') {
    try {
      const screenPath = await takeScreenshot();
      const cap = caption || `🖥 Экран SysAI (ID: ${activeTargetId || 'ожидание'})`;
      await this.sendPhoto(chatId, screenPath, cap, this.getMainKeyboard());
      await fs.unlink(screenPath).catch(() => {});
    } catch (err) {
      await this.sendMessage(chatId, `⚠️ Ошибка захвата экрана: ${err.message}`);
    }
  }

  async executeAndReportRecipe(chatId, recipeKey) {
    const recipe = RECIPES[recipeKey];
    if (!recipe) return;

    await this.sendMessage(chatId, `⏳ Выполняю рецепт: <b>${recipe.title}</b>...`);
    const output = await executeRecipe(recipeKey);
    await this.sendMessage(chatId, `✅ <b>Результат [${recipe.title}]:</b>\n<pre>${output.substring(0, 3800)}</pre>`);
    await new Promise((r) => setTimeout(r, 400));
    await this.sendScreen(chatId, `Экран после выполнения: ${recipe.title}`);
  }

  async handleUserText(chatId, text) {
    if (text === '/start' || text === '/help') {
      const localId = await getLocalRustDeskId();
      const welcome = `🤖 <b>SysAI Autopilot 1.0</b> (Виртуальный системный администратор)

Работает на собственном приватном сервере <b>RustDesk</b>.
Лимиты лицензий и коммерческие блокировки полностью отключены.

<b>Параметры сервера:</b>
• Хост: <code>${RUSTDESK_HOST}</code>
• ID агента: <code>${localId}</code>

<b>Быстрые команды:</b>
• <code>/connect &lt;ID&gt; [пароль]</code> — подключиться к машине
• <code>/screen</code> — моментальный скриншот
• <code>/click &lt;X&gt; &lt;Y&gt;</code> — кликнуть по координатам
• <code>/type &lt;текст&gt;</code> — ввод текста
• <code>/key &lt;кнопка&gt;</code> — нажать клавишу (Return, Escape, super+r)
• <code>/recipe &lt;название&gt;</code> — системный рецепт
• <code>/disconnect</code> — завершить сессию

💡 Вы можете просто писать текстом:
<i>«Подключись к 1144904825 и закрой проводник»</i>`;
      await this.sendMessage(chatId, welcome, this.getMainKeyboard());
      return;
    }

    if (text === '/status') {
      const clip = await getClipboard();
      const localId = await getLocalRustDeskId();
      const statusText = `📊 <b>Статус SysAI Autopilot:</b>
• Приватный сервер: <code>${RUSTDESK_HOST}</code>
• Локальный ID: <code>${localId}</code>
• Активный хост: <code>${activeTargetId || 'нет подключения'}</code>
• Статус: <code>${isBusy ? 'Выполняет задачу' : 'Свободен и готов'}</code>
• Буфер: <code>${clip.substring(0, 80) || '(пусто)'}</code>`;
      await this.sendMessage(chatId, statusText, this.getMainKeyboard());
      return;
    }

    if (text === '/screen' || text === 'Скрин' || text === 'screen') {
      await this.sendScreen(chatId);
      return;
    }

    if (text === '/disconnect') {
      await disconnectRustDesk();
      await this.sendScreen(chatId, '❌ Сессия завершена.');
      return;
    }

    if (text.startsWith('/connect')) {
      const parts = text.split(/\s+/);
      const targetId = parts[1];
      const pass = parts[2] || '';
      if (!targetId) {
        await this.sendMessage(chatId, 'Укажите ID: <code>/connect 123456789 [пароль]</code>');
        return;
      }
      await this.sendMessage(chatId, `🔄 Подключаюсь к RustDesk <code>${targetId}</code>...`);
      await connectRustDesk(targetId, pass);
      await this.sendScreen(chatId, `Подключение к ${targetId}`);
      return;
    }

    if (text.startsWith('/click')) {
      const parts = text.split(/\s+/);
      const x = Number.parseInt(parts[1], 10);
      const y = Number.parseInt(parts[2], 10);
      if (Number.isNaN(x) || Number.isNaN(y)) {
        await this.sendMessage(chatId, 'Формат: <code>/click 100 200</code>');
        return;
      }
      await mouseClick(x, y);
      await new Promise((r) => setTimeout(r, 200));
      await this.sendScreen(chatId, `Клик по (${x}, ${y})`);
      return;
    }

    if (text.startsWith('/type')) {
      const payload = text.substring(6).trim();
      await typeText(payload);
      await new Promise((r) => setTimeout(r, 200));
      await this.sendScreen(chatId, `Ввод: "${payload}"`);
      return;
    }

    if (text.startsWith('/key')) {
      const key = text.substring(5).trim();
      await pressKey(key);
      await new Promise((r) => setTimeout(r, 150));
      await this.sendScreen(chatId, `Клавиша: ${key}`);
      return;
    }

    if (text.startsWith('/recipe')) {
      const rKey = text.substring(8).trim();
      if (!RECIPES[rKey]) {
        await this.sendMessage(chatId, `Неизвестный рецепт: ${Object.keys(RECIPES).join(', ')}`);
        return;
      }
      await this.executeAndReportRecipe(chatId, rKey);
      return;
    }

    // AI Loop
    await this.runAutonomousAiLoop(chatId, text);
  }

  async runAutonomousAiLoop(chatId, userGoal) {
    if (isBusy) {
      await this.sendMessage(chatId, '⚠️ Агент уже занят. Подождите.');
      return;
    }

    isBusy = true;
    try {
      await this.sendMessage(chatId, `🚀 <b>AI-задача:</b> "${userGoal}"`);

      const idMatch = userGoal.match(/(\d{3}[\s-]?\d{3}[\s-]?\d{3,4})/);
      const targetId = idMatch ? idMatch[1].replace(/[\s-]/g, '') : (activeTargetId || DEFAULT_TARGET_ID);

      if (targetId && (!activeTargetId || activeTargetId !== targetId)) {
        await this.sendMessage(chatId, `🔗 Подключаюсь к RustDesk <code>${targetId}</code>...`);
        await connectRustDesk(targetId);
        await new Promise((r) => setTimeout(r, 2500));
      }

      const history = [];
      const MAX_STEPS = 5;

      for (let step = 1; step <= MAX_STEPS; step++) {
        const screenPath = await takeScreenshot();
        const screenAnalysis = await analyzeScreenshotWithGemini(screenPath, userGoal);
        const plan = await planNextActionWithDeepSeek(userGoal, screenAnalysis, history);

        console.log(`[AI Step ${step}] Action:`, plan.action);
        history.push({ step, plan });

        if (plan.action === 'click') {
          await mouseClick(plan.x, plan.y);
          await new Promise((r) => setTimeout(r, 300));
        } else if (plan.action === 'type') {
          await typeText(plan.text);
          await new Promise((r) => setTimeout(r, 200));
        } else if (plan.action === 'key') {
          await pressKey(plan.key);
          await new Promise((r) => setTimeout(r, 300));
        } else if (plan.action === 'recipe') {
          await this.executeAndReportRecipe(chatId, plan.recipe);
        } else if (plan.action === 'wait') {
          await new Promise((r) => setTimeout(r, plan.ms || 1000));
        } else if (plan.action === 'need_human') {
          await this.sendMessage(chatId, `⚠️ <b>Требуется действие:</b> ${plan.thought}`);
          await this.sendScreen(chatId);
          break;
        } else if (plan.action === 'done') {
          await this.sendMessage(chatId, `🎉 <b>Готово!</b>\n${plan.thought}`);
          await this.sendScreen(chatId, 'Результат');
          break;
        }
      }
    } catch (err) {
      await this.sendMessage(chatId, `❌ Ошибка выполнения: ${err.message}`);
    } finally {
      isBusy = false;
    }
  }
}

// Start bot
const bot = new SysAIBot(BOT_TOKEN);
bot.startPolling();

