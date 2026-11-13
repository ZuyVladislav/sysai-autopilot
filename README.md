# SysAI Autopilot

Autonomous remote-assistance Telegram bot and headless Linux/X11 agent powered by RustDesk, Gemini Vision, and DeepSeek.

## Architecture

- `bot.mjs` — Telegram bot interface, remote session orchestration, screen capture/control recipes, and LLM action planning (Gemini Vision + DeepSeek).
- `Dockerfile` & `entrypoint.sh` — Ubuntu 22.04 container with Node.js 22, Xvfb virtual display, Openbox, xdotool, maim, and RustDesk.
- `docker-compose.yml` — full stack (`sysai-hbbs`, `sysai-hbbr`, `sysai-agent`).
- `docker-compose.server.yml` — standalone RustDesk relay/rendezvous servers.

## Setup

1. Copy `.env.example` to `.env` and fill in your credentials (`TELEGRAM_BOT_TOKEN`, `OWNER_TELEGRAM_ID`, `RUSTDESK_HOST`, `RUSTDESK_KEY`, `DEEPSEEK_API_KEY`, `GEMINI_API_KEY`).
2. Place `rustdesk.deb` locally before building the Docker image (ignored by git).
3. Run `docker compose up -d --build`.
