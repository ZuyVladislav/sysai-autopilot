#!/usr/bin/env bash
set -e

# 1. Clean stale locks
rm -f /tmp/.X99-lock /tmp/.X11-unix/X99 /var/run/dbus/pid 2>/dev/null || true

# 2. System DBus
mkdir -p /var/run/dbus
dbus-daemon --system --fork 2>/dev/null || true

# 3. Virtual Display (Xvfb)
echo "[SysAI] Starting virtual display on :99..."
Xvfb :99 -screen 0 1920x1080x24 -nolisten tcp -ac +extension GLX +extension RENDER > /var/log/xvfb.log 2>&1 &
XVFB_PID=$!
export DISPLAY=:99
export LIBGL_ALWAYS_SOFTWARE=1
export GALLIUM_DRIVER=llvmpipe
sleep 1

# 4. User setup & permissions
id sysai >/dev/null 2>&1 || useradd -m -s /bin/bash -u 1000 sysai
mkdir -p /root/.config/rustdesk /home/sysai/.config/rustdesk
chmod 1777 /tmp

# 5. Pre-configure RustDesk Server & Key for both root and sysai
RUSTDESK_HOST="${RUSTDESK_HOST:-127.0.0.1}"
RUSTDESK_KEY="${RUSTDESK_KEY:-}"

for CONF_DIR in /root/.config/rustdesk /home/sysai/.config/rustdesk; do
cat << TOML_EOF > "${CONF_DIR}/RustDesk2.toml"
rendezvous_server = '${RUSTDESK_HOST}:21116'
relay_server = '${RUSTDESK_HOST}:21117'
key = '${RUSTDESK_KEY}'
nat_type = 1
serial = 0

[options]
custom-rendezvous-server = '${RUSTDESK_HOST}'
key = '${RUSTDESK_KEY}'
local-ip-addr = '${RUSTDESK_HOST}'
TOML_EOF
cp "${CONF_DIR}/RustDesk2.toml" "${CONF_DIR}/RustDesk.toml"
done

chown -R sysai:sysai /home/sysai /app 2>/dev/null || true

# 6. Window manager
echo "[SysAI] Starting Openbox..."
runuser -u sysai -- env DISPLAY=:99 openbox > /var/log/openbox.log 2>&1 &
sleep 1

# 7. Start RustDesk service and GUI
echo "[SysAI] Starting RustDesk background service..."
rustdesk --service > /var/log/rustdesk-service.log 2>&1 &
sleep 1

echo "[SysAI] Starting RustDesk GUI..."
runuser -u sysai -- env DISPLAY=:99 LIBGL_ALWAYS_SOFTWARE=1 GALLIUM_DRIVER=llvmpipe rustdesk > /var/log/rustdesk-gui.log 2>&1 &
sleep 2

# Cleanup trap
trap "kill -TERM $XVFB_PID 2>/dev/null || true" EXIT SIGTERM SIGINT

if [ "$#" -gt 0 ]; then
  exec runuser -u sysai -- env DISPLAY=:99 LIBGL_ALWAYS_SOFTWARE=1 GALLIUM_DRIVER=llvmpipe "$@"
fi

echo "[SysAI] Launching SysAI Autopilot Telegram Bot..."
exec runuser -u sysai -- env DISPLAY=:99 LIBGL_ALWAYS_SOFTWARE=1 GALLIUM_DRIVER=llvmpipe node bot.mjs

