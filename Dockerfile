FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
ENV DISPLAY=:99
ENV LANG=C.UTF-8
ENV LC_ALL=C.UTF-8

# Base system, X11, dependencies for RustDesk & Node.js
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    ca-certificates \
    gnupg \
    procps \
    psmisc \
    net-tools \
    dbus \
    && mkdir -p /etc/apt/keyrings \
    && curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg \
    && echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_22.x nodistro main" > /etc/apt/sources.list.d/nodesource.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
    nodejs \
    xvfb \
    x11vnc \
    openbox \
    xdotool \
    wmctrl \
    xclip \
    maim \
    imagemagick \
    libxcb-shape0 \
    libasound2 \
    libva2 \
    libva-drm2 \
    libva-x11-2 \
    libgstreamer-plugins-base1.0-0 \
    gstreamer1.0-pipewire \
    libgtk-3-0 \
    libxdo3 \
    && rm -rf /var/lib/apt/lists/*

COPY rustdesk.deb /tmp/rustdesk.deb
RUN dpkg -i /tmp/rustdesk.deb || apt-get install -f -y \
    && rm -f /tmp/rustdesk.deb

RUN useradd -m -s /bin/bash -u 1000 sysai

WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev

COPY bot.mjs entrypoint.sh ./
RUN chmod +x entrypoint.sh

ENTRYPOINT ["/app/entrypoint.sh"]
