FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive
ENV HOME=/home/roohuser

RUN apt-get update && apt-get install -y --no-install-recommends \
    firefox-esr \
    ffmpeg \
    gstreamer1.0-libav \
    gstreamer1.0-plugins-base \
    gstreamer1.0-plugins-good \
    pulseaudio \
    pulseaudio-utils \
    xvfb \
    openbox \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -u 10001 -s /bin/bash roohuser \
    && mkdir -p /home/roohuser/.mozilla/firefox /etc/firefox/policies /home/roohuser/.config/pulse \
    && chown -R roohuser:roohuser /home/roohuser

COPY policies/policies.json /etc/firefox/policies/policies.json
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

USER 10001:10001
WORKDIR /home/roohuser

EXPOSE 6901
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
