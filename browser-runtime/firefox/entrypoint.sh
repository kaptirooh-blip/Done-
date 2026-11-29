#!/usr/bin/env bash
set -euo pipefail

# Ephemeral tmpfs profile only; destroyed on container exit
PROFILE_DIR=$(mktemp -d /tmp/rooh-fx-profile-XXXXXX)
export DISPLAY=":99"

Xvfb :99 -screen 0 1440x900x24 -nolisten tcp &
XVFB_PID=$!

# Initialize headless virtual PulseAudio sink for remote audio capture
pulseaudio --start --daemonize=yes --exit-idle-time=-1 2>/dev/null || true
pactl load-module module-null-sink sink_name=rooh_audio_sink sink_properties=device.description=ROOH_Remote_Audio >/dev/null 2>&1 || true
pactl set-default-sink rooh_audio_sink >/dev/null 2>&1 || true
export PULSE_SINK=rooh_audio_sink

cleanup() {
  pulseaudio --kill 2>/dev/null || true
  kill -TERM "$XVFB_PID" 2>/dev/null || true
  rm -rf "$PROFILE_DIR"
}
trap cleanup EXIT

openbox &

# Start Firefox inside ephemeral profile without persistent telemetry or password store
exec firefox-esr \
  --no-remote \
  --profile "$PROFILE_DIR" \
  --private-window \
  about:blank
