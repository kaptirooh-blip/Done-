# ROOH BROWSER V2.0 — Deployment & Operations Guide

## 1. Prerequisites

- Docker Engine 24+ and Docker Compose v2+ (or Node.js 22+ for standalone gateway runs)
- Optional external services:
  - **PostgreSQL 16** (initialized automatically by `docker-compose.yml` with `001_initial_schema.sql` and `002_v2_features.sql`)
  - **SearXNG** (included in `docker-compose.yml` using `services/search/searxng/settings.yml`)
  - **KasmVNC + Isolated Firefox Runtime** (`browser-runtime/firefox/`)
  - **Tor Gateway Proxy** (`TOR_GATEWAY_URL`) when serving live `.onion` hidden services
  - **Gemini API Key** (`GEMINI_API_KEY`) for opt-in `ROOH INTELLIGENCE` webpage analysis

---

## 2. Environment Variables (`.env`)

Copy `.env.example` to `.env` and populate secrets cleanly (never hardcode secrets in source files):

```bash
cp .env.example .env
```

Key variables:
- `PORT="3000"` — Web UI, REST API (`/api/v1/*`), and WebSocket gateway (`/ws/v1/session`).
- `SESSION_SECRET` — Strong random 32+ byte secret for Bearer tokens and single-use WS connection tickets.
- `DATABASE_HOST`, `DATABASE_PORT`, `DATABASE_NAME`, `DATABASE_USER`, `DATABASE_PASSWORD` — PostgreSQL credentials when using external DB storage.
- `SEARXNG_URL="http://searxng:8080"` — Private SearXNG instance for `ROOH SEARCH` & `ROOH DEEP SEARCH`.
- `TOR_GATEWAY_URL` — Tor HTTP/SOCKS health/egress bridge; leave unset in preview or set to live Tor container in production.
- `GEMINI_API_KEY` — Server-side key for opt-in `ROOH INTELLIGENCE` (`gemini-4-hydrogen`).
- `KASMVNC_ORCHESTRATOR_URL` — Remote Firefox/KasmVNC container orchestrator when Docker display workers are attached.

---

## 3. Running with Docker Compose

```bash
docker compose up -d --build
```

Services started:
1. `postgres` — Runs `infrastructure/database/001_initial_schema.sql` and `002_v2_features.sql` automatically on first boot.
2. `searxng` — Private metasearch container on `rooh_control_plane` internal network.
3. `app` — Node/Express gateway + compiled React client served on `http://localhost:3000`.

### Building the Remote Firefox Media Container

```bash
docker build -t rooh-firefox-runtime:2.0 ./browser-runtime/firefox
```

Key runtime properties configured in `browser-runtime/firefox/Dockerfile` & `entrypoint.sh`:
- Runs strictly non-root as `roohuser` (`UID 10001`).
- Ephemeral profile created via `mktemp -d /tmp/rooh-fx-profile-XXXXXX` and destroyed via `trap cleanup EXIT`.
- Installs `firefox-esr`, `ffmpeg`, `gstreamer1.0-libav`, `gstreamer1.0-plugins-base`, `gstreamer1.0-plugins-good`, `pulseaudio`, and `pulseaudio-utils`.
- Initializes virtual audio sink `rooh_audio_sink` (`PULSE_SINK=rooh_audio_sink`) for PulseAudio capture into KasmVNC/WebRTC audio streams.
- Applies `/etc/firefox/policies/policies.json` enterprise privacy hardening without disabling sandboxing.

---

## 4. Standalone Node.js Build & Start

```bash
npm install
npm run build
NODE_ENV=production npm start
```

---

## 5. Verification Commands

Run the full automated test suite (security, V2 integration, media diagnostics, network egress, crypto, benchmarks):

```bash
npx --yes tsx --test tests/**/*.test.ts
```

Run production build & TypeScript/ESLint validation:

```bash
npm run build
npm run lint
```

---

## 6. Tor Fail-Closed Validation

To verify fail-closed Tor enforcement without network fallback:
1. Set `ROOH_FORCE_TOR_OFFLINE=1` in the gateway environment or point `TOR_GATEWAY_URL` at an unreachable host.
2. Attempt `POST /api/v1/sessions` with `{"routingMode": "tor"}` — the gateway must return HTTP `400` and emit a `session.terminated` audit event with `outcome: 'denied'`.
3. Active Tor sessions automatically terminate (`sessionStatus: 'terminated'`) if health degrades mid-session.
