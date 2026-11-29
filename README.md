# ROOH BROWSER V1.0

Organization: **ROOH EMPIRE**  
Founder: **kaptirooh**  
Tagline: *"Your identity opens the gateway. Your privacy defines the journey."*

## Overview

ROOH BROWSER V1.0 is an identity-gated remote cloud browser platform combining:
- **ROOH ID**: Identity registration, scrypt authentication, ECDSA P-256 WebAuthn passkeys, and device approval/revocation.
- **Session Orchestration & Streaming Gateway**: Isolated ephemeral browser sessions connected via single-use, 30-second HMAC-SHA256 WebSocket tickets (`/ws/v1/session`).
- **Network Isolation & Routing Modes**: Explicit **Normal Mode** (SSRF/metadata/private-IP isolation, `.onion` disabled) and **Tor Mode** (fail-closed Tor policy without direct fallback).
- **ROOH SEARCH**: Privacy-conscious category search backed by SearXNG (`SEARXNG_URL`) or DuckDuckGo gateway without user search profiling or query history logging.
- **ROOH GUARD**: Backend-authoritative status, device management, minimal operational audit log, and instant session revocation.

## Local Development

```bash
npm install
npm run dev
```

Run automated verification suites (`authentication`, `isolation`, `network`, `integration`):

```bash
npx --yes tsx --test tests/authentication/auth.test.ts tests/isolation/sessionIsolation.test.ts tests/network/networkPolicy.test.ts tests/integration/api.test.ts
```

## Production Reference Stack

See `docker-compose.yml`, `browser-runtime/firefox/Dockerfile`, `infrastructure/database/001_initial_schema.sql`, and `infrastructure/tor-gateway/torrc` for multi-container PostgreSQL, Firefox + KasmVNC, SearXNG, and Tor deployment blueprints.
