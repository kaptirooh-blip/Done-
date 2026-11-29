# ROOH BROWSER V2.0 — Architecture & Feature Specification

## 1. System Architecture Overview

ROOH BROWSER V2.0 extends the V1 identity-gated remote cloud browser and zero-knowledge storage ecosystem across desktop and mobile web clients (`Android`, `Windows`, `Linux`, `macOS` browsers) over HTTPS + authenticated WebSockets (`wss://.../ws/v1/session`).

- **Control Plane & HTTP/WS Gateway (`server.ts`, `services/api/createApiApp.ts`, `services/session-gateway/sessionGateway.ts`)**: Express + WebSocket gateway enforcing Bearer ROOH ID tokens, single-use 30-second WS connect tickets, SSRF egress policies (`shared/validation/networkPolicy.ts`), and V2 security analyzers.
- **Persistent State (`services/database/db.ts`, `infrastructure/database/001_initial_schema.sql`, `infrastructure/database/002_v2_features.sql`)**: Embedded `node:sqlite` (dev/standalone) and PostgreSQL 16 schemas for multi-container production deployments.
- **Isolated Browser Container (`browser-runtime/firefox/`)**: Non-root Debian Bookworm Firefox ESR runtime (`UID 10001`), ephemeral `/tmp` profiles destroyed on exit, hardened `policies/policies.json`, headless PulseAudio virtual audio sink (`rooh_audio_sink`), and `ffmpeg` / `gstreamer1.0-*` HTML5 codec pipeline.
- **Client UI (`src/`)**: Modular React + Tailwind SPA hosting the Remote Browser (`src/browser/`), Universal Inline Media & Offline `.rooh.enc` Player (`src/browser/RoohUniversalPlayer.tsx`, `src/browser/RoohMediaPlayer.tsx`), Privacy Search (`src/search/RoohSearchView.tsx`), Encrypted Vault (`src/cloud/`), and ROOH GUARD (`src/guard/RoohGuardView.tsx`).

---

## 2. Feature-to-Component Implementation Map (Milestones M1–M5)

### M1: Core Isolation & Emergency Controls
| Feature | Backend Services & Modules | API / WS Contracts | Frontend Components |
|---|---|---|---|
| **ROOH ISOLATE** | `services/session-manager/sessionManager.ts` (per-session tempfs workspace directory, active quota max 3) | `POST /api/v1/sessions`, `POST /api/v1/sessions/:id/terminate`, WS `/ws/v1/session` | `src/browser/RemoteBrowser.tsx`, `src/browser/ConnectionStatus.tsx` |
| **ROOH GHOST** | `SessionManager.createSession({ isGhost: true })` caps TTL to 5–30m (default 15m); `V2ContinuityService.saveTimeMachineSnapshot` & `SessionManager` block snapshots and Mask binding | `POST /api/v1/sessions` (`isGhost: true`) | `src/browser/RemoteBrowser.tsx`, `src/browser/ConnectionStatus.tsx` |
| **ROOH PANIC** | `SessionManager.terminateAllUserSessions`, `V2ContinuityService.executePanicPurgeForUser`, `IdentityService.revokeAllForPanic` (`revokedUserTokensBefore` + device revocation) | `POST /api/v1/guard/panic` | `src/guard/RoohGuardView.tsx` (two-step panic arming) |

### M2: Live Traffic Inspection & Quarantine
| Feature | Backend Services & Modules | API / WS Contracts | Frontend Components |
|---|---|---|---|
| **ROOH PRIVACY LENS** | `services/security/privacyThreatAnalyzer.ts` (`analyzePrivacyLens`) + `SessionGateway` HTML/cookie attachment | Attached to `RemotePageContent.privacyLens` over WS | `src/browser/V2SecurityPanels.tsx` (`Lens` tab), `src/browser/RemoteBrowser.tsx` (grade pill) |
| **ROOH THREAT RADAR** | `services/security/privacyThreatAnalyzer.ts` (`analyzeThreatRadar`: IDN/Punycode, high-abuse TLDs, HTTP password forms, external form actions, obfuscated `eval(atob(...))`, executable links) | Attached to `RemotePageContent.threatRadar` over WS | `src/browser/V2SecurityPanels.tsx` (`Radar` tab), `src/browser/RemoteBrowser.tsx` (risk pill) |
| **ROOH DOWNLOAD VAULT** | `services/security/downloadVaultService.ts` + `inspectDownloadBuffer` (SHA-256, PE/MZ, ELF, Mach-O, shebang `#!`, macro archive `.docm`/`.apk`/`.jar`, HTML smuggling, 25 MB limit) | `GET/POST /api/v1/v2/downloads/quarantine`, `POST .../resolve` (`approve`/`reject`/`purge`), WS `requestDownload` | `src/browser/RemoteBrowser.tsx` (`Vault` drawer) |

### M3: Route Control, Disposable Room & Personas
| Feature | Backend Services & Modules | API / WS Contracts | Frontend Components |
|---|---|---|---|
| **ROOH ROUTE CONTROL** | `SessionManager.checkTorGatewayHealth` (`ROOH_FORCE_TOR_OFFLINE=1` fail-closed termination), `sanitizePrivacyUrl`, `DNT: 1`, `Sec-GPC: 1`, `referrerPolicy: 'no-referrer'` | `POST /api/v1/sessions` (`routingMode: 'privacy' \| 'direct' \| 'tor' \| 'normal'`) | `src/browser/RemoteBrowser.tsx`, `src/browser/ConnectionStatus.tsx` |
| **ROOH CLEAN ROOM** | `SessionGateway.extractReadablePage` (strips `<script>`, `<iframe>`, `<form>`, `<input>`), disables media/embeds, blocks all downloads & uploads + snapshots/bridge | `POST /api/v1/sessions` (`isCleanRoom: true`) | `src/browser/RemoteBrowser.tsx`, `src/browser/ConnectionStatus.tsx` |
| **ROOH MASK** | `V2ContinuityService` (`session_masks` table, domain-scoped `isolated_cookies_json`, UA profile selection; strictly blocked on Ghost & Clean Room) | `GET/POST/DELETE /api/v1/v2/masks*` | `src/browser/V2ContinuityPanel.tsx`, `src/browser/RemoteBrowser.tsx` |

### M4: Intelligence, Deep Search & Permission Silence
| Feature | Backend Services & Modules | API / WS Contracts | Frontend Components |
|---|---|---|---|
| **ROOH INTELLIGENCE** | `services/intelligence/intelligenceService.ts` (`@google/genai`, `gemini-4-hydrogen`, `ThinkingLevel.LOW`, blocks `rooh://` pages & requires `explicitConsent: true`) | `POST /api/v1/intelligence/analyze` | `src/browser/V2SecurityPanels.tsx` (`AI` opt-in tab) |
| **ROOH DEEP SEARCH** | `services/search/searchService.ts` (`parseDeepSearchQuery`, `filterSearchResultsByOperators`, SearXNG + Brave/DDG/Bing/Wiki/GitHub/Crossref multi-engine) | `GET /api/v1/search?q=...` | `src/search/RoohSearchView.tsx` (operator chips + parsed operator bar) |
| **ROOH SILENCE** | `SessionManager.updateSessionSilencePolicy` + `SessionGateway` permission counter & WS `updateSilencePolicy` handler (hardware sensors permanently `deny`) | `POST /api/v1/sessions`, WS `updateSilencePolicy` | `src/browser/V2SecurityPanels.tsx` (`Silence` tab) |

### M5: Continuity, Snapshots, Notes & Watchtower
| Feature | Backend Services & Modules | API / WS Contracts | Frontend Components |
|---|---|---|---|
| **ROOH SESSION VAULT** | `V2ContinuityService` (`session_vault_backups` storing client AES-GCM ciphertext, nonce, salt, SHA-256) | `GET/POST/DELETE /api/v1/v2/session-vault*` | `src/browser/V2ContinuityPanel.tsx` |
| **ROOH TIME MACHINE** | `V2ContinuityService` (`time_machine_snapshots` explicit-save snapshots with TTL auto-purge; disabled for Ghost/Clean Room) | `GET/POST/GET:id/DELETE /api/v1/v2/time-machine*`, WS `restoreSnapshot` | `src/browser/V2SecurityPanels.tsx` (`Time` tab) |
| **ROOH BRIDGE** | `V2ContinuityService` (`bridge_handoffs` 5-minute single-use SHA-256 hashed codes; optional target device pin; disabled on Ghost/Clean Room) | `GET/POST /api/v1/v2/bridge/handoffs*`, `/claim`, `DELETE` | `src/browser/V2ContinuityPanel.tsx` |
| **ROOH MEMORY** | `V2ContinuityService` (`memory_notes` user-owned research notes CRUD) | `GET/POST/DELETE /api/v1/v2/memory*` | `src/browser/V2SecurityPanels.tsx`, `src/browser/V2ContinuityPanel.tsx` |
| **ROOH WATCHTOWER** | `V2ContinuityService.getWatchtowerTelemetry` (live counts from SQLite/Postgres + env config status) | `GET /api/v1/guard/status` (`watchtower`) | `src/guard/RoohGuardView.tsx` |

---

## 3. Media Playback & Offline Encryption Architecture

- **Root Cause Fixed**: Direct external video URLs frequently fail in standard `<video>` tags due to missing `Referer`/origin headers, hotlink blocks (`401`/`403`), non-rewritten adaptive `.m3u8` variant/segment URIs, upstream `Content-Encoding` conflicts, and missing adaptive MSE decoders (`hls.js`, `dashjs`).
- **Gateway Media Pipeline (`/api/v1/media/resolve`, `/api/v1/media/proxy`)**:
  - Re-validates every redirect hop against SSRF rules (`validateDestinationUrl` + `verifyPublicHostname`).
  - Rewrites HLS `.m3u8` master/media playlists so every key and TS/fMP4 segment traverses the authenticated SSRF-safe range proxy.
  - Inspects HLS and DASH manifests via `detectDrmInManifest()` and returns HTTP `422` (`DRM-protected content unsupported.`) instead of hanging or attempting DRM circumvention.
- **Universal Player (`src/browser/RoohUniversalPlayer.tsx`, `src/browser/RoohMediaPlayer.tsx`)**:
  - Plays MP4/WebM natively, `.m3u8` via `hls.js` + Safari native HLS fallback, `.mpd` via `dashjs`, and platform embeds cleanly.
  - Supports Portrait (`9:16`), Landscape (`16:9`), and Auto aspect modes, `ResizeObserver`, keyboard shortcuts (`Space`/`k`/`m`/`f`/arrows), EME `encrypted` detection, 12-second startup watchdog, and truthful audio telemetry (`inspectVideoAudioState`).
- **Offline `.rooh.enc` Media Sealing (`src/crypto/roohOfflineMediaCrypto.ts`)**:
  - Uses 256-bit `ROOH-KEY-V1-...` (XChaCha20-Poly1305) + optional Argon2id passphrase wrapping + 4 KB padding + SHA-256 verification so downloaded media remains unreadable offline without the key or passphrase.

---

## 4. Security Boundaries & Non-Claims

1. **No Browser Sandbox Weakening**: Firefox policies (`/browser-runtime/firefox/policies/policies.json`) enforce non-root `UID 10001`, disable telemetry, lock telemetry/password storage, and restrict permissions (`camera`, `microphone`, `geolocation` denied).
2. **Fail-Closed Tor Mode**: Tor sessions terminate immediately on gateway failure (`ROOH_FORCE_TOR_OFFLINE=1` or health failure) with zero fallback to direct networking.
3. **Truthful Cloud Execution Model**: Content inspected in Gateway sandbox, Privacy Lens, Threat Radar, Download Vault, or explicitly consented Gemini calls (`ROOH INTELLIGENCE`) is processed server-side and is NOT claimed to be zero-knowledge—only client-encrypted ROOH CLOUD Vault objects and ROOH SESSION VAULT backups remain opaque ciphertext to the server.
4. **Zero-DRM Bypass**: Encrypted EME streams and `#EXT-X-KEY` / `ContentProtection` DRM manifests produce explicit error diagnostics without circumvention.
