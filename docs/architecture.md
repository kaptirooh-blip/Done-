# ROOH BROWSER V1.0 — Security & Architecture Documentation

## 1. Threat Model & Access Control
- **Unauthenticated Visitors**: Blocked (`401`) on all `/api/v1/sessions*`, `/api/v1/search`, `/api/v1/identity/devices*`, and `/api/v1/guard/*` routes.
- **Cross-User Access**: Session identifiers (`sess_...`) are verified alongside `user_id` ownership and active `device_id` status on every REST and WebSocket action.
- **Ticket Replay**: Streaming connection tickets expire after 30 seconds and record `jti` consumption atomically on WebSocket upgrade.

## 2. Network Policy
- Blocked destinations: `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`, `::1`, `fc00::/7`, `fe80::/10`, `.local`, `.internal`, and `metadata.google.internal`.
- DNS resolution answers are re-checked before outbound fetches to mitigate DNS rebinding.
- Tor Mode permits `.onion` destinations and terminates fail-closed if a configured Tor gateway cannot be reached.

## 3. Explicit V1 Limitations
- Remote container operators technically execute the browser process (not zero-knowledge).
- Ordinary remote Firefox does not match Tor Browser anti-fingerprinting resistance.
- Endpoint screenshots and voluntary form submissions remain outside container control.
- Upstream search providers receive the raw query strings required to return results.
