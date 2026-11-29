# Security Policy — ROOH BROWSER V1.0

Organization: **ROOH EMPIRE**  
Founder: **kaptirooh**  

## Trust Boundaries & Non-Claims

ROOH BROWSER V1.0 is an identity-gated remote cloud browser platform. It is **not** zero-knowledge browsing: remote cloud containers execute Firefox and inspect/stream frames to the user device. Infrastructure operators could technically observe runtime memory inside a session container.

## Core Safeguards Enforced in Code

- **Authentication**: ROOH ID (`scrypt` salted hashes), ECDSA P-256 WebAuthn passkeys (public keys stored only; private keys stay client-side), device binding & immediate session termination on device revocation, and per-IP/username login rate limits.
- **Session Isolation**: Session IDs are identifiers, never credentials. Every session endpoint verifies ownership (`session.userId === auth.user.id`). WebSocket connections require a short-lived (30s) single-use HMAC ticket consumed atomically to defeat replay.
- **Network & SSRF Defense**: Egress policy validator blocks loopback (`127.0.0.0/8`, `::1`), RFC1918 private networks, link-local / cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`), embedded credentials, non-HTTP/HTTPS schemes, unusual ports, and DNS-rebinding private IP responses. Tor mode enforces strict `.onion` routing policy without direct-network fallback.
- **Data Retention**: Zero persistent browsing history, cookies, or search query logs are stored in the relational database. Temporary session directories are deleted immediately when sessions expire or terminate.
