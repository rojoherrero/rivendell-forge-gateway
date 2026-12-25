# Work Log — `rivendell-forge-gateway`

Chronological record of completed slices, refactors, verification results, and metrics for the Rust Edge Gateway + Lean BFF.

---

## 2026-12-25 — Slice 9: Unified Rust Edge Gateway & Token-Handler BFF

### Summary of Changes
- **Hexagonal Core (`src/domain/`, `src/app/`):**
  - Implemented pure route classification, public-route whitelist, auth rate-limit policy, stateless CSRF validator (`X-Forge-CSRF: 1` + `Origin`/`Sec-Fetch-Site`), and uniform `GatewayError` mappings.
  - Implemented `SessionManager` (in-process single-flight refresh lock keyed by `SHA-256(refresh_token)` + 15s rotated-token grace cache + immediate logout eviction) and `BffService` (`login`, `session`, `logout`, `resolve_api_auth`, `aggregated_health`).
- **Adapters (`src/adapter/`, `src/config/`, `src/observability/`, `src/logging.rs`):**
  - Implemented `AesGcmSessionCipher` (`v1.<base64url(nonce || ct || tag)>`, AAD `rivendell-forge-session-v1`), `JwksTokenVerifier` (Ed25519 JWKS TTL + unknown-`kid` + signature-mismatch refresh), `TokenBucketRateLimiter` (per-IP 10 burst / 10 req/min default), `HttpIdentityClient`, `HttpHealthProber`, streaming `HttpReverseProxy` (`Body::from_stream`, hop-by-hop + upstream `Cookie` stripping, `max_body_bytes` guard), and Axum HTTP router with `X-Request-Id` & root OTel `SERVER` span middleware.
  - Implemented ADR 0011 4-layer YAML/env/`SESSION_KEY_FILE` config (fail-fast on missing/invalid 32-byte key), daily UTC JSONL logging (`LOG_DIR`), and ADR 0012 pure-Rust OTel 0.33 OTLP/HTTP traces & logs with silent no-op default mode.
  - Packaged static `musl` binary on `gcr.io/distroless/static-debian12:nonroot` with `--healthcheck`.

### Metrics & Verification
- **Tests & Coverage (`make coverage`):** **19/19** tests passing in `0.08s`; **86.74%** pure production line coverage; `cargo fmt --check` & `cargo clippy --all-targets -- -D warnings` clean; max source file **286 LOC**.
- **Runtime Footprint:** **7.58 MB** OCI image, **3.2 MB** live RSS RAM.
- **Live Full-Stack E2E:** Verified fail-fast `401` on protected `/v1/*`, `HttpOnly` AEAD cookie login/session/logout, CSRF `403`/`201`, direct Bearer passthrough (zero CSRF friction), MFE streaming & caching headers, `429` rate limiting, `/bff/health`, OpenBao `0400` `session_key` isolation, Grafana Tempo root traces (`0` `/healthz`/`/readyz` spans), and clean default no-op mode.
