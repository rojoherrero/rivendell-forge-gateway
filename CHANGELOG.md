# Changelog — `rivendell-forge-gateway`

Reverse-chronological record of completed slices, refactors, verification results, and metrics for the Rust Edge Gateway + Lean BFF.

---

## 2026-12-29 — Slice 21 (Wave 6): Local Development Ergonomics (`make run-local`)

### Summary of Changes
- **Local Run Target (`Makefile`):**
  - Added `run-local` to `.PHONY` with overridable `LOCAL_SECRETS_DIR` (`../rivendell-forge-docs/infra/.local-secrets`) and `LOCAL_SESSION_KEY_FILE` (`$(LOCAL_SECRETS_DIR)/session_key`).
  - Added a fail-fast check if `$(LOCAL_SESSION_KEY_FILE)` is missing or empty, printing an actionable hint to run `../rivendell-forge-docs/infra/up.sh --deps-only` first, before running `SESSION_KEY_FILE="$(LOCAL_SESSION_KEY_FILE)" cargo run`.
- **Configuration Verification & Documentation (`config/default.yaml`, `README.md`):**
  - Verified `config/default.yaml` defaults match local execution (`:8080`, `localhost:8081`–`:8084` backend upstreams, `localhost:5173`–`:5176` frontend upstreams, `http://localhost:8081/.well-known/jwks.json`, `cookie_secure: false`, and `http://localhost:8080` CSRF origin).
  - Documented the `../rivendell-forge-docs/infra/up.sh --deps-only` + `make run-local` workflow in `README.md`.

### Metrics & Verification
- **Dry-Run & Quality Gates:** `make -n run-local`, `make fmt`, `make lint`, and `make test` (**42/42** tests passing) verified clean.

---

## 2026-12-27 — Slice 11 (Wave 1): Mutation Testing Integration (`cargo-mutants`)

### Summary of Changes
- **Mutation Testing Configuration (`.cargo/mutants.toml`):**
  - Scoped `cargo-mutants` (`27.1.0`) via `examine_globs` to high-leverage domain, application, security, and configuration modules (`src/domain/{model,policy,errors}.rs`, `src/app/{bff_service,session_manager}.rs`, `src/adapter/{crypto/mod,ratelimit/mod,jwks/mod,jwks/cache,http/cookie}.rs`, `src/config/{duration,loader}.rs`), excluding test files, `src/main.rs`, `src/logging.rs`, `src/observability/**`, and HTTP/proxy/identity transport glue, with `exclude_re = []` (zero regex suppressions).
- **Build, Hygiene & Docs (`Makefile`, `.gitignore`, `.containerignore`, `README.md`):**
  - Added `make mutants` (`MUTATION_MIN_SCORE ?= 85`, tolerating `cargo-mutants` exit `0`/`2` while failing on timeouts/build errors, invoking `../rivendell-forge-docs/scripts/update-mutation-badge.sh` to enforce the gate and update the `README.md` badge) and `make mutants-diff` (`DIFF_BASE ?= HEAD` with `trap`-cleaned diff file).
  - Added `mutants/` and `mutants.out/` to `.gitignore` and `.containerignore`.
  - Added `![Mutation]` shields.io badge beside `![Coverage]` in `README.md` and documented `make mutants` and `make mutants-diff`.
- **Test & Code Hardening Driven by Baseline Mutation Analysis (`79.9%` → `95.9%`):**
  - `src/domain/tests.rs`: Strengthened `classify_route` assertions to verify `UpstreamKind::Identity` on `/.well-known/jwks.json` (previously unverified, allowing deletion to fall through to `Web`), `/v1/auth/refresh`, `/v1/auth/logout`, `/v1/auth/*` fallback, and all four `/health/*` routes.
  - `src/adapter/ratelimit/mod.rs`: Extracted deterministic `check_at(&self, client_key, now)` helper and added unit tests validating exact token refill rates, `retry_after_secs` math, and idle-eviction behavior.
  - `src/app/tests.rs`: Added `SessionManager` tests verifying zero `grace_ttl` and zero `max_grace_entries` disable grace caching independently.
  - `src/config/loader.rs` & `src/config/tests.rs`: Reused `non_empty()` for `CONFIG_FILE` lookup in `load_config`/`load_healthcheck_port`; added tests for `load_healthcheck_port()`, 43-char all-hex base64url keys in `decode_session_key`, `https://`/non-HTTP(S) URL schemes, independent CSRF/rate-limit/port/body/cookie/sampler_arg validation rules, and false/invalid boolean env overrides.
  - `src/adapter/jwks/remote_tests.rs`: Added tests for explicit `JwksTokenVerifier::refresh()` (success & unreachable error), fresh-cache hits avoiding extra HTTP calls after `min_refresh_interval`, expired JWTs not triggering signature-mismatch JWKS refetches, and concurrent signature-mismatch refresh coalescing.

### Metrics & Verification
- **Mutation Testing (`make mutants`):** **95.9%** score (`caught=189`, `missed=8`, `timeout=0`, `unviable=39` out of 236 mutants; up from `79.9%` baseline `caught=155`, `missed=39`, `timeout=0`, `unviable=43`); remaining 8 survivors are predominantly equivalent double-checked-lock fast paths and nanosecond `Instant` boundary comparisons.
- **Tests & Coverage (`make fmt`, `make lint`, `make test`, `make coverage`):** **42/42** tests passing; **90.0%** (`89.99%`) pure production line coverage; `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings` clean; max non-test production file **315 LOC** (≤ 350 LOC ceiling).
- **Diff Mutation Smoke Test (`make mutants-diff`):** Verified working cleanly against `DIFF_BASE=HEAD`.

---

## 2026-12-25 — Slice 10 (Wave 1): Code Quality, Security & Platform Parity Hardening

### Summary of Changes
- **Concurrency & Security Hardening (H1–H3):**
  - `SessionManager` (`src/app/session_manager.rs`): detached `tokio::spawn` for single-flight upstream refresh (preventing leader cancellation from leaking inflight state or poisoning followers), bounded grace cache (`MAX_GRACE_ENTRIES = 10_000` with earliest-expiry eviction), and dual-key logout eviction (`old_rt` digest or rotated `entry.tokens.refresh_token`).
  - `TokenBucketRateLimiter` (`src/adapter/ratelimit/mod.rs`) & `resolve_client_ip` (`src/adapter/http/handlers.rs`): idle eviction + shared `"__overflow__"` bucket bounding map size to `MAX_TRACKED_KEYS + 1`, and rightmost `X-Forwarded-For` parsing when `trust_proxy_headers: true`.
  - `JwksKeyStore` (`src/adapter/jwks/cache.rs`): rejected revoked `kid`s immediately after successful TTL refresh (fallback only on failed refresh), serialized refreshes under `tokio::sync::Mutex<()>` with double-checked re-read, and added `last_attempt` throttling across `get_key` and `try_refresh_after_signature_mismatch`.
- **Config ADR 0011 Parity, Secret Redaction & Graceful Shutdown:**
  - Replaced `#[derive(Debug)]` on `AppConfig` with redacted `Debug` and `Display` (`[REDACTED]` for `session_key`), removed dead `tower_http` tracing directive, renamed `auth.jwt_issuer`/`auth.jwt_audience` to `auth.issuer`/`auth.audience` with `JWT_ISSUER`/`JWT_AUDIENCE` env overrides, added `PORT` (with `SERVER_PORT` alias), added YAML-aware `load_healthcheck_port()` without requiring `SESSION_KEY_FILE`, completed `validate_config` (positive durations, non-empty `issuer`/`audience`, valid OTel `sampler`), and enforced `server.shutdown_timeout` in `src/main.rs`.
- **HTTP/Proxy Hygiene, OTel `CLIENT` Span Hierarchy & Cleanup:**
  - Enabled `strip_cookies: true` on `Web` (`/`) and `Mf*` (`/mf/*`) routes; stripped dynamic `Connection:`-nominated hop-by-hop headers in both proxy request and response directions.
  - Updated `bff_login` to use `Result<Json<LoginRequest>, JsonRejection>` so rate-limiting and CSRF checks run before JSON parsing and malformed payloads return uniform `400` JSON; distinguished `LengthLimitError` (`413`) from aborted body reads (`400`) in `proxy_fallback`.
  - Moved `inject_current_http_headers` inside `.instrument(span)` in `HttpReverseProxy::forward` and `HttpIdentityClient` methods and recorded `http.response.status_code` + error status on `CLIENT` spans.
  - Moved `tower` to `[dev-dependencies]`, moved `http-body-util` to `[dependencies]`, refactored `DailyFileWriter` to single-lock rollover + write with clock injection, and updated `README.md:11` (`Slice 14 Android App`).

### Metrics & Verification
- **Tests & Quality Gates:** **35/35** tests passing (`cargo test`), `cargo fmt --check` clean, `cargo clippy --all-targets -- -D warnings` clean (0 warnings), max non-test source file **315 LOC** (≤ 350 LOC ceiling), zero forbidden imports in `domain/` & `app/`, pure-Rust TLS (zero OpenSSL).
- **Coverage & OCI Build:** `make coverage` (now with `cargo llvm-cov clean --workspace`) **87.7%** pure prod lines (up from 86.7%); `make build-image` **7.61 MB** `distroless/static-debian12:nonroot` OCI image.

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
