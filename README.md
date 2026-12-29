# `rivendell-forge-gateway` — Edge Gateway & Lean BFF (Rust — Slice 9)

![Rust](https://img.shields.io/badge/Rust-Axum%20%2B%20Hyper-CE422B?logo=rust&logoColor=white) ![Coverage](https://img.shields.io/badge/coverage-90.0%25-brightgreen) ![Mutation](https://img.shields.io/badge/mutation-95.9%25-brightgreen) ![Interface](https://img.shields.io/badge/interface-Edge%20Gateway%20%C2%B7%20BFF%20%C2%B7%20OTel-6E56CF) ![License](https://img.shields.io/badge/license-MIT-blue)

Single-origin **Edge Gateway and Token-Handler BFF** (`:8080`) for **The Forge of Rivendell**, built in Rust (`tokio` + `axum` + `reqwest` + `rustls` + `aes-gcm` + `jsonwebtoken`) and packaged as a **7.58 MB** static `musl` binary on `distroless/static-debian12:nonroot` (~3.2 MB runtime RAM).

## Responsibilities

- **Single-Origin Streaming Reverse Proxy (`:8080`):** Routes `/v1/*` backend services (`identity`, `smiths`, `materials`, `commissions`), `/health/*`, `/mf/*` microfrontend remotes (preserving `Cache-Control`, `Content-Encoding`, and streaming `.wasm` with constant memory), and `/*` Staff Console Host SPA.
- **Token-Handler BFF (`/bff/auth/*`):** Issues AES-256-GCM AEAD-encrypted `HttpOnly; SameSite=Lax` session cookies (`forge_session`, key persisted in OpenBao via `SESSION_KEY_FILE`), performs transparent server-side single-flight refresh with a 15s rotated-token grace cache, enforces stateless CSRF protection (`X-Forge-CSRF: 1` + `Origin`/`Sec-Fetch-Site`), and strips `Cookie` headers upstream.
- **Defense-in-Depth Edge AuthN:** Validates Ed25519 JWTs locally via cached `identity` JWKS for both browser cookie sessions and direct `Authorization: Bearer` clients (Bruno, future Slice 18 Android App), rejecting invalid requests at `:8080` with uniform `{code, message, request_id}` JSON.
- **Targeted Rate Limiting & Aggregation:** Per-IP token-bucket rate limiting (`429 Too Many Requests` + `Retry-After`) on public auth endpoints and concurrent `GET /bff/health` aggregation.
- **Platform Parity:** Externalized YAML config + OpenBao `*_FILE` secrets ([ADR 0011](https://github.com/rojoherrero/rivendell-forge-docs/blob/main/adr/0011-config-and-secrets-vault.md)) and opt-in pure-Rust OpenTelemetry OTLP/HTTP root tracing + daily JSONL logs ([ADR 0012](https://github.com/rojoherrero/rivendell-forge-docs/blob/main/adr/0012-opentelemetry-and-distributed-observability.md)).

## Architecture & Contracts

- **ADR:** [ADR 0014 — Unified Rust Edge Gateway and Lean BFF](https://github.com/rojoherrero/rivendell-forge-docs/blob/main/adr/0014-edge-gateway-and-lean-bff.md)
- **Spec:** [Spec 009 — Edge Gateway & Lean BFF](https://github.com/rojoherrero/rivendell-forge-docs/blob/main/specs/009-edge-gateway-bff.md)
- **Rust Baseline:** [ADR 0007 — Rust Service Baseline & Testing](https://github.com/rojoherrero/rivendell-forge-docs/blob/main/adr/0007-rust-service-stack-and-testing.md)

## Running Locally

Start the shared local infrastructure dependencies and hydrate the local session key first, then run the gateway on `:8080` using `config/default.yaml` (`localhost:8081`–`:8084` backend upstreams and `localhost:5173`–`:5176` frontend upstreams):

```bash
../rivendell-forge-docs/infra/up.sh --deps-only
make run-local
```

`make run-local` sets `SESSION_KEY_FILE` to `../rivendell-forge-docs/infra/.local-secrets/session_key` (overridable via `LOCAL_SECRETS_DIR` / `LOCAL_SESSION_KEY_FILE`) and fails fast with a setup hint if the key file is missing or empty.

## Quality Gates & Commands

```bash
make run-local    # Run gateway locally on :8080 using hydrated local session_key
make fmt          # cargo fmt --check
make lint         # cargo clippy --all-targets -- -D warnings
make test         # Unit & mock-upstream HTTP router tests
make coverage     # Pure prod line coverage (terminal + coverage/index.html + coverage/lcov.info)
make mutants      # Scoped cargo-mutants run (>= 85% score gate, updates README badge)
make mutants-diff # Run cargo-mutants only on lines changed since DIFF_BASE (default: HEAD)
make build-image  # Build minimal 7.58 MB static musl + distroless OCI image
```
