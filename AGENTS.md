# `rivendell-forge-gateway` Agent Guidelines

Follow the shared engineering playbook and accepted ADRs in `../rivendell-forge-docs/`:
- Playbook: `../rivendell-forge-docs/AGENTS.md`
- Slice Spec: `../rivendell-forge-docs/specs/009-edge-gateway-bff.md` *(Slice 9)*
- ADRs: `../rivendell-forge-docs/docs/adr/` (especially ADR 0003, ADR 0005, ADR 0007, ADR 0011, ADR 0012, ADR 0013, ADR 0014)

## Local Rules

- **Hexagonal Isolation (ADR 0005):** Keep `src/domain/` and `src/app/` free of `axum`, `reqwest`, `opentelemetry`, and concrete crypto/transport SDK types; inject narrow ports (`SessionCipher`, `TokenVerifier`, `IdentityClient`, `UpstreamProxy`, `HealthProber`, `RateLimiter`).
- **SOLID & Size Ceiling:** Keep every hand-written source file cohesive and **≤ 350 LOC** with **≥ 80%** pure production line coverage (`make coverage`).
- **Pure-Rust TLS & Slim OCI Image:** Use `rustls` only (zero OpenSSL / C TLS dependencies) so the static `musl` binary builds cleanly onto `gcr.io/distroless/static-debian12:nonroot` with `--healthcheck`.
- **Security Invariants:**
  - Never log raw cookies, JWTs, refresh tokens, passwords, or `session_key`.
  - Always strip browser `Cookie` headers before proxying to `/v1/*` backend services.
  - Enforce stateless CSRF (`SameSite=Lax` + `X-Forge-CSRF: 1` + `Origin`/`Sec-Fetch-Site`) on cookie-authenticated mutations while keeping `Authorization: Bearer` clients CSRF-free.
- **Quality Gates:** Before finishing any change, verify `make fmt` (`cargo fmt --check`), `make lint` (`cargo clippy --all-targets -- -D warnings`), `make test`, and `make coverage`.
