# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Active development (pre-1.0) |

## Pre-1.0 Security Posture

`ferro-http` `v0.1.0` is **pre-1.0** and has **not** undergone an independent third-party security audit. While the HTTP/1.1, HTTP/2, HTTP/3, WebSocket, JSON, and multipart parsers are written in safe Rust and tested against conformance suites and randomized fuzz cases, the crate contains `unsafe` code for OS event reactors (`src/platform/`, `src/runtime/`) and dynamic `dlopen` bindings to OpenSSL 3 and system compression libraries (`src/tls/`, `src/handlers/`).

Until `1.0` and an external audit:

- Place `ferro-http` behind a hardened reverse proxy (such as nginx, Caddy, Envoy, or a cloud load balancer) for untrusted public internet traffic.
- Set explicit limits for public-facing deployments (`ServerConfig::limits.max_connections_per_ip`, `max_body_bytes`, and `timeouts.request_total`).
- Always call `.require_exp(true)` and pin `.issuer(...)` / `.audience(...)` when using `JwtAuth`.
- Only enable `with_proxy_protocol(true)` or `trust_proxy(true)` on ports that are firewalled from direct external clients.

## Reporting a Vulnerability

**Please do not report security vulnerabilities in public GitHub issues.**

Report suspected vulnerabilities privately through either channel:

1. **GitHub Security Advisories (preferred):** Open a private report at
   `https://github.com/vardan-developer/ferro-http/security/advisories/new`
2. **Email:** Send details to `vardan.verma.developer@gmail.com` with the subject `[SECURITY] ferro-http: <brief summary>`.

Please include:

- Affected version or commit SHA and OS / OpenSSL version
- Minimal reproduction steps, request bytes, or proof-of-concept test
- Impact assessment (crash/DoS, memory safety, smuggling, auth bypass, cache leak)

### Response Expectations

- **Acknowledgement:** Within 72 hours.
- **Triage & fix plan:** Within 7 days for confirmed high-severity issues.
- **Coordinated disclosure:** We will coordinate a patch release and advisory publication with the reporter once a fix and regression test are ready.
