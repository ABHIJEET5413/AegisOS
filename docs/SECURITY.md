# AegisOS v6.0 Security Architecture & Hardening Policy

## 1. Control-Plane Isolation & Scoped Credentials

AegisOS separates credentials by blast radius so compromise of one plane cannot escalate to another:

1. **`AEGIS_SDK_API_KEY`**: Authorizes data-plane telemetry, synchronous inspection, Envoy `ext_authz`, Code-Sink RASP events, eBPF runtime alert ingestion, and SDK policy sync only. Cannot modify rules, release trapped attackers, or access War Room state.
2. **`AEGIS_HONEYPOT_API_KEY`**: Authorizes Stateful Shadow Honeypot forensic payload submission and OpenAPI spec sync only.
3. **`AEGIS_ADMIN_API_KEY` + Signed HS256 JWT**: Authorizes War Room Dashboard login (`POST /api/v1/auth/login`), rule governance (`approve`/`reject`/`create`/`delete`), service policy edits, OpenAPI schema modes, LLM post-mortem triggers, federated export, and ML retraining.
4. **`AEGIS_GATEWAY_CONTROL_TOKEN`**: Protects Gateway `:8081` upstream management; bound to loopback (`127.0.0.1`) or internal container networks only — never expose `:8081` publicly.
5. **Opt-In Read-Only Sandbox (`AEGIS_READONLY_DEMO=true`)**: Issues read-only sandbox JWTs (`POST /api/v1/auth/sandbox-token`) while strictly blocking every mutating admin endpoint with `403 Forbidden`.

All key checks use constant-time comparison (`hmac.compare_digest` in Python, `crypto.timingSafeEqual` in Node.js, `subtle.ConstantTimeCompare` in Go, `MessageDigest.isEqual` in Java). Production startup (`AEGIS_ENV=production`) fails closed if required keys are missing.

---

## 2. Anti-IP-Spoofing & Edge Trust Boundaries

- All SDKs (Node, Python ASGI/WSGI, Go, Java) default to `trustProxy = false` and use the TCP socket remote address.
- Behind reverse proxies or Kubernetes Ingress, enable `trustProxy = true` and explicitly enumerate proxy CIDRs in `trustedProxies`.
- Both Gateways (`gateway-go` and `gateway/`) and SDKs evaluate `X-Forwarded-For` from **right-to-left**, ignoring client-injected leftmost entries and stripping untrusted `X-Aegis-Client-Ip` headers at the edge.

---

## 3. Safe HTTP Caching & Streaming Memory Safety

- Requests containing `Authorization`, `Cookie`, or `Proxy-Authorization` are never cached by default.
- Request and response `Cache-Control` directives (`no-store`, `no-cache`, `private`, `max-age=0`) are strictly honored; responses setting `Set-Cookie` or `Vary: *` are never stored.
- Dual-window streaming inspection (`128 KB head + 16 KB tail`) uses strictly O(1) memory per request so multi-MB uploads can never exhaust Gateway or application RAM.

---

## 4. ReDoS Prevention, Positive Security, Code-Sink RASP & Governance

- **ReDoS Static & Empirical Verifier (`engine/analyzer/redos.py`)**: Every built-in OWASP rule, manual rule, Adaptive Immunity candidate, and opt-in LLM draft virtual patch is verified linear-time before compilation or persistence.
- **Draft Virtual Patches Never Auto-Activate**: LLM-suggested rules (`POST /api/v1/incidents/{id}/suggest-rule`) are always saved with `status="pending_review"` and `active=False` until explicitly approved by an administrator.
- **eBPF Runtime Remediation Guardrails**: Autonomous container/Pod replacement on Falco/Tetragon alerts defaults to `audit` mode and enforces per-service cooldown and hourly replacement caps when `autonomous` is enabled.
- **Privacy-Preserving Federated Sharing**: Opt-in threat export (`AEGIS_FEDERATED_EXPORT_ENABLED=false` default) strictly scrubs URLs, headers, cookies, auth tokens, and PII — publishing only honeypot-confirmed IPs and SHA-256 payload fingerprints with HMAC verification.
- **Deterministic `failMode` + Local High-Confidence Fallback**: All 6 data planes (`gateway-go`, `gateway/`, `sdk/node`, `sdk/python`, `sdk/go`, `sdk/java`) plus `deploy/wasm` enforce `failMode='closed'` (returning `503 FAIL_CLOSED` on Engine timeout) or `failMode='open'` with local deterministic fallback (`403`) whenever a high-confidence OWASP/scanner signature was matched locally.
- **Supply-Chain Provenance**: Release artifacts ship with **SPDX SBOMs** (`anchore/sbom-action`), **Cosign keyless signatures**, and **GitHub Artifact Build Provenance Attestations**.
- **Non-Root Runtime**: All production Dockerfiles and Kubernetes manifests execute as non-root users (`aegis`) with `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, and `NetworkPolicy` isolation.
