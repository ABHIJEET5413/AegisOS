# AegisOS Security Architecture & Hardening Policy

## 1. Control-Plane Isolation & Scoped Credentials

AegisOS separates credentials by blast radius so compromise of one plane cannot escalate to another:

1. **`AEGIS_SDK_API_KEY`**: Authorizes data-plane telemetry, synchronous inspection, and SDK policy sync only. Cannot modify rules, release trapped attackers, or access War Room state.
2. **`AEGIS_HONEYPOT_API_KEY`**: Authorizes Shadow Honeypot forensic payload submission and OpenAPI spec sync only.
3. **`AEGIS_ADMIN_API_KEY` + Signed HS256 JWT**: Authorizes War Room Dashboard login (`POST /api/v1/auth/login`), rule governance (`approve`/`reject`/`create`/`delete`), service policy edits, and ML retraining.
4. **`AEGIS_GATEWAY_CONTROL_TOKEN`**: Protects Gateway `:8081` upstream management; bound to loopback (`127.0.0.1`) or internal container networks only — never expose `:8081` publicly.

All key checks use constant-time comparison (`hmac.compare_digest` in Python, `crypto.timingSafeEqual` in Node.js). Production startup (`AEGIS_ENV=production`) fails closed if required keys are missing.

---

## 2. Anti-IP-Spoofing Model

- Both SDKs default to `trustProxy = false` and use the TCP socket remote address.
- When deployed behind a reverse proxy or ingress controller, enable `trustProxy = true` and explicitly enumerate proxy CIDRs in `trustedProxies`.
- Both Gateway and SDKs evaluate `X-Forwarded-For` from **right-to-left**, ignoring client-injected leftmost entries and stripping untrusted `X-Aegis-Client-Ip` headers at the edge.

---

## 3. Safe HTTP Caching Guarantees

To eliminate cross-user private data leakage and cache poisoning:
- Requests containing `Authorization`, `Cookie`, or `Proxy-Authorization` are never cached by default.
- Request and response `Cache-Control` directives (`no-store`, `no-cache`, `private`, `max-age=0`) are strictly enforced.
- Responses containing `Set-Cookie` or `Vary: *` are never stored.
- Response `Vary` headers are incorporated into cache keys, and total memory is capped via byte-accurate LRU eviction.

---

## 4. ReDoS Prevention, Open Threat-Intel Feeds & Adaptive Immunity Governance

- Every manual and auto-extracted security rule passes a static + empirical ReDoS verifier (`engine/analyzer/redos.py`) rejecting nested quantifiers, backreferences, lookbehinds, and excessive wildcards, paired with O(n) literal substring pre-screening.
- Auto-extracted rules must pass 0% false positive validation against BOTH built-in benign edge cases (apostrophes, GraphQL, nested JSON, JWTs) AND the service's live rolling `NORMAL` traffic corpus.
- Production deployments default to `rule_governance: shadow` or `approval_required` so auto-rules are observed or human-approved before active blocking.
- **Open Threat-Intelligence Feeds (`AEGIS_THREAT_FEEDS`)**: Zero-paid-API IPv4/IPv6 CIDR & single-IP feed loader supporting FireHOL, Spamhaus DROP/EDROP, CrowdSec, or local `.netset`/`.txt` feeds with lock-free atomic snapshot refresh, fail-open error isolation, and Prometheus `aegis_threat_feed_blocks_total` counters.
- **Configurable Inspection Window & Enforcement Mode**: All SDKs (Node, Python ASGI/WSGI, Go) support configurable `maxInspectBytes` (`AEGIS_MAX_INSPECT_BYTES`) up to **128 KB (`131072`)** while streaming multi-MB payloads intact. Per-service `security.default_action` (`AEGIS_DEFAULT_RULE_ACTION`) supports both `honeypot` (Active Deception) and `block` (strict per-request `403 Forbidden`).

---

## 5. Non-Root Runtime & Network Exposure

- All production Dockerfiles and Kubernetes manifests execute as non-root users (`aegis`).
- Only Gateway `:8080` (if used) and War Room `:3001` (behind TLS/SSO in production) should face end users; Engine `:9000`, Honeypot `:5000`, Gateway Control `:8081`, Redis `:6379`, and Postgres `:5432` should remain on private networks.
