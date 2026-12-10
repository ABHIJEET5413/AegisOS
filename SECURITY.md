# Security Policy

## Supported Versions

| Version | Supported | Notes |
|---|---|---|
| `3.0.x` | Yes | Active Enterprise Release Candidate (full security & patch support) |
| `2.0.x` | Security fixes | Production baseline |
| `< 2.0` | No | Legacy prototypes — upgrade to `3.0.x` |

## Reporting a Vulnerability

Please **do not** open public GitHub issues for security vulnerabilities (such as WAF bypasses, ReDoS vectors, authentication flaws, cache-poisoning issues, or honeypot fingerprinting escapes).

Instead, report vulnerabilities privately via **GitHub Security Advisories** (`Security` -> `Advisories` -> `Report a vulnerability` on `https://github.com/ABHIJEET5413/AegisOS`).

Include:
1. Affected component (`engine`, `sdk/node`, `sdk/python`, `sdk/go`, `gateway`, `honeypot`, `dashboard`, or Kubernetes/Helm manifests).
2. Minimal reproduction payload or HTTP request trace.
3. Expected vs. observed behavior and security impact.

### Response SLA
- **Acknowledgment**: within 48 hours.
- **Triage & severity rating (CVSS v3.1)**: within 5 business days.
- **Fix & coordinated disclosure**: target 14 days for Critical/High findings, with full credit in `CHANGELOG.md` and the GitHub Security Advisory unless anonymity is requested.

## Security Architecture Highlights

- **Fail-Closed Control Plane**: Production Engine (`AEGIS_ENV=production`) refuses to boot without distinct scoped credentials (`AEGIS_SDK_API_KEY`, `AEGIS_ADMIN_API_KEY`, `AEGIS_HONEYPOT_API_KEY`, `AEGIS_GATEWAY_CONTROL_TOKEN`) compared in constant time.
- **Anti-IP-Spoofing**: All SDKs (Node, Python ASGI/WSGI, Go) default `trustProxy` to `false` and walk `X-Forwarded-For` right-to-left across explicit CIDR `trustedProxies` allowlists; the Gateway strips client-supplied `X-Aegis-Client-Ip` at the edge.
- **>64 KB Body-Padding Bypass Protection**: Inspectable text payloads are peeked up to `maxInspectBytes` (default 64 KB) even when `Content-Length > 64 KB`, while multi-MB uploads stream byte-for-byte intact.
- **ReDoS Immunity**: Every built-in and auto-extracted rule passes static & empirical timing checks (`is_redos_safe()`) before activation; Go's RE2 engine guarantees linear time by construction.
- **Zero Private Cache Leakage**: Requests with `Authorization` or `Cookie`, and responses with `Set-Cookie`, `Cache-Control: private`, `no-store`, `no-cache`, or `Vary: *` are never cached.
- **Kubernetes Isolation**: Default manifests & Helm charts enforce `runAsNonRoot`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, and `NetworkPolicy` isolation on Honeypot (`:5000`) and Gateway Control (`:8081`).
