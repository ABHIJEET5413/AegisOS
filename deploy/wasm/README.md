# AegisOS Native Proxy-WASM Edge Filter (`aegis_filter.wasm`)

Run AegisOS edge defense natively inside **Envoy**, **Istio (`WasmPlugin`)**, **Apache APISIX**, or **Traefik** with microsecond in-process overhead and zero application code edits.

## Capabilities
- **Trusted-Proxy Anti-IP-Spoofing**: Walks `X-Forwarded-For` right-to-left across `trusted_proxies` CIDRs and rewrites `X-Aegis-Client-Ip`.
- **IP Allow/Deny Lists & Method Hygiene**: Enforces CIDR `allowed_ips` / `denied_ips` and strict `allowed_methods`.
- **Bounded 128 KB Streaming Body Peek**: Inspects up to `max_inspect_bytes` (default `131072`) while streaming genuine binary uploads untouched.
- **Linear-Time Fast-Path OWASP Screening**: Multi-pass URL/null-byte/SQL-comment canonicalizer + RE2 SQLi, XSS, LFI, RCE, XXE, SSRF, Log4Shell, Prototype Pollution, SSTI, NoSQLi, and scanner User-Agent screening.
- **Async Engine Escalation + Deterministic `fail_mode`**: Optionally dispatches `POST /api/v1/inspect` via `DispatchHttpCall` with `fail_mode: "open"` (still blocking local high-confidence attacks on Engine timeout) or `fail_mode: "closed"` (`503`).

## Build & Verify
```bash
# 1. Run Proxy-WASM host emulator tests (proxytest)
cd deploy/wasm
go test -v ./...

# 2. Compile WASI .wasm binary (TinyGo or Go wasip1)
tinygo build -o aegis_filter.wasm -scheduler=none -target=wasi .
# Or via Docker:
docker build -f deploy/wasm/Dockerfile --output type=local,dest=deploy/wasm/dist .
```

## Deploy with Envoy or Istio
Mount `aegis_filter.wasm` into `/etc/envoy/aegis_filter.wasm` using [envoy-wasm.yaml](envoy-wasm.yaml), or attach via an Istio `WasmPlugin` pointing at `oci://ghcr.io/abhijeet5413/aegis-wasm:6.0.0`.
