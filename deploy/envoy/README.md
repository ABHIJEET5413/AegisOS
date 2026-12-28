# AegisOS Envoy `ext_authz` Adapter

Run AegisOS directly inside an existing **Envoy Proxy**, **Istio**, or **Envoy Gateway** mesh using Envoy's standard HTTP External Authorization filter (`envoy.filters.http.ext_authz`) without adding an extra reverse proxy hop.

## How It Works

1. Envoy forwards request headers, original path (`x-envoy-original-path`), and a bounded **128 KB** body preview (`allow_partial_message: true` so multi-MB uploads stream cleanly) to AegisOS Engine at `/api/v1/ext_authz`.
2. AegisOS Engine authenticates `X-Aegis-SDK-Key` in constant time and runs the full v5.0 inspection pipeline (Threat-Intel feeds, OpenAPI Positive-Security Schema Validator, BOLA/IDOR Enumeration Guard, Native GraphQL/gRPC Parsers, 40+ ReDoS-safe OWASP Rules, O(n) SQLi/XSS Lexical Tokenizer, and Pure Unsupervised IsolationForest ML) within the `< 30 ms` p95 budget.
3. Engine returns:
   - `200 OK` (`X-Aegis-Decision: ALLOW`, `X-Aegis-Route: upstream`) → Envoy forwards to the upstream cluster.
   - `403 Forbidden` (`X-Aegis-Decision: BLOCKED|HONEYPOT`, `X-Aegis-Rule-Id`) → Envoy terminates the malicious request immediately.
   - `429 Too Many Requests` (`X-Aegis-Decision: RATE_LIMITED`, `Retry-After: 10`) → Envoy throttles the abusive actor.
4. `failure_mode_allow: true` ensures Envoy fails open cleanly if the Engine restarts or exceeds the `200ms` check timeout.

## Quick Start

1. Replace `REPLACE_WITH_AEGIS_SDK_API_KEY` in `deploy/envoy/envoy.yaml` with your `AEGIS_SDK_API_KEY` (or mount via Kubernetes Secret / Helm values with `envoyExtAuthz.enabled=true`).
2. Start Envoy connected to the AegisOS network:

```bash
docker run --rm --network aegis-net -p 8080:8080 \
  -v "$(pwd)/deploy/envoy/envoy.yaml:/etc/envoy/envoy.yaml:ro" \
  envoyproxy/envoy:v1.31-latest
```

3. Verify protection:

```bash
# Clean request -> 200 OK
curl -i http://localhost:8080/api/v1/items

# SQLi probe -> 403 Forbidden (X-Aegis-Decision: HONEYPOT / BLOCKED)
curl -i "http://localhost:8080/api/v1/items?q=' OR 1=1--"
```
