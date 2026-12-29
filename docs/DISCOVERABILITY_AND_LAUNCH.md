# AegisOS v7.0 — Global Discoverability, Supply-Chain Release & Launch Playbook

This playbook contains the exact metadata, release commands, and high-signal distribution channels to make **AegisOS** globally discoverable across GitHub, Google Search, package registries, container hubs, Kubernetes catalogs, and developer communities.

---

## 1. GitHub Repository Metadata (About Box)

### Description (340 / 350 chars)
```text
Open-source $0 autonomous cyber-immune WAF & self-healing platform. In-process Go Edge (Adaptive Coraza CRS v4 PL1→PL3, 5.6µs Go 22-feat Pure ML, OpenAPI, BOLA, JA4 TLS, HTTP/3), 148KB TinyGo Envoy WASM, zero-code Auto-RASP (Node/Python/Java), OIDC/RBAC & hash-chained audit logs, stateful honeypot. 96.18% GoTestWAF (100% API·0% FP).
```

### Website URL (after enabling GitHub Pages)
```text
https://abhijeet5413.github.io/AegisOS/
```

### Exact 20 GitHub Topics (maximum allowed)
```text
waf web-application-firewall cybersecurity api-security owasp devsecops self-healing honeypot anomaly-detection machine-learning isolation-forest rate-limiting auto-scaling mape-k kubernetes helm docker fastapi express-middleware golang
```

### Social Preview Image
Upload `website/public/og-card.svg` (or a 1280×640 PNG export of it) under **Settings → General → Social preview** so links shared on GitHub, X/Twitter, Hacker News, Reddit, LinkedIn, and Discord render the crisp benchmark card.

---

## 2. Exact Release & Registry Publishing Commands (`v7.0.0`)

### A. Enable GitHub Pages (SEO Docs Site + $0 Browser Playground)
1. In GitHub repo **Settings → Pages → Build and deployment**, set **Source** to **GitHub Actions**.
2. Push `.github/workflows/docs.yml` (or trigger **Actions → Deploy Docs Site to GitHub Pages → Run workflow**).
3. Submit `https://abhijeet5413.github.io/AegisOS/sitemap.xml` to **Google Search Console** and **Bing Webmaster Tools** for immediate search indexing (includes `/playground/`).

### B. Tag & Trigger Automated Supply-Chain Release Pipeline (Signed GHCR + SBOM + Attestations + Helm + npm/PyPI/Maven)
Ensure optional repository secrets/vars (`ENABLE_NPM_PUBLISH`, `NPM_TOKEN`, `ENABLE_PYPI_PUBLISH`, `ENABLE_MAVEN_PUBLISH`) are configured under **Settings → Secrets and variables → Actions**, then push the annotated release tag:

```bash
git tag -a v7.0.0 -m "AegisOS v7.0.0 — In-Process Go L2 (Pure ML/OpenAPI/BOLA), Adaptive Coraza PL1->PL3, JA4/JA4H, Zero-Code Auto-RASP, 148 KB TinyGo Envoy WASM, OIDC/RBAC + Audit Chain & $0 Browser Playground"
git push origin v7.0.0
```

### C. Manual Registry Verification / Publish Commands (if running locally)

#### 1. npm (`aegis-sdk-node`)
```bash
cd sdk/node
npm test
npm pack --dry-run
npm publish --access public
```

#### 2. PyPI (`aegis-sdk-python` & `aegis-os-cli`)
```bash
# Python ASGI/WSGI SDK
cd sdk/python
python -m build
twine check dist/*
twine upload dist/*

# Root `aegis` CLI
cd ../..
python -m build
twine check dist/*
twine upload dist/*
```

#### 3. Go Module (`pkg.go.dev` automatic indexing)
Once tag `sdk/go/v5.0.0` (and `v5.0.0`) is pushed to GitHub, trigger immediate `pkg.go.dev` indexing:
```bash
git tag sdk/go/v5.0.0 && git push origin sdk/go/v5.0.0
curl -s "https://proxy.golang.org/github.com/!a!b!h!i!j!e!e!t5413/!aegis!o!s/sdk/go/@v/v5.0.0.info"
```

#### 4. Multi-Arch Docker Images (GHCR)
```bash
docker buildx build --platform linux/amd64,linux/arm64 -f engine/Dockerfile -t ghcr.io/abhijeet5413/aegis-engine:5.0.0 -t ghcr.io/abhijeet5413/aegis-engine:latest --push .
docker buildx build --platform linux/amd64,linux/arm64 -f gateway-go/Dockerfile -t ghcr.io/abhijeet5413/aegis-gateway-go:5.0.0 -t ghcr.io/abhijeet5413/aegis-gateway-go:latest --push .
docker buildx build --platform linux/amd64,linux/arm64 -f gateway/Dockerfile -t ghcr.io/abhijeet5413/aegis-gateway:5.0.0 -t ghcr.io/abhijeet5413/aegis-gateway:latest --push .
docker buildx build --platform linux/amd64,linux/arm64 -f honeypot/Dockerfile -t ghcr.io/abhijeet5413/aegis-honeypot:5.0.0 -t ghcr.io/abhijeet5413/aegis-honeypot:latest --push .
docker buildx build --platform linux/amd64,linux/arm64 -f dashboard/Dockerfile -t ghcr.io/abhijeet5413/aegis-dashboard:5.0.0 -t ghcr.io/abhijeet5413/aegis-dashboard:latest --push .
```

#### 5. Helm Chart (GHCR OCI + Artifact Hub)
```bash
helm lint deploy/helm/aegis-os
helm package deploy/helm/aegis-os --destination dist/charts
helm push dist/charts/aegis-os-5.0.0.tgz oci://ghcr.io/abhijeet5413/charts
```
Then register `oci://ghcr.io/abhijeet5413/charts/aegis-os` on **https://artifacthub.io** (using `deploy/helm/aegis-os/artifacthub-repo.yml` for verified publisher status).

---

## 3. High-Signal Developer Communities & Directories Launch Checklist

Submit concise, benchmark-backed announcements (leading with empirical v5.0 numbers: **90.09% Full-Protocol GoTestWAF across REST+SOAP+GraphQL+gRPC with 100% True Negative, Go Edge Gateway 3,249 req/s, Code-Sink RASP, Stateful Honeypot, <0.35 ms SDK overhead, 100% MIT**):

### Awesome Lists & Open-Source Catalogs (Pull Requests)
- [ ] `sbilly/awesome-security` (Web Application Firewall / Active Deception)
- [ ] `awesome-selfhosted/awesome-selfhosted` (Reverse Proxy / Security / Self-Healing)
- [ ] `wmariuss/awesome-devops` & `TaptuIT/awesome-devsecops`
- [ ] `sindresorhus/awesome-nodejs` (`aegis-sdk-node` under Security / Express middleware)
- [ ] `mjhea0/awesome-fastapi` (`aegis-sdk-python` under Security / Middleware)
- [ ] `avelino/awesome-go` (`sdk/go` & `gateway-go` under Security / HTTP Middleware)
- [ ] `ramitsurana/awesome-kubernetes` (Helm chart & self-healing security)
- [ ] **Artifact Hub** (`deploy/helm/aegis-os`)
- [ ] **CNCF Cloud Native Landscape** (Runtime / API Gateway & Security category PR)
- [ ] **OWASP Open-Source Security Tooling Community**

### Launch Posts & Technical Deep Dives
- [ ] **Show HN (Hacker News)**: *"Show HN: AegisOS v5 – Open-source autonomous WAF, Code-Sink RASP, stateful OpenAPI shadow honeypot & self-healing Go/Envoy gateway (90.09% full-protocol GoTestWAF, 0% FP)"* — include direct link to live benchmarks and honest dual-benchmark tradeoffs.
- [ ] **Reddit `r/selfhosted`**, **`r/netsec`**, **`r/devops`**, **`r/kubernetes`**, **`r/node`**, **`r/FastAPI`**, **`r/golang`**: Tailor each post to the audience (Go Edge Gateway Zero-Code Mode for `r/selfhosted`/`r/devops`; 3-line SDKs + Code-Sink RASP for language subs; honest GoTestWAF + unseen OWASP CRS v4 scorecards for `r/netsec`).
- [ ] **Dev.to / Hashnode / Medium Engineering Post**: *"Why We Stripped Every Regex Out of Our ML WAF Detector — and Benchmarked AegisOS v5 Against Both GoTestWAF and Unseen OWASP CRS v4"* — high-retention technical story linking directly to the repo and docs site.
