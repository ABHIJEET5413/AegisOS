#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PLAYGROUND_CLIENT_JS, PLAYGROUND_EXTRA_CSS, PLAYGROUND_HTML } from './playground.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST = path.join(__dirname, 'dist');
const PUBLIC = path.join(__dirname, 'public');
const REPO_ROOT = path.resolve(__dirname, '..');

const SITE_URL = (process.env.SITE_URL || 'https://abhijeet5413.github.io/AegisOS').replace(/\/$/, '');
const SITE_PATH = new URL(`${SITE_URL}/`).pathname.replace(/\/?$/, '/');
const REPO_URL = 'https://github.com/ABHIJEET5413/AegisOS';
const VERSION = '7.0.0';
const TODAY = new Date().toISOString().slice(0, 10);

const SAME_AS_URLS = [
  REPO_URL,
  'https://www.npmjs.com/package/aegis-sdk-node',
  'https://pypi.org/project/aegis-sdk-python/',
  'https://pypi.org/project/aegis-os-cli/',
  'https://pkg.go.dev/github.com/ABHIJEET5413/AegisOS/gateway-go',
  'https://pkg.go.dev/github.com/ABHIJEET5413/AegisOS/sdk/go',
  'https://artifacthub.io/packages/search?ts_query_web=aegis-os',
];

function escHtml(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function readOptional(relPath) {
  const full = path.join(REPO_ROOT, relPath);
  return fs.existsSync(full) ? fs.readFileSync(full, 'utf8') : '';
}

const STYLES = `
:root{--bg:#050814;--panel:#0b1326;--panel-2:#0f1933;--border:#1e293b;--text:#e2e8f0;--muted:#94a3b8;--cyan:#22d3ee;--emerald:#34d399;--violet:#a78bfa;--amber:#fbbf24;--rose:#fb7185}
*{box-sizing:border-box}
html,body{margin:0;padding:0;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,Segoe UI,Roboto,Inter,sans-serif;line-height:1.65;-webkit-font-smoothing:antialiased}
a{color:var(--cyan);text-decoration:none}a:hover{text-decoration:underline}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.container{max-width:1160px;margin:0 auto;padding:0 24px}
nav.top{position:sticky;top:0;z-index:50;backdrop-filter:blur(12px);background:rgba(5,8,20,.88);border-bottom:1px solid var(--border)}
nav .inner{display:flex;align-items:center;justify-content:space-between;gap:20px;height:66px}
.brand{display:flex;align-items:center;gap:10px;font-weight:800;font-size:1.15rem;color:#fff;letter-spacing:-.02em}
.brand span{background:linear-gradient(90deg,var(--cyan),var(--emerald));-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.nav-links{display:flex;flex-wrap:wrap;gap:18px;align-items:center;font-size:.92rem}
.nav-links a{color:#cbd5e1;font-weight:500}.nav-links a.active,.nav-links a:hover{color:var(--cyan);text-decoration:none}
.btn{display:inline-flex;align-items:center;gap:8px;padding:10px 18px;border-radius:10px;font-weight:600;font-size:.92rem;border:1px solid var(--border);background:var(--panel-2);color:#fff;cursor:pointer;transition:.15s}
.btn:hover{border-color:var(--cyan);text-decoration:none}
.btn-primary{background:linear-gradient(90deg,#0891b2,#059669);border-color:transparent}
.btn-primary:hover{filter:brightness(1.08)}
.hero{padding:68px 0 44px;background:radial-gradient(ellipse at 70% 0%,rgba(34,211,238,.14),transparent 58%)}
.pill{display:inline-flex;align-items:center;gap:8px;padding:5px 14px;border-radius:999px;background:#0e243d;border:1px solid rgba(34,211,238,.35);color:#67e8f9;font-size:.78rem;font-weight:700;letter-spacing:.04em}
.hero h1{font-size:clamp(2.2rem,5vw,3.55rem);line-height:1.1;margin:18px 0 16px;letter-spacing:-.03em;color:#fff}
.hero h1 .grad{background:linear-gradient(90deg,var(--cyan),var(--emerald));-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.hero p.lead{font-size:1.14rem;color:#cbd5e1;max-width:780px;margin:0 0 26px}
.cta-row{display:flex;flex-wrap:wrap;gap:12px;margin-bottom:36px}
.stat-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:14px;margin:28px 0}
.stat-card{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:18px 20px}
.stat-label{font-size:.74rem;text-transform:uppercase;letter-spacing:.07em;color:var(--muted);font-weight:700}
.stat-val{font-size:1.85rem;font-weight:800;margin:6px 0 2px;color:#fff}
.stat-sub{font-size:.82rem;color:#94a3b8}
section.block{padding:46px 0;border-top:1px solid rgba(30,41,59,.7)}
h2{font-size:1.75rem;letter-spacing:-.02em;color:#fff;margin:0 0 12px}
h3{font-size:1.15rem;color:#f8fafc;margin:0 0 8px}
.grid-2{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:18px}
.grid-4{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:16px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:22px}
.card p{margin:6px 0 0;color:#cbd5e1;font-size:.94rem}
.tabs{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:14px}
.tab-btn{padding:8px 14px;border-radius:8px;border:1px solid var(--border);background:var(--panel);color:#cbd5e1;font-weight:600;font-size:.86rem;cursor:pointer}
.tab-btn.active{background:#0e2c44;border-color:var(--cyan);color:#67e8f9}
.tab-pane{display:none}.tab-pane.active{display:block}
.code-wrap{position:relative;background:#030712;border:1px solid var(--border);border-radius:12px;overflow:hidden}
.code-head{display:flex;justify-content:space-between;align-items:center;padding:8px 14px;background:#0b1224;border-bottom:1px solid var(--border);font-size:.78rem;color:var(--muted)}
.copy-btn{background:#1e293b;color:#e2e8f0;border:none;border-radius:6px;padding:4px 10px;font-size:.76rem;cursor:pointer}
.copy-btn:hover{background:#334155}
pre{margin:0;padding:16px 18px;overflow-x:auto;font-size:.86rem;line-height:1.55;color:#e2e8f0}
table{width:100%;border-collapse:collapse;margin:16px 0;font-size:.9rem;background:var(--panel);border:1px solid var(--border);border-radius:12px;overflow:hidden}
th,td{padding:11px 14px;border-bottom:1px solid var(--border);text-align:left;vertical-align:top}
th{background:#0f1b33;color:#cbd5e1;font-size:.78rem;text-transform:uppercase;letter-spacing:.05em}
tr:last-child td{border-bottom:none}
.ok{color:var(--emerald);font-weight:700}.warn{color:var(--amber);font-weight:700}.no{color:#64748b}
.callout{background:#0a1d31;border-left:4px solid var(--cyan);padding:14px 18px;border-radius:0 10px 10px 0;margin:18px 0;color:#cbd5e1;font-size:.94rem}
footer{padding:36px 0;border-top:1px solid var(--border);color:var(--muted);font-size:.86rem;margin-top:40px}
footer .f-inner{display:flex;flex-wrap:wrap;justify-content:space-between;gap:14px;align-items:center}
@media(max-width:700px){nav .inner{height:auto;padding:12px 0;flex-direction:column;align-items:flex-start}}
` + PLAYGROUND_EXTRA_CSS;

const CLIENT_JS = `
document.querySelectorAll('[data-tab-group]').forEach((group)=>{
  const btns=group.querySelectorAll('.tab-btn');
  const panes=group.querySelectorAll('.tab-pane');
  btns.forEach((b)=>b.addEventListener('click',()=>{
    const id=b.getAttribute('data-tab');
    btns.forEach((x)=>x.classList.toggle('active',x===b));
    panes.forEach((p)=>p.classList.toggle('active',p.getAttribute('data-pane')===id));
  }));
});
document.querySelectorAll('.copy-btn').forEach((btn)=>{
  btn.addEventListener('click',()=>{
    const pre=btn.closest('.code-wrap')?.querySelector('pre');
    if(!pre)return;
    navigator.clipboard?.writeText(pre.textContent||'');
    const prev=btn.textContent;
    btn.textContent='Copied!';
    setTimeout(()=>{btn.textContent=prev;},1500);
  });
});
`;

function codeBlock(label, code) {
  return `<div class="code-wrap"><div class="code-head"><span>${escHtml(label)}</span><button class="copy-btn" type="button">Copy</button></div><pre><code>${escHtml(code.trim())}</code></pre></div>`;
}

function renderLayout({ route, title, description, keywords, breadcrumbLabel = '', body, extraJsonLd = null, extraJs = '' }) {
  const canonical = `${SITE_URL}${route === '/' ? '/' : route}`;
  const ogImage = `${SITE_URL}/og-card.png`;
  const basePrefix = route === '/' ? './' : '../';

  const softwareNode = {
    '@type': 'SoftwareApplication',
    '@id': `${SITE_URL}/#software`,
    name: 'AegisOS',
    alternateName: 'AegisOS Autonomous Cyber-Immune & Self-Healing Platform',
    applicationCategory: 'SecurityApplication',
    applicationSubCategory: 'Web Application Firewall, API Security, Self-Healing Gateway',
    operatingSystem: 'Linux, macOS, Windows, Docker, Kubernetes',
    softwareVersion: VERSION,
    license: 'https://opensource.org/licenses/MIT',
    isAccessibleForFree: true,
    url: `${SITE_URL}/`,
    downloadUrl: REPO_URL,
    codeRepository: REPO_URL,
    image: ogImage,
    programmingLanguage: ['Python', 'JavaScript', 'TypeScript', 'Go', 'Java'],
    description:
      'Open-source autonomous cyber-immune WAF (in-process Coraza v3 + OWASP CRS v4 with Adaptive PL1->PL2/PL3 escalation, Go in-process 22-feature Pure ML + OpenAPI + BOLA, JA4/JA4H TLS fingerprinting), zero-code auto-RASP agents, TinyGo Proxy-WASM, OIDC/RBAC & hash-chained audit logs, and self-healing API gateway.',
    sameAs: SAME_AS_URLS,
    offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
  };

  // Per Google Search Central guidelines, place WebSite structured data on the homepage only
  // so Google unambiguously assigns "AegisOS" as the Site Name.
  const structuredData =
    extraJsonLd ||
    (route === '/'
      ? {
          '@context': 'https://schema.org',
          '@graph': [
            {
              '@type': 'WebSite',
              '@id': `${SITE_URL}/#website`,
              name: 'AegisOS',
              alternateName: ['AegisOS WAF', 'AegisOS Autonomous WAF'],
              url: `${SITE_URL}/`,
              inLanguage: 'en',
              publisher: { '@id': `${SITE_URL}/#software` },
            },
            softwareNode,
          ],
        }
      : {
          '@context': 'https://schema.org',
          '@graph': [
            {
              '@type': 'WebPage',
              '@id': `${canonical}#webpage`,
              url: canonical,
              name: title,
              description,
              inLanguage: 'en',
              isPartOf: { '@id': `${SITE_URL}/#website` },
            },
            {
              '@type': 'BreadcrumbList',
              itemListElement: [
                {
                  '@type': 'ListItem',
                  position: 1,
                  name: 'AegisOS',
                  item: `${SITE_URL}/`,
                },
                {
                  '@type': 'ListItem',
                  position: 2,
                  name: breadcrumbLabel || title,
                  item: canonical,
                },
              ],
            },
          ],
        });

  const navItems = [
    ['/', 'Home'],
    ['/playground/', 'Playground'],
    ['/architecture/', 'Architecture'],
    ['/benchmarks/', 'Benchmarks'],
    ['/compare/', 'Compare'],
    ['/deployment/', 'Deployment'],
    ['/security/', 'Security'],
  ];

  const navHtml = navItems
    .map(([href, label]) => {
      const rel = href === '/' ? basePrefix : `${basePrefix}${href.slice(1)}`;
      const cls = route === href ? 'active' : '';
      return `<a href="${rel}" class="${cls}">${label}</a>`;
    })
    .join('');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escHtml(title)}</title>
  <meta name="description" content="${escHtml(description)}" />
  <meta name="keywords" content="${escHtml(keywords)}" />
  <meta name="robots" content="index, follow" />
  <meta name="theme-color" content="#050814" />
  <meta name="application-name" content="AegisOS" />
  <meta name="apple-mobile-web-app-title" content="AegisOS" />
  <link rel="canonical" href="${escHtml(canonical)}" />
  <link rel="icon" type="image/png" sizes="48x48" href="${SITE_PATH}favicon-48x48.png" />
  <link rel="icon" type="image/png" sizes="96x96" href="${SITE_PATH}favicon-96x96.png" />
  <link rel="icon" type="image/png" sizes="192x192" href="${SITE_PATH}icon-192.png" />
  <link rel="icon" href="${SITE_PATH}favicon.ico" sizes="48x48" />
  <link rel="icon" type="image/svg+xml" href="${SITE_PATH}favicon.svg" />
  <link rel="apple-touch-icon" sizes="180x180" href="${SITE_PATH}apple-touch-icon.png" />
  <link rel="manifest" href="${SITE_PATH}site.webmanifest" />
  <meta property="og:type" content="website" />
  <meta property="og:site_name" content="AegisOS" />
  <meta property="og:title" content="${escHtml(title)}" />
  <meta property="og:description" content="${escHtml(description)}" />
  <meta property="og:url" content="${escHtml(canonical)}" />
  <meta property="og:image" content="${escHtml(ogImage)}" />
  <meta property="og:image:type" content="image/png" />
  <meta property="og:image:width" content="1200" />
  <meta property="og:image:height" content="630" />
  <meta property="og:image:alt" content="AegisOS v7.0 — Open-Source Autonomous WAF, In-Process Go ML, Auto-RASP &amp; Self-Healing Platform" />
  <meta name="twitter:card" content="summary_large_image" />
  <meta name="twitter:title" content="${escHtml(title)}" />
  <meta name="twitter:description" content="${escHtml(description)}" />
  <meta name="twitter:image" content="${escHtml(ogImage)}" />
  <script type="application/ld+json">${JSON.stringify(structuredData)}</script>
  <style>${STYLES}</style>
</head>
<body>
  <nav class="top" aria-label="Primary Navigation">
    <div class="container inner">
      <a class="brand" href="${basePrefix}">
        <img src="${basePrefix}favicon.svg" alt="AegisOS Shield" width="28" height="28" />
        Aegis<span>OS</span>
      </a>
      <div class="nav-links">
        ${navHtml}
        <a class="btn" href="${REPO_URL}" target="_blank" rel="noopener">GitHub ★</a>
      </div>
    </div>
  </nav>
  <main>${body}</main>
  <footer>
    <div class="container f-inner">
      <div><strong>AegisOS v${VERSION}</strong> · Open-Source MIT Licensed Autonomous Cyber-Immune &amp; Self-Healing Platform</div>
      <div>
        <a href="${REPO_URL}">GitHub Repository</a> ·
        <a href="${REPO_URL}/blob/main/LICENSE">MIT License</a> ·
        <a href="${REPO_URL}/blob/main/SECURITY.md">Security Policy</a> ·
        <a href="${REPO_URL}/blob/main/CHANGELOG.md">Changelog</a>
      </div>
    </div>
  </footer>
  <script>${CLIENT_JS}${extraJs ? '\n' + extraJs : ''}</script>
</body>
</html>`;
}

// Parse optional GoTestWAF & unseen OWASP CRS scorecards for the /benchmarks/ page
const gtwRaw = readOptional('benchmarks/gotestwaf_scorecard.md');
const gtwPreMatch = gtwRaw.match(/```text\r?\n([\s\S]*?)```/);
const gtwPreBlock = gtwPreMatch ? gtwPreMatch[1].trim() : 'Run `python benchmarks/run_gotestwaf.py` to generate a live GoTestWAF scorecard.';
const unseenRaw = readOptional('benchmarks/unseen_scorecard.md').trim();

const PAGES = [
  {
    route: '/',
    title: 'AegisOS — Open-Source Autonomous WAF & Edge Gateway',
    description:
      'AegisOS is an open-source autonomous WAF & zero-code edge gateway with Coraza CRS v4, 5.6µs Go ML, Auto-RASP, shadow honeypot & Kubernetes self-healing.',
    keywords:
      'AegisOS WAF, open-source autonomous WAF, zero-code edge gateway, self-healing API gateway, Coraza CRS v4, Node.js Express WAF middleware, FastAPI security middleware, Go HTTP WAF, TinyGo Proxy-WASM, OpenAPI shadow honeypot, Auto-RASP, Kubernetes self-healing security',
    body: `
<section class="hero">
  <div class="container">
    <span class="pill">OPEN SOURCE · MIT · v${VERSION} · ZERO PAID APIS</span>
    <h1>AegisOS — Open-Source <span class="grad">Autonomous WAF</span> &amp; Zero-Code Edge Gateway</h1>
    <p class="lead">
      Drop the <strong>AegisOS WAF</strong> in front of <strong>any</strong> backend in 60 seconds with our
      <strong>Zero-Code Edge Gateway</strong> (Go + Adaptive Coraza CRS v4 + 5.6µs Go ML/OpenAPI/BOLA + JA4 TLS),
      a <strong>147.9 KB TinyGo Proxy-WASM</strong> filter for Envoy, or zero-code Auto-RASP &amp; 3-line SDKs for
      <strong>Node.js, Python, Go &amp; Java 17/Spring Boot</strong> — with stateful Shadow Honeypot deception and Kubernetes self-healing.
    </p>
    <div class="cta-row">
      <a class="btn btn-primary" href="./playground/">Try Interactive Playground ($0 In-Browser)</a>
      <a class="btn" href="#quickstart">60-Second Quickstart</a>
      <a class="btn" href="./benchmarks/">Live GoTestWAF Benchmarks</a>
      <a class="btn" href="./compare/">Compare WAFs</a>
      <a class="btn" href="${REPO_URL}" target="_blank" rel="noopener">View on GitHub</a>
    </div>
    <div class="stat-grid">
      <div class="stat-card"><div class="stat-label">GoTestWAF Full-Protocol</div><div class="stat-val" style="color:var(--emerald)">96.18%</div><div class="stat-sub">100% API (GraphQL/gRPC/REST/SOAP/non-crud) · 100% TN (0/141 FP)</div></div>
      <div class="stat-card"><div class="stat-label">In-Process Go L1+L2</div><div class="stat-val" style="color:var(--cyan)">5.6 µs ML</div><div class="stat-sub">2,428 req/s full stack · Adaptive PL1→3 (60.1% unseen CRS) · 0 alloc tree walk</div></div>
      <div class="stat-card"><div class="stat-label">TinyGo Proxy-WASM</div><div class="stat-val" style="color:var(--violet)">147.9 KB</div><div class="stat-sub">Zero-regex WASI filter verified live in Envoy V8 · Zero-Code Auto-RASP</div></div>
      <div class="stat-card"><div class="stat-label">Enterprise Control Plane</div><div class="stat-val" style="color:var(--amber)">OIDC + RBAC</div><div class="stat-sub">4-role multi-tenant RBAC · SHA-256 hash-chained audit logs · $0 self-hosted</div></div>
    </div>
  </div>
</section>

<section id="quickstart" class="block">
  <div class="container">
    <h2>60-Second Zero-Code Edge Gateway &amp; SDK Quickstart</h2>
    <p style="color:var(--muted);margin-bottom:20px">Protect any app with our zero-code edge gateway or attach a native 3-line middleware SDK.</p>
    <div data-tab-group>
      <div class="tabs" role="tablist">
        <button class="tab-btn active" data-tab="zerocode" type="button">Zero-Code Gateway</button>
        <button class="tab-btn" data-tab="node" type="button">Node.js / Express</button>
        <button class="tab-btn" data-tab="python" type="button">Python (FastAPI / Flask)</button>
        <button class="tab-btn" data-tab="go" type="button">Go net/http</button>
        <button class="tab-btn" data-tab="compose" type="button">Docker Compose</button>
        <button class="tab-btn" data-tab="helm" type="button">Kubernetes Helm</button>
      </div>
      <div class="tab-pane active" data-pane="zerocode">
        ${codeBlock('Protect ANY backend (Java, Rust, PHP, Ruby, .NET) with ZERO code edits', `
# Start Engine + Shadow Honeypot + War Room + Gateway in Zero-Code Edge Mode
GATEWAY_INLINE_PROTECT=true \\
INITIAL_UPSTREAMS=http://your-app:8000 \\
AEGIS_ENGINE_URL=http://engine:9000 \\
AEGIS_SDK_API_KEY="$AEGIS_SDK_API_KEY" \\
AEGIS_GATEWAY_CONTROL_TOKEN="$AEGIS_GATEWAY_CONTROL_TOKEN" \\
node gateway/server.js

# Every request hitting :8080 gets 128 KB streaming inspection, hot-pushed rules,
# safe HTTP caching, sliding-window rate limits, and silent Shadow Honeypot deception!
`)}
      </div>
      <div class="tab-pane" data-pane="node">
        ${codeBlock('npm install aegis-sdk-node (CJS + ESM + TypeScript)', `
const express = require('express');
const { aegisAutopilot } = require('aegis-sdk-node');

const app = express();
app.use(aegisAutopilot({
  engineUrl: process.env.AEGIS_ENGINE_URL || 'http://engine:9000',
  apiKey: process.env.AEGIS_SDK_API_KEY,
  serviceName: 'billing-api',
}));
`)}
      </div>
      <div class="tab-pane" data-pane="python">
        ${codeBlock('pip install aegis-sdk-python (Pure ASGI + PEP 3333 WSGI)', `
import os
from fastapi import FastAPI
from aegis_sdk import AegisMiddleware

app = FastAPI()
app.add_middleware(
    AegisMiddleware,
    engine_url=os.getenv("AEGIS_ENGINE_URL", "http://engine:9000"),
    api_key=os.getenv("AEGIS_SDK_API_KEY", ""),
    service_name="orders-api",
)
# Flask / Django? Use AegisWSGIMiddleware(app.wsgi_app, ...)
`)}
      </div>
      <div class="tab-pane" data-pane="go">
        ${codeBlock('go get github.com/ABHIJEET5413/AegisOS/sdk/go (Zero External Deps)', `
mw, err := aegis.New(aegis.Config{
    EngineURL:   os.Getenv("AEGIS_ENGINE_URL"),
    APIKey:      os.Getenv("AEGIS_SDK_API_KEY"),
    ServiceName: "payments-go",
})
if err != nil { panic(err) }
defer mw.Close()

http.ListenAndServe(":8080", mw.Handler(mux))
`)}
      </div>
      <div class="tab-pane" data-pane="compose">
        ${codeBlock('One-command production stack (SQLite WAL or --profile ha with Redis + Postgres)', `
pip install -e .
aegis init --service billing-api --driver docker --port 8000
aegis doctor --config aegis.yaml --env-file .env

# Core stack (Engine :9000, Shadow Honeypot, Gateway :8080, War Room :3001)
docker compose up -d --build

# High-Availability stack (adds Redis 7 + Pooled PostgreSQL 16)
docker compose --profile ha up -d --build
`)}
      </div>
      <div class="tab-pane" data-pane="helm">
        ${codeBlock('Kubernetes Helm Chart (PVCs, readOnlyRootFilesystem, PDB, NetworkPolicy, HPA)', `
helm upgrade --install aegis deploy/helm/aegis-os \\
  --namespace aegis-system --create-namespace \\
  --set credentials.existingSecret=aegis-credentials \\
  --set storage.databaseUrl="postgresql://aegis:PASS@postgres:5432/aegis" \\
  --set redis.url="redis://redis:6379/0" \\
  --set engine.hpa.enabled=true \\
  --set serviceMonitor.enabled=true
`)}
      </div>
    </div>
  </div>
</section>

<section class="block">
  <div class="container">
    <h2>Four Autonomous MAPE-K Pillars of AegisOS WAF</h2>
    <div class="grid-4">
      <div class="card"><h3>1. Active Cyber-Immune Defense</h3><p>In-process Adaptive Coraza CRS v4 (PL1→PL2/PL3), JA4/JA4H TLS fingerprinting, 5.6µs Go 22-feature pure ML, OpenAPI 3.x &amp; BOLA guards, O(n) SQLi/XSS tokenizer, and a Stateful Shadow Honeypot that hot-pushes ReDoS-safe rules.</p></div>
      <div class="card"><h3>2. Autonomous Auto-Scaling</h3><p>Detects sustained CPU or RPS spikes per service, enables emergency response caching across SDKs/Gateway, scales Docker/Kubernetes/Webhook replicas with anti-thrashing cooldowns, and scales back down cleanly.</p></div>
      <div class="card"><h3>3. Autonomous Self-Healing</h3><p>Monitors active replica health probes, eBPF Falco/Tetragon alerts, and Auto-RASP anomalies, captures failing container/Pod logs, evicts and replaces unhealthy replicas, and tracks real Mean Time To Recovery (MTTR).</p></div>
      <div class="card"><h3>4. Performance &amp; DB Health</h3><p>Tracks normalized-route p95/p99 latency, applies safe Cache-Control/Vary HTTP caching without leaking private responses, rate-limits abusive scrapers, and surfaces slow Postgres/MySQL/SQLite queries alongside Learned SQL AST RASP.</p></div>
    </div>
  </div>
</section>
`,
  },
  {
    route: '/playground/',
    breadcrumbLabel: 'Playground',
    title: 'AegisOS Playground — Free In-Browser WAF Tester',
    description:
      'Test AegisOS WAF live in your browser for free: multi-pass canonicalizer, SQL AST RASP, GraphQL complexity guard & OpenAPI 3.x validator.',
    keywords:
      'interactive WAF playground, SQL AST RASP demo, GraphQL security tester, OpenAPI schema validator playground, OWASP canonicalizer demo',
    body: PLAYGROUND_HTML,
    extraJs: PLAYGROUND_CLIENT_JS,
  },
  {
    route: '/architecture/',
    breadcrumbLabel: 'Architecture',
    title: 'Architecture & MAPE-K Control Loop | AegisOS',
    description:
      'Explore the AegisOS v7.0 MAPE-K architecture: Go Edge Gateway, adaptive Coraza CRS v4, pure 22-feature ML, JA4 TLS, TinyGo WASM & stateful honeypot.',
    keywords:
      'MAPE-K architecture, self-healing API architecture, OpenAPI shadow honeypot, IsolationForest anomaly detection, ReDoS safe WAF, multi-service gateway',
    body: `
<section class="hero" style="padding:46px 0 28px">
  <div class="container">
    <span class="pill">ARCHITECTURE DEEP DIVE</span>
    <h1>Closed-Loop <span class="grad">MAPE-K</span> Cyber-Immune Architecture</h1>
    <p class="lead">AegisOS decouples the sub-millisecond data plane (Zero-Code Gateway or 3-line SDK) from an isolated, horizontally scalable Autonomous Control Plane.</p>
  </div>
</section>
<section class="block">
  <div class="container">
    <h2>End-to-End Request &amp; Control Flow</h2>
    ${codeBlock('MAPE-K Data Plane & Control Plane Topology', `
Clients ──▶ Multi-Service Streaming Gateway (:8080) [Optional Zero-Code Edge Mode]
                 │  Host/Path Routing · Anti-IP-Spoofing · 128 KB Streaming Peek
                 ▼
         Protected Services (Node / Python ASGI+WSGI / Go / Any HTTP Backend)
            │   ├── Clean Traffic (<0.4 ms) ──▶ App Handler + Safe HTTP Cache + DB Health Hooks
            │   └── Trapped Attacker ─────────▶ Dynamic OpenAPI Shadow Honeypot (:5000)
            │                                        │  Watermarked Canaries + Exfiltration Forensics
            ▼ (AEGIS_SDK_API_KEY)                    ▼ (AEGIS_HONEYPOT_API_KEY)
         AegisOS Autonomous Engine (:9000)
            ├── Monitor   : Route-normalized cardinality-safe collector + DB telemetry
            ├── Analyze   : PreparedRequest Canonicalizer + 36 OWASP Rules + O(n) Tokenizer
            │               + 22-Feature Pure Unsupervised IsolationForest + Open Threat Feeds
            ├── Plan      : 4-Pillar Decision Router + Rule Governance (shadow / approval / auto)
            ├── Execute   : WS /ws/sdk Hot-Push + Docker / Kubernetes / Webhook / Passive Drivers
            └── Knowledge : SQLite WAL or Pooled PostgreSQL + Optional Redis HA & Pub/Sub
`)}
    <div class="grid-2" style="margin-top:24px">
      <div class="card">
        <h3>Single-Pass PreparedRequest &amp; Compiled ML</h3>
        <p>Every request inspected on <code>/api/v1/inspect</code> is canonicalized and route-normalized once. Layer 1 (36 linear-time OWASP rules + O(n) lexical SQLi/XSS tokenizer) and Layer 2 (22-feature pure unsupervised IsolationForest executed via bit-exact compiled tree traversal) share that exact representation — eliminating GIL stalls and keeping p95 strictly under 60 ms.</p>
      </div>
      <div class="card">
        <h3>Dynamic OpenAPI Shadow Honeypot</h3>
        <p>Upload any OpenAPI 3.x spec (or let AegisOS passively learn normal response shapes) so attackers trapped by Layer 1 or Layer 2 receive schema-valid, watermarked decoy responses containing canary JWTs and credentials while your real database stays untouched.</p>
      </div>
      <div class="card">
        <h3>Adaptive Immunity with Zero-FP Governance</h3>
        <p>Payloads captured in the Shadow Honeypot are automatically distilled into ReDoS-verified linear-time candidate rules, validated for 0% false positives against both built-in edge cases and the service's live rolling benign traffic buffer, and deployed via <code>shadow</code>, <code>approval_required</code>, or <code>auto_deploy</code> workflows.</p>
      </div>
      <div class="card">
        <h3>Pluggable Multi-Service Orchestration</h3>
        <p>Run <code>DockerDriver</code>, <code>KubernetesDriver</code> (Deployments/Pods/OOMKills), HMAC-signed <code>WebhookDriver</code> (ECS/Nomad/VMs), or <code>PassiveDriver</code> independently per service, backed by SQLite WAL (zero-ops) or <code>psycopg_pool</code> PostgreSQL + Redis 7 HA.</p>
      </div>
    </div>
  </div>
</section>
`,
  },
  {
    route: '/benchmarks/',
    breadcrumbLabel: 'Benchmarks',
    title: 'WAF Benchmarks & GoTestWAF 96.18% | AegisOS',
    description:
      'Verified AegisOS v7.0 benchmarks: 96.18% GoTestWAF (100% API, 0% FP), 60.1% unseen OWASP CRS v4 recall, 2,428 req/s Go edge & 5.6µs in-process ML.',
    keywords:
      'GoTestWAF benchmark, OWASP CRS benchmark, Coraza WAF benchmark, Go reverse proxy WAF benchmark, open source WAF accuracy, IsolationForest false positive rate, JA4 TLS fingerprinting',
    body: `
<section class="hero" style="padding:46px 0 28px">
  <div class="container">
    <span class="pill">SCIENTIFICALLY HONEST BENCHMARKS · v7.0</span>
    <h1>Empirical Performance &amp; <span class="grad">Dual External Benchmarks</span></h1>
    <p class="lead">Every layer is measured in isolation with zero inflated ML claims, validated on two independent external benchmarks: full-protocol <code>wallarm/gotestwaf</code> (REST + SOAP + XMLRPC + GraphQL + gRPC + non-crud) and the fixed dual-mode unseen 4,642-test <strong>OWASP Core Rule Set v4</strong> regression suite.</p>
  </div>
</section>
<section class="block">
  <div class="container">
    <h2>1. External <code>wallarm/gotestwaf</code> v0.5.8 Full-Protocol Scorecard (Unmodified)</h2>
    <div class="callout">
      Executed live against <strong>AegisOS v7.0</strong> (Go Edge Gateway <code>gateway-go</code> with embedded <strong>Coraza WAF v3 + Official OWASP CRS v4 (PL1)</strong>, In-Process Go Layer-2, JA4/JA4H fingerprinting, RFC method hygiene, HTTP/2 <code>h2c</code>, and 128 KB head / 16 KB tail peek → Authenticated Engine v7.0 → Multi-Protocol REST + GraphQL + gRPC target) across all 822 probes: <strong>96.18% overall</strong>, <strong>100.00% API Security (20/20)</strong>, <strong>84.72% App TP (580/681)</strong>, and <strong>100.00% True Negative (0/141 FP)</strong> in 4.17s with 0 failed sockets.
    </div>
    <div class="code-wrap"><div class="code-head"><span>benchmarks/gotestwaf_scorecard.md (unmodified)</span><button class="copy-btn" type="button">Copy</button></div><pre><code>${escHtml(gtwPreBlock)}</code></pre></div>

    <h2 style="margin-top:38px">2. Second Unseen External Corpus: Official OWASP CRS v4 (4,642 Tests — 3-Mode Evaluation)</h2>
    <div class="callout">
      Evaluated completely unmodified against <code>coreruleset/coreruleset</code> (CRS 930–944) — never used during rule development: <strong>Full Edge v7.0 — Adaptive PL1→PL2/PL3 (gateway-go + In-Process L2)</strong> achieves <strong>95.83% Precision</strong>, <strong>60.08% Recall (2,297/3,823)</strong>, <strong>73.86% F1</strong> (75.58% PHP, 74.90% Node/Generic, 69.46% Java at 100% TNR, 51.28% RCE, 48.76% SQLi) vs. <strong>Static PL1 Default</strong> at <strong>46.66% Recall (62.52% F1)</strong> and <strong>Engine Layer-1 Standalone (no Coraza)</strong> at <strong>17.19% Recall (29.00% F1)</strong> — a <strong>3.49× unseen recall jump</strong> with zero benign TNR penalty vs PL1!
    </div>
    ${unseenRaw ? `<div class="code-wrap"><div class="code-head"><span>benchmarks/unseen_scorecard.md (unmodified)</span><button class="copy-btn" type="button">Copy</button></div><pre><code>${escHtml(unseenRaw)}</code></pre></div>` : ''}

    <h2 style="margin-top:38px">3. Go Edge v7.0 Full Stack vs Fast-Path vs Node Gateway &amp; Engine Throughput</h2>
    <table>
      <thead><tr><th>Benchmark</th><th>Measured v7.0 Result</th><th>Architecture</th></tr></thead>
      <tbody>
        <tr><td><strong>Go Edge v7.0 Full Stack (<code>gateway-go</code>)</strong> (2,000 reqs, c=32)</td><td class="ok">2,428.4 req/s · p50 12.22 ms · 1.61× Node</td><td>Adaptive Coraza PL1→3 + Go 22-Feat Pure ML + Go OpenAPI + Go BOLA + JA4 + H2/H3</td></tr>
        <tr><td><strong>Go Edge Fast-Path (CRS OFF)</strong> (2,000 reqs, c=32)</td><td class="ok">2,792.2 req/s · p50 11.28 ms · 1.86× Node</td><td>Zero-Code Edge fast-path (<code>-bench</code>: 0.067 ms/op, 15,201 B/op)</td></tr>
        <tr><td><strong>In-Process Go 22-Feature Pure ML</strong> (<code>gateway-go/internal/ml</code>)</td><td class="ok">0.0056 ms/req · tree walk 0.00225 ms (0 allocs)</td><td>100% pure IsolationForest · Python numerical parity <code>max_diff = 4.44e-16</code></td></tr>
        <tr><td><strong>TinyGo Proxy-WASM Filter</strong> (<code>deploy/wasm</code>)</td><td class="ok">147.9 KB (151,450 B) · Envoy V8 E2E PASS</td><td>Zero-regex O(n) WASI filter verified live in <code>envoyproxy/envoy:v1.31-latest</code></td></tr>
        <tr><td><strong>SDK Fast-Path Overhead</strong> (Node, Python ASGI, Go)</td><td class="ok">Node +0.078 ms · Python +0.046 ms · Go 0.238 ms/op</td><td>O(n) clean path short-circuit, dual-window peek, 1.5 MB SHA-256</td></tr>
        <tr><td><strong>Uncached Concurrent <code>/api/v1/inspect</code></strong> (200 distinct)</td><td class="ok">565.1 req/s · p50 25.90 ms · p95 39.79 ms</td><td>Single-pass <code>PreparedRequest</code> + compiled 22-feat IsolationForest</td></tr>
        <tr><td><strong>Vectorized Telemetry Ingestion</strong> (2,400 events)</td><td class="ok">8,692.9 events/s · /health p95 23.84 ms</td><td>Off-loop batch scoring + SQLite WAL / pooled PostgreSQL 16 + Redis 7 HA</td></tr>
        <tr><td><strong>Compiled Python 22-Feature Pure ML</strong> (0 regexes)</td><td class="ok">0.0416 ms/ev · 100% zero-day recall (30/30) · 0.0% FPR</td><td>Pure statistical bigram entropy, route surprisal &amp; burst z-score</td></tr>
      </tbody>
    </table>
    <p style="color:var(--muted)">Reproduce locally: <code>python benchmarks/run_benchmarks.py</code>, <code>python benchmarks/run_gotestwaf.py</code>, and <code>python benchmarks/run_unseen_eval.py --mode all</code>. Full tables in <a href="${REPO_URL}/blob/main/docs/BENCHMARKS.md">docs/BENCHMARKS.md</a>.</p>
  </div>
</section>
`,
  },
  {
    route: '/compare/',
    breadcrumbLabel: 'Compare',
    title: 'AegisOS vs Coraza, ModSecurity & Cloudflare WAF',
    description:
      'Compare AegisOS WAF vs Coraza, ModSecurity, SafeLine, CrowdSec, open-appsec & Cloudflare across Auto-RASP, honeypots, ML, self-healing & license.',
    keywords:
      'AegisOS vs ModSecurity, AegisOS vs Coraza, AegisOS vs SafeLine, AegisOS vs CrowdSec, open source Cloudflare alternative, WAF comparison',
    body: `
<section class="hero" style="padding:46px 0 28px">
  <div class="container">
    <span class="pill">OBJECTIVE COMPARISON</span>
    <h1>How <span class="grad">AegisOS</span> Compares to Existing WAFs &amp; Gateways</h1>
    <p class="lead">Traditional WAFs stop at blocking rules. AegisOS unifies WAF defense, active OpenAPI Shadow Honeypot deception, ReDoS-safe adaptive auto-rules, auto-scaling, self-healing, and DB health telemetry in one MIT-licensed stack.</p>
  </div>
</section>
<section class="block">
  <div class="container">
    <div style="overflow-x:auto">
      <table>
        <thead>
          <tr>
            <th>Capability</th>
            <th>AegisOS v7.0</th>
            <th>Coraza / ModSecurity</th>
            <th>SafeLine</th>
            <th>CrowdSec</th>
            <th>open-appsec</th>
            <th>Cloudflare WAF</th>
          </tr>
        </thead>
        <tbody>
          <tr><td><strong>License &amp; Self-Hosted</strong></td><td class="ok">100% MIT · $0 Local/Cloud</td><td class="ok">Apache-2.0</td><td>GPL/Commercial tiers</td><td class="ok">MIT + Cloud CTI</td><td>Apache-2.0 + SaaS mgmt</td><td class="no">Proprietary SaaS</td></tr>
          <tr><td><strong>Zero-Code Reverse Proxy &amp; Adaptive CRS v4</strong></td><td class="ok">In-Process Coraza PL1→PL2/3 + Go ML/OpenAPI/BOLA + JA4/H3 + TinyGo WASM</td><td class="ok">Yes (Nginx/Envoy/Caddy)</td><td class="ok">Yes (Nginx proxy)</td><td>Bouncer plugin</td><td class="ok">Yes (Nginx/Envoy/K8s)</td><td class="ok">Edge CDN proxy</td></tr>
          <tr><td><strong>Zero-Code Auto-RASP &amp; Native SDKs</strong></td><td class="ok">Node (<code>--require</code>), Python (<code>aegis-run</code>), Java (<code>-javaagent</code>), Go</td><td class="no">No</td><td class="no">No</td><td class="no">No</td><td class="no">No</td><td class="no">No</td></tr>
          <tr><td><strong>Enterprise OIDC/RBAC &amp; Audit Chain</strong></td><td class="ok">4-Role Tenant RBAC + OIDC/JWKS + SHA-256 Hash Chain</td><td class="no">No</td><td>Enterprise tier</td><td>Console SSO</td><td>SaaS SSO</td><td>Enterprise tier</td></tr>
          <tr><td><strong>Stateful OpenAPI Shadow Honeypot</strong></td><td class="ok">Built-in Per-Session CRUD + Canaries</td><td class="no">No</td><td class="no">No</td><td class="no">No</td><td class="no">No</td><td class="no">No</td></tr>
          <tr><td><strong>Adaptive Auto-Rule Extraction + Governance</strong></td><td class="ok">Yes (shadow/approval/auto)</td><td class="no">Manual CRS tuning</td><td>Semantic AST</td><td>IP blocklists</td><td>ML model updates</td><td>Managed rules</td></tr>
          <tr><td><strong>Pure Unsupervised Per-Service ML</strong></td><td class="ok">22-feat IsolationForest</td><td class="no">Rule-only</td><td>Semantic parser</td><td>Log scenarios</td><td class="ok">Contextual ML</td><td class="ok">Enterprise tier</td></tr>
          <tr><td><strong>Self-Healing &amp; Replica Auto-Scaling</strong></td><td class="ok">Docker, K8s, Webhook + eBPF</td><td class="no">No</td><td class="no">No</td><td class="no">No</td><td class="no">No</td><td class="no">No</td></tr>
          <tr><td><strong>Safe HTTP Caching &amp; DB Health Hooks</strong></td><td class="ok">Built-in</td><td class="no">No</td><td class="no">No</td><td class="no">No</td><td class="no">No</td><td>CDN caching only</td></tr>
          <tr><td><strong>Body Inspection Window</strong></td><td class="ok">128 KB head + 16 KB tail</td><td class="ok">Configurable</td><td class="ok">Configurable</td><td>Log-based</td><td class="ok">Configurable</td><td class="ok">128 KB (Pro/Ent)</td></tr>
        </tbody>
      </table>
    </div>
    <div class="callout">
      <strong>When to pick Coraza or Cloudflare instead:</strong> If you exclusively need OWASP CRS rule compatibility inside an existing Envoy/Nginx fleet with zero self-healing/honeypot features, Coraza is battle-tested; if you need volumetric L3/L4 Tbps DDoS scrubbing at global network PoPs, put Cloudflare in front of AegisOS (configure <code>trustedProxies</code> with Cloudflare CIDRs) to combine network-edge scrubbing with AegisOS application-layer cyber-immunity and self-healing.
    </div>
  </div>
</section>
`,
  },
  {
    route: '/deployment/',
    breadcrumbLabel: 'Deployment',
    title: 'Deploy AegisOS — Docker, Kubernetes & Proxy-WASM',
    description:
      'Deploy AegisOS v7.0 with Docker Compose, Kubernetes Helm, zero-code Go Edge Gateway, 148 KB TinyGo Proxy-WASM, Envoy ext_authz & the aegis CLI.',
    keywords:
      'AegisOS Kubernetes Helm, Docker Compose WAF, self-healing Kubernetes deployment, zero-code API gateway deployment',
    body: `
<section class="hero" style="padding:46px 0 28px">
  <div class="container">
    <span class="pill">PRODUCTION DEPLOYMENT</span>
    <h1>Deploy in <span class="grad">Docker, Kubernetes, or Standalone</span></h1>
    <p class="lead">Bootstrap fail-closed credentials in 10 seconds with <code>aegis init</code>, validate with <code>aegis doctor</code>, and deploy single-node or HA multi-replica clusters.</p>
  </div>
</section>
<section class="block">
  <div class="container">
    <h2>1. Bootstrap Scoped Credentials &amp; Config</h2>
    ${codeBlock('aegis CLI', `
pip install -e .
aegis init --service billing-api --driver kubernetes --port 8000
aegis doctor --config aegis.yaml --env-file .env --check-live
`)}
    <h2 style="margin-top:32px">2. Zero-Code Edge Gateway (Docker Compose)</h2>
    ${codeBlock('Protect any existing service with ZERO code changes', `
# Add to .env:
#   GATEWAY_INLINE_PROTECT=true
#   INITIAL_UPSTREAMS=http://your-java-or-rust-service:8080
docker compose --profile ha up -d --build
`)}
    <h2 style="margin-top:32px">3. Hardened Kubernetes Helm Chart</h2>
    ${codeBlock('deploy/helm/aegis-os — PVCs, readOnlyRootFilesystem, NetworkPolicy, PDB, HPA, ServiceMonitor', `
helm upgrade --install aegis deploy/helm/aegis-os \\
  --namespace aegis-system --create-namespace \\
  --set credentials.existingSecret=aegis-credentials \\
  --set storage.databaseUrl="postgresql://aegis:STRONG_PASS@postgres:5432/aegis" \\
  --set redis.url="redis://redis:6379/0" \\
  --set engine.hpa.enabled=true \\
  --set serviceMonitor.enabled=true
`)}
    <h2 style="margin-top:32px">4. Open Threat Feeds, Prometheus &amp; Alerting</h2>
    <p>Configure zero-paid-API threat-intelligence lists via <code>AEGIS_THREAT_FEEDS</code> (FireHOL, Spamhaus DROP/EDROP, CrowdSec, or local <code>.netset</code> files), scrape Engine <code>/metrics</code> + SDK <code>/_aegis/metrics</code> with Prometheus, export traces via <code>OTEL_EXPORTER_OTLP_ENDPOINT</code>, and route alerts to Slack, Discord, PagerDuty, or HMAC-signed webhooks.</p>
  </div>
</section>
`,
  },
  {
    route: '/security/',
    breadcrumbLabel: 'Security',
    title: 'Security Model, RBAC, OIDC & Audit | AegisOS',
    description:
      'AegisOS security model: fail-closed scoped keys, 4-role RBAC, RS256 OIDC/JWKS SSO, SHA-256 hash-chained audit logs, anti-spoofing & ReDoS guarantees.',
    keywords:
      'WAF security model, anti-IP spoofing middleware, safe HTTP response cache, ReDoS prevention, control plane isolation',
    body: `
<section class="hero" style="padding:46px 0 28px">
  <div class="container">
    <span class="pill">SECURITY BY DESIGN</span>
    <h1>Hardened <span class="grad">Control-Plane &amp; Data-Plane</span> Security</h1>
    <p class="lead">Every boundary in AegisOS is designed fail-closed, constant-time, memory-bounded, and verified with automated security regression tests.</p>
  </div>
</section>
<section class="block">
  <div class="container">
    <div class="grid-2">
      <div class="card">
        <h3>Scoped Control-Plane Credentials</h3>
        <p>Four isolated credentials (<code>AEGIS_SDK_API_KEY</code>, <code>AEGIS_HONEYPOT_API_KEY</code>, <code>AEGIS_ADMIN_API_KEY</code> + HS256 JWT, and <code>AEGIS_GATEWAY_CONTROL_TOKEN</code>) checked in constant time. Production mode fails closed on missing keys.</p>
      </div>
      <div class="card">
        <h3>Anti-IP-Spoofing Resolution</h3>
        <p><code>trustProxy</code> defaults strictly to <code>false</code>. Behind proxies, <code>X-Forwarded-For</code> is walked right-to-left across explicit <code>trustedProxies</code> CIDRs while untrusted <code>X-Aegis-Client-Ip</code> headers are stripped at the Gateway edge.</p>
      </div>
      <div class="card">
        <h3>Private-Data-Safe HTTP Caching</h3>
        <p>Never caches <code>Authorization</code>, <code>Cookie</code>, <code>Set-Cookie</code>, <code>Cache-Control: private/no-store/no-cache</code>, or <code>Vary: *</code>. Keys incorporate <code>Vary</code> headers with byte-accurate LRU memory caps.</p>
      </div>
      <div class="card">
        <h3>Linear-Time ReDoS Guarantee</h3>
        <p>All 36 built-in OWASP rules, custom rules, and Adaptive Immunity candidates pass static + empirical <code>is_redos_safe()</code> verification rejecting nested quantifiers, backreferences, lookbehinds, and polynomial wildcards.</p>
      </div>
    </div>
    <div class="callout" style="margin-top:24px">
      Found a security vulnerability? Please review our responsible disclosure process in <a href="${REPO_URL}/blob/main/SECURITY.md">SECURITY.md</a>.
    </div>
  </div>
</section>
`,
  },
];

// Clean & rebuild dist/
fs.rmSync(DIST, { recursive: true, force: true });
fs.mkdirSync(DIST, { recursive: true });

// Copy public assets (og-card.svg, favicon.svg, etc.)
if (fs.existsSync(PUBLIC)) {
  for (const name of fs.readdirSync(PUBLIC)) {
    fs.copyFileSync(path.join(PUBLIC, name), path.join(DIST, name));
  }
}

// Render every page cleanly to pre-rendered HTML
for (const page of PAGES) {
  const html = renderLayout(page);
  const outDir = page.route === '/' ? DIST : path.join(DIST, page.route.replace(/^\/|\/$/g, ''));
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, 'index.html'), html, 'utf8');
}

// Generate robots.txt
const robotsTxt = `User-agent: *\nAllow: /\n\nSitemap: ${SITE_URL}/sitemap.xml\n`;
fs.writeFileSync(path.join(DIST, 'robots.txt'), robotsTxt, 'utf8');

// Generate sitemap.xml
const sitemapXml = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${PAGES.map(
  (p) => `  <url>
    <loc>${SITE_URL}${p.route}</loc>
    <lastmod>${TODAY}</lastmod>
    <changefreq>${p.route === '/' || p.route === '/benchmarks/' ? 'weekly' : 'monthly'}</changefreq>
    <priority>${p.route === '/' ? '1.0' : '0.8'}</priority>
  </url>`
).join('\n')}
</urlset>
`;
fs.writeFileSync(path.join(DIST, 'sitemap.xml'), sitemapXml, 'utf8');

// Add .nojekyll for GitHub Pages
fs.writeFileSync(path.join(DIST, '.nojekyll'), '', 'utf8');

console.log(`[website] Built ${PAGES.length} pre-rendered SEO pages + sitemap.xml + robots.txt into ${DIST}`);
