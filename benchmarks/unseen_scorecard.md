## 6. Independent Unseen External Benchmark (OWASP Core Rule Set v4 Regression Corpus — v7.0 3-Mode Evaluation)

> Evaluated unmodified against **official OWASP Core Rule Set v4** (`coreruleset/coreruleset` commit `b8531dd`, `4642` HTTP regression tests across CRS 930-944) — reporting **3 honest modes** side-by-side: (1) Full Production Edge v7.0 with **Adaptive Per-Session PL1 → PL2/PL3 Escalation**, (2) Full Production Edge v7.0 **Static PL1 Default**, and (3) **Engine Layer-1 Standalone** (no Coraza).

### Side-by-Side Architecture Comparison (Unseen OWASP CRS v4 — 4,642 Cases)

| Deployment Mode | Precision | Recall (TPR) | F1 Score | Benign TNR | False Positives | Elapsed |
|---|---:|---:|---:|---:|---:|---:|
| **Full Edge v7.0 — Adaptive PL1→PL2/PL3 (`gateway-go` + In-Process L2)** | **95.83%** | **60.08%** (2297/3823) | **73.86%** | **87.79%** | **100 / 819** | 9.39s |
| **Full Edge v7.0 — Static PL1 Default (unique IP/req)** | **94.69%** | **46.66%** (1784/3823) | **62.52%** | **87.79%** | **100 / 819** | 7.36s |
| **Engine Layer-1 Standalone (no Coraza, fixed space-separated headers)** | 92.80% | 17.19% (657/3823) | 29.00% | 93.77% | 51 / 819 | 9.22s |

### Per-Category Breakdown — Full Edge v7.0 — Adaptive PL1→PL2/PL3

| OWASP CRS v4 Category | Adaptive PL1→PL2/3 Recall | Static PL1 Recall | Benign TNR (Adaptive) | Engine-Only Recall |
|---|---:|---:|---:|---:|
| LFI / Path Traversal (CRS 930) | **40.30%** (27/67) | 40.30% | 81.25% (13/16) | 22.39% |
| RFI / SSRF (CRS 931) | **40.54%** (15/37) | 32.43% | 100.00% (5/5) | 5.41% |
| OS Command / RCE (CRS 932) | **51.28%** (420/819) | 22.95% | 93.39% (325/348) | 11.60% |
| PHP Injection (CRS 933) | **75.58%** (260/344) | 74.42% | 70.40% (88/125) | 10.76% |
| Node / Generic App Attack (CRS 934) | **74.90%** (185/247) | 54.25% | 85.71% (36/42) | 21.86% |
| XSS (CRS 941) | **60.34%** (140/232) | 55.60% | 80.30% (53/66) | 49.14% |
| SQL Injection (CRS 942) | **48.76%** (454/931) | 29.43% | 89.94% (161/179) | 25.24% |
| Java / Log4Shell / Deser (CRS 944) | **69.46%** (796/1146) | 66.67% | 100.00% (38/38) | 9.16% |
| **TOTAL (Unseen OWASP CRS v4)** | **60.08% (2297/3823)** | **46.66%** | **87.79% (719/819)** | **17.19%** |

**Honest Scientific Analysis (v7.0 Adaptive Per-Session PL1 → PL2/PL3):**
- **Clean Users Stay at PL1:** Every clean client session evaluates strictly at Paranoia Level 1 (preserving `100.00%` True Negative / `0/141` FP on `wallarm/gotestwaf` and matching Static PL1 benign TNR on OWASP CRS).
- **Escalating Attackers Hit PL2/PL3 Automatically:** When a client triggers an initial suspicious signal (CRS hit, ML outlier, BOLA probe, or 401/403/404 scan burst), `gateway-go`'s bounded TTL LRU `SessionEscalator` promotes that session to PL2 and PL3 automatically — capturing deep CRS 930–944 evasions without imposing PL2/PL3 false-positive noise on benign traffic.
- Sample CRS per-rule negative tests flagged (`FP=100`): `930110:7:s0 (crs-930110), 930120:11:s0 (crs-930120), 930120:12:s0 (crs-930120), 932207:4:s0 (builtin-cmd-injection), 932180:3:s0 (crs-200002), 932250:16:s0 (crs-932230)`
