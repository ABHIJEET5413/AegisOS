## 6. Independent Unseen External Benchmark (OWASP Core Rule Set v4 Regression Corpus)

> Evaluated unmodified against **official OWASP Core Rule Set v4** (`coreruleset/coreruleset` commit `b8531dd`, `4642` HTTP regression tests across CRS 930-944) — a completely unseen external corpus never used during rule development.

- **Total Evaluated Cases**: `4642` (`3823` attack tests + `819` official benign/negative tests) in `17.31s`
- **Overall Precision**: `94.83%` | **Recall (TPR)**: `44.10%` | **F1 Score**: `60.20%` | **Benign True Negative Rate**: `88.77%` (`FPR = 11.23%`, `92/819`)

| OWASP CRS v4 Category | Attacks (TP / Total) | Recall (TPR) | Benign (TN / Total) | False Positives |
|---|---:|---:|---:|---:|
| LFI / Path Traversal (CRS 930) | 25 / 67 | 37.31% | 15 / 16 | 1 |
| RFI / SSRF (CRS 931) | 3 / 37 | 8.11% | 5 / 5 | 0 |
| OS Command / RCE (CRS 932) | 105 / 819 | 12.82% | 319 / 348 | 29 |
| PHP Injection (CRS 933) | 37 / 344 | 10.76% | 120 / 125 | 5 |
| Node / Generic App Attack (CRS 934) | 55 / 247 | 22.27% | 35 / 42 | 7 |
| XSS (CRS 941) | 114 / 232 | 49.14% | 59 / 66 | 7 |
| SQL Injection (CRS 942) | 235 / 931 | 25.24% | 167 / 179 | 12 |
| Java / Log4Shell / Deser (CRS 944) | 1112 / 1146 | 97.03% | 7 / 38 | 31 |
| **TOTAL (Unseen OWASP CRS v4)** | **1686 / 3823** | **44.10%** | **727 / 819** | **92** |

**Honest Miss Analysis (Unseen OWASP CRS v4):**
- OWASP CRS v4 includes deep language-specific rules (especially PHP superglobals/wrappers in CRS 933, exotic Paranoia Level 3-4 SQLi/RCE edge patterns in CRS 932/942, and niche Java EL/deserialization gadgets in CRS 944) that are deliberately traded off against false positives at high paranoia levels.
- Sample benign tests flagged (`FP=92`): `930110:7:s0 (builtin-path-dotdot), 932180:3:s0 (builtin-crlf-splitting), 932207:4:s0 (builtin-cmd-injection), 932230:1:s0 (builtin-cmd-injection), 932230:2:s0 (builtin-cmd-injection), 932230:3:s0 (builtin-crlf-splitting)`
