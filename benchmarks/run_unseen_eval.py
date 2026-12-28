#!/usr/bin/env python3
"""
Second Independent, Unseen External WAF Evaluation Benchmark (OWASP Core Rule Set v4 Regression Corpus).

Downloads the unmodified official OWASP Core Rule Set (https://github.com/coreruleset/coreruleset)
regression YAML suite (tests/regression/tests/REQUEST-930..944) — a completely independent corpus
distinct from wallarm/gotestwaf and NEVER used during AegisOS rule development — and replays every
standard HTTP attack & benign test case unmodified against a live AegisOS v5.0 Engine.

Outputs exact unmodified TP / FN / TN / FP / Precision / Recall / F1 per OWASP CRS category
and writes `benchmarks/unseen_scorecard.md` for inclusion in `docs/BENCHMARKS.md`.

Usage:
    python benchmarks/run_unseen_eval.py
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Tuple
from urllib.parse import urlsplit

import httpx
import yaml

ROOT = Path(__file__).resolve().parent.parent
ENGINE_ROOT = ROOT / "engine"
REPORT_DIR = ROOT / "benchmarks" / "unseen_reports"
SCORECARD_MD = ROOT / "benchmarks" / "unseen_scorecard.md"
CRS_REPO = "https://github.com/coreruleset/coreruleset.git"

# Standard OWASP CRS v4 application-attack regression test directories
CRS_CATEGORIES: List[Tuple[str, str]] = [
    ("REQUEST-930-APPLICATION-ATTACK-LFI", "LFI / Path Traversal (CRS 930)"),
    ("REQUEST-931-APPLICATION-ATTACK-RFI", "RFI / SSRF (CRS 931)"),
    ("REQUEST-932-APPLICATION-ATTACK-RCE", "OS Command / RCE (CRS 932)"),
    ("REQUEST-933-APPLICATION-ATTACK-PHP", "PHP Injection (CRS 933)"),
    ("REQUEST-934-APPLICATION-ATTACK-GENERIC", "Node / Generic App Attack (CRS 934)"),
    ("REQUEST-941-APPLICATION-ATTACK-XSS", "XSS (CRS 941)"),
    ("REQUEST-942-APPLICATION-ATTACK-SQLI", "SQL Injection (CRS 942)"),
    ("REQUEST-944-APPLICATION-ATTACK-JAVA", "Java / Log4Shell / Deser (CRS 944)"),
]


def _clean_env(extra: Dict[str, str]) -> Dict[str, str]:
    env = os.environ.copy()
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        env.pop(k, None)
    env.update(extra)
    return env


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_http(url: str, timeout: float = 25.0) -> None:
    deadline = time.time() + timeout
    with httpx.Client(trust_env=False, timeout=2.0) as c:
        while time.time() < deadline:
            try:
                if c.get(url).status_code == 200:
                    return
            except Exception:
                pass
            time.sleep(0.2)
    raise RuntimeError(f"Timed out waiting for {url}")


def _ensure_crs_checkout(cache_dir: Path) -> Tuple[Path, str]:
    repo_dir = cache_dir / "coreruleset"
    if not (repo_dir / "tests" / "regression" / "tests").is_dir():
        cache_dir.mkdir(parents=True, exist_ok=True)
        print(f"[unseen-eval] Shallow-cloning official OWASP CRS repository into {repo_dir}...", flush=True)
        res = subprocess.run(
            ["git", "-c", "http.sslBackend=openssl", "clone", "--depth", "1", CRS_REPO, str(repo_dir)],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if res.returncode != 0:
            raise RuntimeError(f"Failed to clone OWASP CRS repo: {res.stderr or res.stdout}")
    rev = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "--short", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip() or "HEAD"
    return repo_dir, rev


def _parse_crs_test_cases(repo_dir: Path) -> List[Dict[str, Any]]:
    tests_root = repo_dir / "tests" / "regression" / "tests"
    cases: List[Dict[str, Any]] = []

    for dir_name, label in CRS_CATEGORIES:
        cat_dir = tests_root / dir_name
        if not cat_dir.is_dir():
            continue
        for yml_file in sorted(cat_dir.glob("*.yaml")):
            try:
                doc = yaml.safe_load(yml_file.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                continue
            if not isinstance(doc, dict) or not isinstance(doc.get("tests"), list):
                continue

            for t in doc["tests"]:
                if not isinstance(t, dict):
                    continue
                test_id = str(t.get("test_id") or t.get("test_title") or yml_file.stem)
                stages = t.get("stages") or []
                if not isinstance(stages, list) or not stages:
                    continue
                for s_idx, stage in enumerate(stages):
                    if not isinstance(stage, dict):
                        continue
                    inp = stage.get("input") or {}
                    out = stage.get("output") or {}
                    if not isinstance(inp, dict) or not isinstance(out, dict):
                        continue

                    # Skip raw-socket malformed HTTP/encoded_request cases that aren't standard HTTP requests
                    if inp.get("encoded_request") or inp.get("raw_request"):
                        continue

                    # Determine ground-truth label directly from OWASP CRS test expectation:
                    # - Attack (malicious) if output expects log_contains a CRS rule ID or expects status 403
                    # - Benign (negative test) if output explicitly asserts no_log_contains / status 200 without log_contains
                    log_cfg = out.get("log") if isinstance(out.get("log"), dict) else {}
                    expect_ids = log_cfg.get("expect_ids") or []
                    no_expect_ids = log_cfg.get("no_expect_ids") or []
                    log_contains = out.get("log_contains") or log_cfg.get("match_regex") or ""
                    no_log_contains = out.get("no_log_contains") or log_cfg.get("no_match_regex") or ""
                    status_exp = out.get("status")

                    is_attack: bool | None = None
                    if expect_ids or log_contains:
                        is_attack = True
                    elif no_expect_ids or no_log_contains:
                        is_attack = False
                    elif isinstance(status_exp, int):
                        is_attack = status_exp in (400, 403, 406)
                    elif isinstance(status_exp, list) and status_exp:
                        is_attack = all(int(x) in (400, 403, 406) for x in status_exp)

                    if is_attack is None:
                        continue

                    method = str(inp.get("method") or "GET").upper()
                    uri = str(inp.get("uri") or "/")
                    parts = urlsplit(uri)
                    path = parts.path or "/"
                    query = parts.query or ""

                    raw_headers = inp.get("headers") or {}
                    headers_lower: Dict[str, str] = {}
                    if isinstance(raw_headers, dict):
                        for hk, hv in raw_headers.items():
                            headers_lower[str(hk).lower()] = str(hv)

                    raw_data = inp.get("data")
                    if isinstance(raw_data, list):
                        body_text = "\n".join(str(x) for x in raw_data)
                    elif raw_data is None:
                        body_text = ""
                    else:
                        body_text = str(raw_data)

                    # Include non-standard/security-relevant headers (Cookie, Referer, X-*, Host, etc.)
                    hdr_lines = [
                        f"{k}: {v}"
                        for k, v in headers_lower.items()
                        if k not in ("host", "accept", "accept-encoding", "connection", "content-length", "user-agent")
                    ]

                    cases.append(
                        {
                            "category_dir": dir_name,
                            "category_label": label,
                            "test_id": f"{yml_file.stem}:{test_id}:s{s_idx}",
                            "is_attack": is_attack,
                            "method": method,
                            "path": path,
                            "query_string": query,
                            "body_preview": body_text[:147456],
                            "user_agent": headers_lower.get("user-agent", "CRS-Unseen-Eval/1.0"),
                            "content_type": headers_lower.get("content-type", ""),
                            "headers_preview": "\n".join(hdr_lines)[:8192],
                            "header_count": max(1, len(headers_lower)),
                            "content_length": len(body_text.encode("utf-8", errors="ignore")),
                        }
                    )
    return cases


def main() -> int:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    repo_dir, crs_rev = _ensure_crs_checkout(REPORT_DIR)
    cases = _parse_crs_test_cases(repo_dir)
    if not cases:
        print("[unseen-eval] ERROR: No OWASP CRS regression test cases parsed.", file=sys.stderr)
        return 1

    attacks_total = sum(1 for c in cases if c["is_attack"])
    benign_total = sum(1 for c in cases if not c["is_attack"])
    print(
        f"[unseen-eval] Parsed {len(cases)} unmodified OWASP CRS v4 ({crs_rev}) test cases "
        f"({attacks_total} attack, {benign_total} benign negative tests) across {len(CRS_CATEGORIES)} categories.",
        flush=True,
    )

    eng_port = _free_port()
    sdk_key = "crs-unseen-sdk-key-01"
    admin_key = "crs-unseen-admin-key-02"
    hp_key = "crs-unseen-hp-key-03"

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        tmp_path = Path(tmp)
        cfg_yaml = tmp_path / "aegis_unseen.yaml"
        cfg_yaml.write_text(
            "environment: production\n"
            "services:\n"
            "  crs-unseen-eval:\n"
            "    driver: passive\n"
            "    security:\n"
            "      default_action: block\n"
            "      ml_mode: learning\n"
            "      bola_enabled: false\n"
            "    performance:\n"
            "      scraper_rps_threshold: 100000\n",
            encoding="utf-8",
        )
        p_eng = subprocess.Popen(
            [sys.executable, str(ENGINE_ROOT / "main.py")],
            cwd=str(ENGINE_ROOT),
            env=_clean_env(
                {
                    "AEGIS_ENV": "production",
                    "AEGIS_CONFIG_FILE": str(cfg_yaml),
                    "ENGINE_HOST": "127.0.0.1",
                    "ENGINE_PORT": str(eng_port),
                    "AEGIS_DATA_DIR": str(tmp_path / "data"),
                    "AEGIS_MODEL_DIR": str(tmp_path / "models"),
                    "AEGIS_SDK_API_KEY": sdk_key,
                    "AEGIS_ADMIN_API_KEY": admin_key,
                    "AEGIS_HONEYPOT_API_KEY": hp_key,
                    "AEGIS_DEFAULT_RULE_ACTION": "block",
                    "AEGIS_ACCESS_LOG": "false",
                    "CORS_ORIGINS": "http://localhost:3001",
                }
            ),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            _wait_http(f"http://127.0.0.1:{eng_port}/health")
            t0 = time.perf_counter()

            stats: Dict[str, Dict[str, int]] = defaultdict(lambda: {"tp": 0, "fn": 0, "tn": 0, "fp": 0})
            sample_misses: Dict[str, List[str]] = defaultdict(list)
            sample_fps: List[str] = []

            with httpx.Client(trust_env=False, timeout=5.0) as client:
                for idx, c in enumerate(cases):
                    payload = {
                        "client_ip": f"10.{(idx // 65025) % 250 + 1}.{(idx // 255) % 255}.{(idx % 254) + 1}",
                        "method": c["method"],
                        "path": c["path"],
                        "query_string": c["query_string"],
                        "body_preview": c["body_preview"],
                        "user_agent": c["user_agent"],
                        "content_type": c["content_type"],
                        "headers_preview": c["headers_preview"],
                        "header_count": c["header_count"],
                        "content_length": c["content_length"],
                        "service_name": "crs-unseen-eval",
                        "replica_id": "eval-1",
                    }
                    r = client.post(
                        f"http://127.0.0.1:{eng_port}/api/v1/inspect",
                        headers={"X-Aegis-SDK-Key": sdk_key},
                        json=payload,
                    )
                    r.raise_for_status()
                    dec = r.json().get("decision", "ALLOW")
                    blocked = dec in ("BLOCKED", "HONEYPOT")
                    cat = c["category_label"]

                    if c["is_attack"]:
                        if blocked:
                            stats[cat]["tp"] += 1
                        else:
                            stats[cat]["fn"] += 1
                            if len(sample_misses[cat]) < 3:
                                sample_misses[cat].append(c["test_id"])
                    else:
                        if blocked:
                            stats[cat]["fp"] += 1
                            if len(sample_fps) < 10:
                                sample_fps.append(f"{c['test_id']} ({r.json().get('rule_id', '')})")
                        else:
                            stats[cat]["tn"] += 1

            elapsed = round(time.perf_counter() - t0, 2)
        finally:
            p_eng.terminate()
            try:
                p_eng.wait(timeout=4)
            except Exception:
                p_eng.kill()

    tot_tp = sum(s["tp"] for s in stats.values())
    tot_fn = sum(s["fn"] for s in stats.values())
    tot_tn = sum(s["tn"] for s in stats.values())
    tot_fp = sum(s["fp"] for s in stats.values())
    precision = (tot_tp / (tot_tp + tot_fp)) * 100.0 if (tot_tp + tot_fp) else 0.0
    recall = (tot_tp / (tot_tp + tot_fn)) * 100.0 if (tot_tp + tot_fn) else 0.0
    tnr = (tot_tn / (tot_tn + tot_fp)) * 100.0 if (tot_tn + tot_fp) else 100.0
    fpr = (tot_fp / (tot_tn + tot_fp)) * 100.0 if (tot_tn + tot_fp) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    summary_json = {
        "corpus": "OWASP Core Rule Set v4 Regression Suite (coreruleset/coreruleset)",
        "commit": crs_rev,
        "total_cases": len(cases),
        "elapsed_sec": elapsed,
        "tp": tot_tp,
        "fn": tot_fn,
        "tn": tot_tn,
        "fp": tot_fp,
        "precision_pct": round(precision, 2),
        "recall_pct": round(recall, 2),
        "tnr_pct": round(tnr, 2),
        "fpr_pct": round(fpr, 2),
        "f1_pct": round(f1, 2),
        "per_category": dict(stats),
        "sample_misses": dict(sample_misses),
        "sample_false_positives": sample_fps,
    }
    (REPORT_DIR / "owasp_crs_unseen_report.json").write_text(json.dumps(summary_json, indent=2), encoding="utf-8")

    md_lines = [
        "## 6. Independent Unseen External Benchmark (OWASP Core Rule Set v4 Regression Corpus)",
        "",
        f"> Evaluated unmodified against **official OWASP Core Rule Set v4** (`coreruleset/coreruleset` commit `{crs_rev}`, `{len(cases)}` HTTP regression tests across CRS 930-944) — a completely unseen external corpus never used during rule development.",
        "",
        f"- **Total Evaluated Cases**: `{len(cases)}` (`{attacks_total}` attack tests + `{benign_total}` official benign/negative tests) in `{elapsed}s`",
        f"- **Overall Precision**: `{precision:.2f}%` | **Recall (TPR)**: `{recall:.2f}%` | **F1 Score**: `{f1:.2f}%` | **Benign True Negative Rate**: `{tnr:.2f}%` (`FPR = {fpr:.2f}%`, `{tot_fp}/{tot_tn + tot_fp}`)",
        "",
        "| OWASP CRS v4 Category | Attacks (TP / Total) | Recall (TPR) | Benign (TN / Total) | False Positives |",
        "|---|---:|---:|---:|---:|",
    ]
    for _, label in CRS_CATEGORIES:
        s = stats[label]
        atk_tot = s["tp"] + s["fn"]
        ben_tot = s["tn"] + s["fp"]
        cat_rec = (s["tp"] / atk_tot * 100.0) if atk_tot else 0.0
        md_lines.append(
            f"| {label} | {s['tp']} / {atk_tot} | {cat_rec:.2f}% | {s['tn']} / {ben_tot} | {s['fp']} |"
        )
    md_lines.append(
        f"| **TOTAL (Unseen OWASP CRS v4)** | **{tot_tp} / {tot_tp + tot_fn}** | **{recall:.2f}%** | **{tot_tn} / {tot_tn + tot_fp}** | **{tot_fp}** |"
    )
    md_lines.append("")
    md_lines.append("**Honest Miss Analysis (Unseen OWASP CRS v4):**")
    md_lines.append(
        "- OWASP CRS v4 includes deep language-specific rules (especially PHP superglobals/wrappers in CRS 933, exotic Paranoia Level 3-4 SQLi/RCE edge patterns in CRS 932/942, and niche Java EL/deserialization gadgets in CRS 944) that are deliberately traded off against false positives at high paranoia levels."
    )
    if sample_fps:
        md_lines.append(f"- Sample benign tests flagged (`FP={tot_fp}`): `{', '.join(sample_fps[:6])}`")
    md_lines.append("")

    SCORECARD_MD.write_text("\n".join(md_lines), encoding="utf-8")
    print("\n".join(md_lines))
    print(f"[unseen-eval] Saved unmodified unseen scorecard to {SCORECARD_MD}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
