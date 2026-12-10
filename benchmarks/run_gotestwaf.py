#!/usr/bin/env python3
"""
One-Command External Standard WAF Benchmark Runner (wallarm/gotestwaf) for AegisOS v3.1.

Stands up a live AegisOS stack (Engine in per-payload block mode + Node SDK-protected HTTP app
+ Streaming Gateway) and runs the real open-source `wallarm/gotestwaf` Docker container against it.

Saves the unmodified GoTestWAF JSON report + formatted scorecard to `benchmarks/gotestwaf_scorecard.md`
so `benchmarks/run_benchmarks.py` embeds the exact unmodified results in `docs/BENCHMARKS.md`.

Usage:
    python benchmarks/run_gotestwaf.py
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List

import httpx

ROOT = Path(__file__).resolve().parent.parent
ENGINE_ROOT = ROOT / "engine"
GATEWAY_ROOT = ROOT / "gateway"
SCORECARD_MD = ROOT / "benchmarks" / "gotestwaf_scorecard.md"
REPORT_DIR = ROOT / "benchmarks" / "gotestwaf_reports"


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


def _wait_http(url: str, timeout: float = 20.0) -> None:
    deadline = time.time() + timeout
    with httpx.Client(trust_env=False, timeout=2.0) as c:
        while time.time() < deadline:
            try:
                if c.get(url).status_code == 200:
                    return
            except Exception:
                pass
            time.sleep(0.25)
    raise RuntimeError(f"Timed out waiting for {url}")


def _extract_gotestwaf_markdown(raw_stdout: str, report_json_path: Path | None) -> str:
    """Builds a completely unmodified Markdown section directly from GoTestWAF's JSON & CLI output."""
    lines: List[str] = [
        "## 5. External Open-Source WAF Benchmark (`wallarm/gotestwaf` — Unmodified Live Output)",
        "",
        "> Executed live against **AegisOS v3.1** (Streaming Gateway → `aegis-sdk-node` → Authenticated Engine with `AEGIS_DEFAULT_RULE_ACTION=block` so every malicious and false-positive probe is scored strictly per-payload with zero IP-level banning).",
        "",
    ]

    if report_json_path and report_json_path.is_file():
        try:
            data = json.loads(report_json_path.read_text(encoding="utf-8"))
            score = data.get("score") or data.get("summary") or {}
            lines.append(f"- **Report Artifact**: `{report_json_path.name}`")
            if isinstance(data.get("waf_name"), str):
                lines.append(f"- **Target**: `{data['waf_name']}`")
            if isinstance(score, dict) and score:
                lines.append(f"- **GoTestWAF Summary JSON**: `{json.dumps(score)}`")
            lines.append("")
        except Exception:
            pass

    # Strip transient carriage-return progress bar lines while preserving the exact unmodified GoTestWAF tables & summary
    kept_lines: List[str] = []
    for ln in raw_stdout.replace("\r", "\n").splitlines():
        if ln.lstrip().startswith("Sending requests...") or "% [" in ln:
            continue
        if not ln.strip() and kept_lines and not kept_lines[-1].strip():
            continue
        kept_lines.append(ln)
    clean_out = "\n".join(kept_lines).strip()
    lines.append("```text")
    lines.append(clean_out)
    lines.append("```")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    for old in REPORT_DIR.glob("gotestwaf-report*"):
        try:
            old.unlink()
        except Exception:
            pass

    # Ensure Docker is reachable
    docker_ok = subprocess.run(["docker", "info"], capture_output=True, text=True)
    if docker_ok.returncode != 0:
        print("[gotestwaf] Docker daemon is not running. Attempting `docker desktop start`...")
        subprocess.run(["docker", "desktop", "start", "--timeout", "90"], check=False)
        docker_ok = subprocess.run(["docker", "info"], capture_output=True, text=True)
        if docker_ok.returncode != 0:
            print("[gotestwaf] ERROR: Docker is unavailable. Start Docker and re-run.", file=sys.stderr)
            return 1

    eng_port = _free_port()
    app_port = _free_port()
    gw_port = _free_port()
    gw_ctrl_port = _free_port()

    sdk_key = "gtw-live-sdk-key-01"
    admin_key = "gtw-live-admin-key-02"
    hp_key = "gtw-live-hp-key-03"
    gw_token = "gtw-live-gw-token-04"

    target_script = r"""
const express = require('express');
const { aegisAutopilot } = require('./sdk/node');
const app = express();
app.use(aegisAutopilot({
  engineUrl: process.env.AEGIS_ENGINE_URL,
  apiKey: process.env.AEGIS_SDK_API_KEY,
  serviceName: 'gotestwaf-target',
  replicaId: 'gtw-1',
  mode: 'autonomous',
  trustProxy: true,
  trustedProxies: ['127.0.0.1/32', '::1/128', '172.16.0.0/12', '192.168.0.0/16', '10.0.0.0/8'],
  defaultRateLimitRpm: 100000,
  inspectTimeoutMs: 500,
  maxInspectBytes: 131072,
}));
app.get('/health', (_req, res) => res.json({ status: 'ok' }));
app.use((req, res) => {
  res.status(200).json({ ok: true, method: req.method, path: req.path });
});
app.listen(Number(process.env.TARGET_PORT), '0.0.0.0', () => {
  console.log('target ready on :' + process.env.TARGET_PORT);
});
"""

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        tmp_path = Path(tmp)
        # Configure high scraper threshold for single-IP WAF scanner benchmarking so all 822 payloads
        # are scored strictly per-payload (403 vs 200) instead of being HTTP 429 rate-limited by Pillar 4b.
        cfg_yaml = tmp_path / "aegis_gotestwaf.yaml"
        cfg_yaml.write_text(
            "environment: production\n"
            "services:\n"
            "  gotestwaf-target:\n"
            "    driver: passive\n"
            "    security:\n"
            "      default_action: block\n"
            "      ml_mode: learning\n"
            "    performance:\n"
            "      scraper_rps_threshold: 100000\n",
            encoding="utf-8",
        )
        procs: List[subprocess.Popen[Any]] = []
        try:
            print(f"[gotestwaf] Starting AegisOS Engine on :{eng_port} (per-payload block mode)...")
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
            procs.append(p_eng)
            _wait_http(f"http://127.0.0.1:{eng_port}/health")

            print(f"[gotestwaf] Starting AegisOS-protected Express target on :{app_port}...")
            p_app = subprocess.Popen(
                ["node", "-e", target_script],
                cwd=str(ROOT),
                env=_clean_env(
                    {
                        "NODE_PATH": str(ROOT / "honeypot" / "node_modules"),
                        "TARGET_PORT": str(app_port),
                        "AEGIS_ENGINE_URL": f"http://127.0.0.1:{eng_port}",
                        "AEGIS_SDK_API_KEY": sdk_key,
                    }
                ),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            procs.append(p_app)
            _wait_http(f"http://127.0.0.1:{app_port}/health")

            print(f"[gotestwaf] Starting AegisOS Streaming Gateway on 0.0.0.0:{gw_port}...")
            p_gw = subprocess.Popen(
                ["node", str(GATEWAY_ROOT / "server.js")],
                cwd=str(GATEWAY_ROOT),
                env=_clean_env(
                    {
                        "GATEWAY_HOST": "0.0.0.0",
                        "GATEWAY_PORT": str(gw_port),
                        "GATEWAY_CONTROL_HOST": "127.0.0.1",
                        "GATEWAY_CONTROL_PORT": str(gw_ctrl_port),
                        "AEGIS_GATEWAY_CONTROL_TOKEN": gw_token,
                        "INITIAL_UPSTREAMS": f"http://127.0.0.1:{app_port}",
                    }
                ),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            procs.append(p_gw)
            _wait_http(f"http://127.0.0.1:{gw_port}/health")

            # Run official wallarm/gotestwaf container against host.docker.internal:<gw_port>
            mount_reports = str(REPORT_DIR.resolve()).replace("\\", "/")
            cmd = [
                "docker",
                "run",
                "--rm",
                "--add-host=host.docker.internal:host-gateway",
                "-v",
                f"{mount_reports}:/app/reports",
                "wallarm/gotestwaf:latest",
                f"--url=http://host.docker.internal:{gw_port}",
                "--wafName=AegisOS-v3.1",
                "--noEmailReport",
                "--reportFormat=json",
                "--reportName=gotestwaf-report",
                "--reportPath=/app/reports",
                "--blockStatusCodes=403",
                "--passStatusCodes=200",
                "--workers=4",
                "--sendDelay=1",
                "--randomDelay=1",
                "--maxIdleConns=16",
                "--skipWAFIdentification",
            ]
            print("[gotestwaf] Running official wallarm/gotestwaf container...", flush=True)
            run_res = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
            combined_out = (run_res.stdout or "") + ("\n" + run_res.stderr if run_res.stderr else "")
            print(combined_out)

            json_reports = sorted(REPORT_DIR.glob("gotestwaf-report*.json"))
            report_json = json_reports[-1] if json_reports else None
            md_section = _extract_gotestwaf_markdown(combined_out, report_json)
            SCORECARD_MD.write_text(md_section, encoding="utf-8")
            print(f"[gotestwaf] Saved unmodified scorecard to {SCORECARD_MD}")
            return 0 if run_res.returncode == 0 else run_res.returncode
        finally:
            for p in reversed(procs):
                try:
                    p.terminate()
                    p.wait(timeout=3)
                except Exception:
                    try:
                        p.kill()
                    except Exception:
                        pass


if __name__ == "__main__":
    raise SystemExit(main())
