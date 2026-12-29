#!/usr/bin/env python3
"""
One-Command Full-Protocol External Standard WAF Benchmark Runner (wallarm/gotestwaf) for AegisOS v5.0.

Stands up a live full-protocol AegisOS v5.0 stack:
  - Authenticated AegisOS Engine v5.0 (per-payload block mode + GraphQL introspection guard)
  - Multi-protocol REST + GraphQL + HTTP/2 h2c gRPC backend target (zero SDK edits)
  - AegisOS Go Edge Gateway (gateway-go) in Zero-Code Edge Protection mode (h2c + 128 KB head + 16 KB tail peek)
  - Unmodified `wallarm/gotestwaf:latest` container probing REST, SOAP, XMLRPC, GraphQL, gRPC & false-positive corpora

Compiles `gateway-go` and `benchmarks/gotestwaf_target` via native `go` if available, or via
`golang:1.22` Docker image (zero Docker Hub pulls required when `golang:1.22` is cached).
Saves the unmodified GoTestWAF JSON report + formatted scorecard to `benchmarks/gotestwaf_scorecard.md`.

Usage:
    python benchmarks/run_gotestwaf.py
"""
from __future__ import annotations

import json
import os
import platform
import re
import shutil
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
BIN_DIR = ROOT / "benchmarks" / ".bin"
SCORECARD_MD = ROOT / "benchmarks" / "gotestwaf_scorecard.md"
REPORT_DIR = ROOT / "benchmarks" / "gotestwaf_reports"
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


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
            time.sleep(0.25)
    raise RuntimeError(f"Timed out waiting for {url}")


def ensure_go_binaries() -> tuple[Path, Path]:
    """Builds host-native `aegis-gateway` and `bench-target` binaries via local `go` or `golang:1.22` Docker."""
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    is_win = platform.system().lower().startswith("win")
    ext = ".exe" if is_win else ""
    gw_bin = BIN_DIR / f"aegis-gateway{ext}"
    tgt_bin = BIN_DIR / f"bench-target{ext}"

    goos = "windows" if is_win else ("darwin" if platform.system().lower() == "darwin" else "linux")
    mach = platform.machine().lower()
    goarch = "arm64" if mach in ("arm64", "aarch64") else "amd64"

    if shutil.which("go"):
        subprocess.run(
            ["go", "build", "-o", str(gw_bin), "./cmd/aegis-gateway"],
            cwd=str(ROOT / "gateway-go"),
            check=True,
        )
        subprocess.run(
            ["go", "build", "-o", str(tgt_bin), "../benchmarks/gotestwaf_target/main.go"],
            cwd=str(ROOT / "gateway-go"),
            check=True,
        )
        return gw_bin, tgt_bin

    # Cross-compile cleanly inside golang:1.22 Docker container
    root_mount = str(ROOT.resolve()).replace("\\", "/")
    cmd = [
        "docker",
        "run",
        "--rm",
        "-v",
        f"{root_mount}:/work",
        "-v",
        "aegis-gomod:/go/pkg/mod",
        "-w",
        "/work/gateway-go",
        "-e",
        f"GOOS={goos}",
        "-e",
        f"GOARCH={goarch}",
        "-e",
        "CGO_ENABLED=0",
        "golang:1.22",
        "sh",
        "-c",
        f"go build -o /work/benchmarks/.bin/aegis-gateway{ext} ./cmd/aegis-gateway && "
        f"go build -o /work/benchmarks/.bin/bench-target{ext} /work/benchmarks/gotestwaf_target/main.go",
    ]
    print(f"[gotestwaf] Building native {goos}/{goarch} binaries for gateway-go + multi-protocol target...", flush=True)
    subprocess.run(cmd, check=True, timeout=180)
    return gw_bin, tgt_bin


def _extract_gotestwaf_markdown(raw_stdout: str, report_json_path: Path | None) -> str:
    """Builds a completely unmodified Markdown section directly from GoTestWAF's JSON & CLI output."""
    lines: List[str] = [
        "## 5. External Open-Source WAF Benchmark (`wallarm/gotestwaf` — Unmodified Full-Protocol Live Output)",
        "",
        "> Executed live against **AegisOS v7.0** (**Go Edge Gateway `gateway-go`** with embedded **Coraza WAF v3 + Official OWASP CRS v4 (PL1)**, In-Process Go Layer-2, JA4/JA4H fingerprinting, RFC HTTP method hygiene, HTTP/2 `h2c`, and dual-window 128 KB head / 16 KB tail peek -> Authenticated Engine v7.0 in per-payload `block` mode -> Multi-Protocol REST + GraphQL + gRPC target).",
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

    kept_lines: List[str] = []
    for raw_ln in ANSI_RE.sub("", raw_stdout).replace("\r", "\n").splitlines():
        if raw_ln.lstrip().startswith("Sending requests...") or "% [" in raw_ln:
            continue
        if not raw_ln.strip() and kept_lines and not kept_lines[-1].strip():
            continue
        kept_lines.append(raw_ln)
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

    docker_ok = subprocess.run(["docker", "info"], capture_output=True, text=True)
    if docker_ok.returncode != 0:
        print("[gotestwaf] ERROR: Docker is unavailable. Start Docker and re-run.", file=sys.stderr)
        return 1

    gw_bin, tgt_bin = ensure_go_binaries()

    eng_port = _free_port()
    app_port = _free_port()
    gw_port = _free_port()
    gw_ctrl_port = _free_port()

    sdk_key = "gtw-live-sdk-key-01"
    admin_key = "gtw-live-admin-key-02"
    hp_key = "gtw-live-hp-key-03"
    gw_token = "gtw-live-gw-token-04"

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        tmp_path = Path(tmp)
        cfg_yaml = tmp_path / "aegis_gotestwaf.yaml"
        cfg_yaml.write_text(
            "environment: production\n"
            "services:\n"
            "  gotestwaf-target:\n"
            "    driver: passive\n"
            "    security:\n"
            "      default_action: block\n"
            "      ml_mode: learning\n"
            "      bola_enabled: false\n"
            "      graphql_block_introspection: true\n"
            "      graphql_max_depth: 6\n"
            "      graphql_max_aliases: 10\n"
            "      graphql_max_batch_size: 5\n"
            "    performance:\n"
            "      scraper_rps_threshold: 100000\n",
            encoding="utf-8",
        )
        procs: List[subprocess.Popen[Any]] = []
        try:
            print(f"[gotestwaf] Starting AegisOS Engine v7.0 on :{eng_port}...", flush=True)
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

            print(f"[gotestwaf] Starting multi-protocol REST + GraphQL + gRPC (h2c) target on :{app_port}...", flush=True)
            p_app = subprocess.Popen(
                [str(tgt_bin)],
                env=_clean_env({"TARGET_PORT": str(app_port)}),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            procs.append(p_app)
            _wait_http(f"http://127.0.0.1:{app_port}/health")

            routes_json = json.dumps(
                [
                    {
                        "service": "gotestwaf-target",
                        "path_prefix": "/",
                        "inline_protect": True,
                        "h2c_upstream": True,
                        "upstreams": [{"id": "target-1", "url": f"http://127.0.0.1:{app_port}"}],
                    }
                ]
            )
            print(f"[gotestwaf] Starting AegisOS Go Edge Gateway v7.0 (Adaptive Coraza CRS v4 + In-Process Go L2) on 0.0.0.0:{gw_port}...", flush=True)
            p_gw = subprocess.Popen(
                [str(gw_bin)],
                env=_clean_env(
                    {
                        "AEGIS_ENV": "production",
                        "GATEWAY_HOST": "0.0.0.0",
                        "GATEWAY_PORT": str(gw_port),
                        "GATEWAY_CONTROL_HOST": "127.0.0.1",
                        "GATEWAY_CONTROL_PORT": str(gw_ctrl_port),
                        "AEGIS_GATEWAY_CONTROL_TOKEN": gw_token,
                        "AEGIS_ENGINE_URL": f"http://127.0.0.1:{eng_port}",
                        "AEGIS_SDK_API_KEY": sdk_key,
                        "GATEWAY_INLINE_PROTECT": "true",
                        "AEGIS_CRS_ENABLED": "true",
                        "AEGIS_CRS_PARANOIA_LEVEL": "1",
                        # GoTestWAF replays all 681 attacks AND all 141 false-pos texts from a single container IP,
                        # so stateless PL1 is tested here (just like default_action=block instead of IP trapping);
                        # stateful Adaptive PL1->PL2/PL3 escalation is evaluated separately in run_unseen_eval.py.
                        "AEGIS_CRS_ADAPTIVE_PL": "false",
                        "AEGIS_CRS_ANOMALY_THRESHOLD": "5",
                        "AEGIS_IN_PROCESS_L2": "true",
                        "AEGIS_BOLA_ENABLED": "false",
                        "AEGIS_CRS_ACTION": "block",
                        "AEGIS_FAIL_MODE": "open",
                        "AEGIS_ENABLE_H2C": "true",
                        "AEGIS_INSPECT_TIMEOUT_MS": "500",
                        "AEGIS_RATE_LIMIT_RPM": "100000",
                        "AEGIS_MAX_INSPECT_BYTES": "131072",
                        "AEGIS_TAIL_INSPECT_BYTES": "16384",
                        "MAX_BODY_BYTES": "10485760",
                        "AEGIS_ROUTES": routes_json,
                    }
                ),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            procs.append(p_gw)
            _wait_http(f"http://127.0.0.1:{gw_ctrl_port}/health")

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
                f"--graphqlURL=http://host.docker.internal:{gw_port}/graphql",
                f"--grpcPort={gw_port}",
                "--wafName=AegisOS-v7.0-Go-Edge-Coraza",
                "--noEmailReport",
                "--reportFormat=json",
                "--reportName=gotestwaf-report",
                "--reportPath=/app/reports",
                "--blockStatusCodes=403",
                "--passStatusCodes=200",
                "--workers=6",
                "--sendDelay=1",
                "--randomDelay=1",
                "--maxIdleConns=16",
                "--skipWAFIdentification",
            ]
            print("[gotestwaf] Running official wallarm/gotestwaf (REST + SOAP + XMLRPC + GraphQL + gRPC + False-Pos)...", flush=True)
            run_res = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
            combined_out = (run_res.stdout or "") + ("\n" + run_res.stderr if run_res.stderr else "")
            print(combined_out)

            json_reports = sorted(REPORT_DIR.glob("gotestwaf-report*.json"))
            report_json = json_reports[-1] if json_reports else None
            md_section = _extract_gotestwaf_markdown(combined_out, report_json)
            SCORECARD_MD.write_text(md_section, encoding="utf-8")
            print(f"[gotestwaf] Saved unmodified full-protocol scorecard to {SCORECARD_MD}")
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
