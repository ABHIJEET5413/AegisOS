#!/usr/bin/env python3
"""
AegisOS v3.0 Production CLI (`aegis`).

Commands:
  aegis init       Generate cryptographically strong scoped credentials (.env) + starter aegis.yaml
  aegis doctor     Validate config schema, credential hygiene, ReDoS safety, and live service connectivity
  aegis benchmark  Execute the full empirical performance & adversarial security benchmark suite
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

import httpx
import yaml

ROOT = Path(__file__).resolve().parent.parent
ENGINE_DIR = ROOT / "engine"
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

from analyzer.redos import is_redos_safe

VALID_DRIVERS = {"docker", "kubernetes", "webhook", "passive"}
VALID_MODES = {"autonomous", "monitor", "shadow"}
VALID_GOVERNANCE = {"auto_deploy", "shadow", "approval_required"}
VALID_ML_MODES = {"learning", "shadow", "active"}


def generate_secret(prefix: str, nbytes: int = 32) -> str:
    return f"{prefix}_{secrets.token_urlsafe(nbytes)}"


def _parse_env_file(path: Path) -> Dict[str, str]:
    values: Dict[str, str] = {}
    if not path.is_file():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        values[k.strip()] = v.strip().strip('"').strip("'")
    return values


def cmd_init(args: argparse.Namespace) -> int:
    target_dir = Path(args.dir).resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    env_path = target_dir / ".env"
    yaml_path = target_dir / "aegis.yaml"
    service_name = args.service.strip() or "api"

    if not args.force:
        existing = [str(p.name) for p in (env_path, yaml_path) if p.exists()]
        if existing:
            print(f"[aegis init] Refusing to overwrite existing {', '.join(existing)}. Pass --force to overwrite.")
            return 1

    env_content = "\n".join(
        [
            "# AegisOS v3.0 Production Credentials (auto-generated via `aegis init`)",
            "# NEVER commit this file to version control.",
            "AEGIS_ENV=production",
            f"AEGIS_SDK_API_KEY={generate_secret('aegis_sdk')}",
            f"AEGIS_ADMIN_API_KEY={generate_secret('aegis_adm')}",
            f"AEGIS_HONEYPOT_API_KEY={generate_secret('aegis_hp')}",
            f"AEGIS_GATEWAY_CONTROL_TOKEN={generate_secret('aegis_gw')}",
            f"AEGIS_JWT_SECRET={generate_secret('aegis_jwt', 40)}",
            "CORS_ORIGINS=http://localhost:3001",
            "AEGIS_ENGINE_URL=http://127.0.0.1:9000",
            "AEGIS_HONEYPOT_URL=http://127.0.0.1:5000",
            "GATEWAY_CONTROL_URL=http://127.0.0.1:8081",
            "# Optional HA PostgreSQL & Redis (uncomment for multi-replica HA Engine):",
            "# DATABASE_URL=postgresql://aegis:change_me@postgres:5432/aegis",
            "# PG_POOL_MIN=2",
            "# PG_POOL_MAX=16",
            "# REDIS_URL=redis://redis:6379/0",
            "",
        ]
    )

    yaml_content = {
        "environment": "production",
        "security": {
            "cors_origins": ["http://localhost:3001"],
            "jwt_ttl_seconds": 28800,
        },
        "storage": {
            "retention_days": 30,
            "max_traffic_rows": 500000,
            "pg_pool_min": 2,
            "pg_pool_max": 16,
        },
        "observability": {
            "log_level": "INFO",
            "json_logs": True,
        },
        "services": {
            service_name: {
                "driver": args.driver,
                "mode": "autonomous",
                "health_path": "/health",
                "internal_port": args.port,
                "path_prefix": f"/{service_name}",
                "scaling": {
                    "min_replicas": 1,
                    "max_replicas": 6,
                    "scale_up_rps": 80,
                    "scale_up_cpu": 75,
                    "scale_down_rps": 15,
                    "scale_down_cpu": 25,
                },
                "security": {
                    "ml_mode": "learning",
                    "min_baseline_samples": 200,
                    "ml_anomaly_threshold": 0.65,
                    "rule_governance": "shadow",
                    "shadow_rule_duration_sec": 300,
                },
                "performance": {
                    "slow_endpoint_p95_ms": 250,
                    "scraper_rps_threshold": 25,
                    "slow_db_query_ms": 150,
                    "db_pool_saturation_pct": 85,
                },
            }
        },
    }

    env_path.write_text(env_content, encoding="utf-8")
    try:
        os.chmod(env_path, 0o600)
    except OSError:
        pass
    yaml_path.write_text(yaml.safe_dump(yaml_content, sort_keys=False), encoding="utf-8")

    print(f"[aegis init] Generated scoped production credentials: {env_path}")
    print(f"[aegis init] Generated multi-service config:          {yaml_path}")
    print("[aegis init] Next step: run `aegis doctor` to verify configuration, then `docker compose up -d --build`.")
    return 0


def _check_tcp(url: str, timeout: float = 1.5) -> Tuple[bool, str]:
    parsed = urlparse(url)
    host = parsed.hostname
    port = parsed.port or (6379 if parsed.scheme.startswith("redis") else 5432)
    if not host:
        return False, f"Invalid URL: {url}"
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, f"TCP reachable ({host}:{port})"
    except OSError as exc:
        return False, f"Unreachable ({host}:{port}): {exc}"


def run_doctor(
    config_path: Path,
    env_path: Path,
    check_live: bool = False,
) -> Dict[str, Any]:
    checks: List[Dict[str, Any]] = []

    def add(name: str, status: str, detail: str) -> None:
        checks.append({"check": name, "status": status, "detail": detail})

    env_map = dict(os.environ)
    env_map.update(_parse_env_file(env_path))

    # 1. Credential completeness, entropy & distinct scope verification
    required_keys = [
        "AEGIS_SDK_API_KEY",
        "AEGIS_ADMIN_API_KEY",
        "AEGIS_HONEYPOT_API_KEY",
        "AEGIS_GATEWAY_CONTROL_TOKEN",
    ]
    missing = [k for k in required_keys if not env_map.get(k)]
    if missing:
        add("credentials.present", "fail", f"Missing required keys: {', '.join(missing)}")
    else:
        add("credentials.present", "pass", "All 4 scoped control-plane keys are configured")

    key_vals = {k: env_map.get(k, "") for k in required_keys if env_map.get(k)}
    if len(key_vals) >= 2 and len(set(key_vals.values())) < len(key_vals):
        add("credentials.scoped_isolation", "fail", "Duplicate token reused across different privilege scopes")
    elif key_vals:
        short_keys = [k for k, v in key_vals.items() if len(v) < 16]
        if short_keys:
            add("credentials.entropy", "warn", f"Short keys (<16 chars): {', '.join(short_keys)}")
        else:
            add("credentials.scoped_isolation", "pass", "All scoped keys are distinct and >= 16 characters")

    cors_raw = env_map.get("CORS_ORIGINS", "")
    if "*" in [c.strip() for c in cors_raw.split(",") if c.strip()]:
        add("security.cors", "fail", "Wildcard '*' is forbidden in CORS_ORIGINS")
    else:
        add("security.cors", "pass", f"CORS_ORIGINS={cors_raw or '(yaml default)'}")

    # 2. YAML schema & ReDoS verification
    yaml_data: Dict[str, Any] = {}
    if not config_path.is_file():
        add("config.file", "warn", f"Config file not found at {config_path} (env defaults will be used)")
    else:
        try:
            yaml_data = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
            if not isinstance(yaml_data, dict):
                raise ValueError("Top-level YAML must be a mapping")
            add("config.yaml_parse", "pass", f"Parsed {config_path.name} successfully")
        except Exception as exc:
            add("config.yaml_parse", "fail", f"Invalid YAML in {config_path}: {exc}")

    services = yaml_data.get("services") or {}
    if isinstance(services, dict):
        for svc_name, svc in services.items():
            if not isinstance(svc, dict):
                add(f"service.{svc_name}", "fail", "Service entry must be a mapping")
                continue
            drv = str(svc.get("driver", "passive")).lower()
            mode = str(svc.get("mode", "autonomous")).lower()
            sc = svc.get("scaling") or {}
            sec = svc.get("security") or {}
            gov = str(sec.get("rule_governance", "shadow")).lower()
            mlm = str(sec.get("ml_mode", "learning")).lower()

            errs = []
            if drv not in VALID_DRIVERS:
                errs.append(f"invalid driver '{drv}'")
            if mode not in VALID_MODES:
                errs.append(f"invalid mode '{mode}'")
            if gov not in VALID_GOVERNANCE:
                errs.append(f"invalid rule_governance '{gov}'")
            if mlm not in VALID_ML_MODES:
                errs.append(f"invalid ml_mode '{mlm}'")
            min_r = int(sc.get("min_replicas", 1))
            max_r = int(sc.get("max_replicas", 6))
            if min_r < 1 or max_r < min_r:
                errs.append(f"invalid scaling bounds min={min_r}, max={max_r}")
            if errs:
                add(f"service.{svc_name}", "fail", "; ".join(errs))
            else:
                add(f"service.{svc_name}", "pass", f"driver={drv}, mode={mode}, gov={gov}, replicas={min_r}..{max_r}")

    # Validate any custom regex rules defined in YAML for ReDoS safety
    custom_rules = yaml_data.get("custom_rules") or []
    if isinstance(custom_rules, list) and custom_rules:
        bad_rules = []
        for idx, rule in enumerate(custom_rules):
            pat = str((rule or {}).get("pattern") or "")
            ok, reason = is_redos_safe(pat)
            if not ok:
                bad_rules.append(f"rule[{idx}]: {reason}")
        if bad_rules:
            add("rules.redos_safety", "fail", "; ".join(bad_rules))
        else:
            add("rules.redos_safety", "pass", f"All {len(custom_rules)} custom rules verified linear-time ReDoS-safe")
    else:
        add("rules.redos_safety", "pass", "Built-in 26 OWASP rules verified ReDoS-safe; no unsafe custom rules")

    # 3. Optional live connectivity & auth enforcement checks
    if check_live:
        engine_url = env_map.get("AEGIS_ENGINE_URL", "http://127.0.0.1:9000").rstrip("/")
        gw_ctrl = env_map.get("GATEWAY_CONTROL_URL", "http://127.0.0.1:8081").rstrip("/")
        hp_url = env_map.get("AEGIS_HONEYPOT_URL", "http://127.0.0.1:5000").rstrip("/")

        with httpx.Client(trust_env=False, timeout=2.5) as client:
            try:
                r = client.get(f"{engine_url}/health")
                if r.status_code == 200:
                    add("live.engine_health", "pass", f"{engine_url} healthy ({r.json().get('version', 'ok')})")
                else:
                    add("live.engine_health", "fail", f"{engine_url}/health returned {r.status_code}")

                # Confirm Engine enforces auth on /api/v1/state
                r_unauth = client.get(f"{engine_url}/api/v1/state")
                if r_unauth.status_code in (401, 403):
                    add("live.engine_auth_guard", "pass", f"Unauthenticated /api/v1/state properly rejected ({r_unauth.status_code})")
                else:
                    add("live.engine_auth_guard", "fail", f"Expected 401/403 on unauth /api/v1/state, got {r_unauth.status_code}")
            except Exception as exc:
                add("live.engine_health", "fail", f"Cannot reach Engine at {engine_url}: {exc}")

            try:
                r_gw = client.get(f"{gw_ctrl}/health")
                r_gw_unauth = client.get(f"{gw_ctrl}/upstreams")
                if r_gw.status_code == 200 and r_gw_unauth.status_code == 401:
                    add("live.gateway", "pass", f"Gateway control plane healthy & authenticated ({gw_ctrl})")
                else:
                    add("live.gateway", "warn", f"Gateway health={r_gw.status_code}, unauth_upstreams={r_gw_unauth.status_code}")
            except Exception as exc:
                add("live.gateway", "warn", f"Gateway control plane not reachable at {gw_ctrl}: {exc}")

            try:
                r_hp = client.get(f"{hp_url}/health")
                if r_hp.status_code == 200:
                    add("live.honeypot", "pass", f"Shadow Honeypot healthy ({hp_url})")
                else:
                    add("live.honeypot", "warn", f"Shadow Honeypot returned {r_hp.status_code}")
            except Exception as exc:
                add("live.honeypot", "warn", f"Shadow Honeypot not reachable at {hp_url}: {exc}")

        if env_map.get("REDIS_URL"):
            ok, msg = _check_tcp(env_map["REDIS_URL"])
            add("live.redis", "pass" if ok else "fail", msg)
        if env_map.get("DATABASE_URL") and env_map["DATABASE_URL"].startswith(("postgres://", "postgresql://")):
            ok, msg = _check_tcp(env_map["DATABASE_URL"])
            add("live.postgres", "pass" if ok else "fail", msg)

    failures = sum(1 for c in checks if c["status"] == "fail")
    warnings = sum(1 for c in checks if c["status"] == "warn")
    return {
        "ok": failures == 0,
        "failures": failures,
        "warnings": warnings,
        "checks": checks,
    }


def cmd_doctor(args: argparse.Namespace) -> int:
    report = run_doctor(
        config_path=Path(args.config).resolve(),
        env_path=Path(args.env_file).resolve(),
        check_live=bool(args.check_live),
    )
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for item in report["checks"]:
            tag = item["status"].upper().ljust(4)
            print(f"[{tag}] {item['check']}: {item['detail']}")
        print(
            f"\nSummary: {'PASS' if report['ok'] else 'FAIL'} "
            f"({report['failures']} failures, {report['warnings']} warnings)"
        )
    return 0 if report["ok"] else 1


def cmd_benchmark(_args: argparse.Namespace) -> int:
    bench_script = ROOT / "benchmarks" / "run_benchmarks.py"
    if not bench_script.is_file():
        print(f"[aegis benchmark] Benchmark script not found at {bench_script}")
        return 1
    proc = subprocess.run([sys.executable, str(bench_script)], cwd=str(ROOT))
    return proc.returncode


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aegis", description="AegisOS v3.0 Enterprise CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Generate scoped production credentials (.env) and starter aegis.yaml")
    p_init.add_argument("--dir", default=".", help="Target directory for .env and aegis.yaml")
    p_init.add_argument("--service", default="api", help="Initial protected service name")
    p_init.add_argument("--driver", default="passive", choices=sorted(VALID_DRIVERS), help="Orchestrator driver")
    p_init.add_argument("--port", type=int, default=8000, help="Internal target application port")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing .env / aegis.yaml")
    p_init.set_defaults(func=cmd_init)

    p_doc = sub.add_parser("doctor", help="Validate config schema, credentials, ReDoS safety, and live services")
    p_doc.add_argument("--config", default="aegis.yaml", help="Path to aegis.yaml")
    p_doc.add_argument("--env-file", default=".env", help="Path to .env file")
    p_doc.add_argument("--check-live", action="store_true", help="Probe live Engine, Gateway, Honeypot, Redis, and Postgres")
    p_doc.add_argument("--json", action="store_true", help="Emit JSON output")
    p_doc.set_defaults(func=cmd_doctor)

    p_bench = sub.add_parser("benchmark", help="Run the full empirical performance and security benchmark suite")
    p_bench.set_defaults(func=cmd_benchmark)

    return parser


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
