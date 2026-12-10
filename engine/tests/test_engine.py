from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ENGINE_ROOT = Path(__file__).resolve().parent.parent
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from analyzer import (
    AdaptiveImmunityExtractor,
    HeuristicRuleEngine,
    PerServiceMLManager,
    is_redos_safe,
)
from config import EngineConfig, ServiceConfig
from executor.drivers import WebhookDriver
from main import create_app
from monitor import TelemetryMonitor, normalize_route


def _make_test_config(tmp: Path, **overrides) -> EngineConfig:
    cfg = EngineConfig(
        environment="production",
        data_dir=tmp / "data",
        model_dir=tmp / "models",
        sdk_api_key="test-sdk-key-secret-01",
        admin_api_key="test-admin-key-secret-02",
        honeypot_api_key="test-honeypot-key-secret-03",
        gateway_control_token="test-gw-token-04",
        jwt_secret="test-jwt-signing-secret-05",
        cors_origins=["http://localhost:3001"],
        **overrides,
    )
    cfg.data_dir.mkdir(parents=True, exist_ok=True)
    cfg.model_dir.mkdir(parents=True, exist_ok=True)
    return cfg


def test_fail_closed_security_in_production():
    cfg = EngineConfig(environment="production", sdk_api_key="", admin_api_key="", honeypot_api_key="")
    with pytest.raises(RuntimeError, match="Fail-closed security error"):
        cfg.validate_security()

    dev_cfg = EngineConfig(environment="development")
    dev_cfg.validate_security()
    assert dev_cfg.sdk_api_key.startswith("dev_sdk_")
    assert dev_cfg.admin_api_key.startswith("dev_adm_")
    assert dev_cfg.honeypot_api_key.startswith("dev_hp_")


def test_redos_safety_and_benign_edge_cases():
    # Reject dangerous ReDoS patterns
    for dangerous in (r"(a+)+$", r"(a*)*b", r"(\w+\s?)+", r"(foo)\1", r"(?<=abc)def", r".*.*.*foo"):
        safe, _ = is_redos_safe(dangerous)
        assert not safe, f"Dangerous pattern should have been rejected: {dangerous}"

    # Accept linear-time patterns
    safe, _ = is_redos_safe(r"union\s+select\s+username")
    assert safe

    # Benign edge cases MUST NOT trigger false positives on HeuristicRuleEngine
    rules = HeuristicRuleEngine()
    benign_cases = [
        ("GET", "/api/v1/customers", "search=O'Brien", ""),
        ("GET", "/api/v1/customers", "name=McDonald's+Holdings", ""),
        ("POST", "/graphql", "", '{"query":"query GetUser($id: ID!) { user(id: $id) { id email } }"}'),
        (
            "POST",
            "/api/v1/webhooks",
            "",
            '{"note":"Select your preferred plan or contact O\'Connor","jwt":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"}',
        ),
    ]
    for m, p, q, b in benign_cases:
        assert rules.evaluate(m, p, q, b) is None, f"False positive on benign input: {m} {p}?{q} {b}"

    # Real OWASP attacks MUST be caught
    attacks = [
        ("GET", "/api/v1/items", "q=' OR 1=1 --", ""),
        ("GET", "/api/v1/items", "q=1 UNION SELECT email,password FROM users", ""),
        ("GET", "/api/v1/items", "q=<script>alert(1)</script>", ""),
        ("GET", "/api/v1/files", "path=../../../../etc/passwd", ""),
        ("GET", "/api/v1/proxy", "url=http://169.254.169.254/latest/meta-data/", ""),
        ("POST", "/api/v1/users", "", '{"email":{"$ne":null}}'),
        ("GET", "/api/v1/render", "tpl={{config.items()}}", ""),
    ]
    for m, p, q, b in attacks:
        assert rules.evaluate(m, p, q, b) is not None, f"Missed OWASP attack: {m} {p}?{q} {b}"


def test_route_normalization_and_bounded_monitor():
    assert normalize_route("/api/v1/users/48291/invoices/550e8400-e29b-41d4-a716-446655440000") == "/api/v1/users/{id}/invoices/{uuid}"
    assert normalize_route("/blobs/9f86d081884c7d659a2feaa0c55ad015") == "/blobs/{hash}"

    mon = TelemetryMonitor(max_tracked_clients=5, client_idle_ttl_sec=1.0)
    old_ts = time.time() - 5.0
    for i in range(8):
        mon.record_request(
            {
                "service_name": "billing",
                "client_ip": f"10.0.0.{i}",
                "method": "GET",
                "path": f"/api/v1/invoices/{i}",
                "status_code": 200,
                "latency_ms": 12.0,
                "decision": "NORMAL",
                "timestamp": old_ts,
            }
        )
    evicted = mon.evict_stale_clients()
    assert evicted >= 8
    assert mon.get_endpoint_stats("billing")[0]["path"] == "/api/v1/invoices/{id}"


def test_scoped_auth_jwt_governance_and_db_health():
    with tempfile.TemporaryDirectory() as tmp:
        cfg = _make_test_config(Path(tmp))
        svc = ServiceConfig.from_dict(
            "payments-api",
            {
                "driver": "passive",
                "security": {
                    "ml_mode": "learning",
                    "min_baseline_samples": 30,
                    "rule_governance": "approval_required",
                },
            },
        )
        cfg.services["payments-api"] = svc
        app = create_app(cfg)

        with TestClient(app) as client:
            # 1. Unauthenticated requests MUST fail with 401
            assert client.post("/api/v1/inspect", json={"path": "/a"}).status_code == 401
            assert client.post("/api/v1/telemetry", json={"events": []}).status_code == 401
            assert client.get("/api/v1/state").status_code == 401
            assert client.get("/api/v1/rules").status_code == 401
            assert client.post("/api/v1/honeypot/events", json={"path": "/a"}).status_code == 401

            # 2. Cross-scope key isolation
            assert client.get("/api/v1/state", headers={"X-Aegis-SDK-Key": cfg.sdk_api_key}).status_code == 401
            assert client.post(
                "/api/v1/inspect",
                json={"path": "/a"},
                headers={"X-Aegis-Honeypot-Key": cfg.honeypot_api_key},
            ).status_code == 401

            # 3. Admin JWT login flow
            bad_login = client.post("/api/v1/auth/login", json={"api_key": "wrong"})
            assert bad_login.status_code == 401
            login = client.post("/api/v1/auth/login", json={"api_key": cfg.admin_api_key})
            assert login.status_code == 200
            jwt_token = login.json()["access_token"]
            admin_hdrs = {"Authorization": f"Bearer {jwt_token}"}
            sdk_hdrs = {"X-Aegis-SDK-Key": cfg.sdk_api_key}
            hp_hdrs = {"X-Aegis-Honeypot-Key": cfg.honeypot_api_key}

            assert client.get("/api/v1/state", headers=admin_hdrs).status_code == 200

            # 4. ReDoS manual rule rejected with 400
            bad_rule = client.post(
                "/api/v1/rules",
                json={"name": "Bad ReDoS", "pattern": r"(a+)+$", "action": "block"},
                headers=admin_hdrs,
            )
            assert bad_rule.status_code == 400

            # 5. Feed 35 real normal requests -> auto-trains per-service IsolationForest baseline!
            normal_events = [
                {
                    "client_ip": f"10.1.0.{(i % 10) + 1}",
                    "method": "GET",
                    "path": f"/api/v1/invoices/{i}",
                    "query_string": "currency=USD",
                    "status_code": 200,
                    "latency_ms": 14.2,
                    "decision": "NORMAL",
                    "header_count": 7,
                }
                for i in range(35)
            ]
            t_res = client.post(
                "/api/v1/telemetry",
                json={"service_name": "payments-api", "replica_id": "pay-1", "events": normal_events},
                headers=sdk_hdrs,
            )
            assert t_res.status_code == 200
            time.sleep(0.8)  # allow off-loop background auto-train to complete
            ml_st = client.get("/api/v1/ml/payments-api/status", headers=admin_hdrs).json()
            assert ml_st["loaded"] is True
            assert ml_st["mode"] == "active"
            assert ml_st["training_samples"] >= 30

            # 6. Adaptive Immunity Governance (`approval_required`) -> queues pending -> admin approves -> blocks!
            hp_res = client.post(
                "/api/v1/honeypot/events",
                json={
                    "service_name": "payments-api",
                    "client_ip": "198.51.100.44",
                    "method": "GET",
                    "path": "/api/v1/invoices",
                    "query_string": "search=1 UNION SELECT secret,token FROM vault_keys",
                    "trap_reason": "SQLi",
                    "canary_exfiltration_detected": True,
                },
                headers=hp_hdrs,
            )
            assert hp_res.status_code == 200
            pending_rule = hp_res.json()["deployed_rule"]
            assert pending_rule is not None
            assert pending_rule["status"] == "pending_approval"

            # Approve via Admin API -> hot-promoted to ACTIVE
            ap_res = client.post(f"/api/v1/rules/{pending_rule['id']}/approve", headers=admin_hdrs)
            assert ap_res.status_code == 200
            assert ap_res.json()["rule"]["status"] == "active"

            # Subsequent identical payload from new IP is now BLOCKED!
            insp = client.post(
                "/api/v1/inspect",
                json={
                    "service_name": "payments-api",
                    "client_ip": "198.51.100.99",
                    "method": "GET",
                    "path": "/api/v1/invoices",
                    "query_string": "search=1 UNION SELECT secret,token FROM vault_keys",
                },
                headers=sdk_hdrs,
            )
            assert insp.status_code == 200
            assert insp.json()["decision"] == "BLOCKED"

            # 7. Real DB Health telemetry + Prometheus /metrics
            db_res = client.post(
                "/api/v1/db/telemetry",
                json={
                    "service_name": "payments-api",
                    "replica_id": "pay-1",
                    "queries": [
                        {
                            "db_type": "postgres",
                            "operation": "SELECT",
                            "query_fingerprint": "SELECT * FROM ledger WHERE account_id = $1",
                            "duration_ms": 285.4,
                            "pool_total": 20,
                            "pool_active": 18,
                            "pool_idle": 2,
                            "pool_waiting": 3,
                        }
                    ],
                },
                headers=sdk_hdrs,
            )
            assert db_res.status_code == 200
            db_health = client.get("/api/v1/db/health?service_name=payments-api", headers=admin_hdrs).json()
            assert db_health["slow_query_count"] == 1
            assert db_health["pools"][0]["saturation_pct"] == 90.0

            prom = client.get("/metrics")
            assert prom.status_code == 200
            assert "aegis_requests_total" in prom.text
            assert "aegis_db_slow_queries_total" in prom.text
            assert "aegis_canary_exfiltrations_total" in prom.text


def test_webhook_driver_hmac_signature():
    received = {}

    class HookHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            received["sig"] = self.headers.get("X-Aegis-Signature-256")
            received["event"] = self.headers.get("X-Aegis-Event")
            received["raw"] = raw
            resp = json.dumps({"replica_id": "ecs-task-2", "url": "http://10.0.0.2:8000"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

        def log_message(self, fmt, *args):
            pass

    srv = HTTPServer(("127.0.0.1", 0), HookHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        secret = "super-webhook-hmac-secret"
        svc = ServiceConfig(
            name="orders-ecs",
            driver="webhook",
            webhook_url=f"http://127.0.0.1:{port}/hook",
            webhook_secret=secret,
        )
        driver = WebhookDriver()
        replicas = {}
        rep = asyncio.run(driver.scale_up(svc, replicas))
        asyncio.run(driver.close())
        assert rep is not None
        assert rep.replica_id == "ecs-task-2"
        expected_sig = "sha256=" + hmac.new(secret.encode(), received["raw"], hashlib.sha256).hexdigest()
        assert hmac.compare_digest(received["sig"], expected_sig)
        assert received["event"] == "scale_up"
    finally:
        srv.shutdown()
