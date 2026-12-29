from __future__ import annotations

import json
import struct
import time
from pathlib import Path
from typing import Any, Dict

import httpx
import pytest
from fastapi.testclient import TestClient

from analyzer import (
    BOLADetector,
    GraphQLPolicy,
    HeuristicRuleEngine,
    LLMAdvisor,
    LLMConfig,
    OpenAPISchemaValidator,
    ThreatFeedManager,
    build_federated_export,
    inspect_protocol_payload,
    prepare_request,
    sign_federated_payload,
    verify_federated_signature,
)
from config import EngineConfig
from main import create_app


def _make_cfg(tmp_path: Path, **overrides: Any) -> EngineConfig:
    cfg = EngineConfig(
        environment="development",
        data_dir=tmp_path / "data",
        model_dir=tmp_path / "models",
        sdk_api_key="test-sdk-key",
        admin_api_key="test-admin-key",
        honeypot_api_key="test-hp-key",
        gateway_control_token="test-gw-token",
        jwt_secret="test-jwt-secret-v5-32bytes-minimum!",
        **overrides,
    )
    cfg.data_dir.mkdir(parents=True, exist_ok=True)
    cfg.model_dir.mkdir(parents=True, exist_ok=True)
    return cfg


def _encode_protobuf_string(field_num: int, text: str) -> bytes:
    raw = text.encode("utf-8")
    tag = (field_num << 3) | 2
    out = bytearray([tag])
    n = len(raw)
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    out.extend(raw)
    return bytes(out)


def _wrap_grpc_lpm(payload: bytes, compressed: int = 0) -> bytes:
    return struct.pack(">BI", compressed, len(payload)) + payload


def test_openapi_schema_validator_monitor_and_enforce() -> None:
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "Orders API", "version": "1.0.0"},
        "paths": {
            "/api/v1/orders/{order_id}": {
                "get": {
                    "parameters": [
                        {"name": "order_id", "in": "path", "required": True, "schema": {"type": "integer", "minimum": 1}},
                        {"name": "currency", "in": "query", "required": False, "schema": {"type": "string", "enum": ["USD", "EUR"]}},
                    ],
                    "responses": {"200": {"description": "ok"}},
                },
                "patch": {
                    "parameters": [
                        {"name": "order_id", "in": "path", "required": True, "schema": {"type": "integer"}},
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["quantity"],
                                    "additionalProperties": False,
                                    "properties": {
                                        "quantity": {"type": "integer"},
                                        "note": {"type": "string", "maxLength": 120},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "ok"}},
                },
            }
        },
    }
    validator = OpenAPISchemaValidator()
    count = validator.register_spec("orders", spec, mode="enforce")
    assert count == 1

    # Valid GET passes cleanly
    ok = validator.validate(service_name="orders", method="GET", path="/api/v1/orders/42", query_string="currency=USD")
    assert ok is not None and ok.valid

    # Undocumented shadow endpoint caught
    shadow = validator.validate(service_name="orders", method="GET", path="/api/v1/internal/debug")
    assert shadow is not None and not shadow.valid
    assert shadow.violations[0].violation_type == "undocumented_endpoint"

    # Disallowed method caught
    bad_method = validator.validate(service_name="orders", method="DELETE", path="/api/v1/orders/42")
    assert bad_method is not None and not bad_method.valid
    assert bad_method.violations[0].violation_type == "disallowed_method"

    # Invalid integer path param & invalid enum caught
    bad_param = validator.validate(service_name="orders", method="GET", path="/api/v1/orders/not-an-int", query_string="currency=BTC")
    assert bad_param is not None and not bad_param.valid
    assert len(bad_param.violations) == 2

    # Mass assignment (`is_admin: true`) & missing required caught
    mass = validator.validate(
        service_name="orders",
        method="PATCH",
        path="/api/v1/orders/42",
        body_preview=json.dumps({"quantity": 2, "is_admin": True}),
        content_type="application/json",
    )
    assert mass is not None and not mass.valid
    assert any(v.violation_type == "mass_assignment" for v in mass.violations)


def test_bola_detector_sequential_cardinality_and_probe_ratio() -> None:
    detector = BOLADetector(window_sec=60.0, distinct_id_threshold=10, sequential_threshold=5, probe_error_threshold=5)
    t0 = time.time()

    # Normal single-object access: never alerts
    for i in range(4):
        sig = detector.observe(
            service_name="billing",
            path="/api/v1/invoices/500",
            client_ip="10.0.0.5",
            auth_header="Bearer user-a-token",
            status_code=200,
            now=t0 + i,
        )
        assert sig is None

    # Sequential numeric IDOR enumeration with 200 responses
    detected_seq = None
    for i in range(8):
        sig = detector.observe(
            service_name="billing",
            path=f"/api/v1/invoices/{1000 + i}",
            client_ip="198.51.100.22",
            auth_header="Bearer attacker-seq",
            status_code=200,
            now=t0 + i,
        )
        if sig is not None:
            detected_seq = sig
            break
    assert detected_seq is not None and detected_seq.detected is True
    assert detected_seq.sequential_steps >= 5
    assert detected_seq.route_template == "/api/v1/invoices/{id}"

    # Authorization-probe 403/404 burst across non-sequential IDs
    detected_probe = None
    for idx, oid in enumerate((9010, 9055, 9120, 9201, 9333, 9499)):
        sig = detector.observe(
            service_name="billing",
            path=f"/api/v1/invoices/{oid}",
            client_ip="198.51.100.23",
            auth_header="Bearer attacker-probe",
            status_code=403,
            now=t0 + idx,
        )
        if sig is not None:
            detected_probe = sig
            break
    assert detected_probe is not None and detected_probe.auth_probe_ratio >= 0.9


def test_graphql_and_grpc_and_jsonrpc_protocol_parsers() -> None:
    engine = HeuristicRuleEngine()

    # 1. Benign GraphQL query -> 0% FP
    benign_gql = json.dumps({"query": "query GetUser($id: ID!) { user(id: $id) { id name email } }", "variables": {"id": "usr_42"}})
    prep_ok = prepare_request("POST", "/graphql", body_preview=benign_gql, content_type="application/json")
    assert prep_ok.protocol_result is not None and prep_ok.protocol_result.protocol == "graphql"
    assert prep_ok.protocol_result.finding is None
    assert engine.evaluate("POST", "/graphql", "", benign_gql, prepared=prep_ok) is None

    # 2. GraphQL deep nesting DoS
    deep_q = json.dumps({"query": "{ a { b { c { d { e { f { g { h { i { j } } } } } } } } } }"})
    prep_deep = prepare_request("POST", "/graphql", body_preview=deep_q, content_type="application/json", graphql_policy=GraphQLPolicy(max_depth=6))
    hit_deep = engine.evaluate("POST", "/graphql", "", deep_q, prepared=prep_deep)
    assert hit_deep is not None and hit_deep.rule_id == "protocol-graphql-depth"

    # 3. GraphQL alias amplification DoS
    aliases = " ".join(f"a{i}: user(id: {i}) {{ id }}" for i in range(15))
    alias_q = json.dumps({"query": f"query {{ {aliases} }}"})
    prep_alias = prepare_request("POST", "/graphql", body_preview=alias_q, content_type="application/json", graphql_policy=GraphQLPolicy(max_aliases=8))
    hit_alias = engine.evaluate("POST", "/graphql", "", alias_q, prepared=prep_alias)
    assert hit_alias is not None and hit_alias.rule_id == "protocol-graphql-aliases"

    # 4. GraphQL SQLi hidden inside variable string
    sqli_gql = json.dumps({"query": "query Search($q: String!) { search(q: $q) { id } }", "variables": {"q": "' UNION SELECT username,password FROM users--"}})
    prep_sqli = prepare_request("POST", "/graphql", body_preview=sqli_gql, content_type="application/json")
    hit_sqli = engine.evaluate("POST", "/graphql", "", sqli_gql, prepared=prep_sqli)
    assert hit_sqli is not None and hit_sqli.attack_type == "sqli"

    # 5. gRPC valid Protobuf with embedded SQLi payload extracted without breaking binary framing
    pb_attack = _wrap_grpc_lpm(_encode_protobuf_string(1, "alice") + _encode_protobuf_string(2, "' OR 1=1 UNION SELECT null--"))
    prep_grpc = prepare_request(
        "POST",
        "/orders.OrderService/GetOrder",
        body_preview=pb_attack.decode("latin1"),
        content_type="application/grpc+proto",
        raw_body_bytes=pb_attack,
    )
    assert prep_grpc.protocol_result is not None and prep_grpc.protocol_result.protocol == "grpc"
    hit_grpc = engine.evaluate("POST", "/orders.OrderService/GetOrder", "", "", prepared=prep_grpc)
    assert hit_grpc is not None and hit_grpc.attack_type == "sqli"

    # 6. gRPC benign Protobuf -> 0% FP
    pb_benign = _wrap_grpc_lpm(_encode_protobuf_string(1, "O'Brien") + _encode_protobuf_string(2, "order-2026-04"))
    prep_grpc_ok = prepare_request(
        "POST",
        "/orders.OrderService/GetOrder",
        body_preview=pb_benign.decode("latin1"),
        content_type="application/grpc",
        raw_body_bytes=pb_benign,
    )
    assert engine.evaluate("POST", "/orders.OrderService/GetOrder", "", "", prepared=prep_grpc_ok) is None

    # 7. gRPC malformed frame bomb
    bad_frame = struct.pack(">BI", 0, 50_000_000) + b"abc"
    res_bomb = inspect_protocol_payload(
        path="/orders.OrderService/GetOrder",
        content_type="application/grpc",
        raw_body_bytes=bad_frame,
    )
    assert res_bomb.finding is not None and res_bomb.finding.rule_id == "protocol-grpc-frame-oversize"


def test_generalized_path_lfi_canonicalization_and_zero_fp() -> None:
    engine = HeuristicRuleEngine()

    lfi_attacks = [
        ("GET", "/files/..%2f..%2fetc/passwd", ""),
        ("GET", "/download", "file=..;/etc/passwd"),
        ("GET", "/download", "file=....//....//etc/hosts"),
        ("GET", "/download", "file=%u002e%u002e%u2215etc%u2215passwd"),
        ("GET", "/download", r"file=..\windows\win.ini"),
        ("GET", "/download", "file=../WEB-INF/web.xml"),
    ]
    for m, p, q in lfi_attacks:
        assert engine.evaluate(m, p, q, "") is not None, f"Missed LFI: {p}?{q}"

    benign_cases = [
        ("GET", "/api/v1/users", "search=O'Brien"),
        ("POST", "/api/v1/notes", "", json.dumps({"code": "import helper from '../utils'; const x = 1;"})),
        ("GET", "/api/v1/articles", "title=Select+the+best+option+from+our+guide"),
    ]
    for item in benign_cases:
        m, p, q = item[0], item[1], item[2]
        b = item[3] if len(item) > 3 else ""
        assert engine.evaluate(m, p, q, b) is None, f"False positive on benign: {item}"


@pytest.mark.asyncio
async def test_llm_advisor_none_ollama_gemini_and_redos_gate() -> None:
    # 1. Default provider=none -> strict no-op, zero network calls
    disabled = LLMAdvisor(LLMConfig(provider="none"))
    assert disabled.enabled is False
    pm_none = await disabled.generate_postmortem({"id": 1, "service_name": "api"})
    assert pm_none["enabled"] is False
    sug_none = await disabled.suggest_virtual_patch({"id": 1, "service_name": "api"})
    assert sug_none["accepted"] is False

    # 2. Mocked local Ollama -> structured postmortem & ReDoS-safe pending_review draft
    def ollama_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        sys_msg = body["messages"][0]["content"]
        if "virtual patch" in sys_msg.lower():
            content = json.dumps(
                {
                    "name": "Block custom gadget",
                    "pattern": r"evil_gadget_v9\s*\(",
                    "rule_type": "rce",
                    "action": "block",
                    "severity": "critical",
                    "rationale": "Blocks custom gadget exploit",
                }
            )
        else:
            content = json.dumps(
                {
                    "summary": "Container crashed after memory exhaustion",
                    "root_cause": "Unbounded cache growth",
                    "impact": "1 replica restarted in 1.2s",
                    "severity_assessment": "high",
                    "remediation_steps": ["Cap cache memory budget", "Enable memory alert"],
                }
            )
        return httpx.Response(200, json={"message": {"content": content}})

    ollama_adv = LLMAdvisor(
        LLMConfig(provider="ollama", ollama_url="http://127.0.0.1:11434", ollama_model="llama3.2"),
        transport=httpx.MockTransport(ollama_handler),
    )
    pm = await ollama_adv.generate_postmortem({"id": 7, "service_name": "payments", "failure_reason": "OOMKill"})
    assert pm["enabled"] is True and pm["provider"] == "ollama"
    assert len(pm["remediation_steps"]) == 2

    draft = await ollama_adv.suggest_virtual_patch({"id": 7, "service_name": "payments"})
    assert draft["accepted"] is True
    assert draft["rule"]["status"] == "pending_review"
    assert draft["rule"]["active"] is False

    # 3. Mocked Gemini returning a catastrophic ReDoS pattern -> MUST BE REJECTED!
    def gemini_redos_handler(_request: httpx.Request) -> httpx.Response:
        bad = json.dumps({"name": "Bad ReDoS", "pattern": r"(a+)+$", "action": "block", "severity": "high"})
        return httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": bad}]}}]})

    gemini_adv = LLMAdvisor(
        LLMConfig(provider="gemini", gemini_api_key="fake-key"),
        transport=httpx.MockTransport(gemini_redos_handler),
    )
    rejected = await gemini_adv.suggest_virtual_patch({"id": 8, "service_name": "payments"})
    assert rejected["accepted"] is False
    assert "ReDoS" in rejected["reason"]


@pytest.mark.asyncio
async def test_federated_threat_export_and_peer_hmac_verification() -> None:
    bundle = build_federated_export(
        trapped_clients=[{"client_ip": "203.0.113.55", "expires_at": time.time() + 1200}],
        honeypot_logs=[{"client_ip": "203.0.113.55", "path": "/secret/user@corp.com", "body": "' UNION SELECT secret_email FROM users--"}],
        fmt="compact",
    )
    raw = json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")
    # Ensure strict PII/URL scrubbing (zero paths or emails leaked!)
    assert b"user@corp.com" not in raw
    assert b"/secret" not in raw
    assert bundle["count"] == 2  # 1 IP + 1 SHA-256 body fingerprint

    secret = "shared-peer-hmac-secret"
    sig = sign_federated_payload(raw, secret)
    assert verify_federated_signature(raw, sig, secret)
    assert not verify_federated_signature(raw, "0" * 64, secret)

    # STIX 2.1 bundle format check
    stix = build_federated_export(
        trapped_clients=[{"client_ip": "198.51.100.77", "expires_at": time.time() + 600}],
        honeypot_logs=[],
        fmt="stix",
    )
    assert stix["type"] == "bundle" and stix["spec_version"] == "2.1"
    assert len(stix["objects"]) == 1

    # Peer subscription with valid HMAC
    def peer_transport(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=raw, headers={"X-Aegis-Signature": sig})

    tfm = ThreatFeedManager(
        sources=[],
        peer_sources=["https://peer.aegis.local/api/v1/threat-intel/export"],
        peer_hmac_secret=secret,
        transport=httpx.MockTransport(peer_transport),
    )
    await tfm.refresh_async()
    assert tfm.check_ip("203.0.113.55") is not None
    assert tfm.check_payload_fingerprint("' UNION SELECT secret_email FROM users--") is not None


def test_engine_v5_endpoints_envoy_ebpf_rasp_schema_sandbox(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path, federated_export_enabled=True, federated_hmac_secret="hmac-sec-v5")
    app = create_app(cfg)
    sdk_hdr = {"X-Aegis-SDK-Key": "test-sdk-key"}
    adm_hdr = {"X-Aegis-Admin-Key": "test-admin-key"}

    with TestClient(app) as client:
        # Health reports v6.0.0
        h = client.get("/health").json()
        assert h["version"] == "6.0.0"

        # 1. Envoy ext_authz: clean request -> 200 ALLOW; SQLi -> 403 BLOCKED/HONEYPOT
        ok_resp = client.get(
            "/api/v1/ext_authz/api/v1/catalog",
            headers={**sdk_hdr, "X-Envoy-Original-Path": "/api/v1/catalog?page=1", "X-Aegis-Service": "catalog"},
        )
        assert ok_resp.status_code == 200
        assert ok_resp.headers["x-aegis-decision"] == "ALLOW"

        atk_resp = client.get(
            "/api/v1/ext_authz/api/v1/catalog",
            headers={**sdk_hdr, "X-Envoy-Original-Path": "/api/v1/catalog?q=' OR 1=1--", "X-Aegis-Service": "catalog"},
        )
        assert atk_resp.status_code == 403
        assert atk_resp.headers["x-aegis-decision"] in ("HONEYPOT", "BLOCKED")

        # 2. Register OpenAPI schema in enforce mode & block mass assignment via /api/v1/inspect
        spec = {
            "openapi": "3.0.3",
            "paths": {
                "/api/v1/profile": {
                    "post": {
                        "requestBody": {
                            "required": True,
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "additionalProperties": False,
                                        "properties": {"display_name": {"type": "string"}},
                                    }
                                }
                            },
                        },
                        "responses": {"200": {"description": "ok"}},
                    }
                }
            },
        }
        r_spec = client.post("/api/v1/schemas/users-api", json={"spec": spec, "mode": "enforce"}, headers=adm_hdr)
        assert r_spec.status_code == 200 and r_spec.json()["schema_mode"] == "enforce"

        r_mass = client.post(
            "/api/v1/inspect",
            headers=sdk_hdr,
            json={
                "client_ip": "10.1.2.3",
                "method": "POST",
                "path": "/api/v1/profile",
                "body_preview": json.dumps({"display_name": "Alice", "role": "superadmin"}),
                "content_type": "application/json",
                "service_name": "users-api",
            },
        )
        assert r_mass.status_code == 200
        assert r_mass.json()["decision"] == "BLOCKED"
        assert r_mass.json()["attack_type"] == "schema_violation"

        # 3. Falco & Cilium Tetragon eBPF runtime alert bridge
        falco_payload = {
            "rule": "Terminal shell in container",
            "priority": "Critical",
            "output": "A shell was spawned in a container (pod=payments-7f8b9)",
            "output_fields": {
                "k8s.pod.name": "payments-7f8b9",
                "k8s.pod.label.app": "payments",
                "proc.cmdline": "/bin/sh -i",
            },
        }
        r_falco = client.post("/api/v1/runtime/alerts", json=falco_payload, headers=sdk_hdr)
        assert r_falco.status_code == 200 and r_falco.json()["alert"]["source"] == "falco"

        tetragon_payload = {
            "process_exec": {
                "process": {
                    "binary": "/bin/bash",
                    "arguments": "-c cat /etc/shadow",
                    "pod": {"name": "orders-pod-1", "namespace": "prod", "pod_labels": {"app": "orders"}},
                }
            }
        }
        r_tet = client.post("/api/v1/runtime/alerts", json=tetragon_payload, headers=sdk_hdr)
        assert r_tet.status_code == 200 and r_tet.json()["alert"]["source"] == "tetragon"

        # 4. Code-Sink RASP event ingestion
        r_rasp = client.post(
            "/api/v1/rasp/events",
            headers=sdk_hdr,
            json={
                "service_name": "orders",
                "replica_id": "orders-1",
                "sdk": "node",
                "events": [
                    {
                        "sink_type": "sql",
                        "mode": "block",
                        "blocked": True,
                        "anomaly_type": "stacked_query",
                        "fingerprint": "SELECT * FROM users; DROP TABLE users",
                        "reason": "Unexpected stacked DDL statement at SQL driver sink",
                        "severity": "critical",
                    }
                ],
            },
        )
        assert r_rasp.status_code == 200 and r_rasp.json()["ingested"] == 1

        # 5. Federated threat-intel export returns signed STIX 2.1 bundle
        r_exp = client.get("/api/v1/threat-intel/export?format=stix", headers=adm_hdr)
        assert r_exp.status_code == 200
        assert r_exp.json()["type"] == "bundle"
        assert "x-aegis-signature" in r_exp.headers

        # 6. Full state includes all v5.0 collections
        st = client.get("/api/v1/state", headers=adm_hdr).json()
        assert len(st["schema_violations"]) >= 1
        assert len(st["runtime_alerts"]) >= 2
        assert len(st["rasp_events"]) >= 1

    # 7. Readonly Sandbox Mode blocks destructive mutations while permitting viewer token + sandbox probe
    ro_cfg = _make_cfg(tmp_path / "ro", readonly_demo=True)
    ro_app = create_app(ro_cfg)
    with TestClient(ro_app) as ro_client:
        tok_r = ro_client.post("/api/v1/auth/sandbox-token")
        assert tok_r.status_code == 200
        bearer = {"Authorization": f"Bearer {tok_r.json()['access_token']}"}

        # Read works
        assert ro_client.get("/api/v1/state", headers=bearer).status_code == 200
        # Safe probe works
        pr = ro_client.post(
            "/api/v1/sandbox/probe",
            headers=bearer,
            json={"method": "GET", "path": "/api/items", "query_string": "q=' UNION SELECT 1,2--"},
        )
        assert pr.status_code == 200 and pr.json()["decision"] in ("HONEYPOT", "BLOCKED")
        # Destructive mutation is blocked with 403
        mut = ro_client.post(
            "/api/v1/rules",
            headers=bearer,
            json={"name": "Blocked in demo", "pattern": "test_pattern"},
        )
        assert mut.status_code == 403
