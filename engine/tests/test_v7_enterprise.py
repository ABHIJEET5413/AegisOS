"""
AegisOS v7.0 Enterprise Control-Plane Test Suite:
  - 4-role Multi-Tenant RBAC (viewer | secops | sre | admin + allowed_services tenant isolation)
  - Zero-dependency RFC 8017 RS256 OIDC/JWKS verification (valid, wrong iss/aud, expired, tampered sig)
  - Tamper-evident SHA-256 hash-chained audit logs (/api/v1/audit/logs, /api/v1/audit/verify)
  - In-Process Go Layer-2 sync endpoints (/api/v1/ml/{svc}/snapshot, /api/v1/schemas/{svc}/spec)
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ENGINE_DIR = Path(__file__).resolve().parents[1]
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

from config import EngineConfig
from main import create_app


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _generate_test_rsa_keypair() -> tuple[int, int, int]:
    """Deterministic small-but-valid 1024-bit RSA keypair (fast Miller-Rabin, zero external deps)."""
    def _is_prime(n: int) -> bool:
        if n < 2:
            return False
        for small in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
            if n == small:
                return True
            if n % small == 0:
                return False
        d, s = n - 1, 0
        while d % 2 == 0:
            d //= 2
            s += 1
        for a in (2, 3, 5, 7, 11, 13, 17):
            x = pow(a, d, n)
            if x == 1 or x == n - 1:
                continue
            for _ in range(s - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False
        return True

    def _next_prime(start: int) -> int:
        cand = start | 1
        while not _is_prime(cand):
            cand += 2
        return cand

    # 512-bit deterministic primes -> 1024-bit modulus (128 bytes > 64-byte RS256 DigestInfo + padding)
    p = _next_prime((1 << 511) + 0x13579BDF2468ACE1)
    q = _next_prime((1 << 511) + 0x9876543210FEDCBA)
    n = p * q
    e = 65537
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    return n, e, d


def _sign_rs256_jwt(payload: dict, n: int, d: int, kid: str = "test-kid-1") -> str:
    header = {"alg": "RS256", "typ": "JWT", "kid": kid}
    h_b64 = _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")

    k = (n.bit_length() + 7) // 8
    der_prefix = bytes.fromhex("3031300d060960864801650304020105000420")
    digest = hashlib.sha256(signing_input).digest()
    t = der_prefix + digest
    ps = b"\xff" * (k - len(t) - 3)
    em = b"\x00\x01" + ps + b"\x00" + t
    m = int.from_bytes(em, "big")
    sig_int = pow(m, d, n)
    sig_bytes = sig_int.to_bytes(k, "big")
    return f"{h_b64}.{p_b64}.{_b64url(sig_bytes)}"


def _make_enterprise_config(tmp_path: Path) -> EngineConfig:
    cfg = EngineConfig(
        environment="development",
        data_dir=tmp_path / "data",
        model_dir=tmp_path / "models",
        sdk_api_key="sdk-v7-test-key",
        admin_api_key="admin-v7-test-key",
        honeypot_api_key="hp-v7-test-key",
        gateway_control_token="gw-v7-test-token",
        jwt_secret="jwt-v7-test-secret-0123456789",
        oidc_issuer="https://idp.aegisos.local",
        oidc_audience="aegis-war-room",
        oidc_role_claim="roles",
        oidc_services_claim="services",
        rbac_keys={
            "viewer-key": {"role": "viewer", "subject": "alice-viewer", "allowed_services": ["*"]},
            "secops-billing-key": {
                "role": "secops",
                "subject": "bob-secops",
                "allowed_services": ["billing"],
            },
            "sre-orders-key": {
                "role": "sre",
                "subject": "carol-sre",
                "allowed_services": ["orders"],
            },
        },
    )
    cfg.data_dir.mkdir(parents=True, exist_ok=True)
    cfg.model_dir.mkdir(parents=True, exist_ok=True)
    return cfg


def test_rbac_four_roles_and_multi_tenant_isolation(tmp_path: Path) -> None:
    app = create_app(_make_enterprise_config(tmp_path))
    with TestClient(app) as client:
        # Health advertises v7.0 + RBAC roles
        h = client.get("/health").json()
        assert h["version"] == "7.0.0"
        assert set(h["rbac_roles"]) == {"viewer", "secops", "sre", "admin"}

        # 1. Viewer can read state & /auth/me, but gets 403 on all mutations
        me_v = client.get("/api/v1/auth/me", headers={"X-Aegis-Admin-Key": "viewer-key"})
        assert me_v.status_code == 200
        assert me_v.json()["role"] == "viewer"
        assert client.get("/api/v1/state", headers={"X-Aegis-Admin-Key": "viewer-key"}).status_code == 200
        assert (
            client.post(
                "/api/v1/rules",
                headers={"X-Aegis-Admin-Key": "viewer-key"},
                json={"name": "v-block", "pattern": r"evil_probe_123", "service_name": "billing"},
            ).status_code
            == 403
        )
        assert (
            client.put(
                "/api/v1/services/billing",
                headers={"X-Aegis-Admin-Key": "viewer-key"},
                json={"mode": "enforce"},
            ).status_code
            == 403
        )

        # 2. SecOps (tenant-scoped to `billing`): can create rule for `billing`,
        #    403 for `orders`, and 403 on SRE infra update
        r_ok = client.post(
            "/api/v1/rules",
            headers={"X-Aegis-Admin-Key": "secops-billing-key"},
            json={"name": "billing-rule", "pattern": r"bad_billing_token", "service_name": "billing"},
        )
        assert r_ok.status_code == 200, r_ok.text
        r_cross = client.post(
            "/api/v1/rules",
            headers={"X-Aegis-Admin-Key": "secops-billing-key"},
            json={"name": "orders-rule", "pattern": r"bad_orders_token", "service_name": "orders"},
        )
        assert r_cross.status_code == 403
        r_sre_denied = client.put(
            "/api/v1/services/billing",
            headers={"X-Aegis-Admin-Key": "secops-billing-key"},
            json={"mode": "enforce"},
        )
        assert r_sre_denied.status_code == 403

        # 3. SRE (tenant-scoped to `orders`): can update `orders` service policy,
        #    403 on `billing`, and 403 on SecOps rule creation
        s_ok = client.put(
            "/api/v1/services/orders",
            headers={"X-Aegis-Admin-Key": "sre-orders-key"},
            json={"mode": "enforce"},
        )
        assert s_ok.status_code == 200, s_ok.text
        s_cross = client.put(
            "/api/v1/services/billing",
            headers={"X-Aegis-Admin-Key": "sre-orders-key"},
            json={"mode": "enforce"},
        )
        assert s_cross.status_code == 403
        s_rule_denied = client.post(
            "/api/v1/rules",
            headers={"X-Aegis-Admin-Key": "sre-orders-key"},
            json={"name": "sre-rule", "pattern": r"sre_probe", "service_name": "orders"},
        )
        assert s_rule_denied.status_code == 403

        # 4. RBAC key login exchanges into scoped JWT carrying role & allowed_services
        login = client.post("/api/v1/auth/login", json={"api_key": "secops-billing-key"})
        assert login.status_code == 200
        body = login.json()
        assert body["role"] == "secops"
        assert body["allowed_services"] == ["billing"]
        me_jwt = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {body['access_token']}"})
        assert me_jwt.status_code == 200
        assert me_jwt.json()["role"] == "secops"
        assert me_jwt.json()["auth_method"] == "jwt"


def test_oidc_jwks_rs256_verification_and_rejection(tmp_path: Path) -> None:
    app = create_app(_make_enterprise_config(tmp_path))
    n, e, d = _generate_test_rsa_keypair()
    n_bytes = n.to_bytes((n.bit_length() + 7) // 8, "big")
    e_bytes = e.to_bytes((e.bit_length() + 7) // 8, "big")
    app.state.auth.register_jwks_for_testing(
        {"keys": [{"kty": "RSA", "kid": "test-kid-1", "use": "sig", "alg": "RS256", "n": _b64url(n_bytes), "e": _b64url(e_bytes)}]}
    )

    now = int(time.time())
    valid_jwt = _sign_rs256_jwt(
        {
            "iss": "https://idp.aegisos.local",
            "aud": "aegis-war-room",
            "sub": "sso-user-42",
            "email": "secops@corp.example",
            "roles": ["viewer", "secops"],
            "services": ["payments"],
            "iat": now - 10,
            "exp": now + 600,
        },
        n,
        d,
    )
    wrong_aud_jwt = _sign_rs256_jwt(
        {
            "iss": "https://idp.aegisos.local",
            "aud": "wrong-audience",
            "sub": "sso-user-42",
            "roles": ["admin"],
            "exp": now + 600,
        },
        n,
        d,
    )
    expired_jwt = _sign_rs256_jwt(
        {
            "iss": "https://idp.aegisos.local",
            "aud": "aegis-war-room",
            "sub": "sso-user-42",
            "roles": ["admin"],
            "exp": now - 60,
        },
        n,
        d,
    )
    # Tamper payload keeping original signature
    parts = valid_jwt.split(".")
    forged_payload = _b64url(
        json.dumps(
            {
                "iss": "https://idp.aegisos.local",
                "aud": "aegis-war-room",
                "sub": "attacker",
                "roles": ["admin"],
                "exp": now + 600,
            },
            separators=(",", ":"),
        ).encode("utf-8")
    )
    tampered_jwt = f"{parts[0]}.{forged_payload}.{parts[2]}"

    with TestClient(app) as client:
        me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {valid_jwt}"})
        assert me.status_code == 200, me.text
        assert me.json()["subject"] == "secops@corp.example"
        assert me.json()["role"] == "secops"
        assert me.json()["allowed_services"] == ["payments"]
        assert me.json()["auth_method"] == "oidc"

        # Authorized mutation on `payments` succeeds; cross-tenant `orders` is 403
        assert (
            client.post(
                "/api/v1/rules",
                headers={"Authorization": f"Bearer {valid_jwt}"},
                json={"name": "sso-rule", "pattern": r"oidc_block_token", "service_name": "payments"},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/v1/rules",
                headers={"Authorization": f"Bearer {valid_jwt}"},
                json={"name": "sso-rule-2", "pattern": r"oidc_block_2", "service_name": "orders"},
            ).status_code
            == 403
        )

        # Invalid audience, expired, and tampered signature all fail 401
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {wrong_aud_jwt}"}).status_code == 401
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {expired_jwt}"}).status_code == 401
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tampered_jwt}"}).status_code == 401


def test_tamper_evident_hash_chained_audit_log(tmp_path: Path) -> None:
    app = create_app(_make_enterprise_config(tmp_path))
    with TestClient(app) as client:
        hdr = {"X-Aegis-Admin-Key": "admin-v7-test-key"}
        # Perform 3 admin mutations to populate chained audit_logs
        r1 = client.post(
            "/api/v1/rules",
            headers=hdr,
            json={"name": "audit-r1", "pattern": r"audit_token_one", "service_name": "api"},
        )
        assert r1.status_code == 200
        rule_id = r1.json()["rule"]["id"]

        r2 = client.put("/api/v1/services/api", headers=hdr, json={"mode": "enforce"})
        assert r2.status_code == 200

        r3 = client.delete(f"/api/v1/rules/{rule_id}", headers=hdr)
        assert r3.status_code == 200

        # Chain MUST verify intact
        res = client.get("/api/v1/audit/logs", headers=hdr)
        assert res.status_code == 200
        data = res.json()
        assert len(data["logs"]) == 3
        assert data["chain"]["valid"] is True
        assert data["chain"]["checked_entries"] == 3
        assert data["chain"]["first_tampered_id"] is None

        # Directly tamper row #2 in SQLite without recomputing chain hashes
        store = app.state.knowledge
        with store._session():
            store._exec("UPDATE audit_logs SET action = 'FORGED_ACTION' WHERE id = 2")
            store._commit()

        ver = client.get("/api/v1/audit/verify", headers=hdr)
        assert ver.status_code == 200
        vdata = ver.json()
        assert vdata["valid"] is False
        assert vdata["first_tampered_id"] == 2


def test_sdk_ml_snapshot_and_schema_sync_endpoints(tmp_path: Path) -> None:
    app = create_app(_make_enterprise_config(tmp_path))
    with TestClient(app) as client:
        sdk_hdr = {"X-Aegis-SDK-Key": "sdk-v7-test-key"}
        adm_hdr = {"X-Aegis-Admin-Key": "admin-v7-test-key"}

        # Before training: available=False
        s0 = client.get("/api/v1/ml/shop/snapshot", headers=sdk_hdr)
        assert s0.status_code == 200
        assert s0.json()["available"] is False

        # Feed 45 benign samples and train `shop` model
        from analyzer.ml_detector import extract_features

        ml_mgr = app.state.ml_manager
        model = ml_mgr.get_model("shop", min_baseline_samples=30)
        samples = [
            {
                "method": "GET",
                "path": f"/api/v1/products/{100 + i}",
                "query_string": f"page={i % 5 + 1}",
                "body_preview": "",
                "client_rpm": 8.0 + (i % 4),
                "client_error_ratio": 0.0,
                "header_count": 7,
                "content_length": 0,
            }
            for i in range(45)
        ]
        model.observe_route_lengths(samples)
        model.observe_normal_vectors([extract_features(**s) for s in samples])
        retrain = client.post("/api/v1/ml/shop/retrain", headers=adm_hdr)
        assert retrain.status_code == 200, retrain.text

        # Now snapshot endpoint returns exact 22-feature compiled trees for gateway-go
        s1 = client.get("/api/v1/ml/shop/snapshot", headers=sdk_hdr)
        assert s1.status_code == 200
        snap_env = s1.json()
        assert snap_env["available"] is True
        snap = snap_env["snapshot"]
        assert len(snap["feature_names"]) == 22
        assert len(snap["trees"]) > 0
        assert len(snap["scaler_mean"]) > 0

        # Upload OpenAPI spec & fetch via SDK sync endpoint
        spec = {
            "openapi": "3.0.3",
            "info": {"title": "Shop API", "version": "1.0.0"},
            "paths": {"/api/v1/orders": {"get": {"responses": {"200": {"description": "ok"}}}}},
        }
        up = client.post("/api/v1/schemas/shop", headers=adm_hdr, json={"spec": spec, "mode": "enforce"})
        assert up.status_code == 200
        got = client.get("/api/v1/schemas/shop/spec", headers=sdk_hdr)
        assert got.status_code == 200
        assert got.json()["available"] is True
        assert got.json()["mode"] == "enforce"
        assert "/api/v1/orders" in got.json()["spec"]["paths"]
