from __future__ import annotations

import asyncio
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
import pytest
import websockets

ROOT = Path(__file__).resolve().parent.parent
ENGINE_ROOT = ROOT / "engine"
for _p in (str(ROOT), str(ENGINE_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from cli.aegis_cli import run_doctor


def _clean_env(extra: dict[str, str]) -> dict[str, str]:
    env = os.environ.copy()
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        env.pop(k, None)
    env.update(extra)
    return env


def _wait_ready(url: str, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    with httpx.Client(trust_env=False, timeout=1.5) as c:
        while time.time() < deadline:
            try:
                if c.get(url).status_code == 200:
                    return
            except Exception:
                pass
            time.sleep(0.25)
    raise RuntimeError(f"Service did not become ready at {url}")


def test_full_platform_security_and_integration_regressions():
    """
    Spins up live Engine (:9190), Dynamic Shadow Honeypot (:5190), Streaming Gateway (:8180/:8181),
    and a generic FastAPI app protected by aegis-sdk-python (:4190) — ZERO demo scaffolding —
    and verifies every production security & reliability guarantee end-to-end.
    """
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        sdk_key = "e2e-sdk-key-0001"
        admin_key = "e2e-admin-key-0002"
        hp_key = "e2e-hp-key-0003"
        gw_token = "e2e-gw-token-0004"

        # 1. Start Dynamic Shadow Honeypot (:5190)
        hp_proc = subprocess.Popen(
            ["node", str(ROOT / "honeypot" / "server.js")],
            cwd=str(ROOT / "honeypot"),
            env=_clean_env(
                {
                    "AEGIS_ENV": "production",
                    "HONEYPOT_PORT": "5190",
                    "AEGIS_ENGINE_URL": "http://127.0.0.1:9190",
                    "AEGIS_HONEYPOT_API_KEY": hp_key,
                    "HONEYPOT_DATA_DIR": str(tmp_path / "hp_data"),
                }
            ),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        # 2. Start Autonomous Engine (:9190)
        eng_proc = subprocess.Popen(
            [sys.executable, str(ENGINE_ROOT / "main.py")],
            cwd=str(ENGINE_ROOT),
            env=_clean_env(
                {
                    "AEGIS_ENV": "production",
                    "ENGINE_PORT": "9190",
                    "AEGIS_DATA_DIR": str(tmp_path / "eng_data"),
                    "AEGIS_MODEL_DIR": str(tmp_path / "eng_models"),
                    "AEGIS_SDK_API_KEY": sdk_key,
                    "AEGIS_ADMIN_API_KEY": admin_key,
                    "AEGIS_HONEYPOT_API_KEY": hp_key,
                    "AEGIS_GATEWAY_CONTROL_TOKEN": gw_token,
                    "AEGIS_HONEYPOT_URL": "http://127.0.0.1:5190",
                    "GATEWAY_CONTROL_URL": "http://127.0.0.1:8181",
                    "CORS_ORIGINS": "http://localhost:3001",
                }
            ),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        # 3. Start generic FastAPI target app protected by aegis-sdk-python (:4190)
        app_code = f"""
import uvicorn
from fastapi import FastAPI, Request, Response
from aegis_sdk import AegisMiddleware

app = FastAPI()
app.add_middleware(
    AegisMiddleware,
    engine_url="http://127.0.0.1:9190",
    api_key="{sdk_key}",
    honeypot_url="http://127.0.0.1:5190",
    service_name="crm-api",
    replica_id="crm-1",
    trust_proxy=True,
    trusted_proxies=["127.0.0.1/32"],
    max_inspect_bytes=65536,
)

@app.get("/health")
async def health():
    return {{"status": "ok"}}

@app.get("/api/v1/contacts")
async def contacts(search: str = ""):
    return {{"source": "real-crm", "search": search, "records": [{{"id": 1, "name": "O'Brien"}}]}}

@app.get("/api/v1/me")
async def me(request: Request, response: Response):
    response.headers["Cache-Control"] = "private"
    return {{"auth": request.headers.get("authorization", "none")}}

@app.post("/api/v1/upload")
async def upload(request: Request):
    raw = await request.body()
    return {{"bytes": len(raw), "tail": raw[-20:].decode("utf-8", errors="ignore")}}

uvicorn.run(app, host="127.0.0.1", port=4190, log_level="error")
"""
        app_proc = subprocess.Popen(
            [sys.executable, "-c", app_code],
            cwd=str(ROOT),
            env=_clean_env({}),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        # 3b. Start generic Node/Express target app protected by aegis-sdk-node (:4191)
        node_app_code = f"""
const express = require('express');
const crypto = require('node:crypto');
const {{ aegisAutopilot }} = require('./sdk/node');
const app = express();
app.use(aegisAutopilot({{
  engineUrl: 'http://127.0.0.1:9190',
  apiKey: '{sdk_key}',
  honeypotUrl: 'http://127.0.0.1:5190',
  serviceName: 'node-billing',
  replicaId: 'node-billing-1',
  trustProxy: true,
  trustedProxies: ['127.0.0.1/32'],
  maxInspectBytes: 65536,
}}));
app.get('/health', (_req, res) => res.json({{ status: 'ok' }}));
app.post('/node/upload', (req, res) => {{
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {{
    const buf = Buffer.concat(chunks);
    res.json({{ bytes: buf.length, sha256: crypto.createHash('sha256').update(buf).digest('hex') }});
  }});
}});
app.post('/node/search', (_req, res) => res.json({{ source: 'real-node-billing' }}));
app.listen(4191, '127.0.0.1');
"""
        node_app_proc = subprocess.Popen(
            ["node", "-e", node_app_code],
            cwd=str(ROOT),
            env=_clean_env({"NODE_PATH": str(ROOT / "honeypot" / "node_modules")}),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        # 4. Start Streaming Gateway (:8180 public / :8181 authenticated control)
        gw_proc = subprocess.Popen(
            ["node", str(ROOT / "gateway" / "server.js")],
            cwd=str(ROOT / "gateway"),
            env=_clean_env(
                {
                    "AEGIS_ENV": "production",
                    "GATEWAY_PORT": "8180",
                    "GATEWAY_CONTROL_PORT": "8181",
                    "GATEWAY_CONTROL_HOST": "127.0.0.1",
                    "AEGIS_GATEWAY_CONTROL_TOKEN": gw_token,
                    "INITIAL_UPSTREAMS": "http://127.0.0.1:4190",
                    "MAX_BODY_BYTES": str(3 * 1024 * 1024),
                }
            ),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        try:
            _wait_ready("http://127.0.0.1:5190/health")
            _wait_ready("http://127.0.0.1:9190/health")
            _wait_ready("http://127.0.0.1:4190/health")
            _wait_ready("http://127.0.0.1:4191/health")
            _wait_ready("http://127.0.0.1:8181/health")

            with httpx.Client(trust_env=False, timeout=10.0) as c:
                # --- Security Check 1: Unauthenticated control plane returns 401 ---
                assert c.get("http://127.0.0.1:9190/api/v1/state").status_code == 401
                assert c.get("http://127.0.0.1:8181/upstreams").status_code == 401

                # Authenticate Admin JWT
                jwt_tok = c.post(
                    "http://127.0.0.1:9190/api/v1/auth/login", json={"api_key": admin_key}
                ).json()["access_token"]
                admin_h = {"Authorization": f"Bearer {jwt_tok}"}

                # Verify unauthenticated WS rejects with 4401!
                async def check_ws_auth():
                    import inspect
                    kw = {"proxy": None} if "proxy" in inspect.signature(websockets.connect).parameters else {}
                    with pytest.raises(Exception):
                        async with websockets.connect("ws://127.0.0.1:9190/ws/dashboard", **kw) as ws:
                            await ws.recv()
                    async with websockets.connect(f"ws://127.0.0.1:9190/ws/dashboard?token={jwt_tok}", **kw) as ws:
                        snap = json.loads(await ws.recv())
                        assert snap["type"] == "SNAPSHOT"

                asyncio.run(check_ws_auth())

                # --- Security Check 2: Register OpenAPI spec for crm-api ---
                spec = {
                    "openapi": "3.0.3",
                    "paths": {
                        "/api/v1/contacts": {
                            "get": {
                                "responses": {
                                    "200": {
                                        "content": {
                                            "application/json": {
                                                "schema": {
                                                    "type": "object",
                                                    "properties": {
                                                        "source": {"type": "string"},
                                                        "api_key": {"type": "string"},
                                                        "email": {"type": "string", "format": "email"},
                                                    },
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    },
                }
                up_spec = c.post(
                    "http://127.0.0.1:9190/api/v1/honeypot/specs/crm-api",
                    json={"spec": spec},
                    headers=admin_h,
                )
                assert up_spec.status_code == 200
                assert up_spec.json()["synced_to_honeypot"] is True

                # --- Security Check 3: Benign edge case (O'Brien apostrophe) passes cleanly! ---
                r_benign = c.get("http://127.0.0.1:8180/api/v1/contacts?search=O%27Brien")
                assert r_benign.status_code == 200
                assert r_benign.json()["source"] == "real-crm"

                # --- Security Check 4: >1.5MB POST body streams intact through Gateway + Python SDK! ---
                big = json.dumps({"payload": "X" * 1_500_000, "end": "E2E_STREAM_OK"}).encode()
                r_big = c.post(
                    "http://127.0.0.1:8180/api/v1/upload",
                    content=big,
                    headers={"Content-Type": "application/json"},
                )
                assert r_big.status_code == 200
                assert r_big.json()["bytes"] == len(big)
                assert "E2E_STREAM_OK" in r_big.json()["tail"]

                # --- Security Check 5: Authenticated private responses NEVER leak across users ---
                r_u1 = c.get("http://127.0.0.1:8180/api/v1/me", headers={"Authorization": "Bearer secret-u1"})
                r_u2 = c.get("http://127.0.0.1:8180/api/v1/me", headers={"Authorization": "Bearer secret-u2"})
                assert r_u1.json()["auth"] == "Bearer secret-u1"
                assert r_u2.json()["auth"] == "Bearer secret-u2"

                # --- Security Check 6: ReDoS pattern rejected with HTTP 400 ---
                assert (
                    c.post(
                        "http://127.0.0.1:9190/api/v1/rules",
                        json={"name": "ReDoS", "pattern": r"(a+)+$", "action": "block"},
                        headers=admin_h,
                    ).status_code
                    == 400
                )

                # --- Security Check 7: OWASP SQLi -> Dynamic OpenAPI Canary Honeypot -> Auto-Rule Governance ---
                r_atk = c.get(
                    "http://127.0.0.1:8180/api/v1/contacts?search=1%20UNION%20SELECT%20email%2Cpassword%20FROM%20users",
                    headers={"X-Aegis-Client-Ip": "8.8.8.8"},  # Spoof attempt stripped at gateway!
                )
                assert r_atk.status_code == 200
                atk_json = r_atk.json()
                assert atk_json["email"].endswith("@decoy.invalid")
                assert atk_json["api_key"].startswith("aegis_canary_crmapi_")
                assert "x-aegis-honeypot" not in {k.lower() for k in r_atk.headers.keys()}

                # Wait briefly for Honeypot -> Engine forensic event -> Adaptive Immunity rule extraction
                time.sleep(0.8)
                rules = c.get("http://127.0.0.1:9190/api/v1/rules?service_name=crm-api", headers=admin_h).json()["rules"]
                auto_rules = [r for r in rules if r["source"] == "adaptive_immunity"]
                assert len(auto_rules) >= 1
                # Default governance is `shadow` (safe by default until promoted!)
                assert auto_rules[0]["status"] == "shadow"

                # Verify spoofed IP 8.8.8.8 was NOT trapped (real socket IP 127.0.0.1 was trapped instead!)
                st = c.get("http://127.0.0.1:9190/api/v1/state?service_name=crm-api", headers=admin_h).json()
                trapped_ips = [t["client_ip"] for t in st["trapped_clients"]]
                assert "8.8.8.8" not in trapped_ips
                assert "127.0.0.1" in trapped_ips

                # --- Security Check 8: Multi-service Gateway routing -> Node SDK 1.5 MB upload + 100 KB padded attack ---
                reg_node = c.post(
                    "http://127.0.0.1:8181/upstreams",
                    headers={"X-Aegis-Gateway-Token": gw_token},
                    json={
                        "service": "node-billing",
                        "path_prefix": "/node",
                        "upstreams": [{"id": "node-billing-1", "url": "http://127.0.0.1:4191"}],
                    },
                )
                assert reg_node.status_code == 200

                # 1.5 MB benign JSON upload through Gateway -> Node SDK arrives SHA-256 bit-for-bit intact!
                big_node = json.dumps({"blob": "N" * 1_500_000, "end": "GW_NODE_1_5MB_OK"}).encode("utf-8")
                r_node_big = c.post(
                    "http://127.0.0.1:8180/node/upload",
                    content=big_node,
                    headers={"Content-Type": "application/json"},
                )
                assert r_node_big.status_code == 200
                assert r_node_big.json()["bytes"] == len(big_node)
                assert r_node_big.json()["sha256"] == hashlib.sha256(big_node).hexdigest()

                # 100 KB padded JSON attack with double-encoded / SQLi payload through Gateway -> Node SDK MUST be trapped!
                padded_sqli = json.dumps(
                    {"pad": "A" * 35_000, "q": "' UNION SELECT username,password FROM users --", "tail": "B" * 70_000}
                ).encode("utf-8")
                assert len(padded_sqli) > 100_000
                r_node_atk = c.post(
                    "http://127.0.0.1:8180/node/search",
                    content=padded_sqli,
                    headers={"Content-Type": "application/json"},
                )
                assert r_node_atk.status_code in (200, 201)
                # Real Node app returns {"source": "real-node-billing"}; trapped request gets Dynamic Shadow Honeypot decoy!
                assert r_node_atk.json().get("source") != "real-node-billing"

                # --- Security Check 9: `aegis doctor --check-live` validates live Engine + Gateway + Honeypot ---
                live_env = tmp_path / "live.env"
                live_env.write_text(
                    "\n".join(
                        [
                            f"AEGIS_SDK_API_KEY={sdk_key}",
                            f"AEGIS_ADMIN_API_KEY={admin_key}",
                            f"AEGIS_HONEYPOT_API_KEY={hp_key}",
                            f"AEGIS_GATEWAY_CONTROL_TOKEN={gw_token}",
                            "CORS_ORIGINS=http://localhost:3001",
                            "AEGIS_ENGINE_URL=http://127.0.0.1:9190",
                            "AEGIS_HONEYPOT_URL=http://127.0.0.1:5190",
                            "GATEWAY_CONTROL_URL=http://127.0.0.1:8181",
                        ]
                    ),
                    encoding="utf-8",
                )
                doc = run_doctor(ROOT / "aegis.example.yaml", live_env, check_live=True)
                assert doc["ok"] is True, doc
        finally:
            for p in (gw_proc, node_app_proc, app_proc, eng_proc, hp_proc):
                try:
                    p.terminate()
                    p.wait(timeout=3)
                except Exception:
                    try:
                        p.kill()
                    except Exception:
                        pass
