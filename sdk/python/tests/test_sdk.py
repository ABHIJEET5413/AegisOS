from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from fastapi import FastAPI, Request, Response
from fastapi.testclient import TestClient

from aegis_sdk import (
    AegisMiddleware,
    RateLimiter,
    ResponseCache,
    RuleCache,
    fingerprint_sql,
    resolve_client_ip,
)
from aegis_sdk.ip_resolver import compile_trusted_proxies


def test_anti_ip_spoofing_python():
    # Default trust_proxy=False ignores spoofed headers
    assert (
        resolve_client_ip(
            "203.0.113.10",
            {"x-forwarded-for": "10.0.0.1", "x-aegis-client-ip": "127.0.0.1"},
            trust_proxy=False,
        )
        == "203.0.113.10"
    )

    nets = compile_trusted_proxies(["10.0.0.0/8", "127.0.0.1/32"])
    # Untrusted peer cannot spoof even with trust_proxy=True
    assert (
        resolve_client_ip(
            "198.51.100.5",
            {"x-forwarded-for": "1.2.3.4", "x-aegis-client-ip": "8.8.8.8"},
            trust_proxy=True,
            trusted_networks=nets,
        )
        == "198.51.100.5"
    )
    # Trusted proxy: right-to-left stops at first untrusted hop (ignores prepended attacker IP)
    assert (
        resolve_client_ip(
            "10.0.0.8",
            {"x-forwarded-for": "9.9.9.9, 198.51.100.42, 10.0.0.2"},
            trust_proxy=True,
            trusted_networks=nets,
        )
        == "198.51.100.42"
    )


def test_safe_http_response_cache_python():
    cache = ResponseCache(max_entry_bytes=1024, max_memory_bytes=500)
    cache.set_route_caching("/api/v1/feed", ttl_sec=30.0)

    # Authorization, Cookie, no-store requests are NEVER cached
    assert cache.get_ttl_for_request("GET", "/api/v1/feed", {"authorization": "Bearer u1"}) == 0.0
    assert cache.get_ttl_for_request("GET", "/api/v1/feed", {"cookie": "sid=abc"}) == 0.0
    assert cache.get_ttl_for_request("GET", "/api/v1/feed", {"cache-control": "no-store"}) == 0.0
    assert cache.get_ttl_for_request("GET", "/api/v1/feed", {}) == 30.0

    # Set-Cookie and Cache-Control: private responses are NEVER cached
    assert not cache.set(
        "GET", "/api/v1/feed", 200, [(b"set-cookie", b"sid=1")], b'{"a":1}', 30.0
    )
    assert not cache.set(
        "GET", "/api/v1/feed", 200, [(b"cache-control", b"private, max-age=60")], b'{"a":1}', 30.0
    )

    # Vary header isolates cache entries
    assert cache.set(
        "GET",
        "/api/v1/feed",
        200,
        [(b"content-type", b"application/json"), (b"vary", b"Accept-Language")],
        b'{"lang":"en"}',
        30.0,
        req_headers={"accept-language": "en-US"},
    )
    assert cache.get("GET", "/api/v1/feed", {"accept-language": "de-DE"}) is None
    hit = cache.get("GET", "/api/v1/feed", {"accept-language": "en-US"})
    assert hit is not None and hit.body == b'{"lang":"en"}'

    # Byte-budget LRU eviction
    cache.set("GET", "/a", 200, [], b"x" * 300, 30.0)
    cache.set("GET", "/b", 200, [], b"y" * 300, 30.0)
    assert cache.current_memory_bytes <= 500
    assert cache.get("GET", "/a", {}) is None
    assert cache.get("GET", "/b", {}) is not None


def test_streaming_large_body_over_1mb_and_no_private_cache_leak():
    app = FastAPI()

    @app.post("/api/v1/upload")
    async def upload(request: Request):
        raw = await request.body()
        return {"received_bytes": len(raw), "tail": raw[-24:].decode("utf-8", errors="ignore")}

    @app.get("/api/v1/profile")
    async def profile(request: Request, response: Response):
        user = request.headers.get("authorization", "anon")
        response.headers["Cache-Control"] = "private"
        return {"owner": user}

    app.add_middleware(
        AegisMiddleware,
        engine_url="http://127.0.0.1:19999",
        mode="autonomous",
        service_name="files-api",
        max_inspect_bytes=65536,
        disable_background_sync=True,
    )

    client = TestClient(app)

    # 1. Verify >1.5MB POST body arrives 100% intact (ZERO 64KB truncation!)
    big_body = json.dumps({"blob": "Z" * 1_500_000, "end_marker": "INTACT_1_5MB_UPLOAD"}).encode("utf-8")
    r_up = client.post("/api/v1/upload", content=big_body, headers={"Content-Type": "application/json"})
    assert r_up.status_code == 200
    assert r_up.json()["received_bytes"] == len(big_body)
    assert "INTACT_1_5MB_UPLOAD" in r_up.json()["tail"]

    # 2. Verify emergency cache NEVER leaks User A's authenticated response to User B!
    mw = app.middleware_stack
    while mw is not None and not isinstance(mw, AegisMiddleware):
        mw = getattr(mw, "app", None)
    assert isinstance(mw, AegisMiddleware)
    mw.response_cache.set_emergency_mode(True, 30.0)

    r_a = client.get("/api/v1/profile", headers={"Authorization": "Bearer user-alice"})
    r_b = client.get("/api/v1/profile", headers={"Authorization": "Bearer user-bob"})
    assert r_a.json()["owner"] == "Bearer user-alice"
    assert r_b.json()["owner"] == "Bearer user-bob"

    # 3. Verify Prometheus /_aegis/metrics exposition
    prom = client.get("/_aegis/metrics")
    assert prom.status_code == 200
    assert "aegis_sdk_requests_total" in prom.text


def test_db_sql_fingerprinting_and_honeypot_proxy():
    assert (
        fingerprint_sql("SELECT * FROM invoices WHERE customer = 'O''Brien' AND amount > 420.50")
        == "SELECT * FROM invoices WHERE customer = '?' AND amount > ?"
    )

    class MockHoneypotHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps({"canary": True}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Aegis-Honeypot", "strip-me")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):
            pass

    hp = HTTPServer(("127.0.0.1", 0), MockHoneypotHandler)
    hp_port = hp.server_address[1]
    t = threading.Thread(target=hp.serve_forever, daemon=True)
    t.start()
    try:
        app = FastAPI()

        @app.get("/api/v1/data")
        def data():
            return {"real": True}

        app.add_middleware(
            AegisMiddleware,
            engine_url="http://127.0.0.1:19999",
            honeypot_url=f"http://127.0.0.1:{hp_port}",
            mode="autonomous",
            trust_proxy=True,
            trusted_proxies=["127.0.0.1/32", "testclient"],
            disable_background_sync=True,
        )
        client = TestClient(app)
        assert client.get("/api/v1/data").json()["real"] is True

        mw = app.middleware_stack
        while mw is not None and not isinstance(mw, AegisMiddleware):
            mw = getattr(mw, "app", None)
        mw.rule_cache.trap_client("testclient", reason="Trap test", honeypot_url=f"http://127.0.0.1:{hp_port}")
        r_trap = client.get("/api/v1/data")
        assert r_trap.status_code == 200
        assert r_trap.json()["canary"] is True
        assert "x-aegis-honeypot" not in {k.lower() for k in r_trap.headers.keys()}
    finally:
        hp.shutdown()
