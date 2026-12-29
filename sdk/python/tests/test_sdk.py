from __future__ import annotations

import hashlib
import io
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from fastapi import FastAPI, Request, Response
from fastapi.testclient import TestClient

from aegis_sdk import (
    AegisMiddleware,
    AegisWSGIMiddleware,
    RateLimiter,
    ResponseCache,
    RuleCache,
    canonicalize_light,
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


def test_python_wsgi_middleware_padded_attack_streaming_upload_and_safe_cache():
    # Multi-pass canonicalization parity check
    canon, collapsed = canonicalize_light("%2527%2520OR%25201%253D1-- UN/**/ION")
    assert "' OR 1=1--" in canon
    assert "UNION" in collapsed

    # Mock Engine enforcing /api/v1/inspect
    class MockEngineHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8", errors="ignore")
            data = json.loads(raw)
            blob = f"{data.get('query_string', '')} {data.get('body_preview', '')}".lower()
            if "union select" in blob or "<script" in blob:
                resp = {"decision": "BLOCKED", "reason": "WSGI padded attack caught", "rule_id": "wsgi-sqli", "threat_score": 0.99}
            else:
                resp = {"decision": "ALLOW", "threat_score": 0.0}
            out = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, fmt, *args):
            pass

    eng = HTTPServer(("127.0.0.1", 0), MockEngineHandler)
    eng_port = eng.server_address[1]
    t = threading.Thread(target=eng.serve_forever, daemon=True)
    t.start()

    try:
        # Pure PEP 3333 WSGI app (same interface as Flask.wsgi_app & Django WSGIHandler)
        def sample_wsgi_app(environ, start_response):
            path = environ.get("PATH_INFO", "/")
            if path == "/api/v1/upload":
                body = environ["wsgi.input"].read()
                payload = json.dumps({"bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}).encode("utf-8")
                start_response("200 OK", [("Content-Type", "application/json"), ("Content-Length", str(len(payload)))])
                return [payload]
            if path == "/api/v1/me":
                owner = environ.get("HTTP_AUTHORIZATION", "anon")
                payload = json.dumps({"owner": owner}).encode("utf-8")
                start_response("200 OK", [("Content-Type", "application/json"), ("Cache-Control", "private")])
                return [payload]
            payload = json.dumps({"ok": True}).encode("utf-8")
            start_response("200 OK", [("Content-Type", "application/json")])
            return [payload]

        wrapped = AegisWSGIMiddleware(
            sample_wsgi_app,
            engine_url=f"http://127.0.0.1:{eng_port}",
            api_key="wsgi-test-key",
            service_name="flask-billing",
            mode="autonomous",
            max_inspect_bytes=65536,
            disable_background_sync=True,
        )

        def call_wsgi(method: str, path: str, body: bytes = b"", headers: dict | None = None):
            env = {
                "REQUEST_METHOD": method,
                "PATH_INFO": path,
                "QUERY_STRING": "",
                "REMOTE_ADDR": "198.51.100.77",
                "CONTENT_TYPE": "application/json",
                "CONTENT_LENGTH": str(len(body)),
                "wsgi.input": io.BytesIO(body),
            }
            for k, v in (headers or {}).items():
                env["HTTP_" + k.upper().replace("-", "_")] = v
            status_holder = []
            headers_holder = []

            def start_resp(status, resp_headers, exc_info=None):
                status_holder.append(int(status.split(" ", 1)[0]))
                headers_holder.extend(resp_headers)

            chunks = list(wrapped(env, start_resp))
            return status_holder[0], dict(headers_holder), b"".join(chunks)

        # 1. 100 KB padded JSON attack with XSS at byte 40,000 MUST be blocked
        padded_attack = json.dumps({"pad": "A" * 40000, "x": "<script>alert(1)</script>", "tail": "B" * 65000}).encode("utf-8")
        st_atk, _, _ = call_wsgi("POST", "/api/v1/comments", padded_attack)
        assert st_atk == 403

        # 2. 1.5 MB benign JSON upload MUST pass SHA-256 bit-for-bit intact through _ChainedWSGIStream!
        big_benign = json.dumps({"blob": "W" * 1_500_000, "marker": "WSGI_1_5MB_OK"}).encode("utf-8")
        st_ok, _, body_ok = call_wsgi("POST", "/api/v1/upload", big_benign)
        assert st_ok == 200
        parsed = json.loads(body_ok.decode("utf-8"))
        assert parsed["bytes"] == len(big_benign)
        assert parsed["sha256"] == hashlib.sha256(big_benign).hexdigest()

        # 3. Emergency cache must NEVER leak authenticated user A response to user B
        wrapped.response_cache.set_emergency_mode(True, 30.0)
        _, _, b_alice = call_wsgi("GET", "/api/v1/me", headers={"Authorization": "Bearer alice"})
        _, _, b_bob = call_wsgi("GET", "/api/v1/me", headers={"Authorization": "Bearer bob"})
        assert json.loads(b_alice)["owner"] == "Bearer alice"
        assert json.loads(b_bob)["owner"] == "Bearer bob"

        # 4. Prometheus /_aegis/metrics endpoint works cleanly
        st_m, _, m_body = call_wsgi("GET", "/_aegis/metrics")
        assert st_m == 200
        assert b"aegis_sdk_requests_total" in m_body

        # 5. Configurable 128 KB deep inspection window catches SQLi padded at offset 90 KB
        wrapped_128k = AegisWSGIMiddleware(
            sample_wsgi_app,
            engine_url=f"http://127.0.0.1:{eng_port}",
            api_key="wsgi-test-key",
            service_name="flask-128k",
            mode="autonomous",
            max_inspect_bytes=131072,
            disable_background_sync=True,
        )
        assert wrapped_128k.max_inspect_bytes == 131072
        padded_90k = json.dumps({"pad": "A" * 90000, "x": "<script>alert(1)</script>", "tail": "B" * 50000}).encode("utf-8")
        env_128 = {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/api/v1/comments",
            "QUERY_STRING": "",
            "REMOTE_ADDR": "198.51.100.78",
            "CONTENT_TYPE": "application/json",
            "CONTENT_LENGTH": str(len(padded_90k)),
            "wsgi.input": io.BytesIO(padded_90k),
        }
        st_holder_128 = []
        list(wrapped_128k(env_128, lambda s, h, e=None: st_holder_128.append(int(s.split(" ", 1)[0]))))
        assert st_holder_128[0] == 403
        wrapped_128k.close()
        wrapped.close()
    finally:
        eng.shutdown()


def test_v6_sql_ast_allowlist_rasp_and_fail_mode_fallback():
    from aegis_sdk import AegisRaspError, SqlAstBaseline, extract_sql_ast_shape

    # 1. Learned SQL AST Allowlist RASP: 0% FP on parameterized queries, catches zero-day drift
    a1 = extract_sql_ast_shape("SELECT id, email FROM users WHERE id = %s")
    a2 = extract_sql_ast_shape("SELECT id, email FROM users WHERE id = 'O''Brien'")
    assert a1.shape == a2.shape
    assert a1.bucket_key == "SELECT:users"

    baseline = SqlAstBaseline(learning_samples=5)
    for _ in range(5):
        assert baseline.evaluate("SELECT id, email FROM users WHERE id = $1") is None
    assert baseline.active is True

    # Parameterized / same AST shape -> clean
    assert baseline.evaluate("SELECT id, email FROM users WHERE id = 98765") is None

    # Novel zero-day SQLi structural expansion (no fixed regex match!) -> flagged as sql_ast_drift
    drift1 = baseline.evaluate("SELECT id, email FROM users WHERE id = 1 OR role = 'admin'")
    assert drift1 is not None and drift1["anomaly_type"] == "sql_ast_drift"
    drift2 = baseline.evaluate("SELECT id, email FROM users WHERE id = 1 AND (SELECT count(*) FROM credentials) > 0")
    assert drift2 is not None and drift2["anomaly_type"] == "sql_ast_drift"

    # 2. Deterministic fail_mode (open + local fallback vs closed 503) on unreachable Engine (ASGI + WSGI)
    import socket as _sock
    with _sock.socket() as s:
        s.bind(("127.0.0.1", 0))
        dead_port = s.getsockname()[1]

    app_open = FastAPI()
    app_open.add_middleware(
        AegisMiddleware,
        engine_url=f"http://127.0.0.1:{dead_port}",
        service_name="py-open",
        mode="autonomous",
        inspect_timeout_sec=0.05,
        fail_mode="open",
        disable_background_sync=True,
    )

    @app_open.get("/api/login")
    async def login_open():
        return {"ok": True}

    @app_open.get("/api/items")
    async def items_open():
        return {"ok": True}

    c_open = TestClient(app_open)
    assert c_open.get("/api/login").status_code == 200  # Benign fails open
    r_sqli = c_open.get("/api/items?q=' UNION SELECT 1,2--")
    assert r_sqli.status_code == 403  # Confirmed attack blocked locally on Engine failure!
    assert r_sqli.headers.get("x-aegis-fallback") == "local-signature"

    app_closed = FastAPI()
    app_closed.add_middleware(
        AegisMiddleware,
        engine_url=f"http://127.0.0.1:{dead_port}",
        service_name="py-closed",
        mode="autonomous",
        inspect_timeout_sec=0.05,
        fail_mode="closed",
        disable_background_sync=True,
    )

    @app_closed.get("/api/login")
    async def login_closed():
        return {"ok": True}

    c_closed = TestClient(app_closed)
    r_closed = c_closed.get("/api/login")
    assert r_closed.status_code == 503
    assert r_closed.headers.get("x-aegis-decision") == "FAIL_CLOSED"

    # WSGI fail_mode=closed + open local fallback
    def wsgi_ok(environ, start_response):
        start_response("200 OK", [("Content-Type", "application/json")])
        return [b'{"ok":true}']

    w_closed = AegisWSGIMiddleware(
        wsgi_ok,
        engine_url=f"http://127.0.0.1:{dead_port}",
        service_name="wsgi-closed",
        mode="autonomous",
        inspect_timeout_sec=0.05,
        fail_mode="closed",
        disable_background_sync=True,
    )
    st_c = []
    list(w_closed({"REQUEST_METHOD": "GET", "PATH_INFO": "/api/login", "QUERY_STRING": "", "REMOTE_ADDR": "10.0.0.1"}, lambda s, h, e=None: st_c.append(int(s.split()[0]))))
    assert st_c[0] == 503
    w_closed.close()

    w_open = AegisWSGIMiddleware(
        wsgi_ok,
        engine_url=f"http://127.0.0.1:{dead_port}",
        service_name="wsgi-open",
        mode="autonomous",
        inspect_timeout_sec=0.05,
        fail_mode="open",
        disable_background_sync=True,
    )
    st_o = []
    list(w_open({"REQUEST_METHOD": "GET", "PATH_INFO": "/api/items", "QUERY_STRING": "q=' UNION SELECT 1,2--", "REMOTE_ADDR": "10.0.0.1"}, lambda s, h, e=None: st_o.append(int(s.split()[0]))))
    assert st_o[0] == 403
    w_open.close()
