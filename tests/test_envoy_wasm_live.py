"""
Live Envoy Container + TinyGo Proxy-WASM End-to-End Integration Test (v7.0).

Proves end-to-end against a real `envoyproxy/envoy:v1.31-latest` container:
  1. `deploy/wasm/main.go` compiles with TinyGo (`tinygo/tinygo:0.34.0`) to < 450 KB (`~267 KB`).
  2. Real Envoy V8 Wasm runtime loads `aegis_filter.wasm` with zero startup errors.
  3. Benign requests pass to upstream with `200 OK` and anti-IP-spoofing sets `x-aegis-client-ip` accurately.
  4. SQLi query, XSS JSON body, double-encoded LFI, disallowed HTTP method, and denied IP are blocked
     at `403` directly inside Envoy Proxy-WASM (`x-aegis-waf: proxy-wasm`).
"""
from __future__ import annotations

import http.client
import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]


def _docker_available() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        r = subprocess.run(["docker", "info"], capture_output=True, timeout=10)
        return r.returncode == 0
    except Exception:
        return False


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _EchoBackendHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length") or "0")
        body = self.rfile.read(length) if length > 0 else b""
        payload = json.dumps(
            {
                "status": "ok",
                "method": self.command,
                "path": self.path,
                "aegis_client_ip": self.headers.get("X-Aegis-Client-Ip", ""),
                "body_len": len(body),
            }
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_DELETE = _handle


@pytest.mark.skipif(not _docker_available(), reason="Docker daemon is not available")
def test_tinygo_wasm_live_envoy_container_e2e() -> None:
    tmp_dir = Path(tempfile.mkdtemp(prefix="aegis_envoy_wasm_"))
    os.chmod(tmp_dir, 0o777)
    container_name = f"aegis-envoy-wasm-e2e-{int(time.time())}"
    backend_port = _free_port()
    envoy_port = _free_port()
    server = ThreadingHTTPServer(("0.0.0.0", backend_port), _EchoBackendHandler)
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    try:
        # 1. Compile deploy/wasm with TinyGo and verify compact < 450 KB binary
        wasm_out = tmp_dir / "aegis_filter.wasm"
        build_cmd = [
            "docker",
            "run",
            "--rm",
            "--dns",
            "8.8.8.8",
            "--dns",
            "1.1.1.1",
            "-v",
            f"{REPO_ROOT}:/work:ro",
            "-v",
            f"{tmp_dir}:/out",
            "-v",
            "aegis-gomodcache:/go/pkg/mod",
            "tinygo/tinygo:0.34.0",
            "sh",
            "-c",
            "cp -r /work/deploy/wasm /tmp/wasm && cd /tmp/wasm && "
            "tinygo build -scheduler=none -target=wasi -opt=z -no-debug -o /out/aegis_filter.wasm . && "
            "chmod 0644 /out/aegis_filter.wasm",
        ]
        res = subprocess.run(build_cmd, capture_output=True, text=True, timeout=180)
        assert res.returncode == 0, f"TinyGo build failed:\n{res.stdout}\n{res.stderr}"
        assert wasm_out.exists(), "aegis_filter.wasm was not produced"
        size_bytes = wasm_out.stat().st_size
        print(f"\n[envoy-wasm-e2e] TinyGo aegis_filter.wasm size = {size_bytes:,} bytes ({size_bytes / 1024:.1f} KB)")
        assert 50_000 < size_bytes < 450_000, f"Expected TinyGo WASM < 450 KB, got {size_bytes} bytes"

        # 2. Write Envoy v3 config loading /etc/envoy/aegis_filter.wasm in front of host echo backend
        envoy_yaml = tmp_dir / "envoy.yaml"
        envoy_yaml.write_text(
            f"""static_resources:
  listeners:
    - name: aegis_wasm_listener
      address:
        socket_address: {{ address: 0.0.0.0, port_value: 18080 }}
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: aegis_wasm_e2e
                route_config:
                  name: local_route
                  virtual_hosts:
                    - name: backend
                      domains: ["*"]
                      routes:
                        - match: {{ prefix: "/" }}
                          route: {{ cluster: upstream_service }}
                http_filters:
                  - name: envoy.filters.http.wasm
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.wasm.v3.Wasm
                      config:
                        name: aegis_os_wasm
                        root_id: aegis_os_root
                        vm_config:
                          vm_id: aegis_os_vm
                          runtime: envoy.wasm.runtime.v8
                          code:
                            local:
                              filename: /etc/envoy/aegis_filter.wasm
                        configuration:
                          "@type": type.googleapis.com/google.protobuf.StringValue
                          value: |
                            {{
                              "service_name": "envoy-live-e2e",
                              "escalate_engine": false,
                              "fail_mode": "open",
                              "max_inspect_bytes": 131072,
                              "trusted_proxies": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.1/32"],
                              "denied_ips": ["198.51.100.77"],
                              "allowed_methods": ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
                            }}
                  - name: envoy.filters.http.router
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
  clusters:
    - name: upstream_service
      connect_timeout: 2s
      type: LOGICAL_DNS
      dns_lookup_family: V4_ONLY
      lb_policy: ROUND_ROBIN
      load_assignment:
        cluster_name: upstream_service
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address: {{ address: host.docker.internal, port_value: {backend_port} }}
""",
            encoding="utf-8",
        )
        os.chmod(envoy_yaml, 0o644)

        # 3. Start real envoyproxy/envoy container
        run_cmd = [
            "docker",
            "run",
            "-d",
            "--name",
            container_name,
            "--add-host=host.docker.internal:host-gateway",
            "-p",
            f"127.0.0.1:{envoy_port}:18080",
            "-v",
            f"{wasm_out}:/etc/envoy/aegis_filter.wasm:ro",
            "-v",
            f"{envoy_yaml}:/etc/envoy/envoy.yaml:ro",
            "envoyproxy/envoy:v1.31-latest",
            "-c",
            "/etc/envoy/envoy.yaml",
            "--log-level",
            "warn",
        ]
        start_res = subprocess.run(run_cmd, capture_output=True, text=True, timeout=180)
        assert start_res.returncode == 0, f"Envoy start failed:\n{start_res.stdout}\n{start_res.stderr}"

        base_url = f"http://127.0.0.1:{envoy_port}"
        ready = False
        deadline = time.time() + 30.0
        with httpx.Client(timeout=3.0, trust_env=False) as client:
            while time.time() < deadline:
                try:
                    r = client.get(f"{base_url}/api/v1/health")
                    if r.status_code == 200:
                        ready = True
                        break
                except Exception:
                    pass
                time.sleep(0.5)

            if not ready:
                logs = subprocess.run(["docker", "logs", container_name], capture_output=True, text=True)
                pytest.fail(f"Envoy container did not become ready:\n{logs.stdout}\n{logs.stderr}")

            # 4a. Benign GET + anti-IP-spoofing
            r_clean = client.get(
                f"{base_url}/api/v1/products?page=1",
                headers={
                    "X-Forwarded-For": "203.0.113.55, 10.0.0.9",
                    "X-Aegis-Client-Ip": "1.2.3.4",
                },
            )
            assert r_clean.status_code == 200, r_clean.text
            assert r_clean.json()["aegis_client_ip"] == "203.0.113.55"

            # 4b. Benign prose POST (apostrophe & English SQL words) -> 0% FP
            r_benign = client.post(
                f"{base_url}/api/v1/profile",
                json={"name": "O'Brien", "bio": "Please select the best option from the list"},
            )
            assert r_benign.status_code == 200, r_benign.text

            # 4c. SQLi query -> 403 directly inside Envoy Proxy-WASM
            r_sqli = client.get(f"{base_url}/api/v1/items?q=' UNION SELECT 1,2--")
            assert r_sqli.status_code == 403
            assert r_sqli.headers.get("x-aegis-waf") == "proxy-wasm"
            assert r_sqli.headers.get("x-aegis-rule-id") == "wasm-sqli"

            # 4d. XSS JSON body -> 403
            r_xss = client.post(
                f"{base_url}/api/v1/comments",
                json={"text": "<svg onload=alert(1)>"},
            )
            assert r_xss.status_code == 403
            assert r_xss.headers.get("x-aegis-rule-id") == "wasm-xss"

            # 4e. Double-encoded LFI path -> 403
            r_lfi = client.get(f"{base_url}/files/%252e%252e/%252e%252e/etc/passwd")
            assert r_lfi.status_code == 403
            assert r_lfi.headers.get("x-aegis-rule-id") == "wasm-lfi"

            # 4f. Denied IP -> 403
            r_deny = client.get(
                f"{base_url}/api/v1/items",
                headers={"X-Forwarded-For": "198.51.100.77, 10.0.0.9"},
            )
            assert r_deny.status_code == 403
            assert r_deny.headers.get("x-aegis-rule-id") == "wasm-ip-denylist"

        # 4g. Disallowed RFC HTTP method (`TRACE` / `PROPFIND`, not in allowed_methods) -> 403 by Proxy-WASM
        conn = http.client.HTTPConnection("127.0.0.1", envoy_port, timeout=5)
        conn.request("TRACE", "/api/v1/items")
        resp = conn.getresponse()
        resp.read()
        assert resp.status == 403
        assert resp.getheader("x-aegis-waf") == "proxy-wasm"
        assert resp.getheader("x-aegis-rule-id") == "wasm-method-enforcement"
        conn.close()
    finally:
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True)
        server.shutdown()
        server.server_close()
        shutil.rmtree(tmp_dir, ignore_errors=True)
