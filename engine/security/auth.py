from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any, Dict, Optional

from fastapi import HTTPException, Request, WebSocket

from config import EngineConfig


def constant_time_equals(a: str, b: str) -> bool:
    if not a or not b:
        return False
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


class AuthManager:
    """
    Scoped authentication manager enforcing constant-time API key verification
    and stateless HMAC-SHA256 signed JWT sessions for the War Room Dashboard.
    """

    def __init__(self, config: EngineConfig) -> None:
        self.config = config

    def issue_admin_jwt(self, subject: str = "admin", ttl_seconds: Optional[int] = None) -> Dict[str, Any]:
        now = int(time.time())
        exp = now + int(ttl_seconds or self.config.jwt_ttl_seconds)
        header = {"alg": "HS256", "typ": "JWT"}
        payload = {"sub": subject, "scope": "admin", "iat": now, "exp": exp}
        h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        sig = hmac.new(self.config.jwt_secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
        token = f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"
        return {"access_token": token, "token_type": "bearer", "expires_at": exp}

    def verify_admin_jwt(self, token: str) -> Optional[Dict[str, Any]]:
        if not token or token.count(".") != 2:
            return None
        try:
            h_b64, p_b64, s_b64 = token.split(".")
            signing_input = f"{h_b64}.{p_b64}".encode("ascii")
            expected = hmac.new(self.config.jwt_secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
            provided = _b64url_decode(s_b64)
            if not hmac.compare_digest(expected, provided):
                return None
            payload = json.loads(_b64url_decode(p_b64).decode("utf-8"))
            if int(payload.get("exp", 0)) < int(time.time()):
                return None
            if payload.get("scope") != "admin":
                return None
            return payload
        except Exception:
            return None

    def verify_sdk_key(self, candidate: str) -> bool:
        return constant_time_equals(candidate, self.config.sdk_api_key)

    def verify_honeypot_key(self, candidate: str) -> bool:
        return constant_time_equals(candidate, self.config.honeypot_api_key)

    def verify_admin_credential(self, api_key: str = "", bearer_token: str = "") -> bool:
        if api_key and constant_time_equals(api_key, self.config.admin_api_key):
            return True
        if bearer_token and self.verify_admin_jwt(bearer_token) is not None:
            return True
        return False

    # ---- FastAPI HTTP Dependencies ----
    def require_sdk(self, request: Request) -> None:
        key = request.headers.get("x-aegis-sdk-key", "")
        if not key:
            auth = request.headers.get("authorization", "")
            if auth.lower().startswith("bearer "):
                key = auth[7:].strip()
        if not self.verify_sdk_key(key):
            raise HTTPException(status_code=401, detail="Invalid or missing SDK API key")

    def require_honeypot(self, request: Request) -> None:
        key = request.headers.get("x-aegis-honeypot-key", "")
        if not self.verify_honeypot_key(key):
            raise HTTPException(status_code=401, detail="Invalid or missing Honeypot API key")

    def require_admin(self, request: Request) -> None:
        api_key = request.headers.get("x-aegis-admin-key", "")
        bearer = ""
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            bearer = auth[7:].strip()
        if not self.verify_admin_credential(api_key=api_key, bearer_token=bearer):
            raise HTTPException(status_code=401, detail="Invalid or missing Admin credential")

    def require_writable_admin(self, request: Request) -> None:
        self.require_admin(request)
        if getattr(self.config, "readonly_demo", False):
            raise HTTPException(
                status_code=403,
                detail="Control plane is running in read-only sandbox mode (AEGIS_READONLY_DEMO=true)",
            )

    def require_sdk_or_admin(self, request: Request) -> None:
        sdk_key = request.headers.get("x-aegis-sdk-key", "")
        admin_key = request.headers.get("x-aegis-admin-key", "")
        bearer = ""
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            bearer = auth[7:].strip()
        if self.verify_sdk_key(sdk_key) or self.verify_sdk_key(bearer):
            return
        if self.verify_admin_credential(api_key=admin_key, bearer_token=bearer):
            return
        raise HTTPException(status_code=401, detail="Invalid or missing SDK or Admin credential")

    # ---- WebSocket Authenticators ----
    def authenticate_ws_sdk(self, ws: WebSocket) -> bool:
        key = ws.headers.get("x-aegis-sdk-key", "") or ws.query_params.get("api_key", "")
        return self.verify_sdk_key(key)

    def authenticate_ws_admin(self, ws: WebSocket) -> bool:
        api_key = ws.headers.get("x-aegis-admin-key", "") or ws.query_params.get("api_key", "")
        token = ws.query_params.get("token", "")
        if not token:
            auth = ws.headers.get("authorization", "")
            if auth.lower().startswith("bearer "):
                token = auth[7:].strip()
        return self.verify_admin_credential(api_key=api_key, bearer_token=token)
