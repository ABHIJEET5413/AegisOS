from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

import httpx
from fastapi import HTTPException, Request, WebSocket

from config import EngineConfig

VALID_ROLES = frozenset({"viewer", "secops", "sre", "admin"})

# DER DigestInfo prefixes (RFC 8017 Section 9.2) for pure-stdlib RSASSA-PKCS1-v1_5 verification
_RSA_DIGEST_PREFIX = {
    "RS256": (hashlib.sha256, bytes.fromhex("3031300d060960864801650304020105000420")),
    "RS384": (hashlib.sha384, bytes.fromhex("3041300d060960864801650304020205000430")),
    "RS512": (hashlib.sha512, bytes.fromhex("3051300d060960864801650304020305000440")),
}


@dataclass(frozen=True)
class AuthPrincipal:
    subject: str
    role: str  # viewer | secops | sre | admin
    allowed_services: Tuple[str, ...] = ("*",)
    auth_method: str = "api_key"

    def can_access_service(self, service_name: Optional[str]) -> bool:
        if not service_name or service_name == "*":
            return True
        if "*" in self.allowed_services or self.role == "admin":
            return True
        return service_name in self.allowed_services

    def to_dict(self) -> Dict[str, Any]:
        return {
            "subject": self.subject,
            "role": self.role,
            "allowed_services": list(self.allowed_services),
            "auth_method": self.auth_method,
        }


def constant_time_equals(a: str, b: str) -> bool:
    if not a or not b:
        return False
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def _normalize_role(raw: Any) -> str:
    if isinstance(raw, list) and raw:
        # Pick highest-privilege recognized role from OIDC roles array
        order = ("admin", "secops", "sre", "viewer")
        lowered = {str(x).strip().lower() for x in raw}
        for r in order:
            if r in lowered:
                return r
        return "viewer"
    val = str(raw or "viewer").strip().lower()
    return val if val in VALID_ROLES else "viewer"


def _normalize_services(raw: Any) -> Tuple[str, ...]:
    if isinstance(raw, (list, tuple, set)):
        cleaned = tuple(str(x).strip() for x in raw if str(x).strip())
        return cleaned or ("*",)
    if isinstance(raw, str) and raw.strip():
        cleaned = tuple(x.strip() for x in raw.split(",") if x.strip())
        return cleaned or ("*",)
    return ("*",)


def verify_rsa_pkcs1_v15(alg: str, signing_input: bytes, signature: bytes, jwk: Dict[str, Any]) -> bool:
    """Zero-dependency RFC 8017 RSASSA-PKCS1-v1_5 verification using JWK modulus `n` & exponent `e`."""
    spec = _RSA_DIGEST_PREFIX.get(alg)
    if spec is None or jwk.get("kty") != "RSA":
        return False
    n_b64 = jwk.get("n")
    e_b64 = jwk.get("e")
    if not n_b64 or not e_b64:
        return False
    try:
        n_bytes = _b64url_decode(str(n_b64))
        e_bytes = _b64url_decode(str(e_b64))
        k = len(n_bytes)
        if len(signature) != k:
            return False
        n = int.from_bytes(n_bytes, "big")
        e = int.from_bytes(e_bytes, "big")
        if n <= 0 or e < 3:
            return False
        s = int.from_bytes(signature, "big")
        if s >= n:
            return False
        m = pow(s, e, n)
        em = m.to_bytes(k, "big")
        hash_fn, der_prefix = spec
        digest = hash_fn(signing_input).digest()
        t = der_prefix + digest
        ps_len = k - len(t) - 3
        if ps_len < 8:
            return False
        expected_em = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + t
        return hmac.compare_digest(em, expected_em)
    except Exception:
        return False


def _verify_ecdsa_optional(alg: str, signing_input: bytes, signature: bytes, jwk: Dict[str, Any]) -> bool:
    """Optional ES256 verification when `cryptography` is installed."""
    if alg != "ES256" or jwk.get("kty") != "EC":
        return False
    try:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

        x = int.from_bytes(_b64url_decode(str(jwk["x"])), "big")
        y = int.from_bytes(_b64url_decode(str(jwk["y"])), "big")
        pub = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
        half = len(signature) // 2
        r_val = int.from_bytes(signature[:half], "big")
        s_val = int.from_bytes(signature[half:], "big")
        pub.verify(encode_dss_signature(r_val, s_val), signing_input, ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


class AuthManager:
    """
    Enterprise Scoped Authentication & RBAC Manager (v7.0):
      - Constant-time scoped API key verification (SDK, Honeypot, Admin, plus optional role-scoped RBAC keys)
      - HS256 signed JWT sessions carrying `role` (`viewer | secops | sre | admin`) & `allowed_services`
      - Strictly opt-in OIDC / JWKS RS256/RS384/RS512/ES256 JWT verification (disabled by default; $0 paid IdP)
      - Per-service multi-tenant isolation & read-only sandbox guard
    """

    def __init__(self, config: EngineConfig) -> None:
        self.config = config
        self._jwks_cache: List[Dict[str, Any]] = []
        self._jwks_fetched_at: float = 0.0
        self._jwks_ttl_sec: float = 300.0
        self._static_jwks: Optional[List[Dict[str, Any]]] = None

    def register_jwks_for_testing(self, jwks: Dict[str, Any]) -> None:
        """Injects an in-memory JWKS keyset for deterministic offline OIDC verification tests."""
        keys = jwks.get("keys") if isinstance(jwks, dict) else None
        self._static_jwks = list(keys) if isinstance(keys, list) else []

    def oidc_enabled(self) -> bool:
        return bool(self.config.oidc_issuer and (self.config.oidc_jwks_url or self._static_jwks is not None))

    def _get_jwks_keys(self, force_refresh: bool = False) -> List[Dict[str, Any]]:
        if self._static_jwks is not None:
            return self._static_jwks
        url = self.config.oidc_jwks_url
        if not url:
            return []
        now = time.time()
        if not force_refresh and self._jwks_cache and (now - self._jwks_fetched_at) < self._jwks_ttl_sec:
            return self._jwks_cache
        try:
            with httpx.Client(timeout=3.0, trust_env=False) as client:
                r = client.get(url)
                if r.status_code == 200:
                    data = r.json()
                    keys = data.get("keys")
                    if isinstance(keys, list):
                        self._jwks_cache = keys
                        self._jwks_fetched_at = now
        except Exception:
            pass
        return self._jwks_cache

    def issue_admin_jwt(
        self,
        subject: str = "admin",
        ttl_seconds: Optional[int] = None,
        role: str = "admin",
        allowed_services: Iterable[str] = ("*",),
    ) -> Dict[str, Any]:
        eff_role = _normalize_role(role)
        eff_svcs = list(_normalize_services(list(allowed_services)))
        now = int(time.time())
        exp = now + int(ttl_seconds or self.config.jwt_ttl_seconds)
        header = {"alg": "HS256", "typ": "JWT"}
        payload = {
            "sub": subject,
            "scope": "admin",
            "role": eff_role,
            "allowed_services": eff_svcs,
            "iat": now,
            "exp": exp,
        }
        h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        sig = hmac.new(self.config.jwt_secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
        token = f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"
        return {
            "access_token": token,
            "token_type": "bearer",
            "expires_at": exp,
            "role": eff_role,
            "allowed_services": eff_svcs,
        }

    def verify_admin_jwt(self, token: str) -> Optional[Dict[str, Any]]:
        if not token or token.count(".") != 2:
            return None
        try:
            h_b64, p_b64, s_b64 = token.split(".")
            header = json.loads(_b64url_decode(h_b64).decode("utf-8"))
            alg = str(header.get("alg") or "")
            if alg != "HS256":
                return None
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

    def verify_oidc_jwt(self, token: str) -> Optional[AuthPrincipal]:
        if not self.oidc_enabled() or not token or token.count(".") != 2:
            return None
        try:
            h_b64, p_b64, s_b64 = token.split(".")
            header = json.loads(_b64url_decode(h_b64).decode("utf-8"))
            alg = str(header.get("alg") or "")
            if alg not in ("RS256", "RS384", "RS512", "ES256"):
                return None
            kid = header.get("kid")
            signing_input = f"{h_b64}.{p_b64}".encode("ascii")
            signature = _b64url_decode(s_b64)

            keys = self._get_jwks_keys(force_refresh=False)
            candidates = [k for k in keys if (not kid or k.get("kid") == kid)]
            if not candidates and kid:
                keys = self._get_jwks_keys(force_refresh=True)
                candidates = [k for k in keys if k.get("kid") == kid]

            verified = False
            for jwk in candidates:
                if alg.startswith("RS") and verify_rsa_pkcs1_v15(alg, signing_input, signature, jwk):
                    verified = True
                    break
                if alg == "ES256" and _verify_ecdsa_optional(alg, signing_input, signature, jwk):
                    verified = True
                    break
            if not verified:
                return None

            payload = json.loads(_b64url_decode(p_b64).decode("utf-8"))
            now = int(time.time())
            if int(payload.get("exp", 0)) < now:
                return None
            if payload.get("nbf") and int(payload["nbf"]) > now + 30:
                return None
            if str(payload.get("iss") or "").rstrip("/") != self.config.oidc_issuer.rstrip("/"):
                return None
            if self.config.oidc_audience:
                aud = payload.get("aud")
                if isinstance(aud, list):
                    if self.config.oidc_audience not in aud:
                        return None
                elif str(aud or "") != self.config.oidc_audience:
                    return None

            role = _normalize_role(payload.get(self.config.oidc_role_claim, "viewer"))
            svcs = _normalize_services(payload.get(self.config.oidc_services_claim, ["*"]))
            subject = str(payload.get("email") or payload.get("preferred_username") or payload.get("sub") or "oidc-user")
            return AuthPrincipal(subject=subject, role=role, allowed_services=svcs, auth_method="oidc")
        except Exception:
            return None

    def resolve_api_key_principal(self, api_key: str) -> Optional[AuthPrincipal]:
        if not api_key:
            return None
        if constant_time_equals(api_key, self.config.admin_api_key):
            return AuthPrincipal(subject="admin-key", role="admin", allowed_services=("*",), auth_method="api_key")
        for candidate_key, meta in (self.config.rbac_keys or {}).items():
            if constant_time_equals(api_key, candidate_key):
                role = _normalize_role(meta.get("role", "viewer"))
                svcs = _normalize_services(meta.get("allowed_services", ["*"]))
                sub = str(meta.get("subject") or f"{role}-key")
                return AuthPrincipal(subject=sub, role=role, allowed_services=svcs, auth_method="rbac_key")
        return None

    def resolve_principal(self, api_key: str = "", bearer_token: str = "") -> Optional[AuthPrincipal]:
        if api_key:
            p = self.resolve_api_key_principal(api_key)
            if p is not None:
                return p
        if bearer_token:
            payload = self.verify_admin_jwt(bearer_token)
            if payload is not None:
                role = _normalize_role(payload.get("role", "admin"))
                svcs = _normalize_services(payload.get("allowed_services", ["*"]))
                return AuthPrincipal(
                    subject=str(payload.get("sub") or "jwt-admin"),
                    role=role,
                    allowed_services=svcs,
                    auth_method="jwt",
                )
            oidc_p = self.verify_oidc_jwt(bearer_token)
            if oidc_p is not None:
                return oidc_p
        return None

    def verify_sdk_key(self, candidate: str) -> bool:
        return constant_time_equals(candidate, self.config.sdk_api_key)

    def verify_honeypot_key(self, candidate: str) -> bool:
        return constant_time_equals(candidate, self.config.honeypot_api_key)

    def verify_admin_credential(self, api_key: str = "", bearer_token: str = "") -> bool:
        return self.resolve_principal(api_key=api_key, bearer_token=bearer_token) is not None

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

    def _authenticate_dashboard_request(self, request: Request) -> AuthPrincipal:
        api_key = request.headers.get("x-aegis-admin-key", "")
        bearer = ""
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            bearer = auth[7:].strip()
        principal = self.resolve_principal(api_key=api_key, bearer_token=bearer)
        if principal is None:
            raise HTTPException(status_code=401, detail="Invalid or missing Admin/RBAC credential")
        request.state.principal = principal
        return principal

    def _check_service_scope(self, request: Request, principal: AuthPrincipal) -> None:
        svc = request.path_params.get("service_name") or request.query_params.get("service_name")
        if svc and not principal.can_access_service(str(svc)):
            raise HTTPException(
                status_code=403,
                detail=f"Role '{principal.role}' is not authorized to access service '{svc}'",
            )

    def require_admin(self, request: Request) -> AuthPrincipal:
        """Read-level control-plane access (allows viewer, secops, sre, admin within tenant scope)."""
        principal = self._authenticate_dashboard_request(request)
        self._check_service_scope(request, principal)
        return principal

    def require_role(self, *allowed_roles: str, writable: bool = True) -> Callable[[Request], AuthPrincipal]:
        allowed = frozenset(allowed_roles)

        def _dep(request: Request) -> AuthPrincipal:
            principal = self._authenticate_dashboard_request(request)
            if principal.role not in allowed:
                raise HTTPException(
                    status_code=403,
                    detail=f"Insufficient RBAC role '{principal.role}' (requires one of: {', '.join(sorted(allowed))})",
                )
            if writable and getattr(self.config, "readonly_demo", False):
                raise HTTPException(
                    status_code=403,
                    detail="Control plane is running in read-only sandbox mode (AEGIS_READONLY_DEMO=true)",
                )
            self._check_service_scope(request, principal)
            return principal

        return _dep

    def require_writable_admin(self, request: Request) -> AuthPrincipal:
        principal = self._authenticate_dashboard_request(request)
        if principal.role != "admin":
            raise HTTPException(
                status_code=403,
                detail=f"Insufficient RBAC role '{principal.role}' (requires admin)",
            )
        if getattr(self.config, "readonly_demo", False):
            raise HTTPException(
                status_code=403,
                detail="Control plane is running in read-only sandbox mode (AEGIS_READONLY_DEMO=true)",
            )
        self._check_service_scope(request, principal)
        return principal

    def require_sdk_or_admin(self, request: Request) -> None:
        sdk_key = request.headers.get("x-aegis-sdk-key", "")
        admin_key = request.headers.get("x-aegis-admin-key", "")
        bearer = ""
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            bearer = auth[7:].strip()
        if self.verify_sdk_key(sdk_key) or self.verify_sdk_key(bearer):
            return
        principal = self.resolve_principal(api_key=admin_key, bearer_token=bearer)
        if principal is not None:
            request.state.principal = principal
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
