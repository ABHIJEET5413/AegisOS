from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional
from urllib.parse import unquote_plus

SUSPICIOUS_LEXICAL_RE = re.compile(
    r"(?:'\s*(?:or|and)\s+'?\d|union\s+(?:all\s+)?select|;\s*(?:drop|truncate|alter|delete\s+from)"
    r"|<\s*script|onerror\s*=|onload\s*=|javascript:|(?:\.\./|\.\.\\|%2e%2e){2}|/etc/(?:passwd|shadow)"
    r"|169\.254\.169\.254|\$\{\s*jndi:|sqlite_master|information_schema|sleep\s*\(\s*\d|benchmark\s*\("
    r"|waitfor\s+delay|[\"']\$(?:where|ne|gt|regex)[\"']\s*:|\$\(\s*(?:whoami|id|cat|sh|bash))",
    re.IGNORECASE,
)

SENSITIVE_PATH_RE = re.compile(
    r"^/(?:api/(?:v\d+/)?)?(?:login|signin|auth|admin|token|register|password)",
    re.IGNORECASE,
)


def compute_special_char_ratio(text: str) -> float:
    if not text:
        return 0.0
    special = sum(1 for ch in text if not (ch.isalnum() or ch in ' -_/.:"{}[],'))
    return special / len(text)


@dataclass
class CompiledRule:
    id: str
    name: str
    pattern: str
    literal_hint: str
    regex: re.Pattern[str]
    action: str = "honeypot"
    source: str = "builtin"
    severity: str = "high"


class RuleCache:
    def __init__(self, honeypot_url: str = "http://honeypot:5000") -> None:
        self.rules: Dict[str, CompiledRule] = {}
        self.trapped_clients: Dict[str, Dict[str, Any]] = {}
        self.blocked_clients: Dict[str, Dict[str, Any]] = {}
        self.elevated_clients: Dict[str, float] = {}
        self.honeypot_url: str = honeypot_url.rstrip("/")
        self.rule_match_hits: int = 0

    def upsert_rule(self, rule: Dict[str, Any]) -> bool:
        if not rule or not rule.get("id") or not rule.get("pattern"):
            return False
        rid = str(rule["id"])
        if rule.get("active") is False or (rule.get("status") and rule.get("status") != "active"):
            self.rules.pop(rid, None)
            return True
        try:
            compiled = re.compile(rule["pattern"], re.IGNORECASE)
        except re.error:
            return False
        self.rules[rid] = CompiledRule(
            id=rid,
            name=str(rule.get("name") or f"Rule-{rid}"),
            pattern=str(rule["pattern"]),
            literal_hint=str(rule.get("literal_hint") or "").lower(),
            regex=compiled,
            action=str(rule.get("action") or "honeypot"),
            source=str(rule.get("source") or "builtin"),
            severity=str(rule.get("severity") or "high"),
        )
        return True

    def remove_rule(self, rule_id: Any) -> bool:
        return self.rules.pop(str(rule_id), None) is not None

    def sync_rules(self, rule_list: List[Dict[str, Any]]) -> None:
        self.rules.clear()
        for r in rule_list or []:
            self.upsert_rule(r)

    def trap_client(
        self,
        client_key: str,
        reason: str = "Threat detected",
        ttl_sec: float = 900.0,
        honeypot_url: Optional[str] = None,
    ) -> None:
        if not client_key:
            return
        self.trapped_clients[str(client_key)] = {
            "reason": reason,
            "expires_at": time.time() + ttl_sec,
            "honeypot_url": (honeypot_url or self.honeypot_url).rstrip("/"),
        }

    def untrap_client(self, client_key: str) -> None:
        self.trapped_clients.pop(str(client_key), None)

    def block_client(self, client_key: str, reason: str = "Blocked", ttl_sec: float = 900.0) -> None:
        if not client_key:
            return
        self.blocked_clients[str(client_key)] = {"reason": reason, "expires_at": time.time() + ttl_sec}

    def mark_elevated(self, client_key: str, ttl_sec: float = 120.0) -> None:
        if client_key:
            self.elevated_clients[str(client_key)] = time.time() + ttl_sec

    def is_client_trapped(self, client_ip: str, session_id: str = "") -> Optional[Dict[str, Any]]:
        now = time.time()
        for key in (client_ip, session_id):
            if not key:
                continue
            entry = self.trapped_clients.get(str(key))
            if entry:
                if entry["expires_at"] > now:
                    return entry
                self.trapped_clients.pop(str(key), None)
        return None

    def is_client_blocked(self, client_ip: str, session_id: str = "") -> Optional[Dict[str, Any]]:
        now = time.time()
        for key in (client_ip, session_id):
            if not key:
                continue
            entry = self.blocked_clients.get(str(key))
            if entry:
                if entry["expires_at"] > now:
                    return entry
                self.blocked_clients.pop(str(key), None)
        return None

    def is_client_elevated(self, client_ip: str) -> bool:
        exp = self.elevated_clients.get(str(client_ip))
        if not exp:
            return False
        if exp > time.time():
            return True
        self.elevated_clients.pop(str(client_ip), None)
        return False

    def match_rules(self, inspection_text: str) -> Optional[CompiledRule]:
        if not inspection_text or not self.rules:
            return None
        lower = inspection_text.lower()
        for rule in list(self.rules.values()):
            if rule.literal_hint and rule.literal_hint not in lower:
                continue
            if rule.regex.search(inspection_text):
                self.rule_match_hits += 1
                return rule
        return None

    def needs_deep_inspect(self, path: str, query_string: str, body_text: str, client_ip: str) -> bool:
        if self.is_client_elevated(client_ip):
            return True
        if SENSITIVE_PATH_RE.search(path or ""):
            return True

        combined = f"{query_string or ''} {body_text or ''}".strip()
        if not combined:
            return False

        decoded = unquote_plus(combined)
        if SUSPICIOUS_LEXICAL_RE.search(decoded) or SUSPICIOUS_LEXICAL_RE.search(combined):
            return True
        if len(decoded) > 32 and compute_special_char_ratio(decoded) > 0.35:
            return True
        return False

    def sync_policy(self, policy: Dict[str, Any]) -> None:
        if not policy:
            return
        if policy.get("honeypot_url"):
            self.honeypot_url = str(policy["honeypot_url"]).rstrip("/")
        if isinstance(policy.get("rules"), list):
            self.sync_rules(policy["rules"])
        if isinstance(policy.get("trapped_clients"), list):
            self.trapped_clients.clear()
            for tc in policy["trapped_clients"]:
                if tc.get("active", True):
                    self.trap_client(
                        tc["client_ip"],
                        reason=tc.get("reason", "Trapped by Engine"),
                        ttl_sec=float(tc.get("ttl_sec", 900)),
                        honeypot_url=tc.get("honeypot_url") or self.honeypot_url,
                    )

    def get_stats(self) -> Dict[str, int]:
        return {
            "active_rules": len(self.rules),
            "trapped_clients": len(self.trapped_clients),
            "blocked_clients": len(self.blocked_clients),
            "rule_match_hits": self.rule_match_hits,
        }
