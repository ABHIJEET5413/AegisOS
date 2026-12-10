from __future__ import annotations

import html
import re
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote_plus

SUSPICIOUS_LEXICAL_RE = re.compile(
    r"(?:'\s*(?:or|and)\s+(?:'?\d|true\b|'[^']{1,12}'\s*=)|union\s+(?:all\s+|distinct\s+)?select"
    r"|;\s*(?:drop|truncate|alter|delete\s+from|insert\s+into)"
    r"|<\s*(?:script|iframe|object|embed|svg|img|math)\b"
    r"|on(?:error|load|mouseover|focus|click|toggle|begin)\s*="
    r"|(?:javascript|vbscript)\s*:|data\s*:\s*text/html"
    r"|(?:\.\./|\.\.\\){2}|/etc/(?:passwd|shadow)"
    r"|169\.254\.169\.254|metadata\.google\.internal|::ffff:(?:169\.254|127\.0)"
    r"|(?:https?|gopher|file)://(?:\[::1\]|2852039166|2130706433|0xa9fea9fe|0x7f000001|127\.0\.0\.1|localhost)"
    r"|\$\{\s*jndi:|sqlite_master|information_schema|pg_catalog"
    r"|(?:sleep|pg_sleep|benchmark|extractvalue|updatexml|load_file)\s*\(|waitfor\s+delay|into\s+(?:outfile|dumpfile)"
    r"""|["']\$(?:where|ne|gt|gte|lt|lte|regex|expr)["']\s*:|\[\$(?:ne|gt|regex)\]="""
    r"|\$\(\s*(?:whoami|id|cat|sh|bash|curl|wget)|(?:;|\|\||&&|\|)\s*(?:cat|id|whoami|uname|curl|wget|bash|sh)\b|\$\{ifs\}"
    r"|<!\s*(?:doctype|entity)\b|xi:include"
    r"""|__proto__|constructor\s*(?:\.\s*prototype|\[\s*["']prototype["']\s*\])|["']constructor["']\s*:\s*\{\s*["']prototype["']\s*:"""
    r"|(?:\r\n|\r|\n)\s*(?:set-cookie|location|content-length)\s*:"
    r"|\{\{\s*(?:config|self|request|lipsum|\d+\s*\*\s*\d+)|__class__\s*\.\s*__(?:mro|subclasses)__"
    r"|class\.module\.classloader|!!python/object|rO0ABXNy|php://(?:filter|input)"
    r"|(?:^|/)(?:\.env|\.git/config|wp-config\.php|actuator/env))",
    re.IGNORECASE,
)

SENSITIVE_PATH_RE = re.compile(
    r"^/(?:api/(?:v\d+/)?)?(?:login|signin|auth|admin|token|register|password)",
    re.IGNORECASE,
)

_UNICODE_ESC_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
_HEX_ESC_RE = re.compile(r"\\x([0-9a-fA-F]{2})")
_MYSQL_VER_RE = re.compile(r"/\*!\d*\s*([^*]{1,200}?)\s*\*/")
_INLINE_COMMENT_RE = re.compile(r"/\*[^*]{0,200}\*/")
_LOG4J_WRAP_RE = re.compile(r"\$\{(?:lower|upper):([a-zA-Z0-9:/.-]{1,8})\}", re.IGNORECASE)
_SPACE_RUN_RE = re.compile(r"[ \t\f\v]+")


def canonicalize_light(text: str) -> Tuple[str, str]:
    """
    Lightweight linear-time multi-pass canonicalizer mirrored from Engine `canonicalizer.py`:
    defeats double/triple URL encoding, HTML entities, \\uXXXX / \\xXX escapes, null bytes,
    MySQL versioned comments, and SQL inline comment splitting.
    Returns (canonical_spaced, comment_collapsed).
    """
    if not text:
        return "", ""
    cur = text
    for _ in range(3):
        if "%" not in cur and "+" not in cur:
            break
        nxt = unquote_plus(cur)
        if nxt == cur:
            break
        cur = nxt

    if "&" in cur:
        cur = html.unescape(cur)

    if "\\" in cur:
        cur = _UNICODE_ESC_RE.sub(lambda m: chr(int(m.group(1), 16)), cur)
        cur = _HEX_ESC_RE.sub(lambda m: chr(int(m.group(1), 16)), cur)

    if "\x00" in cur:
        cur = cur.replace("\x00", "")

    if "${" in cur:
        cur = _LOG4J_WRAP_RE.sub(r"\1", cur)

    spaced = cur
    collapsed = cur
    if "/*" in cur and "*/" in cur:
        unwrapped = _MYSQL_VER_RE.sub(r" \1 ", cur)
        spaced = _INLINE_COMMENT_RE.sub(" ", unwrapped)
        collapsed = _INLINE_COMMENT_RE.sub("", unwrapped)

    return _SPACE_RUN_RE.sub(" ", spaced).strip(), _SPACE_RUN_RE.sub(" ", collapsed).strip()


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
        canonical, collapsed = canonicalize_light(inspection_text)
        candidates = [canonical]
        if collapsed and collapsed != canonical:
            candidates.append(collapsed)
        if inspection_text != canonical:
            candidates.append(inspection_text)

        for rule in list(self.rules.values()):
            for text in candidates:
                if rule.literal_hint and rule.literal_hint not in text.lower():
                    continue
                if rule.regex.search(text):
                    self.rule_match_hits += 1
                    return rule
        return None

    def needs_deep_inspect(self, path: str, query_string: str, body_text: str, client_ip: str) -> bool:
        if self.is_client_elevated(client_ip):
            return True
        if SENSITIVE_PATH_RE.search(path or ""):
            return True

        raw_path = path or ""
        if not query_string and not body_text:
            if SUSPICIOUS_LEXICAL_RE.search(raw_path) or "%" in raw_path:
                canonical, _ = canonicalize_light(raw_path)
                if SUSPICIOUS_LEXICAL_RE.search(canonical):
                    return True
            return False

        combined = f"{raw_path} {query_string or ''} {body_text or ''}".strip()
        canonical, collapsed = canonicalize_light(combined)
        if (
            SUSPICIOUS_LEXICAL_RE.search(canonical)
            or (collapsed != canonical and SUSPICIOUS_LEXICAL_RE.search(collapsed))
            or SUSPICIOUS_LEXICAL_RE.search(combined)
        ):
            return True
        payload_only = f"{query_string or ''} {body_text or ''}".strip()
        if len(payload_only) > 32 and compute_special_char_ratio(payload_only) > 0.35:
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
