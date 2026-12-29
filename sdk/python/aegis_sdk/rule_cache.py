from __future__ import annotations

import base64
import html
import re
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote, unquote_plus

SUSPICIOUS_LEXICAL_RE = re.compile(
    r"(?:(?:'|\"|\))\s*(?:or|and)\s+(?:'?\d|true\b|'[^']{1,12}'\s*=)|\bunion\s+(?:all\s+|distinct\s+)?select\b"
    r"|\bselect\s*\([^)]{0,24}\)\s*from\s*\("
    r"|;\s*(?:drop|truncate|alter|delete\s+from|insert\s+into|declare\s+@|exec\s+master\.)"
    r"|\b(?:xp_cmdshell|sp_executesql|fn_varbintohexstr|json_extract|json_depth|sleep|pg_sleep|benchmark|extractvalue|updatexml|load_file)\s*\("
    r"|waitfor\s+delay|into\s+(?:outfile|dumpfile)|sqlite_master|information_schema|pg_catalog"
    r"|<\s*(?:script|iframe|object|embed|svg|img|math|body|details|marquee|xs:include|xs:import)\b"
    r"|(?:^|[\s/'\"<>`(\*;\\])on[a-z]{3,28}\s*="
    r"|(?:javascript|vbscript)\s*:\s*(?:alert|confirm|prompt|eval|void|document|window|fetch|settimeout|setinterval|function|atob|/\*)"
    r"|data\s*:\s*(?:text/html|image/svg\+xml)"
    r"|\b(?:alert|confirm|prompt)\s*(?:\?\.|\.\s*(?:call|apply)\s*)?\(|\(\s*(?:alert|confirm|prompt)\s*\)\s*\(|\b(?:alert|confirm|prompt)\s*`"
    r"|\beval\s*\(\s*atob\s*\(|\bdocument\s*(?:\?\.|\[\s*['\"])(?:cookie|domain)"
    r"|(?:\.\./|\.\.\\){2}|/etc/(?:passwd|shadow|hosts)|ntuser\.dat|\\\\[^\\]{1,32}\\[a-z]\$\\|file:///etc/"
    r"|169\.254\.169\.254|metadata\.google\.internal|::ffff:(?:169\.254|127\.0)"
    r"|(?:https?|gopher|file)://(?:\[::1\]|2852039166|2130706433|0xa9fea9fe|0x7f000001|127\.0\.0\.1|localhost)"
    r"|\$\{\s*jndi:"
    r"""|["']?\$(?:where|ne|gt|gte|lt|lte|regex|expr|function|or|and|nor|nin|exists)["']?\s*[:=]|\[\$(?:ne|gt|gte|lt|lte|regex|where|or|and|in|nin)\]="""
    r"|\bdb\.[a-z_][a-z0-9_]{1,28}\.(?:insert|find|update|remove|drop|eval)\s*\(|;\s*var\s+[a-z_][a-z0-9_]{0,16}\s*=\s*new\s+date\s*\("
    r"|\$\(\s*(?:whoami|id|cat|sh|bash|curl|wget|printf|echo|rev|base64|ls|uname|getent)\b"
    r"|(?:;|\|\||&&|\|)\s*(?:cat|ls|dir|id|whoami|uname|curl|wget|nc|ncat|bash|sh|getent|nslookup|dig|ping|printf|echo|rev|base64|powershell|cmd\.exe|set\s+/a)\b"
    r"|`(?:whoami|id|cat|uname|curl|wget|ls|sh|bash|printf|echo)[^`]{0,90}`|\$\{ifs\}|\$ifs(?:\$\d|\b)|\$\(\(\s*\d{2,6}\s*[*+\-/]\s*\d{2,6}\s*\)\)"
    r"|\$\{@?(?:print|system|exec|eval)\s*\(|server\.scripttimeout"
    r"|<!\s*(?:doctype|entity)\b|<!--\s*#(?:exec|include|echo|config|printenv|set|if)\b|xi:include|xsi:schemaLocation"
    r"|\(\s*[&|!]\s*\([a-z0-9_.-]{1,32}\s*[*~<>]?=|\*\s*\)\s*\(\s*[|&]\s*\(|[a-z0-9_.-]{2,32}:\d{1,3}\.\d{1,3}\.\d{1,4}\.\d{1,4}:?="
    r"""|__proto__|constructor\s*(?:\.\s*prototype|\[\s*["']prototype["']\s*\])|["']constructor["']\s*:\s*\{\s*["']prototype["']\s*:"""
    r"|(?:\r\n|\r|\n)\s*(?:set-cookie|location|content-length|rcpt\s+to|mail\s+from|vrfy|expn|ehlo|helo|quit\b|[a-z]\d{1,5}\s+(?:capability|fetch|login))"
    r"|\{\{\s*(?:config|self|request|lipsum|\d+\s*[*+\-/]\s*\d+)|(?:\$|#)\{\s*\d{1,6}\s*[*+\-/]\s*\d{1,6}\s*\}|<#(?:assign|list|import)\b|freemarker\.template\.utility\.execute|<%=\s*[^%]{1,60}%>|__class__\s*\.\s*__(?:mro|subclasses)__"
    r"|class\.module\.classloader|!!python/object|rO0ABXNy|php://(?:filter|input)"
    r"|(?:^|/)(?:\.env|\.git/config|wp-config\.php|actuator/env)|encoding\s*=\s*['\"]utf-7['\"]|\+ADw(?:AIQ)?-)",
    re.IGNORECASE,
)

SCANNER_UA_RE = re.compile(
    r"(?:sqlmap|nikto|acunetix|nessus|masscan|hydra|dirbuster|nuclei|wfuzz|gobuster|openvas|ffuf|fuzz faster|burpcollaborator|interact\.sh|oastify|\.nasl)",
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
_B64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{12,4096}={0,2})(?![A-Za-z0-9+/_-])")

SKIP_INSPECT_HEADERS = frozenset(
    {
        "host",
        "connection",
        "content-length",
        "content-type",
        "accept",
        "accept-encoding",
        "accept-language",
        "authorization",
        "proxy-authorization",
        "cache-control",
        "pragma",
        "upgrade",
        "sec-fetch-site",
        "sec-fetch-mode",
        "sec-fetch-dest",
        "sec-ch-ua",
        "sec-ch-ua-mobile",
        "sec-ch-ua-platform",
        "x-forwarded-for",
        "x-forwarded-proto",
        "x-forwarded-host",
        "x-real-ip",
        "x-request-id",
        "x-aegis-client-ip",
        "x-aegis-sdk-key",
        "x-aegis-admin-key",
        "x-api-key",
        "user-agent",
    }
)


def extract_inspectable_headers(headers: Dict[str, str]) -> str:
    if not headers:
        return ""
    parts: List[str] = []
    total = 0
    for raw_k, raw_v in headers.items():
        k = raw_k.lower()
        if k in SKIP_INSPECT_HEADERS or k.startswith("x-aegis-"):
            continue
        v = str(raw_v or "")
        if not v:
            continue
        seg = f"{k}:{v}"
        parts.append(seg)
        total += len(seg)
        if total >= 2048:
            break
    return " ".join(parts)[:2048]


def canonicalize_light(text: str) -> Tuple[str, str]:
    """
    Lightweight linear-time multi-pass canonicalizer mirrored from Engine `canonicalizer.py`:
    defeats overlong UTF-8, Unicode CRLF truncation, double/triple URL encoding, HTML entities,
    \\uXXXX / \\xXX escapes, null bytes, MySQL versioned comments, and SQL inline comment splitting.
    Returns (canonical_spaced, comment_collapsed).
    """
    if not text:
        return "", ""
    cur = text
    if not any(m in cur for m in ("%", "+", "&", "\\", "/*", "${", "\x00", "/./")):
        clean = _SPACE_RUN_RE.sub(" ", cur).strip()
        return clean, clean

    if "%" in cur:
        for seq, rep in (
            ("%c0%ae", "."),
            ("%e0%80%ae", "."),
            ("%c0%af", "/"),
            ("%e0%80%af", "/"),
            ("%c1%9c", "\\"),
            ("%c0%5c", "\\"),
            ("%e5%98%8d", "\r"),
            ("%e5%98%8a", "\n"),
            ("%c4%8d", "\r"),
            ("%c4%8a", "\n"),
        ):
            if seq in cur.lower():
                cur = re.sub(re.escape(seq), rep, cur, flags=re.IGNORECASE)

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

    if "/./" in spaced:
        spaced = spaced.replace("/./", "/")
        collapsed = collapsed.replace("/./", "/")

    return _SPACE_RUN_RE.sub(" ", spaced).strip(), _SPACE_RUN_RE.sub(" ", collapsed).strip()


def has_suspicious_base64_token(text: str) -> bool:
    if not text or len(text) < 12:
        return False
    scan = text[:16384] if len(text) > 16384 else text
    if "%" in scan:
        scan = unquote(scan)
    checked = 0
    for m in _B64_TOKEN_RE.finditer(scan):
        tok = m.group(1)
        if len(tok) < 12 or len(set(tok[:24])) <= 2:
            continue
        has_mixed = any("A" <= c <= "Z" for c in tok) and any("a" <= c <= "z" for c in tok)
        has_sym = any(c in "+/=" for c in tok)
        if not (has_mixed or has_sym):
            continue
        checked += 1
        if checked > 8:
            break
        padded = tok.replace("-", "+").replace("_", "/")
        rem = len(padded) % 4
        if rem == 1:
            continue
        if rem:
            padded += "=" * (4 - rem)
        try:
            raw = base64.b64decode(padded, validate=True)
        except Exception:
            continue
        if len(raw) < 6:
            continue
        printable = sum(1 for b in raw if (32 <= b <= 126) or b in (9, 10, 13))
        if printable / len(raw) < 0.82:
            continue
        decoded = raw.decode("utf-8", errors="ignore")
        if SUSPICIOUS_LEXICAL_RE.search(decoded):
            return True
        canon, coll = canonicalize_light(decoded)
        if SUSPICIOUS_LEXICAL_RE.search(canon) or (coll != canon and SUSPICIOUS_LEXICAL_RE.search(coll)):
            return True
    return False


def compute_special_char_ratio(text: str) -> float:
    if not text:
        return 0.0
    sample = text[:4096]
    special = sum(1 for ch in sample if not (ch.isalnum() or ch in ' -_/.:"{}[],'))
    return special / len(sample)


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

    def has_high_confidence_local_signature(
        self,
        path: str,
        query_string: str,
        body_text: str,
        user_agent: str = "",
        headers_preview: str = "",
    ) -> Optional[str]:
        """Returns a deterministic fallback rule ID ONLY on high-confidence attack signatures (never on /login or high-char-ratio heuristics)."""
        if user_agent and SCANNER_UA_RE.search(user_agent):
            return "local-fallback-scanner-ua"
        raw_path = path or ""
        combined = f"{raw_path} {query_string or ''} {body_text or ''} {user_agent or ''} {headers_preview or ''}".strip()
        if not combined:
            return None
        canonical, collapsed = canonicalize_light(combined)
        if (
            SUSPICIOUS_LEXICAL_RE.search(canonical)
            or (collapsed != canonical and SUSPICIOUS_LEXICAL_RE.search(collapsed))
            or SUSPICIOUS_LEXICAL_RE.search(combined)
        ):
            return "local-fallback-owasp"
        if has_suspicious_base64_token(f"{raw_path} {query_string or ''} {body_text or ''} {headers_preview or ''}"):
            return "local-fallback-base64"
        return None

    def needs_deep_inspect(
        self,
        path: str,
        query_string: str,
        body_text: str,
        client_ip: str,
        user_agent: str = "",
        headers_preview: str = "",
    ) -> bool:
        if self.is_client_elevated(client_ip):
            return True
        raw_path = path or ""
        if SENSITIVE_PATH_RE.search(raw_path):
            return True
        if user_agent and SCANNER_UA_RE.search(user_agent):
            return True

        # Ultra-fast O(n) clean path-only short-circuit
        if not query_string and not body_text and not headers_preview:
            ua_suspect = bool(user_agent and any(c in user_agent for c in ("${", "'", "<", "`", "http://")))
            if not ua_suspect and not any(c in raw_path for c in ("%", "..", "<", "'", "$", "(", ";", "`")):
                return False

        combined = f"{raw_path} {query_string or ''} {body_text or ''} {user_agent or ''} {headers_preview or ''}".strip()
        if not combined:
            return False
        canonical, collapsed = canonicalize_light(combined)
        if (
            SUSPICIOUS_LEXICAL_RE.search(canonical)
            or (collapsed != canonical and SUSPICIOUS_LEXICAL_RE.search(collapsed))
            or SUSPICIOUS_LEXICAL_RE.search(combined)
        ):
            return True
        if has_suspicious_base64_token(f"{raw_path} {query_string or ''} {body_text or ''} {headers_preview or ''}"):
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
