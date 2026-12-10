from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote_plus

from .redos import extract_literal_hint, is_redos_safe

# Generic, app-agnostic benign edge-case corpus (apostrophes, GraphQL, nested JSON, JWTs, URLs)
# ALWAYS merged with the target service's live rolling NORMAL traffic ring buffer before deployment.
GENERIC_BENIGN_EDGE_CASES: List[str] = [
    "/api/v1/users?search=O'Brien",
    "/api/v1/customers?name=McDonald's+Corp",
    "/api/v1/articles?title=What's+new+in+2026",
    '/graphql {"query":"query GetUser($id: ID!) { user(id: $id) { id name email roles } }","variables":{"id":"usr_42"}}',
    '/api/v1/events {"event":"order.created","meta":{"tags":["priority","eu-west"],"note":"Ship to St. John\'s Rd"}}',
    "/api/v1/search?q=select+best+option+for+team&sort=asc&page=2",
    "/api/v1/docs?url=https://docs.example.com/v2/guide?ref=home",
    '/api/v1/auth/verify {"token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"}',
    "/api/v1/records/550e8400-e29b-41d4-a716-446655440000",
    '/api/v1/comments {"body":"Price is $49.99 & includes 10% discount (valid until Friday)."}',
]

# Structured, linear-time attack signature extractors
EXTRACTION_TEMPLATES: List[Tuple[str, str, str]] = [
    ("sqli", r"union\s+(?:all\s+)?select\s+[a-z0-9_,*.\s]{3,48}\s+from\s+[a-z0-9_.]+", "SQLi UNION Extraction"),
    ("sqli", r"'\s*(?:or|and)\s+'?[a-z0-9]{1,8}'?\s*=\s*'?[a-z0-9]{1,8}'?(?:\s*--)?", "SQLi Boolean Tautology"),
    ("sqli", r";\s*(?:drop|delete|truncate|alter)\s+(?:table|database)\s+[a-z0-9_]+", "SQLi Destructive Stacked Query"),
    ("sqli", r"(?:sleep|benchmark)\s*\(\s*\d{1,4}\s*\)", "SQLi Blind Timing Payload"),
    ("sqli", r"from\s+(?:sqlite_master|information_schema|pg_catalog)\b", "SQLi System Catalog Probe"),
    ("xss", r"<\s*script[^>]{0,40}>[^<]{1,60}</\s*script\s*>", "XSS Script Injection"),
    ("xss", r"<\s*(?:img|svg|iframe)[^>]{0,60}on(?:error|load)\s*=\s*[^>\s]{2,40}", "XSS Event Handler"),
    ("path_traversal", r"(?:\.\./|\.\.\\){2,}[a-z0-9_./\\-]{2,40}", "Path Traversal Sequence"),
    ("cmd_injection", r"(?:;|\|\||&&|\|)\s*(?:cat|ls|id|whoami|uname|bash|sh)\s+[^\r\n&]{1,36}", "OS Command Injection"),
    ("ssrf", r"(?:169\.254\.169\.254|metadata\.google\.internal)[^\s&]{0,40}", "Cloud Metadata SSRF"),
    ("ssti", r"\$\{\s*jndi:[^}\s]{3,60}\}", "JNDI / Template Injection"),
]


class AdaptiveImmunityExtractor:
    """
    ReDoS-safe, live-traffic-validated Adaptive Immunity rule generator with governance:
      - Extracts linear-time regex signatures + literal pre-screen hints from Shadow Honeypot captures.
      - Enforces static + empirical ReDoS safety verification (`is_redos_safe`).
      - Enforces 0% false positive rate against BOTH generic benign edge cases AND the
        target service's live rolling NORMAL traffic corpus.
      - Assigns initial lifecycle state based on service governance:
        `auto_deploy` -> active | `shadow` -> shadow | `approval_required` -> pending_approval.
    """

    def extract_candidate_rule(
        self,
        *,
        service_name: str,
        path: str,
        query_string: str,
        body: str,
        trap_reason: str,
        next_rule_num: int,
        existing_patterns: List[str],
        live_normal_corpus: List[str],
        governance: str = "shadow",
        shadow_duration_sec: float = 300.0,
    ) -> Optional[Dict[str, Any]]:
        raw_blob = f"{path}?{query_string} {body}".strip()
        decoded = unquote_plus(raw_blob)
        full_benign_corpus = GENERIC_BENIGN_EDGE_CASES + list(live_normal_corpus or [])

        candidate_pattern: Optional[str] = None
        rule_type = "adaptive_signature"
        label = "Extracted Payload Signature"
        sample_literal = ""

        # 1. Structured OWASP exploit signature extraction
        for rtype, finder_pat, desc in EXTRACTION_TEMPLATES:
            m = re.search(finder_pat, decoded, re.IGNORECASE)
            if m:
                sample_literal = m.group(0).strip()
                escaped = re.escape(sample_literal)
                candidate_pattern = re.sub(r"(?:\\\s)+", r"\\s+", escaped)
                rule_type = rtype
                label = desc
                break

        # 2. Fallback token extraction (never turn plain auth credentials into regex rules)
        if candidate_pattern is None:
            if "brute" in (trap_reason or "").lower() or any(
                k in (path or "").lower() for k in ("/login", "/signin", "/auth", "/token")
            ):
                return None
            tokens = re.findall(r"[^\s&]{10,64}", decoded)
            for tok in tokens:
                if any(marker in tok for marker in ("<script", "../", ";drop", "--", "$(", "${jndi", "/*")):
                    sample_literal = tok[:48]
                    candidate_pattern = re.escape(sample_literal)
                    break

        if not candidate_pattern or candidate_pattern in existing_patterns:
            return None

        # Gate 1: ReDoS linear-time verification
        safe, _ = is_redos_safe(candidate_pattern)
        if not safe:
            return None

        # Gate 2: 0% False Positive check against live service normal traffic + benign edge cases
        compiled = re.compile(candidate_pattern, re.IGNORECASE)
        for benign in full_benign_corpus:
            if compiled.search(benign):
                return None

        # Gate 3: Governance lifecycle state
        gov = (governance or "shadow").lower()
        now = time.time()
        if gov == "auto_deploy":
            status = "active"
            shadow_until = 0.0
            active = True
        elif gov == "approval_required":
            status = "pending_approval"
            shadow_until = 0.0
            active = False
        else:
            status = "shadow"
            shadow_until = now + max(10.0, float(shadow_duration_sec))
            active = True

        return {
            "id": f"auto-rule-{next_rule_num}",
            "service_name": service_name or "*",
            "rule_num": next_rule_num,
            "name": f"Auto-rule #{next_rule_num} ({label})",
            "pattern": candidate_pattern,
            "literal_hint": extract_literal_hint(candidate_pattern),
            "rule_type": rule_type,
            "action": "block",
            "severity": "critical",
            "source": "adaptive_immunity",
            "status": status,
            "shadow_until": shadow_until,
            "active": active,
            "sample_payload": sample_literal[:256],
            "created_at": now,
        }
