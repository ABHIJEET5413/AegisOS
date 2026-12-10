from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional
from urllib.parse import unquote_plus

from .redos import extract_literal_hint, is_redos_safe


@dataclass
class RuleMatch:
    rule_id: str
    rule_name: str
    attack_type: str
    action: str  # honeypot | block | rate_limit
    severity: str
    score: float
    source: str
    status: str = "active"  # active | shadow
    matched_text: str = ""


# Linear-time, ReDoS-safe OWASP heuristic rules carefully tuned to avoid
# false positives on legitimate inputs (apostrophes like O'Brien, GraphQL, rich JSON, JWTs).
BUILTIN_RULES: List[Dict[str, Any]] = [
    {
        "id": "builtin-sqli-tautology",
        "service_name": "*",
        "name": "SQLi Boolean Tautology / Auth Bypass",
        "pattern": r"(?:'|\"|%27)\s*(?:or|and)\s+(?:'?\d{1,6}'?\s*=\s*'?\d{1,6}'?|true\b|'[^']{1,16}'\s*=\s*'[^']{1,16}')|\bor\b\s+\d{1,6}\s*=\s*\d{1,6}\s*(?:--|#|/\*|$)",
        "literal_hint": "",
        "rule_type": "sqli",
        "action": "honeypot",
        "severity": "critical",
        "source": "builtin",
        "status": "active",
    },
    {
        "id": "builtin-sqli-union",
        "service_name": "*",
        "name": "SQLi UNION SELECT Extraction",
        "pattern": r"\bunion\s+(?:all\s+)?select\b|\bselect\b[^;]{1,80}\bfrom\s+(?:information_schema|sqlite_master|pg_catalog|mysql\.user)\b",
        "literal_hint": "select",
        "rule_type": "sqli",
        "action": "honeypot",
        "severity": "critical",
        "source": "builtin",
        "status": "active",
    },
    {
        "id": "builtin-sqli-stacked",
        "service_name": "*",
        "name": "SQLi Stacked Query / Time-Based Blind",
        "pattern": r";\s*(?:drop|truncate|alter|delete\s+from)\s+(?:table|database|[a-z_][a-z0-9_]{1,40})\b|\b(?:sleep|benchmark)\s*\(\s*\d{1,4}\s*[,)]|\bwaitfor\s+delay\s+'",
        "literal_hint": "",
        "rule_type": "sqli",
        "action": "honeypot",
        "severity": "critical",
        "source": "builtin",
        "status": "active",
    },
    {
        "id": "builtin-xss-script",
        "service_name": "*",
        "name": "Cross-Site Scripting (XSS) Injection",
        "pattern": r"<\s*script\b|</\s*script\s*>|\bon(?:error|load|mouseover|focus)\s*=\s*['\"]?(?:alert|fetch|eval|document|window|location)|javascript\s*:\s*(?:alert|eval|void|document)|<\s*(?:svg|img|iframe)\b[^>]{0,120}\bon(?:error|load)\s*=",
        "literal_hint": "",
        "rule_type": "xss",
        "action": "honeypot",
        "severity": "high",
        "source": "builtin",
        "status": "active",
    },
    {
        "id": "builtin-path-traversal",
        "service_name": "*",
        "name": "Directory / Path Traversal (LFI)",
        "pattern": r"(?:\.\./|\.\.\\|%2e%2e%2f|%2e%2e/){2,}|/etc/(?:passwd|shadow)|windows[/\\]win\.ini",
        "literal_hint": "",
        "rule_type": "path_traversal",
        "action": "honeypot",
        "severity": "high",
        "source": "builtin",
        "status": "active",
    },
    {
        "id": "builtin-cmd-injection",
        "service_name": "*",
        "name": "OS Command Injection",
        "pattern": r"(?:;|\|\||&&|\|)\s*(?:cat|ls|id|whoami|uname|curl|wget|nc|bash|sh|powershell)\b(?:\s+|$)|\$\(\s*(?:whoami|id|cat|sh|bash|curl|wget)\b|`(?:whoami|id|cat|uname)[^`]{0,40}`",
        "literal_hint": "",
        "rule_type": "cmd_injection",
        "action": "honeypot",
        "severity": "critical",
        "source": "builtin",
        "status": "active",
    },
    {
        "id": "builtin-ssrf-metadata",
        "service_name": "*",
        "name": "Cloud Metadata SSRF Probe",
        "pattern": r"169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200/latest/meta-data",
        "literal_hint": "",
        "rule_type": "ssrf",
        "action": "honeypot",
        "severity": "critical",
        "source": "builtin",
        "status": "active",
    },
    {
        "id": "builtin-nosql-injection",
        "service_name": "*",
        "name": "NoSQL Operator Injection",
        "pattern": r"""["']\$(?:where|ne|gt|gte|lt|lte|regex|expr)["']\s*:""",
        "literal_hint": "$",
        "rule_type": "nosql_injection",
        "action": "honeypot",
        "severity": "high",
        "source": "builtin",
        "status": "active",
    },
    {
        "id": "builtin-ssti-probe",
        "service_name": "*",
        "name": "Server-Side Template Injection (SSTI)",
        "pattern": r"\{\{\s*(?:config|self|request|lipsum|cycler|joiner|namespace|\d+\s*\*\s*\d+)\b|\$\{\s*(?:jndi:|T\(java\.lang)",
        "literal_hint": "",
        "rule_type": "ssti",
        "action": "honeypot",
        "severity": "critical",
        "source": "builtin",
        "status": "active",
    },
]


class HeuristicRuleEngine:
    """
    Linear-time, ReDoS-safe rule matcher supporting global and per-service rules,
    literal hint pre-screening, and shadow-mode governance evaluation.
    """

    def __init__(self) -> None:
        self._compiled_builtin: List[Dict[str, Any]] = []
        self._compiled_active_dynamic: List[Dict[str, Any]] = []
        self._compiled_shadow_dynamic: List[Dict[str, Any]] = []
        self._compile_builtins()

    def _compile_builtins(self) -> None:
        self._compiled_builtin.clear()
        for r in BUILTIN_RULES:
            safe, reason = is_redos_safe(r["pattern"])
            if not safe:
                raise ValueError(f"Builtin rule {r['id']} failed ReDoS safety check: {reason}")
            self._compiled_builtin.append(
                {
                    **r,
                    "literal_hint": (r.get("literal_hint") or "").lower(),
                    "regex": re.compile(r["pattern"], re.IGNORECASE),
                }
            )

    def sync_dynamic_rules(self, rules: List[Dict[str, Any]]) -> None:
        active_list: List[Dict[str, Any]] = []
        shadow_list: List[Dict[str, Any]] = []
        for r in rules:
            if not r.get("active", True):
                continue
            if r.get("source") == "builtin":
                continue
            status = str(r.get("status") or "active")
            if status not in ("active", "shadow"):
                continue
            safe, _ = is_redos_safe(r["pattern"])
            if not safe:
                continue
            try:
                entry = {
                    **r,
                    "service_name": str(r.get("service_name") or "*"),
                    "literal_hint": (r.get("literal_hint") or extract_literal_hint(r["pattern"])).lower(),
                    "regex": re.compile(r["pattern"], re.IGNORECASE),
                }
                if status == "shadow":
                    shadow_list.append(entry)
                else:
                    active_list.append(entry)
            except re.error:
                continue
        self._compiled_active_dynamic = active_list
        self._compiled_shadow_dynamic = shadow_list

    def get_builtin_rule_defs(self) -> List[Dict[str, Any]]:
        return [dict(r) for r in BUILTIN_RULES]

    def _match_list(
        self,
        rule_list: List[Dict[str, Any]],
        service_name: str,
        candidates: tuple[str, str],
        lower_candidates: tuple[str, str],
    ) -> Optional[RuleMatch]:
        for rule in rule_list:
            svc = rule.get("service_name", "*")
            if svc != "*" and svc != service_name:
                continue
            hint = rule.get("literal_hint", "")
            for text, low in zip(candidates, lower_candidates):
                if hint and hint not in low:
                    continue
                m = rule["regex"].search(text)
                if m:
                    return RuleMatch(
                        rule_id=str(rule["id"]),
                        rule_name=str(rule["name"]),
                        attack_type=str(rule.get("rule_type", "heuristic")),
                        action=str(rule.get("action", "honeypot")),
                        severity=str(rule.get("severity", "high")),
                        score=0.98 if rule.get("source") != "builtin" else 0.94,
                        source=str(rule.get("source", "builtin")),
                        status=str(rule.get("status", "active")),
                        matched_text=m.group(0)[:120],
                    )
        return None

    def evaluate(
        self,
        method: str,
        path: str,
        query_string: str,
        body_preview: str,
        user_agent: str = "",
        service_name: str = "default",
    ) -> Optional[RuleMatch]:
        raw_blob = f"{path}?{query_string} {body_preview}".strip()
        decoded_blob = unquote_plus(raw_blob)
        candidates = (decoded_blob, raw_blob)
        lower_candidates = (decoded_blob.lower(), raw_blob.lower())

        # 1. Active dynamic rules (Adaptive Immunity / Admin manual rules)
        hit = self._match_list(self._compiled_active_dynamic, service_name, candidates, lower_candidates)
        if hit is not None:
            return hit

        # 2. Builtin OWASP heuristics
        hit = self._match_list(self._compiled_builtin, service_name, candidates, lower_candidates)
        if hit is not None:
            return hit

        # 3. Known exploit scanner User-Agents
        ua_l = (user_agent or "").lower()
        for scanner in ("sqlmap", "nikto", "acunetix", "nessus", "masscan", "hydra", "dirbuster", "nuclei"):
            if scanner in ua_l:
                return RuleMatch(
                    rule_id="builtin-scanner-ua",
                    rule_name=f"Automated Exploit Scanner ({scanner})",
                    attack_type="scanner",
                    action="honeypot",
                    severity="high",
                    score=0.92,
                    source="builtin",
                    status="active",
                    matched_text=scanner,
                )

        return None

    def evaluate_shadow_rules(
        self,
        path: str,
        query_string: str,
        body_preview: str,
        service_name: str = "default",
    ) -> List[RuleMatch]:
        """Evaluates shadow-mode adaptive rules without blocking, to measure live false positives."""
        if not self._compiled_shadow_dynamic:
            return []
        raw_blob = f"{path}?{query_string} {body_preview}".strip()
        decoded_blob = unquote_plus(raw_blob)
        candidates = (decoded_blob, raw_blob)
        lower_candidates = (decoded_blob.lower(), raw_blob.lower())
        matches: List[RuleMatch] = []
        for rule in self._compiled_shadow_dynamic:
            svc = rule.get("service_name", "*")
            if svc != "*" and svc != service_name:
                continue
            hint = rule.get("literal_hint", "")
            for text, low in zip(candidates, lower_candidates):
                if hint and hint not in low:
                    continue
                m = rule["regex"].search(text)
                if m:
                    matches.append(
                        RuleMatch(
                            rule_id=str(rule["id"]),
                            rule_name=str(rule["name"]),
                            attack_type=str(rule.get("rule_type", "adaptive")),
                            action=str(rule.get("action", "block")),
                            severity=str(rule.get("severity", "high")),
                            score=0.95,
                            source=str(rule.get("source", "adaptive_immunity")),
                            status="shadow",
                            matched_text=m.group(0)[:120],
                        )
                    )
                    break
        return matches
