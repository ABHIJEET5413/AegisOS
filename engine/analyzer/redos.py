from __future__ import annotations

import re
import time
from typing import Tuple

# Static patterns detecting classic catastrophic backtracking (ReDoS) constructs:
# 1. Nested quantifiers: (a+)+, (a*)+, (a+)*, (\w+\s?)+, ([a-z]+){2,}
NESTED_QUANTIFIER_RE = re.compile(r"\([^()]*[+*][^()]*\)\s*(?:[+*]|\{\d+,\d*\})")
# 2. Backreferences (\1 .. \9 or (?P=name))
BACKREF_RE = re.compile(r"\\[1-9]|\(\?P=")
# 3. Lookbehind assertions (can be slow/unsupported in JS engines)
LOOKBEHIND_RE = re.compile(r"\(\?<[=!]")
# 4. Multiple unbounded .* or .+ wildcards that trigger polynomial scans
MULTI_WILDCARD_RE = re.compile(r"(?:\.\*|\.\+).*(?:\.\*|\.\+).*(?:\.\*|\.\+)")

ADVERSARIAL_PROBES = (
    "a" * 64 + "!",
    " " * 64 + ";",
    "/" * 64 + "'",
    "0123456789" * 8 + "<",
)


def is_redos_safe(pattern: str, max_length: int = 240, max_probe_ms: float = 5.0) -> Tuple[bool, str]:
    """
    Validates that a regex pattern is safe for linear-time execution and free of
    catastrophic backtracking (ReDoS) hazards.
    Returns (is_safe, reason).
    """
    if not pattern or not isinstance(pattern, str):
        return False, "Empty pattern"
    if len(pattern) > max_length:
        return False, f"Pattern exceeds max length ({max_length})"
    if NESTED_QUANTIFIER_RE.search(pattern):
        return False, "Rejected: nested quantifiers pose ReDoS risk"
    if BACKREF_RE.search(pattern):
        return False, "Rejected: backreferences are disallowed for linear-time guarantee"
    if LOOKBEHIND_RE.search(pattern):
        return False, "Rejected: lookbehind assertions disallowed"
    if MULTI_WILDCARD_RE.search(pattern):
        return False, "Rejected: excessive unbounded wildcards pose polynomial backtracking risk"

    try:
        compiled = re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        return False, f"Invalid regex syntax: {exc}"

    # Reject overly broad patterns matching empty string
    if compiled.search("") is not None:
        return False, "Rejected: pattern matches empty string"

    # Empirical timing probe against adversarial inputs
    for probe in ADVERSARIAL_PROBES:
        t0 = time.perf_counter()
        compiled.search(probe)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if elapsed_ms > max_probe_ms:
            return False, f"Rejected: adversarial probe took {elapsed_ms:.2f}ms (> {max_probe_ms}ms)"

    return True, "ok"


def extract_literal_hint(pattern: str) -> str:
    """
    Extracts the longest fixed literal anchor substring from a regex pattern
    so the rule matcher can perform an O(n) C-speed substring pre-screen first.
    """
    # Unescape simple escaped literals like \. \- \( \)
    cleaned = re.sub(r"\\([.\-()';/<>=_])", r"\1", pattern)
    # Split on regex metacharacters/operators
    chunks = re.split(r"\\s\+|\\b|[\[\]()*+?|^$\\{}]", cleaned)
    best = ""
    for chunk in chunks:
        c = chunk.strip()
        if len(c) > len(best) and len(c) >= 3:
            best = c
    return best.lower()[:40]
