from __future__ import annotations

import html
import re
import unicodedata
from dataclasses import dataclass
from typing import Tuple
from urllib.parse import unquote_plus

from monitor.collector import normalize_route

# Missing-semicolon numeric HTML entities accepted by browsers (e.g. &#x3c or &#60)
_HEX_ENTITY_RE = re.compile(r"&#x0*([0-9a-fA-F]{1,6});?")
_DEC_ENTITY_RE = re.compile(r"&#0*([0-9]{1,7});?")
# JS/JSON unicode and hex escapes (\u003c, \x3c)
_UNICODE_ESC_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
_HEX_ESC_RE = re.compile(r"\\x([0-9a-fA-F]{2})")
# MySQL executable versioned comments: /*!50000UNION*/ -> UNION
_MYSQL_VERSIONED_COMMENT_RE = re.compile(r"/\*!\d*\s*([^*]{1,200}?)\s*\*/")
# Standard inline SQL/C comments: /* anything */
_INLINE_COMMENT_RE = re.compile(r"/\*[^*]{0,200}\*/")
# Log4j obfuscation wrappers like ${lower:j} or ${upper:n}
_LOG4J_CASE_WRAP_RE = re.compile(r"\$\{(?:lower|upper):([a-zA-Z0-9:/.-]{1,8})\}", re.IGNORECASE)
# Collapse runs of spaces/tabs (preserving newlines for CRLF detection)
_SPACE_RUN_RE = re.compile(r"[ \t\f\v]+")


@dataclass(frozen=True)
class CanonicalResult:
    raw: str
    canonical: str
    comment_collapsed: str
    encoding_layers_decoded: int
    obfuscation_delta: float
    had_null_bytes: bool
    had_sql_comments: bool


@dataclass(frozen=True)
class PreparedRequest:
    """
    Single-pass canonicalized HTTP request shared across Layer 1 (OWASP rules + lexical tokenizer)
    and Layer 2 (Pure IsolationForest ML) so canonicalization and route normalization run EXACTLY ONCE.
    """

    method: str
    path: str
    normalized_path: str
    query_string: str
    body_preview: str
    user_agent: str
    header_count: int
    content_length: int
    raw_blob: str
    canon: CanonicalResult
    query_canon: CanonicalResult
    body_canon: CanonicalResult
    candidates: Tuple[str, ...]
    lower_candidates: Tuple[str, ...]


def _safe_chr(codepoint: int) -> str:
    if 1 <= codepoint <= 0x10FFFF and not (0xD800 <= codepoint <= 0xDFFF):
        return chr(codepoint)
    return ""


def _decode_html_entities(text: str) -> str:
    if "&" not in text:
        return text
    out = html.unescape(text)
    if "&#" in out:
        out = _HEX_ENTITY_RE.sub(lambda m: _safe_chr(int(m.group(1), 16)), out)
        out = _DEC_ENTITY_RE.sub(lambda m: _safe_chr(int(m.group(1), 10)), out)
    return out


def _decode_js_escapes(text: str) -> str:
    if "\\" not in text:
        return text
    out = _UNICODE_ESC_RE.sub(lambda m: _safe_chr(int(m.group(1), 16)), text)
    out = _HEX_ESC_RE.sub(lambda m: _safe_chr(int(m.group(1), 16)), out)
    return out


def _needs_slow_canonicalize(text: str) -> bool:
    """O(n) C-speed trigger check: returns False when no obfuscation markers or non-ASCII exist."""
    if not text.isascii():
        return True
    for marker in ("%", "+", "&", "\\", "/*", "${", "\x00"):
        if marker in text:
            return True
    return False


def canonicalize(text: str, max_url_passes: int = 3) -> CanonicalResult:
    """
    Deterministic, linear-time multi-pass anti-evasion normalizer with O(n) fast-path short-circuit.
    Defeats:
      - Double/triple URL encoding (%2527 -> %27 -> ')
      - HTML entities (&#x3c;, &#60;, &lt;, missing-semicolon entities)
      - JS/JSON unicode and hex escapes (\\u003c, \\x3c)
      - Fullwidth Unicode homoglyphs via NFKC normalization
      - Null-byte injection (\\x00, %00)
      - MySQL versioned executable comments (/*!50000UNION*/)
      - Inline SQL comment splitting (UNION/**/SELECT and UN/**/ION)
      - Log4j lookup case wrappers (${lower:j}${lower:n}di:)
    """
    if not text:
        return CanonicalResult(
            raw="",
            canonical="",
            comment_collapsed="",
            encoding_layers_decoded=0,
            obfuscation_delta=0.0,
            had_null_bytes=False,
            had_sql_comments=False,
        )

    # Fast-path short-circuit for clean ASCII payloads with zero encoding/obfuscation triggers
    if not _needs_slow_canonicalize(text):
        stripped = text.strip()
        if "  " in stripped or "\t" in stripped:
            stripped = _SPACE_RUN_RE.sub(" ", stripped)
        return CanonicalResult(
            raw=text,
            canonical=stripped,
            comment_collapsed=stripped,
            encoding_layers_decoded=0,
            obfuscation_delta=0.0,
            had_null_bytes=False,
            had_sql_comments=False,
        )

    raw = text
    current = raw
    layers = 0
    had_null_bytes = "\x00" in current or "%00" in current.lower()

    # Pass 1: Iterative URL decoding (up to max_url_passes, stops at fixed point)
    for _ in range(max_url_passes):
        if "%" not in current and "+" not in current:
            break
        decoded = unquote_plus(current)
        if decoded == current:
            break
        if "%" in current:
            layers += 1
        current = decoded

    # Pass 2: HTML entity decoding
    if "&" in current:
        after_html = _decode_html_entities(current)
        if after_html != current:
            layers += 1
            current = after_html

    # Pass 3: JS / Unicode escape decoding (\uXXXX, \xXX)
    if "\\" in current:
        after_js = _decode_js_escapes(current)
        if after_js != current:
            layers += 1
            current = after_js

    # Pass 4: Secondary URL decode if HTML/JS escapes revealed hidden %XX sequences
    if "%" in current:
        decoded_again = unquote_plus(current)
        if decoded_again != current:
            layers += 1
            current = decoded_again

    # Pass 5: NFKC normalization for fullwidth/compatibility Unicode evasion
    if not current.isascii():
        after_nfkc = unicodedata.normalize("NFKC", current)
        if after_nfkc != current:
            layers += 1
            current = after_nfkc

    # Pass 6: Null-byte removal
    if "\x00" in current:
        had_null_bytes = True
        current = current.replace("\x00", "")
        layers += 1

    # Pass 7: Log4j lookup case-wrapper unwrapping (${lower:j} -> j)
    if "${" in current:
        unwrapped_l4j = _LOG4J_CASE_WRAP_RE.sub(r"\1", current)
        if unwrapped_l4j != current:
            layers += 1
            current = unwrapped_l4j

    # Pass 8: SQL inline comments & MySQL versioned executable comments
    had_sql_comments = "/*" in current and "*/" in current
    spaced = current
    collapsed = current
    if had_sql_comments:
        unwrapped = _MYSQL_VERSIONED_COMMENT_RE.sub(r" \1 ", current)
        if unwrapped != current:
            layers += 1
        spaced = _INLINE_COMMENT_RE.sub(" ", unwrapped)
        collapsed = _INLINE_COMMENT_RE.sub("", unwrapped)
        if spaced != unwrapped or collapsed != unwrapped:
            layers += 1

    canonical = _SPACE_RUN_RE.sub(" ", spaced).strip()
    comment_collapsed = _SPACE_RUN_RE.sub(" ", collapsed).strip()

    # Obfuscation delta: bounded ratio [0.0, 1.0] measuring how much decoding mutated the input
    raw_len = max(len(raw), 1)
    if canonical == raw.strip():
        delta = 0.0
    else:
        len_diff = abs(len(raw) - len(canonical))
        prefix_same = 0
        for a, b in zip(raw, canonical):
            if a == b:
                prefix_same += 1
            else:
                break
        divergence = (len_diff + max(0, min(len(raw), len(canonical)) - prefix_same) * 0.25) / raw_len
        delta = round(min(1.0, max(0.0, divergence + 0.12 * min(layers, 4))), 4)

    return CanonicalResult(
        raw=raw,
        canonical=canonical,
        comment_collapsed=comment_collapsed,
        encoding_layers_decoded=layers,
        obfuscation_delta=delta,
        had_null_bytes=had_null_bytes,
        had_sql_comments=had_sql_comments,
    )


def prepare_request(
    method: str,
    path: str,
    query_string: str = "",
    body_preview: str = "",
    user_agent: str = "",
    header_count: int = 6,
    content_length: int = 0,
) -> PreparedRequest:
    """
    Runs route normalization and canonicalization ONCE per request, producing a shared
    `PreparedRequest` consumed by both Layer 1 (Rules + Tokenizer) and Layer 2 (Pure ML).
    """
    p = path or "/"
    q = query_string or ""
    b = body_preview or ""
    norm_path = normalize_route(p)

    # Canonicalize individual segments only if non-empty (zero redundant passes!)
    p_canon = canonicalize(p)
    q_canon = canonicalize(q) if q else canonicalize("")
    b_canon = canonicalize(b) if b else canonicalize("")

    raw_blob = f"{p}?{q} {b}".strip() if (q or b) else p
    canon_text = f"{p_canon.canonical}?{q_canon.canonical} {b_canon.canonical}".strip() if (q or b) else p_canon.canonical
    collapsed_text = (
        f"{p_canon.comment_collapsed}?{q_canon.comment_collapsed} {b_canon.comment_collapsed}".strip()
        if (q or b)
        else p_canon.comment_collapsed
    )
    combined_canon = CanonicalResult(
        raw=raw_blob,
        canonical=canon_text,
        comment_collapsed=collapsed_text,
        encoding_layers_decoded=max(
            p_canon.encoding_layers_decoded, q_canon.encoding_layers_decoded, b_canon.encoding_layers_decoded
        ),
        obfuscation_delta=max(
            p_canon.obfuscation_delta, q_canon.obfuscation_delta, b_canon.obfuscation_delta
        ),
        had_null_bytes=p_canon.had_null_bytes or q_canon.had_null_bytes or b_canon.had_null_bytes,
        had_sql_comments=p_canon.had_sql_comments or q_canon.had_sql_comments or b_canon.had_sql_comments,
    )

    cands_list = [canon_text]
    if collapsed_text and collapsed_text != canon_text:
        cands_list.append(collapsed_text)
    if raw_blob and raw_blob != canon_text:
        cands_list.append(raw_blob)
    candidates = tuple(cands_list)
    lower_candidates = tuple(c.lower() for c in candidates)

    return PreparedRequest(
        method=method or "GET",
        path=p,
        normalized_path=norm_path,
        query_string=q,
        body_preview=b,
        user_agent=user_agent or "",
        header_count=int(header_count or 0),
        content_length=int(content_length or 0),
        raw_blob=raw_blob,
        canon=combined_canon,
        query_canon=q_canon,
        body_canon=b_canon,
        candidates=candidates,
        lower_candidates=lower_candidates,
    )
