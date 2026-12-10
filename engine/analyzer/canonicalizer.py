from __future__ import annotations

import html
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote_plus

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


def canonicalize(text: str, max_url_passes: int = 3) -> CanonicalResult:
    """
    Deterministic, linear-time multi-pass anti-evasion normalizer.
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

    raw = text
    current = raw
    layers = 0
    had_null_bytes = "\x00" in current or "%00" in current.lower()

    # Pass 1: Iterative URL decoding (up to max_url_passes, stops as soon as fixed point is reached)
    for _ in range(max_url_passes):
        if "%" not in current and "+" not in current:
            break
        decoded = unquote_plus(current)
        if decoded == current:
            break
        # Count as a real encoding layer if percent-decoding actually occurred
        if "%" in current:
            layers += 1
        current = decoded

    # Pass 2: HTML entity decoding
    after_html = _decode_html_entities(current)
    if after_html != current:
        layers += 1
        current = after_html

    # Pass 3: JS / Unicode escape decoding (\uXXXX, \xXX)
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
