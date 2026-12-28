from __future__ import annotations

import base64
import html
import posixpath
import re
import unicodedata
from dataclasses import dataclass
from typing import List, Optional, Tuple
from urllib.parse import unquote, unquote_plus

from monitor.collector import normalize_route
from .protocol_parsers import GraphQLPolicy, GRPCPolicy, ProtocolParseResult, inspect_protocol_payload

# Missing-semicolon numeric HTML entities accepted by browsers (e.g. &#x3c, &#X41, &#60)
_HEX_ENTITY_RE = re.compile(r"&#x0*([0-9a-fA-F]{1,6});?", re.IGNORECASE)
_DEC_ENTITY_RE = re.compile(r"&#0*([0-9]{1,7});?")
# JS/JSON unicode and hex escapes (\u003c, \x3c) and IIS %uXXXX escapes (%u002e, %u2215)
_UNICODE_ESC_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
_HEX_ESC_RE = re.compile(r"\\x([0-9a-fA-F]{2})")
_IIS_UNICODE_RE = re.compile(r"%u([0-9a-fA-F]{4})", re.IGNORECASE)
# MySQL executable versioned comments: /*!50000UNION*/ or /*!UNiOn*/ -> UNION
_MYSQL_VERSIONED_COMMENT_RE = re.compile(r"/\*!\d*\s*([^*]{1,200}?)\s*\*/")
# Standard inline SQL/C comments: /* anything */
_INLINE_COMMENT_RE = re.compile(r"/\*[^*]{0,200}\*/")
# Log4j obfuscation wrappers like ${lower:j} or ${upper:n}
_LOG4J_CASE_WRAP_RE = re.compile(r"\$\{(?:lower|upper):([a-zA-Z0-9:/.-]{1,8})\}", re.IGNORECASE)
# Collapse runs of spaces/tabs (preserving newlines for CRLF/mail injection detection)
_SPACE_RUN_RE = re.compile(r"[ \t\f\v]+")
# Overlong UTF-8 path traversal & Unicode CRLF header truncation bypass sequences
_OVERLONG_UTF8_MAP = (
    ("%c0%ae", "."),
    ("%e0%80%ae", "."),
    ("%f0%80%80%ae", "."),
    ("%c0%af", "/"),
    ("%e0%80%af", "/"),
    ("%f0%80%80%af", "/"),
    ("%c1%9c", "\\"),
    ("%c0%5c", "\\"),
    ("%c1%1c", "/"),
    ("%c0%80", "\x00"),
    ("%e5%98%8d", "\r"),
    ("%e5%98%8a", "\n"),
    ("%c4%8d", "\r"),
    ("%c4%8a", "\n"),
)
# Unicode slash/dot lookalikes (fullwidth, division slash, set minus, one-dot leader)
_UNICODE_PATH_CONFUSABLES = str.maketrans(
    {
        "\u2215": "/",
        "\u2044": "/",
        "\uff0f": "/",
        "\u2216": "\\",
        "\uff3c": "\\",
        "\uff0e": ".",
        "\u2024": ".",
        "\u3002": ".",
    }
)
# Candidate Base64 / URL-safe Base64 token matcher (allows leading `=` from `key=base64val` params!)
_B64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{12,4096}={0,2})(?![A-Za-z0-9+/_-])")
_B64_STRUCTURAL_CHARS = frozenset("<>'\"();|${}\r\n/\\=*&:`#!")
# Dot-segment collapse inside paths (/etc/./passwd -> /etc/passwd) without destroying `..`
_DOT_SEGMENT_RE = re.compile(r"/\./")
_MULTI_SLASH_RE = re.compile(r"(?<!:)/{2,}")
# Tomcat/Servlet path-parameter traversal obfuscation (`..;foo=bar/` -> `../`)
_TOMCAT_DOT_PARAM_RE = re.compile(r"\.\.;[^/\s]{0,40}/")
# UTF-7 XML marker
_UTF7_MARKER_RE = re.compile(r"encoding\s*=\s*['\"]utf-7['\"]|\+ADw(?:AIQ)?-", re.IGNORECASE)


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
    Single-pass canonicalized HTTP/GraphQL/gRPC/JSON-RPC request shared across Layer 1
    (OWASP rules + lexical tokenizer + protocol parsers) and Layer 2 (Pure IsolationForest ML)
    so canonicalization and route normalization run EXACTLY ONCE.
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
    content_type: str = ""
    protocol_result: Optional[ProtocolParseResult] = None


def _safe_chr(codepoint: int) -> str:
    if 1 <= codepoint <= 0x10FFFF and not (0xD800 <= codepoint <= 0xDFFF):
        return chr(codepoint)
    return ""


def _decode_overlong_and_unicode_crlf(text: str) -> Tuple[str, bool]:
    low = text.lower()
    changed = False
    out = text
    if "%" in out:
        for seq, rep in _OVERLONG_UTF8_MAP:
            if seq in low:
                out = re.sub(re.escape(seq), rep, out, flags=re.IGNORECASE)
                low = out.lower()
                changed = True
        if "%u" in low:
            after_iis = _IIS_UNICODE_RE.sub(lambda m: _safe_chr(int(m.group(1), 16)), out)
            if after_iis != out:
                out = after_iis
                changed = True
    # Already-decoded Unicode CRLF truncation codepoints (U+560D / U+560A / U+010D / U+010A)
    for uc, rep in (("\u560d", "\r"), ("\u560a", "\n"), ("\u010d", "\r"), ("\u010a", "\n")):
        if uc in out:
            out = out.replace(uc, rep)
            changed = True
    return out, changed


def _decode_utf7_if_present(text: str) -> Tuple[str, bool]:
    if "+ADw" not in text and "utf-7" not in text.lower():
        return text, False
    if not _UTF7_MARKER_RE.search(text):
        return text, False
    try:
        decoded = text.encode("ascii", errors="ignore").decode("utf-7", errors="ignore")
        if decoded and decoded != text:
            return decoded, True
    except Exception:
        pass
    return text, False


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
    for marker in ("%", "+", "&", "\\", "/*", "${", "\x00", "/./", "..;", "//"):
        if marker in text:
            return True
    return False


def normalize_path_candidate(text: str) -> str:
    """
    Produces a generalized backslash-folded, dot-segment-resolved path view for Layer 1
    traversal/LFI inspection without mutating raw payloads or ML features.
    """
    if not text or ("\\" not in text and ".." not in text and "//" not in text and "/./" not in text):
        return ""
    folded = text.replace("\\", "/")
    folded = _TOMCAT_DOT_PARAM_RE.sub("../", folded)
    # Collapse repeated /./ segments and redundant slashes (preserving scheme://)
    while "/./" in folded:
        folded = _DOT_SEGMENT_RE.sub("/", folded)
    folded = _MULTI_SLASH_RE.sub("/", folded)
    # If it looks like a pure path segment containing `..`, also resolve dot segments via posixpath
    if folded.startswith("/") and " " not in folded and "?" not in folded and ".." in folded:
        resolved = posixpath.normpath(folded)
        if resolved and resolved != folded:
            return f"{folded} {resolved}"
    return folded if folded != text else ""


def extract_base64_decoded_fragments(text: str, max_tokens: int = 8) -> Tuple[str, ...]:
    """
    Safely decodes Base64 / Base64Flat / Base64URL tokens embedded in query params, paths,
    headers, cookies, JSON, or XML into printable UTF-8 candidate strings for Layer 1 inspection.
    Designed for 0% false positives on benign JWTs and normal identifiers:
      - Only emits fragments that decode cleanly to >= 82% printable ASCII/UTF-8 text
      - Requires at least one structural/metacharacter so plain English words are never emitted
      - Never mutates ML statistical features (used exclusively by Layer 1 rules & lexical tokenizer)
    """
    if not text or len(text) < 16:
        return ()
    out: List[str] = []
    seen: set[str] = set()
    scan_text = text[:16384] if len(text) > 16384 else text
    if "%" in scan_text:
        scan_text = unquote(scan_text)
    for m in _B64_TOKEN_RE.finditer(scan_text):
        tok = m.group(1)
        if len(tok) < 12:
            continue
        if len(set(tok[:24])) <= 2:
            continue
        has_upper = any("A" <= c <= "Z" for c in tok)
        has_lower = any("a" <= c <= "z" for c in tok)
        has_b64_sym = any(c in "+/=" for c in tok)
        if not ((has_upper and has_lower) or has_b64_sym):
            continue
        padded = tok.replace("-", "+").replace("_", "/")
        rem = len(padded) % 4
        if rem == 1:
            continue
        if rem:
            padded += "=" * (4 - rem)
        try:
            raw_bytes = base64.b64decode(padded, validate=True)
        except Exception:
            continue
        if len(raw_bytes) < 6:
            continue
        printable = sum(1 for b in raw_bytes if (32 <= b <= 126) or b in (9, 10, 13))
        if printable / len(raw_bytes) < 0.82:
            continue
        try:
            decoded = raw_bytes.decode("utf-8", errors="ignore")
        except Exception:
            continue
        if len(decoded.strip()) < 4 or not any(ch in _B64_STRUCTURAL_CHARS for ch in decoded):
            continue
        if decoded not in seen:
            seen.add(decoded)
            out.append(decoded)
            if _needs_slow_canonicalize(decoded):
                c_dec = canonicalize(decoded)
                if c_dec.canonical and c_dec.canonical not in seen:
                    seen.add(c_dec.canonical)
                    out.append(c_dec.canonical)
                if c_dec.comment_collapsed and c_dec.comment_collapsed not in seen:
                    seen.add(c_dec.comment_collapsed)
                    out.append(c_dec.comment_collapsed)
        if len(out) >= max_tokens:
            break
    return tuple(out)


def canonicalize(text: str, max_url_passes: int = 3) -> CanonicalResult:
    """
    Deterministic, linear-time multi-pass anti-evasion normalizer with O(n) fast-path short-circuit.
    Defeats:
      - Overlong UTF-8 traversal (%c0%ae, %c0%af, %c1%9c, %f0%80%80%ae) & IIS %uXXXX Unicode escapes
      - Unicode CRLF truncation (%e5%98%8d/%e5%98%8a) & Unicode slash/dot confusables
      - Double/triple URL encoding (%2527 -> %27 -> ')
      - HTML5 named + hex/decimal numeric entities (&#x3c;, &#X41;, &#60;, &lt;, &lpar;, missing-semicolon)
      - JS/JSON unicode and hex escapes (\\u003c, \\x3c)
      - UTF-7 XML declarations (+ADwAIQ-DOCTYPE)
      - Fullwidth & circled Unicode homoglyphs via NFKC normalization
      - Null-byte injection (\\x00, %00)
      - Tomcat path-parameter traversal (..;/) & redundant /./ segments
      - MySQL versioned executable comments (/*!50000UNION*/, /*!UNiOn*/)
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

    # Pass 0: Overlong UTF-8, IIS %uXXXX & Unicode CRLF header truncation normalization + UTF-7
    current, overlong_hit = _decode_overlong_and_unicode_crlf(current)
    if overlong_hit:
        layers += 1
    current, utf7_hit0 = _decode_utf7_if_present(current)
    if utf7_hit0:
        layers += 1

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

    # Pass 2: HTML5 named & numeric entity decoding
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

    # Pass 3b: UTF-7 XML decoding
    current, utf7_hit = _decode_utf7_if_present(current)
    if utf7_hit:
        layers += 1

    # Pass 4: Secondary URL + HTML decode if escapes revealed hidden %XX or &entity; sequences
    if "%" in current:
        current, overlong_hit2 = _decode_overlong_and_unicode_crlf(current)
        if overlong_hit2:
            layers += 1
        decoded_again = unquote_plus(current)
        if decoded_again != current:
            layers += 1
            current = decoded_again
    if "&" in current:
        after_html2 = _decode_html_entities(current)
        if after_html2 != current:
            layers += 1
            current = after_html2

    # Pass 5: Unicode path confusables + NFKC normalization
    if not current.isascii():
        translated = current.translate(_UNICODE_PATH_CONFUSABLES)
        after_nfkc = unicodedata.normalize("NFKC", translated)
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

    # Pass 9: Tomcat `..;/` and redundant `/./` path segments
    if "..;" in spaced:
        spaced = _TOMCAT_DOT_PARAM_RE.sub("../", spaced)
        collapsed = _TOMCAT_DOT_PARAM_RE.sub("../", collapsed)
    while "/./" in spaced:
        spaced = _DOT_SEGMENT_RE.sub("/", spaced)
        collapsed = _DOT_SEGMENT_RE.sub("/", collapsed)

    canonical = _SPACE_RUN_RE.sub(" ", spaced).strip()
    comment_collapsed = _SPACE_RUN_RE.sub(" ", collapsed).strip()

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
    headers_preview: str = "",
    content_type: str = "",
    raw_body_bytes: Optional[bytes] = None,
    graphql_policy: Optional[GraphQLPolicy] = None,
    grpc_policy: Optional[GRPCPolicy] = None,
) -> PreparedRequest:
    """
    Runs route normalization, canonicalization, and native protocol parsing (GraphQL/gRPC/JSON-RPC)
    ONCE per request, producing a shared `PreparedRequest` consumed by Layer 1 and Layer 2.
    """
    p = path or "/"
    q = query_string or ""
    b = body_preview or ""
    norm_path = normalize_route(p)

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

    cands_list: List[str] = [canon_text]
    if collapsed_text and collapsed_text != canon_text:
        cands_list.append(collapsed_text)
    if raw_blob and raw_blob != canon_text:
        cands_list.append(raw_blob)

    # Generalized backslash-folded / dot-segment-normalized view for traversal/LFI inspection
    path_folded = normalize_path_candidate(canon_text)
    if path_folded and path_folded not in cands_list:
        cands_list.append(path_folded)

    # Native GraphQL / gRPC / JSON-RPC protocol parsing & string extraction
    proto_res = inspect_protocol_payload(
        path=p,
        query_string=q,
        body_preview=b,
        content_type=content_type,
        content_length=int(content_length or 0),
        headers_preview=headers_preview,
        raw_body_bytes=raw_body_bytes,
        graphql_policy=graphql_policy,
        grpc_policy=grpc_policy,
    )
    if proto_res.extracted_strings:
        for s in proto_res.extracted_strings:
            if not s:
                continue
            c_s = canonicalize(s)
            if c_s.canonical and c_s.canonical not in cands_list:
                cands_list.append(c_s.canonical)
            if c_s.comment_collapsed and c_s.comment_collapsed not in cands_list:
                cands_list.append(c_s.comment_collapsed)
            pf_s = normalize_path_candidate(c_s.canonical)
            if pf_s and pf_s not in cands_list:
                cands_list.append(pf_s)

    # Append decoded Base64 fragments from path/query/body/headers for Layer 1 inspection ONLY
    b64_source = f"{p} {q} {b} {headers_preview or ''}" if headers_preview else raw_blob
    for frag in extract_base64_decoded_fragments(b64_source):
        if frag not in cands_list:
            cands_list.append(frag)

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
        content_type=content_type or "",
        protocol_result=proto_res,
    )
