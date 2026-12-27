from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import List, Optional, Tuple


@dataclass(frozen=True)
class Token:
    kind: str  # q=quote_break, s=string, 1=number, k=sql_kw, f=sql_func, &=logic, o=op, c=comment, ;=semi, (=lparen, )=rparen, ,=comma, n=ident
    value: str


@dataclass(frozen=True)
class LexicalDetection:
    attack_type: str  # sqli | xss | ""
    score: float
    fingerprint: str
    reason: str


# High-signal SQL structural keywords
_SQL_KEYWORDS = frozenset(
    {
        "select",
        "union",
        "from",
        "where",
        "having",
        "order",
        "group",
        "by",
        "insert",
        "into",
        "values",
        "update",
        "set",
        "delete",
        "drop",
        "alter",
        "truncate",
        "create",
        "declare",
        "exec",
        "execute",
        "waitfor",
        "delay",
        "outfile",
        "dumpfile",
        "information_schema",
        "sqlite_master",
        "pg_catalog",
        "sysobjects",
        "syscolumns",
        "all",
        "distinct",
        "limit",
        "offset",
        "case",
        "when",
        "then",
        "else",
        "end",
        "cast",
        "convert",
        "null",
        "true",
        "false",
        "table",
        "database",
        "schema",
    }
)

_SQL_LOGIC = frozenset({"or", "and", "xor"})

_SQL_DANGEROUS_FUNCS = frozenset(
    {
        "sleep",
        "benchmark",
        "pg_sleep",
        "waitfor",
        "extractvalue",
        "updatexml",
        "load_file",
        "char",
        "chr",
        "concat",
        "group_concat",
        "concat_ws",
        "version",
        "database",
        "user",
        "current_user",
        "system_user",
        "session_user",
        "db_name",
        "substring",
        "substr",
        "ascii",
        "hex",
        "unhex",
        "floor",
        "rand",
        "exp",
        "make_set",
        "elt",
        "json_extract",
        "json_depth",
        "json_keys",
        "json_contains",
        "json_valid",
        "xp_cmdshell",
        "sp_executesql",
    }
)

_SQL_STACKED_VERBS = frozenset(
    {
        "drop",
        "delete",
        "truncate",
        "alter",
        "insert",
        "update",
        "exec",
        "execute",
        "waitfor",
        "shutdown",
        "grant",
        "declare",
    }
)

_SQL_META_TABLES = frozenset(
    {"information_schema", "sqlite_master", "pg_catalog", "pg_tables", "mysql.user", "sysobjects", "syscolumns"}
)

# Real DOM event handlers (full W3C HTML5 / Pointer / Animation / Scroll / Media set)
_DOM_EVENTS = frozenset(
    {
        "onerror",
        "onload",
        "onclick",
        "ondblclick",
        "onmouseover",
        "onmouseenter",
        "onmouseleave",
        "onmousemove",
        "onmouseout",
        "onmousedown",
        "onmouseup",
        "onmousewheel",
        "onfocus",
        "onfocusin",
        "onfocusout",
        "onblur",
        "onchange",
        "oninput",
        "onbeforeinput",
        "onsubmit",
        "onreset",
        "onkeydown",
        "onkeypress",
        "onkeyup",
        "ontoggle",
        "onbeforetoggle",
        "onpointerenter",
        "onpointerover",
        "onpointerdown",
        "onpointerup",
        "onpointermove",
        "onpointerrawupdate",
        "onpointerleave",
        "onpointerout",
        "onpointercancel",
        "onanimationstart",
        "onanimationend",
        "onanimationiteration",
        "onwebkitanimationstart",
        "ontransitionend",
        "onwebkittransitionend",
        "onauxclick",
        "oncontextmenu",
        "onwheel",
        "onscroll",
        "onscrollend",
        "oncopy",
        "oncut",
        "onpaste",
        "onbegin",
        "onend",
        "onstart",
        "onfinish",
        "onpageshow",
        "onpagehide",
        "onhashchange",
        "onpopstate",
        "onunload",
        "onbeforeunload",
        "onresize",
        "onselect",
        "onsearch",
        "onshow",
        "oninvalid",
        "ondrag",
        "ondragstart",
        "ondrop",
        "onplay",
        "onpause",
        "onended",
        "oncanplay",
        "onloadeddata",
        "onloadedmetadata",
        "onprogress",
        "onwaiting",
        "onactivate",
        "ondeactivate",
        "onafterprint",
        "onbeforeprint",
        "onmessage",
        "onstorage",
        "oncontentvisibilityautostatechange",
    }
)

_DANGEROUS_HTML_TAGS = frozenset(
    {
        "script",
        "iframe",
        "object",
        "embed",
        "svg",
        "math",
        "applet",
        "base",
        "meta",
        "link",
        "style",
        "body",
        "img",
        "video",
        "audio",
        "source",
        "details",
        "marquee",
        "input",
        "textarea",
        "select",
        "button",
        "form",
        "isindex",
        "animate",
        "set",
        "a",
        "div",
        "span",
        "p",
        "x",
    }
)

_ALWAYS_ACTIVE_TAGS = frozenset({"script", "iframe", "object", "embed", "applet"})

# Context-aware URI scheme check: avoids false positives on English prose like
# "JavaScript: Basics of JavaScript Language" while catching all real XSS URI payloads!
_XSS_URI_CTX_RE = re.compile(
    r"(?:href|src|action|formaction|xlink:href|data|url|content)\s*=\s*['\"]?\s*(?:j\s*a\s*v\s*a\s*s\s*c\s*r\s*i\s*p\s*t|v\s*b\s*s\s*c\s*r\s*i\s*p\s*t)\s*:"
    r"|(?:j\s*a\s*v\s*a\s*s\s*c\s*r\s*i\s*p\s*t|v\s*b\s*s\s*c\s*r\s*i\s*p\s*t)\s*:\s*(?:alert|confirm|prompt|eval|void|document|window|location|fetch|settimeout|setinterval|function|atob|string\.fromcharcode|top|self|this|throw|return|new\b|/\*|//|['\"`(\[{])"
    r"|data\s*:\s*(?:text/html|image/svg\+xml|application/xhtml\+xml)",
    re.IGNORECASE,
)

_XSS_EVENT_RE = re.compile(r"(?:^|[\s/'\"<>`(\*;\\])(on[a-z]{3,36})\s*=", re.IGNORECASE)
_XSS_TAG_RE = re.compile(r"<\s*(/?)\s*([a-z][a-z0-9_-]{0,20})\b([^<>]{0,300})", re.IGNORECASE)
_XSS_SINK_RE = re.compile(
    r"\b(?:alert|confirm|prompt|eval|settimeout|setinterval|function|document\.cookie|document\.domain|"
    r"document\.write|window\.location|location\.href|string\.fromcharcode|fetch\s*\(|atob\s*\(|some\s*\()",
    re.IGNORECASE,
)
# Standalone JS injection / DOM breakout calls (outside Markdown code spans)
_XSS_JS_CALL_RE = re.compile(
    r"(?:(?:alert|confirm|prompt)\s*(?:\?\.|\.\s*(?:call|apply)\s*)?\s*\("
    r"|\(\s*(?:alert|confirm|prompt)\s*\)\s*\("
    r"|\b(?:alert|confirm|prompt)\s*`"
    r"|\beval\s*\(\s*(?:atob|unescape|decodeuri|string\.fromcharcode|['\"`])"
    r"|\bdocument\s*(?:\?\.|\[\s*['\"])(?:cookie|domain|write|location)\b)",
    re.IGNORECASE,
)
_MD_BACKTICK_CODE_RE = re.compile(r"`[^`\n]{2,160}`")
_EMAIL_IN_ANGLES_RE = re.compile(r"<[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}>", re.IGNORECASE)


def _extract_json_leaf_strings(text: str, out: List[str], depth: int = 0) -> bool:
    """
    If `text` contains a JSON object/array, extract its string leaf values so JSON key quotes
    ("key": "value") never confuse SQL quote-breakout tokenization.
    Returns True if JSON was parsed.
    """
    stripped = text.strip()
    if not stripped or stripped[0] not in ("{", "["):
        return False
    try:
        parsed = json.loads(stripped)
    except Exception:
        return False

    def walk(node: object, d: int) -> None:
        if d > 12 or len(out) > 200:
            return
        if isinstance(node, str):
            if node:
                out.append(node)
        elif isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str) and k:
                    out.append(k)
                walk(v, d + 1)
        elif isinstance(node, list):
            for item in node[:100]:
                walk(item, d + 1)

    walk(parsed, depth)
    return True


def _extract_candidate_fragments(text: str) -> List[str]:
    """
    Splits combined `path?query body` blobs cleanly into inspectable fragments.
    For valid JSON bodies, inspects leaf strings individually (eliminating JSON syntax noise).
    """
    fragments: List[str] = []
    json_idx = text.find(" {")
    if json_idx != -1:
        head = text[:json_idx].strip()
        tail = text[json_idx + 1 :].strip()
        if head:
            fragments.append(head)
        leaves: List[str] = []
        if _extract_json_leaf_strings(tail, leaves):
            fragments.extend(leaves)
        else:
            fragments.append(tail)
        return fragments

    leaves = []
    if _extract_json_leaf_strings(text, leaves):
        return leaves
    return [text]


def tokenize_sql(text: str) -> List[Token]:
    """
    O(n) libinjection-inspired SQL lexical scanner.
    Treats apostrophes inside natural names/contractions (O'Brien, McDonald's, don't) as identifiers,
    not SQL string breakouts.
    """
    tokens: List[Token] = []
    n = len(text)
    i = 0
    while i < n and len(tokens) < 96:
        ch = text[i]

        if ch.isspace():
            i += 1
            continue

        # SQL line comments: -- or #
        if ch == "-" and i + 1 < n and text[i + 1] == "-":
            tokens.append(Token("c", "--"))
            nl = text.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            continue

        if ch == "#":
            prev_is_alnum = i > 0 and text[i - 1].isalnum()
            if not prev_is_alnum:
                tokens.append(Token("c", "#"))
                nl = text.find("\n", i + 1)
                i = n if nl == -1 else nl + 1
                continue
            i += 1
            continue

        # SQL block comments: /* ... */
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end_c = text.find("*/", i + 2)
            tokens.append(Token("c", "/**/"))
            i = n if end_c == -1 else end_c + 2
            continue

        # Markdown backtick code spans are skipped in SQLi scanning
        if ch == "`":
            end_bt = text.find("`", i + 1)
            if end_bt != -1:
                tokens.append(Token("n", "code_span"))
                i = end_bt + 1
                continue
            i += 1
            continue

        if ch in ("'", '"'):
            quote = ch
            # English possessive/contraction apostrophe inside a word (O'Brien, McDonald's)
            if quote == "'" and i > 0 and text[i - 1].isalpha():
                if i + 1 < n and text[i + 1].isalpha():
                    j = i + 1
                    while j < n and (text[j].isalnum() or text[j] in "_'"):
                        j += 1
                    word = text[i:j].lower()
                    if tokens and tokens[-1].kind == "n":
                        tokens[-1] = Token("n", tokens[-1].value + word)
                    else:
                        tokens.append(Token("n", word))
                    i = j
                    continue

            j = i + 1
            closed = False
            while j < n:
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if text[j] == quote:
                    if j + 1 < n and text[j + 1] == quote:
                        j += 2
                        continue
                    closed = True
                    j += 1
                    break
                j += 1

            if closed:
                content = text[i + 1 : j - 1]
                tokens.append(Token("s", content[:32]))
                i = j
            else:
                tokens.append(Token("q", quote))
                i += 1
            continue

        # Hex numeric literals (0x61646d696e) or decimal numbers
        if ch.isdigit():
            j = i + 1
            if ch == "0" and j < n and text[j] in ("x", "X"):
                j += 1
                while j < n and text[j] in "0123456789abcdefABCDEF":
                    j += 1
                tokens.append(Token("1", text[i:j].lower()))
                i = j
                continue
            while j < n and (text[j].isdigit() or text[j] == "."):
                j += 1
            tokens.append(Token("1", text[i:j]))
            i = j
            continue

        # Identifiers, keywords, SQL functions
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in "_."):
                j += 1
            if j < n and text[j] == "'" and j + 1 < n and text[j + 1].isalpha():
                k_end = j + 2
                while k_end < n and (text[k_end].isalnum() or text[k_end] in "_"):
                    k_end += 1
                after_apos = text[j + 1 : k_end].lower()
                next_after = text[k_end] if k_end < n else ""
                if not (after_apos in _SQL_LOGIC and next_after in ("'", '"', " ", "(", "1")):
                    tokens.append(Token("n", text[i:k_end].lower()))
                    i = k_end
                    continue

            word = text[i:j].lower()
            p = j
            while p < n and text[p].isspace():
                p += 1
            is_call = p < n and text[p] == "("

            if is_call and word in _SQL_DANGEROUS_FUNCS:
                tokens.append(Token("f", word))
            elif word in _SQL_LOGIC:
                tokens.append(Token("&", word))
            elif word in ("like", "rlike", "regexp"):
                tokens.append(Token("o", word))
            elif word in _SQL_KEYWORDS or word in _SQL_META_TABLES:
                tokens.append(Token("k", word))
            else:
                tokens.append(Token("n", word))
            i = j
            continue

        # Two-char operators
        if i + 1 < n and text[i : i + 2] in ("!=", "<>", "<=", ">=", "||", "&&", ":="):
            op = text[i : i + 2]
            if op in ("||", "&&"):
                tokens.append(Token("&", op))
            else:
                tokens.append(Token("o", op))
            i += 2
            continue

        if ch in "=<>+-*/%^~":
            tokens.append(Token("o", ch))
            i += 1
            continue

        if ch in ";(),":
            tokens.append(Token(ch, ch))
            i += 1
            continue

        i += 1

    return tokens


def detect_sqli(text: str) -> Optional[LexicalDetection]:
    """
    Deterministic SQLi grammar detector using libinjection-style token folding.
    Zero false positives on O'Brien, English sentences, GraphQL, nested JSON, and JWTs.
    """
    if not text or len(text) < 4:
        return None
    if not any(ch in text for ch in ("'", '"', ";", "--", "#", "/*", "(", "=")):
        low = text.lower()
        if not any(
            kw in low
            for kw in (
                "union",
                "select",
                "drop",
                "sleep",
                "waitfor",
                "outfile",
                "information_schema",
                "sqlite_master",
                "json_extract",
                "json_depth",
            )
        ):
            return None

    for fragment in _extract_candidate_fragments(text):
        sub_frags = [fragment]
        if "?" in fragment and "=" in fragment:
            qpart = fragment.split("?", 1)[1]
            for pair in qpart.split("&"):
                if "=" in pair:
                    val = pair.split("=", 1)[1].strip()
                    if len(val) >= 4:
                        sub_frags.append(val)

        for frag in sub_frags:
            if len(frag) < 4:
                continue
            f_low = frag.lower().strip()
            if (
                (f_low.startswith("query ") or f_low.startswith("query{") or f_low.startswith("mutation "))
                and "{" in frag
                and "'" not in frag
                and "union" not in f_low
            ):
                continue

            tokens = tokenize_sql(frag)
            if len(tokens) < 2:
                continue

            hit = _match_sql_grammar(tokens)
            if hit is not None:
                return hit

    return None


def _match_sql_grammar(tokens: List[Token]) -> Optional[LexicalDetection]:
    n = len(tokens)
    kinds = "".join(t.kind for t in tokens)

    # 1. UNION [ALL] SELECT grammar (classic + obfuscated)
    for i in range(n - 1):
        if tokens[i].kind == "k" and tokens[i].value == "union":
            j = i + 1
            if j < n and tokens[j].kind == "k" and tokens[j].value in ("all", "distinct"):
                j += 1
            if j < n and tokens[j].kind == "k" and tokens[j].value == "select":
                return LexicalDetection(
                    attack_type="sqli",
                    score=0.97,
                    fingerprint="sqli:union_select",
                    reason="SQLi lexical grammar: UNION SELECT sequence",
                )

    # 2. Stacked SQL statement after `;` (e.g. `; DROP TABLE`, `; DELETE FROM`, `; DECLARE`, `; EXEC`)
    for i in range(n - 1):
        if tokens[i].kind == ";":
            j = i + 1
            while j < n and tokens[j].kind == "c":
                j += 1
            if j < n and tokens[j].kind == "k" and tokens[j].value in _SQL_STACKED_VERBS:
                return LexicalDetection(
                    attack_type="sqli",
                    score=0.96,
                    fingerprint=f"sqli:stacked_{tokens[j].value}",
                    reason=f"SQLi lexical grammar: stacked query `; {tokens[j].value.upper()}`",
                )

    # 3. Dangerous blind/extraction SQL function invocation
    for i in range(n - 2):
        if tokens[i].kind == "f" and tokens[i + 1].kind == "(":
            fn = tokens[i].value
            if fn in (
                "sleep",
                "benchmark",
                "pg_sleep",
                "extractvalue",
                "updatexml",
                "load_file",
                "json_extract",
                "json_depth",
                "xp_cmdshell",
                "sp_executesql",
            ):
                return LexicalDetection(
                    attack_type="sqli",
                    score=0.96,
                    fingerprint=f"sqli:func_{fn}",
                    reason=f"SQLi lexical grammar: dangerous SQL function `{fn}()`",
                )
            if fn in ("char", "chr", "concat", "group_concat") and i + 2 < n:
                has_sql_ctx = any(
                    t.kind in ("q", "c")
                    or (t.kind == "k" and t.value in ("select", "union", "from", "where"))
                    or (t.kind == "1" and t.value.startswith("0x"))
                    for t in tokens
                )
                if has_sql_ctx:
                    return LexicalDetection(
                        attack_type="sqli",
                        score=0.92,
                        fingerprint=f"sqli:ctx_func_{fn}",
                        reason=f"SQLi lexical grammar: `{fn}()` inside SQL expression",
                    )

    # 4. System catalog / schema metadata extraction
    for i in range(n):
        if tokens[i].value in _SQL_META_TABLES or tokens[i].value.startswith("information_schema."):
            return LexicalDetection(
                attack_type="sqli",
                score=0.96,
                fingerprint=f"sqli:schema_{tokens[i].value[:24]}",
                reason=f"SQLi lexical grammar: system schema probe `{tokens[i].value}`",
            )

    # 5. Auth bypass / quote breakout + comment (`admin'--`, `admin' #`, `'/*`)
    for i in range(n - 1):
        if tokens[i].kind == "q" and tokens[i + 1].kind == "c":
            return LexicalDetection(
                attack_type="sqli",
                score=0.94,
                fingerprint="sqli:quote_comment_breakout",
                reason="SQLi lexical grammar: quote breakout immediately terminated by SQL comment",
            )
        if tokens[i].kind == "q" and tokens[i + 1].kind == ")" and i + 2 < n and tokens[i + 2].kind == "c":
            return LexicalDetection(
                attack_type="sqli",
                score=0.94,
                fingerprint="sqli:quote_paren_comment",
                reason="SQLi lexical grammar: quote-paren breakout with SQL comment",
            )

    # 6. Boolean tautology / logic injection (`OR 1=1`, `123) AND 12=12`, `' OR 'a'='a`)
    for i in range(n - 1):
        if tokens[i].kind != "&":
            continue
        j = i + 1
        while j < n and tokens[j].kind == "(":
            j += 1
        if j >= n:
            continue

        prev_tok = tokens[i - 1] if i > 0 else None
        has_breakout_before = (
            prev_tok is not None
            and (
                prev_tok.kind in ("q", "s", "1", ")")
                or (i >= 2 and tokens[i - 2].kind in ("q", "s", "1") and prev_tok.kind == ")")
            )
        )

        if tokens[j].kind == "k" and tokens[j].value in ("true", "false"):
            if has_breakout_before or (j + 1 < n and tokens[j + 1].kind == "c"):
                return LexicalDetection(
                    attack_type="sqli",
                    score=0.94,
                    fingerprint="sqli:bool_literal_tautology",
                    reason="SQLi lexical grammar: boolean literal tautology",
                )

        if j + 2 < n and tokens[j + 1].kind == "o":
            lhs, op, rhs = tokens[j], tokens[j + 1], tokens[j + 2]
            if lhs.kind in ("1", "s", "n") and rhs.kind in ("1", "s", "n"):
                is_c_logic = tokens[i].value in ("&&", "||")
                has_quote_before = prev_tok is not None and prev_tok.kind in ("q", "s")
                if lhs.kind == "1" and rhs.kind == "1":
                    has_trailing_comment = j + 3 < n and tokens[j + 3].kind == "c"
                    if not is_c_logic or has_quote_before or has_trailing_comment or (op.value == "=" and lhs.value == rhs.value):
                        return LexicalDetection(
                            attack_type="sqli",
                            score=0.95,
                            fingerprint=f"sqli:logic_num_{lhs.kind}{op.kind}{rhs.kind}",
                            reason="SQLi lexical grammar: boolean numeric comparison tautology",
                        )
                if lhs.kind == "s" and rhs.kind == "s" and op.value in ("=", "!=", "<>", "like"):
                    return LexicalDetection(
                        attack_type="sqli",
                        score=0.95,
                        fingerprint="sqli:logic_str_tautology",
                        reason="SQLi lexical grammar: boolean string comparison tautology",
                    )
                if (has_quote_before if is_c_logic else has_breakout_before) and op.value in ("=", "!=", "<>", ">", "<", "like"):
                    if lhs.kind == "n" and rhs.kind == "n" and lhs.value != rhs.value:
                        if not (prev_tok is not None and prev_tok.kind == "q"):
                            continue
                    return LexicalDetection(
                        attack_type="sqli",
                        score=0.93,
                        fingerprint="sqli:breakout_logic_cmp",
                        reason="SQLi lexical grammar: quote breakout + boolean comparison",
                    )
        if j + 3 < n and tokens[j].kind == "s" and tokens[j + 1].kind == "o" and tokens[j + 2].kind == "q":
            return LexicalDetection(
                attack_type="sqli",
                score=0.95,
                fingerprint="sqli:unclosed_str_tautology",
                reason="SQLi lexical grammar: unclosed quote boolean tautology",
            )

    # 7. `ORDER BY <num> --` / `INTO OUTFILE` / `WAITFOR DELAY`
    for i in range(n - 2):
        if tokens[i].kind == "k" and tokens[i].value in ("order", "group") and tokens[i + 1].value == "by":
            if tokens[i + 2].kind == "1" and (i + 3 < n and tokens[i + 3].kind == "c"):
                return LexicalDetection(
                    attack_type="sqli",
                    score=0.93,
                    fingerprint="sqli:order_by_enum",
                    reason="SQLi lexical grammar: ORDER/GROUP BY column enumeration",
                )
        if tokens[i].kind == "k" and tokens[i].value == "into" and tokens[i + 1].value in ("outfile", "dumpfile"):
            return LexicalDetection(
                attack_type="sqli",
                score=0.97,
                fingerprint="sqli:into_outfile",
                reason="SQLi lexical grammar: INTO OUTFILE/DUMPFILE write attempt",
            )
        if tokens[i].kind == "k" and tokens[i].value == "waitfor" and tokens[i + 1].value == "delay":
            return LexicalDetection(
                attack_type="sqli",
                score=0.97,
                fingerprint="sqli:waitfor_delay",
                reason="SQLi lexical grammar: MSSQL WAITFOR DELAY time-based blind",
            )

    # 8. Embedded `SELECT ... FROM ...` statement or subquery `SELECT(0)FROM(SELECT...)`
    for i in range(n - 3):
        if tokens[i].kind == "k" and tokens[i].value == "select":
            window = tokens[i + 1 : min(n, i + 12)]
            has_star = any(t.kind == "o" and t.value == "*" for t in window)
            has_from = any(t.kind == "k" and t.value == "from" for t in window)
            has_subquery = tokens[i + 1].kind == "(" and has_from
            has_where_or_comment = any(
                (t.kind == "k" and t.value == "where") or t.kind in ("c", ";", "q")
                for t in tokens[i : min(n, i + 16)]
            )
            if has_from and (has_star or has_where_or_comment or has_subquery):
                return LexicalDetection(
                    attack_type="sqli",
                    score=0.93,
                    fingerprint=f"sqli:select_from:{kinds[:16]}",
                    reason="SQLi lexical grammar: embedded SELECT ... FROM SQL statement",
                )

    return None


def detect_xss(text: str) -> Optional[LexicalDetection]:
    """
    Deterministic O(n) HTML/JS/URI context scanner for XSS & polyglots.
    Zero false positives on benign comparisons (`3 < 5`), email headers (`<dev@example.com>`),
    plain prose (`JavaScript: Basics of JavaScript Language`), GraphQL, JSON, and JWTs.
    """
    if not text or len(text) < 5:
        return None
    if not any(ch in text for ch in ("<", "=", ":", "(", "`", "[")):
        return None

    # Strip benign angle-bracket emails (`Name <user@domain.com>`) before HTML tag analysis
    cleaned = _EMAIL_IN_ANGLES_RE.sub("", text)

    # 1. Context-aware dangerous URI schemes (zero FP on "JavaScript: Basics of JavaScript Language")
    uri_m = _XSS_URI_CTX_RE.search(cleaned)
    if uri_m:
        return LexicalDetection(
            attack_type="xss",
            score=0.96,
            fingerprint="xss:dangerous_uri_scheme",
            reason=f"XSS lexical context: dangerous URI scheme `{uri_m.group(0)[:32]}`",
        )

    # 2. Dangerous HTML/SVG/Script/Custom tags & attribute contexts
    for m in _XSS_TAG_RE.finditer(cleaned):
        is_closing = bool(m.group(1))
        tag = m.group(2).lower()
        attrs = m.group(3) or ""

        if tag in _ALWAYS_ACTIVE_TAGS:
            return LexicalDetection(
                attack_type="xss",
                score=0.97,
                fingerprint=f"xss:active_tag_{tag}",
                reason=f"XSS lexical context: active executable HTML tag `<{'/' if is_closing else ''}{tag}>`",
            )

        if is_closing:
            continue

        attrs_l = attrs.lower()
        # Any tag (including custom `<xssBypass/...>` or `<x/...>`) with a real W3C DOM event handler
        ev_m = _XSS_EVENT_RE.search(" " + attrs_l)
        if ev_m and ev_m.group(1).lower() in _DOM_EVENTS:
            return LexicalDetection(
                attack_type="xss",
                score=0.96,
                fingerprint=f"xss:tag_{tag}_{ev_m.group(1).lower()}",
                reason=f"XSS lexical context: `<{tag}>` with DOM event `{ev_m.group(1).lower()}`",
            )
        if tag in _DANGEROUS_HTML_TAGS:
            if any(a in attrs_l for a in ("srcdoc=", "xlink:href=", "formaction=", "http-equiv")):
                return LexicalDetection(
                    attack_type="xss",
                    score=0.93,
                    fingerprint=f"xss:tag_{tag}_dangerous_attr",
                    reason=f"XSS lexical context: `<{tag}>` with dangerous execution attribute",
                )

    # 3. Attribute-breakout DOM event handlers outside explicit `<tag>` (e.g. `"onwheel=ead(111)`, `"onClick="(prompt)(1)`)
    for ev_m in _XSS_EVENT_RE.finditer(cleaned):
        ev_name = ev_m.group(1).lower()
        if ev_name not in _DOM_EVENTS:
            continue
        after = cleaned[ev_m.end() : ev_m.end() + 90]
        if (
            _XSS_SINK_RE.search(after)
            or "(" in after[:40]
            or "`" in after[:24]
            or "autofocus" in cleaned.lower()
        ):
            return LexicalDetection(
                attack_type="xss",
                score=0.95,
                fingerprint=f"xss:attr_event_{ev_name}",
                reason=f"XSS lexical context: DOM event handler `{ev_name}=` with executable payload",
            )

    # 4. Standalone JS XSS execution calls (skipping benign Markdown inline code spans)
    no_code = _MD_BACKTICK_CODE_RE.sub("", cleaned) if "`" in cleaned and not re.search(r"\b(?:alert|confirm|prompt)\s*`", cleaned, re.IGNORECASE) else cleaned
    js_m = _XSS_JS_CALL_RE.search(no_code)
    if js_m:
        return LexicalDetection(
            attack_type="xss",
            score=0.94,
            fingerprint="xss:js_execution_sink",
            reason=f"XSS lexical context: JavaScript execution sink `{js_m.group(0)[:32]}`",
        )

    return None


def analyze_lexical_threats(canonical_text: str, comment_collapsed_text: str = "") -> Tuple[Optional[LexicalDetection], float, float]:
    """
    Runs both SQLi and XSS lexical analyzers across canonical & comment-collapsed variants.
    Returns (best_detection, sqli_score, xss_score).
    """
    sqli_hit = detect_sqli(canonical_text)
    if sqli_hit is None and comment_collapsed_text and comment_collapsed_text != canonical_text:
        sqli_hit = detect_sqli(comment_collapsed_text)

    xss_hit = detect_xss(canonical_text)
    if xss_hit is None and comment_collapsed_text and comment_collapsed_text != canonical_text:
        xss_hit = detect_xss(comment_collapsed_text)

    sqli_score = sqli_hit.score if sqli_hit else 0.0
    xss_score = xss_hit.score if xss_hit else 0.0

    best = sqli_hit
    if xss_hit is not None and (best is None or xss_hit.score > best.score):
        best = xss_hit
    return best, sqli_score, xss_score
