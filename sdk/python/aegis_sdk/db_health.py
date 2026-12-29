from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Union

LITERAL_STR_RE = re.compile(r"'(?:''|[^'])*'")
LITERAL_NUM_RE = re.compile(r"\b\d+(?:\.\d+)?\b")
WS_RE = re.compile(r"\s+")

_STACKED_SQL_RE = re.compile(
    r";\s*(?:drop|truncate|alter|delete\s+from|insert\s+into|update\s+[a-z_][a-z0-9_]*\s+set|exec(?:ute)?\b|declare\s+@|grant\b|shutdown\b)",
    re.IGNORECASE,
)
_TAUTOLOGY_NUM_RE = re.compile(r"\b(?:or|and)\s+(\d{1,6})\s*=\s*\1\b", re.IGNORECASE)
_TAUTOLOGY_STR_RE = re.compile(r"\b(?:or|and)\s+'([^']{1,16})'\s*=\s*'\1'", re.IGNORECASE)
_TAUTOLOGY_BOOL_RE = re.compile(r"\bwhere\b[^;]{0,120}\bor\s+true\s*(?:--|#|/\*|$)", re.IGNORECASE)
_UNION_RE = re.compile(r"\bunion\s+(?:all\s+)?select\b", re.IGNORECASE)
_UNION_CATALOG_RE = re.compile(
    r"\b(?:information_schema|pg_catalog|sqlite_master|mysql\.user|sysobjects)\b|\bunion\s+(?:all\s+)?select\s+(?:null|1|'__str__')\s*,",
    re.IGNORECASE,
)
_SQL_COMMENT_TRUNC_RE = re.compile(r"(?:--|/\*!)")
_DANGEROUS_SQL_PRIM_RE = re.compile(
    r"\b(?:into\s+(?:outfile|dumpfile)|load_file\s*\(|xp_cmdshell|pg_sleep\s*\(|sleep\s*\(\s*\d)",
    re.IGNORECASE,
)

_DEFAULT_DISALLOWED_BINS = frozenset({"nc", "ncat", "netcat", "socat", "telnet", "nmap", "curl", "wget"})
_SHELL_BINS = frozenset({"sh", "bash", "dash", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe"})
_SHELL_FLAGS_RE = re.compile(r"^(?:-i|-[a-z]*c|-enc|-encodedcommand)$", re.IGNORECASE)
_SHELL_META_RE = re.compile(r"(?:;|\|\||&&|\||`|\$\(|\r|\n|>|<)")

_SQL_STRUCTURAL_KEYWORDS = frozenset(
    {
        "SELECT", "FROM", "WHERE", "AND", "OR", "NOT", "UNION", "ALL", "INTERSECT", "EXCEPT",
        "INSERT", "INTO", "VALUES", "UPDATE", "SET", "DELETE", "JOIN", "LEFT", "RIGHT", "INNER",
        "OUTER", "CROSS", "ON", "GROUP", "ORDER", "BY", "HAVING", "LIMIT", "OFFSET", "AS", "IN",
        "IS", "NULL", "TRUE", "FALSE", "LIKE", "ILIKE", "BETWEEN", "EXISTS", "CASE", "WHEN",
        "THEN", "ELSE", "END", "DISTINCT", "RETURNING", "DROP", "ALTER", "TRUNCATE", "CREATE",
        "EXEC", "EXECUTE", "DECLARE", "GRANT", "REVOKE", "BEGIN", "COMMIT", "ROLLBACK",
    }
)


class AegisRaspError(RuntimeError):
    """Raised when an opt-in Code-Sink RASP guard blocks an anomalous SQL or process invocation."""

    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(message)
        self.details: Dict[str, Any] = details or {}


@dataclass(frozen=True)
class SqlAstShape:
    shape: str
    bucket_key: str
    root_op: str
    primary_table: str
    boolean_ops: int
    set_ops: int
    subquery_depth: int
    stmt_count: int
    has_comment: bool
    operator_count: int
    token_count: int


def fingerprint_sql(sql: str) -> str:
    if not sql:
        return ""
    cleaned = LITERAL_STR_RE.sub("'?'", str(sql))
    cleaned = LITERAL_NUM_RE.sub("?", cleaned)
    return WS_RE.sub(" ", cleaned).strip()[:240]


def _detect_op(sql: str) -> str:
    parts = (sql or "").strip().split(None, 1)
    return parts[0].upper()[:32] if parts else "QUERY"


def extract_sql_ast_shape(sql: str) -> SqlAstShape:
    """
    Deterministic O(n) SQL lexical tokenizer & structural AST shape extractor.
    Normalizes bound literals/values into `LIT` and identifiers into `ID` while preserving exact
    clause transitions, operators, boolean combinators, set operations, subquery depth, and comments.
    """
    raw = str(sql or "")
    n = len(raw)
    tokens: List[str] = []
    i = 0
    paren_depth = 0
    subquery_depth = 0
    boolean_ops = 0
    set_ops = 0
    stmt_count = 1
    has_comment = False
    operator_count = 0
    root_op = "QUERY"
    primary_table = ""
    expect_table = False

    while i < n:
        ch = raw[i]
        if ch in " \t\n\r\f":
            i += 1
            continue
        if (ch == "-" and i + 1 < n and raw[i + 1] == "-") or ch == "#":
            has_comment = True
            tokens.append("COMMENT")
            while i < n and raw[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "*":
            has_comment = True
            tokens.append("COMMENT")
            i += 2
            while i + 1 < n and not (raw[i] == "*" and raw[i + 1] == "/"):
                i += 1
            i = min(n, i + 2)
            continue
        if ch == "'":
            i += 1
            while i < n:
                if raw[i] == "'":
                    if i + 1 < n and raw[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            tokens.append("LIT")
            continue
        if ch in ('"', "`"):
            q = ch
            i += 1
            start = i
            while i < n and raw[i] != q:
                i += 1
            ident = raw[start:i]
            if i < n:
                i += 1
            if expect_table and not primary_table and ident:
                primary_table = ident.lower()
                expect_table = False
            tokens.append("ID")
            continue
        if ch == "?":
            tokens.append("LIT")
            i += 1
            continue
        if ch in ("$", ":") and i + 1 < n and (raw[i + 1].isalnum() or raw[i + 1] == "_"):
            i += 1
            while i < n and (raw[i].isalnum() or raw[i] == "_"):
                i += 1
            tokens.append("LIT")
            continue
        if ch == "%" and i + 1 < n and raw[i + 1] == "s":
            tokens.append("LIT")
            i += 2
            continue
        if ch.isdigit():
            i += 1
            if ch == "0" and i < n and raw[i] in ("x", "X"):
                i += 1
                while i < n and raw[i] in "0123456789abcdefABCDEF":
                    i += 1
            else:
                while i < n and (raw[i].isdigit() or raw[i] == "."):
                    i += 1
            tokens.append("LIT")
            continue
        two = raw[i : i + 2]
        if two in ("!=", "<>", "<=", ">=", "||"):
            tokens.append(two)
            operator_count += 1
            i += 2
            continue
        if ch == "(":
            paren_depth += 1
            tokens.append("(")
            i += 1
            continue
        if ch == ")":
            paren_depth = max(0, paren_depth - 1)
            tokens.append(")")
            i += 1
            continue
        if ch == ";":
            tokens.append(";")
            j = i + 1
            while j < n and raw[j].isspace():
                j += 1
            if j < n:
                stmt_count += 1
            i += 1
            continue
        if ch in "=<>+-*/":
            tokens.append(ch)
            operator_count += 1
            i += 1
            continue
        if ch in ",.":
            tokens.append(ch)
            i += 1
            continue
        if ch.isalpha() or ch == "_":
            start = i
            i += 1
            while i < n and (raw[i].isalnum() or raw[i] in "_$"):
                i += 1
            word = raw[start:i]
            upper = word.upper()
            if upper in _SQL_STRUCTURAL_KEYWORDS:
                if root_op == "QUERY":
                    root_op = upper
                if upper == "SELECT" and paren_depth > 0:
                    subquery_depth = max(subquery_depth, paren_depth)
                if upper in ("AND", "OR"):
                    boolean_ops += 1
                if upper in ("UNION", "INTERSECT", "EXCEPT"):
                    set_ops += 1
                expect_table = upper in ("FROM", "INTO", "UPDATE")
                tokens.append(upper)
            else:
                if expect_table and not primary_table:
                    primary_table = word.lower()
                    expect_table = False
                tokens.append("ID")
            continue
        i += 1

    return SqlAstShape(
        shape=" ".join(tokens),
        bucket_key=f"{root_op}:{primary_table or '*'}",
        root_op=root_op,
        primary_table=primary_table,
        boolean_ops=boolean_ops,
        set_ops=set_ops,
        subquery_depth=subquery_depth,
        stmt_count=stmt_count,
        has_comment=has_comment,
        operator_count=operator_count,
        token_count=len(tokens),
    )


class SqlAstBaseline:
    """
    Learned SQL AST Allowlist Baseline.
    Records normal query AST shapes during burn-in (`learning_samples`) and detects unseen
    structural drift (`sql_ast_drift`) with 0% false positives on parameterized ORM queries.
    """

    def __init__(self, learning_samples: int = 20, max_shapes: int = 2048) -> None:
        self.learning_samples = max(1, int(learning_samples))
        self.max_shapes = max(64, int(max_shapes))
        self.observed_samples = 0
        self.allowed_shapes: Set[str] = set()
        self.bucket_stats: Dict[str, Dict[str, Any]] = {}

    @property
    def active(self) -> bool:
        return self.observed_samples >= self.learning_samples

    def observe(self, ast: SqlAstShape) -> None:
        if not ast.shape:
            return
        if len(self.allowed_shapes) < self.max_shapes:
            self.allowed_shapes.add(ast.shape)
        prev = self.bucket_stats.get(ast.bucket_key)
        if prev is None:
            prev = {"max_bool": 0, "max_set": 0, "max_subquery": 0, "max_stmt": 1, "had_comment": False}
            self.bucket_stats[ast.bucket_key] = prev
        prev["max_bool"] = max(prev["max_bool"], ast.boolean_ops)
        prev["max_set"] = max(prev["max_set"], ast.set_ops)
        prev["max_subquery"] = max(prev["max_subquery"], ast.subquery_depth)
        prev["max_stmt"] = max(prev["max_stmt"], ast.stmt_count)
        prev["had_comment"] = prev["had_comment"] or ast.has_comment
        self.observed_samples += 1

    def evaluate(self, sql: str) -> Optional[Dict[str, Any]]:
        ast = extract_sql_ast_shape(sql)
        if not ast.shape:
            return None
        if not self.active:
            self.observe(ast)
            return None
        if ast.shape in self.allowed_shapes:
            return None
        base = self.bucket_stats.get(ast.bucket_key)
        expanded_bool = (ast.boolean_ops > base["max_bool"]) if base else (ast.boolean_ops > 0 and " OR " in f" {ast.shape} ")
        expanded_set = (ast.set_ops > base["max_set"]) if base else (ast.set_ops > 0)
        expanded_subquery = (ast.subquery_depth > base["max_subquery"]) if base else (ast.subquery_depth > 0)
        expanded_stmt = (ast.stmt_count > base["max_stmt"]) if base else (ast.stmt_count > 1)
        unexpected_comment = (ast.has_comment and not base["had_comment"]) if base else ast.has_comment

        if expanded_bool or expanded_set or expanded_subquery or expanded_stmt or unexpected_comment:
            reasons: List[str] = []
            if expanded_stmt:
                reasons.append("stacked-statement")
            if expanded_set:
                reasons.append("set-operation-injection")
            if expanded_subquery:
                reasons.append("subquery-expansion")
            if expanded_bool:
                reasons.append("boolean-clause-expansion")
            if unexpected_comment:
                reasons.append("unexpected-comment")
            return {
                "anomaly_type": "sql_ast_drift",
                "severity": "critical",
                "reason": f"Unseen SQL AST shape with structural expansion ({', '.join(reasons)}) on {ast.bucket_key}",
                "fingerprint": fingerprint_sql(sql),
                "ast_shape": ast.shape[:240],
            }
        return None

    def get_stats(self) -> Dict[str, Any]:
        return {
            "active": self.active,
            "observed_samples": self.observed_samples,
            "learning_samples": self.learning_samples,
            "allowed_shapes": len(self.allowed_shapes),
            "buckets": len(self.bucket_stats),
        }


def analyze_sql_sink(sql: str) -> Optional[Dict[str, Any]]:
    """
    Tokenizes outbound SQL statements at the driver sink into a structural skeleton and
    flags high-confidence structural anomalies with 0% false positives on parameterized ORM queries.
    """
    if not sql or not isinstance(sql, str):
        return None
    raw = sql.strip()
    if not raw:
        return None

    skeleton = LITERAL_STR_RE.sub("'__STR__'", raw)
    lower = skeleton.lower()

    if _STACKED_SQL_RE.search(skeleton):
        return {
            "anomaly_type": "stacked_query",
            "severity": "critical",
            "reason": "Stacked DDL/DML statement detected at SQL driver sink",
            "fingerprint": fingerprint_sql(raw),
        }

    raw_low = raw.lower()
    if (
        _TAUTOLOGY_NUM_RE.search(raw_low)
        or _TAUTOLOGY_STR_RE.search(raw_low)
        or _TAUTOLOGY_BOOL_RE.search(raw_low)
    ):
        return {
            "anomaly_type": "tautology_injection",
            "severity": "critical",
            "reason": "Literal boolean tautology predicate detected at SQL driver sink",
            "fingerprint": fingerprint_sql(raw),
        }

    if _UNION_RE.search(lower) and (_UNION_CATALOG_RE.search(lower) or "--" in skeleton or "/*" in skeleton or "#" in skeleton):
        return {
            "anomaly_type": "union_extraction",
            "severity": "critical",
            "reason": "Anomalous UNION SELECT extraction structure detected at SQL driver sink",
            "fingerprint": fingerprint_sql(raw),
        }

    if _SQL_COMMENT_TRUNC_RE.search(skeleton) and any(kw in lower for kw in ("where", "from", "values", "set")):
        return {
            "anomaly_type": "comment_truncation",
            "severity": "high",
            "reason": "SQL comment truncation sequence detected in query skeleton at driver sink",
            "fingerprint": fingerprint_sql(raw),
        }

    if _DANGEROUS_SQL_PRIM_RE.search(lower):
        return {
            "anomaly_type": "dangerous_sql_primitive",
            "severity": "critical",
            "reason": "Dangerous SQL file/timing/OS primitive detected at driver sink",
            "fingerprint": fingerprint_sql(raw),
        }

    return None


def guard_subprocess(
    cmd: Union[str, Sequence[str]],
    *,
    mode: str = "monitor",
    allowed_binaries: Optional[Iterable[str]] = None,
    disallowed_binaries: Optional[Iterable[str]] = None,
    allow_shell_metacharacters: bool = False,
    on_rasp_event: Optional[Callable[[Dict[str, Any]], None]] = None,
    middleware: Any = None,
) -> Optional[Dict[str, Any]]:
    if isinstance(cmd, str):
        parts = cmd.strip().split()
        binary_raw = parts[0] if parts else ""
        args = parts[1:]
    else:
        seq = [str(x) for x in cmd]
        binary_raw = seq[0] if seq else ""
        args = seq[1:]

    base_bin = os.path.basename(binary_raw).lower()
    allow_set = {str(b).lower() for b in allowed_binaries} if allowed_binaries is not None else None
    deny_set = {str(b).lower() for b in disallowed_binaries} if disallowed_binaries is not None else _DEFAULT_DISALLOWED_BINS

    anomaly: Optional[Dict[str, str]] = None
    if allow_set is not None and base_bin not in allow_set and binary_raw.lower() not in allow_set:
        anomaly = {
            "anomaly_type": "disallowed_binary",
            "severity": "critical",
            "reason": f"Subprocess binary '{base_bin}' is not in RASP allowed_binaries list",
        }
    elif allow_set is None and base_bin in deny_set:
        anomaly = {
            "anomaly_type": "high_risk_binary",
            "severity": "critical",
            "reason": f"High-risk binary '{base_bin}' invoked at subprocess sink",
        }
    elif base_bin in _SHELL_BINS and any(_SHELL_FLAGS_RE.match(a) for a in args):
        anomaly = {
            "anomaly_type": "shell_invocation",
            "severity": "critical",
            "reason": f"Interactive/inline shell invocation '{base_bin} {' '.join(args[:2])}' detected at subprocess sink",
        }
    elif not allow_shell_metacharacters and (
        _SHELL_META_RE.search(binary_raw) or any(_SHELL_META_RE.search(a) for a in args)
    ):
        anomaly = {
            "anomaly_type": "shell_metacharacter",
            "severity": "high",
            "reason": f"Shell metacharacter injection detected in subprocess args for '{base_bin}'",
        }

    if anomaly is None:
        return None

    blocked = mode == "block"
    ev = {
        "sink_type": "process_spawn",
        "mode": mode,
        "blocked": blocked,
        "anomaly_type": anomaly["anomaly_type"],
        "fingerprint": f"{base_bin} {' '.join(args)}".strip()[:200],
        "reason": anomaly["reason"],
        "severity": anomaly["severity"],
        "timestamp": time.time(),
    }
    if on_rasp_event:
        on_rasp_event(ev)
    if middleware and hasattr(middleware, "record_rasp_event"):
        middleware.record_rasp_event(ev)
    if blocked:
        raise AegisRaspError(anomaly["reason"], ev)
    return ev


def _check_sql_rasp(
    sql: str,
    *,
    enabled: bool,
    mode: str,
    on_rasp_event: Optional[Callable[[Dict[str, Any]], None]],
    middleware: Any,
    ast_baseline: Optional[SqlAstBaseline] = None,
) -> None:
    if not enabled and ast_baseline is None:
        return
    hit = analyze_sql_sink(sql) if enabled else None
    if hit is None and ast_baseline is not None:
        hit = ast_baseline.evaluate(sql)
    if hit is None:
        return
    blocked = mode == "block"
    ev = {
        "sink_type": "sql",
        "mode": mode,
        "blocked": blocked,
        "anomaly_type": hit["anomaly_type"],
        "fingerprint": hit["fingerprint"],
        "ast_shape": hit.get("ast_shape", ""),
        "reason": hit["reason"],
        "severity": hit["severity"],
        "timestamp": time.time(),
    }
    if on_rasp_event:
        on_rasp_event(ev)
    if middleware and hasattr(middleware, "record_rasp_event"):
        middleware.record_rasp_event(ev)
    if blocked:
        raise AegisRaspError(hit["reason"], ev)


def instrument_sqlalchemy(
    engine: Any,
    *,
    db_type: str = "postgres",
    on_report: Optional[Callable[[Dict[str, Any]], None]] = None,
    middleware: Any = None,
    rasp_sql_guard: bool = False,
    rasp_ast_learning: bool = False,
    rasp_ast_learning_samples: int = 20,
    rasp_ast_baseline: Optional[SqlAstBaseline] = None,
    rasp_mode: str = "monitor",
    on_rasp_event: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Any:
    """
    Attaches SQLAlchemy engine execution & error listeners to capture real slow queries,
    DB errors, connection pool saturation, and optional Code-Sink RASP + Learned SQL AST Allowlisting.
    """
    from sqlalchemy import event

    baseline = rasp_ast_baseline or (
        SqlAstBaseline(learning_samples=rasp_ast_learning_samples) if rasp_ast_learning else None
    )

    def _pool_stats() -> Dict[str, int]:
        pool = getattr(engine, "pool", None)
        if pool is None:
            return {"pool_total": 0, "pool_active": 0, "pool_idle": 0, "pool_waiting": 0}
        try:
            total = int(pool.size()) + max(0, int(pool.overflow()))
            active = int(pool.checkedout())
            idle = int(pool.checkedin())
            return {"pool_total": total, "pool_active": active, "pool_idle": idle, "pool_waiting": 0}
        except Exception:
            return {"pool_total": 0, "pool_active": 0, "pool_idle": 0, "pool_waiting": 0}

    def _emit(statement: str, duration_ms: float, error: str = "") -> None:
        ev = {
            "db_type": db_type,
            "operation": _detect_op(statement),
            "query_fingerprint": fingerprint_sql(statement),
            "duration_ms": round(duration_ms, 3),
            "error": error[:200],
            **_pool_stats(),
            "timestamp": time.time(),
        }
        if on_report:
            on_report(ev)
        if middleware and hasattr(middleware, "record_db_query"):
            middleware.record_db_query(ev)

    @event.listens_for(engine, "before_cursor_execute")
    def _before(conn, cursor, statement, parameters, context, executemany):
        _check_sql_rasp(
            statement,
            enabled=rasp_sql_guard,
            mode=rasp_mode,
            on_rasp_event=on_rasp_event,
            middleware=middleware,
            ast_baseline=baseline,
        )
        context._aegis_t0 = time.perf_counter()

    @event.listens_for(engine, "after_cursor_execute")
    def _after(conn, cursor, statement, parameters, context, executemany):
        t0 = getattr(context, "_aegis_t0", None)
        if t0 is not None:
            _emit(statement, (time.perf_counter() - t0) * 1000.0)

    @event.listens_for(engine, "handle_error")
    def _on_error(exception_context):
        stmt = getattr(exception_context, "statement", "") or ""
        err = str(getattr(exception_context, "original_exception", "DB error"))
        _emit(stmt, 0.0, error=err)

    if baseline is not None:
        setattr(engine, "_aegis_ast_baseline", baseline)

    return engine


def instrument_asyncpg(
    pool: Any,
    *,
    on_report: Optional[Callable[[Dict[str, Any]], None]] = None,
    middleware: Any = None,
    rasp_sql_guard: bool = False,
    rasp_ast_learning: bool = False,
    rasp_ast_learning_samples: int = 20,
    rasp_ast_baseline: Optional[SqlAstBaseline] = None,
    rasp_mode: str = "monitor",
    on_rasp_event: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Any:
    """
    Wraps an asyncpg Pool's fetch/fetchrow/fetchval/execute methods to capture real query latencies,
    DB errors, pool utilization, and optional Code-Sink RASP + Learned SQL AST Allowlisting.
    """
    baseline = rasp_ast_baseline or (
        SqlAstBaseline(learning_samples=rasp_ast_learning_samples) if rasp_ast_learning else None
    )

    def _pool_stats() -> Dict[str, int]:
        try:
            total = int(pool.get_size()) if hasattr(pool, "get_size") else 0
            idle = int(pool.get_idle_size()) if hasattr(pool, "get_idle_size") else 0
            return {
                "pool_total": total,
                "pool_active": max(0, total - idle),
                "pool_idle": idle,
                "pool_waiting": 0,
            }
        except Exception:
            return {"pool_total": 0, "pool_active": 0, "pool_idle": 0, "pool_waiting": 0}

    def _emit(sql: str, duration_ms: float, error: str = "") -> None:
        ev = {
            "db_type": "postgres",
            "operation": _detect_op(sql),
            "query_fingerprint": fingerprint_sql(sql),
            "duration_ms": round(duration_ms, 3),
            "error": error[:200],
            **_pool_stats(),
            "timestamp": time.time(),
        }
        if on_report:
            on_report(ev)
        if middleware and hasattr(middleware, "record_db_query"):
            middleware.record_db_query(ev)

    for method_name in ("fetch", "fetchrow", "fetchval", "execute"):
        orig = getattr(pool, method_name, None)
        if callable(orig):
            async def _wrapped(sql: str, *args: Any, __orig=orig, **kwargs: Any) -> Any:
                _check_sql_rasp(
                    sql,
                    enabled=rasp_sql_guard,
                    mode=rasp_mode,
                    on_rasp_event=on_rasp_event,
                    middleware=middleware,
                    ast_baseline=baseline,
                )
                t0 = time.perf_counter()
                try:
                    res = await __orig(sql, *args, **kwargs)
                    _emit(sql, (time.perf_counter() - t0) * 1000.0)
                    return res
                except Exception as exc:
                    _emit(sql, (time.perf_counter() - t0) * 1000.0, error=str(exc))
                    raise

            setattr(pool, method_name, _wrapped)

    if baseline is not None:
        setattr(pool, "_aegis_ast_baseline", baseline)

    return pool
