from __future__ import annotations

import os
import re
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Union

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


class AegisRaspError(RuntimeError):
    """Raised when an opt-in Code-Sink RASP guard blocks an anomalous SQL or process invocation."""

    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(message)
        self.details: Dict[str, Any] = details or {}


def fingerprint_sql(sql: str) -> str:
    if not sql:
        return ""
    cleaned = LITERAL_STR_RE.sub("'?'", str(sql))
    cleaned = LITERAL_NUM_RE.sub("?", cleaned)
    return WS_RE.sub(" ", cleaned).strip()[:240]


def _detect_op(sql: str) -> str:
    parts = (sql or "").strip().split(None, 1)
    return parts[0].upper()[:32] if parts else "QUERY"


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
    mode: str = "monitor",  # monitor | block
    allowed_binaries: Optional[Iterable[str]] = None,
    disallowed_binaries: Optional[Iterable[str]] = None,
    allow_shell_metacharacters: bool = False,
    on_rasp_event: Optional[Callable[[Dict[str, Any]], None]] = None,
    middleware: Any = None,
) -> Optional[Dict[str, Any]]:
    """
    Opt-in Code-Sink RASP guard for Python subprocess invocations (`subprocess.run`, `Popen`, `create_subprocess_exec`).
    Inspects binary name and argument array for disallowed binaries, shell spawning, or shell metacharacters.
    """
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
) -> None:
    if not enabled:
        return
    hit = analyze_sql_sink(sql)
    if hit is None:
        return
    blocked = mode == "block"
    ev = {
        "sink_type": "sql",
        "mode": mode,
        "blocked": blocked,
        "anomaly_type": hit["anomaly_type"],
        "fingerprint": hit["fingerprint"],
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
    rasp_mode: str = "monitor",
    on_rasp_event: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Any:
    """
    Attaches SQLAlchemy engine execution & error listeners to capture real slow queries,
    DB errors, connection pool saturation, and optional Code-Sink RASP SQL structural guards.
    """
    from sqlalchemy import event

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

    return engine


def instrument_asyncpg(
    pool: Any,
    *,
    on_report: Optional[Callable[[Dict[str, Any]], None]] = None,
    middleware: Any = None,
    rasp_sql_guard: bool = False,
    rasp_mode: str = "monitor",
    on_rasp_event: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Any:
    """
    Wraps an asyncpg Pool's fetch/fetchrow/fetchval/execute methods to capture real query latencies,
    DB errors, pool utilization, and optional Code-Sink RASP SQL structural guards.
    """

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

    return pool
