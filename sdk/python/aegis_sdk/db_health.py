from __future__ import annotations

import re
import time
from typing import Any, Callable, Dict, Optional

LITERAL_STR_RE = re.compile(r"'(?:''|[^'])*'")
LITERAL_NUM_RE = re.compile(r"\b\d+(?:\.\d+)?\b")
WS_RE = re.compile(r"\s+")


def fingerprint_sql(sql: str) -> str:
    if not sql:
        return ""
    cleaned = LITERAL_STR_RE.sub("'?'", str(sql))
    cleaned = LITERAL_NUM_RE.sub("?", cleaned)
    return WS_RE.sub(" ", cleaned).strip()[:240]


def _detect_op(sql: str) -> str:
    parts = (sql or "").strip().split(None, 1)
    return parts[0].upper()[:32] if parts else "QUERY"


def instrument_sqlalchemy(
    engine: Any,
    *,
    db_type: str = "postgres",
    on_report: Optional[Callable[[Dict[str, Any]], None]] = None,
    middleware: Any = None,
) -> Any:
    """
    Attaches SQLAlchemy engine execution & error listeners to capture real slow queries,
    DB errors, and connection pool saturation into AegisOS Pillar 4.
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
) -> Any:
    """
    Wraps an asyncpg Pool's fetch/fetchrow/fetchval/execute methods to capture
    real query latencies, DB errors, and pool utilization.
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
