from __future__ import annotations

"""
AegisOS v7.0 Zero-Code Auto-Instrumentation RASP Agent for Python.

Usage (zero application code edits):
    AEGIS_AUTO_RASP=true AEGIS_RASP_MODE=block aegis-run python app.py
    AEGIS_AUTO_RASP=true aegis-run uvicorn app:app --port 8000

Safely hooks:
  - `subprocess.Popen.__init__` (process-execution sink guard)
  - `sqlalchemy.create_engine` (when installed — auto-attaches SQL AST RASP + DB health hooks)
  - `asyncpg.create_pool` (when installed — auto-attaches SQL AST RASP + DB health hooks)
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from .db_health import (
    SqlAstBaseline,
    guard_subprocess,
    instrument_asyncpg,
    instrument_sqlalchemy,
)

_STATE: Dict[str, Any] = {
    "enabled": False,
    "mode": "monitor",
    "ast_learning": False,
    "ast_learning_samples": 20,
    "baseline": None,
    "on_rasp_event": None,
    "middleware": None,
    "orig_popen_init": None,
    "orig_sa_create_engine": None,
    "orig_asyncpg_create_pool": None,
    "events": [],
}


def is_auto_rasp_enabled() -> bool:
    return bool(_STATE["enabled"])


def get_auto_rasp_events() -> List[Dict[str, Any]]:
    return list(_STATE["events"])


def _record_event(ev: Dict[str, Any]) -> None:
    ev["auto_rasp"] = True
    if len(_STATE["events"]) < 500:
        _STATE["events"].append(ev)
    cb = _STATE.get("on_rasp_event")
    if callable(cb):
        cb(ev)


def enable_auto_rasp(
    *,
    mode: Optional[str] = None,
    ast_learning: Optional[bool] = None,
    ast_learning_samples: Optional[int] = None,
    on_rasp_event: Optional[Callable[[Dict[str, Any]], None]] = None,
    middleware: Any = None,
) -> Dict[str, Any]:
    """Installs zero-code RASP hooks on subprocess.Popen, sqlalchemy.create_engine, and asyncpg.create_pool."""
    eff_mode = (mode or os.getenv("AEGIS_RASP_MODE", "monitor")).strip().lower()
    if eff_mode not in ("monitor", "block"):
        eff_mode = "monitor"
    eff_ast = (
        ast_learning
        if ast_learning is not None
        else os.getenv("AEGIS_RASP_AST_LEARNING", "false").strip().lower() in ("true", "1", "yes")
    )
    eff_samples = max(
        1,
        int(ast_learning_samples if ast_learning_samples is not None else os.getenv("AEGIS_RASP_AST_SAMPLES", "20")),
    )

    _STATE["mode"] = eff_mode
    _STATE["ast_learning"] = bool(eff_ast)
    _STATE["ast_learning_samples"] = eff_samples
    _STATE["on_rasp_event"] = on_rasp_event
    _STATE["middleware"] = middleware
    _STATE["baseline"] = SqlAstBaseline(learning_samples=eff_samples) if eff_ast else None

    if _STATE["enabled"]:
        return {
            "enabled": True,
            "mode": eff_mode,
            "ast_learning": eff_ast,
            "hooks": _installed_hook_names(),
        }

    # 1. Hook subprocess.Popen.__init__
    orig_popen_init = subprocess.Popen.__init__
    _STATE["orig_popen_init"] = orig_popen_init

    def _guarded_popen_init(self: Any, args: Any, *pargs: Any, **kwargs: Any) -> None:
        if _STATE["enabled"]:
            guard_subprocess(
                args,
                mode=_STATE["mode"],
                on_rasp_event=_record_event,
                middleware=_STATE.get("middleware"),
            )
        orig_popen_init(self, args, *pargs, **kwargs)

    subprocess.Popen.__init__ = _guarded_popen_init  # type: ignore[method-assign]

    # 2. Optional SQLAlchemy hook (never fails if sqlalchemy isn't installed)
    try:
        import sqlalchemy

        orig_create_engine = sqlalchemy.create_engine
        _STATE["orig_sa_create_engine"] = orig_create_engine

        def _guarded_create_engine(*args: Any, **kwargs: Any) -> Any:
            eng = orig_create_engine(*args, **kwargs)
            if _STATE["enabled"]:
                instrument_sqlalchemy(
                    eng,
                    middleware=_STATE.get("middleware"),
                    rasp_sql_guard=True,
                    rasp_ast_learning=_STATE["ast_learning"],
                    rasp_ast_learning_samples=_STATE["ast_learning_samples"],
                    rasp_ast_baseline=_STATE.get("baseline"),
                    rasp_mode=_STATE["mode"],
                    on_rasp_event=_record_event,
                )
            return eng

        sqlalchemy.create_engine = _guarded_create_engine
    except Exception:
        pass

    # 3. Optional asyncpg hook (never fails if asyncpg isn't installed)
    try:
        import asyncpg  # type: ignore[import-not-found]

        orig_create_pool = asyncpg.create_pool
        _STATE["orig_asyncpg_create_pool"] = orig_create_pool

        async def _guarded_create_pool(*args: Any, **kwargs: Any) -> Any:
            pool = await orig_create_pool(*args, **kwargs)
            if _STATE["enabled"]:
                instrument_asyncpg(
                    pool,
                    middleware=_STATE.get("middleware"),
                    rasp_sql_guard=True,
                    rasp_ast_learning=_STATE["ast_learning"],
                    rasp_ast_learning_samples=_STATE["ast_learning_samples"],
                    rasp_ast_baseline=_STATE.get("baseline"),
                    rasp_mode=_STATE["mode"],
                    on_rasp_event=_record_event,
                )
            return pool

        asyncpg.create_pool = _guarded_create_pool
    except Exception:
        pass

    _STATE["enabled"] = True
    return {
        "enabled": True,
        "mode": eff_mode,
        "ast_learning": eff_ast,
        "hooks": _installed_hook_names(),
    }


def disable_auto_rasp() -> None:
    """Cleanly restores all original Python stdlib/driver functions for deterministic isolation."""
    if _STATE["orig_popen_init"] is not None:
        subprocess.Popen.__init__ = _STATE["orig_popen_init"]  # type: ignore[method-assign]
        _STATE["orig_popen_init"] = None

    if _STATE["orig_sa_create_engine"] is not None:
        try:
            import sqlalchemy

            sqlalchemy.create_engine = _STATE["orig_sa_create_engine"]
        except Exception:
            pass
        _STATE["orig_sa_create_engine"] = None

    if _STATE["orig_asyncpg_create_pool"] is not None:
        try:
            import asyncpg  # type: ignore[import-not-found]

            asyncpg.create_pool = _STATE["orig_asyncpg_create_pool"]
        except Exception:
            pass
        _STATE["orig_asyncpg_create_pool"] = None

    _STATE["enabled"] = False
    _STATE["on_rasp_event"] = None
    _STATE["middleware"] = None
    _STATE["baseline"] = None
    _STATE["events"] = []


def _installed_hook_names() -> List[str]:
    names = ["subprocess.Popen"]
    if _STATE["orig_sa_create_engine"] is not None:
        names.append("sqlalchemy.create_engine")
    if _STATE["orig_asyncpg_create_pool"] is not None:
        names.append("asyncpg.create_pool")
    return names


def run_cli(argv: Optional[List[str]] = None) -> int:
    """
    `aegis-run` zero-code runner entrypoint:
        AEGIS_AUTO_RASP=true AEGIS_RASP_MODE=block aegis-run python app.py
    Injects a clean temporary `sitecustomize.py` onto PYTHONPATH so the launched Python
    process activates `enable_auto_rasp()` automatically before importing application code.
    """
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help"):
        print("Usage: aegis-run <command> [args...]")
        print("Example: AEGIS_AUTO_RASP=true AEGIS_RASP_MODE=block aegis-run python app.py")
        return 0 if args else 2

    bootstrap_dir = Path(tempfile.mkdtemp(prefix="aegis_auto_rasp_"))
    try:
        sitecustomize = bootstrap_dir / "sitecustomize.py"
        sitecustomize.write_text(
            "import os\n"
            "if os.getenv('AEGIS_AUTO_RASP', 'true').strip().lower() in ('true', '1', 'yes'):\n"
            "    try:\n"
            "        from aegis_sdk.auto_rasp import enable_auto_rasp\n"
            "        enable_auto_rasp()\n"
            "    except Exception:\n"
            "        pass\n",
            encoding="utf-8",
        )
        env = dict(os.environ)
        env.setdefault("AEGIS_AUTO_RASP", "true")
        existing_pp = env.get("PYTHONPATH", "")
        sdk_root = str(Path(__file__).resolve().parent.parent)
        parts = [str(bootstrap_dir), sdk_root]
        if existing_pp:
            parts.append(existing_pp)
        env["PYTHONPATH"] = os.pathsep.join(parts)

        proc = subprocess.run(args, env=env)
        return int(proc.returncode)
    finally:
        shutil.rmtree(bootstrap_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(run_cli())
