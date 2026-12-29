from __future__ import annotations

import subprocess
import sys
import pytest

from aegis_sdk import (
    AegisRaspError,
    SqlAstBaseline,
    disable_auto_rasp,
    enable_auto_rasp,
    get_auto_rasp_events,
    is_auto_rasp_enabled,
)
from aegis_sdk.auto_rasp import run_cli


def test_python_zero_code_auto_rasp_subprocess_and_clean_uninstall():
    events = []
    info = enable_auto_rasp(mode="block", ast_learning=True, ast_learning_samples=5, on_rasp_event=events.append)
    try:
        assert info["enabled"] is True
        assert is_auto_rasp_enabled() is True

        # Benign Python command executes cleanly with 0% FP
        proc = subprocess.run([sys.executable, "-c", "print('ok')"], capture_output=True, text=True, check=True)
        assert proc.stdout.strip() == "ok"
        assert len(events) == 0

        # Malicious shell invocation & high-risk binary blocked automatically at subprocess.Popen sink
        with pytest.raises(AegisRaspError) as exc1:
            subprocess.Popen(["bash", "-c", "id"])
        assert exc1.value.details["anomaly_type"] == "shell_invocation"

        with pytest.raises(AegisRaspError) as exc2:
            subprocess.Popen(["nc", "10.0.0.1", "4444"])
        assert exc2.value.details["anomaly_type"] == "high_risk_binary"

        with pytest.raises(AegisRaspError) as exc3:
            subprocess.Popen(["convert", "in.png; cat /etc/passwd", "out.png"])
        assert exc3.value.details["anomaly_type"] == "shell_metacharacter"

        assert len(events) == 3
        assert len(get_auto_rasp_events()) == 3
        assert all(e.get("auto_rasp") is True for e in events)
    finally:
        disable_auto_rasp()
        assert is_auto_rasp_enabled() is False


def test_python_auto_rasp_cli_runner_sitecustomize_injection():
    # Launch a fresh Python child via `aegis-run` and prove enable_auto_rasp() activated with ZERO code edits
    rc = run_cli(
        [
            sys.executable,
            "-c",
            "from aegis_sdk import is_auto_rasp_enabled; assert is_auto_rasp_enabled(), 'auto rasp not active'",
        ]
    )
    assert rc == 0


def test_python_sql_ast_baseline_zero_day_drift():
    baseline = SqlAstBaseline(learning_samples=4)
    for _ in range(4):
        assert baseline.evaluate("SELECT id, email FROM users WHERE id = :id") is None
    assert baseline.active is True
    # Benign parameterized query -> 0% FP
    assert baseline.evaluate("SELECT id, email FROM users WHERE id = 999") is None
    # Novel zero-day boolean expansion -> caught
    hit = baseline.evaluate("SELECT id, email FROM users WHERE id = 1 OR is_admin = true")
    assert hit is not None and hit["anomaly_type"] == "sql_ast_drift"
