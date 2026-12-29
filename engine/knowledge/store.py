from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

logger = logging.getLogger("aegis.knowledge")


class KnowledgeStore:
    """
    Production MAPE-K Knowledge Store supporting:
      - Embedded SQLite 3 (WAL mode, zero-ops default)
      - PostgreSQL (via DATABASE_URL using psycopg v3 + psycopg_pool.ConnectionPool
        with true concurrent parallel off-loop queries and automatic dead-connection recovery)
    All tables are multi-service keyed by `service_name` and support retention pruning.
    """

    def __init__(
        self,
        db_path: Path,
        database_url: str = "",
        pg_pool_min: int = 2,
        pg_pool_max: int = 16,
        pg_pool_timeout: float = 10.0,
    ) -> None:
        self.db_path = Path(db_path)
        self.database_url = (database_url or "").strip()
        self.pg_pool_min = max(1, int(pg_pool_min))
        self.pg_pool_max = max(self.pg_pool_min, int(pg_pool_max))
        self.pg_pool_timeout = max(1.0, float(pg_pool_timeout))
        self.backend: str = "sqlite"
        self._lock = threading.RLock()
        self._local = threading.local()
        self._conn: Any = None
        self._pool: Any = None
        self._init_connection()
        self._init_schema()

    def _init_connection(self) -> None:
        if self.database_url.startswith(("postgres://", "postgresql://")):
            from psycopg.rows import dict_row
            from psycopg_pool import ConnectionPool

            self._pool = ConnectionPool(
                conninfo=self.database_url,
                min_size=self.pg_pool_min,
                max_size=self.pg_pool_max,
                timeout=self.pg_pool_timeout,
                kwargs={"row_factory": dict_row, "autocommit": False},
                check=ConnectionPool.check_connection,
                open=True,
            )
            self.backend = "postgres"
            logger.info(
                "KnowledgeStore connected to PostgreSQL ConnectionPool (min=%d, max=%d, timeout=%.1fs)",
                self.pg_pool_min,
                self.pg_pool_max,
                self.pg_pool_timeout,
            )
        else:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
            self.backend = "sqlite"
            logger.info("KnowledgeStore initialized SQLite WAL at %s", self.db_path)

    @contextmanager
    def _session(self) -> Iterator[Any]:
        """
        Acquires a DB connection safely:
          - PostgreSQL: checks out an independent pooled connection with zero global lock
            contention so concurrent worker threads run true parallel queries.
          - SQLite WAL: acquires re-entrant thread lock around the shared WAL connection.
        """
        if self.backend == "postgres" and self._pool is not None:
            existing = getattr(self._local, "conn", None)
            if existing is not None:
                yield existing
                return
            with self._pool.connection() as conn:
                self._local.conn = conn
                try:
                    yield conn
                except Exception:
                    try:
                        conn.rollback()
                    except Exception:
                        pass
                    raise
                finally:
                    self._local.conn = None
        else:
            with self._lock:
                prev = getattr(self._local, "conn", None)
                self._local.conn = self._conn
                try:
                    yield self._conn
                except Exception:
                    try:
                        self._conn.rollback()
                    except Exception:
                        pass
                    raise
                finally:
                    self._local.conn = prev

    def _current_conn(self) -> Any:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            return conn
        return self._conn

    def _commit(self) -> None:
        self._current_conn().commit()

    def _q(self, sql: str) -> str:
        if self.backend == "postgres":
            return sql.replace("?", "%s")
        return sql

    def _exec(self, sql: str, params: Tuple[Any, ...] = ()) -> Any:
        cur = self._current_conn().cursor()
        cur.execute(self._q(sql), params)
        return cur

    def _fetchall(self, sql: str, params: Tuple[Any, ...] = ()) -> List[Dict[str, Any]]:
        cur = self._exec(sql, params)
        rows = cur.fetchall()
        return [dict(r) for r in rows]

    def _fetchone(self, sql: str, params: Tuple[Any, ...] = ()) -> Optional[Dict[str, Any]]:
        cur = self._exec(sql, params)
        row = cur.fetchone()
        return dict(row) if row else None

    def pool_stats(self) -> Dict[str, Any]:
        if self.backend == "postgres" and self._pool is not None:
            stats = {}
            if hasattr(self._pool, "get_stats"):
                try:
                    stats = dict(self._pool.get_stats())
                except Exception:
                    stats = {}
            return {
                "backend": "postgres",
                "pooled": True,
                "min_size": self.pg_pool_min,
                "max_size": self.pg_pool_max,
                "timeout_sec": self.pg_pool_timeout,
                "stats": stats,
            }
        return {
            "backend": "sqlite",
            "pooled": False,
            "wal_mode": True,
            "path": str(self.db_path),
        }

    def _init_schema(self) -> None:
        pk = "SERIAL PRIMARY KEY" if self.backend == "postgres" else "INTEGER PRIMARY KEY AUTOINCREMENT"
        statements = [
            f"""
            CREATE TABLE IF NOT EXISTS traffic_events (
                id {pk},
                service_name TEXT NOT NULL DEFAULT 'default',
                client_ip TEXT NOT NULL,
                session_id TEXT DEFAULT '',
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                normalized_path TEXT DEFAULT '',
                query_string TEXT DEFAULT '',
                status_code INTEGER NOT NULL,
                latency_ms DOUBLE PRECISION NOT NULL,
                decision TEXT NOT NULL,
                reason TEXT DEFAULT '',
                rule_id TEXT DEFAULT '',
                threat_score DOUBLE PRECISION DEFAULT 0.0,
                ml_score DOUBLE PRECISION DEFAULT 0.0,
                replica_id TEXT DEFAULT '',
                timestamp DOUBLE PRECISION NOT NULL
            )
            """,
            "CREATE INDEX IF NOT EXISTS idx_traffic_ts ON traffic_events(timestamp DESC)",
            "CREATE INDEX IF NOT EXISTS idx_traffic_svc_ts ON traffic_events(service_name, timestamp DESC)",
            "CREATE INDEX IF NOT EXISTS idx_traffic_decision ON traffic_events(service_name, decision)",
            """
            CREATE TABLE IF NOT EXISTS security_rules (
                id TEXT PRIMARY KEY,
                service_name TEXT NOT NULL DEFAULT '*',
                rule_num INTEGER,
                name TEXT NOT NULL,
                pattern TEXT NOT NULL,
                literal_hint TEXT DEFAULT '',
                rule_type TEXT NOT NULL,
                action TEXT NOT NULL DEFAULT 'honeypot',
                severity TEXT NOT NULL DEFAULT 'high',
                source TEXT NOT NULL DEFAULT 'builtin',
                status TEXT NOT NULL DEFAULT 'active',
                hit_count INTEGER NOT NULL DEFAULT 0,
                shadow_hits INTEGER NOT NULL DEFAULT 0,
                shadow_until DOUBLE PRECISION DEFAULT 0,
                active INTEGER NOT NULL DEFAULT 1,
                sample_payload TEXT DEFAULT '',
                created_at DOUBLE PRECISION NOT NULL
            )
            """,
            f"""
            CREATE TABLE IF NOT EXISTS honeypot_logs (
                id {pk},
                service_name TEXT NOT NULL DEFAULT 'default',
                client_ip TEXT NOT NULL,
                session_id TEXT DEFAULT '',
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                query_string TEXT DEFAULT '',
                headers_json TEXT DEFAULT '{{}}',
                body TEXT DEFAULT '',
                trap_reason TEXT DEFAULT '',
                fake_response_summary TEXT DEFAULT '',
                canary_token_issued TEXT DEFAULT '',
                canary_exfiltration_detected INTEGER DEFAULT 0,
                extracted_rule_id TEXT DEFAULT '',
                timestamp DOUBLE PRECISION NOT NULL
            )
            """,
            "CREATE INDEX IF NOT EXISTS idx_hp_svc_ts ON honeypot_logs(service_name, timestamp DESC)",
            f"""
            CREATE TABLE IF NOT EXISTS autonomous_actions (
                id {pk},
                service_name TEXT NOT NULL DEFAULT 'default',
                pillar TEXT NOT NULL,
                action_type TEXT NOT NULL,
                summary TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'info',
                details_json TEXT DEFAULT '{{}}',
                timestamp DOUBLE PRECISION NOT NULL
            )
            """,
            "CREATE INDEX IF NOT EXISTS idx_actions_svc_ts ON autonomous_actions(service_name, timestamp DESC)",
            f"""
            CREATE TABLE IF NOT EXISTS mttr_incidents (
                id {pk},
                service_name TEXT NOT NULL DEFAULT 'default',
                replica_id TEXT NOT NULL,
                failure_reason TEXT NOT NULL,
                crash_logs TEXT DEFAULT '',
                detected_at DOUBLE PRECISION NOT NULL,
                healed_at DOUBLE PRECISION DEFAULT 0,
                mttr_seconds DOUBLE PRECISION DEFAULT 0,
                new_replica_id TEXT DEFAULT '',
                status TEXT NOT NULL DEFAULT 'healing'
            )
            """,
            "CREATE INDEX IF NOT EXISTS idx_mttr_svc_ts ON mttr_incidents(service_name, detected_at DESC)",
            f"""
            CREATE TABLE IF NOT EXISTS scaling_events (
                id {pk},
                service_name TEXT NOT NULL DEFAULT 'default',
                direction TEXT NOT NULL,
                from_replicas INTEGER NOT NULL,
                to_replicas INTEGER NOT NULL,
                trigger_metric TEXT NOT NULL,
                trigger_value DOUBLE PRECISION NOT NULL,
                emergency_cache_enabled INTEGER NOT NULL DEFAULT 0,
                timestamp DOUBLE PRECISION NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS trapped_clients (
                service_name TEXT NOT NULL DEFAULT 'default',
                client_ip TEXT NOT NULL,
                reason TEXT NOT NULL,
                threat_score DOUBLE PRECISION NOT NULL DEFAULT 0.9,
                attack_type TEXT DEFAULT '',
                trapped_at DOUBLE PRECISION NOT NULL,
                expires_at DOUBLE PRECISION NOT NULL,
                hits INTEGER NOT NULL DEFAULT 1,
                active INTEGER NOT NULL DEFAULT 1,
                PRIMARY KEY (service_name, client_ip)
            )
            """,
            f"""
            CREATE TABLE IF NOT EXISTS db_telemetry (
                id {pk},
                service_name TEXT NOT NULL DEFAULT 'default',
                replica_id TEXT DEFAULT '',
                db_type TEXT NOT NULL,
                operation TEXT NOT NULL,
                query_fingerprint TEXT DEFAULT '',
                duration_ms DOUBLE PRECISION NOT NULL,
                error TEXT DEFAULT '',
                pool_total INTEGER DEFAULT 0,
                pool_active INTEGER DEFAULT 0,
                pool_idle INTEGER DEFAULT 0,
                pool_waiting INTEGER DEFAULT 0,
                timestamp DOUBLE PRECISION NOT NULL
            )
            """,
            "CREATE INDEX IF NOT EXISTS idx_db_svc_ts ON db_telemetry(service_name, timestamp DESC)",
            """
            CREATE TABLE IF NOT EXISTS service_configs (
                service_name TEXT PRIMARY KEY,
                config_json TEXT NOT NULL,
                updated_at DOUBLE PRECISION NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS honeypot_specs (
                service_name TEXT PRIMARY KEY,
                spec_json TEXT NOT NULL,
                updated_at DOUBLE PRECISION NOT NULL
            )
            """,
            f"""
            CREATE TABLE IF NOT EXISTS schema_violations (
                id {pk},
                service_name TEXT NOT NULL DEFAULT 'default',
                client_ip TEXT DEFAULT '',
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                route_template TEXT DEFAULT '',
                violation_type TEXT NOT NULL,
                field_name TEXT DEFAULT '',
                message TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'medium',
                mode TEXT NOT NULL DEFAULT 'monitor',
                timestamp DOUBLE PRECISION NOT NULL
            )
            """,
            "CREATE INDEX IF NOT EXISTS idx_schema_viol_svc_ts ON schema_violations(service_name, timestamp DESC)",
            f"""
            CREATE TABLE IF NOT EXISTS bola_alerts (
                id {pk},
                service_name TEXT NOT NULL DEFAULT 'default',
                actor_hash TEXT NOT NULL,
                client_ip TEXT DEFAULT '',
                route_template TEXT NOT NULL,
                distinct_ids INTEGER NOT NULL DEFAULT 0,
                sequential_steps INTEGER NOT NULL DEFAULT 0,
                auth_probe_ratio DOUBLE PRECISION DEFAULT 0.0,
                action TEXT NOT NULL DEFAULT 'rate_limit',
                score DOUBLE PRECISION DEFAULT 0.0,
                reason TEXT NOT NULL,
                timestamp DOUBLE PRECISION NOT NULL
            )
            """,
            "CREATE INDEX IF NOT EXISTS idx_bola_svc_ts ON bola_alerts(service_name, timestamp DESC)",
            f"""
            CREATE TABLE IF NOT EXISTS runtime_alerts (
                id {pk},
                service_name TEXT NOT NULL DEFAULT 'default',
                source TEXT NOT NULL,
                rule_name TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'high',
                container_id TEXT DEFAULT '',
                pod_name TEXT DEFAULT '',
                process_name TEXT DEFAULT '',
                summary TEXT NOT NULL,
                remediation_action TEXT DEFAULT 'audit',
                details_json TEXT DEFAULT '{{}}',
                timestamp DOUBLE PRECISION NOT NULL
            )
            """,
            "CREATE INDEX IF NOT EXISTS idx_runtime_svc_ts ON runtime_alerts(service_name, timestamp DESC)",
            f"""
            CREATE TABLE IF NOT EXISTS rasp_events (
                id {pk},
                service_name TEXT NOT NULL DEFAULT 'default',
                replica_id TEXT DEFAULT '',
                sdk TEXT DEFAULT 'node',
                sink_type TEXT NOT NULL,
                mode TEXT NOT NULL DEFAULT 'monitor',
                blocked INTEGER NOT NULL DEFAULT 0,
                anomaly_type TEXT DEFAULT '',
                fingerprint TEXT DEFAULT '',
                reason TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'high',
                timestamp DOUBLE PRECISION NOT NULL
            )
            """,
            "CREATE INDEX IF NOT EXISTS idx_rasp_svc_ts ON rasp_events(service_name, timestamp DESC)",
            f"""
            CREATE TABLE IF NOT EXISTS incident_postmortems (
                id {pk},
                incident_id INTEGER NOT NULL,
                service_name TEXT NOT NULL DEFAULT 'default',
                provider TEXT NOT NULL DEFAULT 'none',
                summary TEXT NOT NULL,
                root_cause TEXT DEFAULT '',
                severity_assessment TEXT DEFAULT '',
                remediation_json TEXT DEFAULT '[]',
                created_at DOUBLE PRECISION NOT NULL
            )
            """,
            "CREATE INDEX IF NOT EXISTS idx_pm_inc ON incident_postmortems(incident_id, created_at DESC)",
            f"""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id {pk},
                timestamp DOUBLE PRECISION NOT NULL,
                actor TEXT NOT NULL,
                role TEXT NOT NULL,
                action TEXT NOT NULL,
                resource TEXT NOT NULL,
                service_name TEXT NOT NULL DEFAULT '*',
                details_json TEXT DEFAULT '{{}}',
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            )
            """,
            "CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(id DESC)",
            "CREATE INDEX IF NOT EXISTS idx_audit_svc ON audit_logs(service_name, id DESC)",
        ]
        with self._session():
            if self.backend == "sqlite":
                self._current_conn().execute("PRAGMA journal_mode = WAL;")
                self._current_conn().execute("PRAGMA synchronous = NORMAL;")
                self._current_conn().execute("PRAGMA temp_store = MEMORY;")
                self._current_conn().execute("PRAGMA cache_size = -16000;")
                self._current_conn().execute("PRAGMA mmap_size = 67108864;")
                self._current_conn().execute("PRAGMA busy_timeout = 5000;")
            for stmt in statements:
                self._exec(stmt)
            self._commit()

    def close(self) -> None:
        with self._lock:
            if self._pool is not None:
                try:
                    self._pool.close()
                except Exception:
                    pass
                self._pool = None
            if self._conn:
                self._conn.close()
                self._conn = None

    # ---- Retention & Storage Maintenance ----
    def prune_old_records(self, retention_days: int = 30, max_traffic_rows: int = 500_000) -> Dict[str, int]:
        cutoff = time.time() - max(1, retention_days) * 86400.0
        pruned: Dict[str, int] = {}
        with self._session():
            for tbl, col in (
                ("traffic_events", "timestamp"),
                ("honeypot_logs", "timestamp"),
                ("autonomous_actions", "timestamp"),
                ("db_telemetry", "timestamp"),
                ("schema_violations", "timestamp"),
                ("bola_alerts", "timestamp"),
                ("runtime_alerts", "timestamp"),
                ("rasp_events", "timestamp"),
            ):
                cur = self._exec(f"DELETE FROM {tbl} WHERE {col} < ?", (cutoff,))
                pruned[tbl] = max(0, cur.rowcount or 0)

            # Enforce hard row cap on traffic_events
            cnt_row = self._fetchone("SELECT COUNT(*) AS cnt FROM traffic_events")
            total_rows = int(cnt_row["cnt"]) if cnt_row else 0
            if total_rows > max_traffic_rows:
                overflow = total_rows - max_traffic_rows
                self._exec(
                    "DELETE FROM traffic_events WHERE id IN (SELECT id FROM traffic_events ORDER BY id ASC LIMIT ?)",
                    (overflow,),
                )
                pruned["traffic_overflow"] = overflow

            # Expire stale trapped clients
            self._exec("UPDATE trapped_clients SET active = 0 WHERE active = 1 AND expires_at <= ?", (time.time(),))
            self._commit()

            if self.backend == "sqlite":
                try:
                    self._current_conn().execute("PRAGMA wal_checkpoint(TRUNCATE);")
                except Exception:
                    pass
        return pruned

    # ---- Service Configs & OpenAPI Honeypot Specs ----
    def upsert_service_config(self, service_name: str, config_dict: Dict[str, Any]) -> None:
        now = time.time()
        with self._session():
            self._exec(
                """
                INSERT INTO service_configs (service_name, config_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(service_name) DO UPDATE SET
                    config_json = excluded.config_json,
                    updated_at = excluded.updated_at
                """,
                (service_name, json.dumps(config_dict), now),
            )
            self._commit()

    def list_service_configs(self) -> Dict[str, Dict[str, Any]]:
        with self._session():
            rows = self._fetchall("SELECT service_name, config_json FROM service_configs")
            out: Dict[str, Dict[str, Any]] = {}
            for r in rows:
                try:
                    out[r["service_name"]] = json.loads(r["config_json"])
                except Exception:
                    pass
            return out

    def upsert_honeypot_spec(self, service_name: str, spec: Dict[str, Any]) -> None:
        now = time.time()
        with self._session():
            self._exec(
                """
                INSERT INTO honeypot_specs (service_name, spec_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(service_name) DO UPDATE SET
                    spec_json = excluded.spec_json,
                    updated_at = excluded.updated_at
                """,
                (service_name, json.dumps(spec), now),
            )
            self._commit()

    def get_honeypot_spec(self, service_name: str) -> Optional[Dict[str, Any]]:
        with self._session():
            row = self._fetchone("SELECT spec_json FROM honeypot_specs WHERE service_name = ?", (service_name,))
            if not row:
                return None
            return json.loads(row["spec_json"])

    def list_honeypot_specs(self) -> Dict[str, Dict[str, Any]]:
        with self._session():
            rows = self._fetchall("SELECT service_name, spec_json, updated_at FROM honeypot_specs")
            out: Dict[str, Dict[str, Any]] = {}
            for r in rows:
                try:
                    out[r["service_name"]] = {
                        "spec": json.loads(r["spec_json"]),
                        "updated_at": r["updated_at"],
                    }
                except Exception:
                    pass
            return out

    # ---- Traffic Events ----
    def insert_traffic_events(self, events: List[Dict[str, Any]]) -> None:
        if not events:
            return
        sql = self._q(
            """
            INSERT INTO traffic_events (
                service_name, client_ip, session_id, method, path, normalized_path,
                query_string, status_code, latency_ms, decision, reason, rule_id,
                threat_score, ml_score, replica_id, timestamp
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """
        )
        rows = [
            (
                str(e.get("service_name") or "default"),
                str(e.get("client_ip") or "127.0.0.1"),
                str(e.get("session_id") or ""),
                str(e.get("method") or "GET"),
                str(e.get("path") or "/")[:512],
                str(e.get("normalized_path") or e.get("path") or "/")[:512],
                str(e.get("query_string") or "")[:512],
                int(e.get("status_code") or 200),
                float(e.get("latency_ms") or 0.0),
                str(e.get("decision") or "NORMAL"),
                str(e.get("reason") or "")[:256],
                str(e.get("rule_id") or ""),
                float(e.get("threat_score") or 0.0),
                float(e.get("ml_score") or 0.0),
                str(e.get("replica_id") or ""),
                float(e.get("timestamp") or time.time()),
            )
            for e in events
        ]
        with self._session():
            cur = self._current_conn().cursor()
            cur.executemany(sql, rows)
            self._commit()

    def get_recent_traffic(self, limit: int = 80, service_name: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._session():
            if service_name and service_name != "*":
                return self._fetchall(
                    "SELECT * FROM traffic_events WHERE service_name = ? ORDER BY id DESC LIMIT ?",
                    (service_name, limit),
                )
            return self._fetchall("SELECT * FROM traffic_events ORDER BY id DESC LIMIT ?", (limit,))

    def get_traffic_decision_counts(self, service_name: Optional[str] = None) -> Dict[str, int]:
        with self._session():
            if service_name and service_name != "*":
                rows = self._fetchall(
                    "SELECT decision, COUNT(*) AS cnt FROM traffic_events WHERE service_name = ? GROUP BY decision",
                    (service_name,),
                )
            else:
                rows = self._fetchall("SELECT decision, COUNT(*) AS cnt FROM traffic_events GROUP BY decision")
            return {r["decision"]: int(r["cnt"]) for r in rows}

    # ---- Security Rules & Governance ----
    def get_next_auto_rule_num(self) -> int:
        with self._session():
            row = self._fetchone(
                "SELECT COALESCE(MAX(rule_num), 0) AS mx FROM security_rules WHERE source = 'adaptive_immunity'"
            )
            return int(row["mx"]) + 1 if row else 1

    def upsert_rule(self, rule: Dict[str, Any]) -> Dict[str, Any]:
        now = float(rule.get("created_at") or time.time())
        status = str(rule.get("status") or "active")
        active_int = 1 if (rule.get("active", True) and status in ("active", "shadow")) else 0
        with self._session():
            self._exec(
                """
                INSERT INTO security_rules (
                    id, service_name, rule_num, name, pattern, literal_hint, rule_type,
                    action, severity, source, status, hit_count, shadow_hits, shadow_until,
                    active, sample_payload, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name=excluded.name,
                    pattern=excluded.pattern,
                    literal_hint=excluded.literal_hint,
                    action=excluded.action,
                    severity=excluded.severity,
                    status=excluded.status,
                    shadow_until=excluded.shadow_until,
                    active=excluded.active
                """,
                (
                    str(rule["id"]),
                    str(rule.get("service_name") or "*"),
                    rule.get("rule_num"),
                    str(rule["name"]),
                    str(rule["pattern"]),
                    str(rule.get("literal_hint") or ""),
                    str(rule.get("rule_type") or "custom"),
                    str(rule.get("action") or "block"),
                    str(rule.get("severity") or "high"),
                    str(rule.get("source") or "builtin"),
                    status,
                    int(rule.get("hit_count", 0)),
                    int(rule.get("shadow_hits", 0)),
                    float(rule.get("shadow_until", 0.0)),
                    active_int,
                    str(rule.get("sample_payload") or "")[:512],
                    now,
                ),
            )
            self._commit()
            return self.get_rule(str(rule["id"])) or rule

    def get_rule(self, rule_id: str) -> Optional[Dict[str, Any]]:
        with self._session():
            row = self._fetchone("SELECT * FROM security_rules WHERE id = ?", (rule_id,))
            if not row:
                return None
            row["active"] = bool(row["active"])
            return row

    def list_rules(
        self,
        active_only: bool = False,
        service_name: Optional[str] = None,
        status_filter: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if active_only:
            clauses.append("active = 1")
        if service_name and service_name != "*":
            clauses.append("(service_name = ? OR service_name = '*')")
            params.append(service_name)
        if status_filter:
            clauses.append("status = ?")
            params.append(status_filter)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._session():
            rows = self._fetchall(f"SELECT * FROM security_rules{where} ORDER BY created_at DESC", tuple(params))
            for r in rows:
                r["active"] = bool(r["active"])
            return rows

    def update_rule_status(self, rule_id: str, new_status: str) -> Optional[Dict[str, Any]]:
        active_int = 1 if new_status in ("active", "shadow") else 0
        with self._session():
            self._exec(
                "UPDATE security_rules SET status = ?, active = ? WHERE id = ?",
                (new_status, active_int, rule_id),
            )
            self._commit()
            return self.get_rule(rule_id)

    def increment_rule_hit(self, rule_id: str, shadow: bool = False) -> None:
        if not rule_id:
            return
        col = "shadow_hits" if shadow else "hit_count"
        with self._session():
            self._exec(f"UPDATE security_rules SET {col} = {col} + 1 WHERE id = ?", (rule_id,))
            self._commit()

    def delete_rule(self, rule_id: str) -> bool:
        with self._session():
            cur = self._exec("DELETE FROM security_rules WHERE id = ?", (rule_id,))
            self._commit()
            return (cur.rowcount or 0) > 0

    # ---- Trapped Clients ----
    def upsert_trapped_client(
        self,
        service_name: str,
        client_ip: str,
        reason: str,
        threat_score: float,
        attack_type: str = "",
        ttl_sec: int = 900,
    ) -> Dict[str, Any]:
        now = time.time()
        expires = now + ttl_sec
        with self._session():
            self._exec(
                """
                INSERT INTO trapped_clients (
                    service_name, client_ip, reason, threat_score, attack_type, trapped_at, expires_at, hits, active
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1)
                ON CONFLICT(service_name, client_ip) DO UPDATE SET
                    reason=excluded.reason,
                    threat_score=CASE WHEN excluded.threat_score > trapped_clients.threat_score THEN excluded.threat_score ELSE trapped_clients.threat_score END,
                    attack_type=CASE WHEN excluded.attack_type != '' THEN excluded.attack_type ELSE trapped_clients.attack_type END,
                    expires_at=excluded.expires_at,
                    hits=trapped_clients.hits + 1,
                    active=1
                """,
                (service_name, client_ip, reason, float(threat_score), attack_type, now, expires),
            )
            self._commit()
            row = self._fetchone(
                "SELECT * FROM trapped_clients WHERE service_name = ? AND client_ip = ?",
                (service_name, client_ip),
            )
            if row:
                row["active"] = bool(row["active"])
            return row or {}

    def list_trapped_clients(self, active_only: bool = True, service_name: Optional[str] = None) -> List[Dict[str, Any]]:
        now = time.time()
        clauses: List[str] = []
        params: List[Any] = []
        if active_only:
            clauses.append("active = 1 AND expires_at > ?")
            params.append(now)
        if service_name and service_name != "*":
            clauses.append("service_name = ?")
            params.append(service_name)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._session():
            rows = self._fetchall(f"SELECT * FROM trapped_clients{where} ORDER BY trapped_at DESC LIMIT 200", tuple(params))
            for r in rows:
                r["active"] = bool(r["active"])
            return rows

    def release_trapped_client(self, client_ip: str, service_name: Optional[str] = None) -> None:
        with self._session():
            if service_name and service_name != "*":
                self._exec(
                    "UPDATE trapped_clients SET active = 0 WHERE service_name = ? AND client_ip = ?",
                    (service_name, client_ip),
                )
            else:
                self._exec("UPDATE trapped_clients SET active = 0 WHERE client_ip = ?", (client_ip,))
            self._commit()

    # ---- Honeypot Logs ----
    def insert_honeypot_log(self, log: Dict[str, Any]) -> Dict[str, Any]:
        now = float(log.get("timestamp") or time.time())
        with self._session():
            sql = """
                INSERT INTO honeypot_logs (
                    service_name, client_ip, session_id, method, path, query_string,
                    headers_json, body, trap_reason, fake_response_summary,
                    canary_token_issued, canary_exfiltration_detected, extracted_rule_id, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """
            params = (
                str(log.get("service_name") or "default"),
                str(log.get("client_ip") or "unknown"),
                str(log.get("session_id") or ""),
                str(log.get("method") or "GET"),
                str(log.get("path") or "/")[:512],
                str(log.get("query_string") or "")[:1024],
                json.dumps(log.get("headers") or {}),
                str(log.get("body") or "")[:2048],
                str(log.get("trap_reason") or ""),
                str(log.get("fake_response_summary") or ""),
                str(log.get("canary_token_issued") or ""),
                1 if log.get("canary_exfiltration_detected") else 0,
                str(log.get("extracted_rule_id") or ""),
                now,
            )
            if self.backend == "postgres":
                row = self._fetchone(sql + " RETURNING *", params)
                self._commit()
                if row:
                    row["canary_exfiltration_detected"] = bool(row["canary_exfiltration_detected"])
                return row or {}
            cur = self._exec(sql, params)
            self._commit()
            row = self._fetchone("SELECT * FROM honeypot_logs WHERE id = ?", (cur.lastrowid,))
            if row:
                row["canary_exfiltration_detected"] = bool(row["canary_exfiltration_detected"])
            return row or {}

    def update_honeypot_log_rule(self, log_id: int, rule_id: str) -> None:
        with self._session():
            self._exec("UPDATE honeypot_logs SET extracted_rule_id = ? WHERE id = ?", (rule_id, log_id))
            self._commit()

    def list_honeypot_logs(self, limit: int = 80, service_name: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._session():
            if service_name and service_name != "*":
                rows = self._fetchall(
                    "SELECT * FROM honeypot_logs WHERE service_name = ? ORDER BY id DESC LIMIT ?",
                    (service_name, limit),
                )
            else:
                rows = self._fetchall("SELECT * FROM honeypot_logs ORDER BY id DESC LIMIT ?", (limit,))
            for r in rows:
                r["canary_exfiltration_detected"] = bool(r["canary_exfiltration_detected"])
            return rows

    # ---- Autonomous Actions ----
    def record_action(
        self,
        service_name: str,
        pillar: str,
        action_type: str,
        summary: str,
        severity: str = "info",
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        now = time.time()
        with self._session():
            sql = """
                INSERT INTO autonomous_actions (service_name, pillar, action_type, summary, severity, details_json, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """
            params = (service_name, pillar, action_type, summary, severity, json.dumps(details or {}), now)
            if self.backend == "postgres":
                row = self._fetchone(sql + " RETURNING id", params)
                act_id = row["id"] if row else 0
            else:
                cur = self._exec(sql, params)
                act_id = cur.lastrowid
            self._commit()
            return {
                "id": act_id,
                "service_name": service_name,
                "pillar": pillar,
                "action_type": action_type,
                "summary": summary,
                "severity": severity,
                "details": details or {},
                "timestamp": now,
            }

    def list_actions(self, limit: int = 60, service_name: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._session():
            if service_name and service_name != "*":
                rows = self._fetchall(
                    "SELECT * FROM autonomous_actions WHERE service_name = ? ORDER BY id DESC LIMIT ?",
                    (service_name, limit),
                )
            else:
                rows = self._fetchall("SELECT * FROM autonomous_actions ORDER BY id DESC LIMIT ?", (limit,))
            for r in rows:
                try:
                    r["details"] = json.loads(r.pop("details_json") or "{}")
                except Exception:
                    r["details"] = {}
            return rows

    # ---- MTTR Incidents ----
    def create_incident(
        self,
        service_name: str,
        replica_id: str,
        failure_reason: str,
        crash_logs: str = "",
        detected_at: Optional[float] = None,
    ) -> Dict[str, Any]:
        ts = float(detected_at or time.time())
        with self._session():
            sql = """
                INSERT INTO mttr_incidents (service_name, replica_id, failure_reason, crash_logs, detected_at, status)
                VALUES (?, ?, ?, ?, ?, 'healing')
            """
            params = (service_name, replica_id, failure_reason, crash_logs[:8000], ts)
            if self.backend == "postgres":
                row = self._fetchone(sql + " RETURNING *", params)
                self._commit()
                return row or {}
            cur = self._exec(sql, params)
            self._commit()
            return self._fetchone("SELECT * FROM mttr_incidents WHERE id = ?", (cur.lastrowid,)) or {}

    def resolve_incident(
        self,
        incident_id: int,
        new_replica_id: str,
        healed_at: Optional[float] = None,
        crash_logs: Optional[str] = None,
    ) -> Dict[str, Any]:
        ts = float(healed_at or time.time())
        with self._session():
            row = self._fetchone("SELECT * FROM mttr_incidents WHERE id = ?", (incident_id,))
            detected_at = float(row["detected_at"]) if row else ts
            mttr = round(max(0.05, ts - detected_at), 3)
            if crash_logs is not None:
                self._exec(
                    "UPDATE mttr_incidents SET healed_at = ?, mttr_seconds = ?, new_replica_id = ?, crash_logs = ?, status = 'healed' WHERE id = ?",
                    (ts, mttr, new_replica_id, crash_logs[:8000], incident_id),
                )
            else:
                self._exec(
                    "UPDATE mttr_incidents SET healed_at = ?, mttr_seconds = ?, new_replica_id = ?, status = 'healed' WHERE id = ?",
                    (ts, mttr, new_replica_id, incident_id),
                )
            self._commit()
            return self._fetchone("SELECT * FROM mttr_incidents WHERE id = ?", (incident_id,)) or {}

    def list_incidents(self, limit: int = 50, service_name: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._session():
            if service_name and service_name != "*":
                return self._fetchall(
                    "SELECT * FROM mttr_incidents WHERE service_name = ? ORDER BY id DESC LIMIT ?",
                    (service_name, limit),
                )
            return self._fetchall("SELECT * FROM mttr_incidents ORDER BY id DESC LIMIT ?", (limit,))

    def get_average_mttr(self, service_name: Optional[str] = None) -> float:
        with self._session():
            if service_name and service_name != "*":
                row = self._fetchone(
                    "SELECT AVG(mttr_seconds) AS avg_mttr FROM mttr_incidents WHERE service_name = ? AND status = 'healed' AND mttr_seconds > 0",
                    (service_name,),
                )
            else:
                row = self._fetchone(
                    "SELECT AVG(mttr_seconds) AS avg_mttr FROM mttr_incidents WHERE status = 'healed' AND mttr_seconds > 0"
                )
            val = row["avg_mttr"] if row else None
            return round(float(val), 3) if val is not None else 0.0

    # ---- Scaling Events ----
    def record_scaling_event(
        self,
        service_name: str,
        direction: str,
        from_replicas: int,
        to_replicas: int,
        trigger_metric: str,
        trigger_value: float,
        emergency_cache_enabled: bool,
    ) -> Dict[str, Any]:
        now = time.time()
        with self._session():
            sql = """
                INSERT INTO scaling_events (
                    service_name, direction, from_replicas, to_replicas,
                    trigger_metric, trigger_value, emergency_cache_enabled, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """
            params = (
                service_name,
                direction,
                int(from_replicas),
                int(to_replicas),
                trigger_metric,
                round(float(trigger_value), 2),
                1 if emergency_cache_enabled else 0,
                now,
            )
            if self.backend == "postgres":
                row = self._fetchone(sql + " RETURNING *", params)
                self._commit()
                if row:
                    row["emergency_cache_enabled"] = bool(row["emergency_cache_enabled"])
                return row or {}
            cur = self._exec(sql, params)
            self._commit()
            row = self._fetchone("SELECT * FROM scaling_events WHERE id = ?", (cur.lastrowid,))
            if row:
                row["emergency_cache_enabled"] = bool(row["emergency_cache_enabled"])
            return row or {}

    def list_scaling_events(self, limit: int = 50, service_name: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._session():
            if service_name and service_name != "*":
                rows = self._fetchall(
                    "SELECT * FROM scaling_events WHERE service_name = ? ORDER BY id DESC LIMIT ?",
                    (service_name, limit),
                )
            else:
                rows = self._fetchall("SELECT * FROM scaling_events ORDER BY id DESC LIMIT ?", (limit,))
            for r in rows:
                r["emergency_cache_enabled"] = bool(r["emergency_cache_enabled"])
            return rows

    # ---- DB Telemetry (Pillar 4 Real Database Health) ----
    def insert_db_telemetry(self, service_name: str, replica_id: str, queries: List[Dict[str, Any]]) -> None:
        if not queries:
            return
        sql = self._q(
            """
            INSERT INTO db_telemetry (
                service_name, replica_id, db_type, operation, query_fingerprint,
                duration_ms, error, pool_total, pool_active, pool_idle, pool_waiting, timestamp
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """
        )
        rows = [
            (
                service_name,
                replica_id,
                str(q.get("db_type") or "postgres"),
                str(q.get("operation") or "QUERY")[:32],
                str(q.get("query_fingerprint") or "")[:256],
                float(q.get("duration_ms") or 0.0),
                str(q.get("error") or "")[:256],
                int(q.get("pool_total") or 0),
                int(q.get("pool_active") or 0),
                int(q.get("pool_idle") or 0),
                int(q.get("pool_waiting") or 0),
                float(q.get("timestamp") or time.time()),
            )
            for q in queries
        ]
        with self._session():
            cur = self._current_conn().cursor()
            cur.executemany(sql, rows)
            self._commit()

    def list_db_telemetry(self, limit: int = 60, service_name: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._session():
            if service_name and service_name != "*":
                return self._fetchall(
                    "SELECT * FROM db_telemetry WHERE service_name = ? ORDER BY id DESC LIMIT ?",
                    (service_name, limit),
                )
            return self._fetchall("SELECT * FROM db_telemetry ORDER BY id DESC LIMIT ?", (limit,))

    def get_incident(self, incident_id: int) -> Optional[Dict[str, Any]]:
        with self._session():
            return self._fetchone("SELECT * FROM mttr_incidents WHERE id = ?", (int(incident_id),))

    # ---- v5.0 Positive-Security Schema Violations ----
    def record_schema_violation(
        self,
        *,
        service_name: str,
        client_ip: str,
        method: str,
        path: str,
        route_template: str,
        violation_type: str,
        field_name: str,
        message: str,
        severity: str,
        mode: str,
    ) -> Dict[str, Any]:
        ts = time.time()
        sql = """
            INSERT INTO schema_violations (
                service_name, client_ip, method, path, route_template,
                violation_type, field_name, message, severity, mode, timestamp
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        params = (
            service_name,
            client_ip[:64],
            method[:16],
            path[:256],
            route_template[:256],
            violation_type[:64],
            field_name[:128],
            message[:500],
            severity[:16],
            mode[:16],
            ts,
        )
        with self._session():
            if self.backend == "postgres":
                row = self._fetchone(sql + " RETURNING *", params)
                self._commit()
                return row or {}
            cur = self._exec(sql, params)
            self._commit()
            return self._fetchone("SELECT * FROM schema_violations WHERE id = ?", (cur.lastrowid,)) or {}

    def list_schema_violations(self, limit: int = 60, service_name: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._session():
            if service_name and service_name != "*":
                return self._fetchall(
                    "SELECT * FROM schema_violations WHERE service_name = ? ORDER BY id DESC LIMIT ?",
                    (service_name, limit),
                )
            return self._fetchall("SELECT * FROM schema_violations ORDER BY id DESC LIMIT ?", (limit,))

    # ---- v5.0 BOLA / IDOR Alerts ----
    def record_bola_alert(
        self,
        *,
        service_name: str,
        actor_hash: str,
        client_ip: str,
        route_template: str,
        distinct_ids: int,
        sequential_steps: int,
        auth_probe_ratio: float,
        action: str,
        score: float,
        reason: str,
    ) -> Dict[str, Any]:
        ts = time.time()
        sql = """
            INSERT INTO bola_alerts (
                service_name, actor_hash, client_ip, route_template, distinct_ids,
                sequential_steps, auth_probe_ratio, action, score, reason, timestamp
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        params = (
            service_name,
            actor_hash[:64],
            client_ip[:64],
            route_template[:256],
            int(distinct_ids),
            int(sequential_steps),
            round(float(auth_probe_ratio), 4),
            action[:24],
            round(float(score), 4),
            reason[:500],
            ts,
        )
        with self._session():
            if self.backend == "postgres":
                row = self._fetchone(sql + " RETURNING *", params)
                self._commit()
                return row or {}
            cur = self._exec(sql, params)
            self._commit()
            return self._fetchone("SELECT * FROM bola_alerts WHERE id = ?", (cur.lastrowid,)) or {}

    def list_bola_alerts(self, limit: int = 60, service_name: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._session():
            if service_name and service_name != "*":
                return self._fetchall(
                    "SELECT * FROM bola_alerts WHERE service_name = ? ORDER BY id DESC LIMIT ?",
                    (service_name, limit),
                )
            return self._fetchall("SELECT * FROM bola_alerts ORDER BY id DESC LIMIT ?", (limit,))

    # ---- v5.0 eBPF Runtime Security Alerts (Falco / Cilium Tetragon) ----
    def record_runtime_alert(
        self,
        *,
        service_name: str,
        source: str,
        rule_name: str,
        severity: str,
        container_id: str,
        pod_name: str,
        process_name: str,
        summary: str,
        remediation_action: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        ts = time.time()
        sql = """
            INSERT INTO runtime_alerts (
                service_name, source, rule_name, severity, container_id, pod_name,
                process_name, summary, remediation_action, details_json, timestamp
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        params = (
            service_name,
            source[:32],
            rule_name[:128],
            severity[:24],
            container_id[:128],
            pod_name[:128],
            process_name[:128],
            summary[:500],
            remediation_action[:48],
            json.dumps(details or {}),
            ts,
        )
        with self._session():
            if self.backend == "postgres":
                row = self._fetchone(sql + " RETURNING *", params)
                self._commit()
            else:
                cur = self._exec(sql, params)
                self._commit()
                row = self._fetchone("SELECT * FROM runtime_alerts WHERE id = ?", (cur.lastrowid,))
            if row:
                try:
                    row["details"] = json.loads(row.pop("details_json") or "{}")
                except Exception:
                    row["details"] = {}
            return row or {}

    def list_runtime_alerts(self, limit: int = 60, service_name: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._session():
            if service_name and service_name != "*":
                rows = self._fetchall(
                    "SELECT * FROM runtime_alerts WHERE service_name = ? ORDER BY id DESC LIMIT ?",
                    (service_name, limit),
                )
            else:
                rows = self._fetchall("SELECT * FROM runtime_alerts ORDER BY id DESC LIMIT ?", (limit,))
            for r in rows:
                try:
                    r["details"] = json.loads(r.pop("details_json") or "{}")
                except Exception:
                    r["details"] = {}
            return rows

    # ---- v5.0 Code-Sink RASP Telemetry ----
    def insert_rasp_events(
        self, service_name: str, replica_id: str, sdk: str, events: List[Dict[str, Any]]
    ) -> None:
        if not events:
            return
        sql = self._q(
            """
            INSERT INTO rasp_events (
                service_name, replica_id, sdk, sink_type, mode, blocked,
                anomaly_type, fingerprint, reason, severity, timestamp
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """
        )
        rows = [
            (
                service_name,
                replica_id[:64],
                sdk[:24],
                str(e.get("sink_type") or "sql")[:32],
                str(e.get("mode") or "monitor")[:16],
                1 if e.get("blocked") else 0,
                str(e.get("anomaly_type") or "")[:64],
                str(e.get("fingerprint") or "")[:256],
                str(e.get("reason") or "")[:500],
                str(e.get("severity") or "high")[:16],
                float(e.get("timestamp") or time.time()),
            )
            for e in events
        ]
        with self._session():
            cur = self._current_conn().cursor()
            cur.executemany(sql, rows)
            self._commit()

    def list_rasp_events(self, limit: int = 60, service_name: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._session():
            if service_name and service_name != "*":
                rows = self._fetchall(
                    "SELECT * FROM rasp_events WHERE service_name = ? ORDER BY id DESC LIMIT ?",
                    (service_name, limit),
                )
            else:
                rows = self._fetchall("SELECT * FROM rasp_events ORDER BY id DESC LIMIT ?", (limit,))
            for r in rows:
                r["blocked"] = bool(r.get("blocked"))
            return rows

    # ---- v5.0 Incident Post-Mortems (Opt-In LLM Advisor) ----
    def save_postmortem(self, incident_id: int, service_name: str, pm: Dict[str, Any]) -> Dict[str, Any]:
        ts = time.time()
        sql = """
            INSERT INTO incident_postmortems (
                incident_id, service_name, provider, summary, root_cause,
                severity_assessment, remediation_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """
        params = (
            int(incident_id),
            service_name,
            str(pm.get("provider") or "none")[:32],
            str(pm.get("summary") or "")[:2000],
            str(pm.get("root_cause") or "")[:2000],
            str(pm.get("severity_assessment") or "")[:32],
            json.dumps(pm.get("remediation_steps") or []),
            ts,
        )
        with self._session():
            if self.backend == "postgres":
                row = self._fetchone(sql + " RETURNING *", params)
                self._commit()
            else:
                cur = self._exec(sql, params)
                self._commit()
                row = self._fetchone("SELECT * FROM incident_postmortems WHERE id = ?", (cur.lastrowid,))
            if row:
                try:
                    row["remediation_steps"] = json.loads(row.pop("remediation_json") or "[]")
                except Exception:
                    row["remediation_steps"] = []
            return row or {}

    def list_postmortems(self, limit: int = 30, service_name: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._session():
            if service_name and service_name != "*":
                rows = self._fetchall(
                    "SELECT * FROM incident_postmortems WHERE service_name = ? ORDER BY id DESC LIMIT ?",
                    (service_name, limit),
                )
            else:
                rows = self._fetchall("SELECT * FROM incident_postmortems ORDER BY id DESC LIMIT ?", (limit,))
            for r in rows:
                try:
                    r["remediation_steps"] = json.loads(r.pop("remediation_json") or "[]")
                except Exception:
                    r["remediation_steps"] = []
            return rows

    # ---- v7.0 Tamper-Evident Cryptographically Hash-Chained Audit Log ----
    @staticmethod
    def _compute_audit_hash(
        prev_hash: str,
        timestamp: float,
        actor: str,
        role: str,
        action: str,
        resource: str,
        service_name: str,
        details_json: str,
    ) -> str:
        ts_canon = f"{float(timestamp):.6f}"
        material = f"{prev_hash}|{ts_canon}|{actor}|{role}|{action}|{resource}|{service_name}|{details_json}"
        return hashlib.sha256(material.encode("utf-8")).hexdigest()

    def record_audit_log(
        self,
        *,
        actor: str,
        role: str,
        action: str,
        resource: str,
        service_name: str = "*",
        details: Optional[Dict[str, Any]] = None,
        timestamp: Optional[float] = None,
    ) -> Dict[str, Any]:
        ts = round(float(timestamp if timestamp is not None else time.time()), 6)
        actor_s = str(actor or "system")[:128]
        role_s = str(role or "admin")[:32]
        action_s = str(action or "MUTATION")[:64]
        resource_s = str(resource or "")[:256]
        svc_s = str(service_name or "*")[:64]
        details_str = json.dumps(details or {}, sort_keys=True, separators=(",", ":"))

        with self._session():
            last = self._fetchone("SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1")
            prev_hash = str(last["entry_hash"]) if last and last.get("entry_hash") else ("0" * 64)
            entry_hash = self._compute_audit_hash(
                prev_hash, ts, actor_s, role_s, action_s, resource_s, svc_s, details_str
            )
            sql = """
                INSERT INTO audit_logs (
                    timestamp, actor, role, action, resource, service_name, details_json, prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """
            params = (ts, actor_s, role_s, action_s, resource_s, svc_s, details_str, prev_hash, entry_hash)
            if self.backend == "postgres":
                row = self._fetchone(sql + " RETURNING *", params)
                self._commit()
            else:
                cur = self._exec(sql, params)
                self._commit()
                row = self._fetchone("SELECT * FROM audit_logs WHERE id = ?", (cur.lastrowid,))
            if row:
                try:
                    row["details"] = json.loads(row.pop("details_json") or "{}")
                except Exception:
                    row["details"] = {}
            return row or {}

    def list_audit_logs(
        self,
        limit: int = 100,
        service_name: Optional[str] = None,
        actor: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if service_name and service_name != "*":
            clauses.append("(service_name = ? OR service_name = '*')")
            params.append(service_name)
        if actor:
            clauses.append("actor = ?")
            params.append(actor)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(int(limit))
        with self._session():
            rows = self._fetchall(f"SELECT * FROM audit_logs{where} ORDER BY id DESC LIMIT ?", tuple(params))
            for r in rows:
                try:
                    r["details"] = json.loads(r.pop("details_json") or "{}")
                except Exception:
                    r["details"] = {}
            return rows

    def verify_audit_chain(self) -> Dict[str, Any]:
        """Walks the full audit_logs table in id ASC order verifying unbroken SHA-256 chain integrity."""
        with self._session():
            rows = self._fetchall("SELECT * FROM audit_logs ORDER BY id ASC")
        expected_prev = "0" * 64
        head_hash = expected_prev
        for row in rows:
            row_id = int(row["id"])
            if str(row.get("prev_hash") or "") != expected_prev:
                return {
                    "valid": False,
                    "checked_entries": len(rows),
                    "first_tampered_id": row_id,
                    "head_hash": head_hash,
                    "reason": f"Broken prev_hash link at audit entry #{row_id}",
                }
            recomputed = self._compute_audit_hash(
                expected_prev,
                float(row["timestamp"]),
                str(row["actor"]),
                str(row["role"]),
                str(row["action"]),
                str(row["resource"]),
                str(row["service_name"]),
                str(row.get("details_json") or "{}"),
            )
            if str(row.get("entry_hash") or "") != recomputed:
                return {
                    "valid": False,
                    "checked_entries": len(rows),
                    "first_tampered_id": row_id,
                    "head_hash": head_hash,
                    "reason": f"Entry hash mismatch (tampered row) at audit entry #{row_id}",
                }
            expected_prev = recomputed
            head_hash = recomputed
        return {
            "valid": True,
            "checked_entries": len(rows),
            "first_tampered_id": None,
            "head_hash": head_hash,
            "reason": "Cryptographic audit chain intact",
        }
