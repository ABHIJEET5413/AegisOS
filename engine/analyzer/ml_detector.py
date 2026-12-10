from __future__ import annotations

import json
import math
import re
import threading
import time
from collections import Counter, deque
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple
from urllib.parse import unquote_plus

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from monitor.collector import normalize_route

FEATURE_NAMES: List[str] = [
    "normalized_path_length",
    "path_depth",
    "query_length",
    "body_length",
    "num_query_params",
    "header_count",
    "content_length_log",
    "special_char_ratio",
    "shannon_entropy",
    "digit_ratio",
    "uppercase_ratio",
    "sql_structural_tokens",
    "xss_shell_tokens",
    "client_rpm",
    "client_error_ratio",
]

SQL_TOKEN_RE = re.compile(
    r"\b(?:union\s+select|select\b.{0,40}\bfrom|drop\s+table|information_schema|sqlite_master|pg_catalog|sleep\s*\(|benchmark\s*\(|waitfor\s+delay|'\s*or\s*'|'\s*or\s+\d+\s*=\s*\d+)\b",
    re.IGNORECASE,
)

XSS_SHELL_RE = re.compile(
    r"(?:<\s*script|</\s*script|\bonerror\s*=|\bonload\s*=|javascript:|(?:\.\./|\.\.\\){2,}|/etc/passwd|169\.254\.169\.254|\$\{\s*jndi:|\$\(\s*(?:whoami|id|cat|sh|bash))",
    re.IGNORECASE,
)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    ent = 0.0
    for c in counts.values():
        p = c / length
        ent -= p * math.log2(p)
    return ent


def extract_features(
    method: str,
    path: str,
    query_string: str,
    body_preview: str,
    client_rpm: float = 10.0,
    client_error_ratio: float = 0.0,
    header_count: int = 6,
    content_length: int = 0,
) -> np.ndarray:
    """
    Application-agnostic 15-feature numerical extractor operating on normalized
    HTTP metadata so any REST/GraphQL/web backend learns its own traffic profile.
    """
    norm_path = normalize_route(path or "/")
    query_decoded = unquote_plus(query_string or "")
    body_decoded = unquote_plus(body_preview or "")
    payload = f"{query_decoded} {body_decoded}".strip()

    norm_path_len = float(len(norm_path))
    path_depth = float(len([seg for seg in norm_path.split("/") if seg]))
    query_length = float(len(query_decoded))
    body_length = float(len(body_decoded))
    num_params = float(len([p for p in query_decoded.split("&") if p])) if query_decoded else 0.0
    eff_content_len = max(int(content_length or 0), len(body_preview or ""))

    if payload:
        special_cnt = sum(1 for ch in payload if not (ch.isalnum() or ch in " -_/.=&:@,{}\"[]"))
        special_ratio = special_cnt / len(payload)
        entropy = shannon_entropy(payload)
        digit_ratio = sum(1 for ch in payload if ch.isdigit()) / len(payload)
        upper_ratio = sum(1 for ch in payload if ch.isupper()) / len(payload)
    else:
        special_ratio = 0.0
        entropy = 0.0
        digit_ratio = 0.0
        upper_ratio = 0.0

    full_text = f"{path or '/'} {payload}"
    sql_tokens = float(len(SQL_TOKEN_RE.findall(full_text)))
    xss_shell_tokens = float(len(XSS_SHELL_RE.findall(full_text)))

    return np.array(
        [
            norm_path_len,
            path_depth,
            query_length,
            body_length,
            num_params,
            float(header_count or 0),
            math.log1p(max(0, eff_content_len)),
            special_ratio,
            entropy,
            digit_ratio,
            upper_ratio,
            sql_tokens,
            xss_shell_tokens,
            float(client_rpm),
            float(client_error_ratio),
        ],
        dtype=np.float64,
    )


def _safe_slug(name: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", name.strip() or "default")[:64]


class ServiceAnomalyModel:
    """
    Per-service IsolationForest + StandardScaler lifecycle:
      1. Starts in `learning` mode collecting real normal request feature vectors.
      2. Automatically trains and percentile-calibrates once `min_baseline_samples` is reached.
      3. Performs vectorized batch scoring (`score_batch`) via single `decision_function(X_batch)`.
    """

    def __init__(
        self,
        service_name: str,
        service_dir: Path,
        anomaly_threshold: float = 0.65,
        min_baseline_samples: int = 200,
        target_mode: str = "active",
    ) -> None:
        self.service_name = service_name
        self.service_dir = service_dir
        self.service_dir.mkdir(parents=True, exist_ok=True)
        self.model_path = self.service_dir / "isolation_forest.joblib"
        self.meta_path = self.service_dir / "metadata.json"
        self.baseline_path = self.service_dir / "baseline.npy"

        self.anomaly_threshold = anomaly_threshold
        self.min_baseline_samples = max(20, min_baseline_samples)
        self.target_mode = target_mode if target_mode in ("active", "shadow") else "active"

        self._lock = threading.RLock()
        self.pipeline: Optional[Pipeline] = None
        self.mode: str = "learning"  # learning | shadow | active
        self.baseline_vectors: Deque[np.ndarray] = deque(maxlen=5000)
        self.metadata: Dict[str, Any] = {
            "service_name": service_name,
            "model_type": "IsolationForest + StandardScaler",
            "feature_names": FEATURE_NAMES,
            "num_features": len(FEATURE_NAMES),
            "mode": "learning",
            "baseline_samples": 0,
            "min_baseline_samples": self.min_baseline_samples,
            "anomaly_threshold": self.anomaly_threshold,
            "trained_at": 0.0,
        }
        self.total_inferences = 0
        self.anomalies_flagged = 0
        self._load_persisted()

    def _load_persisted(self) -> None:
        with self._lock:
            if self.baseline_path.exists():
                try:
                    arr = np.load(self.baseline_path)
                    if arr.ndim == 2 and arr.shape[1] == len(FEATURE_NAMES):
                        for row in arr[-5000:]:
                            self.baseline_vectors.append(row)
                except Exception:
                    pass
            if self.model_path.exists() and self.meta_path.exists():
                try:
                    self.pipeline = joblib.load(self.model_path)
                    self.metadata = json.loads(self.meta_path.read_text(encoding="utf-8"))
                    self.mode = str(self.metadata.get("mode") or self.target_mode)
                    if self.mode == "learning":
                        self.mode = self.target_mode
                except Exception:
                    self.pipeline = None
                    self.mode = "learning"

    def observe_normal_vectors(self, vectors: List[np.ndarray]) -> bool:
        """
        Appends verified normal traffic vectors to baseline buffer.
        Returns True if baseline reached `min_baseline_samples` while in `learning` mode.
        """
        if not vectors:
            return False
        with self._lock:
            for v in vectors:
                self.baseline_vectors.append(v)
            self.metadata["baseline_samples"] = len(self.baseline_vectors)
            return self.mode == "learning" and len(self.baseline_vectors) >= self.min_baseline_samples

    def train_from_baseline(self, force_mode: Optional[str] = None) -> Dict[str, Any]:
        with self._lock:
            if len(self.baseline_vectors) < min(20, self.min_baseline_samples):
                raise ValueError(
                    f"Insufficient baseline samples for '{self.service_name}': "
                    f"{len(self.baseline_vectors)} collected (minimum {min(20, self.min_baseline_samples)} required)."
                )
            X = np.vstack(list(self.baseline_vectors))

        t0 = time.perf_counter()
        max_samples = min(256, len(X))
        pipeline = Pipeline(
            [
                ("scaler", StandardScaler()),
                (
                    "iforest",
                    IsolationForest(
                        n_estimators=150,
                        max_samples=max_samples,
                        contamination=0.015,
                        random_state=42,
                        n_jobs=1,
                    ),
                ),
            ]
        )
        pipeline.fit(X)
        normal_df = pipeline.decision_function(X)
        p01 = float(np.percentile(normal_df, 1))
        p05 = float(np.percentile(normal_df, 5))
        median = float(np.median(normal_df))
        boundary = float(np.percentile(normal_df, 0.5))
        train_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        new_mode = force_mode or self.target_mode
        if new_mode not in ("active", "shadow"):
            new_mode = "active"

        meta = {
            "service_name": self.service_name,
            "model_type": "IsolationForest + StandardScaler",
            "feature_names": FEATURE_NAMES,
            "num_features": len(FEATURE_NAMES),
            "mode": new_mode,
            "training_samples": int(len(X)),
            "baseline_samples": int(len(X)),
            "min_baseline_samples": self.min_baseline_samples,
            "train_duration_ms": train_ms,
            "trained_at": time.time(),
            "decision_func_p01": round(p01, 5),
            "decision_func_p05": round(p05, 5),
            "decision_func_median": round(median, 5),
            "calibrated_boundary": round(boundary, 5),
            "anomaly_threshold": self.anomaly_threshold,
        }

        with self._lock:
            self.pipeline = pipeline
            self.mode = new_mode
            self.metadata = meta
            joblib.dump(self.pipeline, self.model_path)
            np.save(self.baseline_path, X)
            self.meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        return meta

    def _raw_to_scores(self, raw_dfs: np.ndarray) -> List[Tuple[float, bool]]:
        boundary = float(self.metadata.get("calibrated_boundary", -0.01))
        median = float(self.metadata.get("decision_func_median", 0.15))
        spread = max(0.03, median - boundary)
        center = boundary + 0.18 * spread
        scale = 0.22 * spread

        results: List[Tuple[float, bool]] = []
        for raw_df in raw_dfs:
            z = (float(raw_df) - center) / scale
            norm_score = 1.0 / (1.0 + math.exp(max(-30.0, min(30.0, z))))
            norm_score = round(min(1.0, max(0.0, norm_score)), 4)
            is_anom = norm_score >= self.anomaly_threshold
            results.append((norm_score, is_anom))
        return results

    def score_batch(self, X_batch: np.ndarray) -> List[Tuple[float, bool]]:
        """
        Vectorized batch inference: evaluates an entire batch in one scikit-learn call.
        While in `learning` mode (untrained), returns neutral scores (0.0, False).
        """
        if X_batch.size == 0:
            return []
        with self._lock:
            pipe = self.pipeline
            cur_mode = self.mode
        if pipe is None or cur_mode == "learning":
            return [(0.0, False)] * len(X_batch)

        raw_dfs = pipe.decision_function(X_batch)
        scored = self._raw_to_scores(raw_dfs)
        with self._lock:
            self.total_inferences += len(scored)
            self.anomalies_flagged += sum(1 for _, is_a in scored if is_a)
        return scored

    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                **self.metadata,
                "service_name": self.service_name,
                "mode": self.mode,
                "loaded": self.pipeline is not None,
                "baseline_samples": len(self.baseline_vectors),
                "min_baseline_samples": self.min_baseline_samples,
                "learning_progress_pct": round(
                    min(100.0, (len(self.baseline_vectors) / max(1, self.min_baseline_samples)) * 100.0), 1
                ),
                "total_inferences": self.total_inferences,
                "anomalies_flagged": self.anomalies_flagged,
            }


class PerServiceMLManager:
    """Manages independent per-service IsolationForest models and vectorized batch scoring."""

    def __init__(self, model_dir: Path) -> None:
        self.model_dir = Path(model_dir)
        self.model_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._models: Dict[str, ServiceAnomalyModel] = {}

    def get_model(
        self,
        service_name: str,
        anomaly_threshold: float = 0.65,
        min_baseline_samples: int = 200,
        target_mode: str = "active",
    ) -> ServiceAnomalyModel:
        key = (service_name or "default").strip() or "default"
        with self._lock:
            m = self._models.get(key)
            if m is None:
                m = ServiceAnomalyModel(
                    service_name=key,
                    service_dir=self.model_dir / _safe_slug(key),
                    anomaly_threshold=anomaly_threshold,
                    min_baseline_samples=min_baseline_samples,
                    target_mode=target_mode,
                )
                self._models[key] = m
            else:
                m.anomaly_threshold = anomaly_threshold
                m.min_baseline_samples = max(20, min_baseline_samples)
                if target_mode in ("active", "shadow") and m.pipeline is not None:
                    m.target_mode = target_mode
            return m

    def score_single(
        self,
        service_name: str,
        item: Dict[str, Any],
        anomaly_threshold: float = 0.65,
        min_baseline_samples: int = 200,
        target_mode: str = "active",
    ) -> Tuple[float, bool, str]:
        model = self.get_model(service_name, anomaly_threshold, min_baseline_samples, target_mode)
        vec = extract_features(
            method=str(item.get("method", "GET")),
            path=str(item.get("path", "/")),
            query_string=str(item.get("query_string", "")),
            body_preview=str(item.get("body_preview", "")),
            client_rpm=float(item.get("client_rpm", 10.0)),
            client_error_ratio=float(item.get("client_error_ratio", 0.0)),
            header_count=int(item.get("header_count", 6)),
            content_length=int(item.get("content_length", 0)),
        )
        score, is_anom = model.score_batch(vec.reshape(1, -1))[0]
        return score, is_anom, model.mode

    def score_batch(
        self,
        service_name: str,
        items: List[Dict[str, Any]],
        anomaly_threshold: float = 0.65,
        min_baseline_samples: int = 200,
        target_mode: str = "active",
    ) -> Tuple[List[Tuple[float, bool]], str, bool]:
        """
        Scores a batch of requests in one vectorized pass and feeds clean baseline
        vectors into per-service learning when in learning mode.
        Returns ([(score, is_anomaly), ...], current_mode, ready_to_auto_train).
        """
        if not items:
            return [], "learning", False
        model = self.get_model(service_name, anomaly_threshold, min_baseline_samples, target_mode)
        vecs = [
            extract_features(
                method=str(it.get("method", "GET")),
                path=str(it.get("path", "/")),
                query_string=str(it.get("query_string", "")),
                body_preview=str(it.get("body_preview", "")),
                client_rpm=float(it.get("client_rpm", 10.0)),
                client_error_ratio=float(it.get("client_error_ratio", 0.0)),
                header_count=int(it.get("header_count", 6)),
                content_length=int(it.get("content_length", 0)),
            )
            for it in items
        ]
        X_batch = np.vstack(vecs)
        scored = model.score_batch(X_batch)

        # Feed benign-looking vectors into baseline buffer (excluding obvious SQL/XSS token hits)
        clean_vecs = [
            v
            for v, it in zip(vecs, items)
            if v[11] == 0.0 and v[12] == 0.0 and int(it.get("status_code", 200)) < 500
        ]
        should_train = model.observe_normal_vectors(clean_vecs)
        return scored, model.mode, should_train

    def train_service(
        self,
        service_name: str,
        force_mode: Optional[str] = None,
        anomaly_threshold: float = 0.65,
        min_baseline_samples: int = 200,
    ) -> Dict[str, Any]:
        model = self.get_model(service_name, anomaly_threshold, min_baseline_samples)
        return model.train_from_baseline(force_mode=force_mode)

    def get_all_statuses(self, service_name: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            if service_name and service_name != "*":
                m = self._models.get(service_name)
                return {service_name: m.get_status()} if m else {}
            return {k: v.get_status() for k, v in self._models.items()}
