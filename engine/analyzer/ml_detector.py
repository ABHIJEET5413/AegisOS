from __future__ import annotations

import json
import math
import re
import threading
import time
from collections import Counter, defaultdict, deque
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from monitor.collector import normalize_route
from .canonicalizer import canonicalize
from .tokenizer import analyze_lexical_threats

try:
    import onnxruntime as ort  # type: ignore[import-not-found]
except Exception:  # pragma: no cover - optional acceleration dependency
    ort = None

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
    # v3.0 high-signal anti-evasion & structural features
    "sqli_tokenizer_score",
    "xss_tokenizer_score",
    "encoding_layers_decoded",
    "obfuscation_delta",
    "char_transition_entropy",
    "max_token_length_log",
    "per_route_length_zscore",
]

# Indices of zero-baseline security signal features for clean baseline-relative novelty weighting
_IDX_SQL_TOKENS = 11
_IDX_XSS_SHELL_TOKENS = 12
_IDX_SQLI_TOK_SCORE = 15
_IDX_XSS_TOK_SCORE = 16
_IDX_ENC_LAYERS = 17
_IDX_OBF_DELTA = 18
_IDX_ROUTE_ZSCORE = 21

SQL_TOKEN_RE = re.compile(
    r"(?:\bunion\s+(?:all\s+|distinct\s+)?select\b|\bselect\b[^;]{0,60}\bfrom\s+(?:information_schema|sqlite_master|pg_catalog|mysql\.user)\b|"
    r";\s*(?:drop|truncate|alter|delete\s+from)\b|\b(?:sleep|pg_sleep|benchmark|extractvalue|updatexml|load_file)\s*\(|"
    r"\bwaitfor\s+delay\b|\binto\s+(?:outfile|dumpfile)\b|(?:'|\")\s*(?:or|and)\s+(?:'?\d{1,6}'?\s*=\s*'?\d{1,6}'?|true\b))",
    re.IGNORECASE,
)

XSS_SHELL_RE = re.compile(
    r"(?:<\s*(?:script|iframe|object|embed)\b|</\s*script|\bon(?:error|load|mouseover|focus|click|toggle)\s*=|"
    r"(?:javascript|vbscript)\s*:|data\s*:\s*text/html|(?:\.\./|\.\.\\){2,}|/etc/(?:passwd|shadow)|"
    r"169\.254\.169\.254|metadata\.google\.internal|::ffff:(?:169\.254|127\.0)|2852039166|0xa9fea9fe|"
    r"\$\{\s*jndi:|<!\s*(?:doctype|entity)\b|xi:include|__proto__|constructor\s*(?:\.\s*prototype|\[\s*[\"']prototype)|"
    r"[\"']constructor[\"']\s*:\s*\{\s*[\"']prototype|(?:\r\n|\r|\n)\s*(?:set-cookie|location)\s*:|"
    r"[\"']\$(?:where|ne|gt|gte|lt|lte|regex|expr)[\"']\s*:|\{\{\s*(?:config|self|request|lipsum|\d+\s*\*\s*\d+)|"
    r"class\.module\.classloader|!!python/object|rO0ABXNy|\$\(\s*(?:whoami|id|cat|sh|bash)|\$\{ifs\}|"
    r"(?:;|\|\||&&|\|)\s*(?:cat|id|whoami|uname|curl|wget|bash|sh)\b|php://(?:filter|input))",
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


def char_transition_entropy(text: str) -> float:
    """
    Measures character-class transition density across (alpha, digit, space, symbol).
    Adversarial polyglots, encoded shell gadgets, and fuzz payloads oscillate rapidly
    between character classes compared to natural text, JSON, or GraphQL.
    """
    if len(text) < 2:
        return 0.0
    sample = text[:1024]

    def cls(ch: str) -> int:
        if ch.isalpha():
            return 0
        if ch.isdigit():
            return 1
        if ch.isspace():
            return 2
        return 3

    transitions = 0
    prev = cls(sample[0])
    for ch in sample[1:]:
        cur = cls(ch)
        if cur != prev:
            transitions += 1
            prev = cur
    return transitions / max(1, len(sample) - 1)


def max_token_length(text: str) -> int:
    if not text:
        return 0
    best = 0
    cur = 0
    for ch in text[:4096]:
        if ch.isspace() or ch in '&,{}[]":;':
            if cur > best:
                best = cur
            cur = 0
        else:
            cur += 1
    return max(best, cur)


def extract_features(
    method: str,
    path: str,
    query_string: str,
    body_preview: str,
    client_rpm: float = 10.0,
    client_error_ratio: float = 0.0,
    header_count: int = 6,
    content_length: int = 0,
    route_stats: Optional[Dict[str, Dict[str, float]]] = None,
) -> np.ndarray:
    """
    Application-agnostic 22-feature numerical extractor operating on canonicalized
    HTTP metadata, lexical SQLi/XSS tokenizer signals, encoding obfuscation layers,
    character transition dynamics, and per-route baseline payload size z-scores.
    """
    norm_path = normalize_route(path or "/")
    raw_query = query_string or ""
    raw_body = body_preview or ""
    raw_payload = f"{raw_query} {raw_body}".strip()
    raw_full = f"{path or '/'}?{raw_query} {raw_body}".strip()

    canon = canonicalize(raw_full)
    q_canon = canonicalize(raw_query)
    b_canon = canonicalize(raw_body)
    payload = f"{q_canon.canonical} {b_canon.canonical}".strip()

    norm_path_len = float(len(norm_path))
    path_depth = float(len([seg for seg in norm_path.split("/") if seg]))
    query_length = float(len(q_canon.canonical))
    body_length = float(len(b_canon.canonical))
    num_params = float(len([p for p in q_canon.canonical.split("&") if p])) if q_canon.canonical else 0.0
    eff_content_len = max(int(content_length or 0), len(raw_body))

    if payload:
        sample = payload[:4096]
        special_cnt = sum(1 for ch in sample if not (ch.isalnum() or ch in " -_/.=&:@,{}\"[]"))
        special_ratio = special_cnt / len(sample)
        entropy = shannon_entropy(sample)
        digit_ratio = sum(1 for ch in sample if ch.isdigit()) / len(sample)
        upper_ratio = sum(1 for ch in sample if ch.isupper()) / len(sample)
        trans_ent = char_transition_entropy(sample)
        max_tok_log = math.log1p(max_token_length(sample))
    else:
        special_ratio = 0.0
        entropy = 0.0
        digit_ratio = 0.0
        upper_ratio = 0.0
        trans_ent = 0.0
        max_tok_log = 0.0

    # Evaluate structural tokens & lexical tokenizer on BOTH canonical & comment-collapsed text
    sql_tokens = float(
        max(
            len(SQL_TOKEN_RE.findall(canon.canonical)),
            len(SQL_TOKEN_RE.findall(canon.comment_collapsed)),
        )
    )
    xss_shell_tokens = float(
        max(
            len(XSS_SHELL_RE.findall(canon.canonical)),
            len(XSS_SHELL_RE.findall(canon.comment_collapsed)),
        )
    )
    _, sqli_tok_score, xss_tok_score = analyze_lexical_threats(canon.canonical, canon.comment_collapsed)

    # Encoding/obfuscation signals from canonicalizer (measured on payload + path)
    payload_canon = canonicalize(raw_payload) if raw_payload else canon
    enc_layers = float(max(payload_canon.encoding_layers_decoded, canon.encoding_layers_decoded))
    obf_delta = float(max(payload_canon.obfuscation_delta, canon.obfuscation_delta))

    # Per-route payload size z-score against service's learned normal distribution for this route
    route_zscore = 0.0
    if route_stats and norm_path in route_stats:
        rs = route_stats[norm_path]
        r_mean = float(rs.get("mean", 0.0))
        r_std = max(float(rs.get("std", 16.0)), 16.0)
        obs_len = float(len(raw_query) + eff_content_len)
        route_zscore = min(15.0, abs(obs_len - r_mean) / r_std)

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
            float(sqli_tok_score),
            float(xss_tok_score),
            enc_layers,
            obf_delta,
            trans_ent,
            max_tok_log,
            route_zscore,
        ],
        dtype=np.float64,
    )


def _safe_slug(name: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", name.strip() or "default")[:64]


class ServiceAnomalyModel:
    """
    Per-service IsolationForest + StandardScaler lifecycle (v3.0, 22 features):
      1. Starts in `learning` mode collecting real normal request feature vectors & per-route payload stats.
      2. Automatically trains and percentile-calibrates once `min_baseline_samples` is reached.
      3. Exports optional ONNX Runtime graph when `onnxruntime` + `skl2onnx` are installed,
         falling back seamlessly to vectorized off-loop `scikit-learn` `decision_function(X_batch)`.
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
        self.onnx_path = self.service_dir / "isolation_forest.onnx"
        self.meta_path = self.service_dir / "metadata.json"
        self.baseline_path = self.service_dir / "baseline.npy"

        self.anomaly_threshold = anomaly_threshold
        self.min_baseline_samples = max(20, min_baseline_samples)
        self.target_mode = target_mode if target_mode in ("active", "shadow") else "active"

        self._lock = threading.RLock()
        self.pipeline: Optional[Pipeline] = None
        self._onnx_session: Any = None
        self._onnx_input_name: str = ""
        self.runtime_engine: str = "sklearn"
        self.mode: str = "learning"  # learning | shadow | active
        self.baseline_vectors: Deque[np.ndarray] = deque(maxlen=5000)
        self.route_length_samples: Dict[str, Deque[float]] = defaultdict(lambda: deque(maxlen=400))
        self.route_stats: Dict[str, Dict[str, float]] = {}
        self.active_cols: List[int] = list(range(len(FEATURE_NAMES)))
        self.metadata: Dict[str, Any] = {
            "service_name": service_name,
            "model_type": "IsolationForest + StandardScaler (22-feature v3.0)",
            "runtime": "sklearn",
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

    def _try_load_onnx(self) -> None:
        if ort is None or not self.onnx_path.exists():
            return
        try:
            sess = ort.InferenceSession(str(self.onnx_path), providers=["CPUExecutionProvider"])
            self._onnx_session = sess
            self._onnx_input_name = sess.get_inputs()[0].name
            self.runtime_engine = "onnxruntime"
        except Exception:
            self._onnx_session = None
            self.runtime_engine = "sklearn"

    def _try_export_onnx(self, pipeline: Pipeline, n_cols: int) -> bool:
        if ort is None:
            return False
        try:
            from skl2onnx import convert_sklearn  # type: ignore[import-not-found]
            from skl2onnx.common.data_types import FloatTensorType  # type: ignore[import-not-found]

            initial_type = [("float_input", FloatTensorType([None, n_cols]))]
            onnx_model = convert_sklearn(pipeline, initial_types=initial_type)
            self.onnx_path.write_bytes(onnx_model.SerializeToString())
            self._try_load_onnx()
            return self._onnx_session is not None
        except Exception:
            return False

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
                    meta = json.loads(self.meta_path.read_text(encoding="utf-8"))
                    # Only load models matching current 22-feature schema
                    if int(meta.get("num_features", 0)) == len(FEATURE_NAMES):
                        self.pipeline = joblib.load(self.model_path)
                        self.metadata = meta
                        self.route_stats = dict(meta.get("route_stats") or {})
                        self.active_cols = list(meta.get("active_cols") or range(len(FEATURE_NAMES)))
                        self.mode = str(self.metadata.get("mode") or self.target_mode)
                        if self.mode == "learning":
                            self.mode = self.target_mode
                        self._try_load_onnx()
                except Exception:
                    self.pipeline = None
                    self.mode = "learning"

    def observe_route_lengths(self, items: List[Dict[str, Any]]) -> None:
        with self._lock:
            for it in items:
                norm_p = normalize_route(str(it.get("path", "/")))
                raw_len = float(
                    len(str(it.get("query_string", "")))
                    + max(int(it.get("content_length", 0) or 0), len(str(it.get("body_preview", ""))))
                )
                self.route_length_samples[norm_p].append(raw_len)

    def _compute_route_stats(self) -> Dict[str, Dict[str, float]]:
        stats: Dict[str, Dict[str, float]] = {}
        for route, dq in self.route_length_samples.items():
            if len(dq) >= 3:
                arr = np.fromiter(dq, dtype=np.float64)
                stats[route] = {
                    "mean": round(float(np.mean(arr)), 2),
                    "std": round(float(np.std(arr)), 2),
                    "count": float(len(arr)),
                }
        return stats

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
            route_stats = self._compute_route_stats() or dict(self.route_stats)

        t0 = time.perf_counter()
        # Select non-constant columns for IsolationForest so constant baseline-zero
        # features never waste random tree splits and dilute behavioral zero-day detection.
        col_stds = np.std(X, axis=0)
        active_cols = [int(i) for i, s in enumerate(col_stds) if float(s) > 1e-9]
        if len(active_cols) < 3:
            active_cols = list(range(len(FEATURE_NAMES)))
        X_active = X[:, active_cols]

        max_samples = min(256, len(X_active))
        pipeline = Pipeline(
            [
                ("scaler", StandardScaler()),
                (
                    "iforest",
                    IsolationForest(
                        n_estimators=180,
                        max_samples=max_samples,
                        contamination=0.008,
                        random_state=42,
                        n_jobs=1,
                    ),
                ),
            ]
        )
        pipeline.fit(X_active)
        normal_df = pipeline.decision_function(X_active)
        p01 = float(np.percentile(normal_df, 1))
        p05 = float(np.percentile(normal_df, 5))
        median = float(np.median(normal_df))
        boundary = float(np.percentile(normal_df, 0.25))

        # Calibrate baseline upper bounds on security-signal features so baseline-zero
        # signals aren't drowned out by StandardScaler's scale_=1.0 fallback.
        baseline_caps = {
            "enc_layers_p99": float(np.percentile(X[:, _IDX_ENC_LAYERS], 99)),
            "obf_delta_p99": float(np.percentile(X[:, _IDX_OBF_DELTA], 99)),
            "sql_tok_p99": float(np.percentile(X[:, _IDX_SQL_TOKENS], 99)),
            "xss_tok_p99": float(np.percentile(X[:, _IDX_XSS_SHELL_TOKENS], 99)),
            "sqli_lex_p99": float(np.percentile(X[:, _IDX_SQLI_TOK_SCORE], 99)),
            "xss_lex_p99": float(np.percentile(X[:, _IDX_XSS_TOK_SCORE], 99)),
            "route_z_p99": float(np.percentile(X[:, _IDX_ROUTE_ZSCORE], 99)),
        }

        onnx_ok = self._try_export_onnx(pipeline, len(active_cols))
        train_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        new_mode = force_mode or self.target_mode
        if new_mode not in ("active", "shadow"):
            new_mode = "active"

        meta = {
            "service_name": self.service_name,
            "model_type": "IsolationForest + StandardScaler (22-feature v3.0)",
            "runtime": "onnxruntime" if onnx_ok else "sklearn",
            "feature_names": FEATURE_NAMES,
            "num_features": len(FEATURE_NAMES),
            "active_cols": active_cols,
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
            "baseline_caps": baseline_caps,
            "route_stats": route_stats,
        }

        with self._lock:
            self.pipeline = pipeline
            self.active_cols = active_cols
            self.route_stats = route_stats
            self.mode = new_mode
            self.metadata = meta
            joblib.dump(self.pipeline, self.model_path)
            np.save(self.baseline_path, X)
            self.meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        return meta

    def _raw_to_scores(self, raw_dfs: np.ndarray, X_batch: np.ndarray) -> List[Tuple[float, bool]]:
        boundary = float(self.metadata.get("calibrated_boundary", -0.01))
        median = float(self.metadata.get("decision_func_median", 0.15))
        caps = self.metadata.get("baseline_caps") or {}
        spread = max(0.03, median - boundary)
        center = boundary + 0.16 * spread
        scale = 0.22 * spread

        enc_cap = float(caps.get("enc_layers_p99", 1.0))
        obf_cap = float(caps.get("obf_delta_p99", 0.25))
        sql_cap = float(caps.get("sql_tok_p99", 0.0))
        xss_cap = float(caps.get("xss_tok_p99", 0.0))
        sqli_lex_cap = float(caps.get("sqli_lex_p99", 0.0))
        xss_lex_cap = float(caps.get("xss_lex_p99", 0.0))
        route_z_cap = max(4.5, float(caps.get("route_z_p99", 4.5)))

        results: List[Tuple[float, bool]] = []
        for idx, raw_df in enumerate(raw_dfs):
            z = (float(raw_df) - center) / scale
            iforest_score = 1.0 / (1.0 + math.exp(max(-30.0, min(30.0, z))))

            # Unsupervised baseline-divergence boost for zero-variance security features
            # that StandardScaler cannot amplify (strictly gated on exceeding service's own p99 baseline!)
            row = X_batch[idx]
            novelty = 0.0
            if row[_IDX_SQLI_TOK_SCORE] > sqli_lex_cap + 0.5:
                novelty = max(novelty, min(0.95, float(row[_IDX_SQLI_TOK_SCORE])))
            if row[_IDX_XSS_TOK_SCORE] > xss_lex_cap + 0.5:
                novelty = max(novelty, min(0.95, float(row[_IDX_XSS_TOK_SCORE])))
            if row[_IDX_SQL_TOKENS] > sql_cap or row[_IDX_XSS_SHELL_TOKENS] > xss_cap:
                novelty = max(novelty, 0.82)
            if row[_IDX_ENC_LAYERS] >= max(2.0, enc_cap + 1.5) and row[_IDX_OBF_DELTA] > max(0.30, obf_cap + 0.15):
                novelty = max(novelty, 0.78)
            if row[_IDX_ROUTE_ZSCORE] > route_z_cap + 3.0 and (
                row[_IDX_SQL_TOKENS] > 0 or row[_IDX_XSS_SHELL_TOKENS] > 0 or row[_IDX_OBF_DELTA] > 0.25
            ):
                novelty = max(novelty, 0.80)

            combined = max(iforest_score, novelty)
            norm_score = round(min(1.0, max(0.0, combined)), 4)
            is_anom = norm_score >= self.anomaly_threshold
            results.append((norm_score, is_anom))
        return results

    def score_batch(self, X_batch: np.ndarray) -> List[Tuple[float, bool]]:
        """
        Vectorized batch inference: evaluates an entire batch in one ONNX Runtime or
        scikit-learn call. While in `learning` mode (untrained), returns neutral scores.
        """
        if X_batch.size == 0:
            return []
        with self._lock:
            pipe = self.pipeline
            onnx_sess = self._onnx_session
            onnx_in = self._onnx_input_name
            cur_mode = self.mode
            active_cols = list(self.active_cols)
        if pipe is None or cur_mode == "learning":
            return [(0.0, False)] * len(X_batch)

        X_active = X_batch[:, active_cols]
        if onnx_sess is not None:
            try:
                outputs = onnx_sess.run(None, {onnx_in: X_active.astype(np.float32)})
                raw_dfs = np.asarray(outputs[-1], dtype=np.float64).reshape(-1)
            except Exception:
                raw_dfs = pipe.decision_function(X_active)
        else:
            raw_dfs = pipe.decision_function(X_active)

        scored = self._raw_to_scores(raw_dfs, X_batch)
        with self._lock:
            self.total_inferences += len(scored)
            self.anomalies_flagged += sum(1 for _, is_a in scored if is_a)
        return scored

    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                **self.metadata,
                "service_name": self.service_name,
                "runtime": self.runtime_engine,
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
    """Manages independent per-service 22-feature IsolationForest models and vectorized batch scoring."""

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
            route_stats=model.route_stats,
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
        vectors + route payload stats into per-service learning when in learning mode.
        Returns ([(score, is_anomaly), ...], current_mode, ready_to_auto_train).
        """
        if not items:
            return [], "learning", False
        model = self.get_model(service_name, anomaly_threshold, min_baseline_samples, target_mode)
        r_stats = model.route_stats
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
                route_stats=r_stats,
            )
            for it in items
        ]
        X_batch = np.vstack(vecs)
        scored = model.score_batch(X_batch)

        # Feed benign-looking vectors into baseline buffer (excluding obvious injection/evasion hits)
        clean_pairs = [
            (v, it)
            for v, it in zip(vecs, items)
            if v[_IDX_SQL_TOKENS] == 0.0
            and v[_IDX_XSS_SHELL_TOKENS] == 0.0
            and v[_IDX_SQLI_TOK_SCORE] == 0.0
            and v[_IDX_XSS_TOK_SCORE] == 0.0
            and int(it.get("status_code", 200)) < 500
        ]
        clean_vecs = [v for v, _ in clean_pairs]
        clean_items = [it for _, it in clean_pairs]
        model.observe_route_lengths(clean_items)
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
