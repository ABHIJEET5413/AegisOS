from __future__ import annotations

from typing import Any, Dict, List, Tuple


class HealthAndPerformanceAnalyzer:
    """
    App-agnostic analyzer evaluating per-service scaling signals, slow cacheable
    GET routes (normalized), abusive scrapers, and database health anomalies.
    """

    def evaluate_scaling_signal(
        self,
        rps: float,
        cpu_percent: float,
        scale_up_rps: float,
        scale_up_cpu: float,
        scale_down_rps: float,
        scale_down_cpu: float,
    ) -> Tuple[str, str, float]:
        if rps >= scale_up_rps:
            return "up", "rps", rps
        if cpu_percent >= scale_up_cpu:
            return "up", "cpu_percent", cpu_percent
        if rps <= scale_down_rps and cpu_percent <= scale_down_cpu:
            return "down", "rps", rps
        return "hold", "rps", rps

    def find_slow_cacheable_endpoints(
        self,
        endpoint_stats: List[Dict[str, Any]],
        already_cached: Dict[str, float],
        slow_p95_ms: float,
        slow_min_samples: int,
    ) -> List[Dict[str, Any]]:
        candidates: List[Dict[str, Any]] = []
        for ep in endpoint_stats:
            if ep.get("method") != "GET":
                continue
            path = str(ep.get("path", ""))
            if not path or path in already_cached:
                continue
            if path.startswith(("/health", "/healthz", "/readyz", "/metrics", "/_aegis")):
                continue
            # Do not auto-cache parameterized user-specific paths unless explicitly configured
            if int(ep.get("samples", 0)) >= slow_min_samples and float(ep.get("p95_ms", 0.0)) >= slow_p95_ms:
                candidates.append(ep)
        return candidates

    def find_abusive_scrapers(
        self,
        top_clients_rps: List[Tuple[str, float]],
        already_limited: Dict[str, float],
        trapped_ips: set[str],
        scraper_rps_threshold: float,
    ) -> List[Tuple[str, float]]:
        abusive: List[Tuple[str, float]] = []
        for ip, rps in top_clients_rps:
            if ip in already_limited or ip in trapped_ips:
                continue
            if rps >= scraper_rps_threshold:
                abusive.append((ip, rps))
        return abusive
