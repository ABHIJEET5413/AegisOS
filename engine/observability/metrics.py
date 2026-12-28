from __future__ import annotations

import contextvars
import json
import logging
import sys
import time
from typing import Any, Dict, Optional

from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram, generate_latest

_request_id_ctx: contextvars.ContextVar[str] = contextvars.ContextVar("aegis_request_id", default="-")


def get_request_id() -> str:
    return _request_id_ctx.get()


def set_request_id(request_id: str) -> contextvars.Token[str]:
    return _request_id_ctx.set(request_id)


class JsonLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: Dict[str, Any] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created)) + f".{int(record.msecs):03d}Z",
            "level": record.levelname,
            "logger": record.name,
            "request_id": get_request_id(),
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


def configure_logging(level: str = "INFO", json_logs: bool = True) -> None:
    root = logging.getLogger()
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    handler = logging.StreamHandler(sys.stdout)
    if json_logs:
        handler.setFormatter(JsonLogFormatter())
    else:
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s [%(name)s] %(message)s"))
    root.handlers = [handler]


def configure_otel(otel_endpoint: str, service_name: str = "aegis-engine") -> Optional[Any]:
    if not otel_endpoint:
        return None
    try:
        from opentelemetry import trace
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor

        provider = TracerProvider(resource=Resource.create({"service.name": service_name}))
        exporter = OTLPSpanExporter(endpoint=otel_endpoint)
        provider.add_span_processor(BatchSpanProcessor(exporter))
        trace.set_tracer_provider(provider)
        logging.getLogger("aegis.otel").info("OpenTelemetry OTLP exporter enabled (%s)", otel_endpoint)
        return trace.get_tracer(service_name)
    except Exception as exc:
        logging.getLogger("aegis.otel").warning("OpenTelemetry setup skipped: %s", exc)
        return None


class EngineMetrics:
    """Isolated Prometheus metrics registry per Engine instance."""

    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        self.requests_total = Counter(
            "aegis_requests_total",
            "Total HTTP requests observed across protected services",
            ["service", "decision"],
            registry=self.registry,
        )
        self.rule_hits_total = Counter(
            "aegis_rule_hits_total",
            "Total security rule matches",
            ["service", "rule_id", "source"],
            registry=self.registry,
        )
        self.ml_inference_seconds = Histogram(
            "aegis_ml_inference_seconds",
            "ML anomaly scoring batch/single duration in seconds",
            ["service", "mode"],
            buckets=(0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25),
            registry=self.registry,
        )
        self.cache_hits_total = Counter(
            "aegis_cache_hits_total",
            "Total SDK response cache hits",
            ["service"],
            registry=self.registry,
        )
        self.active_replicas = Gauge(
            "aegis_active_replicas",
            "Healthy active replicas per service",
            ["service"],
            registry=self.registry,
        )
        self.service_rps = Gauge(
            "aegis_service_rps",
            "Current requests per second per service",
            ["service"],
            registry=self.registry,
        )
        self.mttr_seconds = Histogram(
            "aegis_mttr_seconds",
            "Self-healing Mean Time To Recovery in seconds",
            ["service"],
            buckets=(0.5, 1.0, 2.0, 5.0, 10.0, 30.0, 60.0, 120.0),
            registry=self.registry,
        )
        self.db_slow_queries_total = Counter(
            "aegis_db_slow_queries_total",
            "Total slow database queries reported by SDK DB hooks",
            ["service", "db_type"],
            registry=self.registry,
        )
        self.db_pool_saturation = Gauge(
            "aegis_db_pool_saturation_ratio",
            "Database connection pool utilization ratio (0..1)",
            ["service", "db_type"],
            registry=self.registry,
        )
        self.canary_exfiltrations_total = Counter(
            "aegis_canary_exfiltrations_total",
            "Detected reuse of watermarked honeypot canary tokens",
            ["service"],
            registry=self.registry,
        )
        self.threat_feed_blocks_total = Counter(
            "aegis_threat_feed_blocks_total",
            "Total requests blocked by open threat-intelligence CIDR/IP feeds",
            ["service", "feed"],
            registry=self.registry,
        )
        self.schema_violations_total = Counter(
            "aegis_schema_violations_total",
            "Total OpenAPI positive-security schema violations",
            ["service", "violation_type", "mode"],
            registry=self.registry,
        )
        self.bola_alerts_total = Counter(
            "aegis_bola_alerts_total",
            "Total BOLA/IDOR cross-object enumeration detections",
            ["service", "action"],
            registry=self.registry,
        )
        self.protocol_blocks_total = Counter(
            "aegis_protocol_blocks_total",
            "Total GraphQL/gRPC/JSON-RPC protocol guard detections",
            ["service", "protocol", "rule_id"],
            registry=self.registry,
        )
        self.runtime_alerts_total = Counter(
            "aegis_runtime_alerts_total",
            "Total eBPF runtime security alerts ingested (Falco/Tetragon)",
            ["service", "source", "severity"],
            registry=self.registry,
        )
        self.rasp_events_total = Counter(
            "aegis_rasp_events_total",
            "Total SDK code-sink RASP detections (SQL structure / process spawn)",
            ["service", "sink_type", "mode"],
            registry=self.registry,
        )

    def render_prometheus(self) -> bytes:
        return generate_latest(self.registry)
