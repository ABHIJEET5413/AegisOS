from __future__ import annotations

import hashlib
import hmac
import json
import logging
import time
from typing import Any, Dict, List

import httpx

from config import AlertingConfig

logger = logging.getLogger("aegis.notifier")

SEVERITY_RANK = {"info": 1, "success": 1, "warning": 2, "critical": 3}


class AlertDispatcher:
    """
    Pluggable alerting router supporting Slack, Discord, PagerDuty Events v2,
    and generic HMAC-SHA256 signed webhooks with deduplication and severity gating.
    """

    def __init__(self, config: AlertingConfig) -> None:
        self.config = config
        self._dedup_cache: Dict[str, float] = {}
        self._http = httpx.AsyncClient(timeout=httpx.Timeout(4.0, connect=1.5), trust_env=False)
        self.sent_count = 0
        self.failed_count = 0

    def _should_send(self, severity: str, dedup_key: str) -> bool:
        min_rank = SEVERITY_RANK.get(self.config.min_severity.lower(), 2)
        cur_rank = SEVERITY_RANK.get(severity.lower(), 1)
        if cur_rank < min_rank:
            return False
        now = time.time()
        last = self._dedup_cache.get(dedup_key, 0.0)
        if now - last < self.config.dedup_window_seconds:
            return False
        self._dedup_cache[dedup_key] = now
        if len(self._dedup_cache) > 2000:
            cutoff = now - self.config.dedup_window_seconds * 2
            for k, v in list(self._dedup_cache.items()):
                if v < cutoff:
                    self._dedup_cache.pop(k, None)
        return True

    def _has_any_channel(self) -> bool:
        return bool(
            self.config.slack_webhook_url
            or self.config.discord_webhook_url
            or self.config.pagerduty_routing_key
            or self.config.generic_webhook_url
        )

    async def dispatch(
        self,
        *,
        service_name: str,
        pillar: str,
        action_type: str,
        summary: str,
        severity: str = "warning",
        details: Dict[str, Any] | None = None,
    ) -> List[str]:
        if not self._has_any_channel():
            return []
        dedup_key = f"{service_name}:{pillar}:{action_type}"
        if not self._should_send(severity, dedup_key):
            return []

        delivered: List[str] = []
        payload = {
            "service_name": service_name,
            "pillar": pillar,
            "action_type": action_type,
            "severity": severity,
            "summary": summary,
            "details": details or {},
            "timestamp": time.time(),
        }

        if self.config.slack_webhook_url:
            if await self._send_slack(payload):
                delivered.append("slack")
        if self.config.discord_webhook_url:
            if await self._send_discord(payload):
                delivered.append("discord")
        if self.config.pagerduty_routing_key and severity.lower() == "critical":
            if await self._send_pagerduty(payload):
                delivered.append("pagerduty")
        if self.config.generic_webhook_url:
            if await self._send_generic_webhook(payload):
                delivered.append("webhook")

        return delivered

    async def _send_slack(self, payload: Dict[str, Any]) -> bool:
        emoji = ":rotating_light:" if payload["severity"] == "critical" else ":warning:"
        body = {
            "text": f"{emoji} *AegisOS [{payload['service_name']}]* ({payload['pillar'].upper()} / {payload['action_type']})\n{payload['summary']}"
        }
        return await self._post_json(self.config.slack_webhook_url, body)

    async def _send_discord(self, payload: Dict[str, Any]) -> bool:
        color = 0xEF4444 if payload["severity"] == "critical" else 0xF59E0B
        body = {
            "embeds": [
                {
                    "title": f"AegisOS Alert — {payload['service_name']} ({payload['pillar'].upper()})",
                    "description": payload["summary"],
                    "color": color,
                    "fields": [
                        {"name": "Action", "value": payload["action_type"], "inline": True},
                        {"name": "Severity", "value": payload["severity"].upper(), "inline": True},
                    ],
                }
            ]
        }
        return await self._post_json(self.config.discord_webhook_url, body)

    async def _send_pagerduty(self, payload: Dict[str, Any]) -> bool:
        body = {
            "routing_key": self.config.pagerduty_routing_key,
            "event_action": "trigger",
            "dedup_key": f"aegis-{payload['service_name']}-{payload['action_type']}",
            "payload": {
                "summary": f"[AegisOS/{payload['service_name']}] {payload['summary']}"[:1024],
                "source": payload["service_name"],
                "severity": "critical",
                "component": payload["pillar"],
                "custom_details": payload["details"],
            },
        }
        return await self._post_json("https://events.pagerduty.com/v2/enqueue", body)

    async def _send_generic_webhook(self, payload: Dict[str, Any]) -> bool:
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        headers = {"Content-Type": "application/json", "X-Aegis-Event": payload["action_type"]}
        if self.config.generic_webhook_secret:
            sig = hmac.new(
                self.config.generic_webhook_secret.encode("utf-8"), raw, hashlib.sha256
            ).hexdigest()
            headers["X-Aegis-Signature-256"] = f"sha256={sig}"
        try:
            r = await self._http.post(self.config.generic_webhook_url, content=raw, headers=headers)
            if 200 <= r.status_code < 300:
                self.sent_count += 1
                return True
            self.failed_count += 1
            return False
        except Exception as exc:
            self.failed_count += 1
            logger.warning("Alert webhook failed: %s", exc)
            return False

    async def _post_json(self, url: str, body: Dict[str, Any]) -> bool:
        try:
            r = await self._http.post(url, json=body)
            if 200 <= r.status_code < 300:
                self.sent_count += 1
                return True
            self.failed_count += 1
            return False
        except Exception as exc:
            self.failed_count += 1
            logger.warning("Alert dispatch error (%s): %s", url, exc)
            return False

    async def close(self) -> None:
        await self._http.aclose()
