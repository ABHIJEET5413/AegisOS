from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

import httpx

from .redos import extract_literal_hint, is_redos_safe


@dataclass(frozen=True)
class LLMConfig:
    provider: str = "none"  # none | ollama | gemini
    ollama_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "llama3.2"
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.5-flash"
    timeout_sec: float = 20.0

    @classmethod
    def from_env(cls) -> "LLMConfig":
        provider = (os.getenv("AEGIS_LLM_PROVIDER", "none") or "none").strip().lower()
        if provider not in ("none", "ollama", "gemini"):
            provider = "none"
        return cls(
            provider=provider,
            ollama_url=(os.getenv("AEGIS_OLLAMA_URL", "http://127.0.0.1:11434") or "http://127.0.0.1:11434").rstrip("/"),
            ollama_model=(os.getenv("AEGIS_OLLAMA_MODEL", "llama3.2") or "llama3.2").strip(),
            gemini_api_key=(os.getenv("GEMINI_API_KEY", "") or "").strip(),
            gemini_model=(os.getenv("AEGIS_GEMINI_MODEL", "gemini-2.5-flash") or "gemini-2.5-flash").strip(),
            timeout_sec=float(os.getenv("AEGIS_LLM_TIMEOUT_SEC", "20")),
        )


def _extract_json_block(text: str) -> Dict[str, Any]:
    raw = (text or "").strip()
    if not raw:
        return {}
    if raw.startswith("```"):
        lines = raw.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        raw = "\n".join(lines).strip()
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        start = raw.find("{")
        end = raw.rfind("}")
        if start != -1 and end > start:
            try:
                parsed = json.loads(raw[start : end + 1])
                return parsed if isinstance(parsed, dict) else {}
            except Exception:
                return {}
    return {}


class LLMAdvisor:
    """
    Strictly opt-in Post-Mortem & Virtual-Patch Advisor (`AEGIS_LLM_PROVIDER=none` by default).
    Supports:
      - `none`   (default: disabled, zero external calls, zero API keys required)
      - `ollama` (100% local LLM via Ollama HTTP API)
      - `gemini` (Google Gemini REST API when user explicitly configures GEMINI_API_KEY)
    Every suggested virtual-patch regex MUST pass `is_redos_safe()` and is ALWAYS saved
    with `status="pending_review"` — never silently auto-activated without admin approval.
    """

    def __init__(
        self,
        config: Optional[LLMConfig] = None,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        self.config = config or LLMConfig.from_env()
        self._transport = transport

    @property
    def enabled(self) -> bool:
        if self.config.provider == "ollama":
            return bool(self.config.ollama_url and self.config.ollama_model)
        if self.config.provider == "gemini":
            return bool(self.config.gemini_api_key)
        return False

    def status(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "provider": self.config.provider,
            "model": self.config.ollama_model if self.config.provider == "ollama" else (
                self.config.gemini_model if self.config.provider == "gemini" else ""
            ),
        }

    async def _call_provider(self, system_prompt: str, user_prompt: str) -> str:
        if not self.enabled:
            raise RuntimeError(
                "LLM advisor is disabled (AEGIS_LLM_PROVIDER=none). "
                "Set AEGIS_LLM_PROVIDER=ollama (local) or AEGIS_LLM_PROVIDER=gemini with GEMINI_API_KEY to opt in."
            )

        async with httpx.AsyncClient(
            timeout=httpx.Timeout(self.config.timeout_sec, connect=5.0),
            transport=self._transport,
            trust_env=False,
        ) as client:
            if self.config.provider == "ollama":
                resp = await client.post(
                    f"{self.config.ollama_url}/api/chat",
                    json={
                        "model": self.config.ollama_model,
                        "stream": False,
                        "format": "json",
                        "messages": [
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": user_prompt},
                        ],
                    },
                )
                resp.raise_for_status()
                data = resp.json()
                return str((data.get("message") or {}).get("content") or data.get("response") or "")

            if self.config.provider == "gemini":
                url = (
                    f"https://generativelanguage.googleapis.com/v1beta/models/"
                    f"{self.config.gemini_model}:generateContent"
                )
                resp = await client.post(
                    url,
                    headers={"x-goog-api-key": self.config.gemini_api_key, "Content-Type": "application/json"},
                    json={
                        "systemInstruction": {"parts": [{"text": system_prompt}]},
                        "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
                        "generationConfig": {"responseMimeType": "application/json", "temperature": 0.2},
                    },
                )
                resp.raise_for_status()
                data = resp.json()
                cands = data.get("candidates") or []
                if cands:
                    parts = ((cands[0].get("content") or {}).get("parts")) or []
                    if parts:
                        return str(parts[0].get("text") or "")
                return ""

        raise RuntimeError(f"Unsupported LLM provider: {self.config.provider}")

    async def generate_postmortem(
        self,
        incident: Dict[str, Any],
        related_captures: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        if not self.enabled:
            return {
                "enabled": False,
                "provider": self.config.provider,
                "incident_id": str(incident.get("id", "")),
                "summary": "LLM Advisor disabled (AEGIS_LLM_PROVIDER=none).",
                "root_cause": "",
                "remediation_steps": [],
                "severity_assessment": "",
                "generated_at": time.time(),
            }

        system_prompt = (
            "You are a senior SRE and AppSec incident analyst for AegisOS. "
            "Respond strictly in JSON with keys: summary (string), root_cause (string), "
            "impact (string), severity_assessment (low|medium|high|critical), "
            "remediation_steps (array of concise strings)."
        )
        safe_context = {
            "incident": {
                "id": incident.get("id"),
                "service_name": incident.get("service_name"),
                "failure_reason": str(incident.get("failure_reason", ""))[:500],
                "status": incident.get("status"),
                "mttr_seconds": incident.get("mttr_seconds"),
                "crash_logs": str(incident.get("crash_logs", ""))[:2000],
            },
            "recent_captures": [
                {
                    "method": c.get("method"),
                    "path": str(c.get("path", ""))[:200],
                    "trap_reason": str(c.get("trap_reason", ""))[:200],
                    "body": str(c.get("body", ""))[:400],
                }
                for c in (related_captures or [])[:5]
            ],
        }
        raw_out = await self._call_provider(system_prompt, json.dumps(safe_context))
        parsed = _extract_json_block(raw_out)
        steps = parsed.get("remediation_steps")
        if not isinstance(steps, list):
            steps = []

        return {
            "enabled": True,
            "provider": self.config.provider,
            "incident_id": str(incident.get("id", "")),
            "summary": str(parsed.get("summary") or "Post-mortem generated."),
            "root_cause": str(parsed.get("root_cause") or ""),
            "impact": str(parsed.get("impact") or ""),
            "severity_assessment": str(parsed.get("severity_assessment") or "high"),
            "remediation_steps": [str(s)[:300] for s in steps[:8]],
            "generated_at": time.time(),
        }

    async def suggest_virtual_patch(
        self,
        incident: Dict[str, Any],
        related_captures: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """
        Proposes a linear-time ReDoS-safe virtual-patch rule saved strictly in `pending_review`.
        Rejects any LLM-proposed pattern that fails `is_redos_safe()`.
        """
        if not self.enabled:
            return {
                "enabled": False,
                "provider": self.config.provider,
                "accepted": False,
                "reason": "LLM Advisor disabled (AEGIS_LLM_PROVIDER=none).",
                "rule": None,
            }

        system_prompt = (
            "You are an AppSec WAF engineer for AegisOS. Generate ONE strict linear-time regex virtual patch "
            "(no nested quantifiers, no backreferences, no lookbehinds, max 200 chars). "
            "Respond strictly in JSON with keys: name (string), pattern (string), rule_type (string), "
            "action (block|honeypot), severity (medium|high|critical), rationale (string)."
        )
        safe_context = {
            "incident": {
                "id": incident.get("id"),
                "service_name": incident.get("service_name", "*"),
                "failure_reason": str(incident.get("failure_reason", ""))[:500],
            },
            "captures": [
                {
                    "method": c.get("method"),
                    "path": str(c.get("path", ""))[:200],
                    "query_string": str(c.get("query_string", ""))[:300],
                    "body": str(c.get("body", ""))[:500],
                }
                for c in (related_captures or [])[:5]
            ],
        }
        raw_out = await self._call_provider(system_prompt, json.dumps(safe_context))
        parsed = _extract_json_block(raw_out)
        pattern = str(parsed.get("pattern") or "").strip()
        if not pattern:
            return {
                "enabled": True,
                "provider": self.config.provider,
                "accepted": False,
                "reason": "LLM did not return a candidate pattern.",
                "rule": None,
            }

        safe, redos_reason = is_redos_safe(pattern)
        if not safe:
            return {
                "enabled": True,
                "provider": self.config.provider,
                "accepted": False,
                "reason": f"LLM candidate rejected by ReDoS verifier: {redos_reason}",
                "rejected_pattern": pattern[:240],
                "rule": None,
            }

        action = str(parsed.get("action") or "block").lower()
        if action not in ("block", "honeypot"):
            action = "block"
        severity = str(parsed.get("severity") or "high").lower()
        if severity not in ("low", "medium", "high", "critical"):
            severity = "high"

        draft_rule = {
            "name": str(parsed.get("name") or f"LLM Virtual Patch ({incident.get('id', 'inc')})")[:120],
            "service_name": str(incident.get("service_name") or "*"),
            "pattern": pattern,
            "literal_hint": extract_literal_hint(pattern),
            "rule_type": str(parsed.get("rule_type") or "virtual_patch")[:40],
            "action": action,
            "severity": severity,
            "source": f"llm_advisor:{self.config.provider}",
            "status": "pending_review",  # NEVER silently auto-activated!
            "active": False,
            "rationale": str(parsed.get("rationale") or "")[:400],
        }
        return {
            "enabled": True,
            "provider": self.config.provider,
            "accepted": True,
            "reason": "Draft rule passed ReDoS verification and saved as pending_review.",
            "rule": draft_rule,
        }
