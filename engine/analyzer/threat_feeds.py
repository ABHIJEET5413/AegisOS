from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union

import httpx

logger = logging.getLogger("aegis.threat_feeds")

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


@dataclass(frozen=True)
class ThreatFeedHit:
    ip: str
    matched_entry: str
    feed_source: str
    reason: str
    indicator_type: str = "ip"

    @property
    def feed_name(self) -> str:
        return self.feed_source

    @property
    def cidr(self) -> str:
        if "/" in self.matched_entry or self.indicator_type != "ip":
            return self.matched_entry
        try:
            addr = ipaddress.ip_address(self.matched_entry)
            return f"{addr}/{'32' if addr.version == 4 else '128'}"
        except ValueError:
            return self.matched_entry


def parse_cidr_feed_text(
    raw_text: str,
) -> Tuple[List[ipaddress.IPv4Network], List[ipaddress.IPv6Network], Set[str]]:
    """Backward-compatible helper returning `(v4_nets, v6_nets, exact_ips_str_set)`."""
    exact_ips, networks = parse_cidr_lines(raw_text)
    v4_nets = [n for n in networks if isinstance(n, ipaddress.IPv4Network)]
    v6_nets = [n for n in networks if isinstance(n, ipaddress.IPv6Network)]
    return v4_nets, v6_nets, {str(ip) for ip in exact_ips}


def parse_cidr_lines(raw_text: str) -> Tuple[Set[IPAddress], List[IPNetwork]]:
    """
    Parses FireHOL / Spamhaus / CrowdSec / plain-text IP and CIDR blocklists.
    Supports:
      - `#` or `;` line comments and inline comments (e.g. `198.51.100.0/24 ; SBL12345`)
      - Single IPv4 / IPv6 addresses (stored in O(1) hash set)
      - IPv4 / IPv6 CIDRs (stored in compiled network list; `/32` and `/128` promoted to O(1) exact set)
      - Safely ignores malformed lines without failing the load.
    """
    exact_ips: Set[IPAddress] = set()
    networks: List[IPNetwork] = []
    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        for sep in ("#", ";", " ", "\t", ","):
            if sep in line:
                line = line.split(sep, 1)[0].strip()
        if not line:
            continue
        try:
            if "/" in line:
                net = ipaddress.ip_network(line, strict=False)
                if (isinstance(net, ipaddress.IPv4Network) and net.prefixlen == 32) or (
                    isinstance(net, ipaddress.IPv6Network) and net.prefixlen == 128
                ):
                    exact_ips.add(net.network_address)
                else:
                    networks.append(net)
            else:
                exact_ips.add(ipaddress.ip_address(line))
        except ValueError:
            continue
    return exact_ips, networks


def sign_federated_payload(payload_bytes: bytes, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()


def verify_federated_signature(payload_bytes: bytes, signature: str, secret: str) -> bool:
    if not secret or not signature:
        return False
    expected = sign_federated_payload(payload_bytes, secret)
    return hmac.compare_digest(expected, signature.strip().lower())


def _is_public_or_valid_ip(raw: str) -> Optional[str]:
    try:
        ip = ipaddress.ip_address((raw or "").strip())
        return str(ip)
    except ValueError:
        return None


def build_federated_export(
    *,
    trapped_clients: List[Dict[str, Any]],
    honeypot_logs: List[Dict[str, Any]],
    fmt: str = "compact",
    default_ttl_sec: int = 3600,
    issuer: str = "aegisos-node",
) -> Dict[str, Any]:
    """
    Builds privacy-preserving anonymized threat-intelligence indicators from honeypot-confirmed
    events ONLY. Strictly scrubs URLs, paths, query strings, headers, cookies, emails, and PII:
      - Exports only confirmed attacker IPs/CIDRs, SHA-256 payload fingerprints, attack category,
        confidence, and TTL expiration.
      - Supports `compact` (AegisOS JSON) and `stix` (STIX 2.1 Bundle).
    """
    now = time.time()
    indicators: List[Dict[str, Any]] = []
    seen_ips: Set[str] = set()
    seen_hashes: Set[str] = set()

    for tc in trapped_clients:
        ip_str = _is_public_or_valid_ip(str(tc.get("client_ip") or ""))
        if not ip_str or ip_str in seen_ips:
            continue
        seen_ips.add(ip_str)
        exp = float(tc.get("expires_at") or (now + default_ttl_sec))
        ttl = max(60, int(exp - now))
        indicators.append(
            {
                "type": "ip",
                "value": ip_str,
                "category": "honeypot_confirmed",
                "confidence": 95,
                "ttl_sec": ttl,
                "expires_at": round(now + ttl, 3),
            }
        )

    for hl in honeypot_logs:
        ip_str = _is_public_or_valid_ip(str(hl.get("client_ip") or ""))
        if ip_str and ip_str not in seen_ips:
            seen_ips.add(ip_str)
            indicators.append(
                {
                    "type": "ip",
                    "value": ip_str,
                    "category": "honeypot_capture",
                    "confidence": 90,
                    "ttl_sec": default_ttl_sec,
                    "expires_at": round(now + default_ttl_sec, 3),
                }
            )
        # Export ONLY a one-way SHA-256 hash of non-empty attack body — zero raw payload/PII!
        body = str(hl.get("body") or "").strip()
        if len(body) >= 12:
            fp = hashlib.sha256(body.encode("utf-8", errors="ignore")).hexdigest()
            if fp not in seen_hashes:
                seen_hashes.add(fp)
                indicators.append(
                    {
                        "type": "payload_sha256",
                        "value": fp,
                        "category": "honeypot_payload_fingerprint",
                        "confidence": 85,
                        "ttl_sec": default_ttl_sec,
                        "expires_at": round(now + default_ttl_sec, 3),
                    }
                )

    if fmt.lower() in ("stix", "stix2", "stix2.1"):
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
        objects: List[Dict[str, Any]] = []
        for ind in indicators:
            exp_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ind["expires_at"]))
            if ind["type"] == "ip":
                is_v6 = ":" in ind["value"]
                pat = f"[{'ipv6-addr' if is_v6 else 'ipv4-addr'}:value = '{ind['value']}']"
            else:
                pat = f"[artifact:hashes.'SHA-256' = '{ind['value']}']"
            objects.append(
                {
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, ind['type'] + ':' + ind['value'])}",
                    "created": now_iso,
                    "modified": now_iso,
                    "valid_from": now_iso,
                    "valid_until": exp_iso,
                    "name": f"AegisOS {ind['category']}",
                    "pattern_type": "stix",
                    "pattern": pat,
                    "confidence": ind["confidence"],
                    "labels": ["malicious-activity", ind["category"]],
                }
            )
        return {
            "type": "bundle",
            "id": f"bundle--{uuid.uuid4()}",
            "spec_version": "2.1",
            "issuer": issuer,
            "generated_at": now_iso,
            "objects": objects,
        }

    return {
        "schema": "aegisos.federated.v1",
        "issuer": issuer,
        "generated_at": round(now, 3),
        "count": len(indicators),
        "indicators": indicators,
    }


class ThreatFeedManager:
    """
    Zero-paid-API open threat-intelligence CIDR/IP blocklist & opt-in federated peer feed manager.
    - Configured via `AEGIS_THREAT_FEEDS` (comma-separated HTTP/HTTPS URLs or local file paths)
    - Opt-in peer AegisOS feeds via `AEGIS_PEER_FEEDS` (comma-separated `url` or `url|hmac_secret` entries)
    - Uses atomic snapshot replacement so concurrent lookups on `/api/v1/inspect` are lock-free & fast
    - Strictly fails open on network/file/signature errors (never drops last known-good snapshot)
    """

    def __init__(
        self,
        sources: Optional[List[str]] = None,
        refresh_interval_sec: float = 3600.0,
        http_timeout_sec: float = 10.0,
        on_block_metric: Optional[Callable[[str], None]] = None,
        *,
        peer_sources: Optional[List[str]] = None,
        peer_hmac_secret: str = "",
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        if sources is None:
            raw = os.getenv("AEGIS_THREAT_FEEDS", "").strip()
            sources = [s.strip() for s in raw.split(",") if s.strip()] if raw else []
        if peer_sources is None:
            raw_peers = os.getenv("AEGIS_PEER_FEEDS", "").strip()
            peer_sources = [s.strip() for s in raw_peers.split(",") if s.strip()] if raw_peers else []
        self.sources: List[str] = list(sources)
        self.peer_sources: List[str] = list(peer_sources)
        self.peer_hmac_secret = peer_hmac_secret or os.getenv("AEGIS_FEDERATED_HMAC_SECRET", "").strip()
        self.refresh_interval_sec = max(10.0, float(refresh_interval_sec))
        self.http_timeout_sec = max(1.0, float(http_timeout_sec))
        self._on_block_metric = on_block_metric
        self._transport = transport

        self._lock = threading.Lock()
        self._exact_ips: Dict[IPAddress, Tuple[str, float]] = {}  # ip -> (source, expires_at or 0)
        self._networks: List[Tuple[IPNetwork, str, float]] = []
        self._payload_hashes: Dict[str, Tuple[str, float]] = {}  # sha256 -> (source, expires_at)
        self._last_refresh_ts: float = 0.0
        self._last_errors: Dict[str, str] = {}
        self._loaded_feeds: int = 0
        self._failed_feeds: int = 0
        self._total_blocks: int = 0
        self._bg_task: Optional[asyncio.Task[Any]] = None

    @property
    def enabled(self) -> bool:
        return bool(self.sources or self.peer_sources)

    def _fetch_source_sync(self, src: str) -> str:
        if src.startswith(("http://", "https://")):
            resp = httpx.get(src, timeout=self.http_timeout_sec, follow_redirects=True, trust_env=False)
            resp.raise_for_status()
            return resp.text
        p = Path(src)
        return p.read_text(encoding="utf-8", errors="ignore")

    async def _fetch_source_async(self, src: str) -> str:
        if src.startswith(("http://", "https://")):
            async with httpx.AsyncClient(
                timeout=self.http_timeout_sec, follow_redirects=True, transport=self._transport, trust_env=False
            ) as client:
                resp = await client.get(src)
                resp.raise_for_status()
                return resp.text
        return await asyncio.to_thread(lambda: Path(src).read_text(encoding="utf-8", errors="ignore"))

    async def _fetch_peer_async(self, peer_spec: str) -> Tuple[str, Dict[str, Any]]:
        url, _, explicit_secret = peer_spec.partition("|")
        url = url.strip()
        secret = explicit_secret.strip() or self.peer_hmac_secret
        async with httpx.AsyncClient(
            timeout=self.http_timeout_sec, follow_redirects=True, transport=self._transport, trust_env=False
        ) as client:
            resp = await client.get(url)
            resp.raise_for_status()
            raw_bytes = resp.content
            if secret:
                sig = resp.headers.get("x-aegis-signature", "")
                if not verify_federated_signature(raw_bytes, sig, secret):
                    raise ValueError("Invalid X-Aegis-Signature HMAC from peer feed")
            parsed = json.loads(raw_bytes.decode("utf-8"))
            return url, parsed

    def _ingest_peer_bundle(
        self,
        src_label: str,
        bundle: Dict[str, Any],
        exact_ips: Dict[IPAddress, Tuple[str, float]],
        networks: List[Tuple[IPNetwork, str, float]],
        payload_hashes: Dict[str, Tuple[str, float]],
    ) -> None:
        now = time.time()
        # Compact AegisOS format
        if isinstance(bundle.get("indicators"), list):
            for ind in bundle["indicators"]:
                if not isinstance(ind, dict):
                    continue
                exp = float(ind.get("expires_at") or (now + float(ind.get("ttl_sec") or 3600)))
                if exp <= now:
                    continue
                itype = str(ind.get("type") or "")
                val = str(ind.get("value") or "").strip()
                if itype == "ip" and val:
                    try:
                        if "/" in val:
                            net = ipaddress.ip_network(val, strict=False)
                            networks.append((net, src_label, exp))
                        else:
                            exact_ips[ipaddress.ip_address(val)] = (src_label, exp)
                    except ValueError:
                        continue
                elif itype == "payload_sha256" and len(val) == 64:
                    payload_hashes[val.lower()] = (src_label, exp)
            return

        # STIX 2.1 Bundle format
        if bundle.get("type") == "bundle" and isinstance(bundle.get("objects"), list):
            for obj in bundle["objects"]:
                if not isinstance(obj, dict) or obj.get("type") != "indicator":
                    continue
                pat = str(obj.get("pattern") or "")
                exp = now + 3600.0
                if obj.get("valid_until"):
                    try:
                        t_struct = time.strptime(str(obj["valid_until"]).split(".")[0].rstrip("Z"), "%Y-%m-%dT%H:%M:%S")
                        exp = float(time.mktime(t_struct))
                    except Exception:
                        pass
                if exp <= now:
                    continue
                if "ipv4-addr:value = '" in pat or "ipv6-addr:value = '" in pat:
                    val = pat.split("= '", 1)[1].split("'", 1)[0].strip()
                    try:
                        exact_ips[ipaddress.ip_address(val)] = (src_label, exp)
                    except ValueError:
                        continue
                elif "SHA-256' = '" in pat:
                    val = pat.split("SHA-256' = '", 1)[1].split("'", 1)[0].strip().lower()
                    if len(val) == 64:
                        payload_hashes[val] = (src_label, exp)

    def refresh_sync(self) -> Dict[str, Any]:
        """Synchronously refreshes configured CIDR feeds (local files or HTTP URLs) and swaps atomically."""
        if not self.sources:
            return self.get_stats()

        new_exact: Dict[IPAddress, Tuple[str, float]] = {}
        new_nets: List[Tuple[IPNetwork, str, float]] = []
        errors: Dict[str, str] = {}
        succeeded = 0

        for src in self.sources:
            try:
                raw = self._fetch_source_sync(src)
                ips, nets = parse_cidr_lines(raw)
                for ip in ips:
                    new_exact.setdefault(ip, (src, 0.0))
                for net in nets:
                    new_nets.append((net, src, 0.0))
                succeeded += 1
            except Exception as exc:
                errors[src] = str(exc)
                logger.warning("Threat feed fetch failed (fail-open) for %s: %s", src, exc)

        with self._lock:
            self._last_errors = errors
            self._loaded_feeds = succeeded
            self._failed_feeds = len(errors)
            if succeeded > 0:
                self._exact_ips = new_exact
                self._networks = new_nets
                self._last_refresh_ts = time.time()
        return self.get_stats()

    async def refresh_async(self) -> Dict[str, Any]:
        """Asynchronously refreshes both static CIDR feeds and HMAC-verified peer AegisOS feeds."""
        if not self.sources and not self.peer_sources:
            return self.get_stats()

        new_exact: Dict[IPAddress, Tuple[str, float]] = {}
        new_nets: List[Tuple[IPNetwork, str, float]] = []
        new_hashes: Dict[str, Tuple[str, float]] = {}
        errors: Dict[str, str] = {}
        succeeded = 0

        for src in self.sources:
            try:
                raw = await self._fetch_source_async(src)
                ips, nets = parse_cidr_lines(raw)
                for ip in ips:
                    new_exact.setdefault(ip, (src, 0.0))
                for net in nets:
                    new_nets.append((net, src, 0.0))
                succeeded += 1
            except Exception as exc:
                errors[src] = str(exc)
                logger.warning("Threat feed fetch failed (fail-open) for %s: %s", src, exc)

        for peer_spec in self.peer_sources:
            label = peer_spec.split("|", 1)[0].strip()
            try:
                url, bundle = await self._fetch_peer_async(peer_spec)
                self._ingest_peer_bundle(f"peer:{url}", bundle, new_exact, new_nets, new_hashes)
                succeeded += 1
            except Exception as exc:
                errors[label] = str(exc)
                logger.warning("Peer threat feed fetch failed (fail-open) for %s: %s", label, exc)

        with self._lock:
            self._last_errors = errors
            self._loaded_feeds = succeeded
            self._failed_feeds = len(errors)
            if succeeded > 0:
                self._exact_ips = new_exact
                self._networks = new_nets
                self._payload_hashes = new_hashes
                self._last_refresh_ts = time.time()
        return self.get_stats()

    def start_background_refresh(self) -> None:
        if not self.enabled or self._bg_task is not None:
            return

        async def _loop() -> None:
            while True:
                try:
                    await self.refresh_async()
                except Exception as exc:
                    logger.warning("Background threat-feed refresh error: %s", exc)
                await asyncio.sleep(self.refresh_interval_sec)

        self._bg_task = asyncio.create_task(_loop())

    async def stop(self) -> None:
        if self._bg_task is not None:
            self._bg_task.cancel()
            try:
                await self._bg_task
            except asyncio.CancelledError:
                pass
            self._bg_task = None

    def check_ip(self, client_ip: str) -> Optional[ThreatFeedHit]:
        """Fast IPv4/IPv6 lookup against exact-IP hash table and compiled CIDR ranges with TTL check."""
        exact = self._exact_ips
        nets = self._networks
        if not exact and not nets:
            return None
        try:
            addr = ipaddress.ip_address((client_ip or "").strip())
        except ValueError:
            return None

        now = time.time()
        hit_entry = exact.get(addr)
        if hit_entry is not None:
            src, exp = hit_entry
            if exp == 0.0 or exp > now:
                self._total_blocks += 1
                if self._on_block_metric is not None:
                    self._on_block_metric(src)
                return ThreatFeedHit(
                    ip=str(addr),
                    matched_entry=str(addr),
                    feed_source=src,
                    reason=f"Client IP {addr} matched threat-intelligence blocklist ({src})",
                )

        for net, src, exp in nets:
            if exp != 0.0 and exp <= now:
                continue
            if addr.version == net.version and addr in net:
                self._total_blocks += 1
                if self._on_block_metric is not None:
                    self._on_block_metric(src)
                return ThreatFeedHit(
                    ip=str(addr),
                    matched_entry=str(net),
                    feed_source=src,
                    reason=f"Client IP {addr} matched threat-intelligence CIDR {net} ({src})",
                )
        return None

    def check_payload_fingerprint(self, body_preview: str) -> Optional[ThreatFeedHit]:
        """Checks SHA-256 fingerprint of non-empty payloads against federated peer indicator hashes."""
        hashes = self._payload_hashes
        if not hashes or not body_preview or len(body_preview) < 12:
            return None
        fp = hashlib.sha256(body_preview.strip().encode("utf-8", errors="ignore")).hexdigest()
        entry = hashes.get(fp)
        if entry is None:
            return None
        src, exp = entry
        if exp != 0.0 and exp <= time.time():
            return None
        self._total_blocks += 1
        if self._on_block_metric is not None:
            self._on_block_metric(src)
        return ThreatFeedHit(
            ip="",
            matched_entry=fp[:16],
            feed_source=src,
            reason=f"Payload SHA-256 matched federated peer indicator ({src})",
            indicator_type="payload_sha256",
        )

    async def refresh_all(self) -> Dict[str, Any]:
        return await self.refresh_async()

    def stats(self) -> Dict[str, Any]:
        return self.get_stats()

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "enabled": self.enabled,
                "sources": list(self.sources),
                "peer_sources": [p.split("|", 1)[0] for p in self.peer_sources],
                "loaded_feeds": self._loaded_feeds,
                "failed_feeds": self._failed_feeds,
                "exact_ip_count": len(self._exact_ips),
                "cidr_count": len(self._networks),
                "payload_hash_count": len(self._payload_hashes),
                "total_blocks": self._total_blocks,
                "last_refresh_ts": self._last_refresh_ts,
                "errors": dict(self._last_errors),
            }
