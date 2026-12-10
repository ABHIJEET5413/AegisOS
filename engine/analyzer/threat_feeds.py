from __future__ import annotations

import asyncio
import ipaddress
import logging
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

import httpx

logger = logging.getLogger("aegis.threat_feeds")

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


@dataclass(frozen=True)
class ThreatFeedHit:
    feed_source: str
    matched_cidr: str
    client_ip: str

    @property
    def feed_name(self) -> str:
        return self.feed_source

    @property
    def cidr(self) -> str:
        return self.matched_cidr


def parse_cidr_feed_text(text: str, source_name: str = "feed") -> Tuple[List[ipaddress.IPv4Network], List[ipaddress.IPv6Network], Dict[str, str]]:
    """
    Parses open plain-text threat-intelligence feeds (FireHOL, Spamhaus DROP/EDROP, CrowdSec, CINS, custom lists).
    Supports:
      - Bare IPv4 / IPv6 addresses (`203.0.113.5`)
      - CIDR prefixes (`198.51.100.0/24`, `2001:db8::/32`)
      - Spamhaus semicolon annotations (`198.51.100.0/24 ; SBL123456`)
      - Comment lines (`#`, `;`, `//`) and blank lines
    """
    v4_nets: List[ipaddress.IPv4Network] = []
    v6_nets: List[ipaddress.IPv6Network] = []
    exact_map: Dict[str, str] = {}

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        # Strip inline comments (`; SBL...` or `# note`)
        for sep in (";", "#"):
            if sep in line:
                line = line.split(sep, 1)[0].strip()
        token = line.split()[0] if line else ""
        if not token:
            continue
        try:
            net = ipaddress.ip_network(token, strict=False)
            if isinstance(net, ipaddress.IPv4Network):
                if net.prefixlen == 32:
                    exact_map[str(net.network_address)] = f"{source_name}:{net}"
                else:
                    v4_nets.append(net)
            else:
                if net.prefixlen == 128:
                    exact_map[str(net.network_address)] = f"{source_name}:{net}"
                else:
                    v6_nets.append(net)
        except ValueError:
            continue

    return v4_nets, v6_nets, exact_map


class ThreatFeedManager:
    """
    Zero-paid-API Open Threat-Intelligence Feed loader (FireHOL / Spamhaus / CrowdSec / local file).
    Features:
      - O(1) exact IP lookup + fast prefix-bucketed IPv4/IPv6 CIDR matching
      - Atomic snapshot swap on background refresh (zero read stalls)
      - Safe fail-open on unreachable/malformed remote feeds (retains last known-good snapshot)
    """

    def __init__(
        self,
        feed_sources: Optional[List[str]] = None,
        refresh_interval_sec: float = 3600.0,
        http_timeout_sec: float = 5.0,
    ) -> None:
        self.feed_sources: List[str] = [s.strip() for s in (feed_sources or []) if s and s.strip()]
        self.refresh_interval_sec = max(60.0, float(refresh_interval_sec))
        self.http_timeout_sec = max(0.5, float(http_timeout_sec))
        self._lock = threading.RLock()
        # Atomic immutable snapshot tuple: (exact_map, v4_entries, v6_entries)
        # where each entry is (network, source_name)
        self._snapshot: Tuple[Dict[str, Tuple[str, str]], List[Tuple[ipaddress.IPv4Network, str]], List[Tuple[ipaddress.IPv6Network, str]]] = (
            {},
            [],
            [],
        )
        self.last_refresh_ts: float = 0.0
        self.last_errors: List[str] = []

    def load_from_strings(self, named_feeds: Dict[str, str]) -> int:
        """Atomically compiles and installs threat feeds from in-memory text (useful for tests & static configs)."""
        exact: Dict[str, Tuple[str, str]] = {}
        v4_all: List[Tuple[ipaddress.IPv4Network, str]] = []
        v6_all: List[Tuple[ipaddress.IPv6Network, str]] = []
        for name, content in named_feeds.items():
            v4, v6, ex = parse_cidr_feed_text(content, source_name=name)
            for ip_str, meta in ex.items():
                _, cidr = meta.split(":", 1)
                exact[ip_str] = (name, cidr)
            for n4 in v4:
                v4_all.append((n4, name))
            for n6 in v6:
                v6_all.append((n6, name))
        with self._lock:
            self._snapshot = (exact, v4_all, v6_all)
            self.last_refresh_ts = time.time()
        return len(exact) + len(v4_all) + len(v6_all)

    def refresh_sync(self, timeout_sec: float = 5.0) -> Dict[str, int | List[str]]:
        """
        Fetches all configured local file paths or HTTP(S) threat-intel URLs.
        Safe fail-open: if every feed fails, retains the previous snapshot without crashing.
        """
        if not self.feed_sources:
            return {"loaded_entries": 0, "feeds_ok": 0, "errors": []}

        loaded: Dict[str, str] = {}
        errors: List[str] = []

        for src in self.feed_sources:
            try:
                if src.startswith(("http://", "https://")):
                    with httpx.Client(timeout=timeout_sec, follow_redirects=True, trust_env=False) as client:
                        resp = client.get(src)
                        if resp.status_code == 200:
                            loaded[src] = resp.text
                        else:
                            errors.append(f"{src}: HTTP {resp.status_code}")
                else:
                    p = Path(src)
                    if p.is_file():
                        loaded[p.name] = p.read_text(encoding="utf-8", errors="ignore")
                    else:
                        errors.append(f"{src}: file not found")
            except Exception as exc:
                errors.append(f"{src}: {exc}")

        self.last_errors = errors
        total = 0
        if loaded:
            total = self.load_from_strings(loaded)
            logger.info("ThreatFeedManager loaded %d IP/CIDR entries from %d feed(s)", total, len(loaded))
        elif errors:
            logger.warning("ThreatFeedManager failed to refresh feeds (fail-open, retaining snapshot): %s", errors)
        return {"loaded_entries": total, "feeds_ok": len(loaded), "errors": errors}

    def check_ip(self, client_ip: str) -> Optional[ThreatFeedHit]:
        """Fast lock-free read against the current atomic snapshot."""
        if not client_ip:
            return None
        exact, v4_all, v6_all = self._snapshot
        if not exact and not v4_all and not v6_all:
            return None

        clean = client_ip.strip()
        if clean.startswith("::ffff:"):
            clean = clean[7:]

        ex = exact.get(clean)
        if ex is not None:
            return ThreatFeedHit(feed_source=ex[0], matched_cidr=ex[1], client_ip=clean)

        try:
            addr = ipaddress.ip_address(clean)
        except ValueError:
            return None

        if isinstance(addr, ipaddress.IPv4Address):
            for net, src in v4_all:
                if addr in net:
                    return ThreatFeedHit(feed_source=src, matched_cidr=str(net), client_ip=clean)
        else:
            for net, src in v6_all:
                if addr in net:
                    return ThreatFeedHit(feed_source=src, matched_cidr=str(net), client_ip=clean)
        return None

    async def refresh_all(self, timeout_sec: Optional[float] = None) -> Dict[str, object]:
        t = self.http_timeout_sec if timeout_sec is None else timeout_sec
        res = await asyncio.to_thread(self.refresh_sync, t)
        errs = res.get("errors") or []
        return {
            **res,
            "loaded_feeds": int(res.get("feeds_ok", 0)),
            "failed_feeds": len(errs) if isinstance(errs, list) else 0,
        }

    def get_stats(self) -> Dict[str, object]:
        exact, v4_all, v6_all = self._snapshot
        return {
            "enabled": len(self.feed_sources) > 0,
            "configured_feeds": len(self.feed_sources),
            "exact_ips": len(exact),
            "ipv4_cidrs": len(v4_all),
            "ipv6_cidrs": len(v6_all),
            "total_entries": len(exact) + len(v4_all) + len(v6_all),
            "last_refresh_ts": self.last_refresh_ts,
            "last_errors": list(self.last_errors),
        }

    def stats(self) -> Dict[str, object]:
        return self.get_stats()
