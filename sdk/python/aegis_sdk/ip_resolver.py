from __future__ import annotations

import ipaddress
from typing import Dict, Iterable, List, Union

IpNet = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


def normalize_ip(raw: str) -> str:
    ip = (raw or "127.0.0.1").strip()
    if ip.startswith("::ffff:"):
        ip = ip[7:]
    if "%" in ip:
        ip = ip.split("%", 1)[0]
    return ip


def compile_trusted_proxies(entries: Iterable[str]) -> List[IpNet]:
    nets: List[IpNet] = []
    for raw in entries or []:
        text = str(raw).strip()
        if not text:
            continue
        try:
            nets.append(ipaddress.ip_network(normalize_ip(text), strict=False))
        except ValueError:
            continue
    return nets


def ip_matches_trusted(ip_str: str, networks: List[IpNet]) -> bool:
    if not networks:
        return False
    try:
        addr = ipaddress.ip_address(normalize_ip(ip_str))
    except ValueError:
        return False
    return any(addr in net for net in networks)


def resolve_client_ip(
    peer_ip: str,
    headers: Dict[str, str],
    *,
    trust_proxy: bool = False,
    trusted_networks: List[IpNet] | None = None,
) -> str:
    """
    Anti-IP-spoofing client address resolver:
      - Returns peer socket IP whenever trust_proxy is False or peer is not in trusted_networks.
      - When trust_proxy is True and peer is trusted, scans X-Forwarded-For RIGHT-TO-LEFT
        and stops at the first hop outside trusted_networks.
    """
    clean_peer = normalize_ip(peer_ip)
    nets = trusted_networks or []
    if not trust_proxy or not ip_matches_trusted(clean_peer, nets):
        return clean_peer

    xff = headers.get("x-forwarded-for", "")
    if xff:
        hops: List[str] = []
        for part in xff.split(","):
            cand = normalize_ip(part)
            try:
                ipaddress.ip_address(cand)
                hops.append(cand)
            except ValueError:
                continue
        for hop in reversed(hops):
            if not ip_matches_trusted(hop, nets):
                return hop
        if hops:
            return hops[0]

    aegis_hdr = headers.get("x-aegis-client-ip", "")
    if aegis_hdr:
        cand = normalize_ip(aegis_hdr)
        try:
            ipaddress.ip_address(cand)
            return cand
        except ValueError:
            pass

    return clean_peer
