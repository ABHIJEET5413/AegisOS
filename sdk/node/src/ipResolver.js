'use strict';

const net = require('node:net');

function normalizeIp(raw) {
  if (!raw) return '127.0.0.1';
  let ip = String(raw).trim();
  if (ip.startsWith('::ffff:')) {
    ip = ip.slice(7);
  }
  // Strip IPv6 zone index if present
  const pct = ip.indexOf('%');
  if (pct > 0) ip = ip.slice(0, pct);
  return ip;
}

function ipv4ToInt(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let val = 0;
  for (const p of parts) {
    const n = Number(p);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    val = ((val << 8) | n) >>> 0;
  }
  return val;
}

function ipMatchesEntry(ip, cidrOrIp) {
  const cleanIp = normalizeIp(ip);
  const entry = String(cidrOrIp || '').trim();
  if (!entry) return false;
  if (!entry.includes('/')) {
    return cleanIp === normalizeIp(entry);
  }
  const [netIpRaw, prefixRaw] = entry.split('/');
  const netIp = normalizeIp(netIpRaw);
  const prefix = Number(prefixRaw);
  if (net.isIPv4(cleanIp) && net.isIPv4(netIp) && Number.isInteger(prefix) && prefix >= 0 && prefix <= 32) {
    const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
    const ipInt = ipv4ToInt(cleanIp);
    const netInt = ipv4ToInt(netIp);
    return ipInt !== null && netInt !== null && (ipInt & mask) === (netInt & mask);
  }
  if (net.isIPv6(cleanIp) && net.isIPv6(netIp) && prefix === 128) {
    return cleanIp === netIp;
  }
  return false;
}

function ipMatchesCidrList(ip, trustedProxies) {
  if (!Array.isArray(trustedProxies) || trustedProxies.length === 0) return false;
  for (const entry of trustedProxies) {
    if (ipMatchesEntry(ip, entry)) return true;
  }
  return false;
}

/**
 * Anti-IP-spoofing client address resolver:
 *  - Defaults to peer socket remoteAddress when trustProxy is false OR peer is not in trustedProxies.
 *  - When trustProxy is true AND peer socket is trusted, parses X-Forwarded-For from RIGHT to LEFT,
 *    skipping trusted proxy hops and returning the first untrusted external client IP.
 */
function resolveClientIp(remoteAddress, headers = {}, { trustProxy = false, trustedProxies = [] } = {}) {
  const peerIp = normalizeIp(remoteAddress);
  if (!trustProxy || !ipMatchesCidrList(peerIp, trustedProxies)) {
    return peerIp;
  }

  const xffRaw = headers['x-forwarded-for'] || headers['X-Forwarded-For'];
  if (xffRaw) {
    const hops = String(Array.isArray(xffRaw) ? xffRaw.join(',') : xffRaw)
      .split(',')
      .map((h) => normalizeIp(h))
      .filter((h) => net.isIP(h) !== 0);

    // Walk right-to-left (closest to our edge first) and stop at first untrusted hop
    for (let i = hops.length - 1; i >= 0; i--) {
      if (!ipMatchesCidrList(hops[i], trustedProxies)) {
        return hops[i];
      }
    }
    if (hops.length > 0) {
      return hops[0];
    }
  }

  // Only honor X-Aegis-Client-Ip when received strictly from a trusted gateway/proxy peer
  const aegisHdr = headers['x-aegis-client-ip'] || headers['X-Aegis-Client-Ip'];
  if (aegisHdr) {
    const candidate = normalizeIp(Array.isArray(aegisHdr) ? aegisHdr[0] : aegisHdr);
    if (net.isIP(candidate) !== 0) {
      return candidate;
    }
  }

  return peerIp;
}

module.exports = { normalizeIp, ipMatchesCidrList, resolveClientIp };
