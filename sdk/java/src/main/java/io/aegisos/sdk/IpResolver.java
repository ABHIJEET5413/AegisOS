package io.aegisos.sdk;

import jakarta.servlet.http.HttpServletRequest;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;

/**
 * Anti-IP-spoofing resolver matching Node/Python/Go AegisOS SDKs:
 *   - Default trustProxy=false returns the socket remoteAddr untouched (ignores spoofed XFF & X-Aegis-Client-Ip).
 *   - When trustProxy=true and remoteAddr is inside trustedProxies CIDRs, walks X-Forwarded-For right-to-left.
 */
public final class IpResolver {
    private final boolean trustProxy;
    private final List<CidrBlock> trusted;

    public IpResolver(boolean trustProxy, List<String> trustedProxies) {
        this.trustProxy = trustProxy;
        this.trusted = new ArrayList<>();
        if (trustedProxies != null) {
            for (String entry : trustedProxies) {
                CidrBlock block = CidrBlock.parse(entry);
                if (block != null) this.trusted.add(block);
            }
        }
    }

    public String resolve(HttpServletRequest req) {
        String peer = normalizeIp(req.getRemoteAddr());
        if (!trustProxy || trusted.isEmpty() || !isTrusted(peer)) {
            return peer;
        }
        String aegisIp = req.getHeader("X-Aegis-Client-Ip");
        if (aegisIp != null && !aegisIp.isBlank() && isValidIp(normalizeIp(aegisIp))) {
            return normalizeIp(aegisIp);
        }
        String xff = req.getHeader("X-Forwarded-For");
        if (xff != null && !xff.isBlank()) {
            String[] raw = xff.split(",");
            List<String> hops = new ArrayList<>();
            for (String h : raw) {
                String clean = normalizeIp(h);
                if (isValidIp(clean)) hops.add(clean);
            }
            for (int i = hops.size() - 1; i >= 0; i--) {
                if (!isTrusted(hops.get(i))) {
                    return hops.get(i);
                }
            }
            if (!hops.isEmpty()) return hops.get(0);
        }
        return peer;
    }

    private boolean isTrusted(String ip) {
        byte[] bytes = parseIpBytes(ip);
        if (bytes == null) return false;
        for (CidrBlock c : trusted) {
            if (c.contains(bytes)) return true;
        }
        return false;
    }

    public static String normalizeIp(String raw) {
        if (raw == null || raw.isBlank()) return "127.0.0.1";
        String s = raw.trim();
        if (s.startsWith("[") && s.contains("]")) {
            s = s.substring(1, s.indexOf(']'));
        }
        int pct = s.indexOf('%');
        if (pct > 0) s = s.substring(0, pct);
        if (s.toLowerCase().startsWith("::ffff:")) s = s.substring(7);
        return s;
    }

    private static boolean isValidIp(String ip) {
        return parseIpBytes(ip) != null;
    }

    private static byte[] parseIpBytes(String ip) {
        if (ip == null || ip.isBlank()) return null;
        // Reject hostnames so InetAddress never triggers DNS lookups on hot path
        if (!ip.matches("^[0-9a-fA-F:.]+$")) return null;
        try {
            return InetAddress.getByName(ip).getAddress();
        } catch (Exception e) {
            return null;
        }
    }

    private record CidrBlock(byte[] network, int prefixBits) {
        static CidrBlock parse(String raw) {
            if (raw == null || raw.isBlank()) return null;
            String s = raw.trim();
            int slash = s.indexOf('/');
            String ipPart = slash > 0 ? s.substring(0, slash) : s;
            byte[] bytes = parseIpBytes(normalizeIp(ipPart));
            if (bytes == null) return null;
            int maxBits = bytes.length * 8;
            int pfx = maxBits;
            if (slash > 0) {
                try {
                    pfx = Integer.parseInt(s.substring(slash + 1).trim());
                } catch (NumberFormatException e) {
                    return null;
                }
            }
            if (pfx < 0 || pfx > maxBits) return null;
            return new CidrBlock(bytes, pfx);
        }

        boolean contains(byte[] candidate) {
            if (candidate.length != network.length) return false;
            int fullBytes = prefixBits / 8;
            int remBits = prefixBits % 8;
            for (int i = 0; i < fullBytes; i++) {
                if (candidate[i] != network[i]) return false;
            }
            if (remBits > 0) {
                int mask = (0xFF << (8 - remBits)) & 0xFF;
                return (candidate[fullBytes] & mask) == (network[fullBytes] & mask);
            }
            return true;
        }
    }
}
