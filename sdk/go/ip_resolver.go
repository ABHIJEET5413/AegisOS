package aegis

import (
	"net"
	"net/http"
	"strings"
)

// ParseTrustedProxies compiles a slice of IP or CIDR strings into []*net.IPNet.
func ParseTrustedProxies(entries []string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(entries))
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			_, ipNet, err := net.ParseCIDR(s)
			if err == nil && ipNet != nil {
				out = append(out, ipNet)
			}
			continue
		}
		ip := net.ParseIP(normalizeIP(s))
		if ip == nil {
			continue
		}
		if v4 := ip.To4(); v4 != nil {
			out = append(out, &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)})
		} else {
			out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)})
		}
	}
	return out
}

func normalizeIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "127.0.0.1"
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	if idx := strings.IndexByte(s, '%'); idx > 0 {
		s = s[:idx]
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return s
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}

func ipTrusted(ipStr string, nets []*net.IPNet) bool {
	if len(nets) == 0 {
		return false
	}
	ip := net.ParseIP(normalizeIP(ipStr))
	if ip == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// ResolveClientIP securely resolves the real client IP without allowing header spoofing:
//   - When trustProxy is false (default), ignores X-Forwarded-For & X-Aegis-Client-Ip completely.
//   - When trustProxy is true, trusts forwarded headers ONLY when peer RemoteAddr matches trustedCIDRs.
//   - Walks X-Forwarded-For from right to left, stopping at the first untrusted hop.
func ResolveClientIP(remoteAddr string, headers http.Header, trustProxy bool, trustedCIDRs []*net.IPNet) string {
	peerIP := normalizeIP(remoteAddr)
	if !trustProxy || len(trustedCIDRs) == 0 || !ipTrusted(peerIP, trustedCIDRs) {
		return peerIP
	}

	if aegisHdr := strings.TrimSpace(headers.Get("X-Aegis-Client-Ip")); aegisHdr != "" {
		cand := normalizeIP(aegisHdr)
		if net.ParseIP(cand) != nil {
			return cand
		}
	}

	if xff := headers.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		hops := make([]string, 0, len(parts))
		for _, p := range parts {
			cand := normalizeIP(p)
			if net.ParseIP(cand) != nil {
				hops = append(hops, cand)
			}
		}
		for i := len(hops) - 1; i >= 0; i-- {
			if !ipTrusted(hops[i], trustedCIDRs) {
				return hops[i]
			}
		}
		if len(hops) > 0 {
			return hops[0]
		}
	}

	return peerIP
}
