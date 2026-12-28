package ipresolver

import (
	"net"
	"net/http"
	"strings"
)

// NormalizeIP strips IPv4-mapped IPv6 prefixes, brackets, ports, and zone IDs.
func NormalizeIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "127.0.0.1"
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.Trim(s, "[]")
	if idx := strings.IndexByte(s, '%'); idx > 0 {
		s = s[:idx]
	}
	if strings.HasPrefix(strings.ToLower(s), "::ffff:") {
		s = s[7:]
	}
	return s
}

// ParseTrustedProxies compiles CIDR blocks and individual IPs into net.IPNet entries.
func ParseTrustedProxies(entries []string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(entries))
	for _, raw := range entries {
		e := strings.TrimSpace(raw)
		if e == "" {
			continue
		}
		if !strings.Contains(e, "/") {
			ip := net.ParseIP(NormalizeIP(e))
			if ip == nil {
				continue
			}
			if v4 := ip.To4(); v4 != nil {
				out = append(out, &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)})
			} else {
				out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)})
			}
			continue
		}
		_, ipNet, err := net.ParseCIDR(e)
		if err == nil && ipNet != nil {
			out = append(out, ipNet)
		}
	}
	return out
}

func isTrusted(ipStr string, cidrs []*net.IPNet) bool {
	if len(cidrs) == 0 {
		return false
	}
	ip := net.ParseIP(NormalizeIP(ipStr))
	if ip == nil {
		return false
	}
	for _, n := range cidrs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// ResolveEdgeClientIP prevents X-Forwarded-For / X-Aegis-Client-Ip spoofing by only trusting
// XFF hops right-to-left when the immediate socket peer is in `trustedCIDRs`.
func ResolveEdgeClientIP(r *http.Request, trustedCIDRs []*net.IPNet) string {
	peerIP := NormalizeIP(r.RemoteAddr)
	if len(trustedCIDRs) == 0 || !isTrusted(peerIP, trustedCIDRs) {
		return peerIP
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		rawHops := strings.Split(xff, ",")
		hops := make([]string, 0, len(rawHops))
		for _, h := range rawHops {
			clean := NormalizeIP(h)
			if net.ParseIP(clean) != nil {
				hops = append(hops, clean)
			}
		}
		for i := len(hops) - 1; i >= 0; i-- {
			if !isTrusted(hops[i], trustedCIDRs) {
				return hops[i]
			}
		}
		if len(hops) > 0 {
			return hops[0]
		}
	}
	return peerIP
}
