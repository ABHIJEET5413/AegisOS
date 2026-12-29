package ipresolver

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestResolveEdgeClientIPAntiSpoofingAndIPv6(t *testing.T) {
	// 1. Untrusted peer: spoofed X-Forwarded-For MUST be completely ignored
	trusted := ParseTrustedProxies([]string{"10.0.0.0/8", "172.16.0.0/12", "::1"})
	reqSpoof := httptest.NewRequest(http.MethodGet, "/", nil)
	reqSpoof.RemoteAddr = "198.51.100.25:43210"
	reqSpoof.Header.Set("X-Forwarded-For", "1.2.3.4, 5.6.7.8")
	if got := ResolveEdgeClientIP(reqSpoof, trusted); got != "198.51.100.25" {
		t.Fatalf("spoofed XFF trusted from untrusted peer: got %q", got)
	}

	// 2. Trusted proxy chain: walks right-to-left skipping trusted hops and ignoring attacker's leading spoof
	reqChain := httptest.NewRequest(http.MethodGet, "/", nil)
	reqChain.RemoteAddr = "10.0.1.5:5555"
	reqChain.Header.Set("X-Forwarded-For", "8.8.8.8, 203.0.113.77, 172.16.4.2")
	if got := ResolveEdgeClientIP(reqChain, trusted); got != "203.0.113.77" {
		t.Fatalf("expected 203.0.113.77 from right-to-left walk, got %q", got)
	}

	// 3. IPv4-mapped IPv6 and bracketed IPv6 normalization
	if got := NormalizeIP("[::ffff:192.0.2.10]:8080"); got != "192.0.2.10" {
		t.Fatalf("expected normalized IPv4 192.0.2.10, got %q", got)
	}
	reqV6 := httptest.NewRequest(http.MethodGet, "/", nil)
	reqV6.RemoteAddr = "[::1]:9999"
	reqV6.Header.Set("X-Forwarded-For", "2001:db8::42")
	if got := ResolveEdgeClientIP(reqV6, trusted); got != "2001:db8::42" {
		t.Fatalf("expected IPv6 client 2001:db8::42, got %q", got)
	}
}
