// Package aegis provides zero-dependency autonomous cyber-immune WAF, Shadow Honeypot
// deception, safe HTTP response caching, and sliding-window rate-limiting middleware
// for Go standard net/http applications (http.ServeMux, chi, gorilla/mux, gin, echo).
//
// Key production guarantees:
//   - Zero external Go dependencies (standard library only, RE2 O(n) ReDoS-immune regex engine)
//   - Sub-millisecond fast-path overhead (~0.13 ms/op) with 128 KB default streaming body peek
//     (multi-MB request payloads stream unmodified via io.MultiReader)
//   - Secure anti-IP-spoofing: TrustProxy defaults to false; behind proxies X-Forwarded-For is
//     resolved right-to-left across explicit TrustedProxies CIDRs
//   - Private-data-safe HTTP caching respecting Authorization, Cookie, Set-Cookie, Cache-Control, and Vary
//   - Native RFC 6455 ws:// and wss:// TLS control-plane client for real-time rule hot-push
//   - Preserves http.Flusher (SSE), http.Hijacker (WebSocket), and http.ResponseController Unwrap()
//
// Full documentation: https://abhijeet5413.github.io/AegisOS/
package aegis
