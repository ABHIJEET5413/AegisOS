package aegis

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAntiIPSpoofing(t *testing.T) {
	hdrs := http.Header{}
	hdrs.Set("X-Forwarded-For", "10.0.0.1")
	hdrs.Set("X-Aegis-Client-Ip", "192.168.1.9")

	// Default trustProxy=false ignores spoofed forwarded headers
	if got := ResolveClientIP("203.0.113.50:54321", hdrs, false, nil); got != "203.0.113.50" {
		t.Fatalf("expected 203.0.113.50, got %s", got)
	}

	trusted := ParseTrustedProxies([]string{"10.0.0.0/8", "127.0.0.1/32"})
	// Untrusted peer cannot spoof headers even when trustProxy=true
	if got := ResolveClientIP("198.51.100.77:1234", hdrs, true, trusted); got != "198.51.100.77" {
		t.Fatalf("expected 198.51.100.77, got %s", got)
	}

	// Trusted proxy peer: walks X-Forwarded-For right-to-left and stops at first untrusted hop
	xffHdrs := http.Header{}
	xffHdrs.Set("X-Forwarded-For", "9.9.9.9, 198.51.100.22, 10.0.0.2")
	if got := ResolveClientIP("10.0.0.5:443", xffHdrs, true, trusted); got != "198.51.100.22" {
		t.Fatalf("expected 198.51.100.22, got %s", got)
	}
}

func TestSafeHTTPResponseCache(t *testing.T) {
	cache := NewResponseCache(100, 1024, 500, nil)
	cache.SetRouteCaching("/api/v1/catalog", 30*time.Second, true)

	// Requests with Authorization, Cookie, or no-store must NEVER be cached
	authHdr := http.Header{"Authorization": []string{"Bearer secret"}}
	if ttl := cache.GetTTLForRequest(http.MethodGet, "/api/v1/catalog", authHdr); ttl != 0 {
		t.Fatalf("expected 0 TTL for Authorization request, got %v", ttl)
	}
	cookieHdr := http.Header{"Cookie": []string{"sid=abc"}}
	if ttl := cache.GetTTLForRequest(http.MethodGet, "/api/v1/catalog", cookieHdr); ttl != 0 {
		t.Fatalf("expected 0 TTL for Cookie request, got %v", ttl)
	}
	if ttl := cache.GetTTLForRequest(http.MethodGet, "/api/v1/catalog", http.Header{}); ttl == 0 {
		t.Fatalf("expected positive TTL for public GET request")
	}

	// Responses with Set-Cookie or Cache-Control: private must NEVER be cached
	if ok := cache.Set(http.MethodGet, "/api/v1/catalog", 200, http.Header{"Set-Cookie": []string{"sid=1"}}, []byte(`{"ok":true}`), 30*time.Second, http.Header{}); ok {
		t.Fatalf("Set-Cookie response must not be cached")
	}
	if ok := cache.Set(http.MethodGet, "/api/v1/catalog", 200, http.Header{"Cache-Control": []string{"private, max-age=60"}}, []byte(`{"u":"a"}`), 30*time.Second, http.Header{}); ok {
		t.Fatalf("Cache-Control: private response must not be cached")
	}

	// Vary isolation
	enReq := http.Header{"Accept-Language": []string{"en-US"}}
	frReq := http.Header{"Accept-Language": []string{"fr-FR"}}
	if ok := cache.Set(http.MethodGet, "/api/v1/catalog", 200, http.Header{"Vary": []string{"Accept-Language"}}, []byte(`{"lang":"en"}`), 30*time.Second, enReq); !ok {
		t.Fatalf("expected Vary response to cache")
	}
	if _, _, _, hit := cache.Get(http.MethodGet, "/api/v1/catalog", frReq); hit {
		t.Fatalf("expected Vary miss for fr-FR")
	}
	if _, _, body, hit := cache.Get(http.MethodGet, "/api/v1/catalog", enReq); !hit || string(body) != `{"lang":"en"}` {
		t.Fatalf("expected Vary hit for en-US")
	}

	// Byte-accurate LRU eviction (maxMemoryBytes=500)
	cache.Set(http.MethodGet, "/a", 200, http.Header{}, bytes.Repeat([]byte("a"), 300), 30*time.Second, http.Header{})
	cache.Set(http.MethodGet, "/b", 200, http.Header{}, bytes.Repeat([]byte("b"), 300), 30*time.Second, http.Header{})
	_, _, _, memBytes, _ := cache.Stats()
	if memBytes > 500 {
		t.Fatalf("cache memory %d exceeded budget 500", memBytes)
	}
	if _, _, _, hit := cache.Get(http.MethodGet, "/a", http.Header{}); hit {
		t.Fatalf("expected /a evicted under byte LRU budget")
	}
}

func TestCanonicalizationAndRuleCache(t *testing.T) {
	rc := NewRuleCache("http://honeypot:5000")
	// Hard benign edge cases pass fast-path cleanly
	if rc.NeedsDeepInspect("/api/v1/users", "search=O'Brien", "", "10.0.0.1") {
		t.Fatalf("false positive on O'Brien")
	}
	if rc.NeedsDeepInspect("/graphql", "", `{"query":"query { user(id: 1) { id name } }"}`, "10.0.0.1") {
		t.Fatalf("false positive on GraphQL")
	}
	// Double-encoded SQLi, comment-split SQLi, and Prototype Pollution MUST trigger deep inspect
	if !rc.NeedsDeepInspect("/api/v1/items", "q=%2527%2520OR%25201%253D1--", "", "10.0.0.2") {
		t.Fatalf("missed double-encoded SQLi")
	}
	if !rc.NeedsDeepInspect("/api/v1/items", "id=1 UN/**/ION SEL/**/ECT 1,2", "", "10.0.0.2") {
		t.Fatalf("missed comment-split SQLi")
	}
	if !rc.NeedsDeepInspect("/api/v1/settings", "", `{"__proto__":{"admin":true}}`, "10.0.0.2") {
		t.Fatalf("missed prototype pollution")
	}
}

func TestPaddedBodyAttackCaughtAndLargeUploadIntact(t *testing.T) {
	mockEngine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Aegis-SDK-Key") != "go-sdk-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var req inspectRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		text := req.QueryString + " " + req.BodyPreview
		if strings.Contains(strings.ToUpper(text), "UNION SELECT") || strings.Contains(strings.ToLower(text), "<script") {
			writeJSON(w, http.StatusOK, inspectResponse{
				Decision:    "BLOCKED",
				Reason:      "Padded SQLi/XSS caught",
				RuleID:      "go-sqli-padded",
				ThreatScore: 0.99,
			})
			return
		}
		writeJSON(w, http.StatusOK, inspectResponse{Decision: "ALLOW"})
	}))
	defer mockEngine.Close()

	mw, err := New(Config{
		EngineURL:             mockEngine.URL,
		APIKey:                "go-sdk-secret",
		ServiceName:           "go-billing",
		Mode:                  "autonomous",
		MaxInspectBytes:       65536,
		TrustProxy:            true,
		TrustedProxies:        []string{"127.0.0.1/32"},
		DisableBackgroundSync: true,
	})
	if err != nil {
		t.Fatalf("New middleware failed: %v", err)
	}
	defer mw.Close()

	appHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sum := sha256.Sum256(body)
		writeJSON(w, http.StatusOK, map[string]any{
			"bytes":  len(body),
			"sha256": hex.EncodeToString(sum[:]),
		})
	})

	srv := httptest.NewServer(mw.Handler(appHandler))
	defer srv.Close()

	// 1. 100 KB padded JSON attack with XSS at offset ~40 KB MUST be blocked
	paddedAttack := `{"prefix":"` + strings.Repeat("A", 40000) + `","q":"<script>alert(1)</script>","tail":"` + strings.Repeat("B", 65000) + `"}`
	req1, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/comments", strings.NewReader(paddedAttack))
	req1.Header.Set("Content-Type", "application/json")
	req1.Header.Set("X-Forwarded-For", "198.51.100.41")
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatalf("attack request failed: %v", err)
	}
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on 100 KB padded XSS attack, got %d", resp1.StatusCode)
	}

	// 2. 1.5 MB benign JSON upload MUST arrive SHA-256 bit-for-bit intact
	bigBenign := []byte(`{"data":"` + strings.Repeat("Z", 1500000) + `","marker":"GO_1_5MB_OK"}`)
	expSum := sha256.Sum256(bigBenign)
	expHex := hex.EncodeToString(expSum[:])

	req2, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/upload", bytes.NewReader(bigBenign))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("X-Forwarded-For", "198.51.100.42")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("upload request failed: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on 1.5 MB benign upload, got %d", resp2.StatusCode)
	}
	var out struct {
		Bytes  int    `json:"bytes"`
		SHA256 string `json:"sha256"`
	}
	_ = json.NewDecoder(resp2.Body).Decode(&out)
	if out.Bytes != len(bigBenign) || out.SHA256 != expHex {
		t.Fatalf("1.5 MB upload corrupted: got bytes=%d sha=%s, want bytes=%d sha=%s", out.Bytes, out.SHA256, len(bigBenign), expHex)
	}

	// 3. Prometheus /_aegis/metrics check
	mResp, err := http.Get(srv.URL + "/_aegis/metrics")
	if err != nil {
		t.Fatalf("metrics failed: %v", err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	mResp.Body.Close()
	if !strings.Contains(string(mBody), "aegis_sdk_requests_total") {
		t.Fatalf("expected prometheus counter in /_aegis/metrics")
	}
}

func TestSilentHoneypotProxyingStripsDeceptionHeaders(t *testing.T) {
	hp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Aegis-Honeypot", "true")
		w.Header().Set("X-Aegis-Canary", "canary-123")
		writeJSON(w, http.StatusOK, map[string]any{"items": []string{"fake-canary"}})
	}))
	defer hp.Close()

	mw, err := New(Config{
		HoneypotURL:           hp.URL,
		ServiceName:           "go-orders",
		Mode:                  "autonomous",
		TrustProxy:            true,
		TrustedProxies:        []string{"127.0.0.1/32"},
		DisableBackgroundSync: true,
	})
	if err != nil {
		t.Fatalf("New middleware failed: %v", err)
	}
	defer mw.Close()

	mw.RuleCache().TrapClient("203.0.113.99", "SQLi confirmed", 5*time.Minute, hp.URL)

	realCalled := false
	srv := httptest.NewServer(mw.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		realCalled = true
		writeJSON(w, http.StatusOK, map[string]any{"real": true})
	})))
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/orders", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.99")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("honeypot request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if realCalled {
		t.Fatalf("real backend must NEVER be reached by trapped attacker")
	}
	if resp.Header.Get("X-Aegis-Honeypot") != "" || resp.Header.Get("X-Aegis-Canary") != "" {
		t.Fatalf("deception headers leaked to attacker")
	}
	if !strings.Contains(string(body), "fake-canary") {
		t.Fatalf("expected honeypot canary response, got %s", string(body))
	}
}

func BenchmarkMiddlewareFastPath(b *testing.B) {
	mw, _ := New(Config{
		ServiceName:           "go-bench",
		Mode:                  "autonomous",
		DefaultRateLimitRPM:   1000000,
		DisableBackgroundSync: true,
	})
	defer mw.Close()

	handler := mw.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/items?page=1", nil)
	req.RemoteAddr = "10.0.0.10:12345"

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
	}
}
