package aegis

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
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

func writeServerWSTextFrame(w io.Writer, msg any) error {
	data, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	var hdr bytes.Buffer
	hdr.WriteByte(0x81) // FIN + text frame (unmasked server->client)
	n := len(data)
	switch {
	case n < 126:
		hdr.WriteByte(byte(n))
	case n <= 65535:
		hdr.WriteByte(126)
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(n))
		hdr.Write(ext[:])
	default:
		hdr.WriteByte(127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		hdr.Write(ext[:])
	}
	hdr.Write(data)
	_, err = w.Write(hdr.Bytes())
	return err
}

func TestWssTLSWebSocketRuleHotPushAndControlProtocol(t *testing.T) {
	wsReady := make(chan struct{})
	wsDone := make(chan struct{})

	tlsEngine := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/telemetry" {
			writeJSON(w, http.StatusOK, map[string]any{"ingested": 0})
			return
		}
		if r.URL.Path != "/ws/sdk" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("X-Aegis-SDK-Key") != "tls-ws-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		wsKey := r.Header.Get("Sec-WebSocket-Key")
		h := sha1.Sum([]byte(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		accept := base64.StdEncoding.EncodeToString(h[:])

		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Errorf("server ResponseWriter does not support Hijacker")
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			t.Errorf("hijack failed: %v", err)
			return
		}
		defer conn.Close()

		_, _ = fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
		_ = rw.Flush()

		// Push full Engine control protocol sequence over TLS wss://!
		_ = writeServerWSTextFrame(conn, map[string]any{
			"type": "POLICY_SYNC",
			"policy": map[string]any{
				"honeypot_url": "http://honeypot.internal:5000",
				"rules":        []any{},
				"cache_policy": map[string]any{
					"emergency_enabled": false,
					"emergency_ttl_sec": 15,
					"cached_routes":     map[string]float64{"/api/v1/public-feed": 20},
				},
			},
		})
		_ = writeServerWSTextFrame(conn, map[string]any{
			"type": "RULE_DEPLOY",
			"rule": map[string]any{
				"id":           "auto-tls-1",
				"name":         "TLS Hot-Pushed Rule",
				"pattern":      `evil_tls_probe_99`,
				"literal_hint": "evil_tls_probe_99",
				"action":       "block",
				"status":       "active",
			},
		})
		_ = writeServerWSTextFrame(conn, map[string]any{
			"type":      "TRAP_CLIENT",
			"client_ip": "198.51.100.77",
			"reason":    "Confirmed probe",
			"ttl_sec":   300,
		})
		_ = writeServerWSTextFrame(conn, map[string]any{
			"type":      "UNTRAP_CLIENT",
			"client_ip": "198.51.100.77",
		})
		_ = writeServerWSTextFrame(conn, map[string]any{
			"type": "CACHE_POLICY",
			"cache_policy": map[string]any{
				"emergency_enabled": true,
				"emergency_ttl_sec": 25,
				"cached_routes":     map[string]float64{"/api/v1/slow-catalog": 30},
			},
		})
		_ = writeServerWSTextFrame(conn, map[string]any{
			"type":      "BLOCK_CLIENT",
			"client_ip": "203.0.113.88",
			"reason":    "Permanent block test",
			"ttl_sec":   300,
		})

		select {
		case <-wsReady:
		default:
			close(wsReady)
		}
		<-wsDone
	}))
	defer func() {
		close(wsDone)
		tlsEngine.Close()
	}()

	mw, err := New(Config{
		EngineURL:      tlsEngine.URL, // https:// -> must upgrade via TLS wss://!
		APIKey:         "tls-ws-secret",
		ServiceName:    "go-tls-svc",
		Mode:           "autonomous",
		TrustProxy:     true,
		TrustedProxies: []string{"127.0.0.1/32"},
		TLSConfig:      &tls.Config{InsecureSkipVerify: true},
	})
	if err != nil {
		t.Fatalf("New TLS middleware failed: %v", err)
	}

	// Wait for TLS WS control messages to arrive and apply
	select {
	case <-wsReady:
	case <-time.After(3 * time.Second):
		mw.Close()
		t.Fatalf("timed out waiting for wss:// TLS WebSocket handshake")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_, blocked := mw.RuleCache().IsClientBlocked("203.0.113.88", "")
		_, _, _, _, emerg := mw.ResponseCache().Stats()
		if blocked && emerg {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Verify exact Engine protocol semantics:
	// 1. Hot-pushed rule over wss:// matches and blocks
	if matched, ok := mw.RuleCache().MatchRules("/api/v1/test?q=evil_tls_probe_99"); !ok || matched.ID != "auto-tls-1" {
		t.Fatalf("expected wss:// hot-pushed rule auto-tls-1 to match, got ok=%v rule=%+v", ok, matched)
	}
	// 2. UNTRAP_CLIENT released 198.51.100.77 cleanly!
	if _, trapped := mw.RuleCache().IsClientTrapped("198.51.100.77", ""); trapped {
		t.Fatalf("expected UNTRAP_CLIENT to release 198.51.100.77")
	}
	// 3. BLOCK_CLIENT blocked 203.0.113.88!
	if _, blocked := mw.RuleCache().IsClientBlocked("203.0.113.88", ""); !blocked {
		t.Fatalf("expected BLOCK_CLIENT to block 203.0.113.88")
	}
	// 4. CACHE_POLICY enabled emergency cache AND slow-route cache!
	_, _, _, _, emerg := mw.ResponseCache().Stats()
	if !emerg {
		t.Fatalf("expected CACHE_POLICY to enable emergency caching")
	}
	if ttl := mw.ResponseCache().GetTTLForRequest(http.MethodGet, "/api/v1/slow-catalog", http.Header{}); ttl != 30*time.Second {
		t.Fatalf("expected CACHE_POLICY cached_routes TTL 30s, got %v", ttl)
	}

	// 5. Close() must unblock active wss:// reader promptly
	closeStart := time.Now()
	mw.Close()
	if elapsed := time.Since(closeStart); elapsed > 2*time.Second {
		t.Fatalf("mw.Close() stalled for %v on active wss:// session", elapsed)
	}
}

func TestFlusherHijackerAnd128KBWindow(t *testing.T) {
	// 1. Verify statusCaptureWriter preserves http.Flusher, http.Hijacker, and Unwrap()
	mockEngine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req inspectRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if strings.Contains(strings.ToUpper(req.BodyPreview), "UNION SELECT") {
			writeJSON(w, http.StatusOK, inspectResponse{Decision: "BLOCKED", Reason: "128KB SQLi caught", RuleID: "sqli-128k"})
			return
		}
		writeJSON(w, http.StatusOK, inspectResponse{Decision: "ALLOW"})
	}))
	defer mockEngine.Close()

	mw, err := New(Config{
		EngineURL:             mockEngine.URL,
		ServiceName:           "go-sse",
		Mode:                  "autonomous",
		MaxInspectBytes:       131072, // 128 KB Cloudflare parity!
		DisableBackgroundSync: true,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer mw.Close()

	flusherOK := false
	hijackerOK := false
	srv := httptest.NewServer(mw.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/sse" {
			if f, ok := w.(http.Flusher); ok {
				flusherOK = true
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "data: hello\n\n")
				f.Flush()
			}
			if _, ok := w.(http.Hijacker); ok {
				hijackerOK = true
			}
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/sse")
	if err != nil {
		t.Fatalf("SSE request failed: %v", err)
	}
	sseBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !flusherOK || !hijackerOK || !strings.Contains(string(sseBody), "data: hello") {
		t.Fatalf("expected Flusher & Hijacker preserved: flusher=%v hijacker=%v body=%q", flusherOK, hijackerOK, string(sseBody))
	}

	// 2. Verify 128 KB inspection window catches SQLi padded at offset 90 KB (beyond 64 KB!)
	padded140KB := `{"pad":"` + strings.Repeat("A", 90000) + `","q":"' UNION SELECT password FROM users--","tail":"` + strings.Repeat("B", 50000) + `"}`
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/search", strings.NewReader(padded140KB))
	req.Header.Set("Content-Type", "application/json")
	r2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("140KB padded request failed: %v", err)
	}
	r2.Body.Close()
	if r2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for SQLi at 90 KB offset with MaxInspectBytes=131072, got %d", r2.StatusCode)
	}
}

func TestV6DeterministicFailModeOpenFallbackAndClosed(t *testing.T) {
	slowEngine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(350 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer slowEngine.Close()

	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	// 1. FailMode="open": benign /api/login fails open (200), high-confidence SQLi blocks locally (403)!
	mwOpen, err := New(Config{
		EngineURL:             slowEngine.URL,
		ServiceName:           "go-open",
		Mode:                  "autonomous",
		InspectTimeout:        30 * time.Millisecond,
		FailMode:              "open",
		DisableBackgroundSync: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mwOpen.Close()
	hOpen := mwOpen.Handler(app)

	recLogin := httptest.NewRecorder()
	reqLogin := httptest.NewRequest(http.MethodGet, "/api/login", nil)
	reqLogin.RemoteAddr = "10.0.0.1:1234"
	hOpen.ServeHTTP(recLogin, reqLogin)
	if recLogin.Code != http.StatusOK {
		t.Fatalf("failMode=open should allow benign /api/login on timeout, got %d", recLogin.Code)
	}

	recSQLi := httptest.NewRecorder()
	reqSQLi := httptest.NewRequest(http.MethodGet, "/api/items?q='%20UNION%20SELECT%201,2--", nil)
	reqSQLi.RemoteAddr = "10.0.0.2:1234"
	hOpen.ServeHTTP(recSQLi, reqSQLi)
	if recSQLi.Code != http.StatusForbidden || recSQLi.Header().Get("X-Aegis-Fallback") != "local-signature" {
		t.Fatalf("failMode=open MUST block high-confidence SQLi locally on timeout, got %d", recSQLi.Code)
	}

	// 2. FailMode="closed": even benign /api/login returns 503 FAIL_CLOSED on timeout!
	mwClosed, err := New(Config{
		EngineURL:             slowEngine.URL,
		ServiceName:           "go-closed",
		Mode:                  "autonomous",
		InspectTimeout:        30 * time.Millisecond,
		FailMode:              "closed",
		DisableBackgroundSync: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mwClosed.Close()
	hClosed := mwClosed.Handler(app)

	recClosed := httptest.NewRecorder()
	hClosed.ServeHTTP(recClosed, reqLogin)
	if recClosed.Code != http.StatusServiceUnavailable || recClosed.Header().Get("X-Aegis-Decision") != "FAIL_CLOSED" {
		t.Fatalf("failMode=closed MUST return 503 FAIL_CLOSED on timeout, got %d", recClosed.Code)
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
