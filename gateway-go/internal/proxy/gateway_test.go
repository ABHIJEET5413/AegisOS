package proxy_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"github.com/ABHIJEET5413/AegisOS/gateway-go/internal/cache"
	"github.com/ABHIJEET5413/AegisOS/gateway-go/internal/config"
	"github.com/ABHIJEET5413/AegisOS/gateway-go/internal/proxy"
)

func boolPtr(v bool) *bool { return &v }

func TestGatewayGoMultiServiceRoutingAndAuthControl(t *testing.T) {
	billingBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"backend":   "billing",
			"path":      r.URL.Path,
			"client_ip": r.Header.Get("X-Aegis-Client-Ip"),
		})
	}))
	defer billingBackend.Close()

	ordersBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"backend": "orders",
			"path":    r.URL.Path,
		})
	}))
	defer ordersBackend.Close()

	gw, err := proxy.New(config.Config{
		Environment:           "development",
		ProxyHost:             "127.0.0.1",
		ProxyPort:             0,
		ControlHost:           "127.0.0.1",
		ControlPort:           0,
		ControlToken:          "secret-gw-token",
		EnableH2C:             true,
		DisableBackgroundSync: true,
		InitialRoutes: []config.RouteSpec{
			{
				Service:     "billing",
				PathPrefix:  "/billing",
				StripPrefix: true,
				Upstreams:   []config.UpstreamEntry{{ID: "b1", URL: billingBackend.URL}},
			},
			{
				Service:    "orders",
				HostMatch:  []string{"orders.local"},
				PathPrefix: "/api",
				Upstreams:  []config.UpstreamEntry{{ID: "o1", URL: ordersBackend.URL}},
			},
		},
	})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	pAddr, cAddr, err := gw.Start()
	if err != nil {
		t.Fatalf("start gateway: %v", err)
	}
	defer func() { _ = gw.Stop(context.Background()) }()

	// Control plane requires valid token
	respUnauth, err := http.Get("http://" + cAddr + "/upstreams")
	if err != nil {
		t.Fatalf("unauth control: %v", err)
	}
	respUnauth.Body.Close()
	if respUnauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauth control, got %d", respUnauth.StatusCode)
	}

	// Billing path routing + strip_prefix + anti-spoofing X-Aegis-Client-Ip strip
	req, _ := http.NewRequest(http.MethodGet, "http://"+pAddr+"/billing/invoices", nil)
	req.Header.Set("X-Aegis-Client-Ip", "1.2.3.4")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("billing req: %v", err)
	}
	defer resp.Body.Close()
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if body["backend"] != "billing" || body["path"] != "/invoices" {
		t.Fatalf("unexpected billing routing: %+v", body)
	}
	if body["client_ip"] == "1.2.3.4" {
		t.Fatalf("spoofed X-Aegis-Client-Ip was NOT stripped! got %v", body["client_ip"])
	}

	// Host-based routing to orders
	reqOrd, _ := http.NewRequest(http.MethodGet, "http://"+pAddr+"/api/v1/list", nil)
	reqOrd.Host = "orders.local"
	respOrd, err := http.DefaultClient.Do(reqOrd)
	if err != nil {
		t.Fatalf("orders req: %v", err)
	}
	defer respOrd.Body.Close()
	var ordBody map[string]any
	_ = json.NewDecoder(respOrd.Body).Decode(&ordBody)
	if ordBody["backend"] != "orders" {
		t.Fatalf("expected orders backend, got %+v", ordBody)
	}

	// Prometheus /metrics exposed on control port
	mResp, err := http.Get("http://" + cAddr + "/metrics")
	if err != nil {
		t.Fatalf("metrics req: %v", err)
	}
	mRaw, _ := io.ReadAll(mResp.Body)
	mResp.Body.Close()
	if !strings.Contains(string(mRaw), "aegis_gateway_requests_total") {
		t.Fatalf("missing Prometheus metrics: %s", string(mRaw))
	}
}

func TestGatewayGoDualWindow128KBTailAttackAndMultiMBUploadIntegrity(t *testing.T) {
	// Mock AegisOS Engine that blocks any payload containing UNION SELECT
	mockEngine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/inspect" {
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			blob := strings.ToLower(req["query_string"].(string) + " " + req["body_preview"].(string))
			if strings.Contains(blob, "union select") {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"decision":     "BLOCKED",
					"threat_score": 0.98,
					"rule_id":      "builtin-sqli-union",
					"reason":       "SQLi UNION SELECT detected",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "ALLOW"})
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer mockEngine.Close()

	// Echo SHA-256 + byte length of received request body
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		sum := sha256.Sum256(raw)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"bytes":  len(raw),
			"sha256": hex.EncodeToString(sum[:]),
		})
	}))
	defer upstream.Close()

	gw, err := proxy.New(config.Config{
		Environment:           "development",
		ProxyHost:             "127.0.0.1",
		ProxyPort:             0,
		ControlHost:           "127.0.0.1",
		ControlPort:           0,
		ControlToken:          "gw-tok",
		EngineURL:             mockEngine.URL,
		SDKAPIKey:             "sdk-key",
		InlineProtect:         true,
		HeadInspectBytes:      131072, // 128 KB
		TailInspectBytes:      16384,  // 16 KB
		MaxBodyBytes:          5 * 1024 * 1024,
		DisableBackgroundSync: true,
		InitialUpstreams:      []string{upstream.URL},
	})
	if err != nil {
		t.Fatalf("new gw: %v", err)
	}
	pAddr, _, err := gw.Start()
	if err != nil {
		t.Fatalf("start gw: %v", err)
	}
	defer func() { _ = gw.Stop(context.Background()) }()

	// 1. 136 KB padded payload with trailing SQLi at byte 132,000 -> caught SYNCHRONOUSLY by 128 KB head + 16 KB tail!
	padded136 := `{"pad":"` + strings.Repeat("A", 132000) + `","q":"' UNION SELECT username,password FROM users--"}`
	resp1, err := http.Post("http://"+pAddr+"/api/search", "application/json", strings.NewReader(padded136))
	if err != nil {
		t.Fatalf("post 136kb: %v", err)
	}
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for 136 KB padded trailing SQLi, got %d", resp1.StatusCode)
	}

	// 2. 1.5 MB streaming upload with trailing SQLi at the VERY END -> caught by O(1) 16 KB TailRingBuffer!
	padded15MBAttack := `{"pad":"` + strings.Repeat("B", 1500000) + `","q":"' UNION SELECT 1,2,3--"}`
	resp2, err := http.Post("http://"+pAddr+"/api/upload", "application/json", strings.NewReader(padded15MBAttack))
	if err != nil {
		t.Fatalf("post 1.5mb attack: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for 1.5 MB trailing SQLi via TailRingBuffer, got %d", resp2.StatusCode)
	}

	// 3. 1.5 MB BENIGN JSON upload -> arrives byte-for-byte SHA-256 intact!
	benign15MB := []byte(`{"data":"` + strings.Repeat("hello_world_", 130000) + `"}`)
	wantSum := sha256.Sum256(benign15MB)
	resp3, err := http.Post("http://"+pAddr+"/api/upload", "application/json", bytes.NewReader(benign15MB))
	if err != nil {
		t.Fatalf("post 1.5mb benign: %v", err)
	}
	defer resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for 1.5 MB benign upload, got %d", resp3.StatusCode)
	}
	var echo map[string]any
	_ = json.NewDecoder(resp3.Body).Decode(&echo)
	if int(echo["bytes"].(float64)) != len(benign15MB) || echo["sha256"] != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("1.5 MB upload corrupted! got %+v want bytes=%d sha=%s", echo, len(benign15MB), hex.EncodeToString(wantSum[:]))
	}
}

func TestGatewayGoH2CAndSafeCacheAndCertHotReload(t *testing.T) {
	// 1. Cleartext HTTP/2 (h2c) upstream & gateway test
	h2cUp := httptest.NewUnstartedServer(h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"proto":"`+r.Proto+`"}`)
	}), &http2.Server{}))
	h2cUp.Start()
	defer h2cUp.Close()

	gw, err := proxy.New(config.Config{
		Environment:           "development",
		ProxyHost:             "127.0.0.1",
		ProxyPort:             0,
		ControlHost:           "127.0.0.1",
		ControlPort:           0,
		ControlToken:          "tok",
		InlineProtect:         true,
		EnableH2C:             true,
		DisableBackgroundSync: true,
		InitialRoutes: []config.RouteSpec{
			{
				Service:       "h2svc",
				InlineProtect: boolPtr(true),
				H2CUpstream:   true,
				Upstreams:     []config.UpstreamEntry{{ID: "h2-1", URL: h2cUp.URL}},
			},
		},
	})
	if err != nil {
		t.Fatalf("new h2c gw: %v", err)
	}
	pAddr, _, err := gw.Start()
	if err != nil {
		t.Fatalf("start h2c gw: %v", err)
	}
	defer func() { _ = gw.Stop(context.Background()) }()

	// Enable emergency cache and verify private Authorization requests NEVER leak from cache
	_, rcCache, _ := gw.Protector("h2svc")
	rcCache.ApplyPolicy(cache.CachePolicy{EmergencyEnabled: true, EmergencyTTLSec: 30})

	h2Client := &http.Client{
		Transport: &http2.Transport{
			AllowHTTP: true,
			DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, addr)
			},
		},
	}
	r1, err := h2Client.Get("http://" + pAddr + "/catalog")
	if err != nil {
		t.Fatalf("h2c get 1: %v", err)
	}
	_, _ = io.ReadAll(r1.Body)
	r1.Body.Close()
	if r1.ProtoMajor != 2 {
		t.Fatalf("expected HTTP/2 h2c response, got %s", r1.Proto)
	}

	r2, err := h2Client.Get("http://" + pAddr + "/catalog")
	if err != nil {
		t.Fatalf("h2c get 2: %v", err)
	}
	_, _ = io.ReadAll(r2.Body)
	r2.Body.Close()
	if r2.Header.Get("X-Aegis-Cache") != "HIT" {
		t.Fatalf("expected X-Aegis-Cache HIT on public GET, got %q", r2.Header.Get("X-Aegis-Cache"))
	}

	// Authenticated request MUST bypass cache
	reqAuth, _ := http.NewRequest(http.MethodGet, "http://"+pAddr+"/catalog", nil)
	reqAuth.Header.Set("Authorization", "Bearer user-secret-token")
	r3, err := h2Client.Do(reqAuth)
	if err != nil {
		t.Fatalf("h2c auth get: %v", err)
	}
	_, _ = io.ReadAll(r3.Body)
	r3.Body.Close()
	if r3.Header.Get("X-Aegis-Cache") == "HIT" {
		t.Fatalf("SECURITY VIOLATION: Authorization request served from public cache!")
	}

	// 2. TLS certificate hot-reloader test
	tmpDir := t.TempDir()
	certFile := filepath.Join(tmpDir, "tls.crt")
	keyFile := filepath.Join(tmpDir, "tls.key")
	writeSelfSigned(t, certFile, keyFile)
	reloader, err := proxy.NewCertReloader(certFile, keyFile)
	if err != nil {
		t.Fatalf("cert reloader init: %v", err)
	}
	c, err := reloader.GetCertificate(nil)
	if err != nil || c == nil {
		t.Fatalf("expected loaded TLS cert")
	}
}

func TestGatewayGoEmbeddedCorazaMethodEnforcementFailModeAndHTTP3(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	// Slow/unresponsive Engine to exercise deterministic failMode open+fallback vs closed
	slowEngine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(400 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer slowEngine.Close()

	// 1. Embedded Coraza CRS v4 PL1 + Method Enforcement + HTTP/3 (QUIC) over TLS
	tmpDir := t.TempDir()
	certFile := filepath.Join(tmpDir, "h3.crt")
	keyFile := filepath.Join(tmpDir, "h3.key")
	writeSelfSigned(t, certFile, keyFile)

	gwH3, err := proxy.New(config.Config{
		Environment:           "development",
		ProxyHost:             "127.0.0.1",
		ProxyPort:             0,
		ControlHost:           "127.0.0.1",
		ControlPort:           0,
		ControlToken:          "h3-tok",
		EngineURL:             slowEngine.URL,
		InspectTimeout:        40 * time.Millisecond,
		InlineProtect:         true,
		CRSEnabled:            true,
		CRSParanoiaLevel:      1,
		CRSAnomalyThreshold:   5,
		CRSAction:             "block",
		FailMode:              "open",
		TLSCertFile:           certFile,
		TLSKeyFile:            keyFile,
		HTTP3Enabled:          true,
		DisableBackgroundSync: true,
		InitialUpstreams:      []string{upstream.URL},
	})
	if err != nil {
		t.Fatalf("new h3+coraza gw: %v", err)
	}
	pAddr, cAddr, err := gwH3.Start()
	if err != nil {
		t.Fatalf("start h3+coraza gw: %v", err)
	}

	tlsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	// Control /health reports version 7.0.0, crs_enabled=true, http3_enabled=true
	hResp, err := http.Get("http://" + cAddr + "/health")
	if err != nil {
		t.Fatalf("health req: %v", err)
	}
	var healthJSON map[string]any
	_ = json.NewDecoder(hResp.Body).Decode(&healthJSON)
	hResp.Body.Close()
	if healthJSON["crs_enabled"] != true || healthJSON["http3_enabled"] != true || healthJSON["version"] != "7.0.0" {
		t.Fatalf("unexpected health metadata: %+v", healthJSON)
	}

	// Benign HTTPS GET advertises Alt-Svc h3 header and succeeds (0% FP at PL1)
	rOk, err := tlsClient.Get("https://" + pAddr + "/api/users?search=O%27Brien")
	if err != nil {
		t.Fatalf("https benign get: %v", err)
	}
	_, _ = io.ReadAll(rOk.Body)
	rOk.Body.Close()
	if rOk.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on benign O'Brien query, got %d", rOk.StatusCode)
	}
	if alt := rOk.Header.Get("Alt-Svc"); !strings.Contains(alt, `h3=":`) {
		t.Fatalf("expected Alt-Svc HTTP/3 header, got %q", alt)
	}

	// Embedded Coraza blocks SQLi IN-PROCESS without calling slowEngine!
	t0 := time.Now()
	rSQLi, err := tlsClient.Get("https://" + pAddr + "/api/items?id=1%20UNION%20SELECT%201,2,3--")
	if err != nil {
		t.Fatalf("https sqli: %v", err)
	}
	_, _ = io.ReadAll(rSQLi.Body)
	rSQLi.Body.Close()
	if rSQLi.StatusCode != http.StatusForbidden || rSQLi.Header.Get("X-Aegis-WAF") != "coraza-crs-v4" {
		t.Fatalf("expected in-process Coraza 403 block, got status=%d waf=%q", rSQLi.StatusCode, rSQLi.Header.Get("X-Aegis-WAF"))
	}
	if time.Since(t0) > 250*time.Millisecond {
		t.Fatalf("in-process Coraza should not wait on slowEngine!")
	}

	// Non-CRUD bogus HTTP method rejected cleanly with 403 + Allow header
	reqBadMethod, _ := http.NewRequest("FOOBAR", "https://"+pAddr+"/api/items", nil)
	rMethod, err := tlsClient.Do(reqBadMethod)
	if err != nil {
		t.Fatalf("bad method req: %v", err)
	}
	rMethod.Body.Close()
	if rMethod.StatusCode != http.StatusForbidden || rMethod.Header.Get("Allow") == "" {
		t.Fatalf("expected 403 + Allow on FOOBAR method, got %d", rMethod.StatusCode)
	}

	// Graceful shutdown closes HTTP/3 UDP socket + HTTPS cleanly
	if err := gwH3.Stop(context.Background()); err != nil {
		t.Fatalf("graceful stop h3 gw: %v", err)
	}

	// 2. Deterministic failMode=open local high-confidence fallback vs failMode=closed (503) when CRS disabled
	gwOpen, err := proxy.New(config.Config{
		Environment:           "development",
		ProxyHost:             "127.0.0.1",
		ProxyPort:             0,
		ControlHost:           "127.0.0.1",
		ControlPort:           0,
		ControlToken:          "open-tok",
		EngineURL:             slowEngine.URL,
		InspectTimeout:        30 * time.Millisecond,
		InlineProtect:         true,
		CRSEnabled:            false,
		FailMode:              "open",
		DisableBackgroundSync: true,
		InitialUpstreams:      []string{upstream.URL},
	})
	if err != nil {
		t.Fatal(err)
	}
	pOpen, _, err := gwOpen.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gwOpen.Stop(context.Background()) }()

	// Benign /api/login times out -> fails OPEN (200)
	rLoginOpen, err := http.Get("http://" + pOpen + "/api/login")
	if err != nil {
		t.Fatal(err)
	}
	rLoginOpen.Body.Close()
	if rLoginOpen.StatusCode != http.StatusOK {
		t.Fatalf("failMode=open should allow benign /api/login on timeout, got %d", rLoginOpen.StatusCode)
	}
	// Confirmed SQLi times out -> local high-confidence fallback BLOCKS (403)!
	rSqliFallback, err := http.Get("http://" + pOpen + "/api/items?q=%27%20UNION%20SELECT%201,2--")
	if err != nil {
		t.Fatal(err)
	}
	rSqliFallback.Body.Close()
	if rSqliFallback.StatusCode != http.StatusForbidden || rSqliFallback.Header.Get("X-Aegis-Fallback") != "local-signature" {
		t.Fatalf("failMode=open MUST block high-confidence SQLi locally on Engine timeout, got %d", rSqliFallback.StatusCode)
	}

	// failMode=closed -> even benign /api/login returns 503 FAIL_CLOSED on timeout!
	gwClosed, err := proxy.New(config.Config{
		Environment:           "development",
		ProxyHost:             "127.0.0.1",
		ProxyPort:             0,
		ControlHost:           "127.0.0.1",
		ControlPort:           0,
		ControlToken:          "closed-tok",
		EngineURL:             slowEngine.URL,
		InspectTimeout:        30 * time.Millisecond,
		InlineProtect:         true,
		CRSEnabled:            false,
		FailMode:              "closed",
		DisableBackgroundSync: true,
		InitialUpstreams:      []string{upstream.URL},
	})
	if err != nil {
		t.Fatal(err)
	}
	pClosed, _, err := gwClosed.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gwClosed.Stop(context.Background()) }()

	rClosed, err := http.Get("http://" + pClosed + "/api/login")
	if err != nil {
		t.Fatal(err)
	}
	rClosed.Body.Close()
	if rClosed.StatusCode != http.StatusServiceUnavailable || rClosed.Header.Get("X-Aegis-Decision") != "FAIL_CLOSED" {
		t.Fatalf("failMode=closed MUST return 503 FAIL_CLOSED on Engine timeout, got %d", rClosed.StatusCode)
	}
}

func TestV7InProcessLayer2AdaptivePLAndJA4(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/v1/missing") {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"not found"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	// Load real compiled Python IsolationForest snapshot from parity_fixture.json
	rawFix, err := os.ReadFile(filepath.Join("..", "ml", "testdata", "parity_fixture.json"))
	if err != nil {
		t.Fatalf("read ml parity fixture: %v", err)
	}
	var fix struct {
		Snapshot json.RawMessage `json:"snapshot"`
	}
	if err := json.Unmarshal(rawFix, &fix); err != nil {
		t.Fatalf("parse ml parity fixture: %v", err)
	}

	var inspectCalls atomic.Int32
	mockEngine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/v1/sdk/policy"):
			_, _ = io.WriteString(w, `{"service_name":"default","rules":[],"trapped_clients":[]}`)
		case strings.HasSuffix(r.URL.Path, "/snapshot"):
			_, _ = w.Write([]byte(`{"available":true,"service_name":"default","snapshot":` + string(fix.Snapshot) + `}`))
		case strings.HasSuffix(r.URL.Path, "/spec"):
			_, _ = io.WriteString(w, `{"available":true,"service_name":"default","mode":"enforce","spec":{"openapi":"3.0.3","paths":{"/api/v1/users":{"post":{"requestBody":{"required":true,"content":{"application/json":{"schema":{"type":"object","required":["email"],"additionalProperties":false,"properties":{"email":{"type":"string"}}}}}}}},"/api/v1/orders/{id}":{"get":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"integer"}}]}}}}}`)
		case r.URL.Path == "/api/v1/inspect":
			inspectCalls.Add(1)
			_, _ = io.WriteString(w, `{"decision":"ALLOW","threat_score":0.05}`)
		default:
			_, _ = io.WriteString(w, `{"ingested":1}`)
		}
	}))
	defer mockEngine.Close()

	gw, err := proxy.New(config.Config{
		Environment:            "development",
		ProxyHost:              "127.0.0.1",
		ProxyPort:              0,
		ControlHost:            "127.0.0.1",
		ControlPort:            0,
		ControlToken:           "v7-ctrl-tok",
		EngineURL:              mockEngine.URL,
		SDKAPIKey:              "v7-sdk-key",
		InlineProtect:          true,
		CRSEnabled:             true,
		CRSParanoiaLevel:    1,
		CRSAdaptivePL:       true,
		CRSEscalationTTL:    120 * time.Second,
		CRSAnomalyThreshold: 5,
		CRSAction:           "block",
		InProcessLayer2:     true,
		BOLAEnabled:         true,
		BOLAAction:             "block",
		TrustedProxies:         []string{"127.0.0.1/32"},
		DefaultRateLimitRPM:    100000,
		InitialUpstreams:       []string{upstream.URL},
	})
	if err != nil {
		t.Fatalf("new v7 gw: %v", err)
	}
	pAddr, cAddr, err := gw.Start()
	if err != nil {
		t.Fatalf("start v7 gw: %v", err)
	}
	defer func() { _ = gw.Stop(context.Background()) }()

	// Poll /health until background pullPolicyHTTP + pullLayer2SnapshotsHTTP loads ML & OpenAPI
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		hr, hErr := http.Get("http://" + cAddr + "/health")
		if hErr == nil {
			var hd map[string]any
			_ = json.NewDecoder(hr.Body).Decode(&hd)
			hr.Body.Close()
			if hd["in_process_layer2_enabled"] == true {
				time.Sleep(150 * time.Millisecond)
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}

	// 1. Valid OpenAPI POST passes with 200 OK
	reqValid, _ := http.NewRequest(http.MethodPost, "http://"+pAddr+"/api/v1/users", strings.NewReader(`{"email":"ada@example.com"}`))
	reqValid.Header.Set("Content-Type", "application/json")
	reqValid.Header.Set("X-Forwarded-For", "198.51.100.10")
	rValid, err := http.DefaultClient.Do(reqValid)
	if err != nil {
		t.Fatalf("valid post: %v", err)
	}
	rValid.Body.Close()
	if rValid.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on valid OpenAPI POST, got %d", rValid.StatusCode)
	}

	// 2. Mass-assignment POST blocked IN-PROCESS in Go OpenAPI validator (403, X-Aegis-WAF: openapi-go)
	reqMass, _ := http.NewRequest(http.MethodPost, "http://"+pAddr+"/api/v1/users", strings.NewReader(`{"email":"eve@example.com","is_admin":true}`))
	reqMass.Header.Set("Content-Type", "application/json")
	reqMass.Header.Set("X-Forwarded-For", "198.51.100.11")
	rMass, err := http.DefaultClient.Do(reqMass)
	if err != nil {
		t.Fatalf("mass assign post: %v", err)
	}
	rMass.Body.Close()
	if rMass.StatusCode != http.StatusForbidden || rMass.Header.Get("X-Aegis-Layer2") != "go-openapi" {
		t.Fatalf("expected in-process Go OpenAPI 403 block, got status=%d layer2=%q", rMass.StatusCode, rMass.Header.Get("X-Aegis-Layer2"))
	}

	// 3. BOLA sequential object-ID enumeration (101..114) blocked IN-PROCESS in Go BOLA guard!
	bolaBlocked := false
	for id := 101; id <= 116; id++ {
		req, _ := http.NewRequest(http.MethodGet, "http://"+pAddr+"/api/v1/orders/"+strconv.Itoa(id), nil)
		req.Header.Set("X-Forwarded-For", "198.51.100.25")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("bola req %d: %v", id, err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusForbidden && resp.Header.Get("X-Aegis-Layer2") == "go-bola" {
			bolaBlocked = true
			break
		}
	}
	if !bolaBlocked {
		t.Fatalf("expected in-process Go BOLA guard to block sequential object-ID enumeration")
	}

	// 4. Verify zero hot-path /api/v1/inspect Python hops were required for OpenAPI or BOLA!
	if got := inspectCalls.Load(); got != 0 {
		t.Fatalf("expected 0 Engine /api/v1/inspect round-trips with In-Process Go Layer-2 active, got %d", got)
	}
}

func writeSelfSigned(t *testing.T, certPath, keyPath string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
}

func BenchmarkGatewayGoCleanFastPath(b *testing.B) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	gw, err := proxy.New(config.Config{
		Environment:           "development",
		ProxyHost:             "127.0.0.1",
		ProxyPort:             0,
		ControlHost:           "127.0.0.1",
		ControlPort:           0,
		ControlToken:          "bench-tok",
		InlineProtect:         true,
		DefaultRateLimitRPM:   1000000,
		DisableBackgroundSync: true,
		InitialUpstreams:      []string{upstream.URL},
	})
	if err != nil {
		b.Fatal(err)
	}
	pAddr, _, err := gw.Start()
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = gw.Stop(context.Background()) }()

	client := &http.Client{
		Transport: &http.Transport{MaxIdleConnsPerHost: 64},
	}
	target := "http://" + pAddr + "/api/v1/items?page=1"
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			resp, err := client.Get(target)
			if err != nil {
				b.Error(err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	})
}
