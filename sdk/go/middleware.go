package aegis

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Config configures the AegisOS v3.0 Go net/http middleware.
type Config struct {
	EngineURL             string
	APIKey                string
	ServiceName           string
	ReplicaID             string
	Mode                  string // "autonomous" | "monitor" | "shadow"
	HoneypotURL           string
	TrustProxy            bool // Secure default: false
	TrustedProxies        []string
	MaxInspectBytes       int
	InspectTimeout        time.Duration
	DefaultRateLimitRPM   int
	MaxCacheEntries       int
	MaxCacheEntryBytes    int
	MaxCacheMemoryBytes   int
	PublicCacheRoutes     []string
	DisableBackgroundSync bool
}

type inspectRequest struct {
	ClientIP      string `json:"client_ip"`
	SessionID     string `json:"session_id"`
	Method        string `json:"method"`
	Path          string `json:"path"`
	QueryString   string `json:"query_string"`
	BodyPreview   string `json:"body_preview"`
	UserAgent     string `json:"user_agent"`
	HeaderCount   int    `json:"header_count"`
	ContentLength int64  `json:"content_length"`
	ReplicaID     string `json:"replica_id"`
	ServiceName   string `json:"service_name"`
}

type inspectResponse struct {
	Decision    string  `json:"decision"`
	ThreatScore float64 `json:"threat_score"`
	MLScore     float64 `json:"ml_score"`
	RuleID      string  `json:"rule_id"`
	Reason      string  `json:"reason"`
	HoneypotURL string  `json:"honeypot_url"`
}

type trafficEvent struct {
	ClientIP      string  `json:"client_ip"`
	SessionID     string  `json:"session_id"`
	Method        string  `json:"method"`
	Path          string  `json:"path"`
	QueryString   string  `json:"query_string"`
	BodyPreview   string  `json:"body_preview"`
	UserAgent     string  `json:"user_agent"`
	HeaderCount   int     `json:"header_count"`
	ContentLength int64   `json:"content_length"`
	StatusCode    int     `json:"status_code"`
	LatencyMs     float64 `json:"latency_ms"`
	Decision      string  `json:"decision"`
	Reason        string  `json:"reason"`
	RuleID        string  `json:"rule_id,omitempty"`
	ThreatScore   float64 `json:"threat_score"`
	MLScore       float64 `json:"ml_score"`
	ReplicaID     string  `json:"replica_id"`
	ServiceName   string  `json:"service_name"`
	Timestamp     float64 `json:"timestamp"`
}

type replayedReadCloser struct {
	io.Reader
	closer io.Closer
}

func (r *replayedReadCloser) Close() error {
	if r.closer != nil {
		return r.closer.Close()
	}
	return nil
}

type statusCaptureWriter struct {
	http.ResponseWriter
	statusCode  int
	captureBody bool
	maxBytes    int
	buf         bytes.Buffer
	overflow    bool
}

func (w *statusCaptureWriter) WriteHeader(code int) {
	w.statusCode = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCaptureWriter) Write(p []byte) (int, error) {
	if w.statusCode == 0 {
		w.statusCode = http.StatusOK
	}
	if w.captureBody && !w.overflow {
		if w.buf.Len()+len(p) <= w.maxBytes {
			w.buf.Write(p)
		} else {
			w.overflow = true
			w.buf.Reset()
		}
	}
	return w.ResponseWriter.Write(p)
}

var (
	bypassPrefixes = []string{"/health", "/healthz", "/readyz", "/metrics"}
	binaryPrefixes = []string{
		"image/", "video/", "audio/", "font/",
		"application/octet-stream", "application/pdf", "application/zip", "application/gzip",
	}
	stripDeceptionHeaders = []string{
		"X-Aegis-Honeypot", "X-Aegis-Canary", "X-Honeypot-Node", "X-Powered-By",
	}
)

// Middleware is the AegisOS v3.0 autonomous protection middleware for Go net/http.
type Middleware struct {
	cfg           Config
	trustedCIDRs  []*net.IPNet
	ruleCache     *RuleCache
	responseCache *ResponseCache
	rateLimiter   *RateLimiter
	httpClient    *http.Client
	startTime     time.Time

	totalRequests  atomic.Int64
	activeRequests atomic.Int64
	errorRequests  atomic.Int64
	wsConnected    atomic.Bool

	telemMu    sync.Mutex
	telemQueue []trafficEvent

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// New initializes a production AegisOS net/http Middleware.
func New(cfg Config) (*Middleware, error) {
	if cfg.EngineURL == "" {
		cfg.EngineURL = os.Getenv("AEGIS_ENGINE_URL")
		if cfg.EngineURL == "" {
			cfg.EngineURL = "http://engine:9000"
		}
	}
	cfg.EngineURL = strings.TrimRight(cfg.EngineURL, "/")

	if cfg.APIKey == "" {
		cfg.APIKey = os.Getenv("AEGIS_SDK_API_KEY")
	}
	if cfg.ServiceName == "" {
		cfg.ServiceName = os.Getenv("AEGIS_SERVICE_NAME")
		if cfg.ServiceName == "" {
			cfg.ServiceName = "default"
		}
	}
	if cfg.ReplicaID == "" {
		cfg.ReplicaID = os.Getenv("AEGIS_REPLICA_ID")
		if cfg.ReplicaID == "" {
			host, _ := os.Hostname()
			cfg.ReplicaID = host
		}
	}
	if cfg.Mode == "" {
		cfg.Mode = os.Getenv("AEGIS_MODE")
		if cfg.Mode == "" {
			cfg.Mode = "autonomous"
		}
	}
	if cfg.HoneypotURL == "" {
		cfg.HoneypotURL = os.Getenv("AEGIS_HONEYPOT_URL")
		if cfg.HoneypotURL == "" {
			cfg.HoneypotURL = "http://honeypot:5000"
		}
	}
	cfg.HoneypotURL = strings.TrimRight(cfg.HoneypotURL, "/")
	if cfg.MaxInspectBytes <= 0 {
		cfg.MaxInspectBytes = 65536
	}
	if cfg.InspectTimeout <= 0 {
		cfg.InspectTimeout = 200 * time.Millisecond
	}
	if cfg.DefaultRateLimitRPM <= 0 {
		cfg.DefaultRateLimitRPM = 600
	}

	ctx, cancel := context.WithCancel(context.Background())
	m := &Middleware{
		cfg:           cfg,
		trustedCIDRs:  ParseTrustedProxies(cfg.TrustedProxies),
		ruleCache:     NewRuleCache(cfg.HoneypotURL),
		responseCache: NewResponseCache(cfg.MaxCacheEntries, cfg.MaxCacheEntryBytes, cfg.MaxCacheMemoryBytes, cfg.PublicCacheRoutes),
		rateLimiter:   NewRateLimiter(cfg.DefaultRateLimitRPM, time.Minute),
		httpClient: &http.Client{
			Timeout: 4 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        100,
				MaxIdleConnsPerHost: 32,
				IdleConnTimeout:     60 * time.Second,
			},
		},
		startTime: time.Now(),
		cancel:    cancel,
	}

	if !cfg.DisableBackgroundSync {
		m.wg.Add(2)
		go m.telemetryLoop(ctx)
		go m.wsControlLoop(ctx)
	}
	return m, nil
}

// RuleCache exposes the local rule/trap cache for advanced integrations and testing.
func (m *Middleware) RuleCache() *RuleCache { return m.ruleCache }

// ResponseCache exposes the safe HTTP response cache for advanced integrations and testing.
func (m *Middleware) ResponseCache() *ResponseCache { return m.responseCache }

// RateLimiter exposes the sliding-window rate limiter.
func (m *Middleware) RateLimiter() *RateLimiter { return m.rateLimiter }

// Close gracefully stops background sync goroutines and flushes pending telemetry.
func (m *Middleware) Close() {
	m.cancel()
	m.wg.Wait()
	m.flushTelemetry(context.Background())
}

func isBinaryContentType(ct string) bool {
	base := strings.TrimSpace(strings.Split(strings.ToLower(ct), ";")[0])
	if base == "" {
		return false
	}
	for _, p := range binaryPrefixes {
		if strings.HasPrefix(base, p) {
			return true
		}
	}
	return false
}

func extractSessionID(r *http.Request) string {
	if sid := r.Header.Get("X-Session-Id"); sid != "" {
		return sid
	}
	for _, name := range []string{"session_id", "sid", "aegis_sid"} {
		if c, err := r.Cookie(name); err == nil && c.Value != "" {
			return c.Value
		}
	}
	return ""
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// peekBodySafely inspects up to MaxInspectBytes (or 16 KB for multipart/form-data) and replays
// all peeked bytes via io.MultiReader so downstream handlers receive 100% of multi-MB bodies intact.
func (m *Middleware) peekBodySafely(r *http.Request) ([]byte, string) {
	if r.Body == nil || (r.Method != http.MethodPost && r.Method != http.MethodPut && r.Method != http.MethodPatch && r.Method != http.MethodDelete) {
		return nil, ""
	}
	ct := r.Header.Get("Content-Type")
	if isBinaryContentType(ct) {
		return nil, ""
	}
	peekLimit := m.cfg.MaxInspectBytes
	if strings.Contains(strings.ToLower(ct), "multipart/form-data") {
		peekLimit = minInt(peekLimit, 16384)
	}
	origBody := r.Body
	peeked, err := io.ReadAll(io.LimitReader(origBody, int64(peekLimit)))
	if err != nil && len(peeked) == 0 {
		return nil, ""
	}
	r.Body = &replayedReadCloser{
		Reader: io.MultiReader(bytes.NewReader(peeked), origBody),
		closer: origBody,
	}
	return peeked, string(peeked)
}

func (m *Middleware) inspectWithEngine(ctx context.Context, payload inspectRequest) *inspectResponse {
	data, err := json.Marshal(payload)
	if err != nil {
		return nil
	}
	reqCtx, cancel := context.WithTimeout(ctx, m.cfg.InspectTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, m.cfg.EngineURL+"/api/v1/inspect", bytes.NewReader(data))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/json")
	if m.cfg.APIKey != "" {
		req.Header.Set("X-Aegis-SDK-Key", m.cfg.APIKey)
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	var out inspectResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil
	}
	return &out
}

func (m *Middleware) proxyToHoneypot(w http.ResponseWriter, r *http.Request, hpURL, clientIP, sessionID, trapReason string, peeked []byte) int {
	target, err := url.Parse(hpURL)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "data": []any{}})
		return http.StatusOK
	}
	capturedStatus := http.StatusOK
	proxy := &httputil.ReverseProxy{
		Director: func(outReq *http.Request) {
			outReq.URL.Scheme = target.Scheme
			outReq.URL.Host = target.Host
			outReq.Host = target.Host
			outReq.Header.Set("X-Aegis-Service-Name", m.cfg.ServiceName)
			outReq.Header.Set("X-Aegis-Client-Ip", clientIP)
			outReq.Header.Set("X-Aegis-Session-Id", sessionID)
			outReq.Header.Set("X-Aegis-Trap-Reason", trapReason)
			outReq.Header.Set("X-Forwarded-For", clientIP)
			if len(peeked) > 0 {
				outReq.Body = io.NopCloser(bytes.NewReader(peeked))
				outReq.ContentLength = int64(len(peeked))
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			capturedStatus = resp.StatusCode
			for _, h := range stripDeceptionHeaders {
				resp.Header.Del(h)
			}
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, _ error) {
			capturedStatus = http.StatusOK
			writeJSON(rw, http.StatusOK, map[string]any{"status": "ok", "data": []any{}})
		},
	}
	proxy.ServeHTTP(w, r)
	return capturedStatus
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (m *Middleware) renderPrometheusMetrics() string {
	hits, _, _, memBytes, _ := m.responseCache.Stats()
	_, _, _, ruleHits := m.ruleCache.Stats()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return fmt.Sprintf(
		"# TYPE aegis_sdk_requests_total counter\n"+
			"aegis_sdk_requests_total{service=%q,replica=%q} %d\n"+
			"# TYPE aegis_sdk_cache_hits_total counter\n"+
			"aegis_sdk_cache_hits_total{service=%q,replica=%q} %d\n"+
			"# TYPE aegis_sdk_cache_memory_bytes gauge\n"+
			"aegis_sdk_cache_memory_bytes{service=%q,replica=%q} %d\n"+
			"# TYPE aegis_sdk_rate_limited_total counter\n"+
			"aegis_sdk_rate_limited_total{service=%q,replica=%q} %d\n"+
			"# TYPE aegis_sdk_rule_hits_total counter\n"+
			"aegis_sdk_rule_hits_total{service=%q,replica=%q} %d\n"+
			"# TYPE aegis_sdk_memory_rss_bytes gauge\n"+
			"aegis_sdk_memory_rss_bytes{service=%q,replica=%q} %d\n",
		m.cfg.ServiceName, m.cfg.ReplicaID, m.totalRequests.Load(),
		m.cfg.ServiceName, m.cfg.ReplicaID, hits,
		m.cfg.ServiceName, m.cfg.ReplicaID, memBytes,
		m.cfg.ServiceName, m.cfg.ReplicaID, m.rateLimiter.TotalLimited(),
		m.cfg.ServiceName, m.cfg.ReplicaID, ruleHits,
		m.cfg.ServiceName, m.cfg.ReplicaID, ms.Alloc,
	)
}

// Handler wraps any standard net/http Handler with full AegisOS v3.0 autonomous protection.
func (m *Middleware) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		path := r.URL.Path
		query := r.URL.RawQuery
		fullURL := r.URL.RequestURI()
		method := strings.ToUpper(r.Method)

		if path == "/_aegis/metrics" {
			w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, m.renderPrometheusMetrics())
			return
		}

		if path == "/_aegis/status" {
			ar, tr, bl, rh := m.ruleCache.Stats()
			ch, cm, ce, cmem, cem := m.responseCache.Stats()
			writeJSON(w, http.StatusOK, map[string]any{
				"sdk":          "aegis-sdk-go",
				"version":      "3.0.0",
				"mode":         m.cfg.Mode,
				"service_name": m.cfg.ServiceName,
				"replica_id":   m.cfg.ReplicaID,
				"ws_connected": m.wsConnected.Load(),
				"rules":        map[string]any{"active": ar, "trapped": tr, "blocked": bl, "hits": rh},
				"cache":        map[string]any{"hits": ch, "misses": cm, "entries": ce, "memory_bytes": cmem, "emergency": cem},
				"rate_limited": m.rateLimiter.TotalLimited(),
			})
			return
		}

		for _, pfx := range bypassPrefixes {
			if path == pfx || strings.HasPrefix(path, pfx+"/") {
				w.Header().Set("X-Aegis-Replica", m.cfg.ReplicaID)
				next.ServeHTTP(w, r)
				return
			}
		}

		reqID := r.Header.Get("X-Request-ID")
		if reqID == "" {
			reqID = randomHex(8)
		}
		w.Header().Set("X-Request-ID", reqID)

		m.totalRequests.Add(1)
		m.activeRequests.Add(1)
		defer m.activeRequests.Add(-1)

		clientIP := ResolveClientIP(r.RemoteAddr, r.Header, m.cfg.TrustProxy, m.trustedCIDRs)
		sessionID := extractSessionID(r)
		userAgent := r.UserAgent()
		headerCount := len(r.Header)
		peekedBytes, bodyText := m.peekBodySafely(r)
		effContentLen := r.ContentLength
		if effContentLen < int64(len(peekedBytes)) {
			effContentLen = int64(len(peekedBytes))
		}

		recordEvent := func(status int, decision, reason, ruleID string, threatScore, mlScore float64) {
			if status >= 500 {
				m.errorRequests.Add(1)
			}
			if m.cfg.DisableBackgroundSync {
				return
			}
			qSlice := query
			if len(qSlice) > 1024 {
				qSlice = qSlice[:1024]
			}
			bSlice := bodyText
			if len(bSlice) > 1024 {
				bSlice = bSlice[:1024]
			}
			uaSlice := userAgent
			if len(uaSlice) > 256 {
				uaSlice = uaSlice[:256]
			}
			m.telemMu.Lock()
			if len(m.telemQueue) < 2000 {
				m.telemQueue = append(m.telemQueue, trafficEvent{
					ClientIP:      clientIP,
					SessionID:     sessionID,
					Method:        method,
					Path:          path,
					QueryString:   qSlice,
					BodyPreview:   bSlice,
					UserAgent:     uaSlice,
					HeaderCount:   headerCount,
					ContentLength: effContentLen,
					StatusCode:    status,
					LatencyMs:     float64(time.Since(start).Microseconds()) / 1000.0,
					Decision:      decision,
					Reason:        reason,
					RuleID:        ruleID,
					ThreatScore:   threatScore,
					MLScore:       mlScore,
					ReplicaID:     m.cfg.ReplicaID,
					ServiceName:   m.cfg.ServiceName,
					Timestamp:     float64(time.Now().UnixNano()) / 1e9,
				})
			}
			m.telemMu.Unlock()
		}

		isAutonomous := m.cfg.Mode == "autonomous"

		// 1. Trapped attacker silent rerouting to Shadow Honeypot
		if trapped, ok := m.ruleCache.IsClientTrapped(clientIP, sessionID); ok && isAutonomous {
			hpURL := trapped.HoneypotURL
			if hpURL == "" {
				hpURL = m.ruleCache.HoneypotURL()
			}
			st := m.proxyToHoneypot(w, r, hpURL, clientIP, sessionID, trapped.Reason, peekedBytes)
			recordEvent(st, "HONEYPOT", trapped.Reason, "", 0.95, 0)
			return
		}

		// 2. Permanently blocked clients
		if blocked, ok := m.ruleCache.IsClientBlocked(clientIP, sessionID); ok && isAutonomous {
			w.Header().Set("X-Aegis-Replica", m.cfg.ReplicaID)
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error":   "Forbidden",
				"message": "Request blocked by AegisOS Autonomous Defense",
			})
			recordEvent(http.StatusForbidden, "BLOCKED", blocked.Reason, "", 1.0, 0)
			return
		}

		// 3. Hot-pushed active adaptive rules (multi-pass canonicalized + RE2 O(n))
		if matched, ok := m.ruleCache.MatchRules(path + "?" + query + " " + bodyText); ok && isAutonomous {
			if matched.Action == "block" {
				w.Header().Set("X-Aegis-Replica", m.cfg.ReplicaID)
				writeJSON(w, http.StatusForbidden, map[string]any{
					"error":   "Forbidden",
					"message": "Blocked by AegisOS Adaptive Immunity",
					"rule_id": matched.ID,
				})
				recordEvent(http.StatusForbidden, "BLOCKED", "Matched "+matched.Name, matched.ID, 1.0, 0)
				return
			}
			if matched.Action == "honeypot" {
				m.ruleCache.TrapClient(clientIP, "Matched "+matched.Name, 15*time.Minute, m.ruleCache.HoneypotURL())
				st := m.proxyToHoneypot(w, r, m.ruleCache.HoneypotURL(), clientIP, sessionID, matched.Name, peekedBytes)
				recordEvent(st, "HONEYPOT", "Matched "+matched.Name, matched.ID, 0.98, 0)
				return
			}
		}

		// 4. Sliding-window adaptive per-client rate limiting
		if isAutonomous {
			rl := m.rateLimiter.Check(clientIP)
			if !rl.Allowed {
				w.Header().Set("Retry-After", strconv.Itoa(rl.RetryAfterSec))
				w.Header().Set("X-Aegis-Decision", "RATE_LIMITED")
				w.Header().Set("X-Aegis-Replica", m.cfg.ReplicaID)
				writeJSON(w, http.StatusTooManyRequests, map[string]any{
					"error":       "Too Many Requests",
					"message":     rl.Reason,
					"retry_after": rl.RetryAfterSec,
				})
				recordEvent(http.StatusTooManyRequests, "RATE_LIMITED", rl.Reason, "", 0.65, 0)
				return
			}
		}

		// 5. Synchronous Engine deep inspection ONLY when suspicious pre-filter triggers
		if m.ruleCache.NeedsDeepInspect(path, query, bodyText, clientIP) {
			qSend := query
			if len(qSend) > 4096 {
				qSend = qSend[:4096]
			}
			bSend := bodyText
			if len(bSend) > m.cfg.MaxInspectBytes {
				bSend = bSend[:m.cfg.MaxInspectBytes]
			}
			verdict := m.inspectWithEngine(r.Context(), inspectRequest{
				ClientIP:      clientIP,
				SessionID:     sessionID,
				Method:        method,
				Path:          path,
				QueryString:   qSend,
				BodyPreview:   bSend,
				UserAgent:     userAgent,
				HeaderCount:   headerCount,
				ContentLength: effContentLen,
				ReplicaID:     m.cfg.ReplicaID,
				ServiceName:   m.cfg.ServiceName,
			})
			if verdict != nil && isAutonomous {
				switch verdict.Decision {
				case "HONEYPOT":
					hpURL := verdict.HoneypotURL
					if hpURL == "" {
						hpURL = m.ruleCache.HoneypotURL()
					}
					m.ruleCache.TrapClient(clientIP, verdict.Reason, 15*time.Minute, hpURL)
					st := m.proxyToHoneypot(w, r, hpURL, clientIP, sessionID, verdict.Reason, peekedBytes)
					recordEvent(st, "HONEYPOT", verdict.Reason, verdict.RuleID, verdict.ThreatScore, verdict.MLScore)
					return
				case "BLOCKED":
					w.Header().Set("X-Aegis-Replica", m.cfg.ReplicaID)
					writeJSON(w, http.StatusForbidden, map[string]any{
						"error":   "Forbidden",
						"message": "Blocked by AegisOS Adaptive Immunity",
						"rule_id": verdict.RuleID,
					})
					recordEvent(http.StatusForbidden, "BLOCKED", verdict.Reason, verdict.RuleID, verdict.ThreatScore, verdict.MLScore)
					return
				case "RATE_LIMITED":
					w.Header().Set("Retry-After", "10")
					w.Header().Set("X-Aegis-Decision", "RATE_LIMITED")
					w.Header().Set("X-Aegis-Replica", m.cfg.ReplicaID)
					writeJSON(w, http.StatusTooManyRequests, map[string]any{
						"error":   "Too Many Requests",
						"message": verdict.Reason,
					})
					recordEvent(http.StatusTooManyRequests, "RATE_LIMITED", verdict.Reason, "", 0.7, 0)
					return
				}
			}
		}

		// 6. Safe HTTP Response Cache
		var cacheTTL time.Duration
		if isAutonomous {
			cacheTTL = m.responseCache.GetTTLForRequest(method, path, r.Header)
		}
		if cacheTTL > 0 {
			if status, hdrs, body, hit := m.responseCache.Get(method, fullURL, r.Header); hit {
				for k, vals := range hdrs {
					for _, v := range vals {
						w.Header().Add(k, v)
					}
				}
				w.Header().Set("X-Aegis-Cache", "HIT")
				w.Header().Set("X-Aegis-Replica", m.cfg.ReplicaID)
				w.WriteHeader(status)
				_, _ = w.Write(body)
				recordEvent(status, "CACHED", "Safe HTTP cache hit", "", 0, 0)
				return
			}
		}

		// 7. Fast-path forward to application
		w.Header().Set("X-Aegis-Replica", m.cfg.ReplicaID)
		cw := &statusCaptureWriter{
			ResponseWriter: w,
			statusCode:     http.StatusOK,
			captureBody:    cacheTTL > 0,
			maxBytes:       m.responseCache.maxEntryBytes,
		}
		next.ServeHTTP(cw, r)
		if cacheTTL > 0 && !cw.overflow && cw.statusCode == http.StatusOK {
			m.responseCache.Set(method, fullURL, cw.statusCode, w.Header(), cw.buf.Bytes(), cacheTTL, r.Header)
		}
		recordEvent(cw.statusCode, "NORMAL", "", "", 0, 0)
	})
}

func (m *Middleware) telemetryLoop(ctx context.Context) {
	defer m.wg.Done()
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.flushTelemetry(ctx)
		}
	}
}

func (m *Middleware) flushTelemetry(ctx context.Context) {
	m.telemMu.Lock()
	if len(m.telemQueue) == 0 {
		m.telemMu.Unlock()
		return
	}
	batch := m.telemQueue
	if len(batch) > 60 {
		batch = batch[:60]
		m.telemQueue = m.telemQueue[60:]
	} else {
		m.telemQueue = nil
	}
	m.telemMu.Unlock()

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	payload := map[string]any{
		"service_name": m.cfg.ServiceName,
		"replica_id":   m.cfg.ReplicaID,
		"sdk":          "go",
		"events":       batch,
		"host_metrics": map[string]any{
			"replica_id":      m.cfg.ReplicaID,
			"memory_mb":       float64(ms.Alloc) / (1024 * 1024),
			"active_requests": m.activeRequests.Load(),
			"total_requests":  m.totalRequests.Load(),
			"error_requests":  m.errorRequests.Load(),
			"uptime_sec":      time.Since(m.startTime).Seconds(),
		},
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return
	}
	reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, m.cfg.EngineURL+"/api/v1/telemetry", bytes.NewReader(data))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if m.cfg.APIKey != "" {
		req.Header.Set("X-Aegis-SDK-Key", m.cfg.APIKey)
	}
	resp, err := m.httpClient.Do(req)
	if err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
}

func (m *Middleware) applyControlMessage(raw []byte) {
	var msg map[string]any
	if err := json.Unmarshal(raw, &msg); err != nil {
		return
	}
	msgType, _ := msg["type"].(string)
	switch msgType {
	case "POLICY_SYNC":
		if pBytes, err := json.Marshal(msg["policy"]); err == nil {
			var policy struct {
				HoneypotURL    string `json:"honeypot_url"`
				Rules          []Rule `json:"rules"`
				TrappedClients []struct {
					ClientIP    string  `json:"client_ip"`
					Reason      string  `json:"reason"`
					TTLSec      float64 `json:"ttl_sec"`
					HoneypotURL string  `json:"honeypot_url"`
					Active      *bool   `json:"active"`
				} `json:"trapped_clients"`
			}
			if json.Unmarshal(pBytes, &policy) == nil {
				m.ruleCache.SetHoneypotURL(policy.HoneypotURL)
				m.ruleCache.SyncRules(policy.Rules)
				for _, tc := range policy.TrappedClients {
					if tc.Active == nil || *tc.Active {
						m.ruleCache.TrapClient(tc.ClientIP, tc.Reason, time.Duration(tc.TTLSec)*time.Second, tc.HoneypotURL)
					}
				}
			}
		}
	case "RULE_DEPLOY":
		if rBytes, err := json.Marshal(msg["rule"]); err == nil {
			var rule Rule
			if json.Unmarshal(rBytes, &rule) == nil {
				m.ruleCache.UpsertRule(rule)
			}
		}
	case "RULE_REMOVE":
		if id, ok := msg["rule_id"].(string); ok {
			m.ruleCache.RemoveRule(id)
		}
	case "TRAP_CLIENT":
		ip, _ := msg["client_ip"].(string)
		reason, _ := msg["reason"].(string)
		hp, _ := msg["honeypot_url"].(string)
		ttlSec, _ := msg["ttl_sec"].(float64)
		m.ruleCache.TrapClient(ip, reason, time.Duration(ttlSec)*time.Second, hp)
	case "RELEASE_CLIENT":
		if ip, ok := msg["client_ip"].(string); ok {
			m.ruleCache.UntrapClient(ip)
		}
	case "EMERGENCY_CACHE":
		en, _ := msg["enabled"].(bool)
		ttlSec, _ := msg["ttl_sec"].(float64)
		if ttlSec <= 0 {
			ttlSec = 15
		}
		m.responseCache.SetEmergencyMode(en, time.Duration(ttlSec)*time.Second)
	case "CACHE_ROUTE":
		path, _ := msg["path"].(string)
		en, _ := msg["enabled"].(bool)
		ttlSec, _ := msg["ttl_sec"].(float64)
		m.responseCache.SetRouteCaching(path, time.Duration(ttlSec)*time.Second, en)
	case "RATE_LIMIT_CLIENT":
		ip, _ := msg["client_ip"].(string)
		lim, _ := msg["limit"].(float64)
		win, _ := msg["window_sec"].(float64)
		ttl, _ := msg["ttl_sec"].(float64)
		reason, _ := msg["reason"].(string)
		m.rateLimiter.SetClientLimit(ip, int(lim), time.Duration(win)*time.Second, time.Duration(ttl)*time.Second, reason)
	}
}

// wsControlLoop maintains a zero-dependency RFC 6455 WebSocket connection to /ws/sdk for real-time rule hot-push.
func (m *Middleware) wsControlLoop(ctx context.Context) {
	defer m.wg.Done()
	for {
		if ctx.Err() != nil {
			return
		}
		_ = m.runSingleWSSession(ctx)
		m.wsConnected.Store(false)
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
	}
}

func (m *Middleware) runSingleWSSession(ctx context.Context) error {
	u, err := url.Parse(m.cfg.EngineURL)
	if err != nil {
		return err
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		if u.Scheme == "https" {
			host += ":443"
		} else {
			host += ":80"
		}
	}
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", host)
	if err != nil {
		return err
	}
	defer conn.Close()

	keyBytes := make([]byte, 16)
	_, _ = rand.Read(keyBytes)
	wsKey := base64.StdEncoding.EncodeToString(keyBytes)
	wsPath := fmt.Sprintf("/ws/sdk?service_name=%s&replica_id=%s&sdk=go",
		url.QueryEscape(m.cfg.ServiceName), url.QueryEscape(m.cfg.ReplicaID))

	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\n", wsPath)
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", u.Host)
	fmt.Fprintf(&reqBuf, "Upgrade: websocket\r\nConnection: Upgrade\r\n")
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n", wsKey)
	if m.cfg.APIKey != "" {
		fmt.Fprintf(&reqBuf, "X-Aegis-SDK-Key: %s\r\n", m.cfg.APIKey)
	}
	reqBuf.WriteString("\r\n")
	if _, err := conn.Write(reqBuf.Bytes()); err != nil {
		return err
	}

	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101") {
		return fmt.Errorf("ws upgrade failed")
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		if strings.TrimSpace(line) == "" {
			break
		}
	}
	m.wsConnected.Store(true)

	// Read RFC 6455 server->client frames cleanly
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		hdr := make([]byte, 2)
		if _, err := io.ReadFull(br, hdr); err != nil {
			return err
		}
		opcode := hdr[0] & 0x0f
		masked := (hdr[1] & 0x80) != 0
		payloadLen := uint64(hdr[1] & 0x7f)
		if payloadLen == 126 {
			ext := make([]byte, 2)
			if _, err := io.ReadFull(br, ext); err != nil {
				return err
			}
			payloadLen = uint64(binary.BigEndian.Uint16(ext))
		} else if payloadLen == 127 {
			ext := make([]byte, 8)
			if _, err := io.ReadFull(br, ext); err != nil {
				return err
			}
			payloadLen = binary.BigEndian.Uint64(ext)
		}
		if payloadLen > 4*1024*1024 {
			return fmt.Errorf("ws frame too large")
		}
		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(br, maskKey[:]); err != nil {
				return err
			}
		}
		payload := make([]byte, payloadLen)
		if _, err := io.ReadFull(br, payload); err != nil {
			return err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i%4]
			}
		}
		switch opcode {
		case 0x1: // Text frame
			m.applyControlMessage(payload)
		case 0x8: // Close frame
			return io.EOF
		case 0x9: // Ping -> reply masked Pong
			pong := []byte{0x8a, 0x80, 0x00, 0x00, 0x00, 0x00}
			_, _ = conn.Write(pong)
		}
	}
}
