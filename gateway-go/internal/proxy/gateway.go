package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/http3"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"github.com/ABHIJEET5413/AegisOS/gateway-go/internal/bola"
	"github.com/ABHIJEET5413/AegisOS/gateway-go/internal/cache"
	"github.com/ABHIJEET5413/AegisOS/gateway-go/internal/config"
	"github.com/ABHIJEET5413/AegisOS/gateway-go/internal/ipresolver"
	"github.com/ABHIJEET5413/AegisOS/gateway-go/internal/ja4"
	"github.com/ABHIJEET5413/AegisOS/gateway-go/internal/metrics"
	"github.com/ABHIJEET5413/AegisOS/gateway-go/internal/ml"
	"github.com/ABHIJEET5413/AegisOS/gateway-go/internal/openapi"
	"github.com/ABHIJEET5413/AegisOS/gateway-go/internal/peek"
	"github.com/ABHIJEET5413/AegisOS/gateway-go/internal/ratelimit"
	"github.com/ABHIJEET5413/AegisOS/gateway-go/internal/rules"
	"github.com/ABHIJEET5413/AegisOS/gateway-go/internal/waf"
	"github.com/ABHIJEET5413/AegisOS/gateway-go/internal/wsclient"
)

var (
	bypassPrefixes = []string{"/health", "/healthz", "/readyz", "/metrics", "/_aegis"}
	stripHPHeaders = []string{"X-Aegis-Honeypot", "X-Aegis-Canary", "X-Honeypot-Node", "X-Powered-By"}
	proxyBufPool   = &bytesBufferPool{
		pool: sync.Pool{New: func() any { b := make([]byte, 32*1024); return &b }},
	}
)

type bytesBufferPool struct{ pool sync.Pool }

func (p *bytesBufferPool) Get() []byte  { return *(p.pool.Get().(*[]byte)) }
func (p *bytesBufferPool) Put(b []byte) { p.pool.Put(&b) }

type upstreamNode struct {
	ID       string `json:"id"`
	URL      string `json:"url"`
	Service  string `json:"service"`
	Healthy  bool   `json:"healthy"`
	failures int
	parsed   *url.URL
}

type servicePool struct {
	Service       string
	HostMatch     []string
	PathPrefix    string
	StripPrefix   bool
	InlineProtect bool
	H2CUpstream   bool
	Upstreams     []*upstreamNode
	rrIdx         atomic.Uint64
}

type serviceProtector struct {
	serviceName   string
	ruleCache     *rules.RuleCache
	responseCache *cache.ResponseCache
	rateLimiter   *ratelimit.RateLimiter
	wsClient      *wsclient.Client
	mlHolder      *ml.Holder
	clientTracker *ml.ClientBehaviorTracker
	openapiVal    *openapi.Validator
	bolaDet       *bola.Detector
}

type inspectReq struct {
	ClientIP       string `json:"client_ip"`
	SessionID      string `json:"session_id"`
	Method         string `json:"method"`
	Path           string `json:"path"`
	QueryString    string `json:"query_string"`
	BodyPreview    string `json:"body_preview"`
	UserAgent      string `json:"user_agent"`
	HeadersPreview string `json:"headers_preview"`
	ContentType    string `json:"content_type"`
	AuthHeader     string `json:"auth_header"`
	HeaderCount    int    `json:"header_count"`
	ContentLength  int64  `json:"content_length"`
	ReplicaID      string `json:"replica_id"`
	ServiceName    string `json:"service_name"`
}

type inspectResp struct {
	Decision    string  `json:"decision"`
	ThreatScore float64 `json:"threat_score"`
	MLScore     float64 `json:"ml_score"`
	RuleID      string  `json:"rule_id"`
	Reason      string  `json:"reason"`
	HoneypotURL string  `json:"honeypot_url"`
}

// Gateway is the production AegisOS v7.0 Go Edge Gateway supporting HTTP/1.1, HTTP/2 (h2c & TLS),
// HTTP/3 (QUIC), embedded Coraza + Adaptive Per-Session OWASP CRS v4 (PL1 -> PL2/PL3),
// In-Process Go Layer-2 (22-feature Pure ML + OpenAPI 3.x + BOLA/IDOR), JA4/JA4H TLS/HTTP
// Fingerprinting, WebSockets, gRPC passthrough, multi-service routing, and Zero-Code Edge Protection.
type Gateway struct {
	cfg            config.Config
	trustedCIDRs   []*net.IPNet
	allowedMethods map[string]struct{}
	allowHeaderVal string
	crsWAF         *waf.Engine
	ja4Policy      *ja4.Policy
	metrics        *metrics.Collector
	httpTransport  *http.Transport
	h2cTransport   *http2.Transport
	engineClient   *http.Client

	mu         sync.RWMutex
	pools      map[string]*servicePool
	protectors map[string]*serviceProtector

	draining      atomic.Bool
	proxyServer   *http.Server
	controlServer *http.Server
	h3Server      *http3.Server
	proxyLn       net.Listener
	controlLn     net.Listener
	h3Conn        net.PacketConn
	certReloader  *CertReloader

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func New(cfg config.Config) (*Gateway, error) {
	if err := cfg.NormalizeAndValidate(); err != nil {
		return nil, err
	}
	httpTr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   256,
		MaxConnsPerHost:       0,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	h2cTr := &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	}
	engineTr := &http.Transport{
		MaxIdleConns:        256,
		MaxIdleConnsPerHost: 128,
		IdleConnTimeout:     60 * time.Second,
	}

	allowedMap := make(map[string]struct{}, len(cfg.AllowedMethods))
	for _, m := range cfg.AllowedMethods {
		allowedMap[strings.ToUpper(m)] = struct{}{}
	}
	var crsEngine *waf.Engine
	if cfg.CRSEnabled {
		var wErr error
		crsEngine, wErr = waf.New(waf.Config{
			Enabled:          true,
			ParanoiaLevel:    cfg.CRSParanoiaLevel,
			AdaptivePL:       cfg.CRSAdaptivePL,
			MaxAdaptivePL:    cfg.CRSMaxAdaptivePL,
			EscalationTTL:    cfg.CRSEscalationTTL,
			AnomalyThreshold: cfg.CRSAnomalyThreshold,
			Action:           cfg.CRSAction,
			ExtraRulesPath:   cfg.CRSExtraRules,
			AllowedMethods:   cfg.AllowedMethods,
		})
		if wErr != nil {
			return nil, fmt.Errorf("failed initializing embedded Coraza CRS v4 WAF: %w", wErr)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	gw := &Gateway{
		cfg:            cfg,
		trustedCIDRs:   ipresolver.ParseTrustedProxies(cfg.TrustedProxies),
		allowedMethods: allowedMap,
		allowHeaderVal: strings.Join(cfg.AllowedMethods, ", "),
		crsWAF:         crsEngine,
		ja4Policy:      ja4.NewPolicy(cfg.JA4AllowList, cfg.JA4DenyList),
		metrics:        metrics.New(),
		httpTransport:  httpTr,
		h2cTransport:   h2cTr,
		engineClient:   &http.Client{Timeout: 4 * time.Second, Transport: engineTr},
		pools:          make(map[string]*servicePool),
		protectors:     make(map[string]*serviceProtector),
		ctx:            ctx,
		cancel:         cancel,
	}

	if len(cfg.InitialUpstreams) > 0 {
		entries := make([]config.UpstreamEntry, 0, len(cfg.InitialUpstreams))
		for i, u := range cfg.InitialUpstreams {
			entries = append(entries, config.UpstreamEntry{ID: fmt.Sprintf("default-%d", i+1), URL: u})
		}
		gw.UpsertServicePool(config.RouteSpec{
			Service:   "default",
			Upstreams: entries,
		})
	}
	for _, r := range cfg.InitialRoutes {
		gw.UpsertServicePool(r)
	}

	if cfg.HealthInterval > 0 {
		gw.wg.Add(1)
		go gw.healthLoop(ctx)
	}
	return gw, nil
}

func (g *Gateway) getOrCreateProtectorLocked(svc string) *serviceProtector {
	if p, ok := g.protectors[svc]; ok {
		return p
	}
	rc := rules.NewRuleCache(g.cfg.HoneypotURL)
	respCache := cache.New(g.cfg.MaxCacheEntries, g.cfg.MaxCacheEntryBytes, g.cfg.MaxCacheMemoryBytes)
	rl := ratelimit.New(g.cfg.DefaultRateLimitRPM, time.Minute)
	wsc := wsclient.New(
		g.cfg.EngineURL,
		g.cfg.SDKAPIKey,
		svc,
		g.cfg.Mode,
		rc,
		respCache,
		rl,
		g.engineClient,
		nil,
		g.cfg.DisableBackgroundSync,
	)
	mlHolder := ml.NewHolder()
	clientTracker := ml.NewClientBehaviorTracker(16384)
	openapiVal := openapi.NewValidator(svc)
	bolaDet := bola.NewDetector(bola.Config{
		DefaultAction: g.cfg.BOLAAction,
	})
	wsc.SetLayer2Handlers(
		func(raw []byte) {
			_ = mlHolder.UpdateFromJSON(raw)
		},
		func(mode string, specRaw []byte) {
			_, _ = openapiVal.LoadSpecJSON(specRaw, mode)
		},
	)
	p := &serviceProtector{
		serviceName:   svc,
		ruleCache:     rc,
		responseCache: respCache,
		rateLimiter:   rl,
		wsClient:      wsc,
		mlHolder:      mlHolder,
		clientTracker: clientTracker,
		openapiVal:    openapiVal,
		bolaDet:       bolaDet,
	}
	g.protectors[svc] = p
	return p
}

// Protector exposes a service's RuleCache/ResponseCache/RateLimiter for testing & observability.
func (g *Gateway) Protector(service string) (*rules.RuleCache, *cache.ResponseCache, *ratelimit.RateLimiter) {
	g.mu.RLock()
	p := g.protectors[service]
	g.mu.RUnlock()
	if p == nil {
		return nil, nil, nil
	}
	return p.ruleCache, p.responseCache, p.rateLimiter
}

// Layer2 exposes a service's in-process Go Pure ML holder, OpenAPI validator, and BOLA detector.
func (g *Gateway) Layer2(service string) (*ml.Holder, *openapi.Validator, *bola.Detector) {
	g.mu.RLock()
	p := g.protectors[service]
	g.mu.RUnlock()
	if p == nil {
		return nil, nil, nil
	}
	return p.mlHolder, p.openapiVal, p.bolaDet
}

// CRSEngine exposes the embedded adaptive Coraza CRS v4 engine for inspection & testing.
func (g *Gateway) CRSEngine() *waf.Engine { return g.crsWAF }

func normalizeHost(h string) string {
	s := strings.ToLower(strings.TrimSpace(h))
	if strings.HasPrefix(s, "[") {
		if idx := strings.IndexByte(s, ']'); idx > 0 {
			return s[:idx+1]
		}
		return s
	}
	if idx := strings.IndexByte(s, ':'); idx > 0 {
		return s[:idx]
	}
	return s
}

func normalizePathPrefix(p string) string {
	s := strings.TrimSpace(p)
	if s == "" {
		return ""
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	if len(s) > 1 && strings.HasSuffix(s, "/") {
		s = strings.TrimRight(s, "/")
	}
	return s
}

func pathMatchesPrefix(pathname, prefix string) bool {
	if prefix == "" || prefix == "/" {
		return true
	}
	return pathname == prefix || strings.HasPrefix(pathname, prefix+"/")
}

func hostMatches(reqHost string, patterns []string) bool {
	for _, pat := range patterns {
		if pat == reqHost {
			return true
		}
		if strings.HasPrefix(pat, "*.") && strings.HasSuffix(reqHost, pat[1:]) && len(reqHost) > len(pat)-1 {
			return true
		}
	}
	return false
}

// UpsertServicePool registers or updates a service routing pool atomically.
func (g *Gateway) UpsertServicePool(spec config.RouteSpec) {
	svc := strings.TrimSpace(spec.Service)
	if svc == "" {
		svc = "default"
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	existing := g.pools[svc]

	var hosts []string
	if spec.HostMatch != nil {
		for _, h := range spec.HostMatch {
			if nh := normalizeHost(h); nh != "" {
				hosts = append(hosts, nh)
			}
		}
	} else if existing != nil {
		hosts = existing.HostMatch
	}

	pfx := normalizePathPrefix(spec.PathPrefix)
	if spec.PathPrefix == "" && existing != nil {
		pfx = existing.PathPrefix
	}
	strip := spec.StripPrefix
	if !spec.StripPrefix && existing != nil && spec.PathPrefix == "" {
		strip = existing.StripPrefix
	}

	inline := g.cfg.InlineProtect
	if spec.InlineProtect != nil {
		inline = *spec.InlineProtect
	} else if existing != nil {
		inline = existing.InlineProtect
	}

	h2cUp := spec.H2CUpstream
	if !h2cUp && existing != nil {
		h2cUp = existing.H2CUpstream
	}

	nodes := make([]*upstreamNode, 0, len(spec.Upstreams))
	for idx, u := range spec.Upstreams {
		rawURL := strings.TrimRight(strings.TrimSpace(u.URL), "/")
		if rawURL == "" {
			continue
		}
		parsed, err := url.Parse(rawURL)
		if err != nil || parsed.Host == "" {
			continue
		}
		id := strings.TrimSpace(u.ID)
		if id == "" {
			id = fmt.Sprintf("%s-%d", svc, idx+1)
		}
		healthy := true
		if u.Healthy != nil {
			healthy = *u.Healthy
		}
		nodes = append(nodes, &upstreamNode{
			ID:      id,
			URL:     rawURL,
			Service: svc,
			Healthy: healthy,
			parsed:  parsed,
		})
	}

	g.pools[svc] = &servicePool{
		Service:       svc,
		HostMatch:     hosts,
		PathPrefix:    pfx,
		StripPrefix:   strip,
		InlineProtect: inline,
		H2CUpstream:   h2cUp,
		Upstreams:     nodes,
	}
	if inline {
		g.getOrCreateProtectorLocked(svc)
	}
}

func (g *Gateway) resolvePool(r *http.Request) *servicePool {
	reqHost := normalizeHost(r.Header.Get("X-Forwarded-Host"))
	if reqHost == "" {
		reqHost = normalizeHost(r.Host)
	}
	pathname := r.URL.Path

	g.mu.RLock()
	defer g.mu.RUnlock()

	var best *servicePool
	bestScore := -1
	poolCount := len(g.pools)

	for _, pool := range g.pools {
		if len(pool.Upstreams) == 0 {
			continue
		}
		hasHosts := len(pool.HostMatch) > 0
		hasPfx := pool.PathPrefix != ""
		hostOK := hasHosts && hostMatches(reqHost, pool.HostMatch)
		pfxOK := hasPfx && pathMatchesPrefix(pathname, pool.PathPrefix)
		if hasHosts && !hostOK {
			continue
		}
		if hasPfx && !pfxOK {
			continue
		}
		score := 0
		switch {
		case hostOK && pfxOK:
			score = 3000 + len(pool.PathPrefix)
		case pfxOK:
			score = 2000 + len(pool.PathPrefix)
		case hostOK:
			score = 1500
		case pool.Service == "default":
			score = 100
		case poolCount == 1:
			score = 50
		default:
			continue
		}
		if score > bestScore {
			bestScore = score
			best = pool
		}
	}
	return best
}

func (g *Gateway) pickUpstream(pool *servicePool) *upstreamNode {
	if pool == nil {
		return nil
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	healthy := make([]*upstreamNode, 0, len(pool.Upstreams))
	for _, u := range pool.Upstreams {
		if u.Healthy {
			healthy = append(healthy, u)
		}
	}
	if len(healthy) == 0 {
		return nil
	}
	idx := pool.rrIdx.Add(1) - 1
	return healthy[int(idx%uint64(len(healthy)))]
}

func rewritePath(reqPath string, pool *servicePool) string {
	if pool == nil || !pool.StripPrefix || pool.PathPrefix == "" || pool.PathPrefix == "/" {
		return reqPath
	}
	if reqPath == pool.PathPrefix {
		return "/"
	}
	if strings.HasPrefix(reqPath, pool.PathPrefix+"/") {
		return reqPath[len(pool.PathPrefix):]
	}
	return reqPath
}

func constantTimeEquals(a, b string) bool {
	if a == "" || b == "" || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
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

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (g *Gateway) inspectWithEngine(ctx context.Context, payload inspectReq) *inspectResp {
	if g.cfg.EngineURL == "" {
		return nil
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return nil
	}
	reqCtx, cancel := context.WithTimeout(ctx, g.cfg.InspectTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, g.cfg.EngineURL+"/api/v1/inspect", bytes.NewReader(data))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/json")
	if g.cfg.SDKAPIKey != "" {
		req.Header.Set("X-Aegis-SDK-Key", g.cfg.SDKAPIKey)
	}
	resp, err := g.engineClient.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	var out inspectResp
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil
	}
	return &out
}

func (g *Gateway) proxyToHoneypot(w http.ResponseWriter, r *http.Request, hpURL, serviceName, clientIP, sessionID, trapReason string, bodyBytes []byte) int {
	target, err := url.Parse(hpURL)
	if err != nil || target.Host == "" {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "data": []any{}})
		return http.StatusOK
	}
	capturedStatus := http.StatusOK
	rp := &httputil.ReverseProxy{
		Transport: g.httpTransport,
		Director: func(outReq *http.Request) {
			outReq.URL.Scheme = target.Scheme
			outReq.URL.Host = target.Host
			outReq.Host = target.Host
			outReq.Header.Set("X-Aegis-Service-Name", serviceName)
			outReq.Header.Set("X-Aegis-Client-Ip", clientIP)
			outReq.Header.Set("X-Aegis-Session-Id", sessionID)
			outReq.Header.Set("X-Aegis-Trap-Reason", trapReason)
			outReq.Header.Set("X-Forwarded-For", clientIP)
			if len(bodyBytes) > 0 {
				outReq.Body = io.NopCloser(bytes.NewReader(bodyBytes))
				outReq.ContentLength = int64(len(bodyBytes))
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			capturedStatus = resp.StatusCode
			for _, h := range stripHPHeaders {
				resp.Header.Del(h)
			}
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, _ error) {
			capturedStatus = http.StatusOK
			writeJSON(rw, http.StatusOK, map[string]any{"status": "ok", "data": []any{}})
		},
	}
	rp.ServeHTTP(w, r)
	return capturedStatus
}

// ProxyHandler returns the main edge HTTP/HTTP2/gRPC/WebSocket handler.
func (g *Gateway) ProxyHandler() http.Handler {
	return http.HandlerFunc(g.serveProxy)
}

func (g *Gateway) serveProxy(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if g.draining.Load() {
		w.Header().Set("Connection", "close")
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "Service Unavailable", "message": "Gateway draining"})
		return
	}
	if r.URL.Path == "/metrics" && r.Method == http.MethodGet && g.resolvePool(r) == nil {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = io.WriteString(w, g.metrics.RenderPrometheus())
		return
	}
	if g.cfg.MaxBodyBytes > 0 && r.ContentLength > g.cfg.MaxBodyBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "Payload Too Large", "max_bytes": g.cfg.MaxBodyBytes})
		return
	}

	pool := g.resolvePool(r)
	upstream := g.pickUpstream(pool)
	if pool == nil || upstream == nil {
		w.Header().Set("X-Aegis-Gateway", "no-healthy-upstreams")
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "Service Unavailable", "message": "No healthy upstream backends available"})
		return
	}

	svcName := pool.Service
	effectivePath := rewritePath(r.URL.Path, pool)
	query := r.URL.RawQuery
	fullURL := effectivePath
	if query != "" {
		fullURL += "?" + query
	}
	method := strings.ToUpper(r.Method)
	clientIP := ipresolver.ResolveEdgeClientIP(r, g.trustedCIDRs)
	sessionID := extractSessionID(r)
	reqID := r.Header.Get("X-Request-ID")
	if reqID == "" {
		reqID = randomHex(8)
	}
	userAgent := r.UserAgent()
	contentType := r.Header.Get("Content-Type")
	authHeader := r.Header.Get("Authorization")
	headersPreview := rules.ExtractInspectableHeaders(r.Header)
	headerCount := len(r.Header)

	var protector *serviceProtector
	if pool.InlineProtect {
		g.mu.RLock()
		protector = g.protectors[svcName]
		g.mu.RUnlock()
		if protector == nil {
			g.mu.Lock()
			protector = g.getOrCreateProtectorLocked(svcName)
			g.mu.Unlock()
		}
	}

	isBypass := false
	for _, pfx := range bypassPrefixes {
		if effectivePath == pfx || strings.HasPrefix(effectivePath, pfx+"/") {
			isBypass = true
			break
		}
	}

	var tailBlockedMu sync.Mutex
	var tailVerdict *inspectResp
	var bodyTextForTelemetry string
	var effContentLen int64 = r.ContentLength
	var cacheTTL time.Duration
	activePL := g.cfg.CRSParanoiaLevel
	var inprocMLScore float64

	ja4Info := ja4.FromContext(r.Context())
	ja4h := ja4.ComputeJA4H(r)
	if ja4Info != nil && ja4Info.JA4 != "" {
		g.metrics.IncJA4Fingerprinted()
	}
	ja4Verdict := g.ja4Policy.Evaluate(ja4Info, ja4h, userAgent)
	actorKey := clientIP
	if sessionID != "" {
		actorKey = clientIP + ":" + sessionID
	}

	record := func(status int, decision, reason, ruleID string, threatScore, mlScore float64) {
		latUs := time.Since(start).Microseconds()
		g.metrics.IncRequest(svcName, decision, latUs)
		if protector != nil && !g.cfg.DisableBackgroundSync {
			qSlice := query
			if len(qSlice) > 1024 {
				qSlice = qSlice[:1024]
			}
			bSlice := bodyTextForTelemetry
			if len(bSlice) > 1024 {
				bSlice = bSlice[:1024]
			}
			uaSlice := userAgent
			if len(uaSlice) > 256 {
				uaSlice = uaSlice[:256]
			}
			if mlScore == 0 && inprocMLScore > 0 {
				mlScore = inprocMLScore
			}
			protector.wsClient.Enqueue(wsclient.TrafficEvent{
				ClientIP:      clientIP,
				SessionID:     sessionID,
				Method:        method,
				Path:          effectivePath,
				QueryString:   qSlice,
				BodyPreview:   bSlice,
				UserAgent:     uaSlice,
				ContentType:   contentType,
				HeaderCount:   headerCount,
				ContentLength: effContentLen,
				StatusCode:    status,
				LatencyMs:     float64(latUs) / 1000.0,
				Decision:      decision,
				Reason:        reason,
				RuleID:        ruleID,
				ThreatScore:   threatScore,
				MLScore:       mlScore,
				ParanoiaLevel: activePL,
				JA4:           ja4Verdict.JA4,
				JA4H:          ja4h,
				Timestamp:     float64(time.Now().UnixNano()) / 1e9,
			})
		}
	}

	isAutonomous := g.cfg.Mode == "autonomous"

	// Zero-Code Edge Protection pipeline (runs when pool.InlineProtect is enabled)
	if protector != nil && !isBypass {
		// 0a. JA4 / JA4H TLS & HTTP Fingerprint Enforcement
		if isAutonomous && ja4Verdict.Blocked {
			g.metrics.IncJA4Block()
			w.Header().Set("X-Request-ID", reqID)
			w.Header().Set("X-Aegis-Decision", "BLOCKED")
			w.Header().Set("X-Aegis-Service", svcName)
			if ja4Verdict.JA4 != "" {
				w.Header().Set("X-Aegis-JA4", ja4Verdict.JA4)
			}
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error":   "Forbidden",
				"message": ja4Verdict.Reason,
				"rule_id": "aegis-ja4-denylist",
			})
			record(http.StatusForbidden, "BLOCKED", ja4Verdict.Reason, "aegis-ja4-denylist", 0.98, 0)
			return
		}
		if isAutonomous && !ja4Verdict.Allowed && ja4Verdict.BotRiskScore >= 0.45 && g.crsWAF != nil {
			if _, escalated := g.crsWAF.EscalateSession(svcName, actorKey, ja4Verdict.Reason, 1); escalated {
				g.metrics.IncCRSPLEscalation()
			}
		}

		// 0b. Strict RFC HTTP method hygiene (closes GoTestWAF `non-crud` & verb-tampering probes)
		if isAutonomous && len(g.allowedMethods) > 0 {
			if _, ok := g.allowedMethods[method]; !ok {
				w.Header().Set("Allow", g.allowHeaderVal)
				w.Header().Set("X-Request-ID", reqID)
				w.Header().Set("X-Aegis-Decision", "BLOCKED")
				w.Header().Set("X-Aegis-Service", svcName)
				g.metrics.IncRuleHit()
				writeJSON(w, http.StatusForbidden, map[string]any{
					"error":   "Method Not Allowed",
					"message": "HTTP method rejected by AegisOS Edge Method Enforcement",
					"rule_id": "aegis-method-enforcement",
				})
				record(http.StatusForbidden, "BLOCKED", "Disallowed HTTP method "+method, "aegis-method-enforcement", 0.92, 0)
				return
			}
		}

		// Streaming tail inspection callback for > 144 KB multi-MB uploads (runs at EOF BEFORE upstream response commits!)
		onStreamingTail := func(tail []byte, totalBytes int64) {
			if len(tail) == 0 || !isAutonomous {
				return
			}
			tailText := string(tail)
			if matched, ok := protector.ruleCache.MatchRules(tailText); ok {
				g.metrics.IncRuleHit()
				tailBlockedMu.Lock()
				tailVerdict = &inspectResp{
					Decision:    strings.ToUpper(matched.Action),
					ThreatScore: 0.98,
					RuleID:      matched.ID,
					Reason:      "Trailing payload matched " + matched.Name,
					HoneypotURL: protector.ruleCache.HoneypotURL(),
				}
				if tailVerdict.Decision == "BLOCK" {
					tailVerdict.Decision = "BLOCKED"
				}
				tailBlockedMu.Unlock()
				return
			}
			if g.crsWAF != nil {
				if crsEval := g.crsWAF.EvaluateTailChunk(clientIP, method, effectivePath, tail); crsEval.Interrupted {
					g.metrics.IncCRSBlock()
					dec := "BLOCKED"
					if crsEval.Action == "honeypot" {
						dec = "HONEYPOT"
					}
					tailBlockedMu.Lock()
					tailVerdict = &inspectResp{
						Decision:    dec,
						ThreatScore: 0.97,
						RuleID:      crsEval.RuleID,
						Reason:      "Trailing payload matched " + crsEval.Message,
						HoneypotURL: protector.ruleCache.HoneypotURL(),
					}
					tailBlockedMu.Unlock()
					return
				}
			}
			if protector.ruleCache.NeedsDeepInspect(effectivePath, "", tailText, clientIP, userAgent, "", contentType) {
				v := g.inspectWithEngine(r.Context(), inspectReq{
					ClientIP:       clientIP,
					SessionID:      sessionID,
					Method:         method,
					Path:           effectivePath,
					QueryString:    "",
					BodyPreview:    tailText,
					UserAgent:      userAgent,
					HeadersPreview: headersPreview,
					ContentType:    contentType,
					AuthHeader:     authHeader,
					HeaderCount:    headerCount,
					ContentLength:  totalBytes,
					ReplicaID:      "gateway-go",
					ServiceName:    svcName,
				})
				if v != nil && (v.Decision == "BLOCKED" || v.Decision == "HONEYPOT") {
					tailBlockedMu.Lock()
					tailVerdict = v
					tailBlockedMu.Unlock()
				} else if v == nil {
					if g.cfg.FailMode == "closed" {
						g.metrics.IncFailClosed()
						tailBlockedMu.Lock()
						tailVerdict = &inspectResp{
							Decision:    "BLOCKED",
							ThreatScore: 0.9,
							RuleID:      "aegis-fail-closed",
							Reason:      "Engine inspect timeout in fail-closed mode",
						}
						tailBlockedMu.Unlock()
					} else if sig, ok := protector.ruleCache.HasHighConfidenceLocalSignature(effectivePath, "", tailText, userAgent, ""); ok {
						g.metrics.IncLocalFallback()
						tailBlockedMu.Lock()
						tailVerdict = &inspectResp{
							Decision:    "BLOCKED",
							ThreatScore: 0.95,
							RuleID:      sig,
							Reason:      "Local high-confidence fallback on Engine timeout (trailing payload)",
						}
						tailBlockedMu.Unlock()
					}
				}
			}
		}

		peekRes := peek.DualWindowPeek(r, g.cfg.HeadInspectBytes, g.cfg.TailInspectBytes, g.cfg.MaxBodyBytes, onStreamingTail)
		if peekRes.ExceedsMaxBytes {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "Payload Too Large", "max_bytes": g.cfg.MaxBodyBytes})
			return
		}
		bodyTextForTelemetry = peekRes.InspectText
		if peekRes.ContentLength > effContentLen {
			effContentLen = peekRes.ContentLength
		}

		// 1. Trapped attacker silent reroute to Shadow Honeypot
		if trapped, ok := protector.ruleCache.IsClientTrapped(clientIP, sessionID); ok && isAutonomous {
			hpURL := trapped.HoneypotURL
			if hpURL == "" {
				hpURL = protector.ruleCache.HoneypotURL()
			}
			st := g.proxyToHoneypot(w, r, hpURL, svcName, clientIP, sessionID, trapped.Reason, peekRes.HeadBytes)
			record(st, "HONEYPOT", trapped.Reason, "", 0.95, 0)
			return
		}

		// 2. Permanently blocked clients
		if blocked, ok := protector.ruleCache.IsClientBlocked(clientIP, sessionID); ok && isAutonomous {
			w.Header().Set("X-Request-ID", reqID)
			w.Header().Set("X-Aegis-Decision", "BLOCKED")
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "Forbidden", "message": "Request blocked by AegisOS Edge Defense"})
			record(http.StatusForbidden, "BLOCKED", blocked.Reason, "", 1.0, 0)
			return
		}

		// 3. Hot-pushed active Adaptive Immunity rules
		if matched, ok := protector.ruleCache.MatchRules(effectivePath + "?" + query + " " + peekRes.InspectText); ok && isAutonomous {
			g.metrics.IncRuleHit()
			if matched.Action == "block" {
				w.Header().Set("X-Request-ID", reqID)
				w.Header().Set("X-Aegis-Decision", "BLOCKED")
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "Forbidden", "message": "Blocked by AegisOS Adaptive Immunity", "rule_id": matched.ID})
				record(http.StatusForbidden, "BLOCKED", "Matched "+matched.Name, matched.ID, 1.0, 0)
				return
			}
			if matched.Action == "honeypot" {
				hpURL := protector.ruleCache.HoneypotURL()
				protector.ruleCache.TrapClient(clientIP, "Matched "+matched.Name, 15*time.Minute, hpURL)
				st := g.proxyToHoneypot(w, r, hpURL, svcName, clientIP, sessionID, matched.Name, peekRes.HeadBytes)
				record(st, "HONEYPOT", "Matched "+matched.Name, matched.ID, 0.98, 0)
				return
			}
		}

		// 4. Sliding-window rate limiting
		if isAutonomous {
			rl := protector.rateLimiter.Check(clientIP)
			if !rl.Allowed {
				w.Header().Set("Retry-After", strconv.Itoa(rl.RetryAfterSec))
				w.Header().Set("X-Aegis-Decision", "RATE_LIMITED")
				w.Header().Set("X-Request-ID", reqID)
				writeJSON(w, http.StatusTooManyRequests, map[string]any{
					"error":       "Too Many Requests",
					"message":     rl.Reason,
					"retry_after": rl.RetryAfterSec,
				})
				record(http.StatusTooManyRequests, "RATE_LIMITED", rl.Reason, "", 0.65, 0)
				return
			}
		}

		// 4b. Stage 2a (In-Process Go): Embedded Coraza WAF v3 + Adaptive Per-Session OWASP CRS v4 (PL1 -> PL2/PL3)
		crsBorderlineEscalate := false
		if g.crsWAF != nil && isAutonomous {
			var crsBody []byte
			if !peek.IsBinaryContentType(contentType) && !strings.HasPrefix(strings.ToLower(contentType), "application/grpc") {
				if peekRes.FullyBuffered {
					if len(peekRes.TailBytes) > 0 {
						crsBody = make([]byte, 0, len(peekRes.HeadBytes)+len(peekRes.TailBytes))
						crsBody = append(crsBody, peekRes.HeadBytes...)
						crsBody = append(crsBody, peekRes.TailBytes...)
					} else {
						crsBody = peekRes.HeadBytes
					}
				} else {
					crsBody = peekRes.HeadBytes
				}
			}
			crsEval := g.crsWAF.EvaluateRequestForSession(r, svcName, actorKey, clientIP, fullURL, crsBody, peekRes.FullyBuffered)
			activePL = crsEval.ParanoiaLevel
			if crsEval.Interrupted {
				if g.cfg.EngineURL != "" && !crsEval.HighConfidence {
					// Escalate borderline single-rule prose-ambiguous hit at PL1 to Engine for grammar adjudication
					crsBorderlineEscalate = true
				} else {
					g.metrics.IncCRSBlockAtPL(crsEval.ParanoiaLevel)
					if _, esc := g.crsWAF.EscalateSession(svcName, actorKey, crsEval.RuleID, 1); esc {
						g.metrics.IncCRSPLEscalation()
					}
					if crsEval.Action == "honeypot" {
						hpURL := protector.ruleCache.HoneypotURL()
						protector.ruleCache.TrapClient(clientIP, crsEval.Message, 15*time.Minute, hpURL)
						st := g.proxyToHoneypot(w, r, hpURL, svcName, clientIP, sessionID, crsEval.Message, peekRes.HeadBytes)
						record(st, "HONEYPOT", crsEval.Message, crsEval.RuleID, 0.97, 0)
						return
					}
					w.Header().Set("X-Request-ID", reqID)
					w.Header().Set("X-Aegis-Decision", "BLOCKED")
					w.Header().Set("X-Aegis-WAF", "coraza-crs-v4")
					w.Header().Set("X-Aegis-Paranoia-Level", strconv.Itoa(crsEval.ParanoiaLevel))
					w.Header().Set("X-Aegis-Service", svcName)
					writeJSON(w, http.StatusForbidden, map[string]any{
						"error":          "Forbidden",
						"message":        "Blocked by AegisOS Embedded OWASP CRS v4",
						"rule_id":        crsEval.RuleID,
						"paranoia_level": crsEval.ParanoiaLevel,
						"anomaly_score":  crsEval.AnomalyScore,
					})
					record(http.StatusForbidden, "BLOCKED", crsEval.Message, crsEval.RuleID, 0.97, 0)
					return
				}
			} else if crsEval.Matched && crsEval.Action == "monitor" {
				record(http.StatusOK, "MONITOR_CRS", crsEval.Message, crsEval.RuleID, 0.75, 0)
			}
		}

		// 4c. Stage 2b (In-Process Go Layer-2): Zero-Hop BOLA/IDOR + Positive-Security OpenAPI 3.x + 22-Feature Pure ML
		if g.cfg.InProcessLayer2 && isAutonomous {
			// BOLA / IDOR object-ID enumeration guard
			if g.cfg.BOLAEnabled && protector.bolaDet != nil {
				if bolaSig := protector.bolaDet.Observe(svcName, effectivePath, clientIP, sessionID, authHeader, 0, g.cfg.BOLAAction); bolaSig != nil {
					g.metrics.IncInprocBOLA()
					if g.crsWAF != nil {
						if _, esc := g.crsWAF.EscalateSession(svcName, actorKey, "inproc_bola", 1); esc {
							g.metrics.IncCRSPLEscalation()
						}
					}
					switch bolaSig.Action {
					case "honeypot":
						hpURL := protector.ruleCache.HoneypotURL()
						protector.ruleCache.TrapClient(clientIP, bolaSig.Reason, 15*time.Minute, hpURL)
						st := g.proxyToHoneypot(w, r, hpURL, svcName, clientIP, sessionID, bolaSig.Reason, peekRes.HeadBytes)
						record(st, "HONEYPOT", bolaSig.Reason, "inproc-bola-guard", bolaSig.Score, 0)
						return
					case "block":
						w.Header().Set("X-Request-ID", reqID)
						w.Header().Set("X-Aegis-Decision", "BLOCKED")
						w.Header().Set("X-Aegis-Layer2", "go-bola")
						writeJSON(w, http.StatusForbidden, map[string]any{"error": "Forbidden", "message": bolaSig.Reason, "rule_id": "inproc-bola-guard"})
						record(http.StatusForbidden, "BLOCKED", bolaSig.Reason, "inproc-bola-guard", bolaSig.Score, 0)
						return
					case "rate_limit":
						w.Header().Set("Retry-After", "10")
						w.Header().Set("X-Request-ID", reqID)
						w.Header().Set("X-Aegis-Decision", "RATE_LIMITED")
						w.Header().Set("X-Aegis-Layer2", "go-bola")
						writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "Too Many Requests", "message": bolaSig.Reason, "rule_id": "inproc-bola-guard"})
						record(http.StatusTooManyRequests, "RATE_LIMITED", bolaSig.Reason, "inproc-bola-guard", bolaSig.Score, 0)
						return
					}
				}
			}

			// Positive-Security OpenAPI 3.x schema validation in Go
			if protector.openapiVal != nil && protector.openapiVal.HasSpec() {
				schRes := protector.openapiVal.Validate(method, effectivePath, query, peekRes.InspectText, contentType, r.Header)
				if schRes.Checked && !schRes.Valid && len(schRes.Violations) > 0 {
					firstV := schRes.Violations[0]
					g.metrics.IncInprocOpenAPI()
					if g.crsWAF != nil {
						if _, esc := g.crsWAF.EscalateSession(svcName, actorKey, "openapi_"+firstV.ViolationType, 1); esc {
							g.metrics.IncCRSPLEscalation()
						}
					}
					if schRes.Mode == "enforce" {
						w.Header().Set("X-Request-ID", reqID)
						w.Header().Set("X-Aegis-Decision", "BLOCKED")
						w.Header().Set("X-Aegis-Layer2", "go-openapi")
						writeJSON(w, http.StatusForbidden, map[string]any{
							"error":   "Forbidden",
							"message": "OpenAPI schema violation: " + firstV.Message,
							"rule_id": "openapi-" + firstV.ViolationType,
						})
						record(http.StatusForbidden, "BLOCKED", "OpenAPI schema violation: "+firstV.Message, "openapi-"+firstV.ViolationType, schRes.RiskScore, 0)
						return
					}
				}
			}

			// Lock-free 22-Feature Pure Unsupervised IsolationForest ML in Go (< 0.03 ms/event!)
			nowMs := time.Now().UnixMilli()
			cRPM, cErrRatio := protector.clientTracker.ObserveAndMetrics(clientIP, nowMs)
			if protector.mlHolder != nil && protector.mlHolder.Load() != nil {
				mlRes := protector.mlHolder.ScoreRequest(ml.FeatureInput{
					Method:           method,
					Path:             effectivePath,
					QueryString:      query,
					BodyPreview:      peekRes.InspectText,
					ClientRPM:        cRPM,
					ClientErrorRatio: cErrRatio,
					HeaderCount:      headerCount,
					ContentLength:    effContentLen,
				})
				if mlRes.Available {
					inprocMLScore = mlRes.Score
					if mlRes.IsAnomaly {
						g.metrics.IncInprocMLAnomaly()
						if g.crsWAF != nil {
							if _, esc := g.crsWAF.EscalateSession(svcName, actorKey, "inproc_ml_anomaly", 1); esc {
								g.metrics.IncCRSPLEscalation()
							}
						}
						if mlRes.ShouldAct {
							reason := fmt.Sprintf("In-process Go IsolationForest anomaly (score=%.4f)", mlRes.Score)
							if g.cfg.CRSAction == "block" {
								w.Header().Set("X-Request-ID", reqID)
								w.Header().Set("X-Aegis-Decision", "BLOCKED")
								w.Header().Set("X-Aegis-Layer2", "go-pure-ml")
								writeJSON(w, http.StatusForbidden, map[string]any{
									"error":    "Forbidden",
									"message":  reason,
									"rule_id":  "go-ml-isolation-forest",
									"ml_score": mlRes.Score,
								})
								record(http.StatusForbidden, "BLOCKED", reason, "go-ml-isolation-forest", mlRes.Score, mlRes.Score)
								return
							}
							hpURL := protector.ruleCache.HoneypotURL()
							protector.ruleCache.TrapClient(clientIP, reason, 15*time.Minute, hpURL)
							st := g.proxyToHoneypot(w, r, hpURL, svcName, clientIP, sessionID, reason, peekRes.HeadBytes)
							record(st, "HONEYPOT", reason, "go-ml-isolation-forest", mlRes.Score, mlRes.Score)
							return
						}
					}
				}
			}
		}

		// 5. Stage 3 (Conditional): Synchronous Engine deep inspect for Layer-2 Pure ML,
		// Positive-Security OpenAPI 3.x, BOLA/IDOR, GraphQL/gRPC AST, and borderline CRS adjudication
		if crsBorderlineEscalate || protector.ruleCache.NeedsDeepInspect(effectivePath, query, peekRes.InspectText, clientIP, userAgent, headersPreview, contentType) {
			qSend := query
			if len(qSend) > g.cfg.HeadInspectBytes {
				qSend = qSend[:g.cfg.HeadInspectBytes]
			}
			bSend := peekRes.InspectText
			maxSend := g.cfg.HeadInspectBytes + g.cfg.TailInspectBytes
			if len(bSend) > maxSend {
				bSend = bSend[:maxSend]
			}
			verdict := g.inspectWithEngine(r.Context(), inspectReq{
				ClientIP:       clientIP,
				SessionID:      sessionID,
				Method:         method,
				Path:           effectivePath,
				QueryString:    qSend,
				BodyPreview:    bSend,
				UserAgent:      userAgent,
				HeadersPreview: headersPreview,
				ContentType:    contentType,
				AuthHeader:     authHeader,
				HeaderCount:    headerCount,
				ContentLength:  effContentLen,
				ReplicaID:      "gateway-go",
				ServiceName:    svcName,
			})
			if verdict == nil && isAutonomous {
				// Deterministic failMode handling + local high-confidence fallback on Engine timeout
				if g.cfg.FailMode == "closed" {
					g.metrics.IncFailClosed()
					w.Header().Set("X-Request-ID", reqID)
					w.Header().Set("X-Aegis-Decision", "FAIL_CLOSED")
					w.Header().Set("X-Aegis-Service", svcName)
					writeJSON(w, http.StatusServiceUnavailable, map[string]any{
						"error":   "Service Unavailable",
						"message": "AegisOS Engine unavailable (failMode=closed)",
						"rule_id": "aegis-fail-closed",
					})
					record(http.StatusServiceUnavailable, "BLOCKED", "Engine inspect timeout (failMode=closed)", "aegis-fail-closed", 0.9, 0)
					return
				}
				if sig, ok := protector.ruleCache.HasHighConfidenceLocalSignature(effectivePath, query, peekRes.InspectText, userAgent, headersPreview); ok {
					g.metrics.IncLocalFallback()
					w.Header().Set("X-Request-ID", reqID)
					w.Header().Set("X-Aegis-Decision", "BLOCKED")
					w.Header().Set("X-Aegis-Fallback", "local-signature")
					w.Header().Set("X-Aegis-Service", svcName)
					writeJSON(w, http.StatusForbidden, map[string]any{
						"error":   "Forbidden",
						"message": "Blocked by AegisOS Local High-Confidence Fallback (Engine unreachable)",
						"rule_id": sig,
					})
					record(http.StatusForbidden, "BLOCKED", "Local high-confidence fallback on Engine timeout", sig, 0.95, 0)
					return
				}
			}
			if verdict != nil && isAutonomous {
				switch verdict.Decision {
				case "HONEYPOT":
					if g.crsWAF != nil {
						if _, esc := g.crsWAF.EscalateSession(svcName, actorKey, "engine_honeypot", 1); esc {
							g.metrics.IncCRSPLEscalation()
						}
					}
					hpURL := verdict.HoneypotURL
					if hpURL == "" {
						hpURL = protector.ruleCache.HoneypotURL()
					}
					protector.ruleCache.TrapClient(clientIP, verdict.Reason, 15*time.Minute, hpURL)
					st := g.proxyToHoneypot(w, r, hpURL, svcName, clientIP, sessionID, verdict.Reason, peekRes.HeadBytes)
					record(st, "HONEYPOT", verdict.Reason, verdict.RuleID, verdict.ThreatScore, verdict.MLScore)
					return
				case "BLOCKED":
					if g.crsWAF != nil {
						if _, esc := g.crsWAF.EscalateSession(svcName, actorKey, "engine_blocked", 1); esc {
							g.metrics.IncCRSPLEscalation()
						}
					}
					w.Header().Set("X-Request-ID", reqID)
					w.Header().Set("X-Aegis-Decision", "BLOCKED")
					if strings.HasPrefix(strings.ToLower(contentType), "application/grpc") {
						// Standard gRPC-over-HTTP/2 Trailers-Only PERMISSION_DENIED (status 7)
						w.Header().Set("Content-Type", "application/grpc")
						w.Header().Set("Grpc-Status", "7")
						w.Header().Set("Grpc-Message", "Blocked by AegisOS Edge Defense")
						w.WriteHeader(http.StatusOK)
					} else {
						writeJSON(w, http.StatusForbidden, map[string]any{
							"error":   "Forbidden",
							"message": "Blocked by AegisOS Adaptive Immunity",
							"rule_id": verdict.RuleID,
						})
					}
					record(http.StatusForbidden, "BLOCKED", verdict.Reason, verdict.RuleID, verdict.ThreatScore, verdict.MLScore)
					return
				case "RATE_LIMITED":
					w.Header().Set("Retry-After", "10")
					w.Header().Set("X-Aegis-Decision", "RATE_LIMITED")
					w.Header().Set("X-Request-ID", reqID)
					writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "Too Many Requests", "message": verdict.Reason})
					record(http.StatusTooManyRequests, "RATE_LIMITED", verdict.Reason, "", 0.7, 0)
					return
				}
			}
		}

		// 6. Safe HTTP GET/HEAD Response Cache
		if isAutonomous {
			cacheTTL = protector.responseCache.GetTTLForRequest(method, effectivePath, r.Header)
		}
		if cacheTTL > 0 {
			if st, hdrs, body, hit := protector.responseCache.Get(method, fullURL, r.Header); hit {
				for k, vals := range hdrs {
					if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Set-Cookie") {
						continue
					}
					for _, v := range vals {
						w.Header().Add(k, v)
					}
				}
				w.Header().Set("X-Aegis-Cache", "HIT")
				w.Header().Set("X-Aegis-Service", svcName)
				w.Header().Set("X-Aegis-Edge", "protected-go")
				w.Header().Set("X-Request-ID", reqID)
				w.WriteHeader(st)
				_, _ = w.Write(body)
				record(st, "CACHED", "Safe HTTP cache hit", "", 0, 0)
				return
			}
		}
	}

	// 7. Streaming reverse proxy (HTTP/1.1, HTTP/2 TLS, h2c gRPC, WebSockets)
	var transport http.RoundTripper = g.httpTransport
	if upstream.parsed.Scheme == "http" &&
		(r.ProtoMajor == 2 || strings.HasPrefix(strings.ToLower(contentType), "application/grpc")) {
		transport = g.h2cTransport
	}

	respStatus := http.StatusOK
	finalDecision := "NORMAL"
	finalReason := ""
	finalRuleID := ""
	finalThreat := 0.0

	rp := &httputil.ReverseProxy{
		Transport:     transport,
		BufferPool:    proxyBufPool,
		FlushInterval: -1, // Immediate flush for SSE & gRPC streaming
		Director: func(outReq *http.Request) {
			outReq.URL.Scheme = upstream.parsed.Scheme
			outReq.URL.Host = upstream.parsed.Host
			outReq.URL.Path = effectivePath
			outReq.URL.RawPath = ""
			outReq.URL.RawQuery = query
			outReq.Host = upstream.parsed.Host
			// Strip client-supplied X-Aegis-Client-Ip at edge before setting trusted resolved IP
			outReq.Header.Del("X-Aegis-Client-Ip")
			outReq.Header.Set("X-Forwarded-For", clientIP)
			outReq.Header.Set("X-Aegis-Client-Ip", clientIP)
			outReq.Header.Set("X-Request-ID", reqID)
			outReq.Header.Set("X-Aegis-Service", svcName)
			outReq.Header.Set("X-Aegis-Gateway-Upstream", upstream.ID)
		},
		ModifyResponse: func(resp *http.Response) error {
			g.mu.Lock()
			upstream.failures = 0
			g.mu.Unlock()

			// Enforce streaming tail verdict (>144 KB trailing attack caught at EOF before client receives upstream response!)
			tailBlockedMu.Lock()
			tv := tailVerdict
			tailBlockedMu.Unlock()
			if tv != nil {
				_ = resp.Body.Close()
				if tv.Decision == "HONEYPOT" && protector != nil {
					protector.ruleCache.TrapClient(clientIP, tv.Reason, 15*time.Minute, tv.HoneypotURL)
				}
				payload, _ := json.Marshal(map[string]any{
					"error":   "Forbidden",
					"message": "Trailing payload blocked by AegisOS Dual-Window Inspection",
					"rule_id": tv.RuleID,
				})
				resp.StatusCode = http.StatusForbidden
				resp.Status = "403 Forbidden"
				resp.Header = make(http.Header)
				resp.Header.Set("Content-Type", "application/json")
				resp.Header.Set("Content-Length", strconv.Itoa(len(payload)))
				resp.Header.Set("X-Aegis-Decision", "BLOCKED")
				resp.Header.Set("X-Aegis-Service", svcName)
				resp.Header.Set("X-Request-ID", reqID)
				resp.Body = io.NopCloser(bytes.NewReader(payload))
				resp.ContentLength = int64(len(payload))
				respStatus = http.StatusForbidden
				finalDecision = "BLOCKED"
				finalReason = tv.Reason
				finalRuleID = tv.RuleID
				finalThreat = tv.ThreatScore
				return nil
			}

			respStatus = resp.StatusCode
			if resp.Header.Get("X-Aegis-Replica") == "" {
				resp.Header.Set("X-Aegis-Replica", upstream.ID)
			}
			resp.Header.Set("X-Aegis-Service", svcName)
			resp.Header.Set("X-Request-ID", reqID)
			if protector != nil {
				resp.Header.Set("X-Aegis-Edge", "protected-go")
			}

			// Safe GET caching on MISS (bounded by MaxEntryBytes)
			if protector != nil && cacheTTL > 0 && resp.StatusCode >= 200 && resp.StatusCode < 300 {
				maxEntry := protector.responseCache.MaxEntryBytes()
				if resp.ContentLength <= int64(maxEntry) {
					buf, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxEntry+1)))
					_ = resp.Body.Close()
					if err == nil && len(buf) <= maxEntry {
						protector.responseCache.Set(method, fullURL, resp.StatusCode, resp.Header, buf, cacheTTL, r.Header)
						resp.Header.Set("X-Aegis-Cache", "MISS")
					}
					resp.Body = io.NopCloser(bytes.NewReader(buf))
					resp.ContentLength = int64(len(buf))
				}
			}
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, err error) {
			if errors.Is(err, peek.ErrPayloadTooLarge) {
				respStatus = http.StatusRequestEntityTooLarge
				writeJSON(rw, http.StatusRequestEntityTooLarge, map[string]any{"error": "Payload Too Large", "max_bytes": g.cfg.MaxBodyBytes})
				return
			}
			g.metrics.IncUpstreamError()
			g.mu.Lock()
			upstream.failures++
			if upstream.failures >= 3 {
				upstream.Healthy = false
			}
			g.mu.Unlock()
			respStatus = http.StatusBadGateway
			rw.Header().Set("X-Aegis-Gateway", "upstream-error")
			writeJSON(rw, http.StatusBadGateway, map[string]any{"error": "Bad Gateway", "message": "Upstream connection failed"})
		},
	}

	rp.ServeHTTP(w, r)
	if protector != nil && !isBypass && respStatus >= 400 {
		if protector.clientTracker != nil {
			protector.clientTracker.RecordError(clientIP, time.Now().UnixMilli())
		}
		if respStatus == 401 || respStatus == 403 || respStatus == 404 {
			if g.cfg.InProcessLayer2 && g.cfg.BOLAEnabled && protector.bolaDet != nil {
				if sig := protector.bolaDet.Observe(svcName, effectivePath, clientIP, sessionID, authHeader, respStatus, g.cfg.BOLAAction); sig != nil {
					g.metrics.IncInprocBOLA()
					if g.crsWAF != nil {
						if _, esc := g.crsWAF.EscalateSession(svcName, actorKey, "bola_status_burst", 1); esc {
							g.metrics.IncCRSPLEscalation()
						}
					}
				}
			}
			if g.crsWAF != nil {
				if _, esc := g.crsWAF.ObserveResponseStatus(svcName, actorKey, respStatus); esc {
					g.metrics.IncCRSPLEscalation()
				}
			}
		}
	}
	record(respStatus, finalDecision, finalReason, finalRuleID, finalThreat, inprocMLScore)
}

// ControlHandler returns the authenticated internal control-plane mux (port :8081).
func (g *Gateway) ControlHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/health" {
			g.mu.RLock()
			total, healthy := 0, 0
			for _, p := range g.pools {
				for _, u := range p.Upstreams {
					total++
					if u.Healthy {
						healthy++
					}
				}
			}
			svcCount := len(g.pools)
			g.mu.RUnlock()
			status := "healthy"
			if g.draining.Load() {
				status = "draining"
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"status":                 status,
				"implementation":         "gateway-go",
				"version":                "7.0.0",
				"services":               svcCount,
				"inline_protect_default": g.cfg.InlineProtect,
				"inprocess_layer2":       g.cfg.InProcessLayer2,
				"h2c_enabled":            g.cfg.EnableH2C,
				"http3_enabled":          g.h3Server != nil,
				"crs_enabled":            g.crsWAF != nil,
				"crs_paranoia_level":     g.cfg.CRSParanoiaLevel,
				"crs_adaptive_pl":        g.cfg.CRSAdaptivePL,
				"active_pl_escalations":  len(g.crsWAF.ActiveEscalations(256)),
				"crs_action":             g.cfg.CRSAction,
				"ja4_enabled":            true,
				"fail_mode":              g.cfg.FailMode,
				"upstreams_total":        total,
				"upstreams_healthy":      healthy,
			})
			return
		}

		if r.Method == http.MethodGet && r.URL.Path == "/metrics" {
			w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, g.metrics.RenderPrometheus())
			return
		}

		if !constantTimeEquals(r.Header.Get("X-Aegis-Gateway-Token"), g.cfg.ControlToken) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "Unauthorized", "message": "Valid X-Aegis-Gateway-Token required"})
			return
		}

		if r.Method == http.MethodGet && (r.URL.Path == "/upstreams" || r.URL.Path == "/routes") {
			writeJSON(w, http.StatusOK, g.serializeState())
			return
		}

		if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/upstreams/") {
			svc := strings.TrimPrefix(r.URL.Path, "/upstreams/")
			g.mu.Lock()
			_, existed := g.pools[svc]
			delete(g.pools, svc)
			g.mu.Unlock()
			if existed {
				writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "service": svc})
			} else {
				writeJSON(w, http.StatusNotFound, map[string]any{"deleted": false, "service": svc})
			}
			return
		}

		if r.Method == http.MethodPost && (r.URL.Path == "/upstreams" || r.URL.Path == "/routes") {
			raw, err := io.ReadAll(io.LimitReader(r.Body, 512*1024))
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			var payload struct {
				Service       string               `json:"service"`
				HostMatch     []string             `json:"host_match"`
				PathPrefix    string               `json:"path_prefix"`
				StripPrefix   bool                 `json:"strip_prefix"`
				InlineProtect *bool                `json:"inline_protect"`
				H2CUpstream   bool                 `json:"h2c_upstream"`
				Upstreams     []json.RawMessage    `json:"upstreams"`
				Routes        []config.RouteSpec   `json:"routes"`
			}
			if err := json.Unmarshal(raw, &payload); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			if len(payload.Routes) > 0 {
				for _, rt := range payload.Routes {
					g.UpsertServicePool(rt)
				}
			} else if len(payload.Upstreams) > 0 {
				entries := make([]config.UpstreamEntry, 0, len(payload.Upstreams))
				for _, item := range payload.Upstreams {
					var s string
					if err := json.Unmarshal(item, &s); err == nil && s != "" {
						entries = append(entries, config.UpstreamEntry{URL: s})
						continue
					}
					var obj config.UpstreamEntry
					if err := json.Unmarshal(item, &obj); err == nil && obj.URL != "" {
						entries = append(entries, obj)
					}
				}
				svc := payload.Service
				if svc == "" && len(entries) > 0 && entries[0].Service != "" {
					svc = entries[0].Service
				}
				g.UpsertServicePool(config.RouteSpec{
					Service:       svc,
					HostMatch:     payload.HostMatch,
					PathPrefix:    payload.PathPrefix,
					StripPrefix:   payload.StripPrefix,
					InlineProtect: payload.InlineProtect,
					H2CUpstream:   payload.H2CUpstream,
					Upstreams:     entries,
				})
			} else {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "upstreams or routes array required"})
				return
			}
			st := g.serializeState()
			st["updated"] = true
			writeJSON(w, http.StatusOK, st)
			return
		}

		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Not found"})
	})
}

func (g *Gateway) serializeState() map[string]any {
	g.mu.RLock()
	defer g.mu.RUnlock()
	flat := make([]*upstreamNode, 0)
	routes := make(map[string]any, len(g.pools))
	for svc, p := range g.pools {
		flat = append(flat, p.Upstreams...)
		routes[svc] = map[string]any{
			"service":        p.Service,
			"host_match":     p.HostMatch,
			"path_prefix":    p.PathPrefix,
			"strip_prefix":   p.StripPrefix,
			"inline_protect": p.InlineProtect,
			"h2c_upstream":   p.H2CUpstream,
			"upstreams":      p.Upstreams,
		}
	}
	return map[string]any{
		"count":     len(flat),
		"upstreams": flat,
		"routes":    routes,
	}
}

func (g *Gateway) healthLoop(ctx context.Context) {
	defer g.wg.Done()
	t := time.NewTicker(g.cfg.HealthInterval)
	defer t.Stop()
	probeClient := &http.Client{Timeout: 1500 * time.Millisecond}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			g.mu.RLock()
			var unhealthy []*upstreamNode
			for _, p := range g.pools {
				for _, u := range p.Upstreams {
					if !u.Healthy {
						unhealthy = append(unhealthy, u)
					}
				}
			}
			g.mu.RUnlock()
			for _, u := range unhealthy {
				resp, err := probeClient.Get(u.URL + g.cfg.HealthCheckPath)
				if err == nil {
					_, _ = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
					if resp.StatusCode >= 200 && resp.StatusCode < 400 {
						g.mu.Lock()
						u.Healthy = true
						u.failures = 0
						g.mu.Unlock()
					}
				}
			}
		}
	}
}

// Start launches both the public streaming proxy (HTTP/1.1 + HTTP/2 h2c or TLS/ACME)
// and the authenticated internal control server, returning their bound ports.
func (g *Gateway) Start() (proxyAddr, controlAddr string, err error) {
	pHandler := g.ProxyHandler()
	var tlsCfg *tls.Config

	if len(g.cfg.ACMEDomains) > 0 {
		mgr := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(g.cfg.ACMEDomains...),
			Cache:      autocert.DirCache(g.cfg.ACMECacheDir),
			Email:      g.cfg.ACMEEmail,
		}
		tlsCfg = mgr.TLSConfig()
		tlsCfg.MinVersion = tls.VersionTLS12
	} else if g.cfg.TLSCertFile != "" && g.cfg.TLSKeyFile != "" {
		cr, rerr := NewCertReloader(g.cfg.TLSCertFile, g.cfg.TLSKeyFile)
		if rerr != nil {
			return "", "", fmt.Errorf("failed loading TLS cert/key: %w", rerr)
		}
		g.certReloader = cr
		tlsCfg = &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: cr.GetCertificate,
			NextProtos:     []string{"h2", "http/1.1"},
		}
		g.wg.Add(1)
		go func() {
			defer g.wg.Done()
			cr.Watch(g.ctx, g.cfg.TLSReloadPeriod)
		}()
	} else if g.cfg.EnableH2C {
		h2s := &http2.Server{
			MaxConcurrentStreams: 250,
			IdleTimeout:          60 * time.Second,
		}
		pHandler = h2c.NewHandler(pHandler, h2s)
	}

	g.proxyServer = &http.Server{
		Handler:           pHandler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
		TLSConfig:         tlsCfg,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return ja4.WithConnInfo(ctx, ja4.ExtractConnInfo(c))
		},
	}
	g.controlServer = &http.Server{
		Handler:           g.ControlHandler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	g.proxyLn, err = net.Listen("tcp", fmt.Sprintf("%s:%d", g.cfg.ProxyHost, g.cfg.ProxyPort))
	if err != nil {
		return "", "", err
	}
	if tlsCfg != nil {
		g.proxyLn = ja4.NewListener(g.proxyLn)
	}
	g.controlLn, err = net.Listen("tcp", fmt.Sprintf("%s:%d", g.cfg.ControlHost, g.cfg.ControlPort))
	if err != nil {
		_ = g.proxyLn.Close()
		return "", "", err
	}

	// Opt-in HTTP/3 (QUIC) over UDP on the same TLS port with Alt-Svc advertisement
	if g.cfg.HTTP3Enabled && tlsCfg != nil {
		tcpAddr := g.proxyLn.Addr().(*net.TCPAddr)
		udpAddr := fmt.Sprintf("%s:%d", g.cfg.ProxyHost, tcpAddr.Port)
		h3Conn, uErr := net.ListenPacket("udp", udpAddr)
		if uErr != nil {
			_ = g.proxyLn.Close()
			_ = g.controlLn.Close()
			return "", "", fmt.Errorf("failed binding HTTP/3 UDP socket on %s: %w", udpAddr, uErr)
		}
		g.h3Conn = h3Conn
		h3TLS := tlsCfg.Clone()
		h3TLS.NextProtos = []string{http3.NextProtoH3}
		g.h3Server = &http3.Server{
			Handler:   g.ProxyHandler(),
			TLSConfig: h3TLS,
			Port:      tcpAddr.Port,
		}
		altSvcVal := fmt.Sprintf(`h3=":%d"; ma=2592000`, tcpAddr.Port)
		baseHandler := g.proxyServer.Handler
		g.proxyServer.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Alt-Svc", altSvcVal)
			baseHandler.ServeHTTP(w, r)
		})
		g.wg.Add(1)
		go func() {
			defer g.wg.Done()
			if serr := g.h3Server.Serve(g.h3Conn); serr != nil && !errors.Is(serr, http.ErrServerClosed) && !g.draining.Load() {
				log.Printf("[gateway-go] HTTP/3 server error: %v", serr)
			}
		}()
	}

	g.wg.Add(2)
	go func() {
		defer g.wg.Done()
		var serr error
		if tlsCfg != nil {
			serr = g.proxyServer.ServeTLS(g.proxyLn, "", "")
		} else {
			serr = g.proxyServer.Serve(g.proxyLn)
		}
		if serr != nil && !errors.Is(serr, http.ErrServerClosed) {
			log.Printf("[gateway-go] proxy server error: %v", serr)
		}
	}()
	go func() {
		defer g.wg.Done()
		if serr := g.controlServer.Serve(g.controlLn); serr != nil && !errors.Is(serr, http.ErrServerClosed) {
			log.Printf("[gateway-go] control server error: %v", serr)
		}
	}()

	return g.proxyLn.Addr().String(), g.controlLn.Addr().String(), nil
}

// Stop gracefully drains in-flight requests and closes HTTP/3, HTTP/2, WS, and telemetry workers.
func (g *Gateway) Stop(ctx context.Context) error {
	g.draining.Store(true)
	g.cancel()
	var err error
	if g.h3Server != nil {
		_ = g.h3Server.Close()
	}
	if g.h3Conn != nil {
		_ = g.h3Conn.Close()
	}
	if g.proxyServer != nil {
		err = g.proxyServer.Shutdown(ctx)
	}
	if g.controlServer != nil {
		_ = g.controlServer.Shutdown(ctx)
	}
	g.mu.RLock()
	prots := make([]*serviceProtector, 0, len(g.protectors))
	for _, p := range g.protectors {
		prots = append(prots, p)
	}
	g.mu.RUnlock()
	for _, p := range prots {
		p.wsClient.Close()
	}
	g.httpTransport.CloseIdleConnections()
	g.wg.Wait()
	return err
}
