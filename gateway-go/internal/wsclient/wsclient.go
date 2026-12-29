package wsclient

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ABHIJEET5413/AegisOS/gateway-go/internal/cache"
	"github.com/ABHIJEET5413/AegisOS/gateway-go/internal/ratelimit"
	"github.com/ABHIJEET5413/AegisOS/gateway-go/internal/rules"
)

// TrafficEvent mirrors Engine `/api/v1/telemetry` event schema (v7.0 includes PL & JA4/JA4H).
type TrafficEvent struct {
	ClientIP      string  `json:"client_ip"`
	SessionID     string  `json:"session_id"`
	Method        string  `json:"method"`
	Path          string  `json:"path"`
	QueryString   string  `json:"query_string"`
	BodyPreview   string  `json:"body_preview"`
	UserAgent     string  `json:"user_agent"`
	ContentType   string  `json:"content_type"`
	HeaderCount   int     `json:"header_count"`
	ContentLength int64   `json:"content_length"`
	StatusCode    int     `json:"status_code"`
	LatencyMs     float64 `json:"latency_ms"`
	Decision      string  `json:"decision"`
	Reason        string  `json:"reason"`
	RuleID        string  `json:"rule_id,omitempty"`
	ThreatScore   float64 `json:"threat_score"`
	MLScore       float64 `json:"ml_score"`
	ParanoiaLevel int     `json:"paranoia_level,omitempty"`
	JA4           string  `json:"ja4,omitempty"`
	JA4H          string  `json:"ja4h,omitempty"`
	ReplicaID     string  `json:"replica_id"`
	ServiceName   string  `json:"service_name"`
	Timestamp     float64 `json:"timestamp"`
}

// Client manages the RFC 6455 ws:// & wss:// control plane sync and batched telemetry for one service.
type Client struct {
	engineURL     string
	apiKey        string
	serviceName   string
	replicaID     string
	mode          string
	ruleCache     *rules.RuleCache
	responseCache *cache.ResponseCache
	rateLimiter   *ratelimit.RateLimiter
	httpClient    *http.Client
	tlsConfig     *tls.Config

	cbMu         sync.RWMutex
	onMLSnapshot func(raw []byte)
	onSchemaSync func(mode string, specRaw []byte)

	connected atomic.Bool
	startTime time.Time

	mu     sync.Mutex
	queue  []TrafficEvent
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func New(
	engineURL, apiKey, serviceName, mode string,
	rc *rules.RuleCache,
	respCache *cache.ResponseCache,
	rl *ratelimit.RateLimiter,
	httpClient *http.Client,
	tlsCfg *tls.Config,
	disableBackground bool,
) *Client {
	host, _ := os.Hostname()
	if host == "" {
		host = "gateway-go"
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &Client{
		engineURL:     strings.TrimRight(engineURL, "/"),
		apiKey:        apiKey,
		serviceName:   serviceName,
		replicaID:     "gw-go-" + host,
		mode:          mode,
		ruleCache:     rc,
		responseCache: respCache,
		rateLimiter:   rl,
		httpClient:    httpClient,
		tlsConfig:     tlsCfg,
		startTime:     time.Now(),
		cancel:        cancel,
	}
	if !disableBackground && c.engineURL != "" {
		c.wg.Add(2)
		go c.telemetryLoop(ctx)
		go c.wsLoop(ctx)
	}
	return c
}

func (c *Client) Connected() bool { return c.connected.Load() }

// SetLayer2Handlers registers callbacks invoked when Engine pushes or serves ML snapshots & OpenAPI specs.
func (c *Client) SetLayer2Handlers(onML func(raw []byte), onSchema func(mode string, specRaw []byte)) {
	c.cbMu.Lock()
	c.onMLSnapshot = onML
	c.onSchemaSync = onSchema
	c.cbMu.Unlock()
}

func (c *Client) Enqueue(ev TrafficEvent) {
	c.mu.Lock()
	if len(c.queue) < 2000 {
		ev.ReplicaID = c.replicaID
		ev.ServiceName = c.serviceName
		c.queue = append(c.queue, ev)
	}
	c.mu.Unlock()
}

func (c *Client) Close() {
	c.cancel()
	c.wg.Wait()
	c.flush(context.Background())
}

func (c *Client) telemetryLoop(ctx context.Context) {
	defer c.wg.Done()
	t := time.NewTicker(1 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.flush(ctx)
		}
	}
}

func (c *Client) flush(ctx context.Context) {
	c.mu.Lock()
	if len(c.queue) == 0 {
		c.mu.Unlock()
		return
	}
	batch := c.queue
	if len(batch) > 60 {
		batch = batch[:60]
		c.queue = c.queue[60:]
	} else {
		c.queue = nil
	}
	c.mu.Unlock()

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	payload := map[string]any{
		"service_name": c.serviceName,
		"replica_id":   c.replicaID,
		"sdk":          "gateway-go",
		"events":       batch,
		"host_metrics": map[string]any{
			"replica_id": c.replicaID,
			"memory_mb":  float64(ms.Alloc) / (1024 * 1024),
			"uptime_sec": time.Since(c.startTime).Seconds(),
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return
	}
	reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.engineURL+"/api/v1/telemetry", bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if c.apiKey != "" {
		req.Header.Set("X-Aegis-SDK-Key", c.apiKey)
	}
	resp, err := c.httpClient.Do(req)
	if err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
}

func (c *Client) pullPolicyHTTP(ctx context.Context) {
	reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(
		reqCtx,
		http.MethodGet,
		c.engineURL+"/api/v1/sdk/policy?service_name="+url.QueryEscape(c.serviceName),
		nil,
	)
	if err != nil {
		return
	}
	if c.apiKey != "" {
		req.Header.Set("X-Aegis-SDK-Key", c.apiKey)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return
	}
	c.applyPolicyJSON(raw)
	c.pullLayer2SnapshotsHTTP(ctx)
}

func (c *Client) pullLayer2SnapshotsHTTP(ctx context.Context) {
	c.cbMu.RLock()
	mlFn := c.onMLSnapshot
	schFn := c.onSchemaSync
	c.cbMu.RUnlock()

	if mlFn != nil {
		reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		req, err := http.NewRequestWithContext(
			reqCtx,
			http.MethodGet,
			c.engineURL+"/api/v1/ml/"+url.PathEscape(c.serviceName)+"/snapshot",
			nil,
		)
		if err == nil {
			if c.apiKey != "" {
				req.Header.Set("X-Aegis-SDK-Key", c.apiKey)
			}
			if resp, err := c.httpClient.Do(req); err == nil {
				if resp.StatusCode == http.StatusOK {
					if body, rErr := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024)); rErr == nil {
						var env struct {
							Available bool            `json:"available"`
							Snapshot  json.RawMessage `json:"snapshot"`
						}
						if json.Unmarshal(body, &env) == nil && env.Available && len(env.Snapshot) > 2 {
							mlFn(env.Snapshot)
						}
					}
				}
				resp.Body.Close()
			}
		}
		cancel()
	}

	if schFn != nil {
		reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		req, err := http.NewRequestWithContext(
			reqCtx,
			http.MethodGet,
			c.engineURL+"/api/v1/schemas/"+url.PathEscape(c.serviceName)+"/spec",
			nil,
		)
		if err == nil {
			if c.apiKey != "" {
				req.Header.Set("X-Aegis-SDK-Key", c.apiKey)
			}
			if resp, err := c.httpClient.Do(req); err == nil {
				if resp.StatusCode == http.StatusOK {
					if body, rErr := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024)); rErr == nil {
						var env struct {
							Available bool            `json:"available"`
							Mode      string          `json:"mode"`
							Spec      json.RawMessage `json:"spec"`
						}
						if json.Unmarshal(body, &env) == nil && env.Available && len(env.Spec) > 2 {
							schFn(env.Mode, env.Spec)
						}
					}
				}
				resp.Body.Close()
			}
		}
		cancel()
	}
}

func (c *Client) applyPolicyJSON(raw []byte) {
	var full struct {
		rules.PolicyPayload
		CachePolicy *cache.CachePolicy       `json:"cache_policy"`
		RateLimits  []ratelimit.ClientPolicy `json:"rate_limits"`
	}
	if err := json.Unmarshal(raw, &full); err != nil {
		return
	}
	c.ruleCache.SyncPolicy(full.PolicyPayload)
	if full.CachePolicy != nil {
		c.responseCache.ApplyPolicy(*full.CachePolicy)
	}
	if full.RateLimits != nil {
		c.rateLimiter.ApplyPolicies(full.RateLimits)
	}
}

func (c *Client) applyControlMessage(raw []byte) {
	var msg struct {
		Type        string             `json:"type"`
		Policy      json.RawMessage    `json:"policy"`
		Rule        *rules.Rule        `json:"rule"`
		RuleID      string             `json:"rule_id"`
		ClientIP    string             `json:"client_ip"`
		Reason      string             `json:"reason"`
		TTLSec      float64            `json:"ttl_sec"`
		HoneypotURL string             `json:"honeypot_url"`
		CachePolicy *cache.CachePolicy `json:"cache_policy"`
		Limit       int                `json:"limit"`
		WindowSec   float64            `json:"window_sec"`
		Snapshot    json.RawMessage    `json:"snapshot"`
		Mode        string             `json:"mode"`
		Spec        json.RawMessage    `json:"spec"`
	}
	if err := json.Unmarshal(raw, &msg); err != nil {
		return
	}
	switch msg.Type {
	case "ML_MODEL_SYNC":
		if len(msg.Snapshot) > 2 {
			c.cbMu.RLock()
			fn := c.onMLSnapshot
			c.cbMu.RUnlock()
			if fn != nil {
				fn(msg.Snapshot)
			}
		}
	case "SCHEMA_SYNC":
		if len(msg.Spec) > 2 {
			c.cbMu.RLock()
			fn := c.onSchemaSync
			c.cbMu.RUnlock()
			if fn != nil {
				fn(msg.Mode, msg.Spec)
			}
		}
	case "POLICY_SYNC":
		if len(msg.Policy) > 0 {
			c.applyPolicyJSON(msg.Policy)
		} else {
			c.applyPolicyJSON(raw)
		}
	case "RULE_DEPLOY":
		if msg.Rule != nil {
			c.ruleCache.UpsertRule(*msg.Rule)
		}
	case "RULE_REMOVE":
		if msg.RuleID != "" {
			c.ruleCache.RemoveRule(msg.RuleID)
		}
	case "TRAP_CLIENT":
		c.ruleCache.TrapClient(msg.ClientIP, msg.Reason, time.Duration(msg.TTLSec)*time.Second, msg.HoneypotURL)
	case "UNTRAP_CLIENT":
		c.ruleCache.UntrapClient(msg.ClientIP)
	case "BLOCK_CLIENT":
		c.ruleCache.BlockClient(msg.ClientIP, msg.Reason, time.Duration(msg.TTLSec)*time.Second)
	case "CACHE_POLICY":
		if msg.CachePolicy != nil {
			c.responseCache.ApplyPolicy(*msg.CachePolicy)
		}
	case "RATE_LIMIT_CLIENT":
		c.rateLimiter.SetClientLimit(
			msg.ClientIP,
			msg.Limit,
			time.Duration(msg.WindowSec)*time.Second,
			time.Duration(msg.TTLSec)*time.Second,
			msg.Reason,
		)
	}
}

func (c *Client) wsLoop(ctx context.Context) {
	defer c.wg.Done()
	backoff := 500 * time.Millisecond
	for {
		if ctx.Err() != nil {
			return
		}
		c.pullPolicyHTTP(ctx)
		if err := c.runWSSession(ctx); err != nil {
			c.connected.Store(false)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
			backoff = backoff * 3 / 2
			if backoff > 8*time.Second {
				backoff = 8 * time.Second
			}
		}
	}
}

func (c *Client) runWSSession(ctx context.Context) error {
	u, err := url.Parse(c.engineURL)
	if err != nil {
		return err
	}
	isTLS := u.Scheme == "https" || u.Scheme == "wss"
	host := u.Host
	if !strings.Contains(host, ":") {
		if isTLS {
			host += ":443"
		} else {
			host += ":80"
		}
	}

	dialer := &net.Dialer{Timeout: 3 * time.Second}
	var conn net.Conn
	if isTLS {
		var tlsCfg *tls.Config
		if c.tlsConfig != nil {
			tlsCfg = c.tlsConfig.Clone()
		} else {
			tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = u.Hostname()
		}
		conn, err = tls.DialWithDialer(dialer, "tcp", host, tlsCfg)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", host)
	}
	if err != nil {
		return err
	}
	defer conn.Close()

	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()

	keyBytes := make([]byte, 16)
	_, _ = rand.Read(keyBytes)
	wsKey := base64.StdEncoding.EncodeToString(keyBytes)
	wsPath := "/ws/sdk?service_name=" + url.QueryEscape(c.serviceName)

	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n", wsPath, u.Host, wsKey)
	if c.apiKey != "" {
		fmt.Fprintf(&reqBuf, "X-Aegis-SDK-Key: %s\r\n", c.apiKey)
	}
	reqBuf.WriteString("\r\n")
	if _, err := conn.Write(reqBuf.Bytes()); err != nil {
		return err
	}

	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101") {
		return fmt.Errorf("ws handshake rejected")
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}

	c.connected.Store(true)
	regMsg, _ := json.Marshal(map[string]any{
		"type":         "REGISTER",
		"sdk":          "gateway-go",
		"service_name": c.serviceName,
		"replica_id":   c.replicaID,
		"mode":         c.mode,
	})
	_ = writeMaskedWSFrame(conn, 0x1, regMsg)

	for {
		op, payload, err := readWSFrame(br)
		if err != nil {
			return err
		}
		switch op {
		case 0x1:
			c.applyControlMessage(payload)
		case 0x8:
			return io.EOF
		case 0x9:
			_ = writeMaskedWSFrame(conn, 0xA, payload)
		}
	}
}

func writeMaskedWSFrame(w io.Writer, opcode byte, payload []byte) error {
	var hdr bytes.Buffer
	hdr.WriteByte(0x80 | (opcode & 0x0F))
	n := len(payload)
	switch {
	case n < 126:
		hdr.WriteByte(0x80 | byte(n))
	case n <= 65535:
		hdr.WriteByte(0x80 | 126)
		_ = binary.Write(&hdr, binary.BigEndian, uint16(n))
	default:
		hdr.WriteByte(0x80 | 127)
		_ = binary.Write(&hdr, binary.BigEndian, uint64(n))
	}
	var mask [4]byte
	_, _ = rand.Read(mask[:])
	hdr.Write(mask[:])
	masked := make([]byte, n)
	for i := 0; i < n; i++ {
		masked[i] = payload[i] ^ mask[i%4]
	}
	hdr.Write(masked)
	_, err := w.Write(hdr.Bytes())
	return err
}

func readWSFrame(r *bufio.Reader) (byte, []byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	opcode := h[0] & 0x0F
	masked := (h[1] & 0x80) != 0
	length := uint64(h[1] & 0x7F)
	if length == 126 {
		var ext uint16
		if err := binary.Read(r, binary.BigEndian, &ext); err != nil {
			return 0, nil, err
		}
		length = uint64(ext)
	} else if length == 127 {
		if err := binary.Read(r, binary.BigEndian, &length); err != nil {
			return 0, nil, err
		}
	}
	if length > 8*1024*1024 {
		return 0, nil, fmt.Errorf("ws frame too large")
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(r, mask[:]); err != nil {
			return 0, nil, err
		}
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return opcode, payload, nil
}
