package main

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/tetratelabs/proxy-wasm-go-sdk/proxywasm"
	"github.com/tetratelabs/proxy-wasm-go-sdk/proxywasm/types"
)

const (
	defaultMaxInspectBytes = 131072 // 128 KB Cloudflare/AegisOS parity
	maxAllowedInspectBytes = 262144 // 256 KB ceiling
)

var (
	reSQLi = regexp.MustCompile(
		`(?i)(?:'|"|\))\s*(?:or|and)\s+(?:'?\d|true\b|'[^']{1,12}'\s*=)` +
			`|\bunion\s+(?:all\s+|distinct\s+)?select\b` +
			`|;\s*(?:drop|truncate|alter|delete\s+from|insert\s+into|declare\s+@)` +
			`|\b(?:xp_cmdshell|sp_executesql|sleep|pg_sleep|benchmark|extractvalue|updatexml|load_file)\s*\(` +
			`|waitfor\s+delay|into\s+(?:outfile|dumpfile)|information_schema|sqlite_master|pg_catalog`,
	)
	reXSS = regexp.MustCompile(
		`(?i)<\s*(?:script|iframe|object|embed|svg|img|math|body|details)\b` +
			`|(?:^|[\s/'"<>` + "`" + `(\*;\\])on[a-z]{3,24}\s*=` +
			`|(?:javascript|vbscript)\s*:\s*(?:alert|confirm|prompt|eval|void|document|window|fetch)` +
			`|data\s*:\s*(?:text/html|image/svg\+xml)|\b(?:alert|confirm|prompt)\s*\(`,
	)
	reLFI = regexp.MustCompile(
		`(?i)(?:\.\./|\.\.\\){2}|(?:\.\.;/)|/etc/(?:passwd|shadow|hosts)|/proc/self/|windows[/\\]win\.ini|boot\.ini|web-inf[/\\]web\.xml|php://(?:filter|input)|(?:^|/)(?:\.env|\.git/config|wp-config\.php)`,
	)
	reRCE = regexp.MustCompile(
		`(?i)\$\(\s*(?:whoami|id|cat|sh|bash|curl|wget|printf|echo|ls|uname)\b` +
			`|(?:;|\|\||&&|\|)\s*(?:cat|ls|dir|id|whoami|uname|curl|wget|nc|ncat|bash|sh|powershell|cmd\.exe)\b` +
			`|\$\{ifs\}|\$\{\s*jndi:|169\.254\.169\.254|metadata\.google\.internal|__proto__|constructor\.prototype|<!\s*(?:doctype|entity)\b|<!--\s*#(?:exec|include)|\{\{\s*(?:config|self|request|\d+\s*[*+\-/]\s*\d+)|["']?\$(?:where|ne|gt|gte|lt|lte|regex|expr)["']?\s*[:=]`,
	)
	reScannerUA = regexp.MustCompile(`(?i)sqlmap|nikto|acunetix|nessus|masscan|hydra|dirbuster|nuclei|wfuzz|gobuster|ffuf|oastify`)
	reInlineCmt = regexp.MustCompile(`/\*[^*]{0,200}\*/`)
	reSensitive = regexp.MustCompile(`(?i)^/(?:api/(?:v\d+/)?)?(?:login|signin|auth|admin|token|graphql)`)
)

// PluginConfig holds the parsed Envoy/Istio/APISIX/Traefik Wasm plugin configuration.
type PluginConfig struct {
	ServiceName     string
	EngineCluster   string
	SDKAPIKey       string
	FailMode        string // "open" | "closed"
	MaxInspectBytes int
	EscalateEngine  bool
	TrustedProxies  []*net.IPNet
	DeniedIPs       []*net.IPNet
	AllowedIPs      []*net.IPNet
	AllowedMethods  map[string]struct{}
}

func defaultPluginConfig() PluginConfig {
	return PluginConfig{
		ServiceName:     "wasm-edge",
		EngineCluster:   "aegis_engine",
		FailMode:        "open",
		MaxInspectBytes: defaultMaxInspectBytes,
		EscalateEngine:  false,
		AllowedMethods: map[string]struct{}{
			"GET": {}, "POST": {}, "PUT": {}, "PATCH": {}, "DELETE": {}, "HEAD": {}, "OPTIONS": {},
		},
	}
}

func parseCIDRList(items []string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(items))
	for _, raw := range items {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if !strings.Contains(s, "/") {
			ip := net.ParseIP(s)
			if ip == nil {
				continue
			}
			if ip.To4() != nil {
				s += "/32"
			} else {
				s += "/128"
			}
		}
		if _, cidr, err := net.ParseCIDR(s); err == nil {
			out = append(out, cidr)
		}
	}
	return out
}

func ipInList(ipStr string, nets []*net.IPNet) bool {
	if len(nets) == 0 {
		return false
	}
	ip := net.ParseIP(strings.TrimSpace(ipStr))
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

// extractJSONString extracts a simple top-level JSON string value without reflection (TinyGo-safe).
func extractJSONString(raw, key string) string {
	pat := `"` + key + `"`
	idx := strings.Index(raw, pat)
	if idx < 0 {
		return ""
	}
	rest := raw[idx+len(pat):]
	colon := strings.IndexByte(rest, ':')
	if colon < 0 {
		return ""
	}
	rest = strings.TrimSpace(rest[colon+1:])
	if !strings.HasPrefix(rest, `"`) {
		return ""
	}
	rest = rest[1:]
	var b strings.Builder
	esc := false
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if esc {
			b.WriteByte(c)
			esc = false
			continue
		}
		if c == '\\' {
			esc = true
			continue
		}
		if c == '"' {
			return b.String()
		}
		b.WriteByte(c)
	}
	return b.String()
}

func extractJSONBool(raw, key string, fallback bool) bool {
	pat := `"` + key + `"`
	idx := strings.Index(raw, pat)
	if idx < 0 {
		return fallback
	}
	rest := raw[idx+len(pat):]
	colon := strings.IndexByte(rest, ':')
	if colon < 0 {
		return fallback
	}
	rest = strings.TrimSpace(rest[colon+1:])
	if strings.HasPrefix(rest, "true") {
		return true
	}
	if strings.HasPrefix(rest, "false") {
		return false
	}
	return fallback
}

func extractJSONInt(raw, key string, fallback int) int {
	pat := `"` + key + `"`
	idx := strings.Index(raw, pat)
	if idx < 0 {
		return fallback
	}
	rest := raw[idx+len(pat):]
	colon := strings.IndexByte(rest, ':')
	if colon < 0 {
		return fallback
	}
	rest = strings.TrimSpace(rest[colon+1:])
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	if end == 0 {
		return fallback
	}
	if n, err := strconv.Atoi(rest[:end]); err == nil {
		return n
	}
	return fallback
}

func extractJSONStringList(raw, key string) []string {
	pat := `"` + key + `"`
	idx := strings.Index(raw, pat)
	if idx < 0 {
		return nil
	}
	rest := raw[idx+len(pat):]
	lb := strings.IndexByte(rest, '[')
	if lb < 0 {
		return nil
	}
	rb := strings.IndexByte(rest[lb:], ']')
	if rb < 0 {
		return nil
	}
	inside := rest[lb+1 : lb+rb]
	parts := strings.Split(inside, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		s := strings.Trim(strings.TrimSpace(p), `"`)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func parsePluginConfig(data []byte) PluginConfig {
	cfg := defaultPluginConfig()
	raw := strings.TrimSpace(string(data))
	if raw == "" {
		return cfg
	}
	if v := extractJSONString(raw, "service_name"); v != "" {
		cfg.ServiceName = v
	}
	if v := extractJSONString(raw, "engine_cluster"); v != "" {
		cfg.EngineCluster = v
	}
	if v := extractJSONString(raw, "sdk_api_key"); v != "" {
		cfg.SDKAPIKey = v
	}
	if v := strings.ToLower(extractJSONString(raw, "fail_mode")); v == "closed" || v == "open" {
		cfg.FailMode = v
	}
	cfg.EscalateEngine = extractJSONBool(raw, "escalate_engine", cfg.EscalateEngine)
	if n := extractJSONInt(raw, "max_inspect_bytes", cfg.MaxInspectBytes); n > 0 {
		if n > maxAllowedInspectBytes {
			n = maxAllowedInspectBytes
		}
		cfg.MaxInspectBytes = n
	}
	cfg.TrustedProxies = parseCIDRList(extractJSONStringList(raw, "trusted_proxies"))
	cfg.DeniedIPs = parseCIDRList(extractJSONStringList(raw, "denied_ips"))
	cfg.AllowedIPs = parseCIDRList(extractJSONStringList(raw, "allowed_ips"))
	if methods := extractJSONStringList(raw, "allowed_methods"); len(methods) > 0 {
		cfg.AllowedMethods = make(map[string]struct{}, len(methods))
		for _, m := range methods {
			cfg.AllowedMethods[strings.ToUpper(strings.TrimSpace(m))] = struct{}{}
		}
	}
	return cfg
}

func resolveClientIP(xff, fallback string, trusted []*net.IPNet) string {
	cleanFallback := stripPort(fallback)
	if xff == "" {
		if cleanFallback != "" {
			return cleanFallback
		}
		return "127.0.0.1"
	}
	parts := strings.Split(xff, ",")
	// Walk right-to-left across trusted proxy hops so spoofed leading entries are ignored
	for i := len(parts) - 1; i >= 0; i-- {
		hop := stripPort(parts[i])
		if hop == "" {
			continue
		}
		if len(trusted) > 0 && ipInList(hop, trusted) {
			continue
		}
		return hop
	}
	return stripPort(parts[0])
}

func stripPort(addr string) string {
	s := strings.TrimSpace(addr)
	if host, _, err := net.SplitHostPort(s); err == nil {
		return host
	}
	return strings.Trim(s, "[]")
}

func canonicalizeFast(input string) (string, string) {
	if input == "" {
		return "", ""
	}
	cur := input
	for pass := 0; pass < 3; pass++ {
		if !strings.ContainsAny(cur, "%+") {
			break
		}
		dec, err := url.QueryUnescape(cur)
		if err != nil || dec == cur {
			break
		}
		cur = dec
	}
	if strings.ContainsRune(cur, '\x00') {
		cur = strings.ReplaceAll(cur, "\x00", "")
	}
	spaced, collapsed := cur, cur
	if strings.Contains(cur, "/*") && strings.Contains(cur, "*/") {
		spaced = reInlineCmt.ReplaceAllString(cur, " ")
		collapsed = reInlineCmt.ReplaceAllString(cur, "")
	}
	return spaced, collapsed
}

func matchDeterministicSignature(text, userAgent string) (string, bool) {
	if userAgent != "" && reScannerUA.MatchString(userAgent) {
		return "wasm-scanner-ua", true
	}
	if text == "" {
		return "", false
	}
	c1, c2 := canonicalizeFast(text)
	for _, cand := range []string{c1, c2, text} {
		if cand == "" {
			continue
		}
		switch {
		case reSQLi.MatchString(cand):
			return "wasm-sqli", true
		case reXSS.MatchString(cand):
			return "wasm-xss", true
		case reLFI.MatchString(cand):
			return "wasm-lfi", true
		case reRCE.MatchString(cand):
			return "wasm-rce-owasp", true
		}
	}
	return "", false
}

func isBinaryContentType(ct string) bool {
	base := strings.TrimSpace(strings.Split(strings.ToLower(ct), ";")[0])
	for _, pfx := range []string{"image/", "video/", "audio/", "font/", "application/octet-stream", "application/pdf", "application/zip", "application/gzip"} {
		if strings.HasPrefix(base, pfx) {
			return true
		}
	}
	return false
}

func jsonEscape(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 8)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if c < 0x20 {
				continue
			}
			b.WriteByte(c)
		}
	}
	return b.String()
}

// vmContext implements types.VMContext.
type vmContext struct {
	types.DefaultVMContext
}

// NewVMContext returns the AegisOS Proxy-WASM VM entrypoint (also used by proxytest).
func NewVMContext() types.VMContext {
	return &vmContext{}
}

func (*vmContext) NewPluginContext(uint32) types.PluginContext {
	return &pluginContext{cfg: defaultPluginConfig()}
}

type pluginContext struct {
	types.DefaultPluginContext
	cfg PluginConfig
}

func (p *pluginContext) OnPluginStart(int) types.OnPluginStartStatus {
	raw, err := proxywasm.GetPluginConfiguration()
	if err == nil && len(raw) > 0 {
		p.cfg = parsePluginConfig(raw)
	}
	proxywasm.LogInfof("[aegis-wasm] initialized service=%s fail_mode=%s escalate=%v max_inspect=%d",
		p.cfg.ServiceName, p.cfg.FailMode, p.cfg.EscalateEngine, p.cfg.MaxInspectBytes)
	return types.OnPluginStartStatusOK
}

func (p *pluginContext) NewHttpContext(uint32) types.HttpContext {
	return &httpContext{cfg: p.cfg}
}

type httpContext struct {
	types.DefaultHttpContext
	cfg           PluginConfig
	clientIP      string
	method        string
	path          string
	query         string
	userAgent     string
	contentType   string
	headersConcat string
	bodyBuf       []byte
	localSig      string
	decided       bool
}

func (h *httpContext) sendBlocked(status uint32, ruleID, msg string) types.Action {
	h.decided = true
	decHdr := "BLOCKED"
	if status == 503 {
		decHdr = "FAIL_CLOSED"
	}
	body := fmt.Sprintf(`{"error":"%s","message":"%s","rule_id":"%s"}`,
		jsonEscape(decHdr), jsonEscape(msg), jsonEscape(ruleID))
	_ = proxywasm.SendHttpResponse(
		status,
		[][2]string{
			{"content-type", "application/json"},
			{"x-aegis-decision", decHdr},
			{"x-aegis-waf", "proxy-wasm"},
			{"x-aegis-rule-id", ruleID},
		},
		[]byte(body),
		-1,
	)
	return types.ActionPause
}

func (h *httpContext) OnHttpRequestHeaders(_ int, endOfStream bool) types.Action {
	hdrs, err := proxywasm.GetHttpRequestHeaders()
	if err != nil {
		return types.ActionContinue
	}
	var rawPath, xff, xRealIP string
	var hBuilder strings.Builder
	for _, kv := range hdrs {
		k := strings.ToLower(kv[0])
		v := kv[1]
		switch k {
		case ":method":
			h.method = strings.ToUpper(v)
		case ":path":
			rawPath = v
		case "user-agent":
			h.userAgent = v
		case "content-type":
			h.contentType = v
		case "x-forwarded-for":
			xff = v
		case "x-real-ip":
			xRealIP = v
		default:
			if !strings.HasPrefix(k, ":") && k != "authorization" && k != "host" && k != "accept" && !strings.HasPrefix(k, "x-aegis-") {
				if hBuilder.Len() < 2048 {
					if hBuilder.Len() > 0 {
						hBuilder.WriteByte(' ')
					}
					hBuilder.WriteString(k)
					hBuilder.WriteByte(':')
					hBuilder.WriteString(v)
				}
			}
		}
	}
	if h.method == "" {
		h.method = "GET"
	}
	if qIdx := strings.IndexByte(rawPath, '?'); qIdx >= 0 {
		h.path = rawPath[:qIdx]
		h.query = rawPath[qIdx+1:]
	} else {
		h.path = rawPath
	}
	if h.path == "" {
		h.path = "/"
	}
	h.headersConcat = hBuilder.String()

	// Anti-IP-spoofing resolution + overwrite untrusted X-Aegis-Client-Ip
	h.clientIP = resolveClientIP(xff, xRealIP, h.cfg.TrustedProxies)
	_ = proxywasm.ReplaceHttpRequestHeader("x-aegis-client-ip", h.clientIP)

	// Allowlist bypass
	if len(h.cfg.AllowedIPs) > 0 && ipInList(h.clientIP, h.cfg.AllowedIPs) {
		return types.ActionContinue
	}
	// Denylist immediate block
	if ipInList(h.clientIP, h.cfg.DeniedIPs) {
		return h.sendBlocked(403, "wasm-ip-denylist", "Client IP denied by AegisOS Proxy-WASM policy")
	}
	// Method enforcement
	if len(h.cfg.AllowedMethods) > 0 {
		if _, ok := h.cfg.AllowedMethods[h.method]; !ok {
			return h.sendBlocked(403, "wasm-method-enforcement", "HTTP method rejected by AegisOS Proxy-WASM filter")
		}
	}

	// Fast-path linear-time OWASP screening on path + query + headers + UA
	sig, matched := matchDeterministicSignature(h.path+"?"+h.query+" "+h.headersConcat, h.userAgent)
	if matched {
		h.localSig = sig
		if !h.cfg.EscalateEngine {
			return h.sendBlocked(403, sig, "Blocked by AegisOS Proxy-WASM Edge Defense")
		}
	}

	// If no body is coming, decide/escalate now
	if endOfStream {
		if h.cfg.EscalateEngine && (h.localSig != "" || reSensitive.MatchString(h.path)) {
			return h.dispatchEngineInspect("")
		}
	}
	return types.ActionContinue
}

func (h *httpContext) OnHttpRequestBody(bodySize int, endOfStream bool) types.Action {
	if h.decided || isBinaryContentType(h.contentType) {
		return types.ActionContinue
	}
	// Capture ONLY up to bounded MaxInspectBytes (default 128 KB) so multi-MB uploads never exhaust Wasm RAM
	remaining := h.cfg.MaxInspectBytes - len(h.bodyBuf)
	if remaining > 0 && bodySize > 0 {
		toRead := bodySize
		if toRead > remaining {
			toRead = remaining
		}
		if chunk, err := proxywasm.GetHttpRequestBody(0, toRead); err == nil && len(chunk) > 0 {
			h.bodyBuf = append(h.bodyBuf, chunk...)
		}
	}

	if !endOfStream && len(h.bodyBuf) < h.cfg.MaxInspectBytes {
		return types.ActionContinue
	}

	bodyText := string(h.bodyBuf)
	if h.localSig == "" {
		if sig, ok := matchDeterministicSignature(bodyText, ""); ok {
			h.localSig = sig
			if !h.cfg.EscalateEngine {
				return h.sendBlocked(403, sig, "Request body blocked by AegisOS Proxy-WASM Edge Defense")
			}
		}
	}

	if h.cfg.EscalateEngine && (h.localSig != "" || reSensitive.MatchString(h.path)) {
		return h.dispatchEngineInspect(bodyText)
	}
	return types.ActionContinue
}

func (h *httpContext) dispatchEngineInspect(bodyText string) types.Action {
	payload := fmt.Sprintf(
		`{"client_ip":"%s","method":"%s","path":"%s","query_string":"%s","body_preview":"%s","user_agent":"%s","headers_preview":"%s","content_type":"%s","service_name":"%s","replica_id":"proxy-wasm"}`,
		jsonEscape(h.clientIP),
		jsonEscape(h.method),
		jsonEscape(h.path),
		jsonEscape(h.query),
		jsonEscape(bodyText),
		jsonEscape(h.userAgent),
		jsonEscape(h.headersConcat),
		jsonEscape(h.contentType),
		jsonEscape(h.cfg.ServiceName),
	)
	hdrs := [][2]string{
		{":method", "POST"},
		{":path", "/api/v1/inspect"},
		{":authority", h.cfg.EngineCluster},
		{"content-type", "application/json"},
	}
	if h.cfg.SDKAPIKey != "" {
		hdrs = append(hdrs, [2]string{"x-aegis-sdk-key", h.cfg.SDKAPIKey})
	}
	_, err := proxywasm.DispatchHttpCall(
		h.cfg.EngineCluster,
		hdrs,
		[]byte(payload),
		nil,
		200,
		h.onEngineInspectResponse,
	)
	if err != nil {
		return h.handleEngineFailure()
	}
	return types.ActionPause
}

func (h *httpContext) onEngineInspectResponse(_ int, bodySize int, _ int) {
	statusStr := ""
	if hdrs, err := proxywasm.GetHttpCallResponseHeaders(); err == nil {
		for _, kv := range hdrs {
			if kv[0] == ":status" {
				statusStr = kv[1]
				break
			}
		}
	}
	if statusStr != "200" {
		if h.handleEngineFailure() == types.ActionContinue {
			_ = proxywasm.ResumeHttpRequest()
		}
		return
	}
	raw, err := proxywasm.GetHttpCallResponseBody(0, bodySize)
	if err != nil {
		if h.handleEngineFailure() == types.ActionContinue {
			_ = proxywasm.ResumeHttpRequest()
		}
		return
	}
	respStr := string(raw)
	dec := strings.ToUpper(extractJSONString(respStr, "decision"))
	ruleID := extractJSONString(respStr, "rule_id")
	if ruleID == "" {
		ruleID = "aegis-engine"
	}
	if dec == "BLOCKED" || dec == "HONEYPOT" {
		_ = h.sendBlocked(403, ruleID, "Blocked by AegisOS Engine via Proxy-WASM")
		return
	}
	if dec == "RATE_LIMITED" {
		_ = h.sendBlocked(429, "aegis-rate-limit", "Rate limited by AegisOS Engine")
		return
	}
	_ = proxywasm.ResumeHttpRequest()
}

func (h *httpContext) handleEngineFailure() types.Action {
	if h.cfg.FailMode == "closed" {
		return h.sendBlocked(503, "aegis-fail-closed", "AegisOS Engine unavailable (fail_mode=closed)")
	}
	if h.localSig != "" {
		return h.sendBlocked(403, "local-fallback-"+h.localSig, "Blocked by AegisOS Proxy-WASM local high-confidence fallback")
	}
	return types.ActionContinue
}

func main() {
	proxywasm.SetVMContext(NewVMContext())
}
