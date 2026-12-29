package main

import (
	"fmt"
	"net"
	"net/url"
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
	scannerUATokens = []string{
		"sqlmap", "nikto", "acunetix", "nessus", "masscan",
		"hydra", "dirbuster", "nuclei", "wfuzz", "gobuster", "ffuf", "oastify",
	}
	sqliExactTokens = []string{
		"waitfor delay", "into outfile", "into dumpfile",
		"information_schema", "sqlite_master", "pg_catalog",
		"xp_cmdshell(", "sp_executesql(", "pg_sleep(", "benchmark(",
		"extractvalue(", "updatexml(", "load_file(", "sleep(",
	}
	sqliStackedKeywords = []string{
		"drop ", "truncate ", "alter ", "delete from", "insert into", "declare @",
	}
	xssTagNames = []string{
		"script", "iframe", "object", "embed", "svg", "img", "math", "body", "details",
	}
	xssJSFuncs = []string{
		"alert", "confirm", "prompt", "eval", "void", "document", "window", "fetch",
	}
	lfiTokens = []string{
		"../..", "..\\..", "..;/", "/etc/passwd", "/etc/shadow", "/etc/hosts",
		"/proc/self/", "windows/win.ini", "windows\\win.ini", "boot.ini",
		"web-inf/web.xml", "web-inf\\web.xml", "php://filter", "php://input",
		"/.env", "/.git/config", "wp-config.php",
	}
	rceFixedTokens = []string{
		"${ifs}", "${jndi:", "169.254.169.254", "metadata.google.internal",
		"__proto__", "constructor.prototype", "<!doctype", "<!entity",
		"<!--#exec", "<!--#include", "{{config", "{{self", "{{request",
		"$where", "$ne", "$gt", "$gte", "$lt", "$lte", "$regex", "$expr",
	}
	shellCmds = []string{
		"whoami", "id", "cat", "sh", "bash", "curl", "wget",
		"printf", "echo", "ls", "dir", "uname", "nc", "ncat", "powershell", "cmd.exe",
	}
)

func isAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isWordChar(b byte) bool {
	return isAlpha(b) || (b >= '0' && b <= '9') || b == '_'
}

func skipSpaces(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
		i++
	}
	return i
}

func stripInlineComments(s, repl string) string {
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for i < len(s) {
		if i+1 < len(s) && s[i] == '/' && s[i+1] == '*' {
			end := strings.Index(s[i+2:], "*/")
			if end >= 0 && end <= 200 {
				b.WriteString(repl)
				i += 2 + end + 2
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func isSensitivePath(p string) bool {
	low := strings.ToLower(strings.TrimSpace(p))
	if !strings.HasPrefix(low, "/") {
		return false
	}
	rest := low[1:]
	if strings.HasPrefix(rest, "api/") {
		rest = rest[4:]
		if len(rest) >= 3 && rest[0] == 'v' && rest[1] >= '0' && rest[1] <= '9' {
			if sl := strings.IndexByte(rest, '/'); sl > 0 {
				rest = rest[sl+1:]
			}
		}
	}
	for _, pfx := range []string{"login", "signin", "auth", "admin", "token", "graphql"} {
		if strings.HasPrefix(rest, pfx) {
			return true
		}
	}
	return false
}

func matchSQLi(low string) bool {
	for _, tok := range sqliExactTokens {
		if strings.Contains(low, tok) {
			return true
		}
	}
	// union [all|distinct] select
	for off := 0; off < len(low); {
		idx := strings.Index(low[off:], "union")
		if idx < 0 {
			break
		}
		pos := off + idx
		beforeOK := pos == 0 || !isWordChar(low[pos-1])
		after := pos + 5
		if beforeOK && after < len(low) && !isWordChar(low[after]) {
			j := skipSpaces(low, after)
			if strings.HasPrefix(low[j:], "all") && j+3 < len(low) && !isWordChar(low[j+3]) {
				j = skipSpaces(low, j+3)
			} else if strings.HasPrefix(low[j:], "distinct") && j+8 < len(low) && !isWordChar(low[j+8]) {
				j = skipSpaces(low, j+8)
			}
			if strings.HasPrefix(low[j:], "select") && (j+6 == len(low) || !isWordChar(low[j+6])) {
				return true
			}
		}
		off = pos + 5
	}
	// Quote/paren boolean tautology: ' or 1=1 / ' or true / ' or 'a'='a'
	for i := 0; i < len(low); i++ {
		c := low[i]
		if c == '\'' || c == '"' || c == ')' {
			j := skipSpaces(low, i+1)
			opLen := 0
			if strings.HasPrefix(low[j:], "or") && j+2 < len(low) && !isWordChar(low[j+2]) {
				opLen = 2
			} else if strings.HasPrefix(low[j:], "and") && j+3 < len(low) && !isWordChar(low[j+3]) {
				opLen = 3
			}
			if opLen > 0 {
				k := skipSpaces(low, j+opLen)
				if k < len(low) {
					if (low[k] >= '0' && low[k] <= '9') || strings.HasPrefix(low[k:], "true") {
						return true
					}
					if low[k] == '\'' {
						if k+1 < len(low) && low[k+1] >= '0' && low[k+1] <= '9' {
							return true
						}
						closeQ := strings.IndexByte(low[k+1:], '\'')
						if closeQ >= 1 && closeQ <= 12 {
							eq := skipSpaces(low, k+1+closeQ+1)
							if eq < len(low) && low[eq] == '=' {
								return true
							}
						}
					}
				}
			}
		} else if c == ';' {
			j := skipSpaces(low, i+1)
			for _, kw := range sqliStackedKeywords {
				if strings.HasPrefix(low[j:], kw) {
					return true
				}
			}
		}
	}
	return false
}

func matchXSS(low string) bool {
	if strings.Contains(low, "data:text/html") || strings.Contains(low, "data:image/svg+xml") {
		return true
	}
	// HTML tags: <script, <svg, <iframe, etc.
	for i := 0; i < len(low); i++ {
		if low[i] == '<' {
			j := skipSpaces(low, i+1)
			for _, tag := range xssTagNames {
				if strings.HasPrefix(low[j:], tag) {
					end := j + len(tag)
					if end == len(low) || !isWordChar(low[end]) {
						return true
					}
				}
			}
		}
	}
	// Event handlers: on<3..24 letters>=
	for i := 0; i+4 < len(low); i++ {
		if low[i] == 'o' && low[i+1] == 'n' {
			if i == 0 || !isWordChar(low[i-1]) {
				j := i + 2
				for j < len(low) && j-(i+2) < 24 && isAlpha(low[j]) {
					j++
				}
				if j-(i+2) >= 3 {
					k := skipSpaces(low, j)
					if k < len(low) && low[k] == '=' {
						return true
					}
				}
			}
		}
	}
	// javascript: / vbscript: followed by dangerous identifier, or alert(/confirm(/prompt(
	for _, proto := range []string{"javascript", "vbscript"} {
		for off := 0; off < len(low); {
			idx := strings.Index(low[off:], proto)
			if idx < 0 {
				break
			}
			j := skipSpaces(low, off+idx+len(proto))
			if j < len(low) && low[j] == ':' {
				k := skipSpaces(low, j+1)
				for _, fn := range xssJSFuncs {
					if strings.HasPrefix(low[k:], fn) {
						return true
					}
				}
			}
			off += idx + len(proto)
		}
	}
	for _, fn := range []string{"alert", "confirm", "prompt"} {
		for off := 0; off < len(low); {
			idx := strings.Index(low[off:], fn)
			if idx < 0 {
				break
			}
			pos := off + idx
			if pos == 0 || !isWordChar(low[pos-1]) {
				j := skipSpaces(low, pos+len(fn))
				if j < len(low) && low[j] == '(' {
					return true
				}
			}
			off = pos + len(fn)
		}
	}
	return false
}

func matchLFI(low string) bool {
	for _, tok := range lfiTokens {
		if strings.Contains(low, tok) {
			return true
		}
	}
	if strings.HasPrefix(low, ".env") || strings.HasPrefix(low, ".git/config") {
		return true
	}
	return false
}

func matchRCE(low string) bool {
	for _, tok := range rceFixedTokens {
		if strings.Contains(low, tok) {
			// Guard NoSQL $-operator tokens so they only trigger in key/value context (`:` or `=`)
			if tok[0] == '$' && tok != "${ifs}" && tok != "${jndi:" {
				idx := strings.Index(low, tok)
				after := idx + len(tok)
				if after < len(low) && (low[after] == '"' || low[after] == '\'') {
					after++
				}
				after = skipSpaces(low, after)
				if after < len(low) && (low[after] == ':' || low[after] == '=') {
					return true
				}
				continue
			}
			return true
		}
	}
	// $(cmd) or ;/&&/||/| cmd
	for i := 0; i < len(low); i++ {
		sepLen := 0
		if low[i] == '$' && i+1 < len(low) && low[i+1] == '(' {
			sepLen = 2
		} else if low[i] == ';' || low[i] == '|' {
			sepLen = 1
			if low[i] == '|' && i+1 < len(low) && low[i+1] == '|' {
				sepLen = 2
			}
		} else if low[i] == '&' && i+1 < len(low) && low[i+1] == '&' {
			sepLen = 2
		}
		if sepLen > 0 {
			j := skipSpaces(low, i+sepLen)
			for _, cmd := range shellCmds {
				if strings.HasPrefix(low[j:], cmd) {
					end := j + len(cmd)
					if end == len(low) || !isWordChar(low[end]) {
						return true
					}
				}
			}
		}
	}
	return false
}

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
		spaced = stripInlineComments(cur, " ")
		collapsed = stripInlineComments(cur, "")
	}
	return spaced, collapsed
}

func matchDeterministicSignature(text, userAgent string) (string, bool) {
	if userAgent != "" {
		lowUA := strings.ToLower(userAgent)
		for _, tok := range scannerUATokens {
			if strings.Contains(lowUA, tok) {
				return "wasm-scanner-ua", true
			}
		}
	}
	if text == "" {
		return "", false
	}
	c1, c2 := canonicalizeFast(text)
	for _, cand := range []string{c1, c2, text} {
		if cand == "" {
			continue
		}
		low := strings.ToLower(cand)
		switch {
		case matchSQLi(low):
			return "wasm-sqli", true
		case matchXSS(low):
			return "wasm-xss", true
		case matchLFI(low):
			return "wasm-lfi", true
		case matchRCE(low):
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
		if h.cfg.EscalateEngine && (h.localSig != "" || isSensitivePath(h.path)) {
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

	if h.cfg.EscalateEngine && (h.localSig != "" || isSensitivePath(h.path)) {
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
