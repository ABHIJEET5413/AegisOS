package aegis

import (
	"encoding/base64"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Rule represents an active or hot-pushed AegisOS security rule.
type Rule struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Pattern     string `json:"pattern"`
	LiteralHint string `json:"literal_hint"`
	Action      string `json:"action"`
	Source      string `json:"source"`
	Severity    string `json:"severity"`
	Status      string `json:"status"`
	Active      *bool  `json:"active,omitempty"`
}

type compiledRule struct {
	rule        Rule
	literalHint string
	re          *regexp.Regexp
}

type clientEntry struct {
	Reason      string
	ExpiresAt   time.Time
	HoneypotURL string
}

// Go RE2 guarantees linear O(n) execution time (immune to catastrophic backtracking / ReDoS).
var (
	suspiciousLexicalRe = regexp.MustCompile(`(?i)(?:(?:'|"|\))\s*(?:or|and)\s+(?:'?\d|true\b|'[^']{1,12}'\s*=)|\bunion\s+(?:all\s+|distinct\s+)?select\b|\bselect\s*\([^)]{0,24}\)\s*from\s*\(|;\s*(?:drop|truncate|alter|delete\s+from|insert\s+into|declare\s+@|exec\s+master\.)|\b(?:xp_cmdshell|sp_executesql|fn_varbintohexstr|json_extract|json_depth|sleep|pg_sleep|benchmark|extractvalue|updatexml|load_file)\s*\(|waitfor\s+delay|into\s+(?:outfile|dumpfile)|sqlite_master|information_schema|pg_catalog|<\s*(?:script|iframe|object|embed|svg|img|math|body|details|marquee|xs:include|xs:import)\b|(?:^|[\s/'"<>` + "`" + `(\*;\\])on[a-z]{3,28}\s*=|(?:javascript|vbscript)\s*:\s*(?:alert|confirm|prompt|eval|void|document|window|fetch|settimeout|setinterval|function|atob|/\*)|data\s*:\s*(?:text/html|image/svg\+xml)|\b(?:alert|confirm|prompt)\s*(?:\?\.|\.\s*(?:call|apply)\s*)?\(|\(\s*(?:alert|confirm|prompt)\s*\)\s*\(|\b(?:alert|confirm|prompt)\s*` + "`" + `|\beval\s*\(\s*atob\s*\(|\bdocument\s*(?:\?\.|\[\s*['"])(?:cookie|domain)|(?:\.\./|\.\.\\){2}|/etc/(?:passwd|shadow|hosts)|ntuser\.dat|\\\\[^\\]{1,32}\\[a-z]\$\\|file:///etc/|169\.254\.169\.254|metadata\.google\.internal|::ffff:(?:169\.254|127\.0)|(?:https?|gopher|file)://(?:\[::1\]|2852039166|2130706433|0xa9fea9fe|0x7f000001|127\.0\.0\.1|localhost)|\$\{\s*jndi:|["']?\$(?:where|ne|gt|gte|lt|lte|regex|expr|function|or|and|nor|nin|exists)["']?\s*[:=]|\[\$(?:ne|gt|gte|lt|lte|regex|where|or|and|in|nin)\]=|\bdb\.[a-z_][a-z0-9_]{1,28}\.(?:insert|find|update|remove|drop|eval)\s*\(|;\s*var\s+[a-z_][a-z0-9_]{0,16}\s*=\s*new\s+date\s*\(|\$\(\s*(?:whoami|id|cat|sh|bash|curl|wget|printf|echo|rev|base64|ls|uname|getent)\b|(?:;|\|\||&&|\|)\s*(?:cat|ls|dir|id|whoami|uname|curl|wget|nc|ncat|bash|sh|getent|nslookup|dig|ping|printf|echo|rev|base64|powershell|cmd\.exe|set\s+/a)\b|` + "`" + `(?:whoami|id|cat|uname|curl|wget|ls|sh|bash|printf|echo)[^` + "`" + `]{0,90}` + "`" + `|\$\{ifs\}|\$ifs(?:\$\d|\b)|\$\(\(\s*\d{2,6}\s*[*+\-/]\s*\d{2,6}\s*\)\)|\$\{@?(?:print|system|exec|eval)\s*\(|server\.scripttimeout|<!\s*(?:doctype|entity)\b|<!--\s*#(?:exec|include|echo|config|printenv|set|if)\b|xi:include|xsi:schemaLocation|\(\s*[&|!]\s*\([a-z0-9_.-]{1,32}\s*[*~<>]?=|\*\s*\)\s*\(\s*[|&]\s*\(|[a-z0-9_.-]{2,32}:\d{1,3}\.\d{1,3}\.\d{1,4}\.\d{1,4}:?=|__proto__|constructor\s*(?:\.\s*prototype|\[\s*["']prototype["']\s*\])|["']constructor["']\s*:\s*\{\s*["']prototype["']\s*:|(?:\r\n|\r|\n)\s*(?:set-cookie|location|content-length|rcpt\s+to|mail\s+from|vrfy|expn|ehlo|helo|quit\b|[a-z]\d{1,5}\s+(?:capability|fetch|login))|\{\{\s*(?:config|self|request|lipsum|\d+\s*[*+\-/]\s*\d+)|(?:\$|#)\{\s*\d{1,6}\s*[*+\-/]\s*\d{1,6}\s*\}|<#(?:assign|list|import)\b|freemarker\.template\.utility\.execute|<%=\s*[^%]{1,60}%>|__class__\s*\.\s*__(?:mro|subclasses)__|class\.module\.classloader|!!python/object|rO0ABXNy|php://(?:filter|input)|(?:^|/)(?:\.env|\.git/config|wp-config\.php|actuator/env)|encoding\s*=\s*['"]utf-7['"]|\+ADw(?:AIQ)?-)`)
	scannerUARe         = regexp.MustCompile(`(?i)(?:sqlmap|nikto|acunetix|nessus|masscan|hydra|dirbuster|nuclei|wfuzz|gobuster|openvas|ffuf|fuzz faster|burpcollaborator|interact\.sh|oastify|\.nasl)`)
	sensitivePathRe     = regexp.MustCompile(`(?i)^/(?:api/(?:v\d+/)?)?(?:login|signin|auth|admin|token|register|password)`)
	unicodeEscRe        = regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)
	hexEscRe            = regexp.MustCompile(`\\x([0-9a-fA-F]{2})`)
	mysqlVerRe          = regexp.MustCompile(`/\*!\d*\s*([^*]{1,200}?)\s*\*/`)
	inlineCommentRe     = regexp.MustCompile(`/\*[^*]{0,200}\*/`)
	log4jWrapRe         = regexp.MustCompile(`(?i)\$\{(?:lower|upper):([a-zA-Z0-9:/.-]{1,8})\}`)
	spaceRunRe          = regexp.MustCompile(`[ \t\f\v]+`)
	b64TokenRe          = regexp.MustCompile(`[A-Za-z0-9+/_-]{12,1000}={0,2}`)
	overlongReplacer    = strings.NewReplacer(
		"%c0%ae", ".", "%C0%AE", ".", "%e0%80%ae", ".", "%E0%80%AE", ".",
		"%c0%af", "/", "%C0%AF", "/", "%e0%80%af", "/", "%E0%80%AF", "/",
		"%c1%9c", "\\", "%C1%9C", "\\", "%c0%5c", "\\", "%C0%5C", "\\",
		"%e5%98%8d", "\r", "%E5%98%8D", "\r", "%c4%8d", "\r", "%C4%8D", "\r",
		"%e5%98%8a", "\n", "%E5%98%8A", "\n", "%c4%8a", "\n", "%C4%8A", "\n",
	)
)

var skipInspectHeaders = map[string]bool{
	"host": true, "connection": true, "content-length": true, "content-type": true,
	"accept": true, "accept-encoding": true, "accept-language": true,
	"authorization": true, "proxy-authorization": true, "cache-control": true,
	"pragma": true, "upgrade": true, "sec-fetch-site": true, "sec-fetch-mode": true,
	"sec-fetch-dest": true, "sec-ch-ua": true, "sec-ch-ua-mobile": true, "sec-ch-ua-platform": true,
	"x-forwarded-for": true, "x-forwarded-proto": true, "x-forwarded-host": true,
	"x-real-ip": true, "x-request-id": true, "x-aegis-client-ip": true,
	"x-aegis-sdk-key": true, "x-aegis-admin-key": true, "x-api-key": true, "user-agent": true,
}

// ExtractInspectableHeaders collects non-auth HTTP headers (Cookie, Referer, custom X-* headers)
// capped at 2048 bytes while strictly excluding Authorization/API-key credentials.
func ExtractInspectableHeaders(h http.Header) string {
	if len(h) == 0 {
		return ""
	}
	var sb strings.Builder
	for rawKey, vals := range h {
		k := strings.ToLower(rawKey)
		if skipInspectHeaders[k] || strings.HasPrefix(k, "x-aegis-") {
			continue
		}
		v := strings.Join(vals, " ")
		if v == "" {
			continue
		}
		if sb.Len() > 0 {
			sb.WriteByte(' ')
		}
		sb.WriteString(k)
		sb.WriteByte(':')
		sb.WriteString(v)
		if sb.Len() >= 2048 {
			break
		}
	}
	out := sb.String()
	if len(out) > 2048 {
		return out[:2048]
	}
	return out
}

// CanonicalizeLight mirrors the Engine's multi-pass anti-evasion normalizer in linear time:
// overlong UTF-8, Unicode CRLF truncation, iterative URL decoding (up to 3 passes), HTML entities,
// \uXXXX / \xXX escapes, null-byte stripping, Log4j case wrappers, and SQL comment unwrapping.
func CanonicalizeLight(input string) (string, string) {
	if input == "" {
		return "", ""
	}
	if !strings.ContainsAny(input, "%+&\\${\x00") && !strings.Contains(input, "/*") && !strings.Contains(input, "/./") {
		clean := strings.TrimSpace(spaceRunRe.ReplaceAllString(input, " "))
		return clean, clean
	}
	cur := input
	if strings.Contains(cur, "%") {
		cur = overlongReplacer.Replace(cur)
	}
	for i := 0; i < 3; i++ {
		if !strings.ContainsAny(cur, "%+") {
			break
		}
		decoded, err := url.QueryUnescape(cur)
		if err != nil {
			decoded = strings.ReplaceAll(cur, "+", " ")
			if decoded == cur {
				break
			}
		}
		if decoded == cur {
			break
		}
		cur = decoded
	}

	if strings.Contains(cur, "&") {
		cur = html.UnescapeString(cur)
	}
	if strings.Contains(cur, `\`) {
		cur = unicodeEscRe.ReplaceAllStringFunc(cur, func(m string) string {
			v, err := strconv.ParseInt(m[2:], 16, 32)
			if err != nil || v <= 0 {
				return m
			}
			return string(rune(v))
		})
		cur = hexEscRe.ReplaceAllStringFunc(cur, func(m string) string {
			v, err := strconv.ParseInt(m[2:], 16, 32)
			if err != nil || v <= 0 {
				return m
			}
			return string(rune(v))
		})
	}
	if strings.ContainsRune(cur, '\x00') {
		cur = strings.ReplaceAll(cur, "\x00", "")
	}
	if strings.Contains(cur, "${") {
		cur = log4jWrapRe.ReplaceAllString(cur, "$1")
	}

	spaced := cur
	collapsed := cur
	if strings.Contains(cur, "/*") && strings.Contains(cur, "*/") {
		unwrapped := mysqlVerRe.ReplaceAllString(cur, " $1 ")
		spaced = inlineCommentRe.ReplaceAllString(unwrapped, " ")
		collapsed = inlineCommentRe.ReplaceAllString(unwrapped, "")
	}
	if strings.Contains(spaced, "/./") {
		spaced = strings.ReplaceAll(spaced, "/./", "/")
		collapsed = strings.ReplaceAll(collapsed, "/./", "/")
	}

	return strings.TrimSpace(spaceRunRe.ReplaceAllString(spaced, " ")),
		strings.TrimSpace(spaceRunRe.ReplaceAllString(collapsed, " "))
}

func hasSuspiciousBase64Token(text string) bool {
	if len(text) < 12 {
		return false
	}
	scan := text
	if len(scan) > 16384 {
		scan = scan[:16384]
	}
	if strings.Contains(scan, "%") {
		if unesc, err := url.PathUnescape(scan); err == nil {
			scan = unesc
		}
	}
	matches := b64TokenRe.FindAllString(scan, 8)
	for _, tok := range matches {
		if len(tok) < 12 {
			continue
		}
		if tok[0] == tok[1] && tok[1] == tok[2] && tok[2] == tok[3] && tok[0] == tok[len(tok)-1] {
			continue
		}
		hasUpper, hasLower, hasSym := false, false, false
		for i := 0; i < len(tok); i++ {
			c := tok[i]
			if c >= 'A' && c <= 'Z' {
				hasUpper = true
			} else if c >= 'a' && c <= 'z' {
				hasLower = true
			} else if c == '+' || c == '/' || c == '=' {
				hasSym = true
			}
		}
		if !((hasUpper && hasLower) || hasSym) {
			continue
		}
		padded := strings.ReplaceAll(strings.ReplaceAll(tok, "-", "+"), "_", "/")
		rem := len(padded) % 4
		if rem == 1 {
			continue
		}
		if rem > 0 {
			padded += strings.Repeat("=", 4-rem)
		}
		raw, err := base64.StdEncoding.DecodeString(padded)
		if err != nil || len(raw) < 6 {
			continue
		}
		printable := 0
		for _, b := range raw {
			if (b >= 32 && b <= 126) || b == 9 || b == 10 || b == 13 {
				printable++
			}
		}
		if float64(printable)/float64(len(raw)) < 0.82 {
			continue
		}
		decoded := string(raw)
		if suspiciousLexicalRe.MatchString(decoded) {
			return true
		}
		canon, coll := CanonicalizeLight(decoded)
		if suspiciousLexicalRe.MatchString(canon) || (coll != canon && suspiciousLexicalRe.MatchString(coll)) {
			return true
		}
	}
	return false
}

func computeSpecialCharRatio(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	n := len(s)
	if n > 4096 {
		n = 4096
	}
	special := 0
	for i := 0; i < n; i++ {
		c := s[i]
		isNormal := (c >= '0' && c <= '9') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			c == ' ' || c == '-' || c == '_' || c == '/' || c == '.' ||
			c == '"' || c == '{' || c == '}' || c == '[' || c == ']' ||
			c == ':' || c == ','
		if !isNormal {
			special++
		}
	}
	return float64(special) / float64(n)
}

// RuleCache stores active hot-pushed rules, trapped clients, blocked clients, and elevated clients.
type RuleCache struct {
	mu              sync.RWMutex
	rules           map[string]compiledRule
	trappedClients  map[string]clientEntry
	blockedClients  map[string]clientEntry
	elevatedClients map[string]time.Time
	honeypotURL     string
	ruleMatchHits   int64
}

func NewRuleCache(honeypotURL string) *RuleCache {
	return &RuleCache{
		rules:           make(map[string]compiledRule),
		trappedClients:  make(map[string]clientEntry),
		blockedClients:  make(map[string]clientEntry),
		elevatedClients: make(map[string]time.Time),
		honeypotURL:     strings.TrimRight(honeypotURL, "/"),
	}
}

func (rc *RuleCache) SetHoneypotURL(u string) {
	if u == "" {
		return
	}
	rc.mu.Lock()
	rc.honeypotURL = strings.TrimRight(u, "/")
	rc.mu.Unlock()
}

func (rc *RuleCache) HoneypotURL() string {
	rc.mu.RLock()
	defer rc.mu.RUnlock()
	return rc.honeypotURL
}

func (rc *RuleCache) UpsertRule(r Rule) bool {
	if r.ID == "" || r.Pattern == "" {
		return false
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if (r.Active != nil && !*r.Active) || (r.Status != "" && r.Status != "active") {
		delete(rc.rules, r.ID)
		return true
	}
	re, err := regexp.Compile("(?i)" + r.Pattern)
	if err != nil {
		return false
	}
	if r.Action == "" {
		r.Action = "honeypot"
	}
	if r.Name == "" {
		r.Name = "Rule-" + r.ID
	}
	rc.rules[r.ID] = compiledRule{
		rule:        r,
		literalHint: strings.ToLower(r.LiteralHint),
		re:          re,
	}
	return true
}

func (rc *RuleCache) RemoveRule(id string) {
	rc.mu.Lock()
	delete(rc.rules, id)
	rc.mu.Unlock()
}

func (rc *RuleCache) SyncRules(list []Rule) {
	rc.mu.Lock()
	rc.rules = make(map[string]compiledRule, len(list))
	rc.mu.Unlock()
	for _, r := range list {
		rc.UpsertRule(r)
	}
}

func (rc *RuleCache) TrapClient(key, reason string, ttl time.Duration, honeypotURL string) {
	if key == "" {
		return
	}
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	rc.mu.Lock()
	hp := strings.TrimRight(honeypotURL, "/")
	if hp == "" {
		hp = rc.honeypotURL
	}
	rc.trappedClients[key] = clientEntry{
		Reason:      reason,
		ExpiresAt:   time.Now().Add(ttl),
		HoneypotURL: hp,
	}
	rc.mu.Unlock()
}

func (rc *RuleCache) UntrapClient(key string) {
	rc.mu.Lock()
	delete(rc.trappedClients, key)
	rc.mu.Unlock()
}

func (rc *RuleCache) BlockClient(key, reason string, ttl time.Duration) {
	if key == "" {
		return
	}
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	rc.mu.Lock()
	rc.blockedClients[key] = clientEntry{
		Reason:    reason,
		ExpiresAt: time.Now().Add(ttl),
	}
	rc.mu.Unlock()
}

func (rc *RuleCache) MarkElevated(key string, ttl time.Duration) {
	if key == "" {
		return
	}
	if ttl <= 0 {
		ttl = 2 * time.Minute
	}
	rc.mu.Lock()
	rc.elevatedClients[key] = time.Now().Add(ttl)
	rc.mu.Unlock()
}

func (rc *RuleCache) IsClientTrapped(clientIP, sessionID string) (clientEntry, bool) {
	now := time.Now()
	rc.mu.RLock()
	for _, k := range []string{clientIP, sessionID} {
		if k == "" {
			continue
		}
		if e, ok := rc.trappedClients[k]; ok && e.ExpiresAt.After(now) {
			rc.mu.RUnlock()
			return e, true
		}
	}
	rc.mu.RUnlock()
	return clientEntry{}, false
}

func (rc *RuleCache) IsClientBlocked(clientIP, sessionID string) (clientEntry, bool) {
	now := time.Now()
	rc.mu.RLock()
	for _, k := range []string{clientIP, sessionID} {
		if k == "" {
			continue
		}
		if e, ok := rc.blockedClients[k]; ok && e.ExpiresAt.After(now) {
			rc.mu.RUnlock()
			return e, true
		}
	}
	rc.mu.RUnlock()
	return clientEntry{}, false
}

func (rc *RuleCache) isElevated(clientIP string) bool {
	if clientIP == "" {
		return false
	}
	rc.mu.RLock()
	exp, ok := rc.elevatedClients[clientIP]
	rc.mu.RUnlock()
	return ok && exp.After(time.Now())
}

func (rc *RuleCache) MatchRules(inspectionText string) (Rule, bool) {
	if inspectionText == "" {
		return Rule{}, false
	}
	rc.mu.RLock()
	if len(rc.rules) == 0 {
		rc.mu.RUnlock()
		return Rule{}, false
	}
	rulesCopy := make([]compiledRule, 0, len(rc.rules))
	for _, cr := range rc.rules {
		rulesCopy = append(rulesCopy, cr)
	}
	rc.mu.RUnlock()

	canonical, collapsed := CanonicalizeLight(inspectionText)
	candidates := []string{canonical}
	if collapsed != "" && collapsed != canonical {
		candidates = append(candidates, collapsed)
	}
	if inspectionText != canonical {
		candidates = append(candidates, inspectionText)
	}

	for _, cr := range rulesCopy {
		for _, text := range candidates {
			if cr.literalHint != "" && !strings.Contains(strings.ToLower(text), cr.literalHint) {
				continue
			}
			if cr.re.MatchString(text) {
				rc.mu.Lock()
				rc.ruleMatchHits++
				rc.mu.Unlock()
				return cr.rule, true
			}
		}
	}
	return Rule{}, false
}

// HasHighConfidenceLocalSignature returns (ruleID, true) ONLY when a deterministic attack signature
// matched locally (never on ambiguous path heuristics like /login or high special-char ratios).
func (rc *RuleCache) HasHighConfidenceLocalSignature(path, queryString, bodyText, userAgent, headersPreview string) (string, bool) {
	if userAgent != "" && scannerUARe.MatchString(userAgent) {
		return "local-fallback-scanner-ua", true
	}
	combined := strings.TrimSpace(path + " " + queryString + " " + bodyText + " " + userAgent + " " + headersPreview)
	if combined == "" {
		return "", false
	}
	canonical, collapsed := CanonicalizeLight(combined)
	if suspiciousLexicalRe.MatchString(canonical) ||
		(collapsed != canonical && suspiciousLexicalRe.MatchString(collapsed)) ||
		suspiciousLexicalRe.MatchString(combined) {
		return "local-fallback-owasp", true
	}
	if hasSuspiciousBase64Token(path + " " + queryString + " " + bodyText + " " + headersPreview) {
		return "local-fallback-base64", true
	}
	return "", false
}

func (rc *RuleCache) NeedsDeepInspect(path, queryString, bodyText, clientIP string, extra ...string) bool {
	if rc.isElevated(clientIP) {
		return true
	}
	if sensitivePathRe.MatchString(path) {
		return true
	}
	userAgent := ""
	headersPreview := ""
	if len(extra) > 0 {
		userAgent = extra[0]
	}
	if len(extra) > 1 {
		headersPreview = extra[1]
	}
	if userAgent != "" && scannerUARe.MatchString(userAgent) {
		return true
	}
	// Ultra-fast clean path-only short-circuit
	if queryString == "" && bodyText == "" && headersPreview == "" {
		uaSuspect := strings.ContainsAny(userAgent, "'<`") || strings.Contains(userAgent, "${") || strings.Contains(userAgent, "http://")
		if !uaSuspect && !strings.ContainsAny(path, "%<'$(;`") && !strings.Contains(path, "..") {
			return false
		}
	}
	combined := strings.TrimSpace(path + " " + queryString + " " + bodyText + " " + userAgent + " " + headersPreview)
	if combined == "" {
		return false
	}
	canonical, collapsed := CanonicalizeLight(combined)
	if suspiciousLexicalRe.MatchString(canonical) ||
		(collapsed != canonical && suspiciousLexicalRe.MatchString(collapsed)) ||
		suspiciousLexicalRe.MatchString(combined) {
		return true
	}
	if hasSuspiciousBase64Token(path + " " + queryString + " " + bodyText + " " + headersPreview) {
		return true
	}
	payloadOnly := strings.TrimSpace(queryString + " " + bodyText)
	if len(payloadOnly) > 32 && computeSpecialCharRatio(payloadOnly) > 0.35 {
		return true
	}
	return false
}

func (rc *RuleCache) Stats() (activeRules, trapped, blocked int, hits int64) {
	rc.mu.RLock()
	defer rc.mu.RUnlock()
	return len(rc.rules), len(rc.trappedClients), len(rc.blockedClients), rc.ruleMatchHits
}
