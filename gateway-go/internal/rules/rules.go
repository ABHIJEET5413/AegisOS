package rules

import (
	"encoding/base64"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Rule represents an Engine-pushed active Adaptive Immunity / manual security rule.
type Rule struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Pattern     string `json:"pattern"`
	LiteralHint string `json:"literal_hint"`
	RuleType    string `json:"rule_type"`
	Action      string `json:"action"` // block | honeypot
	Severity    string `json:"severity"`
	Source      string `json:"source"`
	Status      string `json:"status"`
	Active      bool   `json:"active"`
	compiled    *regexp.Regexp
	hintLower   string
}

// ClientEntry stores a trapped or blocked client directive.
type ClientEntry struct {
	Reason      string
	HoneypotURL string
	ExpiresAt   time.Time
}

// PolicyPayload matches Engine `/api/v1/sdk/policy` and WS `POLICY_SYNC`.
type PolicyPayload struct {
	ServiceName    string             `json:"service_name"`
	HoneypotURL    string             `json:"honeypot_url"`
	Rules          []Rule             `json:"rules"`
	TrappedClients []TrappedDirective `json:"trapped_clients"`
}

// TrappedDirective matches Engine trapped client entries.
type TrappedDirective struct {
	ClientIP    string  `json:"client_ip"`
	Reason      string  `json:"reason"`
	TTLSec      float64 `json:"ttl_sec"`
	HoneypotURL string  `json:"honeypot_url"`
	Active      bool    `json:"active"`
}

var (
	skipInspectHeaders = map[string]struct{}{
		"host": {}, "connection": {}, "content-length": {}, "content-type": {},
		"accept": {}, "accept-encoding": {}, "accept-language": {},
		"authorization": {}, "proxy-authorization": {}, "cache-control": {},
		"pragma": {}, "upgrade": {}, "sec-fetch-site": {}, "sec-fetch-mode": {},
		"sec-fetch-dest": {}, "sec-ch-ua": {}, "sec-ch-ua-mobile": {}, "sec-ch-ua-platform": {},
		"x-forwarded-for": {}, "x-forwarded-proto": {}, "x-forwarded-host": {},
		"x-real-ip": {}, "x-request-id": {}, "x-aegis-client-ip": {},
		"x-aegis-sdk-key": {}, "x-aegis-admin-key": {}, "x-api-key": {}, "user-agent": {},
	}

	pctHexRe = regexp.MustCompile(`%([0-9a-fA-F]{2})`)
	hexEntityRe    = regexp.MustCompile(`(?i)&#x0*([0-9a-f]{1,6});?`)
	decEntityRe    = regexp.MustCompile(`&#0*([0-9]{1,7});?`)
	unicodeEscRe   = regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)
	hexEscRe       = regexp.MustCompile(`\\x([0-9a-fA-F]{2})`)
	iisUnicodeRe   = regexp.MustCompile(`(?i)%u([0-9a-f]{4})`)
	mysqlCommentRe = regexp.MustCompile(`/\*!\d*\s*([^*]+)\*/`)
	inlineCmtRe    = regexp.MustCompile(`/\*[^*]*\*/`)
	log4jWrapRe    = regexp.MustCompile(`(?i)\$\{(?:lower|upper):([a-z0-9:/.-]{1,8})\}`)
	tomcatDotRe    = regexp.MustCompile(`\.\.;[^/\s]{0,32}/`)
	spaceRunRe     = regexp.MustCompile(`[ \t\f\v]+`)
	b64TokenRe     = regexp.MustCompile(`[A-Za-z0-9+/_-]{16,1000}={0,2}`)

	// Compact, DFA-friendly RE2 regex groups (zero NFA cache overflow -> microseconds even on 144 KB!)
	reSQLi = regexp.MustCompile(
		`(?i)(?:'|"|\))\s*(?:or|and)\s+(?:'?\d|true\b|'[^']{1,12}'\s*=)` +
			`|\bunion\s+(?:all\s+|distinct\s+)?select\b` +
			`|\bselect\s*\([^)]{0,16}\)\s*from\s*\(` +
			`|;\s*(?:drop|truncate|alter|delete\s+from|insert\s+into|declare\s+@|exec\s+master\.)` +
			`|\b(?:xp_cmdshell|sp_executesql|fn_varbintohexstr|json_extract|json_depth|sleep|pg_sleep|benchmark|extractvalue|updatexml|load_file)\s*\(` +
			`|waitfor\s+delay|into\s+(?:outfile|dumpfile)|sqlite_master|information_schema|pg_catalog`,
	)
	reXSS = regexp.MustCompile(
		`(?i)<\s*(?:script|iframe|object|embed|svg|img|math|body|details|marquee|xs:include|xs:import)\b` +
			`|(?:^|[\s/'"<>` + "`" + `(\*;\\])on[a-z]{3,28}\s*=` +
			`|(?:javascript|vbscript)\s*:\s*(?:alert|confirm|prompt|eval|void|document|window|fetch|settimeout|setinterval|function|atob|/\*)` +
			`|data\s*:\s*(?:text/html|image/svg\+xml)` +
			`|\b(?:alert|confirm|prompt)\s*(?:\?\.|\.\s*(?:call|apply)\s*)?\(` +
			`|\(\s*(?:alert|confirm|prompt)\s*\)\s*\(|\b(?:alert|confirm|prompt)\s*` + "`" + `|\beval\s*\(\s*atob\s*\(|\bdocument\s*(?:\?\.|\[\s*['"])(?:cookie|domain)`,
	)
	reLFI = regexp.MustCompile(
		`(?i)(?:\.\./|\.\.\\){2}|(?:\.\.\.\.//|\.\.\.\.\\\\|\.\.;/)` +
			`|(?:\.\./|\.\.\\)(?:etc|proc|var|root|windows|winnt|system32|web-inf|meta-inf|config|boot\.ini|win\.ini|\.env|\.git|\.ssh|wp-config|web\.config|\.htaccess)` +
			`|/etc/(?:passwd|shadow|hosts|group|issue|crontab|resolv\.conf|fstab|motd|shells|sudoers|os-release|hostname|ssh/|nginx/|apache2/)` +
			`|/proc/(?:self/|version|cpuinfo)|windows[/\\](?:win\.ini|system\.ini|system32[/\\])|ntuser\.dat|boot\.ini|web-inf[/\\]web\.xml|meta-inf[/\\]manifest\.mf` +
			`|\\\\[^\\]{1,32}\\[a-z]\$\\|file:///(?:etc|proc|var|windows|winnt|c:)/|php://(?:filter|input)|(?:^|/)(?:\.env|\.git/config|wp-config\.php|actuator/env)`,
	)
	reCmdAndRCE = regexp.MustCompile(
		`(?i)\$\(\s*(?:whoami|id|cat|sh|bash|curl|wget|printf|echo|rev|base64|ls|uname|getent)\b` +
			`|(?:;|\|\||&&|\|)\s*(?:cat|ls|dir|id|whoami|uname|curl|wget|nc|ncat|bash|sh|getent|nslookup|dig|ping|printf|echo|rev|base64|powershell|cmd\.exe|set\s+/a)\b` +
			"|`(?:whoami|id|cat|uname|curl|wget|ls|sh|bash|printf|echo)[^`]{0,90}`" +
			`|\$\{ifs\}|\$ifs(?:\$\d|\b)|\$\(\(\s*\d{2,6}\s*[*+\-/]\s*\d{2,6}\s*\)\)` +
			`|\$\{@?(?:print|system|exec|eval)\s*\(|server\.scripttimeout`,
	)
	reSSRFAndProto = regexp.MustCompile(
		`(?i)169\.254\.169\.254|metadata\.google\.internal|::ffff:(?:169\.254|127\.0)` +
			`|(?:https?|gopher|file)://(?:\[::1\]|2852039166|2130706433|0xa9fea9fe|0x7f000001|127\.0\.0\.1|localhost)` +
			`|\$\{\s*jndi:|__proto__|constructor\s*(?:\.\s*prototype|\[\s*["']prototype["']\s*\])|["']constructor["']\s*:\s*\{\s*["']prototype["']\s*:` +
			`|class\.module\.classloader|!!python/object|rO0ABXNy`,
	)
	reInjectionMisc = regexp.MustCompile(
		`(?i)["']?\$(?:where|ne|gt|gte|lt|lte|regex|expr|function|or|and|nor|nin|exists)["']?\s*[:=]` +
			`|\[\$(?:ne|gt|gte|lt|lte|regex|where|or|and|in|nin)\]=` +
			`|\bdb\.[a-z_][a-z0-9_]{1,28}\.(?:insert|find|update|remove|drop|eval)\s*\(|;\s*var\s+[a-z_][a-z0-9_]{0,16}\s*=\s*new\s+date\s*\(` +
			`|<!\s*(?:doctype|entity)\b|<!--\s*#(?:exec|include|echo|config|printenv|set|if)\b|xi:include|xsi:schemaLocation` +
			`|\(\s*[&|!]\s*\([a-z0-9_.-]{1,32}\s*[*~<>]?=|\*\s*\)\s*\(\s*[|&]\s*\(|[a-z0-9_.-]{2,32}:\d{1,3}\.\d{1,3}\.\d{1,4}\.\d{1,4}:?=` +
			`|(?:\r\n|\r|\n)\s*(?:set-cookie|location|content-length|rcpt\s+to|mail\s+from|vrfy|expn|ehlo|helo|quit\b|[a-z]\d{1,5}\s+(?:capability|fetch|login))` +
			`|\{\{\s*(?:config|self|request|lipsum|\d+\s*[*+\-/]\s*\d+)|(?:\$|#)\{\s*\d{1,6}\s*[*+\-/]\s*\d{1,6}\s*\}` +
			`|<#(?:assign|list|import)\b|freemarker\.template\.utility\.execute|<%=\s*[^%]{1,60}%>|__class__\s*\.\s*__(?:mro|subclasses)__|encoding\s*=\s*['"]utf-7['"]|\+ADw`,
	)

	scannerUARe     = regexp.MustCompile(`(?i)sqlmap|nikto|acunetix|nessus|masscan|hydra|dirbuster|nuclei|wfuzz|gobuster|openvas|ffuf|fuzz faster|burpcollaborator|interact\.sh|oastify|\.nasl`)
	sensitivePathRe = regexp.MustCompile(`(?i)^/(?:api/(?:v\d+/)?)?(?:login|signin|auth|admin|token|register|password)`)
	nestedQuantRe = regexp.MustCompile(`\([^)]*[+*][^)]*\)[+*?]`)
)

// IsReDoSSafe enforces linear-time regex discipline (Go RE2 is already linear-time, and rejecting
// nested quantifiers/backreferences ensures cross-SDK portability with JS/Python/Java engines).
func IsReDoSSafe(pattern string) bool {
	if pattern == "" || len(pattern) > 512 {
		return false
	}
	if nestedQuantRe.MatchString(pattern) {
		return false
	}
	if strings.Contains(pattern, `(?<=`) || strings.Contains(pattern, `(?<!`) || strings.Contains(pattern, `\1`) {
		return false
	}
	_, err := regexp.Compile("(?i)" + pattern)
	return err == nil
}

// matchHighConfidenceCategory returns the deterministic local signature category if matched.
func matchHighConfidenceCategory(text string) (string, bool) {
	if text == "" {
		return "", false
	}
	hasTrigger := strings.ContainsAny(text, `'"<>;|`+"`"+`${}()\%\r\n:+`) ||
		strings.Contains(text, "..") ||
		strings.Contains(text, "/*") ||
		strings.Contains(text, "__") ||
		strings.Contains(text, ".env") ||
		strings.Contains(text, ".git") ||
		strings.Contains(text, "169.254") ||
		strings.Contains(text, "etc/") ||
		strings.Contains(text, "win.ini") ||
		strings.Contains(text, "boot.ini") ||
		strings.Contains(text, "ntuser.dat") ||
		strings.Contains(text, "metadata.google") ||
		strings.Contains(text, "scripttimeout") ||
		strings.Contains(text, "ScriptTimeout") ||
		strings.Contains(text, "schemaLocation") ||
		strings.Contains(text, "classloader") ||
		strings.Contains(text, "ClassLoader") ||
		strings.Contains(text, "on") && strings.ContainsRune(text, '=')
	if !hasTrigger {
		return "", false
	}
	switch {
	case reSQLi.MatchString(text):
		return "local-fallback-sqli", true
	case reXSS.MatchString(text):
		return "local-fallback-xss", true
	case reLFI.MatchString(text):
		return "local-fallback-lfi", true
	case reCmdAndRCE.MatchString(text):
		return "local-fallback-rce", true
	case reSSRFAndProto.MatchString(text):
		return "local-fallback-ssrf-proto", true
	case reInjectionMisc.MatchString(text):
		return "local-fallback-owasp", true
	default:
		return "", false
	}
}

// matchAnySuspicious runs compact DFA-safe RE2 matchers with an O(n) zero-alloc ASCII pre-screen.
func matchAnySuspicious(text string) bool {
	_, ok := matchHighConfidenceCategory(text)
	return ok
}

// ExtractInspectableHeaders collects non-standard headers (Cookies, Referer, custom X-*) up to 2 KB.
func ExtractInspectableHeaders(h http.Header) string {
	if len(h) == 0 {
		return ""
	}
	var b strings.Builder
	for k, vals := range h {
		lk := strings.ToLower(k)
		if _, skip := skipInspectHeaders[lk]; skip || strings.HasPrefix(lk, "x-aegis-") {
			continue
		}
		joined := strings.Join(vals, " ")
		if joined == "" {
			continue
		}
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(lk)
		b.WriteByte(':')
		b.WriteString(joined)
		if b.Len() >= 2048 {
			break
		}
	}
	out := b.String()
	if len(out) > 2048 {
		return out[:2048]
	}
	return out
}

// CanonicalizeLight runs fast-path O(n) anti-evasion decoding matching the Engine canonicalizer.
func CanonicalizeLight(text string) (string, string) {
	if text == "" {
		return "", ""
	}
	if !strings.ContainsAny(text, "%+&\\/*$\x00;") {
		return text, text
	}
	cur := text
	if strings.ContainsRune(cur, '%') {
		rep := strings.NewReplacer(
			"%c0%ae", ".", "%C0%AE", ".", "%e0%80%ae", ".", "%E0%80%AE", ".",
			"%c0%af", "/", "%C0%AF", "/", "%e0%80%af", "/", "%E0%80%AF", "/",
			"%c1%9c", "\\", "%C1%9C", "\\", "%c0%5c", "\\", "%C0%5C", "\\",
			"%e5%98%8d", "\r", "%c4%8d", "\r", "%e5%98%8a", "\n", "%c4%8a", "\n",
		)
		cur = rep.Replace(cur)
		if strings.Contains(strings.ToLower(cur), "%u") {
			cur = iisUnicodeRe.ReplaceAllStringFunc(cur, func(m string) string {
				if v, err := strconv.ParseInt(m[2:], 16, 32); err == nil && v > 0 {
					return string(rune(v))
				}
				return m
			})
		}
	}
	for i := 0; i < 3; i++ {
		if !strings.ContainsAny(cur, "%+") {
			break
		}
		dec, err := url.QueryUnescape(cur)
		if err != nil {
			// Safe fallback when stray `%` appears alongside valid `%XX` escapes
			dec = pctHexRe.ReplaceAllStringFunc(strings.ReplaceAll(cur, "+", " "), func(m string) string {
				if v, pErr := strconv.ParseUint(m[1:], 16, 8); pErr == nil {
					return string(byte(v))
				}
				return m
			})
		}
		if dec == cur {
			break
		}
		cur = dec
	}
	if strings.ContainsRune(cur, '&') {
		cur = html.UnescapeString(cur)
		if strings.Contains(cur, "&#") {
			cur = hexEntityRe.ReplaceAllStringFunc(cur, func(m string) string {
				sub := hexEntityRe.FindStringSubmatch(m)
				if len(sub) == 2 {
					if v, err := strconv.ParseInt(sub[1], 16, 32); err == nil && v > 0 && v <= 0x10FFFF {
						return string(rune(v))
					}
				}
				return ""
			})
			cur = decEntityRe.ReplaceAllStringFunc(cur, func(m string) string {
				sub := decEntityRe.FindStringSubmatch(m)
				if len(sub) == 2 {
					if v, err := strconv.ParseInt(sub[1], 10, 32); err == nil && v > 0 && v <= 0x10FFFF {
						return string(rune(v))
					}
				}
				return ""
			})
		}
	}
	if strings.ContainsRune(cur, '\\') {
		cur = unicodeEscRe.ReplaceAllStringFunc(cur, func(m string) string {
			if v, err := strconv.ParseInt(m[2:], 16, 32); err == nil && v > 0 {
				return string(rune(v))
			}
			return m
		})
		cur = hexEscRe.ReplaceAllStringFunc(cur, func(m string) string {
			if v, err := strconv.ParseInt(m[2:], 16, 32); err == nil && v > 0 {
				return string(rune(v))
			}
			return m
		})
	}
	if strings.ContainsRune(cur, '\x00') {
		cur = strings.ReplaceAll(cur, "\x00", "")
	}
	if strings.Contains(cur, "${") {
		cur = log4jWrapRe.ReplaceAllString(cur, "$1")
	}
	spaced, collapsed := cur, cur
	if strings.Contains(cur, "/*") && strings.Contains(cur, "*/") {
		unwrapped := mysqlCommentRe.ReplaceAllString(cur, " $1 ")
		spaced = inlineCmtRe.ReplaceAllString(unwrapped, " ")
		collapsed = inlineCmtRe.ReplaceAllString(unwrapped, "")
	}
	if strings.Contains(spaced, "..;") {
		spaced = tomcatDotRe.ReplaceAllString(spaced, "../")
		collapsed = tomcatDotRe.ReplaceAllString(collapsed, "../")
	}
	if strings.Contains(spaced, "/./") {
		spaced = strings.ReplaceAll(spaced, "/./", "/")
		collapsed = strings.ReplaceAll(collapsed, "/./", "/")
	}
	return strings.TrimSpace(spaceRunRe.ReplaceAllString(spaced, " ")),
		strings.TrimSpace(spaceRunRe.ReplaceAllString(collapsed, " "))
}

func hasSuspiciousBase64(text string) bool {
	if len(text) < 16 {
		return false
	}
	// Quick skip: Base64 tokens with encoded attack payloads have mixed-case letters or `+`/`=`
	hasUpper, hasLower := false, false
	limit := len(text)
	if limit > 147456 {
		limit = 147456
	}
	for i := 0; i < limit; i++ {
		c := text[i]
		if c >= 'A' && c <= 'Z' {
			hasUpper = true
		} else if c >= 'a' && c <= 'z' {
			hasLower = true
		}
		if hasUpper && hasLower {
			break
		}
	}
	if !(hasUpper && hasLower) {
		return false
	}

	scan := text[:limit]
	if strings.ContainsRune(scan, '%') {
		if d, err := url.PathUnescape(scan); err == nil {
			scan = d
		}
	}
	matches := b64TokenRe.FindAllString(scan, 8)
	for _, tok := range matches {
		if len(tok) < 16 {
			continue
		}
		if tok[0] == tok[1] && tok[1] == tok[2] && tok[2] == tok[3] && tok[0] == tok[len(tok)-1] {
			continue
		}
		u, l, sym := false, false, false
		for i := 0; i < len(tok); i++ {
			c := tok[i]
			if c >= 'A' && c <= 'Z' {
				u = true
			} else if c >= 'a' && c <= 'z' {
				l = true
			} else if c == '+' || c == '/' || c == '=' {
				sym = true
			}
		}
		if !(u && l) && !sym {
			continue
		}
		padded := strings.NewReplacer("-", "+", "_", "/").Replace(tok)
		if rem := len(padded) % 4; rem == 1 {
			continue
		} else if rem > 0 {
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
		if matchAnySuspicious(decoded) {
			return true
		}
		c1, c2 := CanonicalizeLight(decoded)
		if (c1 != decoded && matchAnySuspicious(c1)) || (c2 != c1 && matchAnySuspicious(c2)) {
			return true
		}
	}
	return false
}

// RuleCache stores active dynamic rules, trapped attackers, and blocked clients per service.
type RuleCache struct {
	mu          sync.RWMutex
	honeypotURL string
	rules       map[string]*Rule
	trapped     map[string]ClientEntry
	blocked     map[string]ClientEntry
	hits        atomic.Int64
}

func NewRuleCache(honeypotURL string) *RuleCache {
	return &RuleCache{
		honeypotURL: strings.TrimRight(honeypotURL, "/"),
		rules:       make(map[string]*Rule),
		trapped:     make(map[string]ClientEntry),
		blocked:     make(map[string]ClientEntry),
	}
}

func (rc *RuleCache) HoneypotURL() string {
	rc.mu.RLock()
	defer rc.mu.RUnlock()
	return rc.honeypotURL
}

func (rc *RuleCache) SyncPolicy(p PolicyPayload) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if p.HoneypotURL != "" {
		rc.honeypotURL = strings.TrimRight(p.HoneypotURL, "/")
	}
	rc.rules = make(map[string]*Rule, len(p.Rules))
	for _, r := range p.Rules {
		rc.upsertLocked(r)
	}
	rc.trapped = make(map[string]ClientEntry, len(p.TrappedClients))
	now := time.Now()
	for _, tc := range p.TrappedClients {
		if !tc.Active || tc.ClientIP == "" {
			continue
		}
		ttl := tc.TTLSec
		if ttl <= 0 {
			ttl = 900
		}
		hp := tc.HoneypotURL
		if hp == "" {
			hp = rc.honeypotURL
		}
		rc.trapped[tc.ClientIP] = ClientEntry{
			Reason:      tc.Reason,
			HoneypotURL: hp,
			ExpiresAt:   now.Add(time.Duration(ttl) * time.Second),
		}
	}
}

func (rc *RuleCache) upsertLocked(r Rule) {
	if r.ID == "" || r.Pattern == "" || !r.Active {
		return
	}
	if r.Status != "" && r.Status != "active" {
		return
	}
	if !IsReDoSSafe(r.Pattern) {
		return
	}
	compiled, err := regexp.Compile("(?i)" + r.Pattern)
	if err != nil {
		return
	}
	cp := r
	cp.compiled = compiled
	cp.hintLower = strings.ToLower(r.LiteralHint)
	rc.rules[r.ID] = &cp
}

func (rc *RuleCache) UpsertRule(r Rule) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if !r.Active || (r.Status != "" && r.Status != "active") {
		delete(rc.rules, r.ID)
		return
	}
	rc.upsertLocked(r)
}

func (rc *RuleCache) RemoveRule(id string) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	delete(rc.rules, id)
}

func (rc *RuleCache) TrapClient(ip, reason string, ttl time.Duration, hpURL string) {
	if ip == "" {
		return
	}
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if hpURL == "" {
		hpURL = rc.honeypotURL
	}
	rc.trapped[ip] = ClientEntry{Reason: reason, HoneypotURL: hpURL, ExpiresAt: time.Now().Add(ttl)}
}

func (rc *RuleCache) UntrapClient(ip string) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	delete(rc.trapped, ip)
	delete(rc.blocked, ip)
}

func (rc *RuleCache) BlockClient(ip, reason string, ttl time.Duration) {
	if ip == "" {
		return
	}
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	rc.blocked[ip] = ClientEntry{Reason: reason, ExpiresAt: time.Now().Add(ttl)}
}

func (rc *RuleCache) IsClientTrapped(ip, sid string) (ClientEntry, bool) {
	rc.mu.RLock()
	if len(rc.trapped) == 0 {
		rc.mu.RUnlock()
		return ClientEntry{}, false
	}
	now := time.Now()
	for _, k := range []string{ip, sid} {
		if k == "" {
			continue
		}
		if e, ok := rc.trapped[k]; ok && e.ExpiresAt.After(now) {
			rc.mu.RUnlock()
			return e, true
		}
	}
	rc.mu.RUnlock()
	return ClientEntry{}, false
}

func (rc *RuleCache) IsClientBlocked(ip, sid string) (ClientEntry, bool) {
	rc.mu.RLock()
	if len(rc.blocked) == 0 {
		rc.mu.RUnlock()
		return ClientEntry{}, false
	}
	now := time.Now()
	for _, k := range []string{ip, sid} {
		if k == "" {
			continue
		}
		if e, ok := rc.blocked[k]; ok && e.ExpiresAt.After(now) {
			rc.mu.RUnlock()
			return e, true
		}
	}
	rc.mu.RUnlock()
	return ClientEntry{}, false
}

func (rc *RuleCache) MatchRules(blob string) (*Rule, bool) {
	rc.mu.RLock()
	if len(rc.rules) == 0 {
		rc.mu.RUnlock()
		return nil, false
	}
	snapshot := make([]*Rule, 0, len(rc.rules))
	for _, r := range rc.rules {
		snapshot = append(snapshot, r)
	}
	rc.mu.RUnlock()

	c1, c2 := CanonicalizeLight(blob)
	cands := []string{c1}
	if c2 != c1 {
		cands = append(cands, c2)
	}
	if blob != c1 {
		cands = append(cands, blob)
	}
	lows := make([]string, len(cands))
	for i, c := range cands {
		lows[i] = strings.ToLower(c)
	}

	for _, r := range snapshot {
		for i, cand := range cands {
			if r.hintLower != "" && !strings.Contains(lows[i], r.hintLower) {
				continue
			}
			if r.compiled.MatchString(cand) {
				rc.hits.Add(1)
				return r, true
			}
		}
	}
	return nil, false
}

// NeedsDeepInspect returns true when a request requires synchronous Engine deep inspection.
// Clean regular REST requests return false in < 1 microsecond with near-zero allocations!
func (rc *RuleCache) NeedsDeepInspect(path, query, bodyText, clientIP, userAgent, headersPreview, contentType string) bool {
	if _, ok := rc.IsClientTrapped(clientIP, ""); ok {
		return true
	}
	if userAgent != "" && scannerUARe.MatchString(userAgent) {
		return true
	}
	if sensitivePathRe.MatchString(path) {
		return true
	}
	if contentType != "" {
		ctLow := strings.ToLower(contentType)
		if strings.HasPrefix(ctLow, "application/grpc") || strings.HasPrefix(ctLow, "application/graphql") {
			return true
		}
	}
	if strings.Contains(path, "graphql") || strings.Contains(path, "GraphQL") {
		return true
	}
	if strings.Contains(path, "..") || strings.ContainsRune(path, '%') || strings.ContainsRune(path, '\\') {
		pCanon, _ := CanonicalizeLight(path)
		pFold := strings.ReplaceAll(pCanon, "\\", "/")
		if strings.Contains(pFold, "/../") || strings.HasSuffix(pFold, "/..") || strings.HasPrefix(pFold, "../") {
			return true
		}
	}

	combined := path
	if query != "" {
		combined += "?" + query
	}
	if bodyText != "" {
		combined += " " + bodyText
	}
	if headersPreview != "" {
		combined += " " + headersPreview
	}
	if matchAnySuspicious(combined) {
		return true
	}
	if strings.ContainsAny(combined, "%+&\\/*$\x00;") {
		c1, c2 := CanonicalizeLight(combined)
		if c1 != combined && matchAnySuspicious(c1) {
			return true
		}
		if c2 != c1 && matchAnySuspicious(c2) {
			return true
		}
	}
	if hasSuspiciousBase64(combined) {
		return true
	}
	return false
}

// HasHighConfidenceLocalSignature returns (ruleID, true) ONLY when a deterministic attack signature
// matched locally (never on ambiguous path heuristics like /login or /graphql), enabling safe local
// fallback blocking when Engine /api/v1/inspect times out even in failMode="open".
func (rc *RuleCache) HasHighConfidenceLocalSignature(path, query, bodyText, userAgent, headersPreview string) (string, bool) {
	if userAgent != "" && scannerUARe.MatchString(userAgent) {
		return "local-fallback-scanner-ua", true
	}
	if strings.Contains(path, "..") || strings.ContainsRune(path, '%') || strings.ContainsRune(path, '\\') {
		pCanon, _ := CanonicalizeLight(path)
		pFold := strings.ReplaceAll(pCanon, "\\", "/")
		if strings.Contains(pFold, "/../") || strings.HasSuffix(pFold, "/..") || strings.HasPrefix(pFold, "../") {
			return "local-fallback-path-traversal", true
		}
	}
	combined := path
	if query != "" {
		combined += "?" + query
	}
	if bodyText != "" {
		combined += " " + bodyText
	}
	if headersPreview != "" {
		combined += " " + headersPreview
	}
	if sig, ok := matchHighConfidenceCategory(combined); ok {
		return sig, true
	}
	if strings.ContainsAny(combined, "%+&\\/*$\x00;") {
		c1, c2 := CanonicalizeLight(combined)
		if c1 != combined {
			if sig, ok := matchHighConfidenceCategory(c1); ok {
				return sig, true
			}
		}
		if c2 != c1 {
			if sig, ok := matchHighConfidenceCategory(c2); ok {
				return sig, true
			}
		}
	}
	if hasSuspiciousBase64(combined) {
		return "local-fallback-base64-payload", true
	}
	return "", false
}

func (rc *RuleCache) Stats() (active, trapped, blocked int, hits int64) {
	rc.mu.RLock()
	defer rc.mu.RUnlock()
	return len(rc.rules), len(rc.trapped), len(rc.blocked), rc.hits.Load()
}
