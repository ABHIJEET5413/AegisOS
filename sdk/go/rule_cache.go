package aegis

import (
	"html"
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
	suspiciousLexicalRe = regexp.MustCompile(`(?i)(?:'\s*(?:or|and)\s+(?:'?\d|true\b|'[^']{1,12}'\s*=)|union\s+(?:all\s+|distinct\s+)?select|;\s*(?:drop|truncate|alter|delete\s+from|insert\s+into)|<\s*(?:script|iframe|object|embed|svg|img|math)\b|on(?:error|load|mouseover|focus|click|toggle|begin)\s*=|(?:javascript|vbscript)\s*:|data\s*:\s*text/html|(?:\.\./|\.\.\\){2}|/etc/(?:passwd|shadow)|169\.254\.169\.254|metadata\.google\.internal|::ffff:(?:169\.254|127\.0)|(?:https?|gopher|file)://(?:\[::1\]|2852039166|2130706433|0xa9fea9fe|0x7f000001|127\.0\.0\.1|localhost)|\$\{\s*jndi:|sqlite_master|information_schema|pg_catalog|(?:sleep|pg_sleep|benchmark|extractvalue|updatexml|load_file)\s*\(|waitfor\s+delay|into\s+(?:outfile|dumpfile)|["']\$(?:where|ne|gt|gte|lt|lte|regex|expr)["']\s*:|\[\$(?:ne|gt|regex)\]=|\$\(\s*(?:whoami|id|cat|sh|bash|curl|wget)|(?:;|\|\||&&|\|)\s*(?:cat|id|whoami|uname|curl|wget|bash|sh)\b|\$\{ifs\}|<!\s*(?:doctype|entity)\b|xi:include|__proto__|constructor\s*(?:\.\s*prototype|\[\s*["']prototype["']\s*\])|["']constructor["']\s*:\s*\{\s*["']prototype["']\s*:|(?:\r\n|\r|\n)\s*(?:set-cookie|location|content-length)\s*:|\{\{\s*(?:config|self|request|lipsum|\d+\s*\*\s*\d+)|__class__\s*\.\s*__(?:mro|subclasses)__|class\.module\.classloader|!!python/object|rO0ABXNy|php://(?:filter|input)|(?:^|/)(?:\.env|\.git/config|wp-config\.php|actuator/env))`)
	sensitivePathRe     = regexp.MustCompile(`(?i)^/(?:api/(?:v\d+/)?)?(?:login|signin|auth|admin|token|register|password)`)
	unicodeEscRe        = regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)
	hexEscRe            = regexp.MustCompile(`\\x([0-9a-fA-F]{2})`)
	mysqlVerRe          = regexp.MustCompile(`/\*!\d*\s*([^*]{1,200}?)\s*\*/`)
	inlineCommentRe     = regexp.MustCompile(`/\*[^*]{0,200}\*/`)
	log4jWrapRe         = regexp.MustCompile(`(?i)\$\{(?:lower|upper):([a-zA-Z0-9:/.-]{1,8})\}`)
	spaceRunRe          = regexp.MustCompile(`[ \t\f\v]+`)
)

// CanonicalizeLight mirrors the Engine's multi-pass anti-evasion normalizer in linear time:
// iterative URL decoding (up to 3 passes), HTML entities, \uXXXX / \xXX escapes, null-byte stripping,
// Log4j case wrappers, and SQL versioned/inline comment unwrapping.
func CanonicalizeLight(input string) (string, string) {
	if input == "" {
		return "", ""
	}
	cur := input
	for i := 0; i < 3; i++ {
		if !strings.ContainsAny(cur, "%+") {
			break
		}
		decoded, err := url.QueryUnescape(cur)
		if err != nil {
			// Best-effort decode for strings with stray '%'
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

	return strings.TrimSpace(spaceRunRe.ReplaceAllString(spaced, " ")),
		strings.TrimSpace(spaceRunRe.ReplaceAllString(collapsed, " "))
}

func computeSpecialCharRatio(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	special := 0
	for i := 0; i < len(s); i++ {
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
	return float64(special) / float64(len(s))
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

func (rc *RuleCache) NeedsDeepInspect(path, queryString, bodyText, clientIP string) bool {
	if rc.isElevated(clientIP) {
		return true
	}
	if sensitivePathRe.MatchString(path) {
		return true
	}
	if queryString == "" && bodyText == "" {
		if suspiciousLexicalRe.MatchString(path) || strings.Contains(path, "%") {
			canon, _ := CanonicalizeLight(path)
			if suspiciousLexicalRe.MatchString(canon) {
				return true
			}
		}
		return false
	}
	combined := strings.TrimSpace(path + " " + queryString + " " + bodyText)
	canonical, collapsed := CanonicalizeLight(combined)
	if suspiciousLexicalRe.MatchString(canonical) ||
		(collapsed != canonical && suspiciousLexicalRe.MatchString(collapsed)) ||
		suspiciousLexicalRe.MatchString(combined) {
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
