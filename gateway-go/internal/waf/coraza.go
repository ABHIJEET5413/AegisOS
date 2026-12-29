package waf

import (
	"container/list"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
)

// slashFS normalizes Windows backslashes to forward slashes before delegating to embed.FS / io/fs.FS,
// fixing Coraza v3 filepath.Join calls on Windows hosts without changing Linux/macOS behavior.
type slashFS struct {
	base fs.FS
}

func (s slashFS) Open(name string) (fs.File, error) {
	return s.base.Open(strings.ReplaceAll(name, "\\", "/"))
}

func (s slashFS) ReadDir(name string) ([]fs.DirEntry, error) {
	return fs.ReadDir(s.base, strings.ReplaceAll(name, "\\", "/"))
}

func (s slashFS) ReadFile(name string) ([]byte, error) {
	return fs.ReadFile(s.base, strings.ReplaceAll(name, "\\", "/"))
}

func (s slashFS) Stat(name string) (fs.FileInfo, error) {
	return fs.Stat(s.base, strings.ReplaceAll(name, "\\", "/"))
}

// Config controls the embedded in-process Coraza WAF + OWASP CRS v4 engine.
type Config struct {
	Enabled            bool
	ParanoiaLevel      int           // Base PL 1..4 (default 1 for 0% FP on benign traffic)
	AdaptivePL         bool          // Dynamically escalate risky sessions PL1 -> PL2 -> PL3
	MaxAdaptivePL      int           // Upper adaptive paranoia cap (default 3, max 3)
	EscalationTTL      time.Duration // Duration an escalated session stays elevated (default 300s)
	MaxTrackedSessions int           // Bounded LRU capacity for session escalator (default 16384)
	AnomalyThreshold   int           // default 5
	Action             string        // block | honeypot | monitor
	ExtraRulesPath     string        // optional operator custom SecLang .conf file
	ExtraDirectives    string        // optional inline SecLang directives (useful for tests/overrides)
	AllowedMethods     []string      // e.g. GET POST PUT PATCH DELETE HEAD OPTIONS
}

// Evaluation captures the structured outcome of an in-process Coraza CRS v4 evaluation.
type Evaluation struct {
	Matched         bool
	Interrupted     bool
	HighConfidence  bool   // true when >=2 independent CRS rules agree, unambiguous family, or escalated PL>=2
	UniqueRuleCount int    // number of distinct CRS rules matched
	ParanoiaLevel   int    // Paranoia level actually applied for this request (1..4)
	Action          string // block | honeypot | monitor | allow
	RuleID          string // e.g. "crs-942100"
	Message         string
	Tags            []string
	AnomalyScore    int
	StatusCode      int
}

// EscalatedSession is a snapshot view of a currently elevated client/session.
type EscalatedSession struct {
	Service   string  `json:"service"`
	ActorKey  string  `json:"actor_key"`
	Level     int     `json:"paranoia_level"`
	Signals   int     `json:"signals"`
	Reason    string  `json:"reason"`
	ExpiresAt float64 `json:"expires_at"`
}

type sessionEntry struct {
	key         string
	service     string
	actorKey    string
	level       int
	signals     int
	reason      string
	expiresAt   time.Time
	probeErrors []int64 // unix ms for 401/403/404 bursts
}

// SessionEscalator is a strictly memory-bounded TTL LRU tracker promoting risky sessions PL1 -> PL2 -> PL3.
type SessionEscalator struct {
	basePL     int
	maxPL      int
	ttl        time.Duration
	maxEntries int

	mu      sync.Mutex
	lru     *list.List
	entries map[string]*list.Element
}

func NewSessionEscalator(basePL, maxPL int, ttl time.Duration, maxEntries int) *SessionEscalator {
	if basePL < 1 {
		basePL = 1
	}
	if maxPL < basePL {
		maxPL = basePL
	}
	if maxPL > 4 {
		maxPL = 4
	}
	if ttl <= 0 {
		ttl = 300 * time.Second
	}
	if maxEntries <= 0 {
		maxEntries = 16384
	}
	return &SessionEscalator{
		basePL:     basePL,
		maxPL:      maxPL,
		ttl:        ttl,
		maxEntries: maxEntries,
		lru:        list.New(),
		entries:    make(map[string]*list.Element, 256),
	}
}

func escalatorKey(service, actorKey string) string {
	return service + "\x00" + actorKey
}

func (s *SessionEscalator) evictLocked(now time.Time) {
	for s.lru.Len() > 0 {
		back := s.lru.Back()
		if back == nil {
			break
		}
		e := back.Value.(*sessionEntry)
		if s.lru.Len() > s.maxEntries || (!e.expiresAt.IsZero() && now.After(e.expiresAt) && len(e.probeErrors) == 0) {
			s.lru.Remove(back)
			delete(s.entries, e.key)
		} else {
			break
		}
	}
}

// Level returns the active paranoia level for (service, actorKey) at time `now`.
func (s *SessionEscalator) Level(service, actorKey string, now time.Time) int {
	if s == nil || actorKey == "" {
		return 1
	}
	k := escalatorKey(service, actorKey)
	s.mu.Lock()
	defer s.mu.Unlock()
	elem, ok := s.entries[k]
	if !ok {
		return s.basePL
	}
	e := elem.Value.(*sessionEntry)
	if !e.expiresAt.IsZero() && now.After(e.expiresAt) {
		e.level = s.basePL
		e.signals = 0
		e.reason = ""
		e.expiresAt = time.Time{}
		return s.basePL
	}
	if e.level < s.basePL {
		return s.basePL
	}
	return e.level
}

// Escalate records a suspicious risk signal for (service, actorKey) and elevates PL1 -> PL2 -> PL3.
// Returns (currentLevel, didIncrease).
func (s *SessionEscalator) Escalate(service, actorKey, reason string, step int, now time.Time) (int, bool) {
	if s == nil || actorKey == "" || s.maxPL <= s.basePL {
		return s.basePL, false
	}
	if step < 1 {
		step = 1
	}
	k := escalatorKey(service, actorKey)
	s.mu.Lock()
	defer s.mu.Unlock()

	elem, ok := s.entries[k]
	var e *sessionEntry
	if !ok {
		e = &sessionEntry{key: k, service: service, actorKey: actorKey, level: s.basePL}
		elem = s.lru.PushFront(e)
		s.entries[k] = elem
	} else {
		e = elem.Value.(*sessionEntry)
		s.lru.MoveToFront(elem)
		if !e.expiresAt.IsZero() && now.After(e.expiresAt) {
			e.level = s.basePL
			e.signals = 0
		}
	}
	prevLevel := e.level
	e.signals += step
	target := s.basePL + 1
	if e.signals >= 3 && s.basePL+2 <= s.maxPL {
		target = s.basePL + 2
	}
	if target > s.maxPL {
		target = s.maxPL
	}
	if target > e.level {
		e.level = target
	}
	if reason != "" {
		e.reason = reason
	}
	e.expiresAt = now.Add(s.ttl)
	if s.lru.Len() > s.maxEntries {
		s.evictLocked(now)
	}
	return e.level, e.level > prevLevel
}

// ObserveStatus tracks 401/403/404 authorization/path probing bursts and escalates once >=5 errors occur in 60s.
func (s *SessionEscalator) ObserveStatus(service, actorKey string, statusCode int, now time.Time) (int, bool) {
	if s == nil || actorKey == "" || (statusCode != 401 && statusCode != 403 && statusCode != 404) {
		return s.basePL, false
	}
	k := escalatorKey(service, actorKey)
	nowMs := now.UnixMilli()
	cutoff := nowMs - 60_000

	s.mu.Lock()
	elem, ok := s.entries[k]
	var e *sessionEntry
	if !ok {
		e = &sessionEntry{key: k, service: service, actorKey: actorKey, level: s.basePL}
		elem = s.lru.PushFront(e)
		s.entries[k] = elem
	} else {
		e = elem.Value.(*sessionEntry)
		s.lru.MoveToFront(elem)
	}
	idx := 0
	for idx < len(e.probeErrors) && e.probeErrors[idx] < cutoff {
		idx++
	}
	if idx > 0 {
		e.probeErrors = append(e.probeErrors[:0], e.probeErrors[idx:]...)
	}
	if len(e.probeErrors) < 64 {
		e.probeErrors = append(e.probeErrors, nowMs)
	}
	errCount := len(e.probeErrors)
	s.mu.Unlock()

	if errCount >= 5 {
		return s.Escalate(service, actorKey, fmt.Sprintf("401/403/404 probe burst (%d in 60s)", errCount), 1, now)
	}
	return s.Level(service, actorKey, now), false
}

// ActiveSessions returns currently elevated sessions (non-expired, level > basePL).
func (s *SessionEscalator) ActiveSessions(limit int, now time.Time) []EscalatedSession {
	if s == nil {
		return nil
	}
	if limit <= 0 {
		limit = 50
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]EscalatedSession, 0)
	for el := s.lru.Front(); el != nil && len(out) < limit; el = el.Next() {
		e := el.Value.(*sessionEntry)
		if e.level > s.basePL && now.Before(e.expiresAt) {
			out = append(out, EscalatedSession{
				Service:   e.service,
				ActorKey:  e.actorKey,
				Level:     e.level,
				Signals:   e.signals,
				Reason:    e.reason,
				ExpiresAt: float64(e.expiresAt.UnixNano()) / 1e9,
			})
		}
	}
	return out
}

// Engine wraps thread-safe coraza.WAF instances backed by embedded OWASP CRS v4 rules
// with optional adaptive per-session PL1 -> PL2 -> PL3 escalation.
type Engine struct {
	cfg        Config
	waf        coraza.WAF
	plEngines  [5]coraza.WAF
	escalator  *SessionEscalator
}

func buildCorazaWAF(cfg Config, paranoiaLevel int, extraBytes []byte) (coraza.WAF, error) {
	methods := cfg.AllowedMethods
	if len(methods) == 0 {
		methods = []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
	}
	allowedMethodsStr := strings.Join(methods, " ")

	ruleEngine := "On"
	if cfg.Action == "monitor" {
		ruleEngine = "DetectionOnly"
	}

	// Streaming memory safety: hard-cap Coraza body limits to 160 KB in RAM with ProcessPartial so
	// Coraza NEVER writes temp files or buffers unbounded multi-MB uploads!
	baseDirectives := fmt.Sprintf(`
Include @coraza.conf-recommended
Include @crs-setup.conf.example

SecRuleEngine %s
SecRequestBodyAccess On
SecResponseBodyAccess Off
SecAuditEngine Off
SecRequestBodyLimit 163840
SecRequestBodyNoFilesLimit 163840
SecRequestBodyInMemoryLimit 163840
SecRequestBodyLimitAction ProcessPartial
SecArgumentsLimit 1000

SecAction "id:900000,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',ver:'OWASP_CRS/4.7.0',setvar:tx.blocking_paranoia_level=%d,setvar:tx.detection_paranoia_level=%d"
SecAction "id:900110,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',ver:'OWASP_CRS/4.7.0',setvar:tx.inbound_anomaly_score_threshold=%d,setvar:tx.outbound_anomaly_score_threshold=4"
SecAction "id:900200,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',ver:'OWASP_CRS/4.7.0',setvar:'tx.allowed_methods=%s'"
SecAction "id:900220,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',ver:'OWASP_CRS/4.7.0',setvar:'tx.allowed_request_content_type=|application/x-www-form-urlencoded| |multipart/form-data| |multipart/related| |text/xml| |application/xml| |application/soap+xml| |application/json| |application/cloudevents+json| |application/cloudevents-batch+json| |application/graphql| |application/grpc| |application/grpc+proto| |application/grpc-web| |application/grpc-web+proto| |text/plain| |application/octet-stream|'"

Include @owasp_crs/REQUEST-901-INITIALIZATION.conf
Include @owasp_crs/REQUEST-905-COMMON-EXCEPTIONS.conf
Include @owasp_crs/REQUEST-911-METHOD-ENFORCEMENT.conf
Include @owasp_crs/REQUEST-913-SCANNER-DETECTION.conf
Include @owasp_crs/REQUEST-920-PROTOCOL-ENFORCEMENT.conf
Include @owasp_crs/REQUEST-921-PROTOCOL-ATTACK.conf
Include @owasp_crs/REQUEST-922-MULTIPART-ATTACK.conf
Include @owasp_crs/REQUEST-930-APPLICATION-ATTACK-LFI.conf
Include @owasp_crs/REQUEST-931-APPLICATION-ATTACK-RFI.conf
Include @owasp_crs/REQUEST-932-APPLICATION-ATTACK-RCE.conf
Include @owasp_crs/REQUEST-933-APPLICATION-ATTACK-PHP.conf
Include @owasp_crs/REQUEST-934-APPLICATION-ATTACK-GENERIC.conf
Include @owasp_crs/REQUEST-941-APPLICATION-ATTACK-XSS.conf
Include @owasp_crs/REQUEST-942-APPLICATION-ATTACK-SQLI.conf
Include @owasp_crs/REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION.conf
Include @owasp_crs/REQUEST-944-APPLICATION-ATTACK-JAVA.conf
Include @owasp_crs/REQUEST-949-BLOCKING-EVALUATION.conf

SecRuleRemoveById 920350
SecRuleRemoveById 920300
SecRuleRemoveById 920280
SecRule REQUEST_URI "@rx (?i)/graphql(?:/|\?|$)" "id:900901,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetById=942100;ARGS:json.query,ctl:ruleRemoveTargetById=942190;ARGS:json.query"
`, ruleEngine, paranoiaLevel, paranoiaLevel, cfg.AnomalyThreshold, allowedMethodsStr)

	wafCfg := coraza.NewWAFConfig().
		WithRootFS(slashFS{base: coreruleset.FS}).
		WithDirectives(baseDirectives)

	if len(extraBytes) > 0 {
		wafCfg = wafCfg.WithDirectives(string(extraBytes))
	}
	if strings.TrimSpace(cfg.ExtraDirectives) != "" {
		wafCfg = wafCfg.WithDirectives(cfg.ExtraDirectives)
	}
	return coraza.NewWAF(wafCfg)
}

// New initializes zero-disk-dependency Coraza WAF v3 instance(s) with official embedded OWASP CRS v4.
func New(cfg Config) (*Engine, error) {
	if cfg.ParanoiaLevel < 1 {
		cfg.ParanoiaLevel = 1
	}
	if cfg.ParanoiaLevel > 4 {
		cfg.ParanoiaLevel = 4
	}
	if cfg.MaxAdaptivePL < 2 {
		cfg.MaxAdaptivePL = 3
	}
	if cfg.MaxAdaptivePL > 4 {
		cfg.MaxAdaptivePL = 4
	}
	if cfg.EscalationTTL <= 0 {
		cfg.EscalationTTL = 300 * time.Second
	}
	if cfg.AnomalyThreshold < 1 {
		cfg.AnomalyThreshold = 5
	}
	act := strings.ToLower(strings.TrimSpace(cfg.Action))
	if act != "block" && act != "honeypot" && act != "monitor" {
		act = "block"
	}
	cfg.Action = act

	var extraBytes []byte
	if strings.TrimSpace(cfg.ExtraRulesPath) != "" {
		var err error
		extraBytes, err = os.ReadFile(cfg.ExtraRulesPath)
		if err != nil {
			return nil, fmt.Errorf("failed reading AEGIS_CRS_EXTRA_RULES (%s): %w", cfg.ExtraRulesPath, err)
		}
	}

	baseWAF, err := buildCorazaWAF(cfg, cfg.ParanoiaLevel, extraBytes)
	if err != nil {
		return nil, fmt.Errorf("coraza WAF initialization failed (PL%d): %w", cfg.ParanoiaLevel, err)
	}

	eng := &Engine{
		cfg: cfg,
		waf: baseWAF,
	}
	eng.plEngines[cfg.ParanoiaLevel] = baseWAF

	if cfg.AdaptivePL {
		maxPL := cfg.MaxAdaptivePL
		if maxPL < cfg.ParanoiaLevel {
			maxPL = cfg.ParanoiaLevel
		}
		for pl := cfg.ParanoiaLevel + 1; pl <= maxPL; pl++ {
			wPL, wErr := buildCorazaWAF(cfg, pl, extraBytes)
			if wErr != nil {
				return nil, fmt.Errorf("coraza adaptive PL%d initialization failed: %w", pl, wErr)
			}
			eng.plEngines[pl] = wPL
		}
		eng.escalator = NewSessionEscalator(cfg.ParanoiaLevel, maxPL, cfg.EscalationTTL, cfg.MaxTrackedSessions)
	}

	return eng, nil
}

// Config returns the active immutable WAF configuration.
func (e *Engine) Config() Config {
	return e.cfg
}

// ActiveParanoiaLevel returns the effective PL (1..4) currently assigned to (service, actorKey).
func (e *Engine) ActiveParanoiaLevel(service, actorKey string) int {
	if e == nil {
		return 1
	}
	if e.escalator == nil || actorKey == "" {
		return e.cfg.ParanoiaLevel
	}
	pl := e.escalator.Level(service, actorKey, time.Now())
	if pl < 1 || pl > 4 || e.plEngines[pl] == nil {
		return e.cfg.ParanoiaLevel
	}
	return pl
}

// EscalateSession promotes a suspicious client/session (PL1 -> PL2 -> PL3) for EscalationTTL.
func (e *Engine) EscalateSession(service, actorKey, reason string, step int) (int, bool) {
	if e == nil || e.escalator == nil {
		return e.cfg.ParanoiaLevel, false
	}
	return e.escalator.Escalate(service, actorKey, reason, step, time.Now())
}

// ObserveResponseStatus feeds upstream 401/403/404 status codes into the adaptive escalator.
func (e *Engine) ObserveResponseStatus(service, actorKey string, statusCode int) (int, bool) {
	if e == nil || e.escalator == nil {
		return e.cfg.ParanoiaLevel, false
	}
	return e.escalator.ObserveStatus(service, actorKey, statusCode, time.Now())
}

// ActiveEscalations returns a bounded list of currently elevated sessions for observability / War Room UI.
func (e *Engine) ActiveEscalations(limit int) []EscalatedSession {
	if e == nil || e.escalator == nil {
		return nil
	}
	return e.escalator.ActiveSessions(limit, time.Now())
}

// EvaluateRequest evaluates a request at the engine's configured base Paranoia Level.
func (e *Engine) EvaluateRequest(
	r *http.Request,
	clientIP string,
	effectiveURI string,
	bodyBytes []byte,
	fullyBuffered bool,
) Evaluation {
	return e.EvaluateRequestAtPL(r, clientIP, effectiveURI, bodyBytes, fullyBuffered, e.cfg.ParanoiaLevel)
}

// EvaluateRequestForSession evaluates a request using the session's active adaptive Paranoia Level.
func (e *Engine) EvaluateRequestForSession(
	r *http.Request,
	service string,
	actorKey string,
	clientIP string,
	effectiveURI string,
	bodyBytes []byte,
	fullyBuffered bool,
) Evaluation {
	pl := e.ActiveParanoiaLevel(service, actorKey)
	return e.EvaluateRequestAtPL(r, clientIP, effectiveURI, bodyBytes, fullyBuffered, pl)
}

// EvaluateRequestAtPL inspects HTTP request metadata, headers, and bounded peeked body bytes at an explicit PL.
func (e *Engine) EvaluateRequestAtPL(
	r *http.Request,
	clientIP string,
	effectiveURI string,
	bodyBytes []byte,
	fullyBuffered bool,
	paranoiaLevel int,
) Evaluation {
	if e == nil || !e.cfg.Enabled {
		return Evaluation{Action: "allow", ParanoiaLevel: 1}
	}
	if paranoiaLevel < 1 || paranoiaLevel > 4 || e.plEngines[paranoiaLevel] == nil {
		paranoiaLevel = e.cfg.ParanoiaLevel
	}
	activeWAF := e.plEngines[paranoiaLevel]
	if activeWAF == nil {
		activeWAF = e.waf
	}
	if activeWAF == nil {
		return Evaluation{Action: "allow", ParanoiaLevel: paranoiaLevel}
	}

	tx := activeWAF.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		_ = tx.Close()
	}()

	srcIP := clientIP
	if srcIP == "" {
		srcIP = "127.0.0.1"
	}
	dstHost, dstPortStr, err := net.SplitHostPort(r.Host)
	dstPort := 80
	if err == nil {
		if p, pErr := strconv.Atoi(dstPortStr); pErr == nil {
			dstPort = p
		}
	} else {
		dstHost = r.Host
		if dstHost == "" {
			dstHost = "localhost"
		}
	}
	tx.ProcessConnection(srcIP, 0, dstHost, dstPort)

	uri := effectiveURI
	if uri == "" {
		uri = r.URL.RequestURI()
	}
	proto := r.Proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	tx.ProcessURI(uri, strings.ToUpper(r.Method), proto)

	if r.Host != "" {
		tx.AddRequestHeader("Host", r.Host)
	}
	origCT := r.Header.Get("Content-Type")
	isGRPC := strings.HasPrefix(strings.ToLower(origCT), "application/grpc")
	hasCL := false
	hasTE := false
	for k, vals := range r.Header {
		if strings.EqualFold(k, "Host") {
			continue
		}
		if strings.EqualFold(k, "Content-Type") && len(bodyBytes) > 0 && !fullyBuffered {
			tx.AddRequestHeader("Content-Type", "text/plain; charset=utf-8")
			continue
		}
		if strings.EqualFold(k, "Content-Length") {
			hasCL = true
			if len(bodyBytes) > 0 && !fullyBuffered {
				tx.AddRequestHeader("Content-Length", strconv.Itoa(len(bodyBytes)))
				continue
			}
		}
		if strings.EqualFold(k, "Transfer-Encoding") {
			hasTE = true
		}
		for _, v := range vals {
			tx.AddRequestHeader(k, v)
		}
	}
	if len(bodyBytes) > 0 && !hasCL && !hasTE {
		tx.AddRequestHeader("Content-Length", strconv.Itoa(len(bodyBytes)))
	}
	if r.Header.Get("User-Agent") == "" {
		tx.AddRequestHeader("User-Agent", "AegisOS-Edge/7.0")
	}

	if it := tx.ProcessRequestHeaders(); it != nil {
		return e.buildEvaluation(tx, it, paranoiaLevel)
	}

	if len(bodyBytes) > 0 && !isGRPC {
		slice := bodyBytes
		if len(slice) > 163840 {
			slice = slice[:163840]
		}
		if it, _, err := tx.WriteRequestBody(slice); err == nil && it != nil {
			return e.buildEvaluation(tx, it, paranoiaLevel)
		}
		if it, err := tx.ProcessRequestBody(); err == nil && it != nil {
			return e.buildEvaluation(tx, it, paranoiaLevel)
		}
	} else {
		if it, err := tx.ProcessRequestBody(); err == nil && it != nil {
			return e.buildEvaluation(tx, it, paranoiaLevel)
		}
	}

	if e.cfg.Action == "monitor" {
		if ev := e.evaluateMonitorMatches(tx, paranoiaLevel); ev.Matched {
			return ev
		}
	}

	return Evaluation{Action: "allow", ParanoiaLevel: paranoiaLevel}
}

// EvaluateTailChunk evaluates the bounded 16 KB trailing window of a >144 KB streaming upload.
func (e *Engine) EvaluateTailChunk(clientIP, method, effectivePath string, tailBytes []byte) Evaluation {
	if e == nil || e.waf == nil || !e.cfg.Enabled || len(tailBytes) == 0 {
		return Evaluation{Action: "allow", ParanoiaLevel: 1}
	}
	req, err := http.NewRequest(method, "http://localhost"+effectivePath, nil)
	if err != nil {
		return Evaluation{Action: "allow", ParanoiaLevel: 1}
	}
	req.Host = "localhost"
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	req.Header.Set("Content-Length", strconv.Itoa(len(tailBytes)))
	req.Header.Set("User-Agent", "AegisOS-Tail-Inspector/7.0")
	return e.EvaluateRequest(req, clientIP, effectivePath, tailBytes, false)
}

func (e *Engine) buildEvaluation(tx types.Transaction, it *types.Interruption, paranoiaLevel int) Evaluation {
	ruleID, msg, tags, score, uniqueCount, highConf := summarizeMatchedRules(tx.MatchedRules(), it.RuleID)
	status := it.Status
	if status <= 0 {
		status = http.StatusForbidden
	}
	return Evaluation{
		Matched:         true,
		Interrupted:     e.cfg.Action != "monitor",
		HighConfidence:  highConf,
		UniqueRuleCount: uniqueCount,
		ParanoiaLevel:   paranoiaLevel,
		Action:          e.cfg.Action,
		RuleID:          "crs-" + strconv.Itoa(ruleID),
		Message:         msg,
		Tags:            tags,
		AnomalyScore:    score,
		StatusCode:      status,
	}
}

func (e *Engine) evaluateMonitorMatches(tx types.Transaction, paranoiaLevel int) Evaluation {
	matched := tx.MatchedRules()
	if len(matched) == 0 {
		return Evaluation{Action: "allow", ParanoiaLevel: paranoiaLevel}
	}
	ruleID, msg, tags, score, uniqueCount, highConf := summarizeMatchedRules(matched, 0)
	if ruleID == 0 || score < e.cfg.AnomalyThreshold {
		return Evaluation{Action: "allow", ParanoiaLevel: paranoiaLevel}
	}
	return Evaluation{
		Matched:         true,
		Interrupted:     false,
		HighConfidence:  highConf,
		UniqueRuleCount: uniqueCount,
		ParanoiaLevel:   paranoiaLevel,
		Action:          "monitor",
		RuleID:          "crs-" + strconv.Itoa(ruleID),
		Message:         msg,
		Tags:            tags,
		AnomalyScore:    score,
		StatusCode:      http.StatusOK,
	}
}

func isLowSignalCharAnomalyRule(id int) bool {
	// PL2/PL3 character-counting, encoding-range, and broad keyword-proximity rules that fire on benign prose
	// on shared NAT IPs — always defer to Two-Tier Engine grammar adjudication rather than forcing highConf.
	return (id >= 920220 && id <= 920279) ||
		id == 921170 ||
		(id >= 942420 && id <= 942469) ||
		id == 942100 || id == 942101 || id == 942110 || id == 942180 || id == 942200 || id == 942260 ||
		id == 941100 || id == 941101 || id == 941160 || id == 941180 || id == 941310 || id == 941320
}

func isAmbiguousProseRule(id int) bool {
	if isLowSignalCharAnomalyRule(id) {
		return true
	}
	family := id / 1000
	return family == 932 || family == 941 || family == 942
}

func summarizeMatchedRules(matched []types.MatchedRule, fallbackID int) (bestID int, bestMsg string, tags []string, score int, uniqueCount int, highConf bool) {
	bestID = fallbackID
	tagSet := make(map[string]struct{})
	uniqueIDs := make(map[int]struct{})
	concreteIDs := make(map[int]struct{})
	hasUnambiguous := false
	concreteScore := 0
	for _, mr := range matched {
		r := mr.Rule()
		if r == nil {
			continue
		}
		id := r.ID()
		if id == 200000 || id == 200001 || (id >= 900000 && id < 910000) || id >= 980000 {
			continue
		}
		if (id%1000) < 100 && id >= 910000 && id < 950000 {
			continue
		}
		isBlockingEval := (id >= 949000 && id < 950000) || (id >= 959000 && id < 960000)
		if !isBlockingEval {
			if bestID == 0 || (bestID >= 949000 && bestID < 960000) || bestID == fallbackID {
				bestID = id
				if m := mr.Message(); m != "" {
					bestMsg = m
				}
			}
			uniqueIDs[id] = struct{}{}
			if !isAmbiguousProseRule(id) {
				hasUnambiguous = true
			}
			pts := 5
			switch r.Severity() {
			case types.RuleSeverityCritical:
				pts = 5
			case types.RuleSeverityError:
				pts = 4
			case types.RuleSeverityWarning:
				pts = 3
			case types.RuleSeverityNotice:
				pts = 2
			}
			score += pts
			if !isLowSignalCharAnomalyRule(id) {
				concreteIDs[id] = struct{}{}
				concreteScore += pts
			}
		} else if bestMsg == "" {
			bestMsg = mr.Message()
		}
		for _, t := range r.Tags() {
			if strings.HasPrefix(t, "attack-") || strings.HasPrefix(t, "OWASP_CRS") {
				tagSet[t] = struct{}{}
			}
		}
	}
	if bestMsg == "" {
		bestMsg = fmt.Sprintf("OWASP CRS v4 rule %d triggered", bestID)
	}
	if score == 0 && bestID > 0 {
		score = 5
	}
	uniqueCount = len(uniqueIDs)
	highConf = hasUnambiguous || (len(concreteIDs) >= 2 && concreteScore >= 10)
	for t := range tagSet {
		tags = append(tags, t)
	}
	return bestID, bestMsg, tags, score, uniqueCount, highConf
}
