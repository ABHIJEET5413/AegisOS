package waf

import (
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"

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
	Enabled          bool
	ParanoiaLevel    int      // 1..4 (default 1 for near-zero FP)
	AnomalyThreshold int      // default 5
	Action           string   // block | honeypot | monitor
	ExtraRulesPath   string   // optional operator custom SecLang .conf file
	ExtraDirectives  string   // optional inline SecLang directives (useful for tests/overrides)
	AllowedMethods   []string // e.g. GET POST PUT PATCH DELETE HEAD OPTIONS
}

// Evaluation captures the structured outcome of an in-process Coraza CRS v4 evaluation.
type Evaluation struct {
	Matched           bool
	Interrupted       bool
	HighConfidence    bool   // true when >=2 independent CRS rules agree or an unambiguous attack family matched
	UniqueRuleCount   int    // number of distinct CRS rules matched
	Action            string // block | honeypot | monitor | allow
	RuleID            string // e.g. "crs-942100"
	Message           string
	Tags              []string
	AnomalyScore      int
	StatusCode        int
}

// Engine wraps a thread-safe coraza.WAF instance backed by embedded OWASP CRS v4 rules.
type Engine struct {
	cfg Config
	waf coraza.WAF
}

// New initializes a zero-disk-dependency Coraza WAF v3 instance with official embedded OWASP CRS v4.
func New(cfg Config) (*Engine, error) {
	if cfg.ParanoiaLevel < 1 {
		cfg.ParanoiaLevel = 1
	}
	if cfg.ParanoiaLevel > 4 {
		cfg.ParanoiaLevel = 4
	}
	if cfg.AnomalyThreshold < 1 {
		cfg.AnomalyThreshold = 5
	}
	act := strings.ToLower(strings.TrimSpace(cfg.Action))
	if act != "block" && act != "honeypot" && act != "monitor" {
		act = "block"
	}
	cfg.Action = act

	methods := cfg.AllowedMethods
	if len(methods) == 0 {
		methods = []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
	}
	allowedMethodsStr := strings.Join(methods, " ")

	ruleEngine := "On"
	if act == "monitor" {
		ruleEngine = "DetectionOnly"
	}

	// Streaming memory safety: hard-cap Coraza body limits to 160 KB in RAM with ProcessPartial so
	// Coraza NEVER writes temp files or buffers unbounded multi-MB uploads!
	// Rule 920350 (numeric IP Host header) is excluded so loopback/Kubernetes pod-IP traffic does
	// not accumulate a +3 false-positive baseline anomaly score on benign requests.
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
`, ruleEngine, cfg.ParanoiaLevel, cfg.ParanoiaLevel, cfg.AnomalyThreshold, allowedMethodsStr)

	wafCfg := coraza.NewWAFConfig().
		WithRootFS(slashFS{base: coreruleset.FS}).
		WithDirectives(baseDirectives)

	if strings.TrimSpace(cfg.ExtraRulesPath) != "" {
		extraBytes, err := os.ReadFile(cfg.ExtraRulesPath)
		if err != nil {
			return nil, fmt.Errorf("failed reading AEGIS_CRS_EXTRA_RULES (%s): %w", cfg.ExtraRulesPath, err)
		}
		wafCfg = wafCfg.WithDirectives(string(extraBytes))
	}
	if strings.TrimSpace(cfg.ExtraDirectives) != "" {
		wafCfg = wafCfg.WithDirectives(cfg.ExtraDirectives)
	}

	w, err := coraza.NewWAF(wafCfg)
	if err != nil {
		return nil, fmt.Errorf("coraza WAF initialization failed: %w", err)
	}
	return &Engine{cfg: cfg, waf: w}, nil
}

// Config returns the active immutable WAF configuration.
func (e *Engine) Config() Config {
	return e.cfg
}

// EvaluateRequest inspects HTTP request metadata, headers, and bounded peeked body bytes in-process.
//
// Streaming safety:
//   - `bodyBytes` MUST already be bounded by DualWindowPeek (<= 128 KB head + 16 KB tail).
//   - When `fullyBuffered` is false (a multi-MB upload whose prefix is being inspected), we force
//     text/plain for Coraza's body processor so a legitimately truncated JSON/XML prefix never
//     false-positives REQBODY_ERROR (rule 200002) while all SQLi/XSS/RCE/LFI rules still execute.
//   - Binary uploads and gRPC binary protobuf streams pass `bodyBytes = nil` so only headers/URI run.
func (e *Engine) EvaluateRequest(
	r *http.Request,
	clientIP string,
	effectiveURI string,
	bodyBytes []byte,
	fullyBuffered bool,
) Evaluation {
	if e == nil || e.waf == nil || !e.cfg.Enabled {
		return Evaluation{Action: "allow"}
	}

	tx := e.waf.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		_ = tx.Close()
	}()

	// 1. Connection metadata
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

	// 2. Request line
	uri := effectiveURI
	if uri == "" {
		uri = r.URL.RequestURI()
	}
	proto := r.Proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	tx.ProcessURI(uri, strings.ToUpper(r.Method), proto)

	// 3. Headers (ensure Host is present; use text/plain for truncated streaming prefixes to avoid REQBODY_ERROR)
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
		tx.AddRequestHeader("User-Agent", "AegisOS-Edge/6.0")
	}

	if it := tx.ProcessRequestHeaders(); it != nil {
		return e.buildEvaluation(tx, it)
	}

	// 4. Bounded request body (skip for binary uploads and binary gRPC protobuf wire frames)
	if len(bodyBytes) > 0 && !isGRPC {
		// Enforce hard 160 KB cap defensively even if caller passes more
		slice := bodyBytes
		if len(slice) > 163840 {
			slice = slice[:163840]
		}
		if it, _, err := tx.WriteRequestBody(slice); err == nil && it != nil {
			return e.buildEvaluation(tx, it)
		}
		if it, err := tx.ProcessRequestBody(); err == nil && it != nil {
			return e.buildEvaluation(tx, it)
		}
	} else {
		if it, err := tx.ProcessRequestBody(); err == nil && it != nil {
			return e.buildEvaluation(tx, it)
		}
	}

	// In DetectionOnly/monitor mode, check if matched rules exceeded anomaly threshold even without interruption
	if e.cfg.Action == "monitor" {
		if ev := e.evaluateMonitorMatches(tx); ev.Matched {
			return ev
		}
	}

	return Evaluation{Action: "allow"}
}

// EvaluateTailChunk evaluates the bounded 16 KB trailing window of a >144 KB streaming upload.
func (e *Engine) EvaluateTailChunk(clientIP, method, effectivePath string, tailBytes []byte) Evaluation {
	if e == nil || e.waf == nil || !e.cfg.Enabled || len(tailBytes) == 0 {
		return Evaluation{Action: "allow"}
	}
	req, err := http.NewRequest(method, "http://localhost"+effectivePath, nil)
	if err != nil {
		return Evaluation{Action: "allow"}
	}
	req.Host = "localhost"
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	req.Header.Set("Content-Length", strconv.Itoa(len(tailBytes)))
	req.Header.Set("User-Agent", "AegisOS-Tail-Inspector/6.0")
	return e.EvaluateRequest(req, clientIP, effectivePath, tailBytes, false)
}

func (e *Engine) buildEvaluation(tx types.Transaction, it *types.Interruption) Evaluation {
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
		Action:          e.cfg.Action,
		RuleID:          "crs-" + strconv.Itoa(ruleID),
		Message:         msg,
		Tags:            tags,
		AnomalyScore:    score,
		StatusCode:      status,
	}
}

func (e *Engine) evaluateMonitorMatches(tx types.Transaction) Evaluation {
	matched := tx.MatchedRules()
	if len(matched) == 0 {
		return Evaluation{Action: "allow"}
	}
	ruleID, msg, tags, score, uniqueCount, highConf := summarizeMatchedRules(matched, 0)
	if ruleID == 0 || score < e.cfg.AnomalyThreshold {
		return Evaluation{Action: "allow"}
	}
	return Evaluation{
		Matched:         true,
		Interrupted:     false,
		HighConfidence:  highConf,
		UniqueRuleCount: uniqueCount,
		Action:          "monitor",
		RuleID:          "crs-" + strconv.Itoa(ruleID),
		Message:         msg,
		Tags:            tags,
		AnomalyScore:    score,
		StatusCode:      http.StatusOK,
	}
}

// isAmbiguousProseRule reports whether a CRS rule ID belongs to a family known for
// single-hit false positives on natural-language prose (SQL/XSS/shell wordlists or
// literal percent-sign encoding syntax). A single hit from these families is escalated
// to AegisOS Engine's context-aware O(n) grammar parser unless corroborated by >=2 distinct CRS rules.
func isAmbiguousProseRule(id int) bool {
	if id >= 920220 && id <= 920249 {
		return true
	}
	family := id / 1000
	return family == 932 || family == 941 || family == 942
}

func summarizeMatchedRules(matched []types.MatchedRule, fallbackID int) (bestID int, bestMsg string, tags []string, score int, uniqueCount int, highConf bool) {
	bestID = fallbackID
	tagSet := make(map[string]struct{})
	uniqueIDs := make(map[int]struct{})
	hasUnambiguous := false
	nonEncodingScore := 0
	for _, mr := range matched {
		r := mr.Rule()
		if r == nil {
			continue
		}
		id := r.ID()
		// Ignore Coraza body-processor selector rules (200000/200001) and CRS setup/correlation rules
		if id == 200000 || id == 200001 || (id >= 900000 && id < 910000) || id >= 980000 {
			continue
		}
		// Skip internal CRS flow-control rules (paranoia level skip markers like 942011, 941011, etc.)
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
			if id < 920220 || id > 920249 {
				nonEncodingScore += pts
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
	// High-confidence consensus: unambiguous attack family OR >=2 independent non-encoding CRS rules agreeing
	highConf = hasUnambiguous || (uniqueCount >= 2 && nonEncodingScore >= 10)
	for t := range tagSet {
		tags = append(tags, t)
	}
	return bestID, bestMsg, tags, score, uniqueCount, highConf
}
