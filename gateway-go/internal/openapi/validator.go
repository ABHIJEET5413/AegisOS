package openapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

var (
	reUUID     = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reEmail    = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)
	reDate     = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	reDateTime = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}`)
	reInt      = regexp.MustCompile(`^-?\d+$`)
	reNum      = regexp.MustCompile(`^-?\d+(?:\.\d+)?$`)

	massAssignmentFields = map[string]struct{}{
		"role": {}, "roles": {}, "is_admin": {}, "isadmin": {}, "admin": {},
		"permissions": {}, "scopes": {}, "privilege": {}, "privileges": {},
		"is_superuser": {}, "superuser": {}, "account_tier": {}, "verified": {},
		"email_verified": {},
	}

	severityScore = map[string]float64{
		"low": 0.45, "medium": 0.72, "high": 0.88, "critical": 0.96,
	}
)

// Violation represents a single Positive-Security OpenAPI 3.x request schema violation.
type Violation struct {
	ViolationType string `json:"violation_type"`
	Field         string `json:"field"`
	Message       string `json:"message"`
	Severity      string `json:"severity"`
	RouteTemplate string `json:"route_template"`
}

// Result summarizes validation for a single request.
type Result struct {
	Checked         bool        `json:"checked"`
	ServiceName     string      `json:"service_name"`
	Mode            string      `json:"mode"` // off | monitor | enforce
	Valid           bool        `json:"valid"`
	MatchedTemplate string      `json:"matched_template"`
	Violations      []Violation `json:"violations,omitempty"`
	RiskScore       float64     `json:"risk_score"`
}

type compiledOperation struct {
	raw        map[string]any
	mergedParm []any
}

type compiledRoute struct {
	template           string
	regex              *regexp.Regexp
	paramNames         []string
	methods            map[string]*compiledOperation
	staticSegmentCount int
}

// Validator holds a pre-compiled Positive-Security OpenAPI 3.x validator for a single service.
type Validator struct {
	mu          sync.RWMutex
	serviceName string
	mode        string // off | monitor | enforce
	spec        map[string]any
	routes      []*compiledRoute
	patternPool sync.Map // string -> *regexp.Regexp
}

func NewValidator(serviceName string) *Validator {
	return &Validator{
		serviceName: serviceName,
		mode:        "off",
	}
}

func (v *Validator) Mode() string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.mode
}

func (v *Validator) HasSpec() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return len(v.routes) > 0 && v.mode != "off"
}

func (v *Validator) RouteCount() int {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return len(v.routes)
}

func (v *Validator) SetMode(mode string) error {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m != "off" && m != "monitor" && m != "enforce" {
		return fmt.Errorf("invalid schema mode %q", mode)
	}
	v.mu.Lock()
	v.mode = m
	v.mu.Unlock()
	return nil
}

// LoadSpecJSON parses and compiles an OpenAPI 3.x JSON spec (with optional mode).
func (v *Validator) LoadSpecJSON(raw []byte, mode string) (int, error) {
	var spec map[string]any
	if err := json.Unmarshal(raw, &spec); err != nil {
		return 0, err
	}
	return v.LoadSpec(spec, mode)
}

// LoadSpec compiles an OpenAPI 3.x spec map into specificity-sorted route matchers.
func (v *Validator) LoadSpec(spec map[string]any, mode string) (int, error) {
	pathsRaw, ok := spec["paths"].(map[string]any)
	if !ok {
		return 0, fmt.Errorf("OpenAPI 3.x specification with 'paths' object required")
	}
	routes := make([]*compiledRoute, 0, len(pathsRaw))
	for tpl, opsAny := range pathsRaw {
		ops, ok := opsAny.(map[string]any)
		if !ok {
			continue
		}
		rx, pnames, staticCnt, err := compilePathTemplate(tpl)
		if err != nil {
			continue
		}
		var pathParams []any
		if pp, ok := ops["parameters"].([]any); ok {
			pathParams = pp
		}
		methods := make(map[string]*compiledOperation)
		for mk, ov := range ops {
			ml := strings.ToLower(mk)
			switch ml {
			case "get", "post", "put", "patch", "delete", "head", "options":
				opMap, ok := ov.(map[string]any)
				if !ok {
					continue
				}
				merged := make([]any, 0, len(pathParams)+4)
				merged = append(merged, pathParams...)
				if opP, ok := opMap["parameters"].([]any); ok {
					merged = append(merged, opP...)
				}
				methods[strings.ToUpper(ml)] = &compiledOperation{
					raw:        opMap,
					mergedParm: merged,
				}
			}
		}
		routes = append(routes, &compiledRoute{
			template:           tpl,
			regex:              rx,
			paramNames:         pnames,
			methods:            methods,
			staticSegmentCount: staticCnt,
		})
	}
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].staticSegmentCount != routes[j].staticSegmentCount {
			return routes[i].staticSegmentCount > routes[j].staticSegmentCount
		}
		if len(routes[i].paramNames) != len(routes[j].paramNames) {
			return len(routes[i].paramNames) < len(routes[j].paramNames)
		}
		return len(routes[i].template) > len(routes[j].template)
	})

	v.mu.Lock()
	v.spec = spec
	v.routes = routes
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "off" || m == "monitor" || m == "enforce" {
		v.mode = m
	} else if v.mode == "" || v.mode == "off" {
		v.mode = "monitor"
	}
	v.mu.Unlock()
	return len(routes), nil
}

func compilePathTemplate(template string) (*regexp.Regexp, []string, int, error) {
	clean := strings.TrimSpace(template)
	if clean == "" {
		clean = "/"
	}
	if len(clean) > 1 {
		clean = strings.TrimRight(clean, "/")
	}
	parts := strings.Split(clean, "/")
	regexParts := make([]string, 0, len(parts))
	var pnames []string
	staticCnt := 0
	for _, seg := range parts {
		if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") && len(seg) > 2 {
			pnames = append(pnames, strings.TrimSpace(seg[1:len(seg)-1]))
			regexParts = append(regexParts, `([^/]+)`)
		} else {
			if seg != "" {
				staticCnt++
			}
			regexParts = append(regexParts, regexp.QuoteMeta(seg))
		}
	}
	rx, err := regexp.Compile("^" + strings.Join(regexParts, "/") + "/?$")
	return rx, pnames, staticCnt, err
}

func resolveRef(spec map[string]any, node any, depth int) map[string]any {
	m, ok := node.(map[string]any)
	if !ok || depth > 6 {
		return nil
	}
	ref, ok := m["$ref"].(string)
	if !ok || !strings.HasPrefix(ref, "#/") {
		return m
	}
	var cur any = spec
	for _, part := range strings.Split(ref[2:], "/") {
		cm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		next, exists := cm[part]
		if !exists {
			return nil
		}
		cur = next
	}
	return resolveRef(spec, cur, depth+1)
}

func asFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

func (v *Validator) compilePattern(pat string) *regexp.Regexp {
	if cached, ok := v.patternPool.Load(pat); ok {
		if rx, ok := cached.(*regexp.Regexp); ok {
			return rx
		}
		return nil
	}
	// Go RE2 guarantees linear-time O(n) execution with zero catastrophic backtracking
	rx, err := regexp.Compile(pat)
	if err != nil {
		v.patternPool.Store(pat, (*regexp.Regexp)(nil))
		return nil
	}
	v.patternPool.Store(pat, rx)
	return rx
}

func (v *Validator) validateScalarString(rawVal string, rawSchema any, spec map[string]any, loc, name, routeTpl string) *Violation {
	s := resolveRef(spec, rawSchema, 0)
	if s == nil {
		return nil
	}
	stype := strings.ToLower(fmt.Sprint(s["type"]))
	if s["type"] == nil {
		stype = ""
	}
	fmtStr := ""
	if s["format"] != nil {
		fmtStr = strings.ToLower(fmt.Sprint(s["format"]))
	}
	enumVals, hasEnum := s["enum"].([]any)

	trunc := rawVal
	if len(trunc) > 40 {
		trunc = trunc[:40]
	}

	switch stype {
	case "integer":
		if !reInt.MatchString(rawVal) {
			return &Violation{"invalid_param", loc + "." + name, fmt.Sprintf("Expected integer, got '%s'", trunc), "medium", routeTpl}
		}
		iv, err := strconv.ParseInt(rawVal, 10, 64)
		if err != nil {
			return &Violation{"invalid_param", loc + "." + name, fmt.Sprintf("Invalid integer '%s'", trunc), "medium", routeTpl}
		}
		if minV, ok := asFloat(s["minimum"]); ok && float64(iv) < minV {
			return &Violation{"invalid_param", loc + "." + name, fmt.Sprintf("Value %d < minimum %v", iv, minV), "low", routeTpl}
		}
		if maxV, ok := asFloat(s["maximum"]); ok && float64(iv) > maxV {
			return &Violation{"invalid_param", loc + "." + name, fmt.Sprintf("Value %d > maximum %v", iv, maxV), "low", routeTpl}
		}
		if hasEnum {
			found := false
			for _, ev := range enumVals {
				if ef, ok := asFloat(ev); ok && int64(ef) == iv {
					found = true
					break
				}
				if fmt.Sprint(ev) == rawVal {
					found = true
					break
				}
			}
			if !found {
				return &Violation{"invalid_param", loc + "." + name, fmt.Sprintf("Value %d not in enum", iv), "medium", routeTpl}
			}
		}
		return nil

	case "number":
		if !reNum.MatchString(rawVal) {
			return &Violation{"invalid_param", loc + "." + name, fmt.Sprintf("Expected number, got '%s'", trunc), "medium", routeTpl}
		}
		fv, err := strconv.ParseFloat(rawVal, 64)
		if err != nil {
			return &Violation{"invalid_param", loc + "." + name, fmt.Sprintf("Invalid number '%s'", trunc), "medium", routeTpl}
		}
		if minV, ok := asFloat(s["minimum"]); ok && fv < minV {
			return &Violation{"invalid_param", loc + "." + name, fmt.Sprintf("Value %v < minimum %v", fv, minV), "low", routeTpl}
		}
		if maxV, ok := asFloat(s["maximum"]); ok && fv > maxV {
			return &Violation{"invalid_param", loc + "." + name, fmt.Sprintf("Value %v > maximum %v", fv, maxV), "low", routeTpl}
		}
		return nil

	case "boolean":
		low := strings.ToLower(rawVal)
		if low != "true" && low != "false" && low != "1" && low != "0" {
			return &Violation{"invalid_param", loc + "." + name, fmt.Sprintf("Expected boolean, got '%s'", trunc), "medium", routeTpl}
		}
		return nil
	}

	if hasEnum {
		found := false
		for _, ev := range enumVals {
			if fmt.Sprint(ev) == rawVal {
				found = true
				break
			}
		}
		if !found {
			return &Violation{"invalid_param", loc + "." + name, fmt.Sprintf("Value '%s' not in allowed enum", trunc), "medium", routeTpl}
		}
	}

	switch fmtStr {
	case "uuid":
		if !reUUID.MatchString(rawVal) {
			return &Violation{"invalid_param", loc + "." + name, fmt.Sprintf("Invalid UUID format: '%s'", trunc), "medium", routeTpl}
		}
	case "email":
		if !reEmail.MatchString(rawVal) {
			return &Violation{"invalid_param", loc + "." + name, fmt.Sprintf("Invalid email format: '%s'", trunc), "medium", routeTpl}
		}
	case "date":
		if !reDate.MatchString(rawVal) {
			return &Violation{"invalid_param", loc + "." + name, fmt.Sprintf("Invalid date format: '%s'", trunc), "low", routeTpl}
		}
	case "date-time":
		if !reDateTime.MatchString(rawVal) {
			return &Violation{"invalid_param", loc + "." + name, fmt.Sprintf("Invalid date-time format: '%s'", trunc), "low", routeTpl}
		}
	}

	if minLen, ok := asFloat(s["minLength"]); ok && len(rawVal) < int(minLen) {
		return &Violation{"invalid_param", loc + "." + name, fmt.Sprintf("Length < minLength %d", int(minLen)), "low", routeTpl}
	}
	if maxLen, ok := asFloat(s["maxLength"]); ok && len(rawVal) > int(maxLen) {
		return &Violation{"invalid_param", loc + "." + name, fmt.Sprintf("Length > maxLength %d", int(maxLen)), "medium", routeTpl}
	}
	if pat, ok := s["pattern"].(string); ok && pat != "" {
		if rx := v.compilePattern(pat); rx != nil && !rx.MatchString(rawVal) {
			return &Violation{"invalid_param", loc + "." + name, "Value fails schema pattern", "medium", routeTpl}
		}
	}
	return nil
}

func (v *Validator) validateJSONNode(val any, rawSchema any, spec map[string]any, pathLabel, routeTpl string, out *[]Violation, depth int) {
	if depth > 8 || len(*out) >= 16 {
		return
	}
	schema := resolveRef(spec, rawSchema, 0)
	if schema == nil {
		return
	}
	stype := ""
	if schema["type"] != nil {
		stype = strings.ToLower(fmt.Sprint(schema["type"]))
	}
	if stype == "" {
		if _, ok := schema["properties"].(map[string]any); ok {
			stype = "object"
		} else if _, ok := schema["items"]; ok {
			stype = "array"
		}
	}

	switch stype {
	case "object":
		obj, ok := val.(map[string]any)
		if !ok {
			*out = append(*out, Violation{"invalid_body_type", pathLabel, "Expected JSON object at " + pathLabel, "medium", routeTpl})
			return
		}
		props, _ := schema["properties"].(map[string]any)
		reqList, _ := schema["required"].([]any)
		addlFalse := false
		if b, ok := schema["additionalProperties"].(bool); ok && !b {
			addlFalse = true
		}
		for _, rk := range reqList {
			reqKey := fmt.Sprint(rk)
			if _, present := obj[reqKey]; !present {
				*out = append(*out, Violation{"missing_required", pathLabel + "." + reqKey, fmt.Sprintf("Missing required property '%s'", reqKey), "medium", routeTpl})
			}
		}
		for k, item := range obj {
			if len(*out) >= 16 {
				return
			}
			if propSchema, declared := props[k]; declared {
				v.validateJSONNode(item, propSchema, spec, pathLabel+"."+k, routeTpl, out, depth+1)
				continue
			}
			lowK := strings.ToLower(k)
			_, isMass := massAssignmentFields[lowK]
			if addlFalse {
				sev, vt := "high", "unexpected_property"
				if isMass {
					sev, vt = "critical", "mass_assignment"
				}
				*out = append(*out, Violation{vt, pathLabel + "." + k, fmt.Sprintf("Unexpected property '%s' forbidden by schema additionalProperties: false", k), sev, routeTpl})
			} else if len(props) > 0 && isMass {
				*out = append(*out, Violation{"mass_assignment", pathLabel + "." + k, fmt.Sprintf("Undeclared privilege-sensitive field '%s' injected into typed schema object", k), "high", routeTpl})
			}
		}

	case "array":
		arr, ok := val.([]any)
		if !ok {
			*out = append(*out, Violation{"invalid_body_type", pathLabel, "Expected JSON array at " + pathLabel, "medium", routeTpl})
			return
		}
		if itemSchema, ok := schema["items"].(map[string]any); ok {
			limit := len(arr)
			if limit > 50 {
				limit = 50
			}
			for i := 0; i < limit; i++ {
				v.validateJSONNode(arr[i], itemSchema, spec, fmt.Sprintf("%s[%d]", pathLabel, i), routeTpl, out, depth+1)
			}
		}

	case "integer":
		f, ok := val.(float64)
		if !ok || f != float64(int64(f)) {
			*out = append(*out, Violation{"invalid_body_type", pathLabel, "Expected integer at " + pathLabel, "medium", routeTpl})
		}

	case "number":
		if _, ok := val.(float64); !ok {
			*out = append(*out, Violation{"invalid_body_type", pathLabel, "Expected number at " + pathLabel, "medium", routeTpl})
		}

	case "boolean":
		if _, ok := val.(bool); !ok {
			*out = append(*out, Violation{"invalid_body_type", pathLabel, "Expected boolean at " + pathLabel, "medium", routeTpl})
		}

	case "string":
		sval, ok := val.(string)
		if !ok {
			*out = append(*out, Violation{"invalid_body_type", pathLabel, "Expected string at " + pathLabel, "medium", routeTpl})
			return
		}
		if hit := v.validateScalarString(sval, schema, spec, "body", pathLabel, routeTpl); hit != nil {
			*out = append(*out, *hit)
		}
	}
}

// Validate validates an HTTP request against the service's compiled OpenAPI 3.x spec in-process.
func (v *Validator) Validate(method, path, queryString, bodyPreview, contentType string, headers http.Header) Result {
	v.mu.RLock()
	routes := v.routes
	spec := v.spec
	mode := v.mode
	svc := v.serviceName
	v.mu.RUnlock()

	if len(routes) == 0 || mode == "off" {
		return Result{Checked: false, ServiceName: svc, Mode: "off", Valid: true}
	}

	cleanPath := path
	if idx := strings.IndexByte(cleanPath, '?'); idx >= 0 {
		cleanPath = cleanPath[:idx]
	}
	if cleanPath == "" {
		cleanPath = "/"
	}
	if len(cleanPath) > 1 {
		cleanPath = strings.TrimRight(cleanPath, "/")
	}
	mUpper := strings.ToUpper(method)
	if mUpper == "" {
		mUpper = "GET"
	}

	var matched *compiledRoute
	var groups []string
	for _, r := range routes {
		if m := r.regex.FindStringSubmatch(cleanPath); m != nil {
			matched = r
			groups = m[1:]
			break
		}
	}

	if matched == nil {
		return Result{
			Checked:     true,
			ServiceName: svc,
			Mode:        mode,
			Valid:       false,
			RiskScore:   0.82,
			Violations: []Violation{{
				ViolationType: "undocumented_endpoint",
				Field:         "path",
				Message:       fmt.Sprintf("Undocumented shadow endpoint: %s %s", mUpper, cleanPath),
				Severity:      "high",
			}},
		}
	}

	op, ok := matched.methods[mUpper]
	if !ok {
		allowed := make([]string, 0, len(matched.methods))
		for k := range matched.methods {
			allowed = append(allowed, k)
		}
		sort.Strings(allowed)
		return Result{
			Checked:         true,
			ServiceName:     svc,
			Mode:            mode,
			Valid:           false,
			MatchedTemplate: matched.template,
			RiskScore:       0.84,
			Violations: []Violation{{
				ViolationType: "disallowed_method",
				Field:         "method",
				Message:       fmt.Sprintf("Method %s not allowed on %s (allowed: %s)", mUpper, matched.template, strings.Join(allowed, ", ")),
				Severity:      "high",
				RouteTemplate: matched.template,
			}},
		}
	}

	var violations []Violation
	pathParams := make(map[string]string, len(matched.paramNames))
	for i, name := range matched.paramNames {
		if i < len(groups) {
			pathParams[name] = groups[i]
		}
	}
	var qsMap url.Values
	if queryString != "" {
		qsMap, _ = url.ParseQuery(queryString)
	}

	for _, rawP := range op.mergedParm {
		param := resolveRef(spec, rawP, 0)
		if param == nil {
			continue
		}
		loc := strings.ToLower(fmt.Sprint(param["in"]))
		pname, _ := param["name"].(string)
		if pname == "" {
			continue
		}
		pSchema := param["schema"]
		isReq := loc == "path"
		if b, ok := param["required"].(bool); ok {
			isReq = b
		}
		switch loc {
		case "path":
			if pval, exists := pathParams[pname]; exists {
				if hit := v.validateScalarString(pval, pSchema, spec, "path", pname, matched.template); hit != nil {
					violations = append(violations, *hit)
				}
			}
		case "query":
			vals := qsMap[pname]
			if len(vals) == 0 {
				if isReq {
					violations = append(violations, Violation{"missing_required", "query." + pname, fmt.Sprintf("Missing required query parameter '%s'", pname), "medium", matched.template})
				}
			} else {
				lim := len(vals)
				if lim > 5 {
					lim = 5
				}
				for i := 0; i < lim; i++ {
					if hit := v.validateScalarString(vals[i], pSchema, spec, "query", pname, matched.template); hit != nil {
						violations = append(violations, *hit)
					}
				}
			}
		case "header":
			if headers != nil {
				hval := headers.Get(pname)
				if hval == "" {
					if isReq {
						violations = append(violations, Violation{"missing_required", "header." + pname, fmt.Sprintf("Missing required header '%s'", pname), "medium", matched.template})
					}
				} else if hit := v.validateScalarString(hval, pSchema, spec, "header", pname, matched.template); hit != nil {
					violations = append(violations, *hit)
				}
			}
		}
	}

	// Validate JSON requestBody when declared
	if reqBody := resolveRef(spec, op.raw["requestBody"], 0); reqBody != nil {
		if content, ok := reqBody["content"].(map[string]any); ok {
			if jsonMedia, ok := content["application/json"].(map[string]any); ok {
				if bodySchema, ok := jsonMedia["schema"].(map[string]any); ok {
					trimmed := strings.TrimSpace(bodyPreview)
					if trimmed == "" {
						if reqFlag, _ := reqBody["required"].(bool); reqFlag {
							violations = append(violations, Violation{"missing_required", "body", "Required JSON request body is empty", "medium", matched.template})
						}
					} else {
						ctLow := strings.ToLower(contentType)
						if ctLow == "" || strings.Contains(ctLow, "json") {
							var parsed any
							if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
								if len(trimmed) < 120000 {
									violations = append(violations, Violation{"invalid_body_type", "body", "Malformed JSON request body", "medium", matched.template})
								}
							} else {
								v.validateJSONNode(parsed, bodySchema, spec, "body", matched.template, &violations, 0)
							}
						}
					}
				}
			}
		}
	}

	if len(violations) == 0 {
		return Result{
			Checked:         true,
			ServiceName:     svc,
			Mode:            mode,
			Valid:           true,
			MatchedTemplate: matched.template,
		}
	}
	risk := 0.7
	for _, viol := range violations {
		if sc, ok := severityScore[viol.Severity]; ok && sc > risk {
			risk = sc
		}
	}
	return Result{
		Checked:         true,
		ServiceName:     svc,
		Mode:            mode,
		Valid:           false,
		MatchedTemplate: matched.template,
		Violations:      violations,
		RiskScore:       risk,
	}
}
