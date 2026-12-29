package ml

import (
	"html"
	"math"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// FeatureNames enumerates the exact 22 pure, signature-free statistical, structural,
// encoding, and behavioral features shared between Python `ml_detector.py` and Go `gateway-go`.
// ZERO attack keywords, ZERO OWASP regexes, ZERO SQLi/XSS tokenizers.
var FeatureNames = [22]string{
	"normalized_path_length",
	"path_depth",
	"query_length",
	"body_length",
	"num_query_params",
	"header_count",
	"content_length_log",
	"special_char_ratio",
	"shannon_entropy",
	"digit_ratio",
	"uppercase_ratio",
	"encoding_layers_decoded",
	"obfuscation_delta",
	"char_transition_entropy",
	"max_token_length_log",
	"per_route_length_zscore",
	"client_rpm",
	"client_error_ratio",
	"char_bigram_entropy",
	"param_val_len_variance",
	"route_method_novelty",
	"client_burst_zscore",
}

var (
	reUUIDSeg = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reHexSeg  = regexp.MustCompile(`(?i)^[0-9a-f]{16,}$`)
	reIntSeg  = regexp.MustCompile(`^\d+$`)

	reMySQLVerComment = regexp.MustCompile(`/\*!\d*\s*([^*]{1,200}?)\s*\*/`)
	reInlineComment   = regexp.MustCompile(`/\*[^*]{0,200}\*/`)
	reUnicodeEsc      = regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)
	reHexEsc          = regexp.MustCompile(`\\x([0-9a-fA-F]{2})`)
	reSpaceRun        = regexp.MustCompile(`[ \t\f\v]+`)
)

var (
	normalByteTable [256]bool
	delimByteTable  [256]bool
	byteClassTable  [256]byte
	log2LUT         [257]float64
	cLog2CLUT       [257]float64
)

func init() {
	const normalChars = `0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz -_/.=&:@,{}"[]`
	for i := 0; i < len(normalChars); i++ {
		normalByteTable[normalChars[i]] = true
	}
	const delimChars = `&,{}[]":;`
	for i := 0; i < 256; i++ {
		if i <= 32 {
			delimByteTable[i] = true
		}
		if i >= '0' && i <= '9' {
			byteClassTable[i] = 1
		} else if (i >= 'A' && i <= 'Z') || (i >= 'a' && i <= 'z') {
			byteClassTable[i] = 0
		} else if i <= 32 {
			byteClassTable[i] = 2
		} else {
			byteClassTable[i] = 3
		}
	}
	for i := 0; i < len(delimChars); i++ {
		delimByteTable[delimChars[i]] = true
	}
	for i := 1; i <= 256; i++ {
		l := math.Log2(float64(i))
		log2LUT[i] = l
		cLog2CLUT[i] = float64(i) * l
	}
}

// RouteStat holds baseline payload-length statistics for a normalized route.
type RouteStat struct {
	Mean  float64 `json:"mean"`
	Std   float64 `json:"std"`
	Count float64 `json:"count"`
}

// RPMStat holds baseline client request-per-minute distribution stats.
type RPMStat struct {
	Mean float64 `json:"mean"`
	Std  float64 `json:"std"`
}

// FeatureInput describes a single HTTP request to convert into the 22 pure ML features.
type FeatureInput struct {
	Method           string
	Path             string
	QueryString      string
	BodyPreview      string
	ClientRPM        float64
	ClientErrorRatio float64
	HeaderCount      int
	ContentLength    int64
}

// NormalizeRoute mirrors Python `monitor.collector.normalize_route` exactly.
func NormalizeRoute(path string) string {
	if path == "" || path == "/" {
		return "/"
	}
	clean := path
	if idx := strings.IndexByte(clean, '?'); idx >= 0 {
		clean = clean[:idx]
	}
	parts := strings.Split(clean, "/")
	var b strings.Builder
	b.Grow(len(clean) + 8)
	wrote := false
	for _, seg := range parts {
		if seg == "" {
			continue
		}
		b.WriteByte('/')
		wrote = true
		switch {
		case reUUIDSeg.MatchString(seg):
			b.WriteString("{uuid}")
		case reIntSeg.MatchString(seg):
			b.WriteString("{id}")
		case reHexSeg.MatchString(seg):
			b.WriteString("{hash}")
		default:
			b.WriteString(seg)
		}
	}
	if !wrote {
		return "/"
	}
	return b.String()
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func needsSlowCanonicalize(text string) bool {
	if !isASCII(text) {
		return true
	}
	for _, m := range []string{"%", "+", "&", "\\", "/*", "${", "\x00", "/./", "..;", "//"} {
		if strings.Contains(text, m) {
			return true
		}
	}
	return false
}

// CanonicalizeForML mirrors Python's `canonicalize()` encoding-layer tracking for pure ML features.
func CanonicalizeForML(raw string) (canonical string, layers int, obfDelta float64) {
	if raw == "" {
		return "", 0, 0.0
	}
	if !needsSlowCanonicalize(raw) {
		return strings.TrimSpace(raw), 0, 0.0
	}
	cur := raw
	for pass := 0; pass < 3; pass++ {
		if !strings.ContainsAny(cur, "%+") {
			break
		}
		dec, err := url.QueryUnescape(cur)
		if err != nil || dec == cur {
			break
		}
		cur = dec
		layers++
	}
	if strings.ContainsRune(cur, '&') {
		dec := html.UnescapeString(cur)
		if dec != cur {
			cur = dec
			layers++
		}
	}
	if strings.ContainsRune(cur, '\\') {
		dec := reUnicodeEsc.ReplaceAllStringFunc(cur, func(m string) string {
			v, err := strconv.ParseInt(m[2:], 16, 32)
			if err != nil || v < 1 || v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF) {
				return ""
			}
			return string(rune(v))
		})
		dec = reHexEsc.ReplaceAllStringFunc(dec, func(m string) string {
			v, err := strconv.ParseInt(m[2:], 16, 32)
			if err != nil || v < 1 {
				return ""
			}
			return string(rune(v))
		})
		if dec != cur {
			cur = dec
			layers++
		}
	}
	if strings.ContainsRune(cur, '\x00') {
		cur = strings.ReplaceAll(cur, "\x00", "")
		layers++
	}
	if strings.Contains(cur, "/*") && strings.Contains(cur, "*/") {
		if strings.Contains(cur, "/*!") {
			dec := reMySQLVerComment.ReplaceAllString(cur, " $1 ")
			if dec != cur {
				cur = dec
				layers++
			}
		}
		dec := reInlineComment.ReplaceAllString(cur, " ")
		if dec != cur {
			cur = dec
			layers++
		}
	}
	cur = strings.TrimSpace(reSpaceRun.ReplaceAllString(cur, " "))
	rawTrimmed := strings.TrimSpace(raw)
	if cur == rawTrimmed {
		return cur, layers, 0.0
	}
	rawRunes := []rune(raw)
	canRunes := []rune(cur)
	rawLen := float64(len(rawRunes))
	if rawLen < 1.0 {
		rawLen = 1.0
	}
	canLen := float64(len(canRunes))
	lenDiff := math.Abs(rawLen - canLen)
	minLen := len(rawRunes)
	if len(canRunes) < minLen {
		minLen = len(canRunes)
	}
	prefixSame := 0
	for prefixSame < minLen && rawRunes[prefixSame] == canRunes[prefixSame] {
		prefixSame++
	}
	divergence := (lenDiff + float64(minLen-prefixSame)*0.25) / rawLen
	cappedLayers := layers
	if cappedLayers > 4 {
		cappedLayers = 4
	}
	rawDelta := divergence + 0.12*float64(cappedLayers)
	if rawDelta < 0.0 {
		rawDelta = 0.0
	} else if rawDelta > 1.0 {
		rawDelta = 1.0
	}
	obfDelta = math.Round(rawDelta*10000.0) / 10000.0
	return cur, layers, obfDelta
}

// sliceFirstNRunes returns the prefix of s containing at most n Unicode code points
// (matching Python's `sample[:256]` semantics before UTF-8 encoding).
func sliceFirstNRunes(s string, maxRunes int) string {
	if len(s) <= maxRunes {
		return s
	}
	count := 0
	for idx := range s {
		if count == maxRunes {
			return s[:idx]
		}
		count++
	}
	return s
}

// ComputeTextStats computes the 7 pure byte/statistical text features matching Python `_compute_text_stats`.
func ComputeTextStats(sample string) (specialRatio, entropy, digitRatio, upperRatio, transEnt, maxTokLog, bigramEnt float64) {
	if sample == "" {
		return 0, 0, 0, 0, 0, 0, 0
	}
	trimmed := sliceFirstNRunes(sample, 256)
	raw := []byte(trimmed)
	n := len(raw)
	if n == 0 {
		return 0, 0, 0, 0, 0, 0, 0
	}
	invN := 1.0 / float64(n)

	var specialCnt, digitCnt, upperCnt, transCnt int
	var bestTok, curTok int
	var unigramCounts [256]int

	prevClass := byteClassTable[raw[0]]
	for i := 0; i < n; i++ {
		b := raw[i]
		unigramCounts[b]++
		if !normalByteTable[b] {
			specialCnt++
		}
		if b >= '0' && b <= '9' {
			digitCnt++
		} else if b >= 'A' && b <= 'Z' {
			upperCnt++
		}
		if i > 0 {
			cls := byteClassTable[b]
			if cls != prevClass {
				transCnt++
			}
			prevClass = cls
		}
		if delimByteTable[b] {
			if curTok > bestTok {
				bestTok = curTok
			}
			curTok = 0
		} else {
			curTok++
		}
	}
	if curTok > bestTok {
		bestTok = curTok
	}

	specialRatio = float64(specialCnt) * invN
	digitRatio = float64(digitCnt) * invN
	upperRatio = float64(upperCnt) * invN
	if n > 1 {
		transEnt = float64(transCnt) / float64(n-1)
	}
	maxTokLog = math.Log1p(float64(bestTok))

	// Unigram Shannon entropy
	var sumUni float64
	for _, c := range unigramCounts {
		if c > 0 {
			if c <= 256 {
				sumUni += cLog2CLUT[c]
			} else {
				fc := float64(c)
				sumUni += fc * math.Log2(fc)
			}
		}
	}
	logN := math.Log2(float64(n))
	if n <= 256 {
		logN = log2LUT[n]
	}
	entropy = logN - sumUni*invN
	if entropy < 0 {
		entropy = 0
	}

	// Bigram Shannon entropy (stack-allocated linear-probe map / small array avoiding GC pressure)
	if n > 1 {
		nBg := n - 1
		bgCounts := make(map[uint16]int, nBg)
		for i := 0; i < nBg; i++ {
			key := uint16(raw[i])<<8 | uint16(raw[i+1])
			bgCounts[key]++
		}
		var sumBg float64
		for _, c := range bgCounts {
			if c <= 256 {
				sumBg += cLog2CLUT[c]
			} else {
				fc := float64(c)
				sumBg += fc * math.Log2(fc)
			}
		}
		logBg := math.Log2(float64(nBg))
		if nBg <= 256 {
			logBg = log2LUT[nBg]
		}
		bigramEnt = logBg - sumBg/float64(nBg)
		if bigramEnt < 0 {
			bigramEnt = 0
		}
	}

	return specialRatio, entropy, digitRatio, upperRatio, transEnt, maxTokLog, bigramEnt
}

// ParamValueLenStd mirrors Python `_param_value_length_std`.
func ParamValueLenStd(qText, bText string) float64 {
	var lengths [32]float64
	cnt := 0
	if qText != "" && strings.ContainsRune(qText, '=') {
		rest := qText
		for cnt < 32 {
			var pair string
			if idx := strings.IndexByte(rest, '&'); idx >= 0 {
				pair = rest[:idx]
				rest = rest[idx+1:]
			} else {
				pair = rest
				rest = ""
			}
			if eq := strings.IndexByte(pair, '='); eq >= 0 {
				lengths[cnt] = float64(utf8.RuneCountInString(pair[eq+1:]))
				cnt++
			}
			if rest == "" {
				break
			}
		}
	} else if bText != "" && len(bText) <= 4096 {
		if bText[0] == '{' {
			rest := bText
			for cnt < 32 {
				var seg string
				if idx := strings.IndexByte(rest, ','); idx >= 0 {
					seg = rest[:idx]
					rest = rest[idx+1:]
				} else {
					seg = rest
					rest = ""
				}
				if col := strings.IndexByte(seg, ':'); col >= 0 {
					lengths[cnt] = float64(utf8.RuneCountInString(seg[col+1:]))
					cnt++
				}
				if rest == "" {
					break
				}
			}
		} else if strings.ContainsRune(bText, '=') && strings.ContainsRune(bText, '&') {
			rest := bText
			for cnt < 32 {
				var pair string
				if idx := strings.IndexByte(rest, '&'); idx >= 0 {
					pair = rest[:idx]
					rest = rest[idx+1:]
				} else {
					pair = rest
					rest = ""
				}
				if eq := strings.IndexByte(pair, '='); eq >= 0 {
					lengths[cnt] = float64(utf8.RuneCountInString(pair[eq+1:]))
					cnt++
				}
				if rest == "" {
					break
				}
			}
		}
	}
	if cnt < 2 {
		return 0.0
	}
	var sum float64
	for i := 0; i < cnt; i++ {
		sum += lengths[i]
	}
	mean := sum / float64(cnt)
	var vsum float64
	for i := 0; i < cnt; i++ {
		d := lengths[i] - mean
		vsum += d * d
	}
	return math.Log1p(math.Sqrt(vsum / float64(cnt)))
}

// ExtractFeatures computes the exact 22 pure features for an incoming HTTP request.
func ExtractFeatures(
	in FeatureInput,
	routeStats map[string]RouteStat,
	knownRouteMethods map[string]float64,
	rpmStats *RPMStat,
) [22]float64 {
	mUpper := strings.ToUpper(in.Method)
	if mUpper == "" {
		mUpper = "GET"
	}
	normPath := NormalizeRoute(in.Path)
	rawQLen := utf8.RuneCountInString(in.QueryString)
	rawBLen := utf8.RuneCountInString(in.BodyPreview)

	qText, qLayers, qDelta := CanonicalizeForML(in.QueryString)
	bText, bLayers, bDelta := CanonicalizeForML(in.BodyPreview)

	encLayers := float64(qLayers)
	if bLayers > qLayers {
		encLayers = float64(bLayers)
	}
	obfDelta := qDelta
	if bDelta > obfDelta {
		obfDelta = bDelta
	}

	var payload string
	if qText != "" && bText != "" {
		payload = strings.TrimSpace(qText + " " + bText)
	} else if qText != "" {
		payload = qText
	} else {
		payload = bText
	}

	normPathLen := float64(utf8.RuneCountInString(normPath))
	pathDepth := 0.0
	if normPath != "/" {
		pathDepth = float64(strings.Count(normPath, "/"))
	}
	queryLen := float64(utf8.RuneCountInString(qText))
	bodyLen := float64(utf8.RuneCountInString(bText))
	numParams := 0.0
	if qText != "" {
		numParams = float64(strings.Count(qText, "&") + 1)
	}
	effContentLen := int64(rawBLen)
	if in.ContentLength > effContentLen {
		effContentLen = in.ContentLength
	}
	if effContentLen < 0 {
		effContentLen = 0
	}

	specialRatio, entropy, digitRatio, upperRatio, transEnt, maxTokLog, bigramEnt := ComputeTextStats(payload)
	paramVar := ParamValueLenStd(qText, bText)

	routeZScore := 0.0
	if routeStats != nil {
		if rs, ok := routeStats[normPath]; ok {
			rStd := rs.Std
			if rStd < 16.0 {
				rStd = 16.0
			}
			obsLen := float64(rawQLen) + float64(effContentLen)
			z := math.Abs(obsLen-rs.Mean) / rStd
			if z > 15.0 {
				z = 15.0
			}
			routeZScore = z
		}
	}

	routeNovelty := 0.0
	if len(knownRouteMethods) > 0 {
		rmKey := mUpper + ":" + normPath
		totalRM := knownRouteMethods["__total__"]
		if totalRM <= 0 {
			totalRM = 1.0
		}
		cnt := knownRouteMethods[rmKey]
		if cnt <= 0 {
			val := -math.Log(0.25 / (totalRM + 1.0))
			if val > 12.0 {
				val = 12.0
			}
			routeNovelty = val
		} else {
			routeNovelty = -math.Log((cnt + 0.5) / (totalRM + 1.0))
		}
	}

	rpmVal := in.ClientRPM
	var burstZ float64
	if rpmStats != nil && (rpmStats.Mean != 0 || rpmStats.Std != 0) {
		rMean := rpmStats.Mean
		if rMean == 0 {
			rMean = 12.0
		}
		rStd := rpmStats.Std
		if rStd < 4.0 {
			rStd = 4.0
		}
		burstZ = (rpmVal - rMean) / rStd
	} else {
		burstZ = (rpmVal - 12.0) / 8.0
	}
	if burstZ < 0 {
		burstZ = 0
	} else if burstZ > 20.0 {
		burstZ = 20.0
	}

	return [22]float64{
		normPathLen,
		pathDepth,
		queryLen,
		bodyLen,
		numParams,
		float64(in.HeaderCount),
		math.Log1p(float64(effContentLen)),
		specialRatio,
		entropy,
		digitRatio,
		upperRatio,
		encLayers,
		obfDelta,
		transEnt,
		maxTokLog,
		routeZScore,
		rpmVal,
		in.ClientErrorRatio,
		bigramEnt,
		paramVar,
		routeNovelty,
		burstZ,
	}
}
