package ja4

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
)

type ctxKey struct{}

// ConnInfo carries connection-level JA4 TLS fingerprint data captured prior to crypto/tls handshake.
type ConnInfo struct {
	JA4        string
	TLSVersion string
	SNI        string
	ALPN       string
	CipherCnt  int
	ExtCnt     int
	HasSNI     bool
}

// WithConnInfo attaches ConnInfo into a context (used via http.Server.ConnContext).
func WithConnInfo(ctx context.Context, info *ConnInfo) context.Context {
	if info == nil {
		return ctx
	}
	return context.WithValue(ctx, ctxKey{}, info)
}

// FromContext retrieves connection-level JA4 TLS info from a request context.
func FromContext(ctx context.Context) *ConnInfo {
	if ctx == nil {
		return nil
	}
	info, _ := ctx.Value(ctxKey{}).(*ConnInfo)
	return info
}

// IsGREASE reports whether a 16-bit TLS code point is an RFC 8701 GREASE value (0x?A?A where both nibbles match).
func IsGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

func tlsVersionCode(v uint16) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	case 0x0002:
		return "s2"
	case 0xfeff:
		return "d1"
	case 0xfefd:
		return "d2"
	case 0xfefc:
		return "d3"
	default:
		return "00"
	}
}

func truncatedSHA256(s string) string {
	if s == "" {
		return "000000000000"
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

// ComputeJA4FromClientHello parses a raw TLS Record Layer ClientHello message (RFC 5246 / RFC 8446)
// and returns the standard FoxIO JA4 TLS fingerprint:
//
//	<proto><tls_ver><sni><cipher_cnt><ext_cnt><alpn>_<cipher_hash>_<ext_hash>
//
// GREASE values are excluded from cipher/extension counts, hashes, and version negotiation.
func ComputeJA4FromClientHello(raw []byte, proto string) (*ConnInfo, error) {
	if proto == "" {
		proto = "t"
	}
	// TLS record header: type(1)=0x16 Handshake, version(2), length(2)
	if len(raw) < 5 || raw[0] != 0x16 {
		return nil, fmt.Errorf("not a TLS handshake record")
	}
	recLen := int(binary.BigEndian.Uint16(raw[3:5]))
	if len(raw) < 5+recLen || recLen < 42 {
		return nil, fmt.Errorf("incomplete TLS ClientHello record")
	}
	hs := raw[5 : 5+recLen]
	// Handshake header: msg_type(1)=0x01 ClientHello, length(3)
	if hs[0] != 0x01 {
		return nil, fmt.Errorf("handshake record is not ClientHello (type=0x%02x)", hs[0])
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if len(hs) < 4+hsLen {
		hsLen = len(hs) - 4
	}
	body := hs[4 : 4+hsLen]
	if len(body) < 38 {
		return nil, fmt.Errorf("truncated ClientHello body")
	}

	legacyVersion := binary.BigEndian.Uint16(body[0:2])
	off := 2 + 32 // version(2) + random(32)
	if off >= len(body) {
		return nil, fmt.Errorf("truncated session id length")
	}
	sidLen := int(body[off])
	off += 1 + sidLen
	if off+2 > len(body) {
		return nil, fmt.Errorf("truncated cipher suites length")
	}
	csLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if off+csLen > len(body) {
		return nil, fmt.Errorf("truncated cipher suites")
	}
	var ciphers []string
	for i := 0; i+1 < csLen; i += 2 {
		cs := binary.BigEndian.Uint16(body[off+i : off+i+2])
		if !IsGREASE(cs) {
			ciphers = append(ciphers, fmt.Sprintf("%04x", cs))
		}
	}
	off += csLen

	if off >= len(body) {
		return nil, fmt.Errorf("truncated compression methods")
	}
	compLen := int(body[off])
	off += 1 + compLen

	var extsForHash []string
	var sigAlgs []string
	totalExts := 0
	sniHost := ""
	firstALPN := ""
	bestVersion := legacyVersion

	if off+2 <= len(body) {
		extTotalLen := int(binary.BigEndian.Uint16(body[off : off+2]))
		off += 2
		extEnd := off + extTotalLen
		if extEnd > len(body) {
			extEnd = len(body)
		}
		for off+4 <= extEnd {
			extType := binary.BigEndian.Uint16(body[off : off+2])
			extLen := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
			off += 4
			if off+extLen > extEnd {
				break
			}
			extData := body[off : off+extLen]
			off += extLen

			if IsGREASE(extType) {
				continue
			}
			totalExts++
			// JA4 omits SNI (0x0000) and ALPN (0x0010) from the sorted extension hash list,
			// while counting them in ext_cnt (capped at 99).
			if extType != 0x0000 && extType != 0x0010 {
				extsForHash = append(extsForHash, fmt.Sprintf("%04x", extType))
			}

			switch extType {
			case 0x0000: // server_name (SNI)
				if len(extData) >= 5 {
					listLen := int(binary.BigEndian.Uint16(extData[0:2]))
					if 2+listLen <= len(extData) && extData[2] == 0x00 {
						nameLen := int(binary.BigEndian.Uint16(extData[3:5]))
						if 5+nameLen <= len(extData) {
							sniHost = string(extData[5 : 5+nameLen])
						}
					}
				}
			case 0x0010: // application_layer_protocol_negotiation (ALPN)
				if len(extData) >= 3 {
					alpnListLen := int(binary.BigEndian.Uint16(extData[0:2]))
					if 2+alpnListLen <= len(extData) && alpnListLen > 0 {
						pLen := int(extData[2])
						if 3+pLen <= len(extData) && pLen > 0 {
							firstALPN = string(extData[3 : 3+pLen])
						}
					}
				}
			case 0x002b: // supported_versions (TLS 1.3 negotiation)
				if len(extData) >= 3 {
					vLen := int(extData[0])
					if 1+vLen <= len(extData) {
						var highest uint16
						for j := 1; j+1 < 1+vLen; j += 2 {
							ver := binary.BigEndian.Uint16(extData[j : j+2])
							if !IsGREASE(ver) && ver > highest {
								highest = ver
							}
						}
						if highest > 0 {
							bestVersion = highest
						}
					}
				}
			case 0x000d: // signature_algorithms
				if len(extData) >= 4 {
					saLen := int(binary.BigEndian.Uint16(extData[0:2]))
					if 2+saLen <= len(extData) {
						for j := 2; j+1 < 2+saLen; j += 2 {
							sa := binary.BigEndian.Uint16(extData[j : j+2])
							sigAlgs = append(sigAlgs, fmt.Sprintf("%04x", sa))
						}
					}
				}
			}
		}
	}

	sniChar := "i"
	hasSNI := false
	if sniHost != "" && net.ParseIP(sniHost) == nil {
		sniChar = "d"
		hasSNI = true
	}

	alpnCode := "00"
	if len(firstALPN) > 0 {
		first := firstALPN[0]
		last := firstALPN[len(firstALPN)-1]
		if isAlphaNum(first) && isAlphaNum(last) {
			alpnCode = string([]byte{first, last})
		} else {
			h := hex.EncodeToString([]byte{first, last})
			alpnCode = string([]byte{h[0], h[len(h)-1]})
		}
	}

	cCnt := len(ciphers)
	if cCnt > 99 {
		cCnt = 99
	}
	eCnt := totalExts
	if eCnt > 99 {
		eCnt = 99
	}

	sort.Strings(ciphers)
	sort.Strings(extsForHash)
	cipherHash := truncatedSHA256(strings.Join(ciphers, ","))

	extInput := strings.Join(extsForHash, ",")
	if len(sigAlgs) > 0 {
		extInput += "_" + strings.Join(sigAlgs, ",")
	}
	extHash := truncatedSHA256(extInput)

	verCode := tlsVersionCode(bestVersion)
	ja4Str := fmt.Sprintf("%s%s%s%02d%02d%s_%s_%s", proto, verCode, sniChar, cCnt, eCnt, alpnCode, cipherHash, extHash)

	return &ConnInfo{
		JA4:        ja4Str,
		TLSVersion: verCode,
		SNI:        sniHost,
		ALPN:       firstALPN,
		CipherCnt:  len(ciphers),
		ExtCnt:     totalExts,
		HasSNI:     hasSNI,
	}, nil
}

func isAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// ComputeJA4H computes the standard JA4H HTTP client fingerprint across both TLS and plaintext HTTP/1.1 + HTTP/2.
// Format: <method2><http_ver><cookie><referer><hdr_cnt><lang4>_<headers_hash>_<cookie_names_hash>_<cookie_vals_hash>
func ComputeJA4H(r *http.Request) string {
	if r == nil {
		return ""
	}
	m := strings.ToLower(r.Method)
	if len(m) < 2 {
		m = m + "x"
	}
	m2 := m[:2]

	ver := "11"
	switch r.ProtoMajor {
	case 3:
		ver = "30"
	case 2:
		ver = "20"
	case 1:
		if r.ProtoMinor == 0 {
			ver = "10"
		}
	}

	hasCookie := "n"
	if r.Header.Get("Cookie") != "" {
		hasCookie = "c"
	}
	hasReferer := "n"
	if r.Header.Get("Referer") != "" {
		hasReferer = "r"
	}

	// Collect non-cookie, non-referer headers (normalized & sorted for canonical Go net/http stability)
	hdrNames := make([]string, 0, len(r.Header))
	for k := range r.Header {
		lk := strings.ToLower(k)
		if lk == "cookie" || lk == "referer" {
			continue
		}
		hdrNames = append(hdrNames, lk)
	}
	sort.Strings(hdrNames)
	hCnt := len(hdrNames)
	if hCnt > 99 {
		hCnt = 99
	}

	// Accept-Language 4-char normalized prefix
	lang := "0000"
	if al := strings.TrimSpace(r.Header.Get("Accept-Language")); al != "" {
		first := strings.Split(al, ",")[0]
		first = strings.Split(first, ";")[0]
		cleaned := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(first), "-", ""))
		var lb strings.Builder
		for i := 0; i < len(cleaned) && lb.Len() < 4; i++ {
			if isAlphaNum(cleaned[i]) {
				lb.WriteByte(cleaned[i])
			}
		}
		for lb.Len() < 4 {
			lb.WriteByte('0')
		}
		lang = lb.String()
	}

	hdrHash := truncatedSHA256(strings.Join(hdrNames, ","))

	cookieNameHash := "000000000000"
	cookieValHash := "000000000000"
	if rawCookie := r.Header.Get("Cookie"); rawCookie != "" {
		parts := strings.Split(rawCookie, ";")
		names := make([]string, 0, len(parts))
		pairs := make([]string, 0, len(parts))
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			if eq := strings.IndexByte(p, '='); eq > 0 {
				names = append(names, strings.TrimSpace(p[:eq]))
				pairs = append(pairs, p)
			} else {
				names = append(names, p)
				pairs = append(pairs, p)
			}
		}
		sort.Strings(names)
		sort.Strings(pairs)
		cookieNameHash = truncatedSHA256(strings.Join(names, ","))
		cookieValHash = truncatedSHA256(strings.Join(pairs, ","))
	}

	return fmt.Sprintf("%s%s%s%s%02d%s_%s_%s_%s", m2, ver, hasCookie, hasReferer, hCnt, lang, hdrHash, cookieNameHash, cookieValHash)
}

// PeekedConn wraps a net.Conn after peeking the raw TLS ClientHello bytes so crypto/tls
// receives the 100% unaltered byte stream while ConnInfo remains accessible via JA4Info().
type PeekedConn struct {
	net.Conn
	br   *bufio.Reader
	info *ConnInfo
}

func (c *PeekedConn) Read(p []byte) (int, error) {
	return c.br.Read(p)
}

func (c *PeekedConn) JA4Info() *ConnInfo {
	return c.info
}

// Listener wraps a TCP net.Listener to non-destructively peek TLS ClientHello frames
// and compute JA4 fingerprints before crypto/tls performs the handshake.
type Listener struct {
	net.Listener
}

func NewListener(inner net.Listener) *Listener {
	return &Listener{Listener: inner}
}

func (l *Listener) Accept() (net.Conn, error) {
	rawConn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(rawConn, 16*1024)
	var info *ConnInfo
	if hdr, err := br.Peek(5); err == nil && len(hdr) == 5 && hdr[0] == 0x16 {
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen > 0 && recLen <= 16384-5 {
			if full, err := br.Peek(5 + recLen); err == nil {
				if parsed, pErr := ComputeJA4FromClientHello(full, "t"); pErr == nil {
					info = parsed
				}
			}
		}
	}
	return &PeekedConn{Conn: rawConn, br: br, info: info}, nil
}

// ExtractConnInfo extracts JA4 ConnInfo from any net.Conn (unwrapping *tls.Conn if wrapped or direct *PeekedConn).
func ExtractConnInfo(c net.Conn) *ConnInfo {
	type ja4Provider interface {
		JA4Info() *ConnInfo
	}
	type netConnUnwrapper interface {
		NetConn() net.Conn
	}
	cur := c
	for depth := 0; depth < 4 && cur != nil; depth++ {
		if p, ok := cur.(ja4Provider); ok {
			return p.JA4Info()
		}
		if u, ok := cur.(netConnUnwrapper); ok {
			cur = u.NetConn()
			continue
		}
		break
	}
	return nil
}

// Policy enforces configurable JA4 / JA4H allowlist, denylist, and automated headless/scanner scoring.
type Policy struct {
	mu       sync.RWMutex
	allowSet map[string]struct{}
	denySet  map[string]struct{}
}

// Verdict represents a JA4/JA4H evaluation result.
type Verdict struct {
	JA4          string
	JA4H         string
	Allowed      bool // explicitly allowlisted
	Blocked      bool // explicitly denylisted
	BotRiskScore float64
	Reason       string
}

func NewPolicy(allowList, denyList []string) *Policy {
	p := &Policy{
		allowSet: make(map[string]struct{}, len(allowList)),
		denySet:  make(map[string]struct{}, len(denyList)),
	}
	for _, x := range allowList {
		if s := strings.TrimSpace(x); s != "" {
			p.allowSet[s] = struct{}{}
		}
	}
	for _, x := range denyList {
		if s := strings.TrimSpace(x); s != "" {
			p.denySet[s] = struct{}{}
		}
	}
	return p
}

func (p *Policy) Evaluate(info *ConnInfo, ja4h string, userAgent string) Verdict {
	v := Verdict{JA4H: ja4h}
	if info != nil {
		v.JA4 = info.JA4
	}
	if p != nil {
		p.mu.RLock()
		if v.JA4 != "" {
			if _, ok := p.allowSet[v.JA4]; ok {
				v.Allowed = true
				p.mu.RUnlock()
				return v
			}
			if _, ok := p.denySet[v.JA4]; ok {
				v.Blocked = true
				v.BotRiskScore = 1.0
				v.Reason = "TLS JA4 fingerprint matched AEGIS_JA4_DENYLIST (" + v.JA4 + ")"
				p.mu.RUnlock()
				return v
			}
		}
		if ja4h != "" {
			if _, ok := p.allowSet[ja4h]; ok {
				v.Allowed = true
				p.mu.RUnlock()
				return v
			}
			if _, ok := p.denySet[ja4h]; ok {
				v.Blocked = true
				v.BotRiskScore = 1.0
				v.Reason = "HTTP JA4H fingerprint matched AEGIS_JA4_DENYLIST (" + ja4h + ")"
				p.mu.RUnlock()
				return v
			}
		}
		p.mu.RUnlock()
	}

	// Automated headless / raw-socket scanner fingerprint heuristics (non-blocking risk signal for adaptive PL escalation)
	risk := 0.0
	var reasons []string
	if info != nil {
		if !info.HasSNI && info.ExtCnt <= 5 {
			risk += 0.35
			reasons = append(reasons, "no-SNI minimal TLS ClientHello")
		}
		if info.CipherCnt > 0 && info.CipherCnt <= 4 {
			risk += 0.25
			reasons = append(reasons, "low cipher diversity")
		}
	}
	// HTTP/1.1 client with zero Accept-Language ("0000") and very sparse headers (<= 2) claiming to be a browser
	if len(ja4h) >= 12 && ja4h[8:12] == "0000" {
		lowUA := strings.ToLower(userAgent)
		if strings.Contains(lowUA, "mozilla/5.0") && strings.Contains(lowUA, "chrome/") {
			risk += 0.45
			reasons = append(reasons, "browser UA without Accept-Language (headless/spoofed client)")
		}
	}
	if risk > 1.0 {
		risk = 1.0
	}
	v.BotRiskScore = risk
	if len(reasons) > 0 {
		v.Reason = strings.Join(reasons, "; ")
	}
	return v
}

// ReadAllLimited helper avoids unused io import if needed elsewhere
var _ = io.EOF
