package ja4

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost", "api.aegis.local"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func TestJA4RealTLSClientHelloPeekAndContext(t *testing.T) {
	cert := selfSignedCert(t)
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()

	ja4Ln := NewListener(rawLn)
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	}

	capturedCh := make(chan *ConnInfo, 1)
	var capturedJA4H string
	srv := &http.Server{
		TLSConfig: tlsCfg,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return WithConnInfo(ctx, ExtractConnInfo(c))
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			info := FromContext(r.Context())
			capturedJA4H = ComputeJA4H(r)
			select {
			case capturedCh <- info:
			default:
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}),
	}
	defer srv.Close()
	go func() { _ = srv.ServeTLS(ja4Ln, "", "") }()

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				ServerName:         "api.aegis.local",
				NextProtos:         []string{"h2", "http/1.1"},
			},
			ForceAttemptHTTP2: true,
		},
		Timeout: 3 * time.Second,
	}

	req, _ := http.NewRequest(http.MethodGet, "https://"+rawLn.Addr().String()+"/hello", nil)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Cookie", "sid=abc123; theme=dark")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("TLS request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK got %d", resp.StatusCode)
	}

	select {
	case info := <-capturedCh:
		if info == nil || info.JA4 == "" {
			t.Fatalf("expected non-empty JA4 ConnInfo")
		}
		// Standard JA4 structure: <a_10chars>_<b_12hex>_<c_12hex>
		parts := strings.Split(info.JA4, "_")
		if len(parts) != 3 || len(parts[0]) != 10 || len(parts[1]) != 12 || len(parts[2]) != 12 {
			t.Fatalf("malformed JA4 fingerprint: %q", info.JA4)
		}
		if !strings.HasPrefix(info.JA4, "t13d") && !strings.HasPrefix(info.JA4, "t12d") {
			t.Fatalf("expected TLS 1.2/1.3 domain SNI prefix, got %q", info.JA4)
		}
		if info.SNI != "api.aegis.local" {
			t.Fatalf("expected SNI api.aegis.local got %q", info.SNI)
		}
		t.Logf("Captured real TLS JA4=%s SNI=%s ALPN=%s JA4H=%s", info.JA4, info.SNI, info.ALPN, capturedJA4H)

		// Verify denylist & allowlist policy enforcement
		denyPol := NewPolicy(nil, []string{info.JA4})
		if v := denyPol.Evaluate(info, capturedJA4H, "curl/8.0"); !v.Blocked {
			t.Fatalf("expected JA4 denylist block, got %+v", v)
		}
		allowPol := NewPolicy([]string{info.JA4}, []string{info.JA4})
		if v := allowPol.Evaluate(info, capturedJA4H, "curl/8.0"); !v.Allowed || v.Blocked {
			t.Fatalf("expected JA4 allowlist precedence, got %+v", v)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for JA4 info")
	}
}

func TestJA4HAndHeadlessBotHeuristic(t *testing.T) {
	req, _ := http.NewRequest(http.MethodPost, "http://example.com/api", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/120.0")
	req.Header.Set("Content-Type", "application/json")
	ja4h := ComputeJA4H(req)
	parts := strings.Split(ja4h, "_")
	if len(parts) != 4 || !strings.HasPrefix(parts[0], "po11nn") {
		t.Fatalf("unexpected JA4H: %q", ja4h)
	}
	pol := NewPolicy(nil, nil)
	v := pol.Evaluate(nil, ja4h, req.UserAgent())
	if v.BotRiskScore < 0.4 {
		t.Fatalf("expected headless Chrome without Accept-Language to trigger bot risk, got %+v", v)
	}
	// Verify GREASE detection
	if !IsGREASE(0x0a0a) || !IsGREASE(0xfafa) || IsGREASE(0x1301) {
		t.Fatalf("GREASE detection mismatch")
	}
}
