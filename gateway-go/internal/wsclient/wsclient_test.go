package wsclient

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ABHIJEET5413/AegisOS/gateway-go/internal/cache"
	"github.com/ABHIJEET5413/AegisOS/gateway-go/internal/ratelimit"
	"github.com/ABHIJEET5413/AegisOS/gateway-go/internal/rules"
)

func TestWSClientControlPlaneSyncAndWSSReconnect(t *testing.T) {
	var telemetryReceived atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/sdk/policy" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"service_name": "ws-test",
				"honeypot_url": "http://hp:5000",
				"rules": []map[string]any{
					{"id": "r-sync", "name": "Synced", "pattern": "sync_token", "action": "block", "active": true, "status": "active"},
				},
			})
			return
		}
		if r.URL.Path == "/api/v1/telemetry" {
			telemetryReceived.Add(1)
			w.WriteHeader(http.StatusOK)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/ws/sdk") {
			hj, ok := w.(http.Hijacker)
			if !ok {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			wsKey := r.Header.Get("Sec-WebSocket-Key")
			h := sha1.Sum([]byte(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
			accept := base64.StdEncoding.EncodeToString(h[:])
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n")
			_ = rw.Flush()
			// Push a hot RULE_DEPLOY over wss:// (RFC 6455 extended 16-bit length when >= 126 bytes)
			msg := []byte(`{"type":"RULE_DEPLOY","rule":{"id":"r-ws-hot","name":"HotRule","pattern":"ws_hot_sig","action":"block","active":true,"status":"active"}}`)
			var frame []byte
			if len(msg) < 126 {
				frame = append([]byte{0x81, byte(len(msg))}, msg...)
			} else {
				frame = append([]byte{0x81, 126, byte(len(msg) >> 8), byte(len(msg) & 0xff)}, msg...)
			}
			_, _ = conn.Write(frame)
			time.Sleep(150 * time.Millisecond)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	rc := rules.NewRuleCache("http://hp:5000")
	respCache := cache.New(100, 4096, 1024*1024)
	rl := ratelimit.New(600, time.Minute)
	c := New(srv.URL, "test-sdk-key", "ws-test", "autonomous", rc, respCache, rl, srv.Client(), srv.Client().Transport.(*http.Transport).TLSClientConfig, false)
	c.Enqueue(TrafficEvent{ClientIP: "10.0.0.1", Method: "GET", Path: "/ping", Decision: "NORMAL"})

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if m, ok := rc.MatchRules("/test?x=ws_hot_sig"); ok && m.ID == "r-ws-hot" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	c.Close()

	if m, ok := rc.MatchRules("/test?x=ws_hot_sig"); !ok || m.ID != "r-ws-hot" {
		t.Fatalf("expected wss:// hot-pushed rule r-ws-hot to match")
	}
	if m, ok := rc.MatchRules("/test?x=sync_token"); !ok || m.ID != "r-sync" {
		t.Fatalf("expected HTTP pulled rule r-sync to match")
	}
	if telemetryReceived.Load() < 1 {
		t.Fatalf("expected telemetry flushed on Close")
	}
}
