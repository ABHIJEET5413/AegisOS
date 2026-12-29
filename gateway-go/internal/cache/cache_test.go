package cache

import (
	"net/http"
	"testing"
	"time"
)

func TestResponseCacheSafeIsolationVaryAndMemoryBudget(t *testing.T) {
	rc := New(10, 128, 200)
	rc.ApplyPolicy(CachePolicy{
		EmergencyEnabled: true,
		EmergencyTTLSec:  30,
		CachedRoutes:     map[string]float64{"/catalog": 15},
	})

	// 1. Authorization & Cookie requests must NEVER be cached (TTL == 0)
	authHdr := http.Header{"Authorization": []string{"Bearer secret-jwt"}}
	if ttl := rc.GetTTLForRequest(http.MethodGet, "/catalog", authHdr); ttl != 0 {
		t.Fatalf("SECURITY VIOLATION: Authorization request returned cache TTL %v", ttl)
	}
	cookieHdr := http.Header{"Cookie": []string{"session_id=abc"}}
	if ttl := rc.GetTTLForRequest(http.MethodGet, "/catalog", cookieHdr); ttl != 0 {
		t.Fatalf("SECURITY VIOLATION: Cookie request returned cache TTL %v", ttl)
	}
	// Non-GET/HEAD methods must NEVER cache
	if ttl := rc.GetTTLForRequest(http.MethodPost, "/catalog", http.Header{}); ttl != 0 {
		t.Fatalf("POST request returned non-zero cache TTL %v", ttl)
	}
	// Request Cache-Control: no-store must bypass cache
	noStoreReq := http.Header{"Cache-Control": []string{"no-store"}}
	if ttl := rc.GetTTLForRequest(http.MethodGet, "/catalog", noStoreReq); ttl != 0 {
		t.Fatalf("Cache-Control: no-store returned non-zero TTL %v", ttl)
	}

	// 2. Vary header isolation (Accept-Encoding: gzip vs br must not cross-contaminate)
	reqGzip := http.Header{"Accept-Encoding": []string{"gzip"}}
	reqBr := http.Header{"Accept-Encoding": []string{"br"}}
	respHdr := http.Header{"Content-Type": []string{"application/json"}, "Vary": []string{"Accept-Encoding"}}
	rc.Set(http.MethodGet, "/catalog", http.StatusOK, respHdr, []byte(`{"enc":"gzip"}`), 10*time.Second, reqGzip)

	if _, _, body, hit := rc.Get(http.MethodGet, "/catalog", reqGzip); !hit || string(body) != `{"enc":"gzip"}` {
		t.Fatalf("expected Vary gzip cache HIT, got hit=%v body=%q", hit, string(body))
	}
	if _, _, _, hit := rc.Get(http.MethodGet, "/catalog", reqBr); hit {
		t.Fatalf("Vary isolation violated: br request hit gzip cache entry!")
	}

	// 3. Responses with Set-Cookie or Cache-Control: private must NEVER be stored
	privHdr := http.Header{"Cache-Control": []string{"private, max-age=60"}}
	rc.Set(http.MethodGet, "/private", http.StatusOK, privHdr, []byte(`{"secret":1}`), 10*time.Second, http.Header{})
	if _, _, _, hit := rc.Get(http.MethodGet, "/private", http.Header{}); hit {
		t.Fatalf("SECURITY VIOLATION: Cache-Control: private response was cached!")
	}
	setCookieHdr := http.Header{"Set-Cookie": []string{"sid=xyz; HttpOnly"}}
	rc.Set(http.MethodGet, "/login-resp", http.StatusOK, setCookieHdr, []byte(`{"ok":true}`), 10*time.Second, http.Header{})
	if _, _, _, hit := rc.Get(http.MethodGet, "/login-resp", http.Header{}); hit {
		t.Fatalf("SECURITY VIOLATION: Set-Cookie response was cached!")
	}

	// 4. Memory budget eviction (maxMemoryBytes = 200; storing three 80-byte entries must evict oldest)
	payload80 := make([]byte, 80)
	rc.Set(http.MethodGet, "/k1", http.StatusOK, http.Header{}, payload80, 10*time.Second, http.Header{})
	rc.Set(http.MethodGet, "/k2", http.StatusOK, http.Header{}, payload80, 10*time.Second, http.Header{})
	rc.Set(http.MethodGet, "/k3", http.StatusOK, http.Header{}, payload80, 10*time.Second, http.Header{})
	if _, _, _, hit := rc.Get(http.MethodGet, "/k1", http.Header{}); hit {
		t.Fatalf("expected /k1 evicted under 200-byte memory budget")
	}

	// 5. TTL expiration
	rc.Set(http.MethodGet, "/short", http.StatusOK, http.Header{}, []byte("hi"), 15*time.Millisecond, http.Header{})
	time.Sleep(30 * time.Millisecond)
	if _, _, _, hit := rc.Get(http.MethodGet, "/short", http.Header{}); hit {
		t.Fatalf("expected /short to expire after 15ms TTL")
	}
}
