package ratelimit

import (
	"testing"
	"time"
)

func TestSlidingWindowRateLimiterAndTargetedClientPolicy(t *testing.T) {
	rl := New(3, 200*time.Millisecond)
	for i := 0; i < 3; i++ {
		if r := rl.Check("203.0.113.1"); !r.Allowed {
			t.Fatalf("request %d should be allowed", i+1)
		}
	}
	if r := rl.Check("203.0.113.1"); r.Allowed || r.RetryAfterSec < 1 {
		t.Fatalf("4th request should be rate limited, got %+v", r)
	}
	if rl.TotalLimited() != 1 {
		t.Fatalf("expected totalLimited=1, got %d", rl.TotalLimited())
	}

	// Targeted client throttle overrides global default for abusive scraper IP
	rl.SetClientLimit("198.51.100.99", 1, time.Second, 30*time.Second, "Abusive scraper")
	if r := rl.Check("198.51.100.99"); !r.Allowed {
		t.Fatalf("first targeted request should pass")
	}
	if r := rl.Check("198.51.100.99"); r.Allowed || r.Reason != "Abusive scraper" {
		t.Fatalf("second targeted request should block with custom reason, got %+v", r)
	}
}
