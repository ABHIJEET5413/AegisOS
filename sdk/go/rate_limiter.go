package aegis

import (
	"math"
	"sync"
	"time"
)

type targetedLimit struct {
	limit     int
	window    time.Duration
	expiresAt time.Time
	reason    string
}

// RateLimitResult summarizes a sliding-window rate-limit decision.
type RateLimitResult struct {
	Allowed       bool
	Limit         int
	Remaining     int
	RetryAfterSec int
	Reason        string
}

// RateLimiter implements a thread-safe per-client sliding-window limiter with dynamic Engine overrides.
type RateLimiter struct {
	mu           sync.Mutex
	defaultLimit int
	defaultWin   time.Duration
	globalLimit  int
	globalExpiry time.Time
	targeted     map[string]targetedLimit
	buckets      map[string][]time.Time
	totalLimited int64
}

func NewRateLimiter(defaultLimit int, defaultWindow time.Duration) *RateLimiter {
	if defaultLimit <= 0 {
		defaultLimit = 600
	}
	if defaultWindow <= 0 {
		defaultWindow = time.Minute
	}
	return &RateLimiter{
		defaultLimit: defaultLimit,
		defaultWin:   defaultWindow,
		targeted:     make(map[string]targetedLimit),
		buckets:      make(map[string][]time.Time),
	}
}

func (rl *RateLimiter) SetClientLimit(clientIP string, limit int, window time.Duration, ttl time.Duration, reason string) {
	if clientIP == "" || limit <= 0 {
		return
	}
	if window <= 0 {
		window = 10 * time.Second
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	rl.mu.Lock()
	rl.targeted[clientIP] = targetedLimit{
		limit:     limit,
		window:    window,
		expiresAt: time.Now().Add(ttl),
		reason:    reason,
	}
	rl.mu.Unlock()
}

func (rl *RateLimiter) SetGlobalTightening(limit int, ttl time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if limit <= 0 {
		rl.globalLimit = 0
		rl.globalExpiry = time.Time{}
		return
	}
	rl.globalLimit = limit
	rl.globalExpiry = time.Now().Add(ttl)
}

func (rl *RateLimiter) Check(clientIP string) RateLimitResult {
	now := time.Now()
	rl.mu.Lock()
	defer rl.mu.Unlock()

	limit := rl.defaultLimit
	win := rl.defaultWin
	reason := "Rate limit exceeded"

	if rl.globalLimit > 0 && rl.globalExpiry.After(now) && rl.globalLimit < limit {
		limit = rl.globalLimit
		reason = "Emergency global rate limit active"
	}

	if tl, ok := rl.targeted[clientIP]; ok {
		if tl.expiresAt.After(now) {
			limit = tl.limit
			win = tl.window
			if tl.reason != "" {
				reason = tl.reason
			}
		} else {
			delete(rl.targeted, clientIP)
		}
	}

	cutoff := now.Add(-win)
	ts := rl.buckets[clientIP]
	kept := ts[:0]
	for _, t := range ts {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}

	if len(kept) >= limit {
		rl.buckets[clientIP] = kept
		rl.totalLimited++
		retry := int(math.Ceil(win.Seconds() - now.Sub(kept[0]).Seconds()))
		if retry < 1 {
			retry = 1
		}
		return RateLimitResult{
			Allowed:       false,
			Limit:         limit,
			Remaining:     0,
			RetryAfterSec: retry,
			Reason:        reason,
		}
	}

	kept = append(kept, now)
	rl.buckets[clientIP] = kept

	// Bounded memory guard: periodically prune stale client buckets if map grows large
	if len(rl.buckets) > 25000 {
		for k, v := range rl.buckets {
			if len(v) == 0 || now.Sub(v[len(v)-1]) > 5*time.Minute {
				delete(rl.buckets, k)
			}
		}
	}

	return RateLimitResult{
		Allowed:   true,
		Limit:     limit,
		Remaining: limit - len(kept),
	}
}

func (rl *RateLimiter) TotalLimited() int64 {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return rl.totalLimited
}
