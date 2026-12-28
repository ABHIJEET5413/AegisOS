package ratelimit

import (
	"math"
	"sync"
	"sync/atomic"
	"time"
)

// ClientPolicy represents an Engine-pushed targeted rate limit for an abusive client.
type ClientPolicy struct {
	ClientIP  string  `json:"client_ip"`
	Limit     int     `json:"limit"`
	WindowSec float64 `json:"window_sec"`
	TTLSec    float64 `json:"ttl_sec"`
	ExpiresAt float64 `json:"expires_at"`
	Reason    string  `json:"reason"`
}

type policyEntry struct {
	limit     int
	window    time.Duration
	expiresAt time.Time
	reason    string
}

type windowState struct {
	windowStart time.Time
	count       int
	prevCount   int
}

// CheckResult holds the rate-limit decision for a request.
type CheckResult struct {
	Allowed       bool
	RetryAfterSec int
	Reason        string
}

// RateLimiter implements a lock-safe, memory-bounded sliding-window rate limiter.
type RateLimiter struct {
	mu            sync.Mutex
	defaultLimit  int
	defaultWindow time.Duration
	policies      map[string]policyEntry
	counters      map[string]*windowState
	totalLimited  atomic.Int64
}

func New(defaultLimit int, defaultWindow time.Duration) *RateLimiter {
	if defaultLimit <= 0 {
		defaultLimit = 600
	}
	if defaultWindow <= 0 {
		defaultWindow = time.Minute
	}
	return &RateLimiter{
		defaultLimit:  defaultLimit,
		defaultWindow: defaultWindow,
		policies:      make(map[string]policyEntry),
		counters:      make(map[string]*windowState),
	}
}

func (rl *RateLimiter) SetClientLimit(ip string, limit int, window, ttl time.Duration, reason string) {
	if ip == "" {
		return
	}
	if limit <= 0 {
		limit = 5
	}
	if window <= 0 {
		window = 10 * time.Second
	}
	if ttl <= 0 {
		ttl = 180 * time.Second
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.policies[ip] = policyEntry{
		limit:     limit,
		window:    window,
		expiresAt: time.Now().Add(ttl),
		reason:    reason,
	}
}

func (rl *RateLimiter) ApplyPolicies(list []ClientPolicy) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.policies = make(map[string]policyEntry, len(list))
	now := time.Now()
	for _, p := range list {
		if p.ClientIP == "" {
			continue
		}
		var exp time.Time
		if p.ExpiresAt > 0 {
			exp = time.Unix(int64(p.ExpiresAt), 0)
		} else {
			ttl := p.TTLSec
			if ttl <= 0 {
				ttl = 180
			}
			exp = now.Add(time.Duration(ttl) * time.Second)
		}
		if !exp.After(now) {
			continue
		}
		lim := p.Limit
		if lim <= 0 {
			lim = 5
		}
		winSec := p.WindowSec
		if winSec <= 0 {
			winSec = 10
		}
		rl.policies[p.ClientIP] = policyEntry{
			limit:     lim,
			window:    time.Duration(winSec * float64(time.Second)),
			expiresAt: exp,
			reason:    p.Reason,
		}
	}
}

func (rl *RateLimiter) Check(clientIP string) CheckResult {
	if clientIP == "" {
		clientIP = "unknown"
	}
	now := time.Now()
	rl.mu.Lock()
	defer rl.mu.Unlock()

	limit := rl.defaultLimit
	win := rl.defaultWindow
	reason := "Global rate limit exceeded"
	cKey := "global:" + clientIP

	if pol, ok := rl.policies[clientIP]; ok {
		if !pol.expiresAt.After(now) {
			delete(rl.policies, clientIP)
		} else {
			limit = pol.limit
			win = pol.window
			if pol.reason != "" {
				reason = pol.reason
			} else {
				reason = "Adaptive client rate limit exceeded"
			}
			cKey = "custom:" + clientIP
		}
	}

	st, ok := rl.counters[cKey]
	if !ok {
		st = &windowState{windowStart: now}
		rl.counters[cKey] = st
	}
	elapsed := now.Sub(st.windowStart)
	if elapsed >= 2*win {
		st.prevCount = 0
		st.count = 0
		st.windowStart = now
	} else if elapsed >= win {
		st.prevCount = st.count
		st.count = 0
		st.windowStart = st.windowStart.Add(win)
	}

	weight := math.Max(0, 1.0-float64(now.Sub(st.windowStart))/float64(win))
	est := float64(st.prevCount)*weight + float64(st.count)
	if est >= float64(limit) {
		rl.totalLimited.Add(1)
		retry := int(math.Ceil(win.Seconds() - now.Sub(st.windowStart).Seconds()))
		if retry < 1 {
			retry = 1
		}
		return CheckResult{Allowed: false, RetryAfterSec: retry, Reason: reason}
	}
	st.count++

	if len(rl.counters) > 8000 {
		staleCutoff := rl.defaultWindow * 3
		for k, v := range rl.counters {
			if now.Sub(v.windowStart) > staleCutoff {
				delete(rl.counters, k)
			}
		}
	}
	return CheckResult{Allowed: true}
}

func (rl *RateLimiter) TotalLimited() int64 {
	return rl.totalLimited.Load()
}
