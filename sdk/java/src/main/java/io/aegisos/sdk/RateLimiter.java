package io.aegisos.sdk;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Thread-safe sliding-window per-client rate limiter with Engine-pushed adaptive policies.
 */
public final class RateLimiter {
    public record CheckResult(boolean allowed, int retryAfterSec, String reason) {}

    private static final class ClientPolicy {
        final int limit;
        final long windowMs;
        final long expiresAtMs;
        final String reason;

        ClientPolicy(int limit, long windowMs, long expiresAtMs, String reason) {
            this.limit = Math.max(1, limit);
            this.windowMs = Math.max(1000L, windowMs);
            this.expiresAtMs = expiresAtMs;
            this.reason = reason != null ? reason : "Adaptive rate limit exceeded";
        }
    }

    private static final class WindowState {
        long windowStartMs;
        int count;
        int prevCount;

        WindowState(long now) { this.windowStartMs = now; }
    }

    private final int defaultLimit;
    private final long defaultWindowMs;
    private final ConcurrentHashMap<String, ClientPolicy> policies = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, WindowState> counters = new ConcurrentHashMap<>();
    private final AtomicLong totalLimited = new AtomicLong();

    public RateLimiter(int defaultLimit, long defaultWindowMs) {
        this.defaultLimit = Math.max(1, defaultLimit);
        this.defaultWindowMs = Math.max(1000L, defaultWindowMs);
    }

    public void setClientLimit(String clientIp, int limit, long windowMs, long ttlMs, String reason) {
        if (clientIp == null || clientIp.isBlank()) return;
        policies.put(clientIp, new ClientPolicy(limit, windowMs, System.currentTimeMillis() + Math.max(5000L, ttlMs), reason));
    }

    @SuppressWarnings("unchecked")
    public void applyPolicies(Object rawList) {
        if (!(rawList instanceof List<?> list)) return;
        policies.clear();
        long now = System.currentTimeMillis();
        for (Object item : list) {
            if (!(item instanceof Map<?, ?> mObj)) continue;
            Map<String, Object> m = (Map<String, Object>) mObj;
            String ip = MiniJson.str(m, "client_ip", "");
            if (ip.isBlank()) continue;
            long ttlMs = (long) (MiniJson.num(m, "ttl_sec", 180) * 1000);
            long exp = (long) (MiniJson.num(m, "expires_at", 0) * 1000);
            long effExp = exp > 0 ? exp : now + ttlMs;
            if (effExp <= now) continue;
            policies.put(ip, new ClientPolicy(
                    (int) MiniJson.num(m, "limit", 5),
                    (long) (MiniJson.num(m, "window_sec", 10) * 1000),
                    effExp,
                    MiniJson.str(m, "reason", "Engine adaptive throttle")
            ));
        }
    }

    public CheckResult check(String clientIp) {
        String key = (clientIp == null || clientIp.isBlank()) ? "unknown" : clientIp;
        long now = System.currentTimeMillis();
        ClientPolicy pol = policies.get(key);
        if (pol != null && pol.expiresAtMs <= now) {
            policies.remove(key);
            pol = null;
        }
        int limit = pol != null ? pol.limit : defaultLimit;
        long win = pol != null ? pol.windowMs : defaultWindowMs;
        String reason = pol != null ? pol.reason : "Global rate limit exceeded";
        String cKey = (pol != null ? "custom:" : "global:") + key;

        WindowState st = counters.computeIfAbsent(cKey, k -> new WindowState(now));
        synchronized (st) {
            long elapsed = now - st.windowStartMs;
            if (elapsed >= win * 2) {
                st.prevCount = 0;
                st.count = 0;
                st.windowStartMs = now;
            } else if (elapsed >= win) {
                st.prevCount = st.count;
                st.count = 0;
                st.windowStartMs += win;
            }
            double weight = Math.max(0.0, 1.0 - (double) (now - st.windowStartMs) / win);
            double est = st.prevCount * weight + st.count;
            if (est >= limit) {
                totalLimited.incrementAndGet();
                int retry = Math.max(1, (int) Math.ceil((win - (now - st.windowStartMs)) / 1000.0));
                return new CheckResult(false, retry, reason);
            }
            st.count++;
        }
        if (counters.size() > 8000) {
            counters.entrySet().removeIf(e -> now - e.getValue().windowStartMs > defaultWindowMs * 3);
        }
        return new CheckResult(true, 0, "");
    }

    public long totalLimited() { return totalLimited.get(); }
}
