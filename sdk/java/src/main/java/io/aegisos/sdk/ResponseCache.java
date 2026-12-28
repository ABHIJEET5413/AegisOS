package io.aegisos.sdk;

import jakarta.servlet.http.HttpServletRequest;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Safe HTTP GET/HEAD LRU response cache enforcing:
 *   - Never caches Authorization, Cookie, Proxy-Authorization, Set-Cookie, private, no-store, no-cache, max-age=0, or Vary: *.
 *   - Enforces max entry size and total cache memory byte budget.
 */
public final class ResponseCache {
    public record CachedResponse(int status, Map<String, String> headers, byte[] body, long expiresAtMs) {}

    private final int maxEntries;
    private final int maxEntryBytes;
    private final int maxMemoryBytes;
    private volatile boolean emergencyMode = false;
    private volatile long emergencyTtlMs = 15_000L;
    private final ConcurrentHashMap<String, Long> cachedRoutes = new ConcurrentHashMap<>();
    private final LinkedHashMap<String, CachedResponse> lru = new LinkedHashMap<>(64, 0.75f, true);
    private final ConcurrentHashMap<String, List<String>> varyIndex = new ConcurrentHashMap<>();
    private int currentBytes = 0;
    private final AtomicLong hits = new AtomicLong();
    private final AtomicLong misses = new AtomicLong();

    public ResponseCache(int maxEntries, int maxEntryBytes, int maxMemoryBytes) {
        this.maxEntries = Math.max(10, maxEntries);
        this.maxEntryBytes = Math.max(1024, maxEntryBytes);
        this.maxMemoryBytes = Math.max(maxEntryBytes, maxMemoryBytes);
    }

    public int getMaxEntryBytes() { return maxEntryBytes; }

    @SuppressWarnings("unchecked")
    public synchronized void applyPolicy(Map<String, Object> cp) {
        if (cp == null) return;
        if (cp.containsKey("emergency_enabled")) {
            this.emergencyMode = MiniJson.bool(cp, "emergency_enabled", false);
            double ttlSec = MiniJson.num(cp, "emergency_ttl_sec", 15);
            if (ttlSec > 0) this.emergencyTtlMs = (long) (ttlSec * 1000);
        }
        Object routesObj = cp.get("cached_routes");
        if (routesObj instanceof Map<?, ?> rm) {
            cachedRoutes.clear();
            for (Map.Entry<?, ?> e : rm.entrySet()) {
                double sec = e.getValue() instanceof Number n ? n.doubleValue() : 0;
                if (sec > 0) cachedRoutes.put(String.valueOf(e.getKey()), (long) (sec * 1000));
            }
        }
        if (!emergencyMode && cachedRoutes.isEmpty()) {
            lru.clear();
            varyIndex.clear();
            currentBytes = 0;
        }
    }

    public void setEmergencyMode(boolean enabled, long ttlMs) {
        this.emergencyMode = enabled;
        if (ttlMs > 0) this.emergencyTtlMs = ttlMs;
    }

    public long getTtlForRequest(String method, String path, HttpServletRequest req) {
        if (!"GET".equalsIgnoreCase(method) && !"HEAD".equalsIgnoreCase(method)) return 0L;
        if (req.getHeader("Authorization") != null || req.getHeader("Cookie") != null || req.getHeader("Proxy-Authorization") != null) {
            return 0L;
        }
        String reqCc = req.getHeader("Cache-Control");
        if (reqCc != null) {
            String low = reqCc.toLowerCase();
            if (low.contains("no-store") || low.contains("no-cache") || low.contains("max-age=0")) return 0L;
        }
        for (Map.Entry<String, Long> e : cachedRoutes.entrySet()) {
            String pfx = e.getKey();
            if (path.equals(pfx) || path.startsWith(pfx + "/") || path.startsWith(pfx + "?")) {
                return e.getValue();
            }
        }
        return emergencyMode ? emergencyTtlMs : 0L;
    }

    public synchronized CachedResponse get(String method, String fullUrl, HttpServletRequest req) {
        String base = method.toUpperCase() + ":" + fullUrl;
        String key = varyKey(base, req, varyIndex.getOrDefault(base, Collections.emptyList()));
        CachedResponse entry = lru.get(key);
        if (entry == null) {
            misses.incrementAndGet();
            return null;
        }
        if (entry.expiresAtMs() <= System.currentTimeMillis()) {
            lru.remove(key);
            currentBytes = Math.max(0, currentBytes - entry.body().length);
            misses.incrementAndGet();
            return null;
        }
        hits.incrementAndGet();
        return entry;
    }

    public synchronized boolean put(
            String method,
            String fullUrl,
            int status,
            Map<String, String> respHeaders,
            byte[] body,
            long ttlMs,
            HttpServletRequest req
    ) {
        if (ttlMs <= 0 || status < 200 || status >= 300 || body == null) return false;
        if (body.length > maxEntryBytes || body.length > maxMemoryBytes) return false;

        Map<String, String> norm = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : respHeaders.entrySet()) {
            if (e.getKey() != null && e.getValue() != null) {
                norm.put(e.getKey().toLowerCase(), e.getValue());
            }
        }
        if (norm.containsKey("set-cookie")) return false;
        String cc = norm.getOrDefault("cache-control", "").toLowerCase();
        if (cc.contains("no-store") || cc.contains("no-cache") || cc.contains("private") || cc.contains("max-age=0") || cc.contains("s-maxage=0")) {
            return false;
        }
        String varyRaw = norm.getOrDefault("vary", "").trim();
        if ("*".equals(varyRaw)) return false;
        List<String> varyHdrs = new ArrayList<>();
        if (!varyRaw.isEmpty()) {
            for (String v : varyRaw.split(",")) {
                String t = v.trim().toLowerCase();
                if (!t.isEmpty()) varyHdrs.add(t);
            }
            Collections.sort(varyHdrs);
        }

        String base = method.toUpperCase() + ":" + fullUrl;
        if (!varyHdrs.isEmpty()) varyIndex.put(base, varyHdrs);
        String key = varyKey(base, req, varyHdrs);

        CachedResponse existing = lru.remove(key);
        if (existing != null) currentBytes = Math.max(0, currentBytes - existing.body().length);

        while (!lru.isEmpty() && (lru.size() >= maxEntries || currentBytes + body.length > maxMemoryBytes)) {
            var it = lru.entrySet().iterator();
            Map.Entry<String, CachedResponse> oldest = it.next();
            currentBytes = Math.max(0, currentBytes - oldest.getValue().body().length);
            it.remove();
        }
        byte[] copy = new byte[body.length];
        System.arraycopy(body, 0, copy, 0, body.length);
        lru.put(key, new CachedResponse(status, norm, copy, System.currentTimeMillis() + ttlMs));
        currentBytes += copy.length;
        return true;
    }

    private static String varyKey(String base, HttpServletRequest req, List<String> vary) {
        if (vary.isEmpty()) return base;
        StringBuilder sb = new StringBuilder(base).append("::vary:");
        for (int i = 0; i < vary.size(); i++) {
            if (i > 0) sb.append('|');
            String h = vary.get(i);
            String val = req.getHeader(h);
            sb.append(h).append('=').append(val != null ? val.toLowerCase() : "");
        }
        return sb.toString();
    }

    public long hits() { return hits.get(); }
    public synchronized int memoryBytes() { return currentBytes; }
}
