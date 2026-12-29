package io.aegisos.sdk;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Production Jakarta Servlet Filter (Spring Boot 3, Tomcat, Jetty, Undertow) implementing
 * the complete AegisOS v5.0 7-stage autonomous cyber-immune protection pipeline.
 */
public final class AegisFilter implements Filter, AutoCloseable {
    private static final Set<String> BYPASS_PREFIXES = Set.of("/health", "/healthz", "/readyz", "/metrics");

    private final AegisConfig cfg;
    private final IpResolver ipResolver;
    private final RuleCache ruleCache;
    private final ResponseCache responseCache;
    private final RateLimiter rateLimiter;
    private final EngineClient engineClient;
    private final AtomicLong totalRequests = new AtomicLong();

    public AegisFilter(AegisConfig cfg) {
        this.cfg = cfg;
        this.ipResolver = new IpResolver(cfg.isTrustProxy(), cfg.getTrustedProxies());
        this.ruleCache = new RuleCache(cfg.getHoneypotUrl());
        this.responseCache = new ResponseCache(cfg.getMaxCacheEntries(), cfg.getMaxCacheEntryBytes(), cfg.getMaxCacheMemoryBytes());
        this.rateLimiter = new RateLimiter(cfg.getDefaultRateLimitRpm(), 60_000L);
        this.engineClient = new EngineClient(cfg, ruleCache, responseCache, rateLimiter);
    }

    public RuleCache getRuleCache() { return ruleCache; }
    public ResponseCache getResponseCache() { return responseCache; }
    public RateLimiter getRateLimiter() { return rateLimiter; }
    public void recordRaspEvent(Map<String, Object> ev) { engineClient.enqueueRaspEvent(ev); }

    @Override
    public void doFilter(ServletRequest rawReq, ServletResponse rawRes, FilterChain chain) throws IOException, ServletException {
        if (!(rawReq instanceof HttpServletRequest req) || !(rawRes instanceof HttpServletResponse res)) {
            chain.doFilter(rawReq, rawRes);
            return;
        }

        long startNs = System.nanoTime();
        String path = req.getRequestURI() != null ? req.getRequestURI() : "/";
        String query = req.getQueryString() != null ? req.getQueryString() : "";
        String fullUrl = query.isEmpty() ? path : path + "?" + query;
        String method = req.getMethod() != null ? req.getMethod().toUpperCase() : "GET";

        if ("/_aegis/metrics".equals(path)) {
            writeText(res, 200, "text/plain; version=0.0.4; charset=utf-8", renderPrometheusMetrics());
            return;
        }
        if ("/_aegis/status".equals(path)) {
            Map<String, Object> st = new LinkedHashMap<>();
            st.put("sdk", "aegis-sdk-java");
            st.put("version", "6.0.0");
            st.put("mode", cfg.getMode());
            st.put("fail_mode", cfg.getFailMode());
            st.put("service_name", cfg.getServiceName());
            st.put("replica_id", cfg.getReplicaId());
            st.put("ws_connected", engineClient.isWsConnected());
            st.put("active_rules", ruleCache.activeRuleCount());
            st.put("trapped_clients", ruleCache.trappedCount());
            st.put("cache_hits", responseCache.hits());
            st.put("rate_limited", rateLimiter.totalLimited());
            writeJson(res, 200, st);
            return;
        }

        for (String pfx : BYPASS_PREFIXES) {
            if (path.equals(pfx) || path.startsWith(pfx + "/")) {
                res.setHeader("X-Aegis-Replica", cfg.getReplicaId());
                chain.doFilter(req, res);
                return;
            }
        }

        totalRequests.incrementAndGet();
        String reqId = req.getHeader("X-Request-ID");
        if (reqId == null || reqId.isBlank()) reqId = UUID.randomUUID().toString().replace("-", "").substring(0, 16);
        res.setHeader("X-Request-ID", reqId);

        String clientIp = ipResolver.resolve(req);
        String sessionId = extractSessionId(req);
        String userAgent = req.getHeader("User-Agent") != null ? req.getHeader("User-Agent") : "";
        String contentType = req.getContentType() != null ? req.getContentType() : "";
        String headersPreview = RuleCache.extractInspectableHeaders(req);

        BoundedPeekRequestWrapper wrappedReq = new BoundedPeekRequestWrapper(req, cfg.getMaxInspectBytes(), cfg.getTailInspectBytes());
        String bodyText = wrappedReq.getInspectText();
        boolean isAutonomous = "autonomous".equals(cfg.getMode());

        // 1. Trapped attacker silent reroute
        RuleCache.ClientEntry trapped = ruleCache.getTrapped(clientIp, sessionId);
        if (trapped != null && isAutonomous) {
            int st = engineClient.proxyToHoneypot(req, res, trapped.honeypotUrl(), clientIp, sessionId, trapped.reason(), wrappedReq.getPeekedPrefix());
            recordEvent(startNs, clientIp, sessionId, method, path, query, bodyText, userAgent, contentType, wrappedReq.getObservedContentLength(), st, "HONEYPOT", trapped.reason(), "", 0.95, 0.0);
            return;
        }

        // 2. Permanently blocked clients
        RuleCache.ClientEntry blocked = ruleCache.getBlocked(clientIp, sessionId);
        if (blocked != null && isAutonomous) {
            res.setHeader("X-Aegis-Replica", cfg.getReplicaId());
            writeJson(res, 403, Map.of("error", "Forbidden", "message", "Request blocked by AegisOS Autonomous Defense"));
            recordEvent(startNs, clientIp, sessionId, method, path, query, bodyText, userAgent, contentType, wrappedReq.getObservedContentLength(), 403, "BLOCKED", blocked.reason(), "", 1.0, 0.0);
            return;
        }

        // 3. Hot-pushed active Adaptive Immunity rules
        RuleCache.Rule matched = ruleCache.matchRules(path + "?" + query + " " + bodyText);
        if (matched != null && isAutonomous) {
            if ("block".equalsIgnoreCase(matched.action())) {
                res.setHeader("X-Aegis-Replica", cfg.getReplicaId());
                writeJson(res, 403, Map.of("error", "Forbidden", "message", "Blocked by AegisOS Adaptive Immunity", "rule_id", matched.id()));
                recordEvent(startNs, clientIp, sessionId, method, path, query, bodyText, userAgent, contentType, wrappedReq.getObservedContentLength(), 403, "BLOCKED", "Matched " + matched.name(), matched.id(), 1.0, 0.0);
                return;
            }
            if ("honeypot".equalsIgnoreCase(matched.action())) {
                ruleCache.trapClient(clientIp, "Matched " + matched.name(), Duration.ofMinutes(15), ruleCache.getHoneypotUrl());
                int st = engineClient.proxyToHoneypot(req, res, ruleCache.getHoneypotUrl(), clientIp, sessionId, matched.name(), wrappedReq.getPeekedPrefix());
                recordEvent(startNs, clientIp, sessionId, method, path, query, bodyText, userAgent, contentType, wrappedReq.getObservedContentLength(), st, "HONEYPOT", "Matched " + matched.name(), matched.id(), 0.98, 0.0);
                return;
            }
        }

        // 4. Adaptive sliding-window rate limiting
        if (isAutonomous) {
            RateLimiter.CheckResult rl = rateLimiter.check(clientIp);
            if (!rl.allowed()) {
                res.setHeader("Retry-After", String.valueOf(rl.retryAfterSec()));
                res.setHeader("X-Aegis-Decision", "RATE_LIMITED");
                res.setHeader("X-Aegis-Replica", cfg.getReplicaId());
                writeJson(res, 429, Map.of("error", "Too Many Requests", "message", rl.reason(), "retry_after", rl.retryAfterSec()));
                recordEvent(startNs, clientIp, sessionId, method, path, query, bodyText, userAgent, contentType, wrappedReq.getObservedContentLength(), 429, "RATE_LIMITED", rl.reason(), "", 0.65, 0.0);
                return;
            }
        }

        // 5. Synchronous Engine deep inspect with deterministic failMode + local high-confidence fallback
        if (ruleCache.needsDeepInspect(path, query, bodyText, clientIp, userAgent, contentType, headersPreview)) {
            Map<String, Object> inspectPayload = new LinkedHashMap<>();
            inspectPayload.put("client_ip", clientIp);
            inspectPayload.put("session_id", sessionId);
            inspectPayload.put("method", method);
            inspectPayload.put("path", path);
            inspectPayload.put("query_string", truncate(query, cfg.getMaxInspectBytes()));
            inspectPayload.put("body_preview", truncate(bodyText, cfg.getMaxInspectBytes() + cfg.getTailInspectBytes()));
            inspectPayload.put("user_agent", truncate(userAgent, 512));
            inspectPayload.put("headers_preview", headersPreview);
            inspectPayload.put("content_type", contentType);
            inspectPayload.put("content_length", wrappedReq.getObservedContentLength());
            inspectPayload.put("replica_id", cfg.getReplicaId());
            inspectPayload.put("service_name", cfg.getServiceName());

            EngineClient.InspectVerdict verdict = engineClient.inspect(inspectPayload);
            if (verdict == null && isAutonomous) {
                if ("closed".equals(cfg.getFailMode())) {
                    res.setHeader("X-Aegis-Replica", cfg.getReplicaId());
                    res.setHeader("X-Aegis-Decision", "FAIL_CLOSED");
                    writeJson(res, 503, Map.of(
                            "error", "Service Unavailable",
                            "message", "AegisOS Engine unavailable (failMode=closed)",
                            "rule_id", "aegis-fail-closed"
                    ));
                    recordEvent(startNs, clientIp, sessionId, method, path, query, bodyText, userAgent, contentType, wrappedReq.getObservedContentLength(), 503, "BLOCKED", "Engine inspect timeout (failMode=closed)", "aegis-fail-closed", 0.9, 0.0);
                    return;
                }
                String localSig = ruleCache.hasHighConfidenceLocalSignature(path, query, bodyText, userAgent, headersPreview);
                if (localSig != null) {
                    res.setHeader("X-Aegis-Replica", cfg.getReplicaId());
                    res.setHeader("X-Aegis-Decision", "BLOCKED");
                    res.setHeader("X-Aegis-Fallback", "local-signature");
                    writeJson(res, 403, Map.of(
                            "error", "Forbidden",
                            "message", "Blocked by AegisOS Local High-Confidence Fallback (Engine unreachable)",
                            "rule_id", localSig
                    ));
                    recordEvent(startNs, clientIp, sessionId, method, path, query, bodyText, userAgent, contentType, wrappedReq.getObservedContentLength(), 403, "BLOCKED", "Local high-confidence fallback on Engine timeout", localSig, 0.95, 0.0);
                    return;
                }
            }
            if (verdict != null && isAutonomous) {
                switch (verdict.decision()) {
                    case "HONEYPOT" -> {
                        String hpUrl = !verdict.honeypotUrl().isEmpty() ? verdict.honeypotUrl() : ruleCache.getHoneypotUrl();
                        ruleCache.trapClient(clientIp, verdict.reason(), Duration.ofMinutes(15), hpUrl);
                        int st = engineClient.proxyToHoneypot(req, res, hpUrl, clientIp, sessionId, verdict.reason(), wrappedReq.getPeekedPrefix());
                        recordEvent(startNs, clientIp, sessionId, method, path, query, bodyText, userAgent, contentType, wrappedReq.getObservedContentLength(), st, "HONEYPOT", verdict.reason(), verdict.ruleId(), verdict.threatScore(), verdict.mlScore());
                        return;
                    }
                    case "BLOCKED" -> {
                        res.setHeader("X-Aegis-Replica", cfg.getReplicaId());
                        writeJson(res, 403, Map.of("error", "Forbidden", "message", "Blocked by AegisOS Adaptive Immunity", "rule_id", verdict.ruleId()));
                        recordEvent(startNs, clientIp, sessionId, method, path, query, bodyText, userAgent, contentType, wrappedReq.getObservedContentLength(), 403, "BLOCKED", verdict.reason(), verdict.ruleId(), verdict.threatScore(), verdict.mlScore());
                        return;
                    }
                    case "RATE_LIMITED" -> {
                        res.setHeader("Retry-After", "10");
                        res.setHeader("X-Aegis-Decision", "RATE_LIMITED");
                        res.setHeader("X-Aegis-Replica", cfg.getReplicaId());
                        writeJson(res, 429, Map.of("error", "Too Many Requests", "message", verdict.reason()));
                        recordEvent(startNs, clientIp, sessionId, method, path, query, bodyText, userAgent, contentType, wrappedReq.getObservedContentLength(), 429, "RATE_LIMITED", verdict.reason(), "", 0.7, 0.0);
                        return;
                    }
                    default -> {}
                }
            }
        }

        // 6. Safe HTTP GET/HEAD Response Cache
        long cacheTtlMs = isAutonomous ? responseCache.getTtlForRequest(method, path, req) : 0L;
        if (cacheTtlMs > 0) {
            ResponseCache.CachedResponse cached = responseCache.get(method, fullUrl, req);
            if (cached != null) {
                for (Map.Entry<String, String> e : cached.headers().entrySet()) {
                    if (!"content-length".equalsIgnoreCase(e.getKey()) && !"set-cookie".equalsIgnoreCase(e.getKey())) {
                        res.setHeader(e.getKey(), e.getValue());
                    }
                }
                res.setHeader("X-Aegis-Cache", "HIT");
                res.setHeader("X-Aegis-Replica", cfg.getReplicaId());
                res.setStatus(cached.status());
                res.setContentLength(cached.body().length);
                res.getOutputStream().write(cached.body());
                recordEvent(startNs, clientIp, sessionId, method, path, query, bodyText, userAgent, contentType, wrappedReq.getObservedContentLength(), cached.status(), "CACHED", "Safe HTTP cache hit", "", 0.0, 0.0);
                return;
            }
        }

        // 7. Fast-path forward to application controller
        res.setHeader("X-Aegis-Replica", cfg.getReplicaId());
        if (cacheTtlMs > 0) {
            CapturingResponseWrapper capRes = new CapturingResponseWrapper(res, responseCache.getMaxEntryBytes());
            chain.doFilter(wrappedReq, capRes);
            capRes.flushBuffer();
            if (!capRes.isOverflow() && capRes.getStatus() >= 200 && capRes.getStatus() < 300) {
                responseCache.put(method, fullUrl, capRes.getStatus(), capRes.getCapturedHeaders(), capRes.getCapturedBytes(), cacheTtlMs, req);
            }
            recordEvent(startNs, clientIp, sessionId, method, path, query, bodyText, userAgent, contentType, wrappedReq.getObservedContentLength(), capRes.getStatus(), "NORMAL", "", "", 0.0, 0.0);
            return;
        }

        chain.doFilter(wrappedReq, res);
        recordEvent(startNs, clientIp, sessionId, method, path, query, bodyText, userAgent, contentType, wrappedReq.getObservedContentLength(), res.getStatus(), "NORMAL", "", "", 0.0, 0.0);
    }

    private void recordEvent(
            long startNs, String clientIp, String sessionId, String method, String path,
            String query, String bodyText, String userAgent, String contentType, long contentLength,
            int status, String decision, String reason, String ruleId, double threatScore, double mlScore
    ) {
        if (cfg.isDisableBackgroundSync()) return;
        Map<String, Object> ev = new LinkedHashMap<>();
        ev.put("client_ip", clientIp);
        ev.put("session_id", sessionId);
        ev.put("method", method);
        ev.put("path", path);
        ev.put("query_string", truncate(query, 1024));
        ev.put("body_preview", truncate(bodyText, 1024));
        ev.put("user_agent", truncate(userAgent, 256));
        ev.put("content_type", contentType);
        ev.put("content_length", contentLength);
        ev.put("status_code", status);
        ev.put("latency_ms", (System.nanoTime() - startNs) / 1_000_000.0);
        ev.put("decision", decision);
        ev.put("reason", reason);
        ev.put("rule_id", ruleId);
        ev.put("threat_score", threatScore);
        ev.put("ml_score", mlScore);
        ev.put("replica_id", cfg.getReplicaId());
        ev.put("service_name", cfg.getServiceName());
        ev.put("timestamp", System.currentTimeMillis() / 1000.0);
        engineClient.enqueueTelemetry(ev);
    }

    public String renderPrometheusMetrics() {
        String lbl = "service=\"" + cfg.getServiceName() + "\",replica=\"" + cfg.getReplicaId() + "\"";
        return "# TYPE aegis_sdk_requests_total counter\n"
                + "aegis_sdk_requests_total{" + lbl + "} " + totalRequests.get() + "\n"
                + "# TYPE aegis_sdk_cache_hits_total counter\n"
                + "aegis_sdk_cache_hits_total{" + lbl + "} " + responseCache.hits() + "\n"
                + "# TYPE aegis_sdk_cache_memory_bytes gauge\n"
                + "aegis_sdk_cache_memory_bytes{" + lbl + "} " + responseCache.memoryBytes() + "\n"
                + "# TYPE aegis_sdk_rate_limited_total counter\n"
                + "aegis_sdk_rate_limited_total{" + lbl + "} " + rateLimiter.totalLimited() + "\n"
                + "# TYPE aegis_sdk_rule_hits_total counter\n"
                + "aegis_sdk_rule_hits_total{" + lbl + "} " + ruleCache.totalHits() + "\n";
    }

    private static String extractSessionId(HttpServletRequest req) {
        String h = req.getHeader("X-Session-Id");
        if (h != null && !h.isBlank()) return h;
        Cookie[] cookies = req.getCookies();
        if (cookies != null) {
            for (Cookie c : cookies) {
                String n = c.getName().toLowerCase();
                if ("session_id".equals(n) || "sid".equals(n) || "aegis_sid".equals(n)) {
                    return c.getValue() != null ? c.getValue() : "";
                }
            }
        }
        return "";
    }

    private static String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() <= max ? s : s.substring(0, max);
    }

    private static void writeJson(HttpServletResponse res, int status, Map<String, Object> body) throws IOException {
        writeText(res, status, "application/json", MiniJson.encode(body));
    }

    private static void writeText(HttpServletResponse res, int status, String contentType, String text) throws IOException {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        res.setStatus(status);
        res.setContentType(contentType);
        res.setContentLength(bytes.length);
        res.getOutputStream().write(bytes);
    }

    @Override
    public void destroy() { close(); }

    @Override
    public void close() { engineClient.close(); }

    private static final class CapturingResponseWrapper extends HttpServletResponseWrapper {
        private final int maxBytes;
        private final ByteArrayOutputStream buf = new ByteArrayOutputStream();
        private final Map<String, String> capturedHeaders = new LinkedHashMap<>();
        private boolean overflow = false;
        private ServletOutputStream sos;
        private PrintWriter writer;

        CapturingResponseWrapper(HttpServletResponse response, int maxBytes) {
            super(response);
            this.maxBytes = maxBytes;
        }

        @Override public void setHeader(String name, String value) { super.setHeader(name, value); capturedHeaders.put(name.toLowerCase(), value); }
        @Override public void addHeader(String name, String value) { super.addHeader(name, value); capturedHeaders.put(name.toLowerCase(), value); }
        @Override public void setContentType(String type) { super.setContentType(type); capturedHeaders.put("content-type", type); }

        @Override
        public ServletOutputStream getOutputStream() throws IOException {
            if (sos == null) {
                ServletOutputStream orig = super.getOutputStream();
                sos = new ServletOutputStream() {
                    @Override public boolean isReady() { return orig.isReady(); }
                    @Override public void setWriteListener(WriteListener wl) { orig.setWriteListener(wl); }
                    @Override
                    public void write(int b) throws IOException {
                        if (!overflow) {
                            if (buf.size() + 1 <= maxBytes) buf.write(b);
                            else { overflow = true; buf.reset(); }
                        }
                        orig.write(b);
                    }
                    @Override
                    public void write(byte[] b, int off, int len) throws IOException {
                        if (!overflow) {
                            if (buf.size() + len <= maxBytes) buf.write(b, off, len);
                            else { overflow = true; buf.reset(); }
                        }
                        orig.write(b, off, len);
                    }
                };
            }
            return sos;
        }

        @Override
        public PrintWriter getWriter() throws IOException {
            if (writer == null) {
                writer = new PrintWriter(new OutputStreamWriter(getOutputStream(), StandardCharsets.UTF_8), true);
            }
            return writer;
        }

        boolean isOverflow() { return overflow; }
        byte[] getCapturedBytes() { return buf.toByteArray(); }
        Map<String, String> getCapturedHeaders() { return capturedHeaders; }
    }
}
