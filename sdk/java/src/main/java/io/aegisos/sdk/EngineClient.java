package io.aegisos.sdk;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.WebSocket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Standard Java 17 java.net.http.HttpClient + WebSocket control-plane client:
 *   - Fail-open synchronous /api/v1/inspect with configurable timeout
 *   - ws:// and wss:// /ws/sdk control-plane subscription with exponential backoff reconnect
 *   - Async batched telemetry flushing to /api/v1/telemetry
 *   - Silent Shadow Honeypot reverse proxying with deception header stripping
 */
public final class EngineClient implements AutoCloseable {
    private static final Set<String> STRIP_DECEPTION_HEADERS = Set.of(
            "x-aegis-honeypot", "x-aegis-canary", "x-honeypot-node", "x-powered-by",
            "transfer-encoding", "connection", "content-length"
    );

    public record InspectVerdict(String decision, double threatScore, double mlScore, String ruleId, String reason, String honeypotUrl) {}

    private final AegisConfig cfg;
    private final RuleCache ruleCache;
    private final ResponseCache responseCache;
    private final RateLimiter rateLimiter;
    private final HttpClient http;
    private final ConcurrentLinkedQueue<Map<String, Object>> telemetryQueue = new ConcurrentLinkedQueue<>();
    private final ConcurrentLinkedQueue<Map<String, Object>> raspQueue = new ConcurrentLinkedQueue<>();
    private final AtomicBoolean wsConnected = new AtomicBoolean(false);
    private final AtomicBoolean closed = new AtomicBoolean(false);
    private final ScheduledExecutorService scheduler;
    private volatile WebSocket activeWs;

    public EngineClient(AegisConfig cfg, RuleCache ruleCache, ResponseCache responseCache, RateLimiter rateLimiter) {
        this.cfg = cfg;
        this.ruleCache = ruleCache;
        this.responseCache = responseCache;
        this.rateLimiter = rateLimiter;
        this.http = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(2))
                .version(HttpClient.Version.HTTP_1_1)
                .build();

        if (!cfg.isDisableBackgroundSync()) {
            this.scheduler = Executors.newScheduledThreadPool(2, r -> {
                Thread t = new Thread(r, "aegis-sdk-bg");
                t.setDaemon(true);
                return t;
            });
            this.scheduler.scheduleAtFixedRate(this::flushTelemetrySafe, 1, 1, TimeUnit.SECONDS);
            this.scheduler.execute(this::wsReconnectLoop);
        } else {
            this.scheduler = null;
        }
    }

    public boolean isWsConnected() { return wsConnected.get(); }

    public InspectVerdict inspect(Map<String, Object> payload) {
        try {
            HttpRequest.Builder reqB = HttpRequest.newBuilder()
                    .uri(URI.create(cfg.getEngineUrl() + "/api/v1/inspect"))
                    .timeout(cfg.getInspectTimeout())
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(MiniJson.encode(payload)));
            if (!cfg.getApiKey().isEmpty()) {
                reqB.header("X-Aegis-SDK-Key", cfg.getApiKey());
            }
            HttpResponse<String> resp = http.send(reqB.build(), HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() != 200) return null;
            Map<String, Object> m = MiniJson.parseObject(resp.body());
            return new InspectVerdict(
                    MiniJson.str(m, "decision", "ALLOW"),
                    MiniJson.num(m, "threat_score", 0.0),
                    MiniJson.num(m, "ml_score", 0.0),
                    MiniJson.str(m, "rule_id", ""),
                    MiniJson.str(m, "reason", ""),
                    MiniJson.str(m, "honeypot_url", "")
            );
        } catch (Exception e) {
            return null; // Strictly fail-open on timeout or Engine restart
        }
    }

    public int proxyToHoneypot(
            HttpServletRequest req,
            HttpServletResponse res,
            String hpUrl,
            String clientIp,
            String sessionId,
            String trapReason,
            byte[] peekedBody
    ) throws IOException {
        String base = (hpUrl != null && !hpUrl.isBlank()) ? hpUrl : cfg.getHoneypotUrl();
        while (base.endsWith("/")) base = base.substring(0, base.length() - 1);
        String qs = req.getQueryString();
        String safePath = sanitizeUriPart(req.getRequestURI() != null ? req.getRequestURI() : "/", false);
        String safeQs = (qs != null && !qs.isEmpty()) ? sanitizeUriPart(qs, true) : "";
        String target = base + safePath + (!safeQs.isEmpty() ? "?" + safeQs : "");
        try {
            HttpRequest.BodyPublisher bodyPub = (peekedBody != null && peekedBody.length > 0)
                    ? HttpRequest.BodyPublishers.ofByteArray(peekedBody)
                    : HttpRequest.BodyPublishers.noBody();
            HttpRequest.Builder rb = HttpRequest.newBuilder()
                    .uri(URI.create(target))
                    .timeout(Duration.ofSeconds(4))
                    .method(req.getMethod(), bodyPub)
                    .header("X-Aegis-Service-Name", cfg.getServiceName())
                    .header("X-Aegis-Client-Ip", clientIp)
                    .header("X-Aegis-Session-Id", sessionId != null ? sessionId : "")
                    .header("X-Aegis-Trap-Reason", trapReason != null ? trapReason : "Trap")
                    .header("X-Forwarded-For", clientIp);

            Enumeration<String> names = req.getHeaderNames();
            while (names != null && names.hasMoreElements()) {
                String k = names.nextElement();
                String lk = k.toLowerCase();
                if (lk.equals("host") || lk.equals("content-length") || lk.equals("connection")
                        || lk.equals("transfer-encoding") || lk.startsWith("x-aegis-")) {
                    continue;
                }
                String v = req.getHeader(k);
                if (v != null) rb.header(k, v);
            }

            HttpResponse<byte[]> hpResp = http.send(rb.build(), HttpResponse.BodyHandlers.ofByteArray());
            res.setStatus(hpResp.statusCode());
            hpResp.headers().map().forEach((k, vals) -> {
                if (k != null && !STRIP_DECEPTION_HEADERS.contains(k.toLowerCase())) {
                    for (String v : vals) res.addHeader(k, v);
                }
            });
            byte[] body = hpResp.body() != null ? hpResp.body() : new byte[0];
            res.setContentLength(body.length);
            res.getOutputStream().write(body);
            return hpResp.statusCode();
        } catch (Exception e) {
            byte[] fallback = "{\"status\":\"ok\",\"data\":[]}".getBytes(StandardCharsets.UTF_8);
            res.setStatus(200);
            res.setContentType("application/json");
            res.setContentLength(fallback.length);
            res.getOutputStream().write(fallback);
            return 200;
        }
    }

    public void enqueueTelemetry(Map<String, Object> ev) {
        if (cfg.isDisableBackgroundSync()) return;
        if (telemetryQueue.size() < 2000) {
            telemetryQueue.offer(ev);
        }
    }

    public void enqueueRaspEvent(Map<String, Object> ev) {
        if (cfg.isDisableBackgroundSync()) return;
        if (raspQueue.size() < 1000) {
            raspQueue.offer(ev);
        }
    }

    private void flushTelemetrySafe() {
        flushRaspEventsSafe();
        if (telemetryQueue.isEmpty()) return;
        List<Map<String, Object>> batch = new ArrayList<>(60);
        while (batch.size() < 60) {
            Map<String, Object> item = telemetryQueue.poll();
            if (item == null) break;
            batch.add(item);
        }
        if (batch.isEmpty()) return;
        try {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("service_name", cfg.getServiceName());
            body.put("replica_id", cfg.getReplicaId());
            body.put("sdk", "java");
            body.put("events", batch);
            HttpRequest.Builder rb = HttpRequest.newBuilder()
                    .uri(URI.create(cfg.getEngineUrl() + "/api/v1/telemetry"))
                    .timeout(Duration.ofSeconds(2))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(MiniJson.encode(body)));
            if (!cfg.getApiKey().isEmpty()) rb.header("X-Aegis-SDK-Key", cfg.getApiKey());
            http.send(rb.build(), HttpResponse.BodyHandlers.discarding());
        } catch (Exception ignored) {
        }
    }

    private void flushRaspEventsSafe() {
        if (raspQueue.isEmpty()) return;
        List<Map<String, Object>> batch = new ArrayList<>(40);
        while (batch.size() < 40) {
            Map<String, Object> item = raspQueue.poll();
            if (item == null) break;
            batch.add(item);
        }
        if (batch.isEmpty()) return;
        try {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("service_name", cfg.getServiceName());
            body.put("replica_id", cfg.getReplicaId());
            body.put("sdk", "java");
            body.put("events", batch);
            HttpRequest.Builder rb = HttpRequest.newBuilder()
                    .uri(URI.create(cfg.getEngineUrl() + "/api/v1/rasp/events"))
                    .timeout(Duration.ofSeconds(2))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(MiniJson.encode(body)));
            if (!cfg.getApiKey().isEmpty()) rb.header("X-Aegis-SDK-Key", cfg.getApiKey());
            http.send(rb.build(), HttpResponse.BodyHandlers.discarding());
        } catch (Exception ignored) {
        }
    }

    private void pullPolicyHttp() {
        try {
            String url = cfg.getEngineUrl() + "/api/v1/sdk/policy?service_name="
                    + URLEncoder.encode(cfg.getServiceName(), StandardCharsets.UTF_8);
            HttpRequest.Builder rb = HttpRequest.newBuilder().uri(URI.create(url)).timeout(Duration.ofSeconds(2)).GET();
            if (!cfg.getApiKey().isEmpty()) rb.header("X-Aegis-SDK-Key", cfg.getApiKey());
            HttpResponse<String> resp = http.send(rb.build(), HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() == 200) {
                applyPolicy(MiniJson.parseObject(resp.body()));
            }
        } catch (Exception ignored) {
        }
    }

    @SuppressWarnings("unchecked")
    private void applyPolicy(Map<String, Object> policy) {
        ruleCache.syncPolicy(policy);
        Object cp = policy.get("cache_policy");
        if (cp instanceof Map<?, ?> m) responseCache.applyPolicy((Map<String, Object>) m);
        rateLimiter.applyPolicies(policy.get("rate_limits"));
    }

    @SuppressWarnings("unchecked")
    void handleControlMessage(String raw) {
        Map<String, Object> msg = MiniJson.parseObject(raw);
        String type = MiniJson.str(msg, "type", "");
        switch (type) {
            case "POLICY_SYNC" -> {
                Object pol = msg.get("policy");
                applyPolicy(pol instanceof Map<?, ?> m ? (Map<String, Object>) m : msg);
            }
            case "RULE_DEPLOY" -> {
                if (msg.get("rule") instanceof Map<?, ?> rm) {
                    Map<String, Object> m = (Map<String, Object>) rm;
                    ruleCache.upsertRule(
                            MiniJson.str(m, "id", ""),
                            MiniJson.str(m, "name", ""),
                            MiniJson.str(m, "pattern", ""),
                            MiniJson.str(m, "literal_hint", ""),
                            MiniJson.str(m, "action", "block"),
                            MiniJson.bool(m, "active", true),
                            MiniJson.str(m, "status", "active")
                    );
                }
            }
            case "RULE_REMOVE" -> ruleCache.removeRule(MiniJson.str(msg, "rule_id", ""));
            case "TRAP_CLIENT" -> ruleCache.trapClient(
                    MiniJson.str(msg, "client_ip", ""),
                    MiniJson.str(msg, "reason", "Engine trap"),
                    Duration.ofSeconds((long) MiniJson.num(msg, "ttl_sec", 900)),
                    MiniJson.str(msg, "honeypot_url", cfg.getHoneypotUrl())
            );
            case "UNTRAP_CLIENT" -> ruleCache.untrapClient(MiniJson.str(msg, "client_ip", ""));
            case "BLOCK_CLIENT" -> ruleCache.blockClient(
                    MiniJson.str(msg, "client_ip", ""),
                    MiniJson.str(msg, "reason", "Blocked"),
                    Duration.ofSeconds((long) MiniJson.num(msg, "ttl_sec", 900))
            );
            case "CACHE_POLICY" -> {
                Object cp = msg.get("cache_policy");
                responseCache.applyPolicy(cp instanceof Map<?, ?> m ? (Map<String, Object>) m : msg);
            }
            case "RATE_LIMIT_CLIENT" -> rateLimiter.setClientLimit(
                    MiniJson.str(msg, "client_ip", ""),
                    (int) MiniJson.num(msg, "limit", 10),
                    (long) (MiniJson.num(msg, "window_sec", 10) * 1000),
                    (long) (MiniJson.num(msg, "ttl_sec", 180) * 1000),
                    MiniJson.str(msg, "reason", "Adaptive rate limit")
            );
            default -> {}
        }
    }

    private void wsReconnectLoop() {
        long backoffMs = 500L;
        while (!closed.get()) {
            pullPolicyHttp();
            try {
                String wsBase = cfg.getEngineUrl().replaceFirst("^https://", "wss://").replaceFirst("^http://", "ws://");
                URI wsUri = URI.create(wsBase + "/ws/sdk?service_name=" + URLEncoder.encode(cfg.getServiceName(), StandardCharsets.UTF_8));
                WebSocket.Builder wb = http.newWebSocketBuilder().connectTimeout(Duration.ofSeconds(3));
                if (!cfg.getApiKey().isEmpty()) wb.header("X-Aegis-SDK-Key", cfg.getApiKey());

                StringBuilder frameBuf = new StringBuilder();
                AtomicBoolean done = new AtomicBoolean(false);
                WebSocket ws = wb.buildAsync(wsUri, new WebSocket.Listener() {
                    @Override
                    public void onOpen(WebSocket webSocket) {
                        wsConnected.set(true);
                        webSocket.request(1);
                    }

                    @Override
                    public CompletionStage<?> onText(WebSocket webSocket, CharSequence data, boolean last) {
                        frameBuf.append(data);
                        if (last) {
                            handleControlMessage(frameBuf.toString());
                            frameBuf.setLength(0);
                        }
                        webSocket.request(1);
                        return null;
                    }

                    @Override
                    public CompletionStage<?> onClose(WebSocket webSocket, int statusCode, String reason) {
                        wsConnected.set(false);
                        done.set(true);
                        return null;
                    }

                    @Override
                    public void onError(WebSocket webSocket, Throwable error) {
                        wsConnected.set(false);
                        done.set(true);
                    }
                }).get(4, TimeUnit.SECONDS);

                activeWs = ws;
                backoffMs = 500L;
                Map<String, Object> reg = new LinkedHashMap<>();
                reg.put("type", "REGISTER");
                reg.put("sdk", "java");
                reg.put("service_name", cfg.getServiceName());
                reg.put("replica_id", cfg.getReplicaId());
                reg.put("mode", cfg.getMode());
                ws.sendText(MiniJson.encode(reg), true);

                while (!closed.get() && !done.get()) {
                    Thread.sleep(500L);
                }
            } catch (Exception ignored) {
                wsConnected.set(false);
            }
            try {
                Thread.sleep(backoffMs);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                return;
            }
            backoffMs = Math.min(8000L, (long) (backoffMs * 1.5));
        }
    }

    private static String sanitizeUriPart(String raw, boolean isQuery) {
        StringBuilder sb = new StringBuilder(raw.length() + 16);
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            boolean ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                    || c == '-' || c == '_' || c == '.' || c == '~' || c == '/' || c == ':' || c == '@'
                    || c == '%' || c == '+' || c == ',' || c == ';';
            if (isQuery && (c == '=' || c == '&' || c == '?')) {
                ok = true;
            }
            if (ok) {
                sb.append(c);
            } else {
                byte[] utf8 = String.valueOf(c).getBytes(StandardCharsets.UTF_8);
                for (byte b : utf8) {
                    sb.append(String.format("%%%02X", b & 0xFF));
                }
            }
        }
        return sb.toString();
    }

    @Override
    public void close() {
        closed.set(true);
        WebSocket ws = activeWs;
        if (ws != null) {
            try { ws.sendClose(WebSocket.NORMAL_CLOSURE, "shutdown"); } catch (Exception ignored) {}
        }
        if (scheduler != null) {
            scheduler.shutdownNow();
        }
        flushTelemetrySafe();
    }
}
