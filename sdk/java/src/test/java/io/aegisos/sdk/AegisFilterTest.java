package io.aegisos.sdk;

import com.sun.net.httpserver.HttpServer;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.Proxy;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.Collections;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class AegisFilterTest {
    private static HttpServer mockEngine;
    private static HttpServer mockHoneypot;
    private static String engineUrl;
    private static String honeypotUrl;

    @BeforeAll
    static void startMockServers() throws Exception {
        mockEngine = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        mockEngine.createContext("/api/v1/inspect", ex -> {
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8).toLowerCase();
            String resp;
            if (body.contains("union select")) {
                resp = "{\"decision\":\"BLOCKED\",\"threat_score\":0.98,\"rule_id\":\"builtin-sqli-union\",\"reason\":\"SQLi UNION detected\"}";
            } else if (body.contains("<script>")) {
                resp = "{\"decision\":\"HONEYPOT\",\"threat_score\":0.95,\"rule_id\":\"builtin-xss\",\"reason\":\"XSS trapped\",\"honeypot_url\":\"" + honeypotUrl + "\"}";
            } else {
                resp = "{\"decision\":\"ALLOW\",\"threat_score\":0.02}";
            }
            byte[] out = resp.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(200, out.length);
            try (OutputStream os = ex.getResponseBody()) { os.write(out); }
        });
        mockEngine.start();
        engineUrl = "http://127.0.0.1:" + mockEngine.getAddress().getPort();

        mockHoneypot = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        mockHoneypot.createContext("/", ex -> {
            byte[] out = "{\"status\":\"ok\",\"items\":[{\"id\":\"canary_1\"}]}".getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.getResponseHeaders().add("X-Aegis-Honeypot", "should-be-stripped");
            ex.sendResponseHeaders(200, out.length);
            try (OutputStream os = ex.getResponseBody()) { os.write(out); }
        });
        mockHoneypot.start();
        honeypotUrl = "http://127.0.0.1:" + mockHoneypot.getAddress().getPort();
    }

    @AfterAll
    static void stopMockServers() {
        if (mockEngine != null) mockEngine.stop(0);
        if (mockHoneypot != null) mockHoneypot.stop(0);
    }

    @Test
    void testAntiIpSpoofingAndTrustedCidrResolution() {
        IpResolver strict = new IpResolver(false, List.of("10.0.0.0/8"));
        HttpServletRequest spoofed = mockRequest("GET", "/api/items", "", "198.51.100.10",
                Map.of("X-Forwarded-For", "1.2.3.4", "X-Aegis-Client-Ip", "5.6.7.8"), new byte[0]);
        assertEquals("198.51.100.10", strict.resolve(spoofed));

        IpResolver trusted = new IpResolver(true, List.of("10.0.0.0/8", "172.16.0.0/12"));
        HttpServletRequest viaProxy = mockRequest("GET", "/api/items", "", "10.0.0.5",
                Map.of("X-Forwarded-For", "9.9.9.9, 203.0.113.44, 172.16.0.9"), new byte[0]);
        assertEquals("203.0.113.44", trusted.resolve(viaProxy));
    }

    @Test
    void testDualWindow136KBPaddedAttackCaughtAnd15MBBenignUploadIntact() throws Exception {
        AegisConfig cfg = AegisConfig.builder()
                .engineUrl(engineUrl)
                .honeypotUrl(honeypotUrl)
                .apiKey("test-key")
                .serviceName("java-orders")
                .maxInspectBytes(131072)
                .tailInspectBytes(16384)
                .inspectTimeout(Duration.ofSeconds(2))
                .disableBackgroundSync(true)
                .build();

        try (AegisFilter filter = new AegisFilter(cfg)) {
            // 1. 136 KB padded JSON payload with trailing SQLi at byte 132,000 -> caught synchronously!
            byte[] paddedAttack = ("{\"pad\":\"" + "A".repeat(132000) + "\",\"q\":\"' UNION SELECT 1,2--\"}")
                    .getBytes(StandardCharsets.UTF_8);
            MockResHolder res1 = new MockResHolder();
            AtomicInteger downstreamHits = new AtomicInteger();
            FilterChain chain = (req, res) -> downstreamHits.incrementAndGet();

            filter.doFilter(
                    mockRequest("POST", "/api/search", "", "203.0.113.7", Map.of("Content-Type", "application/json"), paddedAttack),
                    res1.proxy(),
                    chain
            );
            assertEquals(403, res1.status);
            assertEquals(0, downstreamHits.get(), "Blocked padded attack must never reach controller");

            // 2. 1.5 MB benign JSON upload -> arrives byte-for-byte SHA-256 intact!
            byte[] bigBenign = ("{\"payload\":\"" + "hello_java_".repeat(140000) + "\"}").getBytes(StandardCharsets.UTF_8);
            String expectedSha = sha256(bigBenign);
            AtomicReference<String> receivedSha = new AtomicReference<>();
            AtomicInteger receivedLen = new AtomicInteger();
            MockResHolder res2 = new MockResHolder();

            filter.doFilter(
                    mockRequest("POST", "/api/upload", "", "203.0.113.8", Map.of("Content-Type", "application/json"), bigBenign),
                    res2.proxy(),
                    (req, res) -> {
                        byte[] got = req.getInputStream().readAllBytes();
                        receivedLen.set(got.length);
                        receivedSha.set(sha256(got));
                        ((HttpServletResponse) res).setStatus(200);
                    }
            );
            assertEquals(200, res2.status);
            assertEquals(bigBenign.length, receivedLen.get());
            assertEquals(expectedSha, receivedSha.get());
        }
    }

    @Test
    void testSafeCacheHoneypotStrippingRateLimitAndStatus() throws Exception {
        AegisConfig cfg = AegisConfig.builder()
                .engineUrl(engineUrl)
                .honeypotUrl(honeypotUrl)
                .serviceName("java-catalog")
                .defaultRateLimitRpm(100)
                .inspectTimeout(Duration.ofSeconds(2))
                .disableBackgroundSync(true)
                .build();

        try (AegisFilter filter = new AegisFilter(cfg)) {
            filter.getResponseCache().setEmergencyMode(true, 30_000L);

            // Public GET populates cache then hits
            AtomicInteger calls = new AtomicInteger();
            FilterChain catalogChain = (req, res) -> {
                calls.incrementAndGet();
                HttpServletResponse hr = (HttpServletResponse) res;
                hr.setStatus(200);
                hr.setContentType("application/json");
                hr.getOutputStream().write("{\"items\":[1,2,3]}".getBytes(StandardCharsets.UTF_8));
            };

            MockResHolder r1 = new MockResHolder();
            filter.doFilter(mockRequest("GET", "/api/catalog", "", "10.0.0.1", Map.of(), new byte[0]), r1.proxy(), catalogChain);
            assertEquals(200, r1.status);
            assertEquals(1, calls.get());

            MockResHolder r2 = new MockResHolder();
            filter.doFilter(mockRequest("GET", "/api/catalog", "", "10.0.0.1", Map.of(), new byte[0]), r2.proxy(), catalogChain);
            assertEquals(200, r2.status);
            assertEquals("HIT", r2.headers.get("X-Aegis-Cache"));
            assertEquals(1, calls.get());

            // Request with Authorization header MUST NEVER hit public cache!
            MockResHolder rAuth = new MockResHolder();
            filter.doFilter(
                    mockRequest("GET", "/api/catalog", "", "10.0.0.1", Map.of("Authorization", "Bearer private-jwt"), new byte[0]),
                    rAuth.proxy(),
                    catalogChain
            );
            assertEquals(2, calls.get());
            assertNotEquals("HIT", rAuth.headers.get("X-Aegis-Cache"));

            // XSS routed silently to Shadow Honeypot with deception header stripped!
            MockResHolder rHp = new MockResHolder();
            filter.doFilter(
                    mockRequest("GET", "/api/search", "q=<script>alert(1)</script>", "198.51.100.99", Map.of(), new byte[0]),
                    rHp.proxy(),
                    (req, res) -> fail("XSS attacker should be diverted to Shadow Honeypot")
            );
            assertEquals(200, rHp.status);
            assertTrue(rHp.bodyString().contains("canary_1"));
            assertFalse(rHp.headers.containsKey("X-Aegis-Honeypot"));

            // Rate limiter enforces 429
            filter.getRateLimiter().setClientLimit("198.51.100.77", 1, 60_000L, 60_000L, "Burst limit");
            MockResHolder rl1 = new MockResHolder();
            filter.doFilter(mockRequest("GET", "/api/ping", "", "198.51.100.77", Map.of(), new byte[0]), rl1.proxy(), (q, s) -> ((HttpServletResponse) s).setStatus(200));
            assertEquals(200, rl1.status);
            MockResHolder rl2 = new MockResHolder();
            filter.doFilter(mockRequest("GET", "/api/ping", "", "198.51.100.77", Map.of(), new byte[0]), rl2.proxy(), (q, s) -> ((HttpServletResponse) s).setStatus(200));
            assertEquals(429, rl2.status);

            // Status & Prometheus metrics endpoints
            MockResHolder stRes = new MockResHolder();
            filter.doFilter(mockRequest("GET", "/_aegis/status", "", "127.0.0.1", Map.of(), new byte[0]), stRes.proxy(), (q, s) -> {});
            assertEquals(200, stRes.status);
            assertTrue(stRes.bodyString().contains("aegis-sdk-java"));
            assertTrue(stRes.bodyString().contains("6.0.0"));

            MockResHolder metRes = new MockResHolder();
            filter.doFilter(mockRequest("GET", "/_aegis/metrics", "", "127.0.0.1", Map.of(), new byte[0]), metRes.proxy(), (q, s) -> {});
            assertTrue(metRes.bodyString().contains("aegis_sdk_requests_total"));
        }
    }

    @Test
    void testHeadersPreviewParityAndDeterministicFailModeFallback() throws Exception {
        // 1. ExtractInspectableHeaders produces space-separated headers and strips Authorization/X-Aegis-*
        HttpServletRequest hdrReq = mockRequest(
                "GET", "/api/items", "", "10.0.0.5",
                Map.of(
                        "Authorization", "Bearer top-secret",
                        "X-Aegis-Sdk-Key", "secret-key",
                        "X-Custom-Probe", "hello-world",
                        "Cookie", "theme=dark"
                ),
                new byte[0]
        );
        String preview = RuleCache.extractInspectableHeaders(hdrReq);
        assertFalse(preview.contains("top-secret"));
        assertFalse(preview.contains("secret-key"));
        assertFalse(preview.contains("\n"));
        assertTrue(preview.contains("x-custom-probe:hello-world"));
        assertTrue(preview.contains("cookie:theme=dark"));

        // 2. Engine unreachable: failMode=open allows benign /api/login AND blocks high-confidence SQLi locally!
        String deadEngine = "http://127.0.0.1:1";
        AegisConfig openCfg = AegisConfig.builder()
                .engineUrl(deadEngine)
                .serviceName("java-open")
                .inspectTimeout(Duration.ofMillis(50))
                .failMode("open")
                .disableBackgroundSync(true)
                .build();
        try (AegisFilter fOpen = new AegisFilter(openCfg)) {
            MockResHolder rLogin = new MockResHolder();
            fOpen.doFilter(mockRequest("GET", "/api/login", "", "10.0.0.1", Map.of(), new byte[0]), rLogin.proxy(), (q, s) -> ((HttpServletResponse) s).setStatus(200));
            assertEquals(200, rLogin.status);

            MockResHolder rSqli = new MockResHolder();
            fOpen.doFilter(mockRequest("GET", "/api/items", "q=' UNION SELECT 1,2--", "10.0.0.1", Map.of(), new byte[0]), rSqli.proxy(), (q, s) -> ((HttpServletResponse) s).setStatus(200));
            assertEquals(403, rSqli.status);
            assertEquals("local-signature", rSqli.headers.get("X-Aegis-Fallback"));
        }

        // 3. Engine unreachable: failMode=closed returns 503 FAIL_CLOSED even on benign /api/login!
        AegisConfig closedCfg = AegisConfig.builder()
                .engineUrl(deadEngine)
                .serviceName("java-closed")
                .inspectTimeout(Duration.ofMillis(50))
                .failMode("closed")
                .disableBackgroundSync(true)
                .build();
        try (AegisFilter fClosed = new AegisFilter(closedCfg)) {
            MockResHolder rClosed = new MockResHolder();
            fClosed.doFilter(mockRequest("GET", "/api/login", "", "10.0.0.1", Map.of(), new byte[0]), rClosed.proxy(), (q, s) -> ((HttpServletResponse) s).setStatus(200));
            assertEquals(503, rClosed.status);
            assertEquals("FAIL_CLOSED", rClosed.headers.get("X-Aegis-Decision"));
        }
    }

    private static String sha256(byte[] b) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static HttpServletRequest mockRequest(String method, String path, String query, String remoteAddr, Map<String, String> hdrs, byte[] body) {
        Map<String, String> lowerHdrs = new HashMap<>();
        hdrs.forEach((k, v) -> lowerHdrs.put(k.toLowerCase(), v));
        ByteArrayInputStream bais = new ByteArrayInputStream(body);
        ServletInputStream sis = new ServletInputStream() {
            @Override public int read() { return bais.read(); }
            @Override public int read(byte[] b, int off, int len) { return bais.read(b, off, len); }
            @Override public boolean isFinished() { return bais.available() == 0; }
            @Override public boolean isReady() { return true; }
            @Override public void setReadListener(ReadListener rl) {}
        };
        return (HttpServletRequest) Proxy.newProxyInstance(
                HttpServletRequest.class.getClassLoader(),
                new Class<?>[]{HttpServletRequest.class},
                (proxy, m, args) -> switch (m.getName()) {
                    case "getMethod" -> method;
                    case "getRequestURI" -> path;
                    case "getQueryString" -> query.isEmpty() ? null : query;
                    case "getRemoteAddr" -> remoteAddr;
                    case "getContentType" -> lowerHdrs.get("content-type");
                    case "getContentLengthLong" -> (long) body.length;
                    case "getContentLength" -> body.length;
                    case "getCharacterEncoding" -> "UTF-8";
                    case "getHeader" -> lowerHdrs.get(String.valueOf(args[0]).toLowerCase());
                    case "getHeaderNames" -> Collections.enumeration(hdrs.keySet());
                    case "getCookies" -> null;
                    case "getInputStream" -> sis;
                    default -> null;
                }
        );
    }

    private static final class MockResHolder {
        int status = 200;
        final Map<String, String> headers = new LinkedHashMap<>();
        final ByteArrayOutputStream out = new ByteArrayOutputStream();

        String bodyString() { return out.toString(StandardCharsets.UTF_8); }

        HttpServletResponse proxy() {
            ServletOutputStream sos = new ServletOutputStream() {
                @Override public boolean isReady() { return true; }
                @Override public void setWriteListener(WriteListener wl) {}
                @Override public void write(int b) { out.write(b); }
                @Override public void write(byte[] b, int off, int len) { out.write(b, off, len); }
            };
            return (HttpServletResponse) Proxy.newProxyInstance(
                    HttpServletResponse.class.getClassLoader(),
                    new Class<?>[]{HttpServletResponse.class},
                    (p, m, args) -> switch (m.getName()) {
                        case "setStatus" -> { status = (Integer) args[0]; yield null; }
                        case "getStatus" -> status;
                        case "setHeader", "addHeader" -> { headers.put(String.valueOf(args[0]), String.valueOf(args[1])); yield null; }
                        case "setContentType" -> { headers.put("Content-Type", String.valueOf(args[0])); yield null; }
                        case "setContentLength" -> { headers.put("Content-Length", String.valueOf(args[0])); yield null; }
                        case "getOutputStream" -> sos;
                        case "flushBuffer" -> null;
                        default -> null;
                    }
            );
        }
    }
}
