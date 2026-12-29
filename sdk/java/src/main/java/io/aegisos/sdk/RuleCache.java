package io.aegisos.sdk;

import jakarta.servlet.http.HttpServletRequest;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Enumeration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Pattern;

/**
 * Thread-safe local RuleCache with fast-path ASCII trigger pre-screening,
 * space-separated inspectable header extraction, multi-pass anti-evasion canonicalization,
 * deterministic local fallback signature matching, and dynamic hot-pushed rules/traps.
 */
public final class RuleCache {
    private static final Set<String> SKIP_INSPECT_HEADERS = Set.of(
            "host", "connection", "content-length", "content-type",
            "accept", "accept-encoding", "accept-language",
            "authorization", "proxy-authorization", "cache-control",
            "pragma", "upgrade", "sec-fetch-site", "sec-fetch-mode",
            "sec-fetch-dest", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
            "x-forwarded-for", "x-forwarded-proto", "x-forwarded-host",
            "x-real-ip", "x-request-id", "x-aegis-client-ip",
            "x-aegis-sdk-key", "x-aegis-admin-key", "x-api-key", "user-agent"
    );
    public record Rule(String id, String name, String pattern, String literalHint, String action, Pattern compiled) {}
    public record ClientEntry(String reason, String honeypotUrl, long expiresAtMs) {}

    private static final Pattern SQLI_RE = Pattern.compile(
            "(?i)(?:'|\"|\\))\\s*(?:or|and)\\s+(?:'?\\d|true\\b|'[^']{1,12}'\\s*=)"
                    + "|\\bunion\\s+(?:all\\s+|distinct\\s+)?select\\b"
                    + "|;\\s*(?:drop|truncate|alter|delete\\s+from|insert\\s+into|declare\\s+@|exec\\s+master\\.)"
                    + "|\\b(?:xp_cmdshell|sp_executesql|sleep|pg_sleep|benchmark|extractvalue|updatexml|load_file)\\s*\\("
                    + "|waitfor\\s+delay|into\\s+(?:outfile|dumpfile)|sqlite_master|information_schema|pg_catalog"
    );
    private static final Pattern XSS_RE = Pattern.compile(
            "(?i)<\\s*(?:script|iframe|object|embed|svg|img|math|body|details)\\b"
                    + "|(?:^|[\\s/'\"<>(\\*;\\\\])on[a-z]{3,20}\\s*="
                    + "|(?:javascript|vbscript)\\s*:\\s*(?:alert|confirm|prompt|eval|void|document|window|fetch)"
                    + "|data\\s*:\\s*(?:text/html|image/svg\\+xml)"
                    + "|\\b(?:alert|confirm|prompt)\\s*\\(|\\beval\\s*\\(\\s*atob\\s*\\("
    );
    private static final Pattern LFI_CMD_MISC_RE = Pattern.compile(
            "(?i)(?:\\.\\./|\\.\\.\\\\){2}|\\.\\.;/|/etc/(?:passwd|shadow|hosts)|/proc/self/|windows[/\\\\]win\\.ini|boot\\.ini|web-inf[/\\\\]web\\.xml"
                    + "|169\\.254\\.169\\.254|metadata\\.google\\.internal|\\$\\{\\s*jndi:|__proto__|constructor\\.prototype"
                    + "|<!\\s*(?:doctype|entity)\\b|<!--\\s*#(?:exec|include)|\\{\\{\\s*(?:config|self|request|\\d+\\s*[*+\\-/]\\s*\\d+)"
                    + "|(?:;|\\|\\||&&|\\|)\\s*(?:cat|ls|id|whoami|uname|curl|wget|nc|bash|sh|powershell)\\b"
                    + "|[\"']?\\$(?:where|ne|gt|gte|lt|lte|regex|expr)[\"']?\\s*[:=]|class\\.module\\.classloader|!!python/object"
    );
    private static final Pattern SCANNER_UA_RE = Pattern.compile(
            "(?i)sqlmap|nikto|acunetix|nessus|masscan|hydra|dirbuster|nuclei|wfuzz|gobuster|ffuf|oastify"
    );
    private static final Pattern SENSITIVE_PATH_RE = Pattern.compile(
            "(?i)^/(?:api/(?:v\\d+/)?)?(?:login|signin|auth|admin|token|register|password)"
    );

    private volatile String honeypotUrl;
    private final ConcurrentHashMap<String, Rule> rules = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, ClientEntry> trapped = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, ClientEntry> blocked = new ConcurrentHashMap<>();
    private final AtomicLong hits = new AtomicLong();

    public RuleCache(String honeypotUrl) {
        this.honeypotUrl = honeypotUrl != null ? honeypotUrl : "http://honeypot:5000";
    }

    public String getHoneypotUrl() { return honeypotUrl; }

    public void setHoneypotUrl(String url) {
        if (url != null && !url.isBlank()) {
            this.honeypotUrl = url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
        }
    }

    public void upsertRule(String id, String name, String pattern, String literalHint, String action, boolean active, String status) {
        if (id == null || id.isBlank()) return;
        if (!active || (status != null && !status.isBlank() && !"active".equalsIgnoreCase(status))) {
            rules.remove(id);
            return;
        }
        if (pattern == null || pattern.isBlank()) return;
        try {
            Pattern compiled = Pattern.compile(pattern, Pattern.CASE_INSENSITIVE);
            String hint = literalHint != null ? literalHint.toLowerCase() : "";
            rules.put(id, new Rule(id, name != null ? name : id, pattern, hint, action != null ? action : "block", compiled));
        } catch (Exception ignored) {
        }
    }

    public void removeRule(String id) {
        if (id != null) rules.remove(id);
    }

    public void trapClient(String ip, String reason, Duration ttl, String hpUrl) {
        if (ip == null || ip.isBlank()) return;
        long ttlMs = ttl != null && !ttl.isZero() && !ttl.isNegative() ? ttl.toMillis() : 900_000L;
        String target = (hpUrl != null && !hpUrl.isBlank()) ? hpUrl : this.honeypotUrl;
        trapped.put(ip, new ClientEntry(reason != null ? reason : "Trapped", target, System.currentTimeMillis() + ttlMs));
    }

    public void untrapClient(String ip) {
        if (ip != null) {
            trapped.remove(ip);
            blocked.remove(ip);
        }
    }

    public void blockClient(String ip, String reason, Duration ttl) {
        if (ip == null || ip.isBlank()) return;
        long ttlMs = ttl != null && !ttl.isZero() && !ttl.isNegative() ? ttl.toMillis() : 900_000L;
        blocked.put(ip, new ClientEntry(reason != null ? reason : "Blocked", "", System.currentTimeMillis() + ttlMs));
    }

    public ClientEntry getTrapped(String ip, String sid) {
        long now = System.currentTimeMillis();
        for (String k : new String[]{ip, sid}) {
            if (k == null || k.isBlank()) continue;
            ClientEntry e = trapped.get(k);
            if (e != null && e.expiresAtMs() > now) return e;
            if (e != null) trapped.remove(k);
        }
        return null;
    }

    public ClientEntry getBlocked(String ip, String sid) {
        long now = System.currentTimeMillis();
        for (String k : new String[]{ip, sid}) {
            if (k == null || k.isBlank()) continue;
            ClientEntry e = blocked.get(k);
            if (e != null && e.expiresAtMs() > now) return e;
            if (e != null) blocked.remove(k);
        }
        return null;
    }

    @SuppressWarnings("unchecked")
    public void syncPolicy(Map<String, Object> policy) {
        if (policy == null) return;
        setHoneypotUrl(MiniJson.str(policy, "honeypot_url", this.honeypotUrl));
        Object rulesObj = policy.get("rules");
        if (rulesObj instanceof List<?> list) {
            rules.clear();
            for (Object item : list) {
                if (item instanceof Map<?, ?> rm) {
                    Map<String, Object> m = (Map<String, Object>) rm;
                    upsertRule(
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
        }
        Object trappedObj = policy.get("trapped_clients");
        if (trappedObj instanceof List<?> tList) {
            trapped.clear();
            for (Object item : tList) {
                if (item instanceof Map<?, ?> tm) {
                    Map<String, Object> m = (Map<String, Object>) tm;
                    if (MiniJson.bool(m, "active", true)) {
                        trapClient(
                                MiniJson.str(m, "client_ip", ""),
                                MiniJson.str(m, "reason", "Trapped"),
                                Duration.ofSeconds((long) MiniJson.num(m, "ttl_sec", 900)),
                                MiniJson.str(m, "honeypot_url", this.honeypotUrl)
                        );
                    }
                }
            }
        }
    }

    public static String canonicalizeLight(String input) {
        if (input == null || input.isEmpty()) return "";
        if (input.indexOf('%') < 0 && input.indexOf('+') < 0 && input.indexOf("/*") < 0 && input.indexOf('\0') < 0) {
            return input;
        }
        String cur = input;
        for (int pass = 0; pass < 3; pass++) {
            if (cur.indexOf('%') < 0 && cur.indexOf('+') < 0) break;
            try {
                String dec = URLDecoder.decode(cur, StandardCharsets.UTF_8);
                if (dec.equals(cur)) break;
                cur = dec;
            } catch (Exception e) {
                break;
            }
        }
        if (cur.indexOf('\0') >= 0) cur = cur.replace("\0", "");
        if (cur.contains("/*") && cur.contains("*/")) {
            cur = cur.replaceAll("/\\*[^*]{0,200}\\*/", " ");
        }
        return cur;
    }

    public Rule matchRules(String blob) {
        if (rules.isEmpty() || blob == null || blob.isEmpty()) return null;
        String canon = canonicalizeLight(blob);
        String lowCanon = canon.toLowerCase();
        String lowRaw = blob.toLowerCase();
        for (Rule r : rules.values()) {
            String h = r.literalHint();
            if (h.isEmpty() || lowCanon.contains(h) || lowRaw.contains(h)) {
                if (r.compiled().matcher(canon).find() || (!canon.equals(blob) && r.compiled().matcher(blob).find())) {
                    hits.incrementAndGet();
                    return r;
                }
            }
        }
        return null;
    }

    /**
     * Collects non-auth, non-standard HTTP headers (Cookies, Referer, custom X-*) as a
     * space-separated preview capped at 2 KB (exact parity with Node, Python, Go, and Gateway).
     */
    public static String extractInspectableHeaders(HttpServletRequest req) {
        if (req == null) return "";
        Enumeration<String> names = req.getHeaderNames();
        if (names == null) return "";
        StringBuilder sb = new StringBuilder(256);
        while (names.hasMoreElements()) {
            String rawKey = names.nextElement();
            if (rawKey == null) continue;
            String lk = rawKey.toLowerCase();
            if (SKIP_INSPECT_HEADERS.contains(lk) || lk.startsWith("x-aegis-")) continue;
            String val = req.getHeader(rawKey);
            if (val == null || val.isEmpty()) continue;
            if (sb.length() > 0) sb.append(' ');
            sb.append(lk).append(':').append(val.replace('\r', ' ').replace('\n', ' '));
            if (sb.length() >= 2048) break;
        }
        return sb.length() > 2048 ? sb.substring(0, 2048) : sb.toString();
    }

    /**
     * Returns a deterministic local rule ID ONLY when a high-confidence attack signature matched
     * locally (never on ambiguous path heuristics like /login or /graphql), enabling safe local
     * fallback blocking when Engine /api/v1/inspect times out even in failMode="open".
     */
    public String hasHighConfidenceLocalSignature(
            String path, String query, String bodyText, String userAgent, String headersPreview
    ) {
        if (userAgent != null && !userAgent.isEmpty() && SCANNER_UA_RE.matcher(userAgent).find()) {
            return "local-fallback-scanner-ua";
        }
        StringBuilder sb = new StringBuilder();
        if (path != null) sb.append(path);
        if (query != null && !query.isEmpty()) sb.append('?').append(query);
        if (bodyText != null && !bodyText.isEmpty()) sb.append(' ').append(bodyText);
        if (headersPreview != null && !headersPreview.isEmpty()) sb.append(' ').append(headersPreview);
        String combined = sb.toString();
        if (!hasTriggerChars(combined)) return null;
        String hit = matchCategory(combined);
        if (hit != null) return hit;
        String canon = canonicalizeLight(combined);
        return !canon.equals(combined) ? matchCategory(canon) : null;
    }

    public boolean needsDeepInspect(String path, String query, String bodyText, String clientIp, String userAgent, String contentType) {
        return needsDeepInspect(path, query, bodyText, clientIp, userAgent, contentType, "");
    }

    public boolean needsDeepInspect(
            String path, String query, String bodyText, String clientIp, String userAgent, String contentType, String headersPreview
    ) {
        if (getTrapped(clientIp, "") != null) return true;
        if (userAgent != null && !userAgent.isEmpty() && SCANNER_UA_RE.matcher(userAgent).find()) return true;
        if (path != null && SENSITIVE_PATH_RE.matcher(path).find()) return true;
        if (contentType != null) {
            String ctLow = contentType.toLowerCase();
            if (ctLow.startsWith("application/grpc") || ctLow.startsWith("application/graphql")) return true;
        }
        if (path != null && path.toLowerCase().contains("graphql")) return true;

        StringBuilder sb = new StringBuilder();
        if (path != null) sb.append(path);
        if (query != null && !query.isEmpty()) sb.append('?').append(query);
        if (bodyText != null && !bodyText.isEmpty()) sb.append(' ').append(bodyText);
        if (headersPreview != null && !headersPreview.isEmpty()) sb.append(' ').append(headersPreview);
        String combined = sb.toString();

        if (!hasTriggerChars(combined)) return false;
        if (matchesSuspicious(combined)) return true;
        String canon = canonicalizeLight(combined);
        return !canon.equals(combined) && matchesSuspicious(canon);
    }

    private static String matchCategory(String s) {
        if (SQLI_RE.matcher(s).find()) return "local-fallback-sqli";
        if (XSS_RE.matcher(s).find()) return "local-fallback-xss";
        if (LFI_CMD_MISC_RE.matcher(s).find()) return "local-fallback-owasp";
        return null;
    }

    private static boolean hasTriggerChars(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\'' || c == '"' || c == '<' || c == '>' || c == ';' || c == '|' || c == '`'
                    || c == '$' || c == '{' || c == '(' || c == '\\' || c == '%' || c == '\r' || c == '\n') {
                return true;
            }
        }
        return s.contains("..") || s.contains("/*") || s.contains("__") || s.contains("etc/") || s.contains("169.254");
    }

    private static boolean matchesSuspicious(String s) {
        return SQLI_RE.matcher(s).find() || XSS_RE.matcher(s).find() || LFI_CMD_MISC_RE.matcher(s).find();
    }

    public int activeRuleCount() { return rules.size(); }
    public int trappedCount() { return trapped.size(); }
    public long totalHits() { return hits.get(); }
}
