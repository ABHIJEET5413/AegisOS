package io.aegisos.sdk;

import java.net.InetAddress;
import java.time.Duration;
import java.util.Collections;
import java.util.List;

/**
 * Immutable configuration for the AegisOS v5.0 Java / Spring Boot SDK.
 * Secure defaults: trustProxy=false, 128 KB head + 16 KB tail inspection, 200ms fail-open timeout.
 */
public final class AegisConfig {
    public static final int DEFAULT_HEAD_INSPECT_BYTES = 131072; // 128 KB
    public static final int DEFAULT_TAIL_INSPECT_BYTES = 16384;  // 16 KB
    public static final int MAX_HEAD_INSPECT_BYTES = 262144;     // 256 KB

    private final String engineUrl;
    private final String apiKey;
    private final String serviceName;
    private final String replicaId;
    private final String mode; // autonomous | monitor | shadow
    private final String honeypotUrl;
    private final boolean trustProxy;
    private final List<String> trustedProxies;
    private final int maxInspectBytes;
    private final int tailInspectBytes;
    private final Duration inspectTimeout;
    private final String failMode; // open | closed
    private final int defaultRateLimitRpm;
    private final int maxCacheEntries;
    private final int maxCacheEntryBytes;
    private final int maxCacheMemoryBytes;
    private final boolean disableBackgroundSync;

    private AegisConfig(Builder b) {
        this.engineUrl = trimSlash(nonEmpty(b.engineUrl, envOr("AEGIS_ENGINE_URL", "http://engine:9000")));
        this.apiKey = b.apiKey != null ? b.apiKey : envOr("AEGIS_SDK_API_KEY", "");
        this.serviceName = nonEmpty(b.serviceName, envOr("AEGIS_SERVICE_NAME", "default"));
        this.replicaId = nonEmpty(b.replicaId, envOr("AEGIS_REPLICA_ID", defaultHostname()));
        this.mode = nonEmpty(b.mode, envOr("AEGIS_MODE", "autonomous")).toLowerCase();
        this.honeypotUrl = trimSlash(nonEmpty(b.honeypotUrl, envOr("AEGIS_HONEYPOT_URL", "http://honeypot:5000")));
        this.trustProxy = b.trustProxy;
        this.trustedProxies = b.trustedProxies != null ? List.copyOf(b.trustedProxies) : Collections.emptyList();
        int head = b.maxInspectBytes > 0 ? b.maxInspectBytes : DEFAULT_HEAD_INSPECT_BYTES;
        this.maxInspectBytes = Math.min(MAX_HEAD_INSPECT_BYTES, Math.max(1024, head));
        int tail = b.tailInspectBytes >= 0 ? b.tailInspectBytes : DEFAULT_TAIL_INSPECT_BYTES;
        this.tailInspectBytes = Math.min(65536, tail);
        this.inspectTimeout = b.inspectTimeout != null ? b.inspectTimeout : Duration.ofMillis(200);
        String rawFm = nonEmpty(b.failMode, envOr("AEGIS_FAIL_MODE", "open")).toLowerCase();
        this.failMode = "closed".equals(rawFm) ? "closed" : "open";
        this.defaultRateLimitRpm = b.defaultRateLimitRpm > 0 ? b.defaultRateLimitRpm : 600;
        this.maxCacheEntries = b.maxCacheEntries > 0 ? b.maxCacheEntries : 1000;
        this.maxCacheEntryBytes = b.maxCacheEntryBytes > 0 ? b.maxCacheEntryBytes : 256 * 1024;
        this.maxCacheMemoryBytes = b.maxCacheMemoryBytes > 0 ? b.maxCacheMemoryBytes : 32 * 1024 * 1024;
        this.disableBackgroundSync = b.disableBackgroundSync;
    }

    public static Builder builder() { return new Builder(); }

    private static String envOr(String key, String def) {
        String v = System.getenv(key);
        return (v != null && !v.isBlank()) ? v.trim() : def;
    }

    private static String nonEmpty(String v, String fallback) {
        return (v != null && !v.isBlank()) ? v.trim() : fallback;
    }

    private static String trimSlash(String s) {
        while (s.endsWith("/")) s = s.substring(0, s.length() - 1);
        return s;
    }

    private static String defaultHostname() {
        try {
            return InetAddress.getLocalHost().getHostName();
        } catch (Exception e) {
            return "java-replica";
        }
    }

    public String getEngineUrl() { return engineUrl; }
    public String getApiKey() { return apiKey; }
    public String getServiceName() { return serviceName; }
    public String getReplicaId() { return replicaId; }
    public String getMode() { return mode; }
    public String getHoneypotUrl() { return honeypotUrl; }
    public boolean isTrustProxy() { return trustProxy; }
    public List<String> getTrustedProxies() { return trustedProxies; }
    public int getMaxInspectBytes() { return maxInspectBytes; }
    public int getTailInspectBytes() { return tailInspectBytes; }
    public Duration getInspectTimeout() { return inspectTimeout; }
    public String getFailMode() { return failMode; }
    public int getDefaultRateLimitRpm() { return defaultRateLimitRpm; }
    public int getMaxCacheEntries() { return maxCacheEntries; }
    public int getMaxCacheEntryBytes() { return maxCacheEntryBytes; }
    public int getMaxCacheMemoryBytes() { return maxCacheMemoryBytes; }
    public boolean isDisableBackgroundSync() { return disableBackgroundSync; }

    public static final class Builder {
        private String engineUrl;
        private String apiKey;
        private String serviceName;
        private String replicaId;
        private String mode;
        private String honeypotUrl;
        private boolean trustProxy = false;
        private List<String> trustedProxies = Collections.emptyList();
        private int maxInspectBytes = DEFAULT_HEAD_INSPECT_BYTES;
        private int tailInspectBytes = DEFAULT_TAIL_INSPECT_BYTES;
        private Duration inspectTimeout = Duration.ofMillis(200);
        private String failMode;
        private int defaultRateLimitRpm = 600;
        private int maxCacheEntries = 1000;
        private int maxCacheEntryBytes = 256 * 1024;
        private int maxCacheMemoryBytes = 32 * 1024 * 1024;
        private boolean disableBackgroundSync = false;

        public Builder engineUrl(String v) { this.engineUrl = v; return this; }
        public Builder apiKey(String v) { this.apiKey = v; return this; }
        public Builder serviceName(String v) { this.serviceName = v; return this; }
        public Builder replicaId(String v) { this.replicaId = v; return this; }
        public Builder mode(String v) { this.mode = v; return this; }
        public Builder honeypotUrl(String v) { this.honeypotUrl = v; return this; }
        public Builder trustProxy(boolean v) { this.trustProxy = v; return this; }
        public Builder trustedProxies(List<String> v) { this.trustedProxies = v; return this; }
        public Builder maxInspectBytes(int v) { this.maxInspectBytes = v; return this; }
        public Builder tailInspectBytes(int v) { this.tailInspectBytes = v; return this; }
        public Builder inspectTimeout(Duration v) { this.inspectTimeout = v; return this; }
        public Builder failMode(String v) { this.failMode = v; return this; }
        public Builder defaultRateLimitRpm(int v) { this.defaultRateLimitRpm = v; return this; }
        public Builder maxCacheEntries(int v) { this.maxCacheEntries = v; return this; }
        public Builder maxCacheEntryBytes(int v) { this.maxCacheEntryBytes = v; return this; }
        public Builder maxCacheMemoryBytes(int v) { this.maxCacheMemoryBytes = v; return this; }
        public Builder disableBackgroundSync(boolean v) { this.disableBackgroundSync = v; return this; }

        public AegisConfig build() { return new AegisConfig(this); }
    }
}
