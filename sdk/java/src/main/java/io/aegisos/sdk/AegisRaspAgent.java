package io.aegisos.sdk;

import java.lang.instrument.Instrumentation;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicReference;

/**
 * AegisOS v7.0 Zero-Code Java RASP Agent ({@code -javaagent:aegis-sdk-java-7.0.0.jar}).
 *
 * <p>Usage:
 * <pre>{@code
 * java -javaagent:aegis-sdk-java-7.0.0.jar=mode=block,astLearning=true,astSamples=20 -jar app.jar
 * }</pre>
 *
 * <p>Initializes global {@link SqlRaspGuard} and {@link ProcessRaspGuard} instances at JVM startup
 * prior to {@code main()} so JDBC {@link javax.sql.DataSource} proxies, Spring Boot beans, and
 * {@link ProcessBuilder} guards enforce zero-code SQL AST RASP and process protection automatically.
 */
public final class AegisRaspAgent {
    private static final AtomicReference<SqlRaspGuard> GLOBAL_SQL_GUARD = new AtomicReference<>();
    private static final AtomicReference<ProcessRaspGuard> GLOBAL_PROCESS_GUARD = new AtomicReference<>();
    private static volatile Instrumentation instrumentation;
    private static volatile boolean active;

    private AegisRaspAgent() {}

    public static void premain(String agentArgs, Instrumentation inst) {
        init(agentArgs, inst);
    }

    public static void agentmain(String agentArgs, Instrumentation inst) {
        init(agentArgs, inst);
    }

    public static synchronized void init(String agentArgs, Instrumentation inst) {
        instrumentation = inst;
        String mode = envOrDefault("AEGIS_RASP_MODE", "monitor");
        boolean astLearning = parseBool(envOrDefault("AEGIS_RASP_AST_LEARNING", "true"));
        int astSamples = parseInt(envOrDefault("AEGIS_RASP_AST_SAMPLES", "20"), 20);

        if (agentArgs != null && !agentArgs.isBlank()) {
            for (String pair : agentArgs.split(",")) {
                String[] kv = pair.trim().split("=", 2);
                if (kv.length != 2) continue;
                String k = kv[0].trim().toLowerCase(Locale.ROOT);
                String v = kv[1].trim();
                switch (k) {
                    case "mode" -> mode = v;
                    case "astlearning", "ast_learning" -> astLearning = parseBool(v);
                    case "astsamples", "ast_samples" -> astSamples = parseInt(v, astSamples);
                    default -> {}
                }
            }
        }

        GLOBAL_SQL_GUARD.set(new SqlRaspGuard(mode, astLearning, astSamples, null, null));
        GLOBAL_PROCESS_GUARD.set(new ProcessRaspGuard(mode, null, null, false, null, null));
        active = true;
    }

    public static boolean isActive() {
        return active;
    }

    public static Instrumentation getInstrumentation() {
        return instrumentation;
    }

    public static SqlRaspGuard getGlobalSqlGuard() {
        return GLOBAL_SQL_GUARD.get();
    }

    public static ProcessRaspGuard getGlobalProcessGuard() {
        return GLOBAL_PROCESS_GUARD.get();
    }

    public static synchronized void resetForTesting() {
        GLOBAL_SQL_GUARD.set(null);
        GLOBAL_PROCESS_GUARD.set(null);
        instrumentation = null;
        active = false;
    }

    private static String envOrDefault(String key, String fallback) {
        String v = System.getenv(key);
        return (v == null || v.isBlank()) ? fallback : v.trim();
    }

    private static boolean parseBool(String v) {
        return "true".equalsIgnoreCase(v) || "1".equals(v) || "yes".equalsIgnoreCase(v);
    }

    private static int parseInt(String v, int fallback) {
        try {
            return Math.max(1, Integer.parseInt(v));
        } catch (NumberFormatException ignored) {
            return fallback;
        }
    }
}
