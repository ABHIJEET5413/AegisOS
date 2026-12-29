package io.aegisos.sdk;

import java.util.Collections;
import java.util.Map;

/**
 * Thrown when an opt-in AegisOS Java Code-Sink RASP guard (SQL AST or ProcessBuilder) blocks an anomalous sink call.
 */
public final class AegisRaspException extends SecurityException {
    private final Map<String, Object> details;

    public AegisRaspException(String message, Map<String, Object> details) {
        super(message);
        this.details = details != null ? Collections.unmodifiableMap(details) : Collections.emptyMap();
    }

    public Map<String, Object> getDetails() {
        return details;
    }
}
