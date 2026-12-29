package io.aegisos.sdk;

import java.io.File;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import java.util.regex.Pattern;

/**
 * Opt-in Java Process-Execution Code-Sink RASP Guard validating ProcessBuilder command lists
 * against disallowed binaries, interactive shell spawning, and shell metacharacter injection.
 */
public final class ProcessRaspGuard {
    private static final Set<String> DEFAULT_DISALLOWED = Set.of(
            "nc", "ncat", "netcat", "socat", "telnet", "nmap", "curl", "wget"
    );
    private static final Set<String> SHELL_BINS = Set.of(
            "sh", "bash", "dash", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe"
    );
    private static final Pattern SHELL_FLAG_RE = Pattern.compile("(?i)^(?:-i|-[a-z]*c|-enc|-encodedcommand)$");
    private static final Pattern SHELL_META_RE = Pattern.compile("(?:;|\\|\\||&&|\\||`|\\$\\(|\\r|\\n|>|<)");

    private final String mode; // monitor | block
    private final Set<String> allowedBinaries;
    private final Set<String> disallowedBinaries;
    private final boolean allowShellMetacharacters;
    private final AegisFilter filter;
    private final Consumer<Map<String, Object>> onRaspEvent;

    public ProcessRaspGuard(
            String mode,
            Set<String> allowedBinaries,
            Set<String> disallowedBinaries,
            boolean allowShellMetacharacters,
            AegisFilter filter,
            Consumer<Map<String, Object>> onRaspEvent
    ) {
        this.mode = "block".equalsIgnoreCase(mode) ? "block" : "monitor";
        this.allowedBinaries = allowedBinaries;
        this.disallowedBinaries = disallowedBinaries != null ? disallowedBinaries : DEFAULT_DISALLOWED;
        this.allowShellMetacharacters = allowShellMetacharacters;
        this.filter = filter;
        this.onRaspEvent = onRaspEvent;
    }

    public Map<String, Object> validate(List<String> command) {
        if (command == null || command.isEmpty()) return null;
        String binaryRaw = command.get(0) != null ? command.get(0).trim() : "";
        String baseBin = new File(binaryRaw).getName().toLowerCase();
        List<String> args = command.size() > 1 ? command.subList(1, command.size()) : List.of();

        String anomalyType = null;
        String severity = "critical";
        String reason = null;

        if (allowedBinaries != null && !allowedBinaries.contains(baseBin) && !allowedBinaries.contains(binaryRaw.toLowerCase())) {
            anomalyType = "disallowed_binary";
            reason = "Process binary '" + baseBin + "' is not in RASP allowedBinaries list";
        } else if (allowedBinaries == null && disallowedBinaries.contains(baseBin)) {
            anomalyType = "high_risk_binary";
            reason = "High-risk binary '" + baseBin + "' invoked at ProcessBuilder sink";
        } else if (SHELL_BINS.contains(baseBin) && args.stream().anyMatch(a -> a != null && SHELL_FLAG_RE.matcher(a).matches())) {
            anomalyType = "shell_invocation";
            reason = "Shell interpreter invocation '" + baseBin + "' detected at ProcessBuilder sink";
        } else if (!allowShellMetacharacters && (SHELL_META_RE.matcher(binaryRaw).find()
                || args.stream().anyMatch(a -> a != null && SHELL_META_RE.matcher(a).find()))) {
            anomalyType = "shell_metacharacter";
            severity = "high";
            reason = "Shell metacharacter injection detected in ProcessBuilder args for '" + baseBin + "'";
        }

        if (anomalyType == null) return null;

        boolean blocked = "block".equals(mode);
        Map<String, Object> ev = new LinkedHashMap<>();
        ev.put("sink_type", "process_spawn");
        ev.put("mode", mode);
        ev.put("blocked", blocked);
        ev.put("anomaly_type", anomalyType);
        ev.put("severity", severity);
        ev.put("reason", reason);
        String fp = String.join(" ", command);
        ev.put("fingerprint", fp.length() > 200 ? fp.substring(0, 200) : fp);
        ev.put("timestamp", System.currentTimeMillis() / 1000.0);

        if (onRaspEvent != null) onRaspEvent.accept(ev);
        if (filter != null) filter.recordRaspEvent(ev);
        if (blocked) {
            throw new AegisRaspException(reason, ev);
        }
        return ev;
    }

    public Process start(ProcessBuilder pb) throws IOException {
        validate(pb.command());
        return pb.start();
    }
}
