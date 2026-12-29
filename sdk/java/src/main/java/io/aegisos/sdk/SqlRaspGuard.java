package io.aegisos.sdk;

import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.Statement;
import javax.sql.DataSource;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.regex.Pattern;

/**
 * Opt-in Java Code-Sink SQL RASP Guard implementing:
 *   1. Immediate high-confidence structural anomaly detection (stacked DDL/DML, literal tautologies,
 *      UNION catalog extraction, comment truncation, dangerous primitives) with 0% FP on PreparedStatements.
 *   2. Deterministic O(n) SQL lexical tokenizer & Learned SQL AST Shape Allowlist catching novel zero-day
 *      SQLi structural drift (extra boolean clauses, UNION/set ops, subquery expansion, stacked statements).
 *   3. Zero-dependency JDBC `Connection` dynamic proxy (`wrapConnection`) intercepting `prepareStatement`,
 *      `prepareCall`, and `Statement.execute*` calls transparently.
 */
public final class SqlRaspGuard {
    private static final Pattern LITERAL_STR_RE = Pattern.compile("'(?:''|[^'])*'");
    private static final Pattern LITERAL_NUM_RE = Pattern.compile("\\b\\d+(?:\\.\\d+)?\\b");
    private static final Pattern STACKED_SQL_RE = Pattern.compile(
            "(?i);\\s*(?:drop|truncate|alter|delete\\s+from|insert\\s+into|update\\s+[a-z_][a-z0-9_]*\\s+set|exec(?:ute)?\\b|declare\\s+@|grant\\b|shutdown\\b)"
    );
    private static final Pattern TAUTOLOGY_NUM_RE = Pattern.compile("(?i)\\b(?:or|and)\\s+(\\d{1,6})\\s*=\\s*\\1\\b");
    private static final Pattern TAUTOLOGY_STR_RE = Pattern.compile("(?i)\\b(?:or|and)\\s+'([^']{1,16})'\\s*=\\s*'\\1'");
    private static final Pattern TAUTOLOGY_BOOL_RE = Pattern.compile("(?i)\\bwhere\\b[^;]{0,120}\\bor\\s+true\\s*(?:--|#|/\\*|$)");
    private static final Pattern UNION_RE = Pattern.compile("(?i)\\bunion\\s+(?:all\\s+)?select\\b");
    private static final Pattern UNION_CATALOG_RE = Pattern.compile(
            "(?i)\\b(?:information_schema|pg_catalog|sqlite_master|mysql\\.user|sysobjects)\\b|\\bunion\\s+(?:all\\s+)?select\\s+(?:null|1|'__str__')\\s*,"
    );
    private static final Pattern COMMENT_TRUNC_RE = Pattern.compile("(?:--|/\\*!)");
    private static final Pattern DANGEROUS_PRIM_RE = Pattern.compile(
            "(?i)\\b(?:into\\s+(?:outfile|dumpfile)|load_file\\s*\\(|xp_cmdshell|pg_sleep\\s*\\(|sleep\\s*\\(\\s*\\d)"
    );

    private static final Set<String> SQL_KEYWORDS = Set.of(
            "SELECT", "FROM", "WHERE", "AND", "OR", "NOT", "UNION", "ALL", "INTERSECT", "EXCEPT",
            "INSERT", "INTO", "VALUES", "UPDATE", "SET", "DELETE", "JOIN", "LEFT", "RIGHT", "INNER",
            "OUTER", "CROSS", "ON", "GROUP", "ORDER", "BY", "HAVING", "LIMIT", "OFFSET", "AS", "IN",
            "IS", "NULL", "TRUE", "FALSE", "LIKE", "ILIKE", "BETWEEN", "EXISTS", "CASE", "WHEN",
            "THEN", "ELSE", "END", "DISTINCT", "RETURNING", "DROP", "ALTER", "TRUNCATE", "CREATE",
            "EXEC", "EXECUTE", "DECLARE", "GRANT", "REVOKE", "BEGIN", "COMMIT", "ROLLBACK"
    );

    public record SqlAstShape(
            String shape,
            String bucketKey,
            String rootOp,
            String primaryTable,
            int booleanOps,
            int setOps,
            int subqueryDepth,
            int stmtCount,
            boolean hasComment,
            int operatorCount
    ) {}

    private static final class BucketStats {
        int maxBool;
        int maxSet;
        int maxSubquery;
        int maxStmt = 1;
        boolean hadComment;
    }

    private final String mode; // monitor | block
    private final boolean astLearning;
    private final int astLearningSamples;
    private final AegisFilter filter;
    private final Consumer<Map<String, Object>> onRaspEvent;
    private final AtomicInteger observedSamples = new AtomicInteger(0);
    private final Set<String> allowedShapes = ConcurrentHashMap.newKeySet();
    private final ConcurrentHashMap<String, BucketStats> buckets = new ConcurrentHashMap<>();

    public SqlRaspGuard(String mode, boolean astLearning, int astLearningSamples, AegisFilter filter, Consumer<Map<String, Object>> onRaspEvent) {
        this.mode = "block".equalsIgnoreCase(mode) ? "block" : "monitor";
        this.astLearning = astLearning;
        this.astLearningSamples = Math.max(1, astLearningSamples);
        this.filter = filter;
        this.onRaspEvent = onRaspEvent;
    }

    public boolean isBaselineActive() {
        return astLearning && observedSamples.get() >= astLearningSamples;
    }

    public int getAllowedShapeCount() {
        return allowedShapes.size();
    }

    public static String fingerprintSql(String sql) {
        if (sql == null || sql.isEmpty()) return "";
        String cleaned = LITERAL_STR_RE.matcher(sql).replaceAll("'?'");
        cleaned = LITERAL_NUM_RE.matcher(cleaned).replaceAll("?");
        cleaned = cleaned.replaceAll("\\s+", " ").trim();
        return cleaned.length() > 240 ? cleaned.substring(0, 240) : cleaned;
    }

    /**
     * Deterministic O(n) SQL lexical tokenizer & AST structural shape extractor.
     */
    public static SqlAstShape extractAstShape(String sql) {
        if (sql == null || sql.isBlank()) {
            return new SqlAstShape("", "QUERY:*", "QUERY", "", 0, 0, 0, 1, false, 0);
        }
        int len = sql.length();
        List<String> tokens = new ArrayList<>(32);
        int i = 0, parenDepth = 0, subqueryDepth = 0, boolOps = 0, setOps = 0, stmtCount = 1, opCount = 0;
        boolean hasComment = false, expectTable = false;
        String rootOp = "QUERY", primaryTable = "";

        while (i < len) {
            char ch = sql.charAt(i);
            if (Character.isWhitespace(ch)) { i++; continue; }
            if ((ch == '-' && i + 1 < len && sql.charAt(i + 1) == '-') || ch == '#') {
                hasComment = true;
                tokens.add("COMMENT");
                while (i < len && sql.charAt(i) != '\n') i++;
                continue;
            }
            if (ch == '/' && i + 1 < len && sql.charAt(i + 1) == '*') {
                hasComment = true;
                tokens.add("COMMENT");
                i += 2;
                while (i + 1 < len && !(sql.charAt(i) == '*' && sql.charAt(i + 1) == '/')) i++;
                i = Math.min(len, i + 2);
                continue;
            }
            if (ch == '\'') {
                i++;
                while (i < len) {
                    if (sql.charAt(i) == '\'') {
                        if (i + 1 < len && sql.charAt(i + 1) == '\'') { i += 2; continue; }
                        i++;
                        break;
                    }
                    i++;
                }
                tokens.add("LIT");
                continue;
            }
            if (ch == '"' || ch == '`') {
                char q = ch;
                i++;
                int start = i;
                while (i < len && sql.charAt(i) != q) i++;
                String ident = sql.substring(start, i);
                if (i < len) i++;
                if (expectTable && primaryTable.isEmpty() && !ident.isEmpty()) {
                    primaryTable = ident.toLowerCase();
                    expectTable = false;
                }
                tokens.add("ID");
                continue;
            }
            if (ch == '?') { tokens.add("LIT"); i++; continue; }
            if ((ch == '$' || ch == ':') && i + 1 < len && (Character.isLetterOrDigit(sql.charAt(i + 1)) || sql.charAt(i + 1) == '_')) {
                i++;
                while (i < len && (Character.isLetterOrDigit(sql.charAt(i)) || sql.charAt(i) == '_')) i++;
                tokens.add("LIT");
                continue;
            }
            if (ch >= '0' && ch <= '9') {
                i++;
                if (ch == '0' && i < len && (sql.charAt(i) == 'x' || sql.charAt(i) == 'X')) {
                    i++;
                    while (i < len && Character.digit(sql.charAt(i), 16) >= 0) i++;
                } else {
                    while (i < len && ((sql.charAt(i) >= '0' && sql.charAt(i) <= '9') || sql.charAt(i) == '.')) i++;
                }
                tokens.add("LIT");
                continue;
            }
            if (i + 1 < len) {
                String two = sql.substring(i, i + 2);
                if (two.equals("!=") || two.equals("<>") || two.equals("<=") || two.equals(">=") || two.equals("||")) {
                    tokens.add(two);
                    opCount++;
                    i += 2;
                    continue;
                }
            }
            if (ch == '(') { parenDepth++; tokens.add("("); i++; continue; }
            if (ch == ')') { parenDepth = Math.max(0, parenDepth - 1); tokens.add(")"); i++; continue; }
            if (ch == ';') {
                tokens.add(";");
                int j = i + 1;
                while (j < len && Character.isWhitespace(sql.charAt(j))) j++;
                if (j < len) stmtCount++;
                i++;
                continue;
            }
            if (ch == '=' || ch == '<' || ch == '>' || ch == '+' || ch == '-' || ch == '*' || ch == '/') {
                tokens.add(String.valueOf(ch));
                opCount++;
                i++;
                continue;
            }
            if (ch == ',' || ch == '.') { tokens.add(String.valueOf(ch)); i++; continue; }
            if (Character.isLetter(ch) || ch == '_') {
                int start = i;
                i++;
                while (i < len && (Character.isLetterOrDigit(sql.charAt(i)) || sql.charAt(i) == '_' || sql.charAt(i) == '$')) i++;
                String word = sql.substring(start, i);
                String upper = word.toUpperCase();
                if (SQL_KEYWORDS.contains(upper)) {
                    if ("QUERY".equals(rootOp)) rootOp = upper;
                    if ("SELECT".equals(upper) && parenDepth > 0) subqueryDepth = Math.max(subqueryDepth, parenDepth);
                    if ("AND".equals(upper) || "OR".equals(upper)) boolOps++;
                    if ("UNION".equals(upper) || "INTERSECT".equals(upper) || "EXCEPT".equals(upper)) setOps++;
                    expectTable = "FROM".equals(upper) || "INTO".equals(upper) || "UPDATE".equals(upper);
                    tokens.add(upper);
                } else {
                    if (expectTable && primaryTable.isEmpty()) {
                        primaryTable = word.toLowerCase();
                        expectTable = false;
                    }
                    tokens.add("ID");
                }
                continue;
            }
            i++;
        }

        String bucketKey = rootOp + ":" + (primaryTable.isEmpty() ? "*" : primaryTable);
        return new SqlAstShape(String.join(" ", tokens), bucketKey, rootOp, primaryTable, boolOps, setOps, subqueryDepth, stmtCount, hasComment, opCount);
    }

    public static Map<String, Object> analyzeSqlSink(String sql) {
        if (sql == null || sql.isBlank()) return null;
        String raw = sql.trim();
        String skeleton = LITERAL_STR_RE.matcher(raw).replaceAll("'__STR__'");
        String lower = skeleton.toLowerCase();

        if (STACKED_SQL_RE.matcher(skeleton).find()) {
            return anomaly("stacked_query", "critical", "Stacked DDL/DML statement detected at JDBC sink", raw, "");
        }
        String rawLow = raw.toLowerCase();
        if (TAUTOLOGY_NUM_RE.matcher(rawLow).find() || TAUTOLOGY_STR_RE.matcher(rawLow).find() || TAUTOLOGY_BOOL_RE.matcher(rawLow).find()) {
            return anomaly("tautology_injection", "critical", "Literal boolean tautology predicate detected at JDBC sink", raw, "");
        }
        if (UNION_RE.matcher(lower).find() && (UNION_CATALOG_RE.matcher(lower).find() || skeleton.contains("--") || skeleton.contains("/*") || skeleton.contains("#"))) {
            return anomaly("union_extraction", "critical", "Anomalous UNION SELECT extraction detected at JDBC sink", raw, "");
        }
        if (COMMENT_TRUNC_RE.matcher(skeleton).find() && (lower.contains("where") || lower.contains("from") || lower.contains("values") || lower.contains("set"))) {
            return anomaly("comment_truncation", "high", "SQL comment truncation sequence detected at JDBC sink", raw, "");
        }
        if (DANGEROUS_PRIM_RE.matcher(lower).find()) {
            return anomaly("dangerous_sql_primitive", "critical", "Dangerous SQL file/timing/OS primitive detected at JDBC sink", raw, "");
        }
        return null;
    }

    public Map<String, Object> inspect(String sql) {
        if (sql == null || sql.isBlank()) return null;
        Map<String, Object> hit = analyzeSqlSink(sql);
        if (hit == null && astLearning) {
            hit = evaluateAstBaseline(sql);
        }
        if (hit == null) return null;

        boolean blocked = "block".equals(mode);
        Map<String, Object> ev = new LinkedHashMap<>(hit);
        ev.put("sink_type", "sql");
        ev.put("mode", mode);
        ev.put("blocked", blocked);
        ev.put("timestamp", System.currentTimeMillis() / 1000.0);

        if (onRaspEvent != null) onRaspEvent.accept(ev);
        if (filter != null) filter.recordRaspEvent(ev);
        if (blocked) {
            throw new AegisRaspException(String.valueOf(ev.get("reason")), ev);
        }
        return ev;
    }

    private Map<String, Object> evaluateAstBaseline(String sql) {
        SqlAstShape ast = extractAstShape(sql);
        if (ast.shape().isEmpty()) return null;
        if (observedSamples.get() < astLearningSamples) {
            if (allowedShapes.size() < 2048) allowedShapes.add(ast.shape());
            BucketStats bs = buckets.computeIfAbsent(ast.bucketKey(), k -> new BucketStats());
            synchronized (bs) {
                bs.maxBool = Math.max(bs.maxBool, ast.booleanOps());
                bs.maxSet = Math.max(bs.maxSet, ast.setOps());
                bs.maxSubquery = Math.max(bs.maxSubquery, ast.subqueryDepth());
                bs.maxStmt = Math.max(bs.maxStmt, ast.stmtCount());
                bs.hadComment = bs.hadComment || ast.hasComment();
            }
            observedSamples.incrementAndGet();
            return null;
        }
        if (allowedShapes.contains(ast.shape())) return null;

        BucketStats base = buckets.get(ast.bucketKey());
        boolean expBool = base != null ? ast.booleanOps() > base.maxBool : (ast.booleanOps() > 0 && ast.shape().contains(" OR "));
        boolean expSet = base != null ? ast.setOps() > base.maxSet : ast.setOps() > 0;
        boolean expSub = base != null ? ast.subqueryDepth() > base.maxSubquery : ast.subqueryDepth() > 0;
        boolean expStmt = base != null ? ast.stmtCount() > base.maxStmt : ast.stmtCount() > 1;
        boolean expCmt = base != null ? (ast.hasComment() && !base.hadComment) : ast.hasComment();

        if (expBool || expSet || expSub || expStmt || expCmt) {
            List<String> reasons = new ArrayList<>();
            if (expStmt) reasons.add("stacked-statement");
            if (expSet) reasons.add("set-operation-injection");
            if (expSub) reasons.add("subquery-expansion");
            if (expBool) reasons.add("boolean-clause-expansion");
            if (expCmt) reasons.add("unexpected-comment");
            String shapeTrunc = ast.shape().length() > 240 ? ast.shape().substring(0, 240) : ast.shape();
            return anomaly(
                    "sql_ast_drift",
                    "critical",
                    "Unseen SQL AST shape with structural expansion (" + String.join(", ", reasons) + ") on " + ast.bucketKey(),
                    sql,
                    shapeTrunc
            );
        }
        return null;
    }

    /**
     * Wraps any standard JDBC {@link DataSource} in a zero-dependency dynamic proxy whose
     * {@code getConnection(...)} automatically returns SQL-RASP-protected {@link Connection}s.
     */
    public DataSource wrapDataSource(DataSource delegate) {
        if (delegate == null) return null;
        return (DataSource) Proxy.newProxyInstance(
                DataSource.class.getClassLoader(),
                new Class<?>[]{DataSource.class},
                (proxy, method, args) -> {
                    Object res = method.invoke(delegate, args);
                    if ("getConnection".equals(method.getName()) && res instanceof Connection conn) {
                        return wrapConnection(conn);
                    }
                    return res;
                }
        );
    }

    /**
     * Wraps any standard JDBC Connection in a zero-dependency dynamic proxy that validates SQL
     * statements passed to prepareStatement/prepareCall and Statement.execute* before DB execution.
     */
    public Connection wrapConnection(Connection delegate) {
        if (delegate == null) return null;
        return (Connection) Proxy.newProxyInstance(
                Connection.class.getClassLoader(),
                new Class<?>[]{Connection.class},
                (proxy, method, args) -> {
                    String name = method.getName();
                    if (("prepareStatement".equals(name) || "prepareCall".equals(name)) && args != null && args.length > 0 && args[0] instanceof String sql) {
                        inspect(sql);
                    }
                    Object res = method.invoke(delegate, args);
                    if ("createStatement".equals(name) && res instanceof Statement stmt) {
                        return wrapStatement(stmt);
                    }
                    return res;
                }
        );
    }

    private Statement wrapStatement(Statement delegate) {
        return (Statement) Proxy.newProxyInstance(
                Statement.class.getClassLoader(),
                new Class<?>[]{Statement.class},
                (proxy, method, args) -> {
                    String name = method.getName();
                    if ((name.startsWith("execute") || "addBatch".equals(name)) && args != null && args.length > 0 && args[0] instanceof String sql) {
                        inspect(sql);
                    }
                    return method.invoke(delegate, args);
                }
        );
    }

    private static Map<String, Object> anomaly(String type, String sev, String reason, String rawSql, String astShape) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("anomaly_type", type);
        m.put("severity", sev);
        m.put("reason", reason);
        m.put("fingerprint", fingerprintSql(rawSql));
        m.put("ast_shape", astShape);
        return m;
    }
}
