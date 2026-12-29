package io.aegisos.sdk;

import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class RaspGuardTest {
    @Test
    void testSqlAstBaselineAllowsParameterizedQueriesAndCatchesNovelZeroDayDrift() {
        List<Map<String, Object>> events = new ArrayList<>();
        SqlRaspGuard guard = new SqlRaspGuard("block", true, 5, null, events::add);

        // Learn 5 normal parameterized SELECT shapes on `users`
        for (int i = 0; i < 5; i++) {
            assertNull(guard.inspect("SELECT id, email FROM users WHERE id = ?"));
        }
        assertTrue(guard.isBaselineActive());

        // Different literal/placeholder values -> SAME AST shape -> 0% FP!
        assertNull(guard.inspect("SELECT id, email FROM users WHERE id = 999"));
        assertNull(guard.inspect("SELECT id, email FROM users WHERE id = 'user-42'"));

        // Novel zero-day SQLi structural drift (no fixed tautology/information_schema regex match!)
        // Extra boolean OR clause + subquery expansion -> MUST throw AegisRaspException with sql_ast_drift!
        AegisRaspException ex1 = assertThrows(AegisRaspException.class, () ->
                guard.inspect("SELECT id, email FROM users WHERE id = 1 OR is_admin = true"));
        assertEquals("sql_ast_drift", ex1.getDetails().get("anomaly_type"));

        AegisRaspException ex2 = assertThrows(AegisRaspException.class, () ->
                guard.inspect("SELECT id, email FROM users WHERE id = 1 AND (SELECT count(*) FROM audit_secrets) > 0"));
        assertEquals("sql_ast_drift", ex2.getDetails().get("anomaly_type"));
        assertEquals(2, events.size());
    }

    @Test
    void testJdbcConnectionProxyAndProcessBuilderGuard() throws Exception {
        SqlRaspGuard sqlGuard = new SqlRaspGuard("block", false, 10, null, null);
        PreparedStatement dummyPs = (PreparedStatement) Proxy.newProxyInstance(
                PreparedStatement.class.getClassLoader(),
                new Class<?>[]{PreparedStatement.class},
                (p, m, a) -> null
        );
        Connection rawConn = (Connection) Proxy.newProxyInstance(
                Connection.class.getClassLoader(),
                new Class<?>[]{Connection.class},
                (p, m, a) -> "prepareStatement".equals(m.getName()) ? dummyPs : null
        );
        Connection guardedConn = sqlGuard.wrapConnection(rawConn);

        // Parameterized benign query succeeds cleanly
        assertNotNull(guardedConn.prepareStatement("SELECT * FROM orders WHERE tenant_id = ? AND status = ?"));

        // Stacked query injection blocked at JDBC driver sink
        assertThrows(AegisRaspException.class, () ->
                guardedConn.prepareStatement("SELECT * FROM orders WHERE id = 1; DROP TABLE orders"));

        // ProcessBuilder RASP guard
        ProcessRaspGuard procGuard = new ProcessRaspGuard("block", null, null, false, null, null);
        assertNull(procGuard.validate(List.of("convert", "input.png", "output.webp")));
        assertThrows(AegisRaspException.class, () -> procGuard.validate(List.of("bash", "-c", "id")));
        assertThrows(AegisRaspException.class, () -> procGuard.validate(List.of("nc", "10.0.0.1", "4444")));
        assertThrows(AegisRaspException.class, () -> procGuard.validate(List.of("convert", "a.png; cat /etc/passwd", "b.png")));
    }

    @Test
    void testJavaAgentPremainAndSpringDataSourceBeanPostProcessor() throws Exception {
        AegisRaspAgent.resetForTesting();
        try {
            AegisRaspAgent.premain("mode=block,astLearning=true,astSamples=3", null);
            assertTrue(AegisRaspAgent.isActive());
            SqlRaspGuard sqlGuard = AegisRaspAgent.getGlobalSqlGuard();
            ProcessRaspGuard procGuard = AegisRaspAgent.getGlobalProcessGuard();
            assertNotNull(sqlGuard);
            assertNotNull(procGuard);

            PreparedStatement dummyPs = (PreparedStatement) Proxy.newProxyInstance(
                    PreparedStatement.class.getClassLoader(),
                    new Class<?>[]{PreparedStatement.class},
                    (p, m, a) -> null
            );
            Connection rawConn = (Connection) Proxy.newProxyInstance(
                    Connection.class.getClassLoader(),
                    new Class<?>[]{Connection.class},
                    (p, m, a) -> "prepareStatement".equals(m.getName()) ? dummyPs : null
            );
            javax.sql.DataSource rawDs = (javax.sql.DataSource) Proxy.newProxyInstance(
                    javax.sql.DataSource.class.getClassLoader(),
                    new Class<?>[]{javax.sql.DataSource.class},
                    (p, m, a) -> "getConnection".equals(m.getName()) ? rawConn : null
            );

            // Spring DataSource BeanPostProcessor automatically proxies DataSource beans
            io.aegisos.sdk.spring.AegisAutoConfiguration.AegisDataSourcePostProcessor bpp =
                    new io.aegisos.sdk.spring.AegisAutoConfiguration.AegisDataSourcePostProcessor(sqlGuard);
            javax.sql.DataSource wrappedDs = (javax.sql.DataSource) bpp.postProcessAfterInitialization(rawDs, "dataSource");
            Connection c = wrappedDs.getConnection();
            for (int i = 0; i < 3; i++) {
                assertNotNull(c.prepareStatement("SELECT id FROM invoices WHERE id = ?"));
            }
            assertThrows(AegisRaspException.class, () ->
                    c.prepareStatement("SELECT id FROM invoices WHERE id = 1 OR tenant_id > 0"));
            assertThrows(AegisRaspException.class, () -> procGuard.validate(List.of("bash", "-c", "whoami")));
        } finally {
            AegisRaspAgent.resetForTesting();
        }
    }
}
