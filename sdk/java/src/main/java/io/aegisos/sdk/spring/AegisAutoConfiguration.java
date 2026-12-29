package io.aegisos.sdk.spring;

import io.aegisos.sdk.AegisConfig;
import io.aegisos.sdk.AegisFilter;
import io.aegisos.sdk.AegisRaspAgent;
import io.aegisos.sdk.SqlRaspGuard;
import jakarta.servlet.Filter;
import javax.sql.DataSource;
import org.springframework.beans.BeansException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.core.Ordered;

/**
 * Spring Boot 3 auto-configuration registering {@link AegisFilter} at highest precedence
 * whenever {@code aegis.enabled=true} (default: true), plus optional automatic JDBC
 * {@link DataSource} SQL AST RASP wrapping when {@code aegis.rasp.sql-enabled=true}
 * (or when launched with {@code -javaagent:aegis-sdk-java-7.0.0.jar}).
 */
@AutoConfiguration
@ConditionalOnClass({Filter.class, FilterRegistrationBean.class})
@ConditionalOnProperty(prefix = "aegis", name = "enabled", havingValue = "true", matchIfMissing = true)
public class AegisAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public AegisConfig aegisConfig() {
        return AegisConfig.builder().build();
    }

    @Bean
    @ConditionalOnMissingBean
    public AegisFilter aegisFilter(AegisConfig config) {
        return new AegisFilter(config);
    }

    @Bean
    public FilterRegistrationBean<AegisFilter> aegisFilterRegistration(AegisFilter filter) {
        FilterRegistrationBean<AegisFilter> reg = new FilterRegistrationBean<>(filter);
        reg.addUrlPatterns("/*");
        reg.setOrder(Ordered.HIGHEST_PRECEDENCE + 10);
        reg.setName("aegisAutonomousFilter");
        return reg;
    }

    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "aegis.rasp", name = "sql-enabled", havingValue = "true")
    public SqlRaspGuard aegisSqlRaspGuard(
            AegisFilter filter,
            @Value("${aegis.rasp.mode:monitor}") String mode,
            @Value("${aegis.rasp.ast-learning:true}") boolean astLearning,
            @Value("${aegis.rasp.ast-samples:20}") int astSamples
    ) {
        SqlRaspGuard agentGuard = AegisRaspAgent.getGlobalSqlGuard();
        if (agentGuard != null) {
            return agentGuard;
        }
        return new SqlRaspGuard(mode, astLearning, astSamples, filter, null);
    }

    @Bean
    @ConditionalOnProperty(prefix = "aegis.rasp", name = "sql-enabled", havingValue = "true")
    public BeanPostProcessor aegisDataSourceRaspPostProcessor(SqlRaspGuard guard) {
        return new AegisDataSourcePostProcessor(guard);
    }

    /**
     * Automatically proxies Spring-managed {@link DataSource} beans with AegisOS SQL AST RASP.
     */
    public static final class AegisDataSourcePostProcessor implements BeanPostProcessor {
        private final SqlRaspGuard guard;

        public AegisDataSourcePostProcessor(SqlRaspGuard guard) {
            this.guard = guard;
        }

        @Override
        public Object postProcessAfterInitialization(Object bean, String beanName) throws BeansException {
            if (bean instanceof DataSource ds && guard != null) {
                return guard.wrapDataSource(ds);
            }
            return bean;
        }
    }
}
