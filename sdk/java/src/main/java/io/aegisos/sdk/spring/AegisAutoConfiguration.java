package io.aegisos.sdk.spring;

import io.aegisos.sdk.AegisConfig;
import io.aegisos.sdk.AegisFilter;
import jakarta.servlet.Filter;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.core.Ordered;

/**
 * Spring Boot 3 auto-configuration registering {@link AegisFilter} at highest precedence
 * whenever {@code aegis.enabled=true} (default: true).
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
}
