# AegisOS Java / Spring Boot SDK (`io.aegisos:aegis-sdk-java`)

Zero-bloat, Java 17+ Jakarta Servlet Filter and Spring Boot 3 Auto-Configuration starter for the **AegisOS v5.0** Autonomous Cyber-Immune & Self-Healing Platform.

## Features

- **Zero heavy runtime dependencies:** Built directly on Java 17's `java.net.http.HttpClient`, `java.net.http.WebSocket` (`ws://` & `wss://` with exponential backoff), and Jakarta Servlet 6 (`provided` scope).
- **Bounded Dual-Window Streaming Peek (`128 KB head + 16 KB tail`):** Closes 128 KB padded-body WAF bypasses synchronously while preserving 100% byte-for-byte streaming integrity on multi-MB uploads (`BoundedPeekRequestWrapper`).
- **Anti-IP-Spoofing (`trustProxy=false` default):** Ignores forged `X-Forwarded-For` / `X-Aegis-Client-Ip` headers unless the socket peer matches your explicit CIDR allowlist.
- **Safe HTTP GET/HEAD Cache:** Strictly respects `Authorization`, `Cookie`, `Set-Cookie`, `Cache-Control`, `Vary`, and memory byte budgets.
- **Silent Shadow Honeypot Proxying & Hot-Pushed Adaptive Immunity Rules:** Zero restarts, automatic deception-header stripping, and fail-open Engine inspection timeout (`200ms` default).

## Spring Boot 3 Quickstart (Zero Boilerplate)

Add the Maven dependency and set your environment variables (`AEGIS_ENGINE_URL`, `AEGIS_SDK_API_KEY`, `AEGIS_SERVICE_NAME`):

```xml
<dependency>
    <groupId>io.aegisos</groupId>
    <artifactId>aegis-sdk-java</artifactId>
    <version>5.0.0</version>
</dependency>
```

`AegisAutoConfiguration` registers `AegisFilter` automatically at `Ordered.HIGHEST_PRECEDENCE + 10` (`aegis.enabled=true`).

## Standalone Jakarta Servlet / Jetty / Tomcat Registration

```java
AegisConfig config = AegisConfig.builder()
        .engineUrl(System.getenv("AEGIS_ENGINE_URL"))
        .apiKey(System.getenv("AEGIS_SDK_API_KEY"))
        .serviceName("orders-service")
        .trustProxy(true)
        .trustedProxies(List.of("10.0.0.0/8", "172.16.0.0/12"))
        .build();

servletContext.addFilter("aegisFilter", new AegisFilter(config))
        .addMappingForUrlPatterns(EnumSet.of(DispatcherType.REQUEST), false, "/*");
```

## Running Tests

```bash
mvn test
# Or via Docker (zero local Maven install required):
docker run --rm -v "$(pwd)/sdk/java:/src" -w /src maven:3.9-eclipse-temurin-17 mvn test
```
