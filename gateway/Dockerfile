FROM node:22-alpine

LABEL org.opencontainers.image.title="AegisOS Multi-Service Streaming Gateway" \
      org.opencontainers.image.description="Zero-Code Edge Protection HTTP/1.1 & WebSocket reverse proxy gateway with host/path routing, dual-window 128 KB + 16 KB streaming inspection, anti-IP-spoofing, safe caching, and authenticated control plane" \
      org.opencontainers.image.url="https://abhijeet5413.github.io/AegisOS/" \
      org.opencontainers.image.source="https://github.com/ABHIJEET5413/AegisOS" \
      org.opencontainers.image.documentation="https://abhijeet5413.github.io/AegisOS/deployment/" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="6.0.0"

WORKDIR /app
RUN addgroup -S aegis && adduser -S aegis -G aegis

COPY gateway/package.json gateway/server.js gateway/inlineProtect.js ./
RUN chown -R aegis:aegis /app

USER aegis
ENV GATEWAY_PORT=8080
ENV GATEWAY_CONTROL_PORT=8081
ENV GATEWAY_CONTROL_HOST=0.0.0.0
EXPOSE 8080 8081

HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
  CMD node -e "fetch('http://127.0.0.1:8081/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "server.js"]
