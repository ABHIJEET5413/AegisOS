FROM node:22-slim

LABEL org.opencontainers.image.title="AegisOS Stateful Dynamic OpenAPI Shadow Honeypot" \
      org.opencontainers.image.description="API-agnostic OpenAPI 3.x stateful multi-turn shadow honeypot synthesizing realistic watermarked canary responses with per-attacker CRUD isolation and exfiltration tracking" \
      org.opencontainers.image.url="https://abhijeet5413.github.io/AegisOS/" \
      org.opencontainers.image.source="https://github.com/ABHIJEET5413/AegisOS" \
      org.opencontainers.image.documentation="https://abhijeet5413.github.io/AegisOS/architecture/" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="6.0.0"

WORKDIR /app
RUN groupadd -r aegis && useradd -r -g aegis aegis

COPY honeypot/package.json ./
RUN npm install --omit=dev --no-audit --no-fund
COPY honeypot/sessionStore.js honeypot/synthesizer.js honeypot/server.js ./
RUN mkdir -p /app/data && chown -R aegis:aegis /app

USER aegis
ENV HONEYPOT_PORT=5000
EXPOSE 5000

HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
  CMD node -e "fetch('http://127.0.0.1:5000/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "server.js"]
