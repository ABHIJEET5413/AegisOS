FROM python:3.12-slim

LABEL org.opencontainers.image.title="AegisOS Autonomous Engine" \
      org.opencontainers.image.description="Autonomous MAPE-K cyber-immune & self-healing control plane (v7.0: Go Layer-2 ML/Schema sync, 4-role multi-tenant RBAC, OIDC/JWKS RS256 SSO, SHA-256 hash-chained audit logs, Envoy ext_authz, eBPF bridge, Docker/K8s/Webhook orchestrators)" \
      org.opencontainers.image.url="https://abhijeet5413.github.io/AegisOS/" \
      org.opencontainers.image.source="https://github.com/ABHIJEET5413/AegisOS" \
      org.opencontainers.image.documentation="https://abhijeet5413.github.io/AegisOS/architecture/" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="7.0.0"

WORKDIR /app

# Create non-root runtime user
RUN groupadd -r aegis && useradd -r -g aegis aegis

COPY engine/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY engine ./
RUN mkdir -p /app/data /app/models && chown -R aegis:aegis /app

USER aegis
ENV ENGINE_PORT=9000
EXPOSE 9000

HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9000/health')"

CMD ["python", "main.py"]
