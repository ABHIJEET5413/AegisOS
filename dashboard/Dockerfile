FROM --platform=$BUILDPLATFORM node:22-alpine AS builder
WORKDIR /app
COPY dashboard/package.json ./
RUN npm install --no-audit --no-fund
COPY dashboard ./
RUN npm run build

FROM nginx:1.27-alpine

LABEL org.opencontainers.image.title="AegisOS War Room Dashboard" \
      org.opencontainers.image.description="Authenticated real-time React + TypeScript + WebSocket War Room control plane UI (RBAC/OIDC + Hash-Chained Audit Trail) for AegisOS v7.0" \
      org.opencontainers.image.url="https://abhijeet5413.github.io/AegisOS/" \
      org.opencontainers.image.source="https://github.com/ABHIJEET5413/AegisOS" \
      org.opencontainers.image.documentation="https://abhijeet5413.github.io/AegisOS/" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="7.0.0"

COPY dashboard/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=builder /app/dist /usr/share/nginx/html
EXPOSE 3001
CMD ["nginx", "-g", "daemon off;"]
