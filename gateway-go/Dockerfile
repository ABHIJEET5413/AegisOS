# syntax=docker/dockerfile:1.7
FROM --platform=$BUILDPLATFORM golang:1.22-alpine AS builder
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY gateway-go/go.mod ./
COPY gateway-go/ ./
RUN go mod tidy && CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} \
    go build -trimpath -ldflags="-s -w" -o /out/aegis-gateway ./cmd/aegis-gateway

FROM alpine:3.20
LABEL org.opencontainers.image.title="AegisOS Go Edge Gateway" \
      org.opencontainers.image.description="High-throughput Go HTTP/1.1 + HTTP/2 + HTTP/3 QUIC edge WAF with Adaptive Coraza CRS v4 (PL1->PL2/PL3), In-Process 22-Feature Pure ML, OpenAPI 3.x, BOLA/IDOR & JA4/JA4H fingerprinting for AegisOS v7.0" \
      org.opencontainers.image.source="https://github.com/ABHIJEET5413/AegisOS" \
      org.opencontainers.image.documentation="https://abhijeet5413.github.io/AegisOS/" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="7.0.0"
RUN apk add --no-cache ca-certificates wget && adduser -D -u 10001 aegis
COPY --from=builder /out/aegis-gateway /usr/local/bin/aegis-gateway
USER aegis
EXPOSE 8080/tcp 8080/udp 8081/tcp
HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
  CMD wget -qO- http://127.0.0.1:8081/health || exit 1
ENTRYPOINT ["/usr/local/bin/aegis-gateway"]
