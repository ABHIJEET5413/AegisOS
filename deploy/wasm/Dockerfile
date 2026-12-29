FROM --platform=$BUILDPLATFORM golang:1.22 AS builder
WORKDIR /src
COPY deploy/wasm/go.mod deploy/wasm/go.sum ./
RUN go mod download
COPY deploy/wasm/ ./
RUN mkdir -p /out && GOOS=wasip1 GOARCH=wasm go build -trimpath -ldflags="-s -w" -o /out/aegis_filter.wasm .

FROM scratch AS artifact
LABEL org.opencontainers.image.title="AegisOS Proxy-WASM Edge Filter" \
      org.opencontainers.image.description="Native Proxy-WASM (wasm32/wasi) cyber-immune edge filter for Envoy, Istio, Apache APISIX, and Traefik" \
      org.opencontainers.image.url="https://abhijeet5413.github.io/AegisOS/" \
      org.opencontainers.image.source="https://github.com/ABHIJEET5413/AegisOS" \
      org.opencontainers.image.documentation="https://abhijeet5413.github.io/AegisOS/deployment/" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="6.0.0"
COPY --from=builder /out/aegis_filter.wasm /aegis_filter.wasm
