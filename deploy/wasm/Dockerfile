FROM --platform=$BUILDPLATFORM tinygo/tinygo:0.34.0 AS builder
WORKDIR /src
COPY deploy/wasm/go.mod deploy/wasm/go.sum ./
RUN go mod download
COPY deploy/wasm/ ./
RUN mkdir -p /out && tinygo build -scheduler=none -target=wasi -opt=z -no-debug -o /out/aegis_filter.wasm .

FROM scratch AS artifact
LABEL org.opencontainers.image.title="AegisOS Proxy-WASM Edge Filter" \
      org.opencontainers.image.description="Compact TinyGo Proxy-WASM (wasm32/wasi, < 300 KB) cyber-immune edge filter for Envoy, Istio, Apache APISIX, and Traefik" \
      org.opencontainers.image.url="https://abhijeet5413.github.io/AegisOS/" \
      org.opencontainers.image.source="https://github.com/ABHIJEET5413/AegisOS" \
      org.opencontainers.image.documentation="https://abhijeet5413.github.io/AegisOS/deployment/" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="7.0.0"
COPY --from=builder /out/aegis_filter.wasm /aegis_filter.wasm
