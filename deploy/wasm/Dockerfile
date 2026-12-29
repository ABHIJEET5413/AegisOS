# syntax=docker/dockerfile:1.7
FROM tinygo/tinygo:0.34.0 AS builder
WORKDIR /src
COPY deploy/wasm/go.mod ./
COPY deploy/wasm/ ./
RUN go mod tidy && tinygo build -o /out/aegis_filter.wasm -scheduler=none -target=wasi .

FROM scratch AS artifact
LABEL org.opencontainers.image.title="AegisOS Proxy-WASM Edge Filter" \
      org.opencontainers.image.description="Native Proxy-WASM (wasm32/wasi) cyber-immune edge filter for Envoy, Istio, Apache APISIX, and Traefik" \
      org.opencontainers.image.source="https://github.com/ABHIJEET5413/AegisOS" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="6.0.0"
COPY --from=builder /out/aegis_filter.wasm /aegis_filter.wasm
