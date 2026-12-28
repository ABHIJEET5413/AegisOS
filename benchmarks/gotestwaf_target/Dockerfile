FROM golang:1.22-alpine AS builder
WORKDIR /src
COPY gateway-go/go.mod gateway-go/go.sum ./
RUN go mod download
COPY benchmarks/gotestwaf_target/main.go ./main.go
RUN CGO_ENABLED=0 go build -o /out/bench-target ./main.go

FROM alpine:3.20
COPY --from=builder /out/bench-target /usr/local/bin/bench-target
ENV TARGET_PORT=8000
EXPOSE 8000
ENTRYPOINT ["/usr/local/bin/bench-target"]
