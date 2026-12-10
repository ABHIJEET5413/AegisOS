# `aegis-sdk-go` — Zero-Dependency Go `net/http` Middleware (v3.0)

Attach autonomous cyber-immunity, anti-evasion inspection, silent Shadow Honeypot rerouting, safe HTTP caching, and adaptive rate limiting to any Go HTTP server (`net/http`, `chi`, `gorilla/mux`, `gin`) in **3 lines of code** with **zero third-party dependencies**.

## Install

```bash
go get github.com/ABHIJEET5413/AegisOS/sdk/go
```

## 3-Line Quickstart

```go
package main

import (
	"net/http"
	"os"

	aegis "github.com/ABHIJEET5413/AegisOS/sdk/go"
)

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/items", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})

	mw, err := aegis.New(aegis.Config{
		EngineURL:   os.Getenv("AEGIS_ENGINE_URL"),
		APIKey:      os.Getenv("AEGIS_SDK_API_KEY"),
		ServiceName: "billing-go",
		// Only set TrustProxy: true when running behind a known ingress/gateway CIDR:
		// TrustProxy: true, TrustedProxies: []string{"10.0.0.0/8", "127.0.0.1/32"},
	})
	if err != nil {
		panic(err)
	}
	defer mw.Close()

	_ = http.ListenAndServe(":8080", mw.Handler(mux))
}
```

## Security & Performance Guarantees

- **Zero External Dependencies**: Uses pure Go 1.22 standard library (including RE2 O(n) linear-time regexes and native RFC 6455 WebSocket hot-push).
- **No >64 KB Body-Padding Bypass**: Peeks up to `MaxInspectBytes` (default 64 KB) for inspectable text/JSON/XML/form bodies and replays exact bytes via `io.MultiReader` so multi-MB uploads arrive byte-for-byte intact.
- **Anti-IP-Spoofing**: `TrustProxy` defaults to `false`; walks `X-Forwarded-For` right-to-left across `TrustedProxies`.
- **Safe HTTP Caching**: Never caches `Authorization`, `Cookie`, `Set-Cookie`, `Cache-Control: private/no-store`, or `Vary: *`; enforces byte-accurate LRU limits.
- **Prometheus Metrics**: Exposes `/_aegis/metrics` and `/_aegis/status`.

## Run Tests

```bash
go test -v -race -bench=. ./...
```
