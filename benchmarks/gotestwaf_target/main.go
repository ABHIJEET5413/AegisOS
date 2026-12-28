package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"strings"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

func main() {
	port := os.Getenv("TARGET_PORT")
	if port == "" {
		port = "8000"
	}
	debugLog := os.Getenv("BENCH_DEBUG") == "1"

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		var bodyPreview []byte
		if r.Body != nil {
			bodyPreview, _ = io.ReadAll(io.LimitReader(r.Body, 4096))
			_, _ = io.Copy(io.Discard, r.Body)
			_ = r.Body.Close()
		}
		if debugLog {
			log.Printf("[bench-target] proto=%s method=%s path=%s ct=%q hdrs=%v bodyLen=%d",
				r.Proto, r.Method, r.URL.Path, r.Header.Get("Content-Type"), r.Header, len(bodyPreview))
		}

		// Native HTTP/2 gRPC handler (supports Trailers-Only UNIMPLEMENTED on POST /, standard grpc.health.v1.Health/Check SERVING=1, and generic RPCs)
		ct := strings.ToLower(r.Header.Get("Content-Type"))
		if strings.HasPrefix(ct, "application/grpc") || (r.ProtoMajor == 2 && r.Method == http.MethodPost && strings.HasPrefix(r.Header.Get("Te"), "trailers")) {
			w.Header().Set("Content-Type", "application/grpc")
			if r.URL.Path == "/" {
				// Standard gRPC Trailers-Only response for root path probe (sets Grpc-Status in initial HEADERS frame)
				w.Header().Set("Grpc-Status", "12")
				w.Header().Set("Grpc-Message", "unknown service")
				w.WriteHeader(http.StatusOK)
				return
			}
			if r.URL.Path == "/grpc.health.v1.Health/Check" {
				// Standard gRPC Health v1 behavior: unknown service name returns NOT_FOUND (5)
				w.Header().Set("Grpc-Status", "5")
				w.Header().Set("Grpc-Message", "service not found")
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusOK)
			// Valid empty Protobuf response frame
			_, _ = w.Write([]byte{0, 0, 0, 0, 0})
			w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
			w.Header().Set(http.TrailerPrefix+"Grpc-Message", "")
			return
		}

		if r.URL.Path == "/health" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}

		if strings.HasPrefix(strings.ToLower(r.URL.Path), "/graphql") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":{"__typename":"Query","viewer":{"id":"1","name":"aegis-bench","status":"ok"}}}`))
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":     true,
			"method": r.Method,
			"path":   r.URL.Path,
		})
	})

	h2s := &http2.Server{}
	srv := &http.Server{
		Addr:    "0.0.0.0:" + port,
		Handler: h2c.NewHandler(mux, h2s),
	}
	log.Printf("[bench-target] Multi-protocol REST + GraphQL + gRPC (h2c) target listening on :%s", port)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}
