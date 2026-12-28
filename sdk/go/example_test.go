package aegis_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"

	aegis "github.com/ABHIJEET5413/AegisOS/sdk/go"
)

func ExampleNew() {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/items", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})

	mw, err := aegis.New(aegis.Config{
		EngineURL:             "http://127.0.0.1:9000",
		APIKey:                "example-sdk-key",
		ServiceName:           "payments-go",
		TrustProxy:            true,
		TrustedProxies:        []string{"127.0.0.1/32", "10.0.0.0/8"},
		MaxInspectBytes:       aegis.DefaultMaxInspectBytes, // 128 KB streaming peek
		DisableBackgroundSync: true,
	})
	if err != nil {
		panic(err)
	}
	defer mw.Close()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/items", nil)
	rec := httptest.NewRecorder()
	mw.Handler(mux).ServeHTTP(rec, req)

	fmt.Println(rec.Code)
	// Output: 200
}

func ExampleMiddleware_Handler() {
	mw, err := aegis.New(aegis.Config{
		ServiceName:           "catalog-go",
		DisableBackgroundSync: true,
	})
	if err != nil {
		panic(err)
	}
	defer mw.Close()

	// Hot-push a linear-time RE2 blocking rule dynamically without restarting
	mw.RuleCache().UpsertRule(aegis.Rule{
		ID:          "rule-example-1",
		Name:        "Block Probe Signature",
		Pattern:     `exploit_signature_42`,
		LiteralHint: "exploit_signature",
		Action:      "block",
		Status:      "active",
	})

	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/search?q=exploit_signature_42", nil)
	mw.Handler(app).ServeHTTP(rec, req)

	fmt.Println(rec.Code)
	// Output: 403
}
