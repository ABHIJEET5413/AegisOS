package config

import (
	"testing"
)

func TestParseRoutesJSONAndYAMLAndConfigValidation(t *testing.T) {
	// 1. JSON array format
	jsonRoutes := `[{"service":"billing","path_prefix":"/billing","strip_prefix":true,"upstreams":[{"id":"b1","url":"http://127.0.0.1:8001"}]}]`
	r1, err := ParseRoutesConfig(jsonRoutes)
	if err != nil || len(r1) != 1 || r1[0].Service != "billing" || !r1[0].StripPrefix {
		t.Fatalf("JSON routes parse failed: err=%v routes=%+v", err, r1)
	}

	// 2. YAML wrapper format
	yamlRoutes := `
routes:
  - service: orders
    host_match: ["orders.example.com"]
    path_prefix: /orders
    upstreams:
      - id: o1
        url: http://127.0.0.1:8002
`
	r2, err := ParseRoutesConfig(yamlRoutes)
	if err != nil || len(r2) != 1 || r2[0].Service != "orders" || len(r2[0].HostMatch) != 1 {
		t.Fatalf("YAML routes parse failed: err=%v routes=%+v", err, r2)
	}

	// 3. Production fail-closed when ControlToken missing
	prodBad := Config{Environment: "production", ControlToken: ""}
	if err := prodBad.NormalizeAndValidate(); err == nil {
		t.Fatalf("expected fail-closed error in production mode without ControlToken")
	}

	// 4. Bounds clamping & defaults for CRS, FailMode, AllowedMethods, HTTP/3
	cfg := Config{
		Environment:         "production",
		ControlToken:        "tok-123",
		HeadInspectBytes:    9999999,
		TailInspectBytes:    9999999,
		CRSEnabled:          true,
		CRSParanoiaLevel:    9,
		CRSAnomalyThreshold: 0,
		CRSAction:           "invalid",
		FailMode:            "closed",
		HTTP3Enabled:        true,
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("unexpected validation err: %v", err)
	}
	if cfg.HeadInspectBytes != 262144 || cfg.TailInspectBytes != 65536 {
		t.Fatalf("expected clamped inspect bytes, got head=%d tail=%d", cfg.HeadInspectBytes, cfg.TailInspectBytes)
	}
	if cfg.CRSParanoiaLevel != 4 || cfg.CRSAnomalyThreshold != 5 || cfg.CRSAction != "block" {
		t.Fatalf("CRS normalization failed: PL=%d thresh=%d action=%s", cfg.CRSParanoiaLevel, cfg.CRSAnomalyThreshold, cfg.CRSAction)
	}
	if cfg.FailMode != "closed" || !cfg.HTTP3Enabled || len(cfg.AllowedMethods) != 7 {
		t.Fatalf("unexpected normalized fields: failMode=%s h3=%v methods=%v", cfg.FailMode, cfg.HTTP3Enabled, cfg.AllowedMethods)
	}
}
