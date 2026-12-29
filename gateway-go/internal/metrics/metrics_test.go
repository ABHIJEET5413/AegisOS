package metrics

import (
	"strings"
	"testing"
)

func TestMetricsCollectorPrometheusExposition(t *testing.T) {
	c := New()
	c.IncRequest("billing", "NORMAL", 1200)
	c.IncRequest("billing", "CACHED", 200)
	c.IncRequest("orders", "RATE_LIMITED", 400)
	c.IncCRSBlock()
	c.IncLocalFallback()
	c.IncFailClosed()
	c.IncUpstreamError()

	out := c.RenderPrometheus()
	wantSubstrings := []string{
		`aegis_gateway_requests_total{service="billing"} 2`,
		`aegis_gateway_requests_total{service="orders"} 1`,
		`aegis_gateway_decisions_total{service="billing",decision="CACHED"} 1`,
		`aegis_gateway_cache_hits_total 1`,
		`aegis_gateway_rate_limited_total 1`,
		`aegis_gateway_crs_blocks_total 1`,
		`aegis_gateway_local_fallback_blocks_total 1`,
		`aegis_gateway_fail_closed_total 1`,
		`aegis_gateway_upstream_errors_total 1`,
		`aegis_gateway_request_duration_seconds_count 3`,
	}
	for _, s := range wantSubstrings {
		if !strings.Contains(out, s) {
			t.Fatalf("Prometheus exposition missing %q\nFull output:\n%s", s, out)
		}
	}
}
