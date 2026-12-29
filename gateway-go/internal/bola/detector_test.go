package bola

import "testing"

func TestBOLASequentialAndDistinctAndProbeDetection(t *testing.T) {
	det := NewDetector(Config{
		WindowSec:           60,
		DistinctIDThreshold: 12,
		SequentialThreshold: 5,
		ProbeErrorThreshold: 5,
		ProbeRatioThreshold: 0.55,
		MaxTrackedKeys:      100,
		DefaultAction:       "rate_limit",
	})

	// Benign repeated access to the actor's own object ID => 0% FP
	for i := 0; i < 20; i++ {
		if sig := det.ObserveAt("orders", "/api/v1/orders/500", "10.0.0.5", "s1", "", 200, "", 1000+float64(i)); sig != nil {
			t.Fatalf("unexpected BOLA FP on repeated own-object access: %+v", sig)
		}
	}

	// Sequential IDOR crawl: 1001..1006 (5 consecutive steps)
	var hit *Signal
	for i := 0; i < 6; i++ {
		id := 1001 + i
		hit = det.ObserveAt("orders", "/api/v1/orders/"+itoa(id), "10.0.0.99", "", "Bearer tokA", 200, "", 1000+float64(i))
	}
	if hit == nil || !hit.Detected || hit.SequentialSteps < 5 || hit.Action != "honeypot" {
		t.Fatalf("expected sequential BOLA honeypot escalation, got %+v", hit)
	}

	// 403/404 probe burst across non-sequential UUIDs
	uuids := []string{
		"550e8400-e29b-41d4-a716-446655440001",
		"550e8400-e29b-41d4-a716-446655440002",
		"550e8400-e29b-41d4-a716-446655440003",
		"550e8400-e29b-41d4-a716-446655440004",
		"550e8400-e29b-41d4-a716-446655440005",
	}
	var probeHit *Signal
	for i, u := range uuids {
		probeHit = det.ObserveAt("invoices", "/api/v1/invoices/"+u, "10.0.0.77", "", "", 403, "", 2000+float64(i))
	}
	if probeHit == nil || !probeHit.Detected || probeHit.AuthProbeRatio < 0.9 {
		t.Fatalf("expected auth probe burst BOLA detection, got %+v", probeHit)
	}
}

func TestBOLABoundedLRUEviction(t *testing.T) {
	det := NewDetector(Config{MaxTrackedKeys: 5})
	for i := 0; i < 20; i++ {
		det.ObserveAt("svc", "/api/items/10", "10.0.0."+itoa(i), "", "", 200, "", 1000+float64(i))
	}
	if det.TrackedCount() > 5 {
		t.Fatalf("expected LRU bounded <=5, got %d", det.TrackedCount())
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
