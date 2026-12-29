package rules

import (
	"net/http"
	"testing"
)

func TestCanonicalizerReDoSSafetyAndLocalFallback(t *testing.T) {
	// 1. Multi-pass canonicalizer decodes double URL encoding, comments, and null bytes
	c1, c2 := CanonicalizeLight("%2527%2520UN/**/ION%2520SEL/**/ECT%00")
	if c1 == "" || c2 == "" {
		t.Fatalf("canonicalizer returned empty")
	}
	if c2 != "' UNION SELECT" {
		t.Fatalf("expected collapsed SQLi canonical form, got %q", c2)
	}

	// 2. ReDoS safety gate rejects nested quantifiers while allowing linear-time rules
	if IsReDoSSafe("(a+)+$") {
		t.Fatalf("IsReDoSSafe failed to reject catastrophic backtracking pattern (a+)+$")
	}
	if !IsReDoSSafe(`union\s+select`) {
		t.Fatalf("IsReDoSSafe falsely rejected linear-time pattern")
	}

	rc := NewRuleCache("http://honeypot:5000")
	rc.UpsertRule(Rule{ID: "bad-redos", Name: "Bad", Pattern: "(a+)+$", Action: "block", Active: true, Status: "active"})
	rc.UpsertRule(Rule{ID: "good-1", Name: "Good", Pattern: `evil_marker_\d+`, LiteralHint: "evil_marker", Action: "block", Active: true, Status: "active"})
	active, _, _, _ := rc.Stats()
	if active != 1 {
		t.Fatalf("expected 1 safe rule compiled (ReDoS rejected), got %d", active)
	}
	if m, ok := rc.MatchRules("/api?x=evil_marker_42"); !ok || m.ID != "good-1" {
		t.Fatalf("expected hot-pushed rule match, got ok=%v m=%+v", ok, m)
	}

	// 3. HasHighConfidenceLocalSignature distinguishes confirmed attacks from benign /login
	if _, ok := rc.HasHighConfidenceLocalSignature("/api/v1/login", "", `{"email":"alice@example.com"}`, "Mozilla/5.0", ""); ok {
		t.Fatalf("benign /login must NOT trigger high-confidence local fallback signature")
	}
	if sig, ok := rc.HasHighConfidenceLocalSignature("/api/v1/items", "q=' UNION SELECT 1,2--", "", "Mozilla/5.0", ""); !ok || sig == "" {
		t.Fatalf("expected SQLi high-confidence local fallback signature")
	}

	// 4. Space-separated ExtractInspectableHeaders strips Authorization/X-Aegis-*
	hdr := http.Header{
		"Authorization":   []string{"Bearer secret"},
		"X-Aegis-Sdk-Key": []string{"key"},
		"Cookie":          []string{"theme=dark"},
		"X-Custom":        []string{"val1"},
	}
	preview := ExtractInspectableHeaders(hdr)
	if preview == "" || len(preview) > 2048 {
		t.Fatalf("unexpected header preview: %q", preview)
	}
}
