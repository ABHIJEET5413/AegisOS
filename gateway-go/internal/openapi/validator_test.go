package openapi

import (
	"net/http"
	"testing"
)

const sampleSpec = `{
  "openapi": "3.0.3",
  "paths": {
    "/api/v1/users/{id}": {
      "get": {
        "parameters": [
          {"name": "id", "in": "path", "required": true, "schema": {"type": "integer", "minimum": 1}},
          {"name": "role", "in": "query", "schema": {"type": "string", "enum": ["user", "staff"]}},
          {"name": "X-Tenant", "in": "header", "required": true, "schema": {"type": "string", "format": "uuid"}}
        ]
      },
      "post": {
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["email", "name"],
                "properties": {
                  "email": {"type": "string", "format": "email"},
                  "name": {"type": "string", "minLength": 2, "maxLength": 64}
                }
              }
            }
          }
        }
      }
    }
  }
}`

func TestOpenAPIValidatorFullCoverage(t *testing.T) {
	v := NewValidator("users-api")
	n, err := v.LoadSpecJSON([]byte(sampleSpec), "enforce")
	if err != nil || n != 1 {
		t.Fatalf("LoadSpecJSON failed: n=%d err=%v", n, err)
	}

	hdrs := http.Header{"X-Tenant": []string{"550e8400-e29b-41d4-a716-446655440000"}}

	// 1. Valid GET
	res := v.Validate("GET", "/api/v1/users/42", "role=user", "", "", hdrs)
	if !res.Checked || !res.Valid || len(res.Violations) != 0 {
		t.Fatalf("expected valid GET, got %+v", res)
	}

	// 2. Shadow endpoint
	res = v.Validate("GET", "/api/v1/shadow/export", "", "", "", hdrs)
	if res.Valid || res.Violations[0].ViolationType != "undocumented_endpoint" {
		t.Fatalf("expected undocumented_endpoint, got %+v", res)
	}

	// 3. Disallowed method
	res = v.Validate("DELETE", "/api/v1/users/42", "", "", "", hdrs)
	if res.Valid || res.Violations[0].ViolationType != "disallowed_method" {
		t.Fatalf("expected disallowed_method, got %+v", res)
	}

	// 4. Invalid path integer & bad UUID header
	res = v.Validate("GET", "/api/v1/users/notanint", "role=superadmin", "", "", http.Header{"X-Tenant": []string{"bad-uuid"}})
	if res.Valid || len(res.Violations) < 3 {
		t.Fatalf("expected >=3 param violations, got %+v", res)
	}

	// 5. Mass assignment injection
	res = v.Validate("POST", "/api/v1/users/42", "", `{"email":"a@b.com","name":"Alice","is_admin":true}`, "application/json", hdrs)
	if res.Valid || res.Violations[0].ViolationType != "mass_assignment" || res.RiskScore < 0.9 {
		t.Fatalf("expected critical mass_assignment violation, got %+v", res)
	}

	// 6. Missing required field
	res = v.Validate("POST", "/api/v1/users/42", "", `{"email":"a@b.com"}`, "application/json", hdrs)
	if res.Valid || res.Violations[0].ViolationType != "missing_required" {
		t.Fatalf("expected missing_required, got %+v", res)
	}

	// 7. Off mode skips checking
	if err := v.SetMode("off"); err != nil {
		t.Fatal(err)
	}
	res = v.Validate("DELETE", "/unknown", "", "", "", nil)
	if res.Checked {
		t.Fatalf("expected unchecked in off mode")
	}
}
