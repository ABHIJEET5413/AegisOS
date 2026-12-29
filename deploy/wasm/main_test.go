package main

import (
	"testing"

	"github.com/tetratelabs/proxy-wasm-go-sdk/proxywasm/proxytest"
	"github.com/tetratelabs/proxy-wasm-go-sdk/proxywasm/types"
)

func TestProxyWasmCleanFastPathAndAntiSpoofing(t *testing.T) {
	cfgJSON := `{"service_name":"checkout","trusted_proxies":["10.0.0.0/8"],"denied_ips":["198.51.100.42"]}`
	opt := proxytest.NewEmulatorOption().
		WithVMContext(NewVMContext()).
		WithPluginConfiguration([]byte(cfgJSON))
	host, reset := proxytest.NewHostEmulator(opt)
	defer reset()

	if st := host.StartPlugin(); st != types.OnPluginStartStatusOK {
		t.Fatalf("plugin failed to start: %v", st)
	}

	// 1. Clean GET request with trusted proxy XFF -> allowed & real client IP resolved
	id := host.InitializeHttpContext()
	action := host.CallOnRequestHeaders(id, [][2]string{
		{":method", "GET"},
		{":path", "/api/v1/items?page=1"},
		{"x-forwarded-for", "203.0.113.9, 10.0.0.5"},
		{"x-aegis-client-ip", "1.2.3.4"},
	}, true)
	if action != types.ActionContinue {
		t.Fatalf("expected ActionContinue for clean GET, got %v", action)
	}
	hdrs := host.GetCurrentRequestHeaders(id)
	foundIP := ""
	for _, kv := range hdrs {
		if kv[0] == "x-aegis-client-ip" {
			foundIP = kv[1]
		}
	}
	if foundIP != "203.0.113.9" {
		t.Fatalf("anti-spoofing failed: expected 203.0.113.9, got %q", foundIP)
	}

	// 2. Denied IP -> blocked with 403
	id2 := host.InitializeHttpContext()
	act2 := host.CallOnRequestHeaders(id2, [][2]string{
		{":method", "GET"},
		{":path", "/api/v1/items"},
		{"x-forwarded-for", "198.51.100.42, 10.0.0.5"},
	}, true)
	if act2 != types.ActionPause {
		t.Fatalf("expected ActionPause for denied IP, got %v", act2)
	}
	if resp := host.GetSentLocalResponse(id2); resp == nil || resp.StatusCode != 403 {
		t.Fatalf("expected 403 local response for denied IP, got %+v", resp)
	}
}

func TestProxyWasmLocalOWASPScreeningAndMethodEnforcement(t *testing.T) {
	opt := proxytest.NewEmulatorOption().
		WithVMContext(NewVMContext()).
		WithPluginConfiguration([]byte(`{"service_name":"api","escalate_engine":false}`))
	host, reset := proxytest.NewHostEmulator(opt)
	defer reset()
	host.StartPlugin()

	// 1. Disallowed HTTP method (non-crud) -> 403
	idMethod := host.InitializeHttpContext()
	if act := host.CallOnRequestHeaders(idMethod, [][2]string{
		{":method", "FOOBAR"},
		{":path", "/api/v1/items"},
	}, true); act != types.ActionPause {
		t.Fatalf("expected ActionPause for FOOBAR method, got %v", act)
	}
	if resp := host.GetSentLocalResponse(idMethod); resp == nil || resp.StatusCode != 403 {
		t.Fatalf("expected 403 for disallowed method, got %+v", resp)
	}

	// 2. Double-encoded LFI in path -> 403
	idLFI := host.InitializeHttpContext()
	if act := host.CallOnRequestHeaders(idLFI, [][2]string{
		{":method", "GET"},
		{":path", "/files/%252e%252e/%252e%252e/etc/passwd"},
	}, true); act != types.ActionPause {
		t.Fatalf("expected ActionPause for LFI, got %v", act)
	}
	if resp := host.GetSentLocalResponse(idLFI); resp == nil || resp.StatusCode != 403 {
		t.Fatalf("expected 403 for LFI, got %+v", resp)
	}

	// 3. XSS inside bounded POST body -> 403
	idXSS := host.InitializeHttpContext()
	if act := host.CallOnRequestHeaders(idXSS, [][2]string{
		{":method", "POST"},
		{":path", "/api/v1/comments"},
		{"content-type", "application/json"},
	}, false); act != types.ActionContinue {
		t.Fatalf("expected ActionContinue before body, got %v", act)
	}
	if act := host.CallOnRequestBody(idXSS, []byte(`{"text":"<svg onload=alert(1)>"}`), true); act != types.ActionPause {
		t.Fatalf("expected ActionPause on XSS body, got %v", act)
	}
	if resp := host.GetSentLocalResponse(idXSS); resp == nil || resp.StatusCode != 403 {
		t.Fatalf("expected 403 for XSS body, got %+v", resp)
	}
}

func TestProxyWasmEngineEscalationFailClosedAndLocalFallback(t *testing.T) {
	// 1. Engine escalation: fail_mode=open + benign /login timeout -> resumes cleanly (fail-open)
	//    AND fail_mode=open + SQLi timeout -> local fallback 403!
	optOpen := proxytest.NewEmulatorOption().
		WithVMContext(NewVMContext()).
		WithPluginConfiguration([]byte(`{"service_name":"auth","engine_cluster":"aegis_engine","sdk_api_key":"k1","escalate_engine":true,"fail_mode":"open"}`))
	hostOpen, resetOpen := proxytest.NewHostEmulator(optOpen)
	hostOpen.StartPlugin()

	idBenign := hostOpen.InitializeHttpContext()
	actBen := hostOpen.CallOnRequestHeaders(idBenign, [][2]string{
		{":method", "GET"},
		{":path", "/api/v1/login"},
	}, true)
	if actBen != types.ActionPause {
		t.Fatalf("expected ActionPause awaiting Engine callout, got %v", actBen)
	}
	calls := hostOpen.GetCalloutAttributesFromContext(idBenign)
	if len(calls) != 1 {
		t.Fatalf("expected 1 Engine HTTP callout, got %d", len(calls))
	}
	// Simulate Engine 503 failure -> benign /login fails OPEN
	hostOpen.CallOnHttpCallResponse(calls[0].CalloutID, [][2]string{{":status", "503"}}, nil, nil)
	if resp := hostOpen.GetSentLocalResponse(idBenign); resp != nil {
		t.Fatalf("expected fail-open resume on benign /login timeout, got local response %+v", resp)
	}

	// Now send high-confidence SQLi with Engine returning 503 -> MUST block locally even in fail_mode=open!
	idSQLi := hostOpen.InitializeHttpContext()
	actSQLi := hostOpen.CallOnRequestHeaders(idSQLi, [][2]string{
		{":method", "GET"},
		{":path", "/api/v1/items?q=' UNION SELECT 1,2--"},
	}, true)
	if actSQLi != types.ActionPause {
		t.Fatalf("expected ActionPause awaiting Engine callout, got %v", actSQLi)
	}
	calls2 := hostOpen.GetCalloutAttributesFromContext(idSQLi)
	hostOpen.CallOnHttpCallResponse(calls2[0].CalloutID, [][2]string{{":status", "503"}}, nil, nil)
	if resp := hostOpen.GetSentLocalResponse(idSQLi); resp == nil || resp.StatusCode != 403 {
		t.Fatalf("expected 403 local high-confidence fallback on Engine failure, got %+v", resp)
	}
	// Release proxytest global host lock before initializing the second HostEmulator!
	resetOpen()

	// 2. Engine escalation: fail_mode=closed + Engine 503 -> MUST return 503 FAIL_CLOSED even on benign /login!
	optClosed := proxytest.NewEmulatorOption().
		WithVMContext(NewVMContext()).
		WithPluginConfiguration([]byte(`{"service_name":"auth","engine_cluster":"aegis_engine","escalate_engine":true,"fail_mode":"closed"}`))
	hostClosed, resetClosed := proxytest.NewHostEmulator(optClosed)
	defer resetClosed()
	hostClosed.StartPlugin()

	idClosed := hostClosed.InitializeHttpContext()
	hostClosed.CallOnRequestHeaders(idClosed, [][2]string{
		{":method", "GET"},
		{":path", "/api/v1/login"},
	}, true)
	calls3 := hostClosed.GetCalloutAttributesFromContext(idClosed)
	hostClosed.CallOnHttpCallResponse(calls3[0].CalloutID, [][2]string{{":status", "503"}}, nil, nil)
	if resp := hostClosed.GetSentLocalResponse(idClosed); resp == nil || resp.StatusCode != 503 {
		t.Fatalf("expected 503 FAIL_CLOSED on Engine failure, got %+v", resp)
	}
}
