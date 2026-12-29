package metrics

import (
	"fmt"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// Collector exports zero-dependency Prometheus text-format metrics for gateway-go v7.0.
type Collector struct {
	mu                sync.RWMutex
	requestsBySvc     map[string]*atomic.Int64
	decisionsByKey    map[string]*atomic.Int64
	upstreamErrors    atomic.Int64
	cacheHits         atomic.Int64
	rateLimited       atomic.Int64
	ruleHits          atomic.Int64
	crsBlocksByPL     [5]atomic.Int64 // index 1..4
	crsPLEscalations  atomic.Int64
	ja4Fingerprinted  atomic.Int64
	ja4Blocks         atomic.Int64
	inprocMLAnomalies atomic.Int64
	inprocOpenAPIViol atomic.Int64
	inprocBOLAAlerts  atomic.Int64
	localFallbacks    atomic.Int64
	failClosedCount   atomic.Int64
	totalDurationUs   atomic.Int64
	totalRequests     atomic.Int64
}

func New() *Collector {
	return &Collector{
		requestsBySvc:  make(map[string]*atomic.Int64),
		decisionsByKey: make(map[string]*atomic.Int64),
	}
}

func (c *Collector) IncRequest(service, decision string, latencyUs int64) {
	c.totalRequests.Add(1)
	if latencyUs > 0 {
		c.totalDurationUs.Add(latencyUs)
	}
	if decision == "CACHED" {
		c.cacheHits.Add(1)
	} else if decision == "RATE_LIMITED" {
		c.rateLimited.Add(1)
	}
	c.mu.RLock()
	svcCtr, ok1 := c.requestsBySvc[service]
	decKey := service + "\x00" + decision
	decCtr, ok2 := c.decisionsByKey[decKey]
	c.mu.RUnlock()
	if !ok1 || !ok2 {
		c.mu.Lock()
		if svcCtr = c.requestsBySvc[service]; svcCtr == nil {
			svcCtr = &atomic.Int64{}
			c.requestsBySvc[service] = svcCtr
		}
		if decCtr = c.decisionsByKey[decKey]; decCtr == nil {
			decCtr = &atomic.Int64{}
			c.decisionsByKey[decKey] = decCtr
		}
		c.mu.Unlock()
	}
	svcCtr.Add(1)
	decCtr.Add(1)
}

func (c *Collector) IncRuleHit() { c.ruleHits.Add(1) }

func (c *Collector) IncCRSBlock() { c.IncCRSBlockAtPL(1) }

func (c *Collector) IncCRSBlockAtPL(pl int) {
	if pl < 1 || pl > 4 {
		pl = 1
	}
	c.crsBlocksByPL[pl].Add(1)
	c.ruleHits.Add(1)
}

func (c *Collector) IncCRSPLEscalation()  { c.crsPLEscalations.Add(1) }
func (c *Collector) IncJA4Fingerprinted() { c.ja4Fingerprinted.Add(1) }
func (c *Collector) IncJA4Block()         { c.ja4Blocks.Add(1); c.ruleHits.Add(1) }
func (c *Collector) IncInprocMLAnomaly()  { c.inprocMLAnomalies.Add(1) }
func (c *Collector) IncInprocOpenAPI()    { c.inprocOpenAPIViol.Add(1) }
func (c *Collector) IncInprocBOLA()       { c.inprocBOLAAlerts.Add(1) }
func (c *Collector) IncLocalFallback()    { c.localFallbacks.Add(1) }
func (c *Collector) IncFailClosed()       { c.failClosedCount.Add(1) }
func (c *Collector) IncUpstreamError()    { c.upstreamErrors.Add(1) }

// RenderPrometheus formats metrics in Prometheus exposition format 0.0.4.
func (c *Collector) RenderPrometheus() string {
	var b strings.Builder
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	b.WriteString("# HELP aegis_gateway_requests_total Total HTTP/HTTP2/HTTP3 requests processed by AegisOS Go Edge Gateway\n")
	b.WriteString("# TYPE aegis_gateway_requests_total counter\n")
	c.mu.RLock()
	svcKeys := make([]string, 0, len(c.requestsBySvc))
	for k := range c.requestsBySvc {
		svcKeys = append(svcKeys, k)
	}
	sort.Strings(svcKeys)
	for _, k := range svcKeys {
		fmt.Fprintf(&b, "aegis_gateway_requests_total{service=%q} %d\n", k, c.requestsBySvc[k].Load())
	}

	b.WriteString("# HELP aegis_gateway_decisions_total Total edge security/optimization decisions\n")
	b.WriteString("# TYPE aegis_gateway_decisions_total counter\n")
	decKeys := make([]string, 0, len(c.decisionsByKey))
	for k := range c.decisionsByKey {
		decKeys = append(decKeys, k)
	}
	sort.Strings(decKeys)
	for _, k := range decKeys {
		parts := strings.SplitN(k, "\x00", 2)
		fmt.Fprintf(&b, "aegis_gateway_decisions_total{service=%q,decision=%q} %d\n", parts[0], parts[1], c.decisionsByKey[k].Load())
	}
	c.mu.RUnlock()

	fmt.Fprintf(&b, "# TYPE aegis_gateway_cache_hits_total counter\naegis_gateway_cache_hits_total %d\n", c.cacheHits.Load())
	fmt.Fprintf(&b, "# TYPE aegis_gateway_rate_limited_total counter\naegis_gateway_rate_limited_total %d\n", c.rateLimited.Load())
	fmt.Fprintf(&b, "# TYPE aegis_gateway_rule_hits_total counter\naegis_gateway_rule_hits_total %d\n", c.ruleHits.Load())

	b.WriteString("# HELP aegis_gateway_crs_blocks_total Embedded Coraza OWASP CRS v4 blocks by paranoia level\n")
	b.WriteString("# TYPE aegis_gateway_crs_blocks_total counter\n")
	for pl := 1; pl <= 4; pl++ {
		fmt.Fprintf(&b, "aegis_gateway_crs_blocks_total{paranoia_level=\"%d\"} %d\n", pl, c.crsBlocksByPL[pl].Load())
	}
	fmt.Fprintf(&b, "# TYPE aegis_gateway_crs_pl_escalations_total counter\naegis_gateway_crs_pl_escalations_total %d\n", c.crsPLEscalations.Load())
	fmt.Fprintf(&b, "# TYPE aegis_gateway_ja4_fingerprinted_total counter\naegis_gateway_ja4_fingerprinted_total %d\n", c.ja4Fingerprinted.Load())
	fmt.Fprintf(&b, "# TYPE aegis_gateway_ja4_blocks_total counter\naegis_gateway_ja4_blocks_total %d\n", c.ja4Blocks.Load())
	fmt.Fprintf(&b, "# TYPE aegis_gateway_inprocess_ml_anomalies_total counter\naegis_gateway_inprocess_ml_anomalies_total %d\n", c.inprocMLAnomalies.Load())
	fmt.Fprintf(&b, "# TYPE aegis_gateway_inprocess_openapi_violations_total counter\naegis_gateway_inprocess_openapi_violations_total %d\n", c.inprocOpenAPIViol.Load())
	fmt.Fprintf(&b, "# TYPE aegis_gateway_inprocess_bola_alerts_total counter\naegis_gateway_inprocess_bola_alerts_total %d\n", c.inprocBOLAAlerts.Load())
	fmt.Fprintf(&b, "# TYPE aegis_gateway_local_fallback_blocks_total counter\naegis_gateway_local_fallback_blocks_total %d\n", c.localFallbacks.Load())
	fmt.Fprintf(&b, "# TYPE aegis_gateway_fail_closed_total counter\naegis_gateway_fail_closed_total %d\n", c.failClosedCount.Load())
	fmt.Fprintf(&b, "# TYPE aegis_gateway_upstream_errors_total counter\naegis_gateway_upstream_errors_total %d\n", c.upstreamErrors.Load())
	fmt.Fprintf(&b, "# TYPE aegis_gateway_request_duration_seconds_sum counter\naegis_gateway_request_duration_seconds_sum %.6f\n", float64(c.totalDurationUs.Load())/1e6)
	fmt.Fprintf(&b, "# TYPE aegis_gateway_request_duration_seconds_count counter\naegis_gateway_request_duration_seconds_count %d\n", c.totalRequests.Load())
	fmt.Fprintf(&b, "# TYPE aegis_gateway_memory_alloc_bytes gauge\naegis_gateway_memory_alloc_bytes %d\n", ms.Alloc)
	fmt.Fprintf(&b, "# TYPE aegis_gateway_goroutines gauge\naegis_gateway_goroutines %d\n", runtime.NumGoroutine())
	return b.String()
}
