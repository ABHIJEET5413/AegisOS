package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// UpstreamEntry represents a single backend replica URL.
type UpstreamEntry struct {
	ID      string `json:"id" yaml:"id"`
	URL     string `json:"url" yaml:"url"`
	Service string `json:"service,omitempty" yaml:"service,omitempty"`
	Healthy *bool  `json:"healthy,omitempty" yaml:"healthy,omitempty"`
}

// RouteSpec defines a per-service routing pool for multi-service edge proxying.
type RouteSpec struct {
	Service       string          `json:"service" yaml:"service"`
	HostMatch     []string        `json:"host_match" yaml:"host_match"`
	PathPrefix    string          `json:"path_prefix" yaml:"path_prefix"`
	StripPrefix   bool            `json:"strip_prefix" yaml:"strip_prefix"`
	InlineProtect *bool           `json:"inline_protect,omitempty" yaml:"inline_protect,omitempty"`
	H2CUpstream   bool            `json:"h2c_upstream,omitempty" yaml:"h2c_upstream,omitempty"`
	Upstreams     []UpstreamEntry `json:"upstreams" yaml:"upstreams"`
}

// Config holds full runtime configuration for the AegisOS Go Edge Gateway.
type Config struct {
	Environment         string
	ProxyHost           string
	ProxyPort           int
	ControlHost         string
	ControlPort         int
	ControlToken        string
	EngineURL           string
	SDKAPIKey           string
	HoneypotURL         string
	Mode                string // autonomous | monitor | shadow
	InlineProtect       bool
	MaxBodyBytes        int64
	HeadInspectBytes    int // default 131072 (128 KB)
	TailInspectBytes    int // default 16384  (16 KB)
	InspectTimeout      time.Duration
	DefaultRateLimitRPM int
	MaxCacheEntries     int
	MaxCacheEntryBytes  int
	MaxCacheMemoryBytes int
	HealthCheckPath     string
	HealthInterval      time.Duration
	TrustedProxies      []string
	InitialUpstreams    []string
	InitialRoutes       []RouteSpec
	// TLS, HTTP/2 & HTTP/3 (QUIC) options
	TLSCertFile     string
	TLSKeyFile      string
	TLSReloadPeriod time.Duration
	ACMEDomains     []string
	ACMECacheDir    string
	ACMEEmail       string
	EnableH2C       bool
	HTTP3Enabled    bool
	// Embedded Coraza + OWASP CRS v4 options
	CRSEnabled          bool
	CRSParanoiaLevel    int
	CRSAdaptivePL       bool
	CRSMaxAdaptivePL    int
	CRSEscalationTTL    time.Duration
	CRSAnomalyThreshold int
	CRSAction           string // block | honeypot | monitor
	CRSExtraRules       string
	AllowedMethods      []string
	// v7.0 In-Process Layer-2 (Pure ML, OpenAPI, BOLA) & JA4/JA4H Fingerprinting
	InProcessLayer2 bool
	BOLAEnabled     bool
	BOLAAction      string
	JA4AllowList    []string
	JA4DenyList     []string
	// Deterministic fail-mode on Engine timeout (open | closed)
	FailMode string
	// Testing toggle
	DisableBackgroundSync bool
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}

func envInt64(key string, fallback int64) int64 {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			return n
		}
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if v == "" {
		return fallback
	}
	return v == "true" || v == "1" || v == "yes"
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// ParseRoutesConfig parses AEGIS_ROUTES as inline JSON/YAML or a file path.
func ParseRoutesConfig(raw string) ([]RouteSpec, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	data := []byte(trimmed)
	if !strings.HasPrefix(trimmed, "[") && !strings.HasPrefix(trimmed, "{") && !strings.Contains(trimmed, "\n") {
		if b, err := os.ReadFile(trimmed); err == nil {
			data = b
		}
	}

	// Accept either a JSON/YAML array of RouteSpec or an object with `routes: [...]`
	var list []RouteSpec
	if err := json.Unmarshal(data, &list); err == nil && len(list) > 0 {
		return list, nil
	}
	var wrapper struct {
		Routes []RouteSpec `json:"routes" yaml:"routes"`
	}
	if err := json.Unmarshal(data, &wrapper); err == nil && len(wrapper.Routes) > 0 {
		return wrapper.Routes, nil
	}
	if err := yaml.Unmarshal(data, &list); err == nil && len(list) > 0 {
		return list, nil
	}
	if err := yaml.Unmarshal(data, &wrapper); err == nil && len(wrapper.Routes) > 0 {
		return wrapper.Routes, nil
	}
	return nil, fmt.Errorf("failed to parse AEGIS_ROUTES configuration")
}

// LoadFromEnv loads Config from environment variables and validates fail-closed security.
func LoadFromEnv() (Config, error) {
	cfg := Config{
		Environment:         strings.ToLower(envOr("AEGIS_ENV", "production")),
		ProxyHost:           envOr("GATEWAY_HOST", "0.0.0.0"),
		ProxyPort:           envInt("GATEWAY_PORT", 8080),
		ControlHost:         envOr("GATEWAY_CONTROL_HOST", "127.0.0.1"),
		ControlPort:         envInt("GATEWAY_CONTROL_PORT", 8081),
		ControlToken:        strings.TrimSpace(os.Getenv("AEGIS_GATEWAY_CONTROL_TOKEN")),
		EngineURL:           strings.TrimRight(envOr("AEGIS_ENGINE_URL", "http://engine:9000"), "/"),
		SDKAPIKey:           strings.TrimSpace(os.Getenv("AEGIS_SDK_API_KEY")),
		HoneypotURL:         strings.TrimRight(envOr("AEGIS_HONEYPOT_URL", "http://honeypot:5000"), "/"),
		Mode:                strings.ToLower(envOr("AEGIS_MODE", "autonomous")),
		InlineProtect:       envBool("GATEWAY_INLINE_PROTECT", false),
		MaxBodyBytes:        envInt64("MAX_BODY_BYTES", 10*1024*1024),
		HeadInspectBytes:    envInt("GATEWAY_MAX_INSPECT_BYTES", envInt("AEGIS_MAX_INSPECT_BYTES", 131072)),
		TailInspectBytes:    envInt("GATEWAY_TAIL_INSPECT_BYTES", envInt("AEGIS_TAIL_INSPECT_BYTES", 16384)),
		InspectTimeout:      time.Duration(envInt("GATEWAY_INSPECT_TIMEOUT_MS", envInt("AEGIS_INSPECT_TIMEOUT_MS", 200))) * time.Millisecond,
		DefaultRateLimitRPM: envInt("GATEWAY_DEFAULT_RATE_LIMIT_RPM", envInt("AEGIS_RATE_LIMIT_RPM", 600)),
		MaxCacheEntries:     envInt("GATEWAY_MAX_CACHE_ENTRIES", 1000),
		MaxCacheEntryBytes:  envInt("GATEWAY_MAX_CACHE_ENTRY_BYTES", 256*1024),
		MaxCacheMemoryBytes: envInt("GATEWAY_MAX_CACHE_MEMORY_BYTES", 32*1024*1024),
		HealthCheckPath:     envOr("GATEWAY_HEALTH_PATH", "/health"),
		HealthInterval:      time.Duration(envInt("GATEWAY_HEALTH_INTERVAL_MS", 5000)) * time.Millisecond,
		TrustedProxies:      splitCSV(os.Getenv("TRUSTED_PROXIES")),
		TLSCertFile:         strings.TrimSpace(os.Getenv("AEGIS_TLS_CERT_FILE")),
		TLSKeyFile:          strings.TrimSpace(os.Getenv("AEGIS_TLS_KEY_FILE")),
		TLSReloadPeriod:     time.Duration(envInt("AEGIS_TLS_RELOAD_SEC", 30)) * time.Second,
		ACMEDomains:         splitCSV(os.Getenv("AEGIS_ACME_DOMAINS")),
		ACMECacheDir:        envOr("AEGIS_ACME_CACHE_DIR", "/tmp/aegis-acme-cache"),
		ACMEEmail:           strings.TrimSpace(os.Getenv("AEGIS_ACME_EMAIL")),
		EnableH2C:           envBool("AEGIS_ENABLE_H2C", true),
		HTTP3Enabled:        envBool("AEGIS_HTTP3_ENABLED", false),
		CRSEnabled:          envBool("AEGIS_CRS_ENABLED", true),
		CRSParanoiaLevel:    envInt("AEGIS_CRS_PARANOIA_LEVEL", 1),
		CRSAdaptivePL:       envBool("AEGIS_CRS_ADAPTIVE_PL", true),
		CRSMaxAdaptivePL:    envInt("AEGIS_CRS_MAX_ADAPTIVE_PL", 3),
		CRSEscalationTTL:    time.Duration(envInt("AEGIS_CRS_ESCALATION_TTL_SEC", 300)) * time.Second,
		CRSAnomalyThreshold: envInt("AEGIS_CRS_ANOMALY_THRESHOLD", 5),
		CRSAction:           strings.ToLower(envOr("AEGIS_CRS_ACTION", "block")),
		CRSExtraRules:       strings.TrimSpace(os.Getenv("AEGIS_CRS_EXTRA_RULES")),
		AllowedMethods:      splitCSV(os.Getenv("AEGIS_ALLOWED_METHODS")),
		InProcessLayer2:     envBool("AEGIS_INPROCESS_LAYER2", true),
		BOLAEnabled:         envBool("AEGIS_BOLA_ENABLED", true),
		BOLAAction:          strings.ToLower(envOr("AEGIS_BOLA_ACTION", "rate_limit")),
		JA4AllowList:        splitCSV(os.Getenv("AEGIS_JA4_ALLOWLIST")),
		JA4DenyList:         splitCSV(os.Getenv("AEGIS_JA4_DENYLIST")),
		FailMode:            strings.ToLower(envOr("AEGIS_FAIL_MODE", "open")),
	}

	// Single-backend zero-code shortcut: UPSTREAM_URL or INITIAL_UPSTREAMS
	if u := strings.TrimSpace(os.Getenv("UPSTREAM_URL")); u != "" {
		cfg.InitialUpstreams = append(cfg.InitialUpstreams, u)
	}
	cfg.InitialUpstreams = append(cfg.InitialUpstreams, splitCSV(os.Getenv("INITIAL_UPSTREAMS"))...)

	if rawRoutes := strings.TrimSpace(os.Getenv("AEGIS_ROUTES")); rawRoutes != "" {
		routes, err := ParseRoutesConfig(rawRoutes)
		if err != nil {
			return cfg, err
		}
		cfg.InitialRoutes = routes
	}

	if err := cfg.NormalizeAndValidate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// NormalizeAndValidate applies safe bounds and fail-closed production token checks.
func (c *Config) NormalizeAndValidate() error {
	if c.Environment == "" {
		c.Environment = "production"
	}
	if c.Mode == "" {
		c.Mode = "autonomous"
	}
	if c.HeadInspectBytes <= 0 {
		c.HeadInspectBytes = 131072
	}
	if c.HeadInspectBytes > 262144 {
		c.HeadInspectBytes = 262144
	}
	if c.TailInspectBytes <= 0 {
		c.TailInspectBytes = 16384
	}
	if c.TailInspectBytes > 65536 {
		c.TailInspectBytes = 65536
	}
	if c.MaxBodyBytes <= 0 {
		c.MaxBodyBytes = 10 * 1024 * 1024
	}
	if c.InspectTimeout <= 0 {
		c.InspectTimeout = 200 * time.Millisecond
	}
	if c.DefaultRateLimitRPM <= 0 {
		c.DefaultRateLimitRPM = 600
	}
	if c.MaxCacheEntries <= 0 {
		c.MaxCacheEntries = 1000
	}
	if c.MaxCacheEntryBytes <= 0 {
		c.MaxCacheEntryBytes = 256 * 1024
	}
	if c.MaxCacheMemoryBytes <= 0 {
		c.MaxCacheMemoryBytes = 32 * 1024 * 1024
	}
	if c.HealthCheckPath == "" {
		c.HealthCheckPath = "/health"
	}
	if c.TLSReloadPeriod <= 0 {
		c.TLSReloadPeriod = 30 * time.Second
	}
	if c.CRSParanoiaLevel < 1 {
		c.CRSParanoiaLevel = 1
	}
	if c.CRSParanoiaLevel > 4 {
		c.CRSParanoiaLevel = 4
	}
	if c.CRSMaxAdaptivePL < 2 {
		c.CRSMaxAdaptivePL = 3
	}
	if c.CRSMaxAdaptivePL > 4 {
		c.CRSMaxAdaptivePL = 4
	}
	if c.CRSEscalationTTL <= 0 {
		c.CRSEscalationTTL = 300 * time.Second
	}
	if c.BOLAAction == "" {
		c.BOLAAction = "rate_limit"
	}
	if c.CRSAnomalyThreshold <= 0 {
		c.CRSAnomalyThreshold = 5
	}
	c.CRSAction = strings.ToLower(strings.TrimSpace(c.CRSAction))
	if c.CRSAction != "block" && c.CRSAction != "honeypot" && c.CRSAction != "monitor" {
		c.CRSAction = "block"
	}
	c.FailMode = strings.ToLower(strings.TrimSpace(c.FailMode))
	if c.FailMode != "open" && c.FailMode != "closed" {
		c.FailMode = "open"
	}
	if len(c.AllowedMethods) == 0 {
		c.AllowedMethods = []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
	} else {
		for i, m := range c.AllowedMethods {
			c.AllowedMethods[i] = strings.ToUpper(strings.TrimSpace(m))
		}
	}
	c.EngineURL = strings.TrimRight(c.EngineURL, "/")
	c.HoneypotURL = strings.TrimRight(c.HoneypotURL, "/")

	if c.ControlToken == "" {
		if strings.ToLower(c.Environment) == "production" {
			return fmt.Errorf("fail-closed security error: AEGIS_GATEWAY_CONTROL_TOKEN is required in production mode")
		}
		buf := make([]byte, 16)
		_, _ = rand.Read(buf)
		c.ControlToken = "dev_gw_" + hex.EncodeToString(buf)
		log.Printf("[gateway-go] WARNING: dev mode auto-generated control token: %s", c.ControlToken)
	}
	return nil
}
