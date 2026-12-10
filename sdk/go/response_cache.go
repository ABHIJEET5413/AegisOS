package aegis

import (
	"container/list"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type cacheEntry struct {
	key        string
	status     int
	headers    http.Header
	body       []byte
	byteSize   int
	expiresAt  time.Time
	varyFields []string
}

// ResponseCache is a safe, byte-bounded HTTP LRU response cache.
// Never caches requests carrying Authorization/Cookie or responses with Set-Cookie,
// Cache-Control: private/no-store/no-cache, or Vary: *.
type ResponseCache struct {
	mu                 sync.Mutex
	maxEntries         int
	maxEntryBytes      int
	maxMemoryBytes     int
	currentMemoryBytes int
	emergencyMode      bool
	emergencyTTL       time.Duration
	routeRules         map[string]time.Duration
	publicOptInRoutes  map[string]struct{}
	varyIndex          map[string][]string
	entries            map[string]*list.Element
	lru                *list.List
	hits               int64
	misses             int64
}

func NewResponseCache(maxEntries, maxEntryBytes, maxMemoryBytes int, publicRoutes []string) *ResponseCache {
	if maxEntries <= 0 {
		maxEntries = 1000
	}
	if maxEntryBytes <= 0 {
		maxEntryBytes = 256 * 1024
	}
	if maxMemoryBytes <= 0 {
		maxMemoryBytes = 32 * 1024 * 1024
	}
	pub := make(map[string]struct{}, len(publicRoutes))
	for _, r := range publicRoutes {
		pub[r] = struct{}{}
	}
	return &ResponseCache{
		maxEntries:        maxEntries,
		maxEntryBytes:     maxEntryBytes,
		maxMemoryBytes:    maxMemoryBytes,
		routeRules:        make(map[string]time.Duration),
		publicOptInRoutes: pub,
		varyIndex:         make(map[string][]string),
		entries:           make(map[string]*list.Element),
		lru:               list.New(),
	}
}

func parseCacheControl(val string) map[string]string {
	out := make(map[string]string)
	if val == "" {
		return out
	}
	for _, part := range strings.Split(val, ",") {
		p := strings.TrimSpace(strings.ToLower(part))
		if p == "" {
			continue
		}
		if eq := strings.IndexByte(p, '='); eq > 0 {
			out[strings.TrimSpace(p[:eq])] = strings.Trim(strings.TrimSpace(p[eq+1:]), `"`)
		} else {
			out[p] = "true"
		}
	}
	return out
}

func (c *ResponseCache) SetEmergencyMode(enabled bool, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.emergencyMode = enabled
	if ttl > 0 {
		c.emergencyTTL = ttl
	}
	if !enabled {
		c.clearLocked()
	}
}

func (c *ResponseCache) SetRouteCaching(pathPrefix string, ttl time.Duration, enabled bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !enabled || ttl <= 0 {
		delete(c.routeRules, pathPrefix)
		return
	}
	c.routeRules[pathPrefix] = ttl
}

// SyncCachePolicy atomically synchronizes emergency caching and per-route cache rules
// from an Engine POLICY_SYNC or CACHE_POLICY control message.
func (c *ResponseCache) SyncCachePolicy(emergencyEnabled bool, emergencyTTL time.Duration, cachedRoutes map[string]float64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	prevEmergency := c.emergencyMode
	c.emergencyMode = emergencyEnabled
	if emergencyTTL > 0 {
		c.emergencyTTL = emergencyTTL
	} else if c.emergencyTTL <= 0 {
		c.emergencyTTL = 15 * time.Second
	}
	if prevEmergency && !emergencyEnabled {
		c.clearLocked()
	}
	if cachedRoutes != nil {
		nextRoutes := make(map[string]time.Duration, len(cachedRoutes))
		for route, ttlSec := range cachedRoutes {
			if route != "" && ttlSec > 0 {
				nextRoutes[route] = time.Duration(ttlSec * float64(time.Second))
			}
		}
		c.routeRules = nextRoutes
	}
}

func (c *ResponseCache) GetTTLForRequest(method, path string, headers http.Header) time.Duration {
	if method != http.MethodGet && method != http.MethodHead {
		return 0
	}
	cc := parseCacheControl(headers.Get("Cache-Control"))
	if _, ok := cc["no-store"]; ok {
		return 0
	}
	if _, ok := cc["no-cache"]; ok {
		return 0
	}
	if strings.Contains(strings.ToLower(headers.Get("Pragma")), "no-cache") {
		return 0
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	_, optedIn := c.publicOptInRoutes[path]
	if !optedIn && (headers.Get("Authorization") != "" || headers.Get("Cookie") != "") {
		return 0
	}

	for prefix, ttl := range c.routeRules {
		if path == prefix || strings.HasPrefix(path, prefix) {
			return ttl
		}
	}
	if c.emergencyMode && c.emergencyTTL > 0 {
		return c.emergencyTTL
	}
	return 0
}

func buildCacheKey(method, fullURL string, reqHeaders http.Header, varyFields []string) string {
	base := method + ":" + fullURL
	if len(varyFields) == 0 {
		return base
	}
	var b strings.Builder
	b.WriteString(base)
	for _, f := range varyFields {
		b.WriteByte('|')
		b.WriteString(f)
		b.WriteByte('=')
		b.WriteString(reqHeaders.Get(f))
	}
	return b.String()
}

func (c *ResponseCache) Get(method, fullURL string, reqHeaders http.Header) (status int, headers http.Header, body []byte, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	baseKey := method + ":" + fullURL
	vary := c.varyIndex[baseKey]
	key := buildCacheKey(method, fullURL, reqHeaders, vary)
	elem, exists := c.entries[key]
	if !exists {
		c.misses++
		return 0, nil, nil, false
	}
	ent := elem.Value.(*cacheEntry)
	if time.Now().After(ent.expiresAt) {
		c.removeElementLocked(elem)
		c.misses++
		return 0, nil, nil, false
	}
	c.lru.MoveToFront(elem)
	c.hits++
	return ent.status, ent.headers.Clone(), ent.body, true
}

func (c *ResponseCache) Set(method, fullURL string, status int, respHeaders http.Header, body []byte, ttl time.Duration, reqHeaders http.Header) bool {
	if status != http.StatusOK || ttl <= 0 {
		return false
	}
	if respHeaders.Get("Set-Cookie") != "" {
		return false
	}
	cc := parseCacheControl(respHeaders.Get("Cache-Control"))
	if _, ok := cc["no-store"]; ok {
		return false
	}
	if _, ok := cc["no-cache"]; ok {
		return false
	}
	if _, ok := cc["private"]; ok {
		return false
	}
	if maxAgeRaw, ok := cc["max-age"]; ok {
		if secs, err := strconv.Atoi(maxAgeRaw); err == nil {
			if secs <= 0 {
				return false
			}
			maxAgeTTL := time.Duration(secs) * time.Second
			if maxAgeTTL < ttl {
				ttl = maxAgeTTL
			}
		}
	}

	varyRaw := respHeaders.Get("Vary")
	var varyFields []string
	if varyRaw != "" {
		for _, part := range strings.Split(varyRaw, ",") {
			f := strings.TrimSpace(strings.ToLower(part))
			if f == "*" {
				return false
			}
			if f != "" {
				varyFields = append(varyFields, f)
			}
		}
		sort.Strings(varyFields)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if len(body) > c.maxEntryBytes || len(body) > c.maxMemoryBytes {
		return false
	}

	baseKey := method + ":" + fullURL
	if len(varyFields) > 0 {
		c.varyIndex[baseKey] = varyFields
	}
	key := buildCacheKey(method, fullURL, reqHeaders, varyFields)

	if existing, ok := c.entries[key]; ok {
		c.removeElementLocked(existing)
	}

	for (len(c.entries) >= c.maxEntries || c.currentMemoryBytes+len(body) > c.maxMemoryBytes) && c.lru.Len() > 0 {
		c.removeElementLocked(c.lru.Back())
	}

	bodyCopy := make([]byte, len(body))
	copy(bodyCopy, body)
	cleanHeaders := respHeaders.Clone()
	cleanHeaders.Del("Set-Cookie")
	cleanHeaders.Del("Content-Length")

	ent := &cacheEntry{
		key:        key,
		status:     status,
		headers:    cleanHeaders,
		body:       bodyCopy,
		byteSize:   len(bodyCopy),
		expiresAt:  time.Now().Add(ttl),
		varyFields: varyFields,
	}
	elem := c.lru.PushFront(ent)
	c.entries[key] = elem
	c.currentMemoryBytes += ent.byteSize
	return true
}

func (c *ResponseCache) removeElementLocked(elem *list.Element) {
	if elem == nil {
		return
	}
	ent := elem.Value.(*cacheEntry)
	delete(c.entries, ent.key)
	c.lru.Remove(elem)
	c.currentMemoryBytes -= ent.byteSize
	if c.currentMemoryBytes < 0 {
		c.currentMemoryBytes = 0
	}
}

func (c *ResponseCache) clearLocked() {
	c.entries = make(map[string]*list.Element)
	c.varyIndex = make(map[string][]string)
	c.lru.Init()
	c.currentMemoryBytes = 0
}

func (c *ResponseCache) Stats() (hits, misses int64, entries, memBytes int, emergency bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, c.misses, len(c.entries), c.currentMemoryBytes, c.emergencyMode
}
