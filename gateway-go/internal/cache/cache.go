package cache

import (
	"container/list"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// CachePolicy matches Engine `CACHE_POLICY` directives.
type CachePolicy struct {
	EmergencyEnabled bool               `json:"emergency_enabled"`
	EmergencyTTLSec  float64            `json:"emergency_ttl_sec"`
	CachedRoutes     map[string]float64 `json:"cached_routes"`
}

type cacheControl struct {
	noStore   bool
	noCache   bool
	isPrivate bool
	maxAge    int
	sMaxAge   int
}

func parseCacheControl(val string) cacheControl {
	cc := cacheControl{maxAge: -1, sMaxAge: -1}
	if val == "" {
		return cc
	}
	for _, raw := range strings.Split(strings.ToLower(val), ",") {
		t := strings.TrimSpace(raw)
		switch {
		case t == "no-store":
			cc.noStore = true
		case t == "no-cache":
			cc.noCache = true
		case t == "private":
			cc.isPrivate = true
		case strings.HasPrefix(t, "max-age="):
			if n, err := strconv.Atoi(t[8:]); err == nil && n >= 0 {
				cc.maxAge = n
			}
		case strings.HasPrefix(t, "s-maxage="):
			if n, err := strconv.Atoi(t[9:]); err == nil && n >= 0 {
				cc.sMaxAge = n
			}
		}
	}
	return cc
}

type cacheItem struct {
	key       string
	status    int
	headers   http.Header
	body      []byte
	expiresAt time.Time
}

// ResponseCache is a safe HTTP GET/HEAD LRU cache enforcing zero private-data leakage
// (Authorization/Cookie/Set-Cookie/Cache-Control/Vary) and strict memory budgets.
type ResponseCache struct {
	mu             sync.Mutex
	maxEntries     int
	maxEntryBytes  int
	maxMemoryBytes int
	currentBytes   int
	emergencyMode  bool
	emergencyTTL   time.Duration
	cachedRoutes   map[string]time.Duration
	entries        map[string]*list.Element
	lru            *list.List
	varyIndex      map[string][]string
	hits           atomic.Int64
	misses         atomic.Int64
}

func New(maxEntries, maxEntryBytes, maxMemoryBytes int) *ResponseCache {
	if maxEntries <= 0 {
		maxEntries = 1000
	}
	if maxEntryBytes <= 0 {
		maxEntryBytes = 256 * 1024
	}
	if maxMemoryBytes <= 0 {
		maxMemoryBytes = 32 * 1024 * 1024
	}
	return &ResponseCache{
		maxEntries:     maxEntries,
		maxEntryBytes:  maxEntryBytes,
		maxMemoryBytes: maxMemoryBytes,
		emergencyTTL:   15 * time.Second,
		cachedRoutes:   make(map[string]time.Duration),
		entries:        make(map[string]*list.Element),
		lru:            list.New(),
		varyIndex:      make(map[string][]string),
	}
}

func (c *ResponseCache) MaxEntryBytes() int { return c.maxEntryBytes }

func (c *ResponseCache) ApplyPolicy(p CachePolicy) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.emergencyMode = p.EmergencyEnabled
	if p.EmergencyTTLSec > 0 {
		c.emergencyTTL = time.Duration(p.EmergencyTTLSec * float64(time.Second))
	}
	if p.CachedRoutes != nil {
		c.cachedRoutes = make(map[string]time.Duration, len(p.CachedRoutes))
		for route, sec := range p.CachedRoutes {
			if sec > 0 {
				c.cachedRoutes[route] = time.Duration(sec * float64(time.Second))
			}
		}
	}
	if !c.emergencyMode && len(c.cachedRoutes) == 0 {
		c.clearLocked()
	}
}

func (c *ResponseCache) clearLocked() {
	c.entries = make(map[string]*list.Element)
	c.varyIndex = make(map[string][]string)
	c.lru.Init()
	c.currentBytes = 0
}

func (c *ResponseCache) GetTTLForRequest(method, path string, reqHdr http.Header) time.Duration {
	if method != http.MethodGet && method != http.MethodHead {
		return 0
	}
	if reqHdr.Get("Authorization") != "" || reqHdr.Get("Cookie") != "" || reqHdr.Get("Proxy-Authorization") != "" {
		return 0
	}
	cc := parseCacheControl(reqHdr.Get("Cache-Control"))
	if cc.noStore || cc.noCache || cc.maxAge == 0 {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for prefix, ttl := range c.cachedRoutes {
		if path == prefix || strings.HasPrefix(path, prefix+"/") || strings.HasPrefix(path, prefix+"?") {
			return ttl
		}
	}
	if c.emergencyMode {
		return c.emergencyTTL
	}
	return 0
}

func varyKey(base string, reqHdr http.Header, vary []string) string {
	if len(vary) == 0 {
		return base
	}
	var b strings.Builder
	b.WriteString(base)
	b.WriteString("::vary:")
	for i, h := range vary {
		if i > 0 {
			b.WriteByte('|')
		}
		b.WriteString(h)
		b.WriteByte('=')
		b.WriteString(strings.ToLower(reqHdr.Get(h)))
	}
	return b.String()
}

func (c *ResponseCache) Get(method, fullURL string, reqHdr http.Header) (int, http.Header, []byte, bool) {
	base := method + ":" + fullURL
	c.mu.Lock()
	defer c.mu.Unlock()
	key := varyKey(base, reqHdr, c.varyIndex[base])
	el, ok := c.entries[key]
	if !ok {
		c.misses.Add(1)
		return 0, nil, nil, false
	}
	it := el.Value.(*cacheItem)
	if !it.expiresAt.After(time.Now()) {
		c.deleteLocked(el)
		c.misses.Add(1)
		return 0, nil, nil, false
	}
	c.lru.MoveToFront(el)
	c.hits.Add(1)
	return it.status, it.headers.Clone(), it.body, true
}

func (c *ResponseCache) Set(method, fullURL string, status int, respHdr http.Header, body []byte, ttl time.Duration, reqHdr http.Header) bool {
	if ttl <= 0 || status < 200 || status >= 300 {
		return false
	}
	if respHdr.Get("Set-Cookie") != "" {
		return false
	}
	cc := parseCacheControl(respHdr.Get("Cache-Control"))
	if cc.noStore || cc.noCache || cc.isPrivate || cc.maxAge == 0 || cc.sMaxAge == 0 {
		return false
	}
	varyRaw := strings.TrimSpace(respHdr.Get("Vary"))
	if varyRaw == "*" {
		return false
	}
	var varyHdrs []string
	if varyRaw != "" {
		for _, v := range strings.Split(varyRaw, ",") {
			if s := strings.ToLower(strings.TrimSpace(v)); s != "" {
				varyHdrs = append(varyHdrs, s)
			}
		}
		sort.Strings(varyHdrs)
	}
	effTTL := ttl
	if cc.sMaxAge >= 0 && time.Duration(cc.sMaxAge)*time.Second < effTTL {
		effTTL = time.Duration(cc.sMaxAge) * time.Second
	} else if cc.maxAge >= 0 && time.Duration(cc.maxAge)*time.Second < effTTL {
		effTTL = time.Duration(cc.maxAge) * time.Second
	}
	if effTTL <= 0 || len(body) > c.maxEntryBytes || len(body) > c.maxMemoryBytes {
		return false
	}

	copied := make([]byte, len(body))
	copy(copied, body)
	hdrCopy := respHdr.Clone()
	hdrCopy.Del("Set-Cookie")

	base := method + ":" + fullURL
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(varyHdrs) > 0 {
		c.varyIndex[base] = varyHdrs
	}
	key := varyKey(base, reqHdr, varyHdrs)
	if old, ok := c.entries[key]; ok {
		c.deleteLocked(old)
	}
	for c.lru.Len() > 0 && (c.lru.Len() >= c.maxEntries || c.currentBytes+len(copied) > c.maxMemoryBytes) {
		c.deleteLocked(c.lru.Back())
	}
	el := c.lru.PushFront(&cacheItem{
		key:       key,
		status:    status,
		headers:   hdrCopy,
		body:      copied,
		expiresAt: time.Now().Add(effTTL),
	})
	c.entries[key] = el
	c.currentBytes += len(copied)
	return true
}

func (c *ResponseCache) deleteLocked(el *list.Element) {
	if el == nil {
		return
	}
	it := el.Value.(*cacheItem)
	c.currentBytes -= len(it.body)
	if c.currentBytes < 0 {
		c.currentBytes = 0
	}
	delete(c.entries, it.key)
	c.lru.Remove(el)
}

func (c *ResponseCache) Stats() (hits, misses int64, entries, memBytes int, emergency bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits.Load(), c.misses.Load(), len(c.entries), c.currentBytes, c.emergencyMode
}
