package bola

import (
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	reUUIDSeg     = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reNumSeg      = regexp.MustCompile(`^\d{1,18}$`)
	reHexSeg      = regexp.MustCompile(`(?i)^[0-9a-f]{16,64}$`)
	rePrefixedSeg = regexp.MustCompile(`(?i)^[a-z]{2,8}_[a-z0-9]{6,32}$`)
)

// Config tunes sliding-window BOLA/IDOR (OWASP API1:2023) enumeration detection.
type Config struct {
	WindowSec           float64
	DistinctIDThreshold int
	SequentialThreshold int
	ProbeErrorThreshold int
	ProbeRatioThreshold float64
	MaxTrackedKeys      int
	DefaultAction       string // monitor | rate_limit | block | honeypot
}

// Signal captures a detected BOLA/IDOR object-ID enumeration burst.
type Signal struct {
	Detected        bool    `json:"detected"`
	ServiceName     string  `json:"service_name"`
	ActorHash       string  `json:"actor_hash"`
	RouteTemplate   string  `json:"route_template"`
	DistinctIDs     int     `json:"distinct_ids"`
	SequentialSteps int     `json:"sequential_steps"`
	AuthProbeRatio  float64 `json:"auth_probe_ratio"`
	TotalRequests   int     `json:"total_requests"`
	Action          string  `json:"action"`
	Score           float64 `json:"score"`
	Reason          string  `json:"reason"`
}

// DeriveActorHash computes a privacy-preserving 20-hex-char SHA-256 actor identifier
// matching Python `bola_detector.derive_actor_hash`.
func DeriveActorHash(clientIP, sessionID, authHeader string) string {
	var basis string
	if a := strings.TrimSpace(authHeader); a != "" {
		basis = "auth:" + a
	} else if s := strings.TrimSpace(sessionID); s != "" {
		basis = "sid:" + s
	} else {
		ip := strings.TrimSpace(clientIP)
		if ip == "" {
			ip = "unknown"
		}
		basis = "ip:" + ip
	}
	sum := sha256.Sum256([]byte(basis))
	return hex.EncodeToString(sum[:])[:20]
}

// ExtractObjectReference extracts (routeTemplate, objectID, numericVal, hasNumeric, ok) from a REST path.
func ExtractObjectReference(path string) (routeTpl, objID string, numVal int64, hasNum bool, ok bool) {
	clean := path
	if idx := strings.IndexByte(clean, '?'); idx >= 0 {
		clean = clean[:idx]
	}
	parts := strings.Split(clean, "/")
	var tplParts []string
	var objIDs []string
	for _, seg := range parts {
		if seg == "" {
			continue
		}
		switch {
		case reUUIDSeg.MatchString(seg):
			tplParts = append(tplParts, "{uuid}")
			objIDs = append(objIDs, strings.ToLower(seg))
		case reNumSeg.MatchString(seg):
			tplParts = append(tplParts, "{id}")
			objIDs = append(objIDs, seg)
			if v, err := strconv.ParseInt(seg, 10, 64); err == nil {
				numVal = v
				hasNum = true
			}
		case reHexSeg.MatchString(seg):
			tplParts = append(tplParts, "{hex}")
			objIDs = append(objIDs, strings.ToLower(seg))
		case rePrefixedSeg.MatchString(seg):
			tplParts = append(tplParts, "{oid}")
			objIDs = append(objIDs, strings.ToLower(seg))
		default:
			tplParts = append(tplParts, seg)
		}
	}
	if len(objIDs) == 0 {
		return "", "", 0, false, false
	}
	return "/" + strings.Join(tplParts, "/"), strings.Join(objIDs, ":"), numVal, hasNum, true
}

type actorKey struct {
	service  string
	actor    string
	template string
}

type obsEvent struct {
	ts         float64
	objID      string
	numVal     int64
	hasNum     bool
	statusCode int
}

type actorWindow struct {
	key      actorKey
	events   []obsEvent
	lastSeen float64
}

// Detector is a thread-safe, strictly memory-bounded LRU BOLA/IDOR behavioral guard.
type Detector struct {
	cfg Config

	mu      sync.Mutex
	lru     *list.List
	entries map[actorKey]*list.Element
}

func NewDetector(cfg Config) *Detector {
	if cfg.WindowSec <= 0 {
		cfg.WindowSec = 60.0
	}
	if cfg.DistinctIDThreshold <= 0 {
		cfg.DistinctIDThreshold = 15
	}
	if cfg.SequentialThreshold <= 0 {
		cfg.SequentialThreshold = 6
	}
	if cfg.ProbeErrorThreshold <= 0 {
		cfg.ProbeErrorThreshold = 6
	}
	if cfg.ProbeRatioThreshold <= 0 {
		cfg.ProbeRatioThreshold = 0.55
	}
	if cfg.MaxTrackedKeys <= 0 {
		cfg.MaxTrackedKeys = 10000
	}
	if cfg.DefaultAction == "" {
		cfg.DefaultAction = "rate_limit"
	}
	return &Detector{
		cfg:     cfg,
		lru:     list.New(),
		entries: make(map[actorKey]*list.Element, 256),
	}
}

func (d *Detector) evictLocked(now float64) {
	cutoff := now - d.cfg.WindowSec*2.0
	for d.lru.Len() > 0 {
		back := d.lru.Back()
		if back == nil {
			break
		}
		w := back.Value.(*actorWindow)
		if d.lru.Len() > d.cfg.MaxTrackedKeys || w.lastSeen < cutoff {
			d.lru.Remove(back)
			delete(d.entries, w.key)
		} else {
			break
		}
	}
}

// Observe records an access to a parameterized route (optionally with response statusCode)
// and returns a non-nil Signal when enumeration thresholds are breached.
func (d *Detector) Observe(serviceName, path, clientIP, sessionID, authHeader string, statusCode int, actionOverride string) *Signal {
	return d.ObserveAt(serviceName, path, clientIP, sessionID, authHeader, statusCode, actionOverride, float64(time.Now().UnixNano())/1e9)
}

// ObserveAt is identical to Observe with an explicit Unix timestamp in seconds (deterministic for tests).
func (d *Detector) ObserveAt(serviceName, path, clientIP, sessionID, authHeader string, statusCode int, actionOverride string, now float64) *Signal {
	routeTpl, objID, numVal, hasNum, ok := ExtractObjectReference(path)
	if !ok {
		return nil
	}
	svc := strings.TrimSpace(serviceName)
	if svc == "" {
		svc = "default"
	}
	actor := DeriveActorHash(clientIP, sessionID, authHeader)
	key := actorKey{service: svc, actor: actor, template: routeTpl}

	d.mu.Lock()
	elem, exists := d.entries[key]
	var w *actorWindow
	if !exists {
		w = &actorWindow{key: key, events: make([]obsEvent, 0, 16)}
		elem = d.lru.PushFront(w)
		d.entries[key] = elem
	} else {
		w = elem.Value.(*actorWindow)
		d.lru.MoveToFront(elem)
	}
	w.lastSeen = now
	if len(w.events) >= 256 {
		copy(w.events, w.events[1:])
		w.events[len(w.events)-1] = obsEvent{ts: now, objID: objID, numVal: numVal, hasNum: hasNum, statusCode: statusCode}
	} else {
		w.events = append(w.events, obsEvent{ts: now, objID: objID, numVal: numVal, hasNum: hasNum, statusCode: statusCode})
	}
	cutoff := now - d.cfg.WindowSec
	trimIdx := 0
	for trimIdx < len(w.events) && w.events[trimIdx].ts < cutoff {
		trimIdx++
	}
	if trimIdx > 0 {
		if trimIdx >= len(w.events) {
			w.events = w.events[:0]
		} else {
			copy(w.events, w.events[trimIdx:])
			w.events = w.events[:len(w.events)-trimIdx]
		}
	}
	snapshot := make([]obsEvent, len(w.events))
	copy(snapshot, w.events)
	if d.lru.Len() > d.cfg.MaxTrackedKeys {
		d.evictLocked(now)
	}
	d.mu.Unlock()

	distinctSet := make(map[string]struct{}, len(snapshot))
	seqSteps := 0
	maxSeqRun := 0
	var prevNum int64
	hasPrevNum := false
	statusTotal := 0
	authProbeFails := 0

	for _, ev := range snapshot {
		distinctSet[ev.objID] = struct{}{}
		if ev.hasNum {
			if hasPrevNum {
				diff := ev.numVal - prevNum
				if diff == 1 || diff == -1 {
					seqSteps++
					if seqSteps > maxSeqRun {
						maxSeqRun = seqSteps
					}
				} else if ev.numVal != prevNum {
					seqSteps = 0
				}
			}
			prevNum = ev.numVal
			hasPrevNum = true
		}
		if ev.statusCode > 0 {
			statusTotal++
			if ev.statusCode == 401 || ev.statusCode == 403 || ev.statusCode == 404 {
				authProbeFails++
			}
		}
	}

	distinctIDs := len(distinctSet)
	probeRatio := 0.0
	if statusTotal > 0 {
		probeRatio = float64(authProbeFails) / float64(statusTotal)
	}

	var reasons []string
	score := 0.0
	action := actionOverride
	if action == "" {
		action = d.cfg.DefaultAction
	}

	if maxSeqRun >= d.cfg.SequentialThreshold {
		reasons = append(reasons, fmt.Sprintf("sequential object-ID scan (%d consecutive IDs on %s)", maxSeqRun+1, routeTpl))
		if 0.94 > score {
			score = 0.94
		}
		if action == "rate_limit" {
			action = "honeypot"
		}
	}
	if distinctIDs >= d.cfg.DistinctIDThreshold {
		reasons = append(reasons, fmt.Sprintf("high object-ID enumeration (%d distinct IDs in %ds on %s)", distinctIDs, int(d.cfg.WindowSec), routeTpl))
		if 0.90 > score {
			score = 0.90
		}
	}
	minProbeDistinct := d.cfg.ProbeErrorThreshold - 1
	if minProbeDistinct < 4 {
		minProbeDistinct = 4
	}
	if authProbeFails >= d.cfg.ProbeErrorThreshold && distinctIDs >= minProbeDistinct && probeRatio >= d.cfg.ProbeRatioThreshold {
		reasons = append(reasons, fmt.Sprintf("authorization probe burst (%d/%d 401/403/404 across %d IDs)", authProbeFails, statusTotal, distinctIDs))
		if 0.92 > score {
			score = 0.92
		}
		if action == "rate_limit" {
			action = "honeypot"
		}
	}

	if len(reasons) == 0 {
		return nil
	}
	return &Signal{
		Detected:        true,
		ServiceName:     svc,
		ActorHash:       actor,
		RouteTemplate:   routeTpl,
		DistinctIDs:     distinctIDs,
		SequentialSteps: maxSeqRun,
		AuthProbeRatio:  probeRatio,
		TotalRequests:   len(snapshot),
		Action:          action,
		Score:           score,
		Reason:          "BOLA/IDOR enumeration detected: " + strings.Join(reasons, "; "),
	}
}

// TrackedCount returns the current number of active actor+route windows.
func (d *Detector) TrackedCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.lru.Len()
}
