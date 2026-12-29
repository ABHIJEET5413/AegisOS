package ml

import (
	"encoding/json"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
)

const eulerGamma = 0.5772156649015329

// TreeSnapshot holds flat arrays for a single trained IsolationForest ExtraTree.
type TreeSnapshot struct {
	ChildrenLeft  []int32   `json:"children_left"`
	ChildrenRight []int32   `json:"children_right"`
	Feature       []int32   `json:"feature"`
	Threshold     []float64 `json:"threshold"`
	NNodeSamples  []int32   `json:"n_node_samples"`
	NodeDepth     []float64 `json:"node_depth,omitempty"`
}

// Snapshot is the JSON wire format exported by Python `ServiceAnomalyModel.export_compiled_snapshot()`.
type Snapshot struct {
	SnapshotVersion    int                  `json:"snapshot_version"`
	ServiceName        string               `json:"service_name"`
	Mode               string               `json:"mode"` // learning | shadow | active
	TrainedAt          float64              `json:"trained_at"`
	FeatureNames       []string             `json:"feature_names"`
	ActiveCols         []int                `json:"active_cols"`
	ActiveMask         []bool               `json:"active_mask"`
	ScalerMean         []float64            `json:"scaler_mean"`
	ScalerScale        []float64            `json:"scaler_scale"`
	Offset             float64              `json:"offset"`
	CMax               float64              `json:"c_max"`
	MaxSamples         int                  `json:"max_samples"`
	Threshold          float64              `json:"threshold"`
	CalibratedBoundary float64              `json:"calibrated_boundary"`
	SigmoidCenter      float64              `json:"sigmoid_center"`
	SigmoidInvScale    float64              `json:"sigmoid_inv_scale"`
	RouteStats         map[string]RouteStat `json:"route_stats"`
	KnownRouteMethods  map[string]float64   `json:"known_route_methods"`
	RPMStats           *RPMStat             `json:"rpm_stats"`
	Trees              []TreeSnapshot       `json:"trees"`
}

// EvalResult holds the outcome of lock-free in-process 22-feature Pure ML scoring.
type EvalResult struct {
	Available  bool
	Mode       string // learning | shadow | active
	Score      float64
	RawDF      float64
	IsAnomaly  bool
	ShouldAct  bool // true only when Mode == "active" && IsAnomaly
}

type compiledTree struct {
	left      []int32
	right     []int32
	feature   []int32
	threshold []float64
	nodeDepth []float64
}

// ForestModel is an immutable, lock-free compiled IsolationForest ready for zero-allocation hot-path evaluation.
type ForestModel struct {
	serviceName       string
	mode              string
	trainedAt         float64
	activeCols        []int
	mean              []float64
	invScale          []float64
	offset            float64
	invNTreesCMax     float64
	threshold         float64
	sigmoidCenter     float64
	sigmoidInvScale   float64
	routeStats        map[string]RouteStat
	knownRouteMethods map[string]float64
	rpmStats          *RPMStat
	trees             []compiledTree
}

// AveragePathLength computes exact scikit-learn `_average_path_length(n)`.
func AveragePathLength(n int) float64 {
	if n <= 1 {
		return 0.0
	}
	if n == 2 {
		return 1.0
	}
	fn := float64(n)
	return 2.0*(math.Log(fn-1.0)+eulerGamma) - (2.0*(fn-1.0))/fn
}

// CompileSnapshot validates and builds an immutable ForestModel from a JSON-decoded Snapshot.
func CompileSnapshot(snap Snapshot) (*ForestModel, error) {
	if len(snap.Trees) == 0 {
		return nil, fmt.Errorf("ml snapshot for %q contains zero trees", snap.ServiceName)
	}
	activeCols := snap.ActiveCols
	if len(activeCols) == 0 && len(snap.ActiveMask) > 0 {
		for idx, on := range snap.ActiveMask {
			if on {
				activeCols = append(activeCols, idx)
			}
		}
	}
	if len(activeCols) == 0 {
		return nil, fmt.Errorf("ml snapshot missing active_cols/active_mask")
	}
	if len(snap.ScalerMean) != len(activeCols) || len(snap.ScalerScale) != len(activeCols) {
		return nil, fmt.Errorf("ml snapshot scaler dimension mismatch: active=%d mean=%d scale=%d",
			len(activeCols), len(snap.ScalerMean), len(snap.ScalerScale))
	}
	for _, col := range activeCols {
		if col < 0 || col >= len(FeatureNames) {
			return nil, fmt.Errorf("ml snapshot active_col %d out of bounds [0, %d)", col, len(FeatureNames))
		}
	}

	invScale := make([]float64, len(activeCols))
	meanCopy := make([]float64, len(activeCols))
	for i := range activeCols {
		meanCopy[i] = snap.ScalerMean[i]
		s := snap.ScalerScale[i]
		if s == 0 {
			s = 1.0
		}
		invScale[i] = 1.0 / s
	}

	cMax := snap.CMax
	if cMax <= 0 {
		ms := snap.MaxSamples
		if ms <= 0 {
			ms = 256
		}
		cMax = AveragePathLength(ms)
	}
	invDenom := 1.0 / math.Max(1e-12, float64(len(snap.Trees))*cMax)

	trees := make([]compiledTree, len(snap.Trees))
	for i, t := range snap.Trees {
		nodeCount := len(t.ChildrenLeft)
		if nodeCount == 0 || len(t.ChildrenRight) != nodeCount || len(t.Feature) != nodeCount || len(t.Threshold) != nodeCount {
			return nil, fmt.Errorf("ml snapshot tree[%d] has inconsistent node arrays", i)
		}
		nd := make([]float64, nodeCount)
		if len(t.NodeDepth) == nodeCount {
			copy(nd, t.NodeDepth)
		} else {
			if len(t.NNodeSamples) != nodeCount {
				return nil, fmt.Errorf("ml snapshot tree[%d] missing n_node_samples and node_depth", i)
			}
			// Compute leaf depths identically to Python `_CompiledIsolationForest`
			type stackItem struct {
				nid   int32
				depth int
			}
			stack := make([]stackItem, 0, 32)
			stack = append(stack, stackItem{nid: 0, depth: 0})
			for len(stack) > 0 {
				top := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				l := t.ChildrenLeft[top.nid]
				r := t.ChildrenRight[top.nid]
				if l == r || l < 0 {
					nd[top.nid] = float64(top.depth) + AveragePathLength(int(t.NNodeSamples[top.nid]))
				} else {
					stack = append(stack, stackItem{nid: l, depth: top.depth + 1})
					stack = append(stack, stackItem{nid: r, depth: top.depth + 1})
				}
			}
		}
		trees[i] = compiledTree{
			left:      append([]int32(nil), t.ChildrenLeft...),
			right:     append([]int32(nil), t.ChildrenRight...),
			feature:   append([]int32(nil), t.Feature...),
			threshold: append([]float64(nil), t.Threshold...),
			nodeDepth: nd,
		}
	}

	mode := snap.Mode
	if mode == "" {
		mode = "active"
	}
	thresh := snap.Threshold
	if thresh <= 0 {
		thresh = 0.65
	}
	sigInv := snap.SigmoidInvScale
	if sigInv <= 0 {
		sigInv = 25.0
	}

	return &ForestModel{
		serviceName:       snap.ServiceName,
		mode:              mode,
		trainedAt:         snap.TrainedAt,
		activeCols:        append([]int(nil), activeCols...),
		mean:              meanCopy,
		invScale:          invScale,
		offset:            snap.Offset,
		invNTreesCMax:     invDenom,
		threshold:         thresh,
		sigmoidCenter:     snap.SigmoidCenter,
		sigmoidInvScale:   sigInv,
		routeStats:        snap.RouteStats,
		knownRouteMethods: snap.KnownRouteMethods,
		rpmStats:          snap.RPMStats,
		trees:             trees,
	}, nil
}

// CompileSnapshotJSON decodes a JSON snapshot payload and compiles an immutable ForestModel.
func CompileSnapshotJSON(raw []byte) (*ForestModel, error) {
	var snap Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, err
	}
	return CompileSnapshot(snap)
}

// Mode returns the model mode ("active" | "shadow" | "learning").
func (m *ForestModel) Mode() string { return m.mode }

// TreeCount returns the number of compiled trees.
func (m *ForestModel) TreeCount() int { return len(m.trees) }

// DecisionFunction evaluates the raw scikit-learn IsolationForest decision_function with zero heap allocations.
func (m *ForestModel) DecisionFunction(vec *[22]float64) float64 {
	var xs [22]float64
	for i, col := range m.activeCols {
		xs[i] = (vec[col] - m.mean[i]) * m.invScale[i]
	}
	var totalDepth float64
	for i := range m.trees {
		tr := &m.trees[i]
		left := tr.left
		right := tr.right
		feat := tr.feature
		thresh := tr.threshold
		var node int32
		for left[node] != -1 {
			if xs[feat[node]] <= thresh[node] {
				node = left[node]
			} else {
				node = right[node]
			}
		}
		totalDepth += tr.nodeDepth[node]
	}
	score := -math.Pow(2.0, -(totalDepth * m.invNTreesCMax))
	return score - m.offset
}

// ScoreVector maps a 22-feature vector to a calibrated anomaly score in [0, 1] matching Python `_raw_df_to_score`.
func (m *ForestModel) ScoreVector(vec *[22]float64) (score float64, rawDF float64, isAnomaly bool) {
	rawDF = m.DecisionFunction(vec)
	z := (rawDF - m.sigmoidCenter) * m.sigmoidInvScale
	switch {
	case z > 30.0:
		score = 0.0
	case z < -30.0:
		score = 1.0
	default:
		score = math.Round((1.0/(1.0+math.Exp(z)))*10000.0) / 10000.0
	}
	return score, rawDF, score >= m.threshold
}

// ScoreRequest extracts all 22 pure statistical features and scores the request lock-free in-process.
func (m *ForestModel) ScoreRequest(in FeatureInput) EvalResult {
	if m == nil || m.mode == "learning" {
		return EvalResult{Available: false, Mode: "learning"}
	}
	vec := ExtractFeatures(in, m.routeStats, m.knownRouteMethods, m.rpmStats)
	score, rawDF, isAnom := m.ScoreVector(&vec)
	actThresh := m.threshold
	// On a narrow single-route baseline (zero route diversity), require elevated confidence
	// before taking active block/honeypot action so benign query-length variance never false-positives.
	if len(m.routeStats) <= 1 && actThresh < 0.80 {
		actThresh = 0.80
	}
	return EvalResult{
		Available: true,
		Mode:      m.mode,
		Score:     score,
		RawDF:     rawDF,
		IsAnomaly: isAnom,
		ShouldAct: m.mode == "active" && isAnom && score >= actThresh,
	}
}

// Holder provides lock-free atomic swap + read for a single service's active ForestModel.
type Holder struct {
	ptr       atomic.Pointer[ForestModel]
	inferences atomic.Int64
	anomalies  atomic.Int64
}

func NewHolder() *Holder { return &Holder{} }

func (h *Holder) Load() *ForestModel { return h.ptr.Load() }

func (h *Holder) UpdateFromSnapshot(snap Snapshot) error {
	m, err := CompileSnapshot(snap)
	if err != nil {
		return err
	}
	h.ptr.Store(m)
	return nil
}

func (h *Holder) UpdateFromJSON(raw []byte) error {
	m, err := CompileSnapshotJSON(raw)
	if err != nil {
		return err
	}
	h.ptr.Store(m)
	return nil
}

func (h *Holder) ScoreRequest(in FeatureInput) EvalResult {
	m := h.ptr.Load()
	if m == nil {
		return EvalResult{Available: false, Mode: "learning"}
	}
	res := m.ScoreRequest(in)
	if res.Available {
		h.inferences.Add(1)
		if res.IsAnomaly {
			h.anomalies.Add(1)
		}
	}
	return res
}

func (h *Holder) Stats() map[string]any {
	m := h.ptr.Load()
	if m == nil {
		return map[string]any{
			"loaded":     false,
			"mode":       "learning",
			"inferences": h.inferences.Load(),
			"anomalies":  h.anomalies.Load(),
		}
	}
	return map[string]any{
		"loaded":     true,
		"mode":       m.mode,
		"trees":      len(m.trees),
		"trained_at": m.trainedAt,
		"inferences": h.inferences.Load(),
		"anomalies":  h.anomalies.Load(),
	}
}

// ClientBehaviorTracker maintains a memory-bounded sliding window per client IP inside gateway-go
// so in-process Pure ML receives accurate real-time client_rpm and client_error_ratio.
type ClientBehaviorTracker struct {
	mu         sync.Mutex
	maxClients int
	clients    map[string]*clientWindow
}

type clientWindow struct {
	reqTimes []int64 // unix ms
	errTimes []int64 // unix ms
	lastSeen int64
}

func NewClientBehaviorTracker(maxClients int) *ClientBehaviorTracker {
	if maxClients <= 0 {
		maxClients = 16384
	}
	return &ClientBehaviorTracker{
		maxClients: maxClients,
		clients:    make(map[string]*clientWindow, 256),
	}
}

// ObserveAndMetrics records a request timestamp and returns (clientRPM, clientErrorRatio) over the last 60s.
func (t *ClientBehaviorTracker) ObserveAndMetrics(clientIP string, nowMs int64) (rpm float64, errRatio float64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	w := t.clients[clientIP]
	if w == nil {
		if len(t.clients) >= t.maxClients {
			// Evict stale entries (>2m old)
			staleCut := nowMs - 120_000
			for k, cw := range t.clients {
				if cw.lastSeen < staleCut {
					delete(t.clients, k)
				}
			}
			// If still full, evict arbitrary subset to stay strictly bounded
			if len(t.clients) >= t.maxClients {
				n := 0
				for k := range t.clients {
					delete(t.clients, k)
					n++
					if n >= t.maxClients/8 {
						break
					}
				}
			}
		}
		w = &clientWindow{}
		t.clients[clientIP] = w
	}
	cutoff := nowMs - 60_000
	w.reqTimes = pruneOldMs(w.reqTimes, cutoff)
	w.errTimes = pruneOldMs(w.errTimes, cutoff)
	if len(w.reqTimes) < 512 {
		w.reqTimes = append(w.reqTimes, nowMs)
	}
	w.lastSeen = nowMs
	rpm = float64(len(w.reqTimes))
	if len(w.reqTimes) > 0 {
		errRatio = float64(len(w.errTimes)) / float64(len(w.reqTimes))
	}
	return rpm, errRatio
}

// RecordError records a 4xx/5xx response status for client error ratio tracking.
func (t *ClientBehaviorTracker) RecordError(clientIP string, nowMs int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	w := t.clients[clientIP]
	if w == nil {
		return
	}
	cutoff := nowMs - 60_000
	w.errTimes = pruneOldMs(w.errTimes, cutoff)
	if len(w.errTimes) < 512 {
		w.errTimes = append(w.errTimes, nowMs)
	}
}

func pruneOldMs(ts []int64, cutoff int64) []int64 {
	idx := 0
	for idx < len(ts) && ts[idx] < cutoff {
		idx++
	}
	if idx == 0 {
		return ts
	}
	if idx >= len(ts) {
		return ts[:0]
	}
	copy(ts, ts[idx:])
	return ts[:len(ts)-idx]
}
