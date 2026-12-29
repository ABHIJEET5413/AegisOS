package ml

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"
)

type parityCase struct {
	Label             string     `json:"label"`
	Method            string     `json:"method"`
	Path              string     `json:"path"`
	QueryString       string     `json:"query_string"`
	BodyPreview       string     `json:"body_preview"`
	ClientRPM         float64    `json:"client_rpm"`
	ClientErrorRatio  float64    `json:"client_error_ratio"`
	HeaderCount       int        `json:"header_count"`
	ContentLength     int64      `json:"content_length"`
	ExpectedFeatures  [22]float64 `json:"expected_features"`
	ExpectedRawDF     float64    `json:"expected_raw_df"`
	ExpectedScore     float64    `json:"expected_score"`
	ExpectedIsAnomaly bool       `json:"expected_is_anomaly"`
}

type parityFixture struct {
	Snapshot Snapshot     `json:"snapshot"`
	Cases    []parityCase `json:"cases"`
}

func loadParityFixture(t testing.TB) parityFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "parity_fixture.json"))
	if err != nil {
		t.Fatalf("failed reading parity fixture: %v", err)
	}
	var fix parityFixture
	if err := json.Unmarshal(raw, &fix); err != nil {
		t.Fatalf("failed decoding parity fixture: %v", err)
	}
	return fix
}

func TestPythonGoExactNumericalParity(t *testing.T) {
	fix := loadParityFixture(t)

	// 1. Verify compiling with exported node_depth AND recomputing node_depth solely from n_node_samples
	modelDirect, err := CompileSnapshot(fix.Snapshot)
	if err != nil {
		t.Fatalf("CompileSnapshot failed: %v", err)
	}
	snapNoDepth := fix.Snapshot
	snapNoDepth.Trees = make([]TreeSnapshot, len(fix.Snapshot.Trees))
	for i, tr := range fix.Snapshot.Trees {
		tr.NodeDepth = nil
		snapNoDepth.Trees[i] = tr
	}
	modelRecomputed, err := CompileSnapshot(snapNoDepth)
	if err != nil {
		t.Fatalf("CompileSnapshot (recomputed depth) failed: %v", err)
	}

	maxFeatureDiff := 0.0
	maxDFDiff := 0.0
	maxScoreDiff := 0.0

	for _, tc := range fix.Cases {
		// Exact tree-walk parity on identical reference vector
		scoreVec, dfVec, anomVec := modelDirect.ScoreVector(&tc.ExpectedFeatures)
		dfDiff := math.Abs(dfVec - tc.ExpectedRawDF)
		scDiff := math.Abs(scoreVec - tc.ExpectedScore)
		if dfDiff > maxDFDiff {
			maxDFDiff = dfDiff
		}
		if scDiff > maxScoreDiff {
			maxScoreDiff = scDiff
		}
		if dfDiff >= 1e-5 {
			t.Errorf("[%s] raw_df mismatch vs Python: got %.10f want %.10f (diff=%.10f)", tc.Label, dfVec, tc.ExpectedRawDF, dfDiff)
		}
		if scDiff >= 1e-5 {
			t.Errorf("[%s] score mismatch vs Python: got %.6f want %.6f (diff=%.6f)", tc.Label, scoreVec, tc.ExpectedScore, scDiff)
		}
		if anomVec != tc.ExpectedIsAnomaly {
			t.Errorf("[%s] isAnomaly mismatch: got %v want %v", tc.Label, anomVec, tc.ExpectedIsAnomaly)
		}

		// Also verify recomputed node depths match exact Python tree depths within 1e-10
		_, dfRec, _ := modelRecomputed.ScoreVector(&tc.ExpectedFeatures)
		if d := math.Abs(dfRec - tc.ExpectedRawDF); d >= 1e-9 {
			t.Errorf("[%s] recomputed depth df mismatch: got %.12f want %.12f (diff=%.12f)", tc.Label, dfRec, tc.ExpectedRawDF, d)
		}

		// Full end-to-end Go feature extraction + Go tree walk parity vs Python
		goVec := ExtractFeatures(FeatureInput{
			Method:           tc.Method,
			Path:             tc.Path,
			QueryString:      tc.QueryString,
			BodyPreview:      tc.BodyPreview,
			ClientRPM:        tc.ClientRPM,
			ClientErrorRatio: tc.ClientErrorRatio,
			HeaderCount:      tc.HeaderCount,
			ContentLength:    tc.ContentLength,
		}, fix.Snapshot.RouteStats, fix.Snapshot.KnownRouteMethods, fix.Snapshot.RPMStats)

		for idx := 0; idx < 22; idx++ {
			fd := math.Abs(goVec[idx] - tc.ExpectedFeatures[idx])
			if fd > maxFeatureDiff {
				maxFeatureDiff = fd
			}
			if fd >= 1e-5 {
				t.Errorf("[%s] feature[%d:%s] mismatch: got %.8f want %.8f (diff=%.8f)",
					tc.Label, idx, FeatureNames[idx], goVec[idx], tc.ExpectedFeatures[idx], fd)
			}
		}

		res := modelDirect.ScoreRequest(FeatureInput{
			Method:           tc.Method,
			Path:             tc.Path,
			QueryString:      tc.QueryString,
			BodyPreview:      tc.BodyPreview,
			ClientRPM:        tc.ClientRPM,
			ClientErrorRatio: tc.ClientErrorRatio,
			HeaderCount:      tc.HeaderCount,
			ContentLength:    tc.ContentLength,
		})
		if !res.Available || math.Abs(res.Score-tc.ExpectedScore) >= 1e-5 || res.IsAnomaly != tc.ExpectedIsAnomaly {
			t.Errorf("[%s] end-to-end ScoreRequest mismatch: got %+v want score=%.4f anom=%v",
				tc.Label, res, tc.ExpectedScore, tc.ExpectedIsAnomaly)
		}
	}

	t.Logf("Python<->Go parity verified across %d cases: max_feature_diff=%.2e, max_df_diff=%.2e, max_score_diff=%.2e",
		len(fix.Cases), maxFeatureDiff, maxDFDiff, maxScoreDiff)
}

func TestHolderSwapAndClientBehaviorTracker(t *testing.T) {
	fix := loadParityFixture(t)
	h := NewHolder()
	if res := h.ScoreRequest(FeatureInput{Method: "GET", Path: "/"}); res.Available {
		t.Fatalf("expected unavailable before model load")
	}
	if err := h.UpdateFromSnapshot(fix.Snapshot); err != nil {
		t.Fatalf("UpdateFromSnapshot failed: %v", err)
	}
	res := h.ScoreRequest(FeatureInput{
		Method: "GET", Path: "/api/v1/users/12", QueryString: "page=1&limit=20",
		ClientRPM: 10, HeaderCount: 7,
	})
	if !res.Available || res.IsAnomaly {
		t.Fatalf("expected benign score available & non-anomalous, got %+v", res)
	}
	st := h.Stats()
	if st["loaded"] != true || st["trees"] != 100 {
		t.Fatalf("unexpected stats: %+v", st)
	}

	tracker := NewClientBehaviorTracker(4)
	for i := 0; i < 6; i++ {
		rpm, _ := tracker.ObserveAndMetrics("10.0.0.1", 100_000+int64(i*1000))
		if int(rpm) != i+1 {
			t.Fatalf("expected rpm %d got %v", i+1, rpm)
		}
	}
	tracker.RecordError("10.0.0.1", 106_000)
	_, ratio := tracker.ObserveAndMetrics("10.0.0.1", 107_000)
	if ratio <= 0 || ratio > 1 {
		t.Fatalf("expected valid error ratio, got %v", ratio)
	}
}

func BenchmarkForestScoreVector(b *testing.B) {
	fix := loadParityFixture(b)
	model, err := CompileSnapshot(fix.Snapshot)
	if err != nil {
		b.Fatal(err)
	}
	vec := fix.Cases[0].ExpectedFeatures
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, _ = model.ScoreVector(&vec)
	}
}

func BenchmarkForestScoreRequest(b *testing.B) {
	fix := loadParityFixture(b)
	model, err := CompileSnapshot(fix.Snapshot)
	if err != nil {
		b.Fatal(err)
	}
	in := FeatureInput{
		Method:      "POST",
		Path:        "/api/v1/orders/5012",
		QueryString: "sort=asc",
		BodyPreview: `{"name":"bob","qty":3}`,
		ClientRPM:   11.0,
		HeaderCount: 8,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = model.ScoreRequest(in)
	}
}
