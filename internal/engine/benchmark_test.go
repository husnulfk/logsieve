package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"logsieve/internal/analyzer"
	"logsieve/internal/parser"
)

func TestSyntheticDataset_AccuracyMetrics(t *testing.T) {
	// Evaluate Precision, Recall, F1-score, and FPR on testdata/sample_combined.log
	// Ground truth in testdata/sample_combined.log:
	// Lines 1-6: Benign (True Negatives = 6, including SQL words & legitimate 503->200 webhook retry)
	// Expected True Positive alert lines: 7, 8, 9, 10, 11, 16 (5th login fail), 17, 18, 20 => 9 alerts
	expectedLines := map[int]string{
		7:  "T1595.002",
		8:  "T1595.002",
		9:  "T1190",
		10: "T1190",
		11: "T1190",
		16: "T1110.004",
		17: "T1505.003",
		18: "T1041",
		20: "WEBHOOK-REPLAY",
	}
	benignLines := map[int]bool{1: true, 2: true, 3: true, 4: true, 5: true, 6: true}

	logPath := filepath.Join("..", "..", "testdata", "sample_combined.log")
	res, err := Run(context.Background(), Options{
		Files:   []string{logPath},
		Workers: 1,
		Config:  analyzer.DefaultConfig(),
	})
	if err != nil {
		t.Fatalf("engine.Run failed: %v", err)
	}

	var tp, fp, fn, tn int
	detected := make(map[int]string)
	for _, f := range res.Findings {
		detected[f.LineNumber] = f.MitreID
		if wantMitre, ok := expectedLines[f.LineNumber]; ok && wantMitre == f.MitreID {
			tp++
		} else {
			fp++
			t.Errorf("false positive at line %d: %+v", f.LineNumber, f)
		}
	}
	for line, wantMitre := range expectedLines {
		if got, ok := detected[line]; !ok || got != wantMitre {
			fn++
			t.Errorf("false negative at line %d: want %s, got %q", line, wantMitre, got)
		}
	}
	for line := range benignLines {
		if _, ok := detected[line]; !ok {
			tn++
		}
	}

	precision := float64(tp) / float64(tp+fp)
	recall := float64(tp) / float64(tp+fn)
	f1 := 2 * precision * recall / (precision + recall)
	fpr := float64(fp) / float64(fp+tn)

	t.Logf("Accuracy metrics: TP=%d FP=%d FN=%d TN=%d | Precision=%.4f Recall=%.4f F1=%.4f FPR=%.4f",
		tp, fp, fn, tn, precision, recall, f1, fpr)

	if precision < 1.0 || recall < 1.0 || fpr > 0.0 {
		t.Fatalf("accuracy below target: precision=%.4f recall=%.4f fpr=%.4f", precision, recall, fpr)
	}
}

func BenchmarkParseAndAnalyze_Combined(b *testing.B) {
	line := `192.168.10.12 - - [16/Dec/2026:10:00:02 +0700] "GET /search?q=select+best+shoes HTTP/1.1" 200 3120 "https://shop.local/" "Mozilla/5.0"`
	az := analyzer.New(analyzer.DefaultConfig())
	b.ReportAllocs()
	b.SetBytes(int64(len(line)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e, err := parser.ParseLine(line, "bench.log", i+1)
		if err != nil {
			b.Fatal(err)
		}
		_ = az.Analyze(e)
	}
}

func BenchmarkEngineStream_10kLines(b *testing.B) {
	var sb strings.Builder
	sample := `192.168.10.12 - - [16/Dec/2026:10:00:02 +0700] "GET /search?q=select+best+shoes HTTP/1.1" 200 3120 "https://shop.local/" "Mozilla/5.0"` + "\n"
	for i := 0; i < 10000; i++ {
		sb.WriteString(sample)
	}
	payload := sb.String()
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := Run(context.Background(), Options{
			Stdin:  strings.NewReader(payload),
			Config: analyzer.DefaultConfig(),
		})
		if err != nil {
			b.Fatal(err)
		}
		if res.TotalLines != 10000 {
			b.Fatalf("lines = %d, want 10000", res.TotalLines)
		}
	}
	_ = fmt.Sprintf("bench done")
}
