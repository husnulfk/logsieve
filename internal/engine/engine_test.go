package engine

import (
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"logsieve/internal/analyzer"
)

func TestEngine_PlainAndGzipWithSHA256AndDeterminism(t *testing.T) {
	dir := t.TempDir()
	log1 := filepath.Join(dir, "a.log")
	log2 := filepath.Join(dir, "b.log.gz")

	linesA := strings.Join([]string{
		`10.0.0.1 - - [16/Dec/2026:10:00:01 +0700] "GET /.env HTTP/1.1" 404 153 "-" "curl/8.0"`,
		`10.0.0.2 - - [16/Dec/2026:10:00:05 +0700] "GET /items?id=1'+UNION+SELECT+1,2-- HTTP/1.1" 200 500 "-" "Mozilla/5.0"`,
	}, "\n") + "\n"

	linesB := strings.Join([]string{
		`{"time_iso8601":"2026-12-16T10:00:02+07:00","remote_addr":"10.0.0.3","request":"POST /uploads/a9F3kL8xQ2mZ7pW1.php?cmd=id HTTP/1.1","status":200,"body_bytes_sent":120,"http_user_agent":"Mozilla/5.0"}`,
	}, "\n") + "\n"

	if err := os.WriteFile(log1, []byte(linesA), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(log2)
	if err != nil {
		t.Fatal(err)
	}
	gw := gzip.NewWriter(f)
	if _, err := gw.Write([]byte(linesB)); err != nil {
		t.Fatal(err)
	}
	gw.Close()
	f.Close()

	opts := Options{
		Files:   []string{log1, log2},
		Workers: 2,
		Config:  analyzer.DefaultConfig(),
	}

	res1, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatalf("Run 1 failed: %v", err)
	}
	res2, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatalf("Run 2 failed: %v", err)
	}

	if res1.TotalLines != 3 {
		t.Errorf("TotalLines = %d, want 3", res1.TotalLines)
	}
	if len(res1.Findings) != 3 {
		t.Fatalf("Findings = %d, want 3: %+v", len(res1.Findings), res1.Findings)
	}

	// Verify deterministic chronological ordering across concurrent files
	if res1.Findings[0].MitreID != "T1595.002" || res1.Findings[1].MitreID != "T1505.003" || res1.Findings[2].MitreID != "T1190" {
		t.Errorf("unexpected finding order: %+v", res1.Findings)
	}

	// Verify run-to-run determinism
	for i := range res1.Findings {
		if res1.Findings[i] != res2.Findings[i] {
			t.Errorf("non-deterministic finding at %d: %+v vs %+v", i, res1.Findings[i], res2.Findings[i])
		}
	}

	// Verify pre/post SHA-256 integrity
	if len(res1.Files) != 2 {
		t.Fatalf("Files metadata = %d, want 2", len(res1.Files))
	}
	for _, fm := range res1.Files {
		if !fm.IntegrityVerified || fm.PreSHA256 == "" || fm.PreSHA256 != fm.PostSHA256 {
			t.Errorf("integrity failed for %s: %+v", fm.Path, fm)
		}
	}
}

func TestEngine_Stdin(t *testing.T) {
	input := `10.0.0.1 - - [16/Dec/2026:10:00:01 +0700] "GET /download?f=../../../../etc/passwd HTTP/1.1" 400 100 "-" "curl/8.0"` + "\n"
	res, err := Run(context.Background(), Options{
		Stdin:  strings.NewReader(input),
		Config: analyzer.DefaultConfig(),
	})
	if err != nil {
		t.Fatalf("Run stdin failed: %v", err)
	}
	if res.TotalLines != 1 || len(res.Findings) != 1 || res.Findings[0].MitreID != "T1190" {
		t.Errorf("unexpected stdin result: %+v", res)
	}
	if len(res.Files) != 1 || res.Files[0].PreSHA256 == "" || !res.Files[0].IntegrityVerified {
		t.Errorf("expected stdin sha256 recorded, got %+v", res.Files)
	}
}
