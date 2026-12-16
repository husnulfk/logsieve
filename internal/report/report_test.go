package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"logsieve/internal/analyzer"
	"logsieve/internal/engine"
)

func sampleResult() engine.Result {
	return engine.Result{
		Files: []engine.FileIntegrity{
			{
				Path:              "access.log",
				Bytes:             1024,
				Lines:             10,
				PreSHA256:         "aaaa",
				PostSHA256:        "aaaa",
				IntegrityVerified: true,
			},
		},
		Findings: []analyzer.Finding{
			{
				Timestamp:   time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC),
				RuleID:      "EXPLOIT-SQLI",
				MitreID:     "T1190",
				Category:    "Web Exploitation (SQLi)",
				Severity:    "high",
				Confidence:  0.92,
				IP:          "10.0.0.2",
				Method:      "GET",
				Target:      "/items?id=1'+UNION+SELECT+1--",
				Status:      200,
				BytesSent:   512,
				Description: "SQL injection pattern detected",
				SourceFile:  "access.log",
				LineNumber:  5,
			},
		},
		TotalLines: 10,
		Duration:   15 * time.Millisecond,
	}
}

func TestWrite_AllFormats(t *testing.T) {
	res := sampleResult()

	t.Run("table", func(t *testing.T) {
		var buf bytes.Buffer
		if err := Write(&buf, FormatTable, res); err != nil {
			t.Fatal(err)
		}
		out := buf.String()
		if !strings.Contains(out, "T1190") || !strings.Contains(out, "SHA-256") || !strings.Contains(out, "VERIFIED") {
			t.Errorf("unexpected table output:\n%s", out)
		}
	})

	t.Run("jsonl", func(t *testing.T) {
		var buf bytes.Buffer
		if err := Write(&buf, FormatJSONL, res); err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
		if len(lines) != 2 { // 1 metadata line + 1 finding line
			t.Fatalf("expected 2 JSONL lines, got %d:\n%s", len(lines), buf.String())
		}
		for i, l := range lines {
			var obj map[string]any
			if err := json.Unmarshal([]byte(l), &obj); err != nil {
				t.Errorf("line %d invalid JSON: %v", i, err)
			}
		}
	})

	t.Run("csv", func(t *testing.T) {
		var buf bytes.Buffer
		if err := Write(&buf, FormatCSV, res); err != nil {
			t.Fatal(err)
		}
		rows, err := csv.NewReader(&buf).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 2 {
			t.Fatalf("expected 2 CSV rows (header + 1), got %d", len(rows))
		}
	})

	t.Run("sarif", func(t *testing.T) {
		var buf bytes.Buffer
		if err := Write(&buf, FormatSARIF, res); err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
			t.Fatalf("invalid SARIF JSON: %v", err)
		}
		if doc["version"] != "2.1.0" {
			t.Errorf("SARIF version = %v, want 2.1.0", doc["version"])
		}
	})
}
