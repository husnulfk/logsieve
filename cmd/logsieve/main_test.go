package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLI_RunTableAndSARIF(t *testing.T) {
	sample := filepath.Join("..", "..", "testdata", "sample_combined.log")

	var stdout, stderr bytes.Buffer
	err := run([]string{"--format", "table", sample}, strings.NewReader(""), &stdout, &stderr)
	if err != nil {
		t.Fatalf("CLI table run failed: %v (stderr=%s)", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "VERIFIED") || !strings.Contains(stdout.String(), "WEBHOOK-REPLAY") {
		t.Errorf("unexpected table output:\n%s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	err = run([]string{"-f", "sarif", sample}, strings.NewReader(""), &stdout, &stderr)
	if err != nil {
		t.Fatalf("CLI sarif run failed: %v", err)
	}
	if !strings.Contains(stdout.String(), `"version": "2.1.0"`) {
		t.Errorf("unexpected sarif output:\n%s", stdout.String())
	}
}
