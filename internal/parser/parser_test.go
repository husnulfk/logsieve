package parser

import (
	"testing"
	"time"
)

func TestParseLine_Combined(t *testing.T) {
	line := `192.168.1.10 - - [16/Dec/2026:10:15:30 +0700] "GET /search?q=select+best+shoes&page=2 HTTP/1.1" 200 4521 "https://example.com/" "Mozilla/5.0 (Windows NT 10.0)"`

	entry, err := ParseLine(line, "access.log", 42)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	if entry.IP != "192.168.1.10" {
		t.Errorf("IP = %q, want 192.168.1.10", entry.IP)
	}
	if entry.Method != "GET" {
		t.Errorf("Method = %q, want GET", entry.Method)
	}
	if entry.URI != "/search" {
		t.Errorf("URI = %q, want /search", entry.URI)
	}
	if entry.Query != "q=select+best+shoes&page=2" {
		t.Errorf("Query = %q, want q=select+best+shoes&page=2", entry.Query)
	}
	if entry.Status != 200 {
		t.Errorf("Status = %d, want 200", entry.Status)
	}
	if entry.BytesSent != 4521 {
		t.Errorf("BytesSent = %d, want 4521", entry.BytesSent)
	}
	if entry.UserAgent != "Mozilla/5.0 (Windows NT 10.0)" {
		t.Errorf("UserAgent = %q, want Mozilla/5.0 (Windows NT 10.0)", entry.UserAgent)
	}
	if entry.SourceFile != "access.log" || entry.LineNumber != 42 {
		t.Errorf("source metadata = (%q, %d), want (access.log, 42)", entry.SourceFile, entry.LineNumber)
	}
	wantTime, _ := time.Parse("02/Jan/2006:15:04:05 -0700", "16/Dec/2026:10:15:30 +0700")
	if !entry.Timestamp.Equal(wantTime) {
		t.Errorf("Timestamp = %v, want %v", entry.Timestamp, wantTime)
	}
}

func TestParseLine_JSON(t *testing.T) {
	line := `{"time_iso8601":"2026-12-16T10:20:00+07:00","remote_addr":"10.0.0.5","request":"POST /api/login?next=/home HTTP/1.1","status":401,"body_bytes_sent":128,"http_referer":"-","http_user_agent":"curl/8.4.0"}`

	entry, err := ParseLine(line, "json.log", 7)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	if entry.IP != "10.0.0.5" {
		t.Errorf("IP = %q, want 10.0.0.5", entry.IP)
	}
	if entry.Method != "POST" || entry.URI != "/api/login" || entry.Query != "next=/home" {
		t.Errorf("request = (%q, %q, %q), want (POST, /api/login, next=/home)", entry.Method, entry.URI, entry.Query)
	}
	if entry.Status != 401 || entry.BytesSent != 128 {
		t.Errorf("status/bytes = (%d, %d), want (401, 128)", entry.Status, entry.BytesSent)
	}
	if entry.UserAgent != "curl/8.4.0" {
		t.Errorf("UserAgent = %q, want curl/8.4.0", entry.UserAgent)
	}
}

func TestParseLine_JSONSeparateFields(t *testing.T) {
	line := `{"timestamp":"2026-12-16T10:21:00Z","ip":"172.16.0.9","method":"GET","request_uri":"/uploads/shell.php?cmd=id","status":"200","bytes_sent":"512","user_agent":"Mozilla/5.0"}`

	entry, err := ParseLine(line, "json2.log", 1)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if entry.Method != "GET" || entry.URI != "/uploads/shell.php" || entry.Query != "cmd=id" {
		t.Errorf("request = (%q, %q, %q)", entry.Method, entry.URI, entry.Query)
	}
	if entry.Status != 200 || entry.BytesSent != 512 {
		t.Errorf("status/bytes = (%d, %d)", entry.Status, entry.BytesSent)
	}
}

func TestParseLine_Malformed(t *testing.T) {
	cases := []string{
		"",
		"not a valid log line",
		`{"broken": json`,
	}
	for _, c := range cases {
		if _, err := ParseLine(c, "bad.log", 1); err == nil {
			t.Errorf("expected error for input %q, got nil", c)
		}
	}
}
