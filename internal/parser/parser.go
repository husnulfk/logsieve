package parser

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const nginxTimeLayout = "02/Jan/2006:15:04:05 -0700"

// LogEntry represents a normalized Nginx access log record.
type LogEntry struct {
	Timestamp  time.Time
	IP         string
	Method     string
	URI        string
	Query      string
	RawTarget  string
	Protocol   string
	Status     int
	BytesSent  int64
	Referer    string
	UserAgent  string
	SourceFile string
	LineNumber int
}

// ParseLine auto-detects JSON vs Nginx Combined log format and parses a single line.
func ParseLine(line, sourceFile string, lineNum int) (LogEntry, error) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return LogEntry{}, errors.New("empty log line")
	}

	var (
		entry LogEntry
		err   error
	)
	if trimmed[0] == '{' {
		entry, err = parseJSON(trimmed)
	} else {
		entry, err = parseCombined(trimmed)
	}
	if err != nil {
		return LogEntry{}, err
	}
	entry.SourceFile = sourceFile
	entry.LineNumber = lineNum
	return entry, nil
}

// parseCombined parses Nginx Combined format without regexp backtracking for high throughput:
// $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"
func parseCombined(line string) (LogEntry, error) {
	var e LogEntry

	// 1. Remote IP (up to first space)
	sp := strings.IndexByte(line, ' ')
	if sp <= 0 {
		return e, errors.New("invalid combined format: missing IP")
	}
	e.IP = line[:sp]

	// 2. Timestamp inside [...]
	lbr := strings.IndexByte(line[sp:], '[')
	if lbr < 0 {
		return e, errors.New("invalid combined format: missing '['")
	}
	lbr += sp
	rbr := strings.IndexByte(line[lbr+1:], ']')
	if rbr < 0 {
		return e, errors.New("invalid combined format: missing ']'")
	}
	rbr += lbr + 1

	ts, err := parseTimestamp(line[lbr+1 : rbr])
	if err != nil {
		return e, fmt.Errorf("invalid timestamp: %w", err)
	}
	e.Timestamp = ts

	// 3. Request inside "..."
	rest := line[rbr+1:]
	req, rest, ok := extractQuoted(rest)
	if !ok {
		return e, errors.New("invalid combined format: missing request")
	}
	parseRequestLine(req, &e)

	// 4. Status and bytes_sent
	rest = strings.TrimLeft(rest, " ")
	sp = strings.IndexByte(rest, ' ')
	if sp <= 0 {
		return e, errors.New("invalid combined format: missing status")
	}
	status, err := strconv.Atoi(rest[:sp])
	if err != nil {
		return e, fmt.Errorf("invalid status: %w", err)
	}
	e.Status = status

	rest = strings.TrimLeft(rest[sp+1:], " ")
	sp = strings.IndexByte(rest, ' ')
	var bytesStr string
	if sp < 0 {
		bytesStr = rest
		rest = ""
	} else {
		bytesStr = rest[:sp]
		rest = rest[sp+1:]
	}
	if bytesStr != "-" && bytesStr != "" {
		b, err := strconv.ParseInt(bytesStr, 10, 64)
		if err != nil {
			return e, fmt.Errorf("invalid bytes_sent: %w", err)
		}
		e.BytesSent = b
	}

	// 5. Optional Referer and User-Agent
	if ref, afterRef, ok := extractQuoted(rest); ok {
		e.Referer = ref
		if ua, _, ok := extractQuoted(afterRef); ok {
			e.UserAgent = ua
		}
	}

	return e, nil
}

func extractQuoted(s string) (val string, rest string, ok bool) {
	start := strings.IndexByte(s, '"')
	if start < 0 {
		return "", "", false
	}
	i := start + 1
	for i < len(s) {
		if s[i] == '\\' && i+1 < len(s) {
			i += 2
			continue
		}
		if s[i] == '"' {
			return s[start+1 : i], s[i+1:], true
		}
		i++
	}
	return "", "", false
}

func parseRequestLine(req string, e *LogEntry) {
	parts := strings.SplitN(req, " ", 3)
	if len(parts) >= 1 {
		e.Method = parts[0]
	}
	if len(parts) >= 2 {
		splitTarget(parts[1], e)
	}
	if len(parts) == 3 {
		e.Protocol = parts[2]
	}
}

func splitTarget(target string, e *LogEntry) {
	e.RawTarget = target
	if qIdx := strings.IndexByte(target, '?'); qIdx >= 0 {
		e.URI = target[:qIdx]
		e.Query = target[qIdx+1:]
	} else {
		e.URI = target
		e.Query = ""
	}
}

type jsonFlexInt64 int64

func (fi *jsonFlexInt64) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "" || s == "null" || s == `""` || s == `"-"` {
		*fi = 0
		return nil
	}
	s = strings.Trim(s, `"`)
	if s == "-" || s == "" {
		*fi = 0
		return nil
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return err
	}
	*fi = jsonFlexInt64(v)
	return nil
}

type jsonLogRecord struct {
	TimeLocal     string        `json:"time_local"`
	TimeISO8601   string        `json:"time_iso8601"`
	Timestamp     string        `json:"timestamp"`
	RemoteAddr    string        `json:"remote_addr"`
	IP            string        `json:"ip"`
	Request       string        `json:"request"`
	Method        string        `json:"method"`
	RequestMethod string        `json:"request_method"`
	URI           string        `json:"uri"`
	RequestURI    string        `json:"request_uri"`
	Args          string        `json:"args"`
	Query         string        `json:"query"`
	Status        jsonFlexInt64 `json:"status"`
	BodyBytesSent jsonFlexInt64 `json:"body_bytes_sent"`
	BytesSent     jsonFlexInt64 `json:"bytes_sent"`
	HTTPReferer   string        `json:"http_referer"`
	Referer       string        `json:"referer"`
	HTTPUserAgent string        `json:"http_user_agent"`
	UserAgent     string        `json:"user_agent"`
}

func parseJSON(line string) (LogEntry, error) {
	var rec jsonLogRecord
	if err := json.Unmarshal([]byte(line), &rec); err != nil {
		return LogEntry{}, fmt.Errorf("invalid json log: %w", err)
	}

	var e LogEntry
	e.IP = firstNonEmpty(rec.RemoteAddr, rec.IP)
	if e.IP == "" {
		return e, errors.New("json log missing remote_addr/ip")
	}

	rawTime := firstNonEmpty(rec.TimeISO8601, rec.Timestamp, rec.TimeLocal)
	if rawTime != "" {
		ts, err := parseTimestamp(rawTime)
		if err != nil {
			return e, fmt.Errorf("invalid json timestamp: %w", err)
		}
		e.Timestamp = ts
	}

	if rec.Request != "" {
		parseRequestLine(rec.Request, &e)
	} else {
		e.Method = firstNonEmpty(rec.Method, rec.RequestMethod)
		target := firstNonEmpty(rec.RequestURI, rec.URI)
		splitTarget(target, &e)
		if e.Query == "" {
			e.Query = firstNonEmpty(rec.Args, rec.Query)
		}
	}

	e.Status = int(rec.Status)
	if rec.BodyBytesSent > 0 {
		e.BytesSent = int64(rec.BodyBytesSent)
	} else {
		e.BytesSent = int64(rec.BytesSent)
	}
	e.Referer = firstNonEmpty(rec.HTTPReferer, rec.Referer)
	e.UserAgent = firstNonEmpty(rec.HTTPUserAgent, rec.UserAgent)

	return e, nil
}

func parseTimestamp(s string) (time.Time, error) {
	layouts := []string{
		nginxTimeLayout,
		time.RFC3339,
		time.RFC3339Nano,
		"2006-01-02 15:04:05",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("unsupported time format %q", s)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
