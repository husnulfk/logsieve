package analyzer

import (
	"fmt"
	"math"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"logsieve/internal/parser"
)

// Finding represents a single deterministic security alert mapped to MITRE ATT&CK.
type Finding struct {
	Timestamp   time.Time `json:"timestamp"`
	RuleID      string    `json:"rule_id"`
	MitreID     string    `json:"mitre_id"`
	Category    string    `json:"category"`
	Severity    string    `json:"severity"`
	Confidence  float64   `json:"confidence"`
	IP          string    `json:"ip"`
	Method      string    `json:"method"`
	Target      string    `json:"target"`
	Status      int       `json:"status"`
	BytesSent   int64     `json:"bytes_sent"`
	Description string    `json:"description"`
	SourceFile  string    `json:"source_file"`
	LineNumber  int       `json:"line_number"`
}

var (
	reSQLi = regexp.MustCompile(`(?i)(union\s+(all\s+)?select\b|'\s*(or|and)\s+['"]?\w+['"]?\s*=\s*['"]?\w+['"]?|'\s*--|;\s*(drop|delete|insert|update)\s+\w+|sleep\s*\(\s*\d+\s*\)|benchmark\s*\(|information_schema\b|\bor\s+1\s*=\s*1\b)`)
	reXSS  = regexp.MustCompile(`(?i)(<\s*script\b|javascript:|on(error|load|mouseover|focus)\s*=|<\s*(svg|img|iframe)\b[^>]*on\w+\s*=)`)
	reSSTI = regexp.MustCompile(`(?i)(\{\{[^}]*(\*|config|self|__class__|__mro__|cycler|lipsum)[^}]*\}\}|\$\{[^}]*(jndi:|runtime|exec|java\.)[^}]*\})`)
	reCMDi = regexp.MustCompile(`(?i)(;|\||&&|\$\(|` + "`" + `)\s*(cat|id|whoami|uname|bash|sh|nc|ncat|curl|wget|python3?|perl|powershell)\b`)
	reTrav = regexp.MustCompile(`(?i)((\.\./|\.\.\\){2,}|(\.\./|\.\.\\).*(etc/passwd|etc/shadow|win\.ini|boot\.ini|proc/self))`)

	sensitivePaths = []string{
		"/.env",
		"/.git/config",
		"/.git/head",
		"/wp-login.php",
		"/wp-admin",
		"/xmlrpc.php",
		"/actuator",
		"/phpmyadmin",
		"/.aws/credentials",
		"/server-status",
		"/.htaccess",
		"/backup.sql",
		"/config.php.bak",
	}

	authPaths = []string{
		"/login",
		"/signin",
		"/auth",
		"/api/login",
		"/api/v1/login",
		"/api/auth",
		"/oauth/token",
		"/wp-login.php",
	}

	uploadPathPrefixes = []string{
		"/uploads/",
		"/upload/",
		"/media/",
		"/files/",
		"/wp-content/uploads/",
		"/assets/uploads/",
	}

	scriptExts = []string{
		".php", ".phtml", ".jsp", ".jspx", ".asp", ".aspx",
	}

	shellParams = []string{
		"cmd=", "exec=", "shell=", "system=", "eval=",
	}

	webhookPaths = []string{
		"/webhook",
		"/webhooks",
		"/payment/callback",
		"/payments/callback",
		"/callback",
		"/ipn",
	}
)

type bytesEvent struct {
	ts    time.Time
	bytes int64
}

// Analyzer evaluates Nginx log entries against 6 deterministic MITRE ATT&CK rules.
// Safe for concurrent use across worker goroutines.
type Analyzer struct {
	cfg Config

	mu          sync.Mutex
	scan404     map[string][]time.Time
	credFail    map[string][]time.Time
	exfilWindow map[string][]bytesEvent
	webhookFail map[string]time.Time
}

// New creates a new Analyzer with the given threshold configuration.
func New(cfg Config) *Analyzer {
	return &Analyzer{
		cfg:         cfg,
		scan404:     make(map[string][]time.Time),
		credFail:    make(map[string][]time.Time),
		exfilWindow: make(map[string][]bytesEvent),
		webhookFail: make(map[string]time.Time),
	}
}

// Analyze inspects a single LogEntry and returns zero or more Findings.
func (a *Analyzer) Analyze(e parser.LogEntry) []Finding {
	var findings []Finding

	// 1. T1190: Web Exploitation (SQLi, XSS, SSTI, CMDi, Path Traversal)
	if f, ok := a.checkExploit(e); ok {
		findings = append(findings, f)
	}

	// 2. T1595.002: Sensitive Path Probe (stateless)
	if f, ok := a.checkSensitiveProbe(e); ok {
		findings = append(findings, f)
	}

	// 3. T1505.003: Web Shell Activity (stateless)
	if f, ok := a.checkWebShell(e); ok {
		findings = append(findings, f)
	}

	// 4. T1041: Single-response HTTP Exfiltration (stateless)
	if f, ok := a.checkSingleExfil(e); ok {
		findings = append(findings, f)
	}

	// Stateful correlation checks (synchronized)
	if e.Status == 404 || isAuthPath(e.URI) || isWebhookPath(e.URI) || (e.Status == 200 && e.BytesSent > 0) {
		findings = append(findings, a.checkStateful(e)...)
	}

	return findings
}

func (a *Analyzer) checkExploit(e parser.LogEntry) (Finding, bool) {
	target := e.RawTarget
	if target == "" {
		target = e.URI
		if e.Query != "" {
			target += "?" + e.Query
		}
	}
	decodedTarget := decodePayload(target)
	decodedUA := decodePayload(e.UserAgent)
	combined := decodedTarget + " " + decodedUA

	switch {
	case reSQLi.MatchString(combined):
		return newFinding(e, "EXPLOIT-SQLI", "T1190", "Web Exploitation (SQLi)", "high", 0.92,
			"SQL injection pattern detected in request target or User-Agent"), true
	case reXSS.MatchString(combined):
		return newFinding(e, "EXPLOIT-XSS", "T1190", "Web Exploitation (XSS)", "medium", 0.90,
			"Cross-site scripting payload detected in request target or User-Agent"), true
	case reSSTI.MatchString(combined):
		return newFinding(e, "EXPLOIT-SSTI", "T1190", "Web Exploitation (SSTI/JNDI)", "high", 0.93,
			"Template injection or JNDI lookup pattern detected"), true
	case reCMDi.MatchString(combined):
		return newFinding(e, "EXPLOIT-CMDI", "T1190", "Web Exploitation (Command Injection)", "critical", 0.95,
			"OS command injection pattern detected in request"), true
	case reTrav.MatchString(combined):
		return newFinding(e, "EXPLOIT-TRAVERSAL", "T1190", "Web Exploitation (Path Traversal)", "high", 0.92,
			"Directory traversal sequence detected in request"), true
	default:
		return Finding{}, false
	}
}

func (a *Analyzer) checkSensitiveProbe(e parser.LogEntry) (Finding, bool) {
	lowerURI := strings.ToLower(e.URI)
	for _, p := range sensitivePaths {
		if lowerURI == p || strings.HasPrefix(lowerURI, p+"/") {
			conf := 0.90
			sev := "medium"
			if e.Status == 200 {
				conf = 0.95
				sev = "high"
			}
			return newFinding(e, "SCAN-PROBE", "T1595.002", "Vulnerability Scanning", sev, conf,
				fmt.Sprintf("Sensitive path probe (%s) returned HTTP %d", p, e.Status)), true
		}
	}
	return Finding{}, false
}

func (a *Analyzer) checkWebShell(e parser.LogEntry) (Finding, bool) {
	lowerURI := strings.ToLower(e.URI)
	inUploadDir := false
	for _, pref := range uploadPathPrefixes {
		if strings.HasPrefix(lowerURI, pref) {
			inUploadDir = true
			break
		}
	}
	if !inUploadDir {
		return Finding{}, false
	}

	lowerQuery := strings.ToLower(e.Query)
	hasShellParam := false
	for _, sp := range shellParams {
		if strings.Contains(lowerQuery, sp) {
			hasShellParam = true
			break
		}
	}

	hasScriptExt := false
	for _, ext := range scriptExts {
		if strings.HasSuffix(lowerURI, ext) {
			hasScriptExt = true
			break
		}
	}

	if hasShellParam {
		return newFinding(e, "WEBSHELL-PARAM", "T1505.003", "Web Shell", "critical", 0.92,
			"Suspicious web shell command parameter on upload path"), true
	}

	if e.Method == "POST" {
		entropyTarget := e.Query
		if entropyTarget == "" {
			// Check basename of URI
			if idx := strings.LastIndexByte(e.URI, '/'); idx >= 0 && idx+1 < len(e.URI) {
				entropyTarget = e.URI[idx+1:]
			}
		}
		ent := shannonEntropy(entropyTarget)
		if hasScriptExt || (len(entropyTarget) >= 16 && ent >= a.cfg.WebShellEntropyThreshold) {
			return newFinding(e, "WEBSHELL-POST", "T1505.003", "Web Shell", "critical", 0.88,
				fmt.Sprintf("Suspicious POST to upload directory (script=%v, entropy=%.2f)", hasScriptExt, ent)), true
		}
	}

	return Finding{}, false
}

func (a *Analyzer) checkSingleExfil(e parser.LogEntry) (Finding, bool) {
	if e.Status == 200 && a.cfg.ExfilSingleBytes > 0 && e.BytesSent >= a.cfg.ExfilSingleBytes {
		return newFinding(e, "HTTP-EXFIL-SINGLE", "T1041", "HTTP Exfiltration", "high", 0.85,
			fmt.Sprintf("Large HTTP response (%d bytes >= %d threshold)", e.BytesSent, a.cfg.ExfilSingleBytes)), true
	}
	return Finding{}, false
}

func (a *Analyzer) checkStateful(e parser.LogEntry) []Finding {
	a.mu.Lock()
	defer a.mu.Unlock()

	var findings []Finding

	// T1595.002: 404 Burst per IP
	if e.Status == 404 && a.cfg.Scan404Threshold > 0 {
		win := time.Duration(a.cfg.ScanWindowSeconds) * time.Second
		times := pruneTimes(a.scan404[e.IP], e.Timestamp, win)
		times = append(times, e.Timestamp)
		if len(times) >= a.cfg.Scan404Threshold {
			findings = append(findings, newFinding(e, "SCAN-404-BURST", "T1595.002", "Vulnerability Scanning", "medium", 0.80,
				fmt.Sprintf("%d HTTP 404 responses from %s within %ds", len(times), e.IP, a.cfg.ScanWindowSeconds)))
			times = times[:0]
		}
		a.scan404[e.IP] = times
	}

	// T1110.004: Credential Stuffing (POST 401/403 burst on auth paths)
	if e.Method == "POST" && (e.Status == 401 || e.Status == 403) && isAuthPath(e.URI) && a.cfg.CredStuffThreshold > 0 {
		win := time.Duration(a.cfg.CredStuffWindowSeconds) * time.Second
		times := pruneTimes(a.credFail[e.IP], e.Timestamp, win)
		times = append(times, e.Timestamp)
		if len(times) >= a.cfg.CredStuffThreshold {
			findings = append(findings, newFinding(e, "CRED-STUFFING", "T1110.004", "Credential Stuffing", "high", 0.85,
				fmt.Sprintf("%d failed POST auth attempts (401/403) from %s within %ds", len(times), e.IP, a.cfg.CredStuffWindowSeconds)))
			times = times[:0]
		}
		a.credFail[e.IP] = times
	}

	// T1041: Cumulative HTTP Exfiltration per IP
	if e.Status == 200 && e.BytesSent > 0 && a.cfg.ExfilCumulativeBytes > 0 {
		win := time.Duration(a.cfg.ExfilWindowSeconds) * time.Second
		evts := pruneBytes(a.exfilWindow[e.IP], e.Timestamp, win)
		evts = append(evts, bytesEvent{ts: e.Timestamp, bytes: e.BytesSent})
		var total int64
		for _, ev := range evts {
			total += ev.bytes
		}
		if total >= a.cfg.ExfilCumulativeBytes && e.BytesSent < a.cfg.ExfilSingleBytes {
			findings = append(findings, newFinding(e, "HTTP-EXFIL-CUMULATIVE", "T1041", "HTTP Exfiltration", "high", 0.80,
				fmt.Sprintf("Cumulative HTTP egress %d bytes from %s within %ds", total, e.IP, a.cfg.ExfilWindowSeconds)))
			evts = evts[:0]
		}
		a.exfilWindow[e.IP] = evts
	}

	// WEBHOOK-REPLAY: 400/401/403 -> 200 transition on webhook/payment paths
	if isWebhookPath(e.URI) {
		win := time.Duration(a.cfg.WebhookWindowSeconds) * time.Second
		if e.Status == 400 || e.Status == 401 || e.Status == 403 {
			a.webhookFail[e.IP] = e.Timestamp
		} else if e.Status == 200 {
			if failTS, ok := a.webhookFail[e.IP]; ok {
				if e.Timestamp.Sub(failTS) <= win && !e.Timestamp.Before(failTS) {
					findings = append(findings, newFinding(e, "WEBHOOK-REPLAY", "WEBHOOK-REPLAY", "Webhook/Payment Replay", "high", 0.85,
						fmt.Sprintf("Webhook status transition 400/401/403 -> 200 from %s within %s", e.IP, e.Timestamp.Sub(failTS))))
				}
				delete(a.webhookFail, e.IP)
			}
		}
	}

	return findings
}

func newFinding(e parser.LogEntry, ruleID, mitreID, category, severity string, confidence float64, desc string) Finding {
	target := e.RawTarget
	if target == "" {
		target = e.URI
	}
	return Finding{
		Timestamp:   e.Timestamp,
		RuleID:      ruleID,
		MitreID:     mitreID,
		Category:    category,
		Severity:    severity,
		Confidence:  confidence,
		IP:          e.IP,
		Method:      e.Method,
		Target:      target,
		Status:      e.Status,
		BytesSent:   e.BytesSent,
		Description: desc,
		SourceFile:  e.SourceFile,
		LineNumber:  e.LineNumber,
	}
}

func decodePayload(s string) string {
	// Decode up to 2 passes to catch double-encoded attacks safely.
	out := s
	for i := 0; i < 2; i++ {
		decoded, err := url.QueryUnescape(out)
		if err != nil || decoded == out {
			break
		}
		out = decoded
	}
	return out
}

func isAuthPath(uri string) bool {
	lower := strings.ToLower(uri)
	for _, p := range authPaths {
		if lower == p || strings.HasPrefix(lower, p+"/") {
			return true
		}
	}
	return false
}

func isWebhookPath(uri string) bool {
	lower := strings.ToLower(uri)
	for _, p := range webhookPaths {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

func pruneTimes(times []time.Time, now time.Time, win time.Duration) []time.Time {
	cutoff := now.Add(-win)
	idx := 0
	for idx < len(times) && times[idx].Before(cutoff) {
		idx++
	}
	if idx == 0 {
		return times
	}
	return append(times[:0], times[idx:]...)
}

func pruneBytes(evts []bytesEvent, now time.Time, win time.Duration) []bytesEvent {
	cutoff := now.Add(-win)
	idx := 0
	for idx < len(evts) && evts[idx].ts.Before(cutoff) {
		idx++
	}
	if idx == 0 {
		return evts
	}
	return append(evts[:0], evts[idx:]...)
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	n := float64(len(s))
	var ent float64
	for _, c := range freq {
		if c > 0 {
			p := float64(c) / n
			ent -= p * math.Log2(p)
		}
	}
	return ent
}
