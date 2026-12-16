package analyzer

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Config holds tunable detection thresholds.
type Config struct {
	Scan404Threshold         int
	ScanWindowSeconds        int
	CredStuffThreshold       int
	CredStuffWindowSeconds   int
	WebShellEntropyThreshold float64
	ExfilSingleBytes         int64
	ExfilCumulativeBytes     int64
	ExfilWindowSeconds       int
	WebhookWindowSeconds     int
}

// DefaultConfig returns balanced defaults for Nginx web triage.
func DefaultConfig() Config {
	return Config{
		Scan404Threshold:         10,
		ScanWindowSeconds:        60,
		CredStuffThreshold:       5,
		CredStuffWindowSeconds:   60,
		WebShellEntropyThreshold: 3.8,
		ExfilSingleBytes:         5 * 1024 * 1024,
		ExfilCumulativeBytes:     20 * 1024 * 1024,
		ExfilWindowSeconds:       300,
		WebhookWindowSeconds:     300,
	}
}

// LoadConfig reads a simple key: value YAML file (zero external dependencies)
// in read-only mode and overlays non-empty keys onto DefaultConfig.
func LoadConfig(path string) (Config, error) {
	cfg := DefaultConfig()
	f, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return cfg, fmt.Errorf("open config %s: %w", path, err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Strip inline comments
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		colon := strings.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		key := strings.TrimSpace(line[:colon])
		val := strings.TrimSpace(line[colon+1:])
		val = strings.Trim(val, `"'`)
		if val == "" {
			continue
		}

		switch key {
		case "scan_404_threshold":
			v, err := strconv.Atoi(val)
			if err != nil {
				return cfg, fmt.Errorf("line %d: %s: %w", lineNo, key, err)
			}
			cfg.Scan404Threshold = v
		case "scan_window_seconds":
			v, err := strconv.Atoi(val)
			if err != nil {
				return cfg, fmt.Errorf("line %d: %s: %w", lineNo, key, err)
			}
			cfg.ScanWindowSeconds = v
		case "cred_stuff_threshold":
			v, err := strconv.Atoi(val)
			if err != nil {
				return cfg, fmt.Errorf("line %d: %s: %w", lineNo, key, err)
			}
			cfg.CredStuffThreshold = v
		case "cred_stuff_window_seconds":
			v, err := strconv.Atoi(val)
			if err != nil {
				return cfg, fmt.Errorf("line %d: %s: %w", lineNo, key, err)
			}
			cfg.CredStuffWindowSeconds = v
		case "webshell_entropy_threshold":
			v, err := strconv.ParseFloat(val, 64)
			if err != nil {
				return cfg, fmt.Errorf("line %d: %s: %w", lineNo, key, err)
			}
			cfg.WebShellEntropyThreshold = v
		case "exfil_single_bytes":
			v, err := strconv.ParseInt(val, 10, 64)
			if err != nil {
				return cfg, fmt.Errorf("line %d: %s: %w", lineNo, key, err)
			}
			cfg.ExfilSingleBytes = v
		case "exfil_cumulative_bytes":
			v, err := strconv.ParseInt(val, 10, 64)
			if err != nil {
				return cfg, fmt.Errorf("line %d: %s: %w", lineNo, key, err)
			}
			cfg.ExfilCumulativeBytes = v
		case "exfil_window_seconds":
			v, err := strconv.Atoi(val)
			if err != nil {
				return cfg, fmt.Errorf("line %d: %s: %w", lineNo, key, err)
			}
			cfg.ExfilWindowSeconds = v
		case "webhook_window_seconds":
			v, err := strconv.Atoi(val)
			if err != nil {
				return cfg, fmt.Errorf("line %d: %s: %w", lineNo, key, err)
			}
			cfg.WebhookWindowSeconds = v
		}
	}
	if err := sc.Err(); err != nil {
		return cfg, fmt.Errorf("read config %s: %w", path, err)
	}
	return cfg, nil
}
