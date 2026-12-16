package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"logsieve/internal/analyzer"
	"logsieve/internal/engine"
)

// Format selects the output serialization format.
type Format string

const (
	FormatTable Format = "table"
	FormatJSONL Format = "jsonl"
	FormatCSV   Format = "csv"
	FormatSARIF Format = "sarif"
)

// ParseFormat validates a CLI format string.
func ParseFormat(s string) (Format, error) {
	switch Format(strings.ToLower(strings.TrimSpace(s))) {
	case FormatTable, "":
		return FormatTable, nil
	case FormatJSONL:
		return FormatJSONL, nil
	case FormatCSV:
		return FormatCSV, nil
	case FormatSARIF:
		return FormatSARIF, nil
	default:
		return "", fmt.Errorf("unsupported format %q (use: table, jsonl, csv, sarif)", s)
	}
}

// Write renders an engine.Result in the requested format.
func Write(w io.Writer, format Format, res engine.Result) error {
	switch format {
	case FormatTable:
		return writeTable(w, res)
	case FormatJSONL:
		return writeJSONL(w, res)
	case FormatCSV:
		return writeCSV(w, res)
	case FormatSARIF:
		return writeSARIF(w, res)
	default:
		return fmt.Errorf("unsupported format %q", format)
	}
}

func writeTable(w io.Writer, res engine.Result) error {
	fmt.Fprintf(w, "logsieve forensic triage report\n")
	fmt.Fprintf(w, "Lines: %d | Parse errors: %d | Findings: %d | Duration: %s\n\n",
		res.TotalLines, res.ParseErrors, len(res.Findings), res.Duration.Round(time.Microsecond))

	fmt.Fprintf(w, "Evidence Integrity (SHA-256, os.O_RDONLY):\n")
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "FILE\tLINES\tSTATUS\tSHA-256 (PRE == POST)")
	for _, fm := range res.Files {
		status := "MISMATCH"
		if fm.IntegrityVerified {
			status = "VERIFIED"
		}
		fmt.Fprintf(tw, "%s\t%d\t%s\t%s\n", fm.Path, fm.Lines, status, fm.PreSHA256)
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	fmt.Fprintln(w)
	if len(res.Findings) == 0 {
		fmt.Fprintln(w, "No suspicious activity detected.")
		return nil
	}

	ftw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(ftw, "TIMESTAMP\tMITRE\tRULE\tSEV\tCONF\tIP\tSTATUS\tSOURCE:LINE\tTARGET")
	for _, f := range res.Findings {
		target := f.Target
		if len(target) > 64 {
			target = target[:61] + "..."
		}
		fmt.Fprintf(ftw, "%s\t%s\t%s\t%s\t%.2f\t%s\t%d\t%s:%d\t%s\n",
			f.Timestamp.UTC().Format(time.RFC3339),
			f.MitreID,
			f.RuleID,
			strings.ToUpper(f.Severity),
			f.Confidence,
			f.IP,
			f.Status,
			f.SourceFile,
			f.LineNumber,
			target,
		)
	}
	return ftw.Flush()
}

type jsonlHeader struct {
	Type        string                 `json:"type"`
	TotalLines  int64                  `json:"total_lines"`
	ParseErrors int64                  `json:"parse_errors"`
	Findings    int                    `json:"findings_count"`
	Files       []engine.FileIntegrity `json:"files"`
}

type jsonlFinding struct {
	Type string `json:"type"`
	analyzer.Finding
}

func writeJSONL(w io.Writer, res engine.Result) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(jsonlHeader{
		Type:        "metadata",
		TotalLines:  res.TotalLines,
		ParseErrors: res.ParseErrors,
		Findings:    len(res.Findings),
		Files:       res.Files,
	}); err != nil {
		return err
	}
	for _, f := range res.Findings {
		if err := enc.Encode(jsonlFinding{Type: "finding", Finding: f}); err != nil {
			return err
		}
	}
	return nil
}

func writeCSV(w io.Writer, res engine.Result) error {
	cw := csv.NewWriter(w)
	header := []string{
		"timestamp", "mitre_id", "rule_id", "category", "severity", "confidence",
		"ip", "method", "status", "bytes_sent", "source_file", "line_number", "target", "description",
	}
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, f := range res.Findings {
		row := []string{
			f.Timestamp.UTC().Format(time.RFC3339),
			f.MitreID,
			f.RuleID,
			f.Category,
			f.Severity,
			strconv.FormatFloat(f.Confidence, 'f', 2, 64),
			f.IP,
			f.Method,
			strconv.Itoa(f.Status),
			strconv.FormatInt(f.BytesSent, 10),
			f.SourceFile,
			strconv.Itoa(f.LineNumber),
			f.Target,
			f.Description,
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// SARIF v2.1.0 minimal deterministic structures
type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool       sarifTool        `json:"tool"`
	Artifacts  []sarifArtifact  `json:"artifacts"`
	Results    []sarifResult    `json:"results"`
	Properties map[string]any   `json:"properties,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name    string      `json:"name"`
	Version string      `json:"version"`
	Rules   []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	ShortDescription sarifMessage      `json:"shortDescription"`
	Properties       map[string]any    `json:"properties,omitempty"`
}

type sarifArtifact struct {
	Location sarifArtifactLocation `json:"location"`
	Hashes   map[string]string     `json:"hashes,omitempty"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level"`
	Message    sarifMessage    `json:"message"`
	Locations  []sarifLocation `json:"locations"`
	Properties map[string]any  `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

func writeSARIF(w io.Writer, res engine.Result) error {
	ruleMap := make(map[string]sarifRule)
	results := make([]sarifResult, 0, len(res.Findings))

	for _, f := range res.Findings {
		if _, ok := ruleMap[f.RuleID]; !ok {
			ruleMap[f.RuleID] = sarifRule{
				ID:               f.RuleID,
				Name:             f.Category,
				ShortDescription: sarifMessage{Text: fmt.Sprintf("%s (%s)", f.Category, f.MitreID)},
				Properties:       map[string]any{"mitre_id": f.MitreID},
			}
		}
		results = append(results, sarifResult{
			RuleID:  f.RuleID,
			Level:   sarifLevel(f.Severity),
			Message: sarifMessage{Text: fmt.Sprintf("[%s] %s (IP=%s, %s %s, status=%d)", f.MitreID, f.Description, f.IP, f.Method, f.Target, f.Status)},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: f.SourceFile},
						Region:           sarifRegion{StartLine: f.LineNumber},
					},
				},
			},
			Properties: map[string]any{
				"mitre_id":   f.MitreID,
				"confidence": f.Confidence,
				"ip":         f.IP,
				"timestamp":  f.Timestamp.UTC().Format(time.RFC3339),
			},
		})
	}

	rules := make([]sarifRule, 0, len(ruleMap))
	for _, r := range ruleMap {
		rules = append(rules, r)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })

	artifacts := make([]sarifArtifact, 0, len(res.Files))
	for _, fm := range res.Files {
		artifacts = append(artifacts, sarifArtifact{
			Location: sarifArtifactLocation{URI: fm.Path},
			Hashes: map[string]string{
				"sha-256":      fm.PreSHA256,
				"post-sha-256": fm.PostSHA256,
			},
		})
	}

	doc := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:    "logsieve",
						Version: "0.1.0-poc",
						Rules:   rules,
					},
				},
				Artifacts: artifacts,
				Results:   results,
				Properties: map[string]any{
					"total_lines":  res.TotalLines,
					"parse_errors": res.ParseErrors,
				},
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func sarifLevel(sev string) string {
	switch strings.ToLower(sev) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}
