package engine

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"logsieve/internal/analyzer"
	"logsieve/internal/parser"
)

// Options configures an engine run.
type Options struct {
	Files   []string
	Stdin   io.Reader
	Workers int
	Config  analyzer.Config
}

// FileIntegrity records pre/post SHA-256 hashes for forensic chain-of-custody.
type FileIntegrity struct {
	Path              string `json:"path"`
	Bytes             int64  `json:"bytes"`
	Lines             int64  `json:"lines"`
	ParseErrors       int64  `json:"parse_errors"`
	PreSHA256         string `json:"pre_sha256"`
	PostSHA256        string `json:"post_sha256"`
	IntegrityVerified bool   `json:"integrity_verified"`
}

// Result holds the deterministic output of an engine run.
type Result struct {
	Files       []FileIntegrity    `json:"files"`
	Findings    []analyzer.Finding `json:"findings"`
	TotalLines  int64              `json:"total_lines"`
	ParseErrors int64              `json:"parse_errors"`
	Duration    time.Duration      `json:"duration_ns"`
}

// Run executes read-only streaming analysis with pre/post SHA-256 verification.
func Run(ctx context.Context, opts Options) (Result, error) {
	start := time.Now()
	if len(opts.Files) == 0 && opts.Stdin == nil {
		return Result{}, errors.New("no input files or stdin provided")
	}

	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.NumCPU()
		if workers < 1 {
			workers = 1
		}
	}

	az := analyzer.New(opts.Config)
	findingsCh := make(chan analyzer.Finding, 1024)
	var collected []analyzer.Finding
	collectorDone := make(chan struct{})
	go func() {
		defer close(collectorDone)
		for f := range findingsCh {
			collected = append(collected, f)
		}
	}()

	var (
		totalLines  atomic.Int64
		parseErrors atomic.Int64
		filesMu     sync.Mutex
		fileMeta    []FileIntegrity
	)

	// Stdin mode
	if len(opts.Files) == 0 && opts.Stdin != nil {
		meta, err := processStdin(ctx, opts.Stdin, az, findingsCh)
		close(findingsCh)
		<-collectorDone
		if err != nil {
			return Result{}, err
		}
		sortFindings(collected)
		return Result{
			Files:       []FileIntegrity{meta},
			Findings:    collected,
			TotalLines:  meta.Lines,
			ParseErrors: meta.ParseErrors,
			Duration:    time.Since(start),
		}, nil
	}

	// File worker pool with errgroup semantics (cancel on first error)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	jobs := make(chan string, len(opts.Files))
	for _, p := range opts.Files {
		jobs <- p
	}
	close(jobs)

	if workers > len(opts.Files) {
		workers = len(opts.Files)
	}

	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for path := range jobs {
				if err := runCtx.Err(); err != nil {
					errOnce.Do(func() { firstErr = err })
					return
				}
				meta, err := processFile(runCtx, path, az, findingsCh)
				if err != nil {
					errOnce.Do(func() {
						firstErr = err
						cancel()
					})
					return
				}
				totalLines.Add(meta.Lines)
				parseErrors.Add(meta.ParseErrors)
				filesMu.Lock()
				fileMeta = append(fileMeta, meta)
				filesMu.Unlock()
			}
		}()
	}

	wg.Wait()
	close(findingsCh)
	<-collectorDone

	if firstErr != nil {
		return Result{}, firstErr
	}

	sort.Slice(fileMeta, func(i, j int) bool {
		return fileMeta[i].Path < fileMeta[j].Path
	})
	sortFindings(collected)

	return Result{
		Files:       fileMeta,
		Findings:    collected,
		TotalLines:  totalLines.Load(),
		ParseErrors: parseErrors.Load(),
		Duration:    time.Since(start),
	}, nil
}

func processFile(ctx context.Context, path string, az *analyzer.Analyzer, out chan<- analyzer.Finding) (FileIntegrity, error) {
	preHash, size, err := hashFileReadOnly(path)
	if err != nil {
		return FileIntegrity{}, fmt.Errorf("pre-hash %s: %w", path, err)
	}

	f, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return FileIntegrity{}, fmt.Errorf("open read-only %s: %w", path, err)
	}
	defer f.Close()

	var reader io.Reader = f
	if strings.HasSuffix(strings.ToLower(path), ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return FileIntegrity{}, fmt.Errorf("gzip reader %s: %w", path, err)
		}
		defer gz.Close()
		reader = gz
	}

	lines, parseErrs, err := streamLines(ctx, reader, path, az, out)
	if err != nil {
		return FileIntegrity{}, err
	}

	postHash, _, err := hashFileReadOnly(path)
	if err != nil {
		return FileIntegrity{}, fmt.Errorf("post-hash %s: %w", path, err)
	}

	return FileIntegrity{
		Path:              path,
		Bytes:             size,
		Lines:             lines,
		ParseErrors:       parseErrs,
		PreSHA256:         preHash,
		PostSHA256:        postHash,
		IntegrityVerified: preHash == postHash,
	}, nil
}

func processStdin(ctx context.Context, r io.Reader, az *analyzer.Analyzer, out chan<- analyzer.Finding) (FileIntegrity, error) {
	hasher := sha256.New()
	cw := &countingWriter{w: hasher}
	tee := io.TeeReader(r, cw)

	// Peek magic bytes to support gzipped stdin transparently
	br := bufio.NewReaderSize(tee, 64*1024)
	var stream io.Reader = br
	if magic, err := br.Peek(2); err == nil && len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return FileIntegrity{}, fmt.Errorf("gzip stdin: %w", err)
		}
		defer gz.Close()
		stream = gz
	}

	lines, parseErrs, err := streamLines(ctx, stream, "stdin", az, out)
	if err != nil {
		return FileIntegrity{}, err
	}

	digest := hex.EncodeToString(hasher.Sum(nil))
	return FileIntegrity{
		Path:              "stdin",
		Bytes:             cw.n,
		Lines:             lines,
		ParseErrors:       parseErrs,
		PreSHA256:         digest,
		PostSHA256:        digest,
		IntegrityVerified: true,
	}, nil
}

func streamLines(ctx context.Context, r io.Reader, source string, az *analyzer.Analyzer, out chan<- analyzer.Finding) (int64, int64, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	var (
		lineNum   int64
		parseErrs int64
	)

	for {
		if lineNum&1023 == 0 {
			if err := ctx.Err(); err != nil {
				return lineNum, parseErrs, err
			}
		}

		line, err := br.ReadString('\n')
		if len(line) > 0 {
			lineNum++
			trimmed := strings.TrimSpace(line)
			if trimmed != "" {
				entry, perr := parser.ParseLine(trimmed, source, int(lineNum))
				if perr != nil {
					parseErrs++
				} else {
					for _, finding := range az.Analyze(entry) {
						select {
						case out <- finding:
						case <-ctx.Done():
							return lineNum, parseErrs, ctx.Err()
						}
					}
				}
			}
		}

		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return lineNum, parseErrs, fmt.Errorf("read %s line %d: %w", source, lineNum, err)
		}
	}

	return lineNum, parseErrs, nil
}

func hashFileReadOnly(path string) (string, int64, error) {
	f, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()

	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func sortFindings(findings []analyzer.Finding) {
	sort.Slice(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if !a.Timestamp.Equal(b.Timestamp) {
			return a.Timestamp.Before(b.Timestamp)
		}
		if a.SourceFile != b.SourceFile {
			return a.SourceFile < b.SourceFile
		}
		if a.LineNumber != b.LineNumber {
			return a.LineNumber < b.LineNumber
		}
		return a.RuleID < b.RuleID
	})
}
