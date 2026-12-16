package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"time"

	"logsieve/internal/analyzer"
	"logsieve/internal/engine"
	"logsieve/internal/report"
)

const version = "0.1.0-poc"

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "logsieve: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("logsieve", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		formatFlag  string
		outputFlag  string
		configFlag  string
		workersFlag int
		timeoutFlag time.Duration
		showVersion bool
	)

	fs.StringVar(&formatFlag, "format", "table", "Output format: table, jsonl, csv, sarif")
	fs.StringVar(&formatFlag, "f", "table", "Output format (shorthand)")
	fs.StringVar(&outputFlag, "output", "", "Write output to file instead of stdout")
	fs.StringVar(&outputFlag, "o", "", "Write output to file (shorthand)")
	fs.StringVar(&configFlag, "config", "", "Optional YAML file for detection thresholds")
	fs.StringVar(&configFlag, "c", "", "Optional YAML config (shorthand)")
	fs.IntVar(&workersFlag, "workers", runtime.NumCPU(), "Number of concurrent file workers")
	fs.IntVar(&workersFlag, "w", runtime.NumCPU(), "Number of concurrent file workers (shorthand)")
	fs.DurationVar(&timeoutFlag, "timeout", 0, "Execution timeout (e.g. 30s, 2m; 0 = unlimited)")
	fs.DurationVar(&timeoutFlag, "t", 0, "Execution timeout (shorthand)")
	fs.BoolVar(&showVersion, "version", false, "Print version and exit")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: logsieve [flags] <file.log|file.log.gz ... | ->\n\nFlags:\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return err
	}

	if showVersion {
		fmt.Fprintf(stdout, "logsieve %s\n", version)
		return nil
	}

	format, err := report.ParseFormat(formatFlag)
	if err != nil {
		return err
	}

	cfg := analyzer.DefaultConfig()
	if configFlag != "" {
		cfg, err = analyzer.LoadConfig(configFlag)
		if err != nil {
			return err
		}
	}

	var files []string
	var useStdin io.Reader
	posArgs := fs.Args()
	if len(posArgs) == 0 || (len(posArgs) == 1 && posArgs[0] == "-") {
		useStdin = stdin
	} else {
		files = posArgs
	}

	ctx := context.Background()
	var cancel context.CancelFunc
	if timeoutFlag > 0 {
		ctx, cancel = context.WithTimeout(ctx, timeoutFlag)
		defer cancel()
	}

	res, err := engine.Run(ctx, engine.Options{
		Files:   files,
		Stdin:   useStdin,
		Workers: workersFlag,
		Config:  cfg,
	})
	if err != nil {
		return err
	}

	out := stdout
	if outputFlag != "" {
		f, err := os.Create(outputFlag)
		if err != nil {
			return fmt.Errorf("create output %s: %w", outputFlag, err)
		}
		defer f.Close()
		out = f
	}

	return report.Write(out, format, res)
}
