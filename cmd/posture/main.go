package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Moudjib16/gcp-posture-scanner/internal/gcp"
	"github.com/Moudjib16/gcp-posture-scanner/internal/report"
	"github.com/Moudjib16/gcp-posture-scanner/internal/rules"
	"github.com/Moudjib16/gcp-posture-scanner/internal/scanner"
)

const (
	exitClean    = 0
	exitFindings = 1
	exitError    = 2
)

var version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("posture", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		project     = fs.String("project", "", "GCP project ID to scan (required unless -demo is set)")
		demo        = fs.Bool("demo", false, "run against bundled sample dataset without GCP credentials")
		format      = fs.String("format", "json", "output format: json, html, or both")
		outBase     = fs.String("out", "report", "output path prefix (extension added automatically)")
		minSevRaw   = fs.String("min-severity", "low", "minimum severity that causes exit code 1 (low|medium|high|critical)")
		verbose     = fs.Bool("verbose", false, "print per-rule progress to stderr")
		showVersion = fs.Bool("version", false, "print version and exit")
	)

	if err := fs.Parse(args); err != nil {
		return exitError
	}

	if *showVersion {
		fmt.Fprintf(stdout, "%s %s\n", scanner.ToolName, version)
		return exitClean
	}

	minSev, err := scanner.ParseSeverity(*minSevRaw)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitError
	}

	fmtMode := strings.ToLower(strings.TrimSpace(*format))
	if fmtMode != "json" && fmtMode != "html" && fmtMode != "both" {
		fmt.Fprintf(stderr, "error: invalid -format %q (expected json, html, or both)\n", *format)
		return exitError
	}

	if !*demo && strings.TrimSpace(*project) == "" {
		fmt.Fprintln(stderr, "error: -project is required unless -demo is set")
		return exitError
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	start := time.Now()
	var rep scanner.Report

	if *demo {
		rep, err = report.DemoReport(version)
		if err != nil {
			fmt.Fprintf(stderr, "error loading demo dataset: %v\n", err)
			return exitError
		}
	} else {
		rep, err = runLiveScan(ctx, strings.TrimSpace(*project), *verbose, stderr)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return exitError
		}
	}

	written, err := writeOutputs(*outBase, fmtMode, rep)
	if err != nil {
		fmt.Fprintf(stderr, "error writing report: %v\n", err)
		return exitError
	}

	printSummary(stdout, rep, time.Since(start), written)

	if rep.HasFindingsAtOrAbove(minSev) {
		return exitFindings
	}
	return exitClean
}

func runLiveScan(ctx context.Context, projectID string, verbose bool, stderr io.Writer) (scanner.Report, error) {
	client, err := gcp.NewClient(ctx, projectID)
	if err != nil {
		return scanner.Report{}, fmt.Errorf("init GCP client (run 'gcloud auth application-default login'): %w", err)
	}
	rep := scanner.Run(ctx, rules.All(client), scanner.Options{
		ProjectID:   projectID,
		ToolVersion: version,
		Concurrency: scanner.DefaultConcurrency,
		Verbose:     verbose,
		LogOut:      stderr,
	})
	return rep, nil
}

func writeOutputs(base, format string, rep scanner.Report) ([]string, error) {
	cleanBase := strings.TrimSuffix(strings.TrimSuffix(base, ".json"), ".html")
	if dir := filepath.Dir(cleanBase); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}

	var paths []string
	if format == "json" || format == "both" {
		p := cleanBase + ".json"
		f, err := os.Create(p)
		if err != nil {
			return nil, err
		}
		err = report.WriteJSON(f, rep)
		closeErr := f.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
		paths = append(paths, p)
	}

	if format == "html" || format == "both" {
		p := cleanBase + ".html"
		f, err := os.Create(p)
		if err != nil {
			return nil, err
		}
		err = report.WriteHTML(f, rep)
		closeErr := f.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
		paths = append(paths, p)
	}

	return paths, nil
}

func printSummary(w io.Writer, rep scanner.Report, elapsed time.Duration, files []string) {
	fmt.Fprintf(w, "%s %s\n", rep.Tool, rep.ToolVersion)
	fmt.Fprintf(w, "project: %s\n", rep.ProjectID)
	fmt.Fprintf(w, "scanned in %s\n\n", elapsed.Round(time.Millisecond))
	fmt.Fprintf(w, "  CRITICAL  %d\n", rep.Summary.Critical)
	fmt.Fprintf(w, "  HIGH      %d\n", rep.Summary.High)
	fmt.Fprintf(w, "  MEDIUM    %d\n", rep.Summary.Medium)
	fmt.Fprintf(w, "  LOW       %d\n", rep.Summary.Low)
	fmt.Fprintf(w, "  --------  -\n")
	fmt.Fprintf(w, "  total     %d\n\n", rep.Summary.Total)

	if len(rep.RuleErrors) > 0 {
		fmt.Fprintf(w, "rule errors: %d (see report for details)\n", len(rep.RuleErrors))
	}
	for _, p := range files {
		fmt.Fprintf(w, "report written to %s\n", p)
	}
}
