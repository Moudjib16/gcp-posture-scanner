package scanner

import (
	"context"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
)

const (
	SchemaVersion      = 1
	ToolName           = "gcp-posture-scanner"
	DefaultConcurrency = 4
)

// Options controls how a scan executes.
type Options struct {
	ProjectID   string
	ToolVersion string
	Concurrency int
	Verbose     bool
	LogOut      io.Writer
	Now         func() time.Time
}

// Run evaluates all rules concurrently with bounded parallelism.
// Individual rule failures are isolated into Report.RuleErrors rather than aborting the scan.
func Run(ctx context.Context, rules []Rule, opts Options) Report {
	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = DefaultConcurrency
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	var (
		mu         sync.Mutex
		findings   = make([]Finding, 0)
		ruleErrors = make([]RuleError, 0)
	)

	var g errgroup.Group
	g.SetLimit(concurrency)

	for _, r := range rules {
		rule := r
		g.Go(func() error {
			start := time.Now()
			res, err := rule.Evaluate(ctx)
			elapsed := time.Since(start)

			mu.Lock()
			defer mu.Unlock()

			if opts.Verbose && opts.LogOut != nil {
				if err != nil {
					fmt.Fprintf(opts.LogOut, "[%s] error (%s): %v\n", rule.ID(), elapsed.Round(time.Millisecond), err)
				} else {
					fmt.Fprintf(opts.LogOut, "[%s] %d finding(s) (%s)\n", rule.ID(), len(res), elapsed.Round(time.Millisecond))
				}
			}

			if err != nil {
				ruleErrors = append(ruleErrors, RuleError{
					RuleID: rule.ID(),
					Error:  err.Error(),
				})
				return nil
			}
			findings = append(findings, res...)
			return nil
		})
	}
	_ = g.Wait()

	SortFindings(findings)
	sort.Slice(ruleErrors, func(i, j int) bool {
		return ruleErrors[i].RuleID < ruleErrors[j].RuleID
	})

	return Report{
		SchemaVersion: SchemaVersion,
		Tool:          ToolName,
		ToolVersion:   opts.ToolVersion,
		ProjectID:     opts.ProjectID,
		GeneratedAt:   nowFn().UTC(),
		Summary:       ComputeSummary(findings),
		RuleErrors:    ruleErrors,
		Findings:      findings,
	}
}

// SortFindings orders findings deterministically: highest severity first, then RuleID, Resource, Detail.
func SortFindings(findings []Finding) {
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Severity != findings[j].Severity {
			return findings[i].Severity > findings[j].Severity
		}
		if findings[i].RuleID != findings[j].RuleID {
			return findings[i].RuleID < findings[j].RuleID
		}
		if findings[i].Resource != findings[j].Resource {
			return findings[i].Resource < findings[j].Resource
		}
		return findings[i].Detail < findings[j].Detail
	})
}
