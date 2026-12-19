package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Severity ranks finding impact from lowest to highest.
type Severity int

const (
	SeverityLow Severity = iota
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

func (s Severity) String() string {
	switch s {
	case SeverityLow:
		return "low"
	case SeverityMedium:
		return "medium"
	case SeverityHigh:
		return "high"
	case SeverityCritical:
		return "critical"
	default:
		return "unknown"
	}
}

// ParseSeverity converts a case-insensitive severity name into a Severity value.
func ParseSeverity(raw string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "low":
		return SeverityLow, nil
	case "medium":
		return SeverityMedium, nil
	case "high":
		return SeverityHigh, nil
	case "critical":
		return SeverityCritical, nil
	default:
		return SeverityLow, fmt.Errorf("invalid severity %q (expected low, medium, high, or critical)", raw)
	}
}

func (s Severity) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.String())
}

func (s *Severity) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	parsed, err := ParseSeverity(raw)
	if err != nil {
		return err
	}
	*s = parsed
	return nil
}

// Finding represents a single security misconfiguration on a GCP resource.
type Finding struct {
	RuleID      string   `json:"rule_id"`
	Title       string   `json:"title"`
	Severity    Severity `json:"severity"`
	Resource    string   `json:"resource"`
	Detail      string   `json:"detail"`
	Remediation string   `json:"remediation"`
	Docs        string   `json:"docs,omitempty"`
}

// RuleError captures a per-rule failure (for example, 403 permission denied or a disabled API)
// so the scan can finish and report what could not be checked instead of faking a clean result.
type RuleError struct {
	RuleID string `json:"rule_id"`
	Error  string `json:"error"`
}

// Summary holds finding counts by severity.
type Summary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Total    int `json:"total"`
}

// Report is the top-level output document produced by a scan.
type Report struct {
	SchemaVersion int         `json:"schema_version"`
	Tool          string      `json:"tool"`
	ToolVersion   string      `json:"tool_version"`
	ProjectID     string      `json:"project_id"`
	GeneratedAt   time.Time   `json:"generated_at"`
	Summary       Summary     `json:"summary"`
	RuleErrors    []RuleError `json:"rule_errors"`
	Findings      []Finding   `json:"findings"`
}

// Rule is a single read-only posture check.
type Rule interface {
	ID() string
	Title() string
	Evaluate(ctx context.Context) ([]Finding, error)
}

// HasFindingsAtOrAbove reports whether any finding meets or exceeds min.
func (r Report) HasFindingsAtOrAbove(min Severity) bool {
	for _, f := range r.Findings {
		if f.Severity >= min {
			return true
		}
	}
	return false
}

// ComputeSummary tallies findings by severity.
func ComputeSummary(findings []Finding) Summary {
	var s Summary
	for _, f := range findings {
		switch f.Severity {
		case SeverityCritical:
			s.Critical++
		case SeverityHigh:
			s.High++
		case SeverityMedium:
			s.Medium++
		case SeverityLow:
			s.Low++
		}
	}
	s.Total = len(findings)
	return s
}
