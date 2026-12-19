package scanner

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type stubRule struct {
	id       string
	title    string
	findings []Finding
	err      error
}

func (s stubRule) ID() string    { return s.id }
func (s stubRule) Title() string { return s.title }
func (s stubRule) Evaluate(_ context.Context) ([]Finding, error) {
	return s.findings, s.err
}

func TestParseSeverity(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    Severity
		wantErr bool
	}{
		{name: "low", input: "low", want: SeverityLow},
		{name: "medium upper", input: "MEDIUM", want: SeverityMedium},
		{name: "high padded", input: " high ", want: SeverityHigh},
		{name: "critical", input: "critical", want: SeverityCritical},
		{name: "unknown", input: "urgent", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseSeverity(tt.input)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ParseSeverity(%q) error = %v, wantErr %v", tt.input, err, tt.wantErr)
			}
			if !tt.wantErr && got != tt.want {
				t.Fatalf("ParseSeverity(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestRun_IsolatesErrorsAndSortsDeterministically(t *testing.T) {
	fixedTime := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	rules := []Rule{
		stubRule{
			id: "NET-001",
			findings: []Finding{
				{RuleID: "NET-001", Severity: SeverityMedium, Resource: "b-net", Detail: "default"},
			},
		},
		stubRule{
			id:  "IAM-002",
			err: errors.New("403 permission denied"),
		},
		stubRule{
			id: "GCS-001",
			findings: []Finding{
				{RuleID: "GCS-001", Severity: SeverityCritical, Resource: "z-bucket", Detail: "allUsers"},
				{RuleID: "GCS-001", Severity: SeverityCritical, Resource: "a-bucket", Detail: "allUsers"},
			},
		},
		stubRule{
			id: "IAM-001",
			findings: []Finding{
				{RuleID: "IAM-001", Severity: SeverityHigh, Resource: "proj", Detail: "editor"},
			},
		},
	}

	var logBuf bytes.Buffer
	rep := Run(context.Background(), rules, Options{
		ProjectID:   "demo-project",
		ToolVersion: "0.1.0",
		Concurrency: 2,
		Verbose:     true,
		LogOut:      &logBuf,
		Now:         func() time.Time { return fixedTime },
	})

	if rep.Summary.Critical != 2 || rep.Summary.High != 1 || rep.Summary.Medium != 1 || rep.Summary.Total != 4 {
		t.Fatalf("unexpected summary: %+v", rep.Summary)
	}
	if len(rep.RuleErrors) != 1 || rep.RuleErrors[0].RuleID != "IAM-002" {
		t.Fatalf("expected IAM-002 rule error, got %+v", rep.RuleErrors)
	}
	if !rep.GeneratedAt.Equal(fixedTime) {
		t.Fatalf("unexpected timestamp: %v", rep.GeneratedAt)
	}

	wantOrder := []string{"GCS-001:a-bucket", "GCS-001:z-bucket", "IAM-001:proj", "NET-001:b-net"}
	for i, want := range wantOrder {
		got := rep.Findings[i].RuleID + ":" + rep.Findings[i].Resource
		if got != want {
			t.Fatalf("finding[%d] = %s, want %s", i, got, want)
		}
	}

	if !strings.Contains(logBuf.String(), "[IAM-002] error") {
		t.Fatalf("expected verbose log to include IAM-002 error, got %q", logBuf.String())
	}
}

func TestReport_HasFindingsAtOrAbove(t *testing.T) {
	rep := Report{
		Findings: []Finding{
			{RuleID: "LOG-001", Severity: SeverityMedium},
		},
	}

	if !rep.HasFindingsAtOrAbove(SeverityLow) {
		t.Fatal("expected medium finding to trigger low threshold")
	}
	if !rep.HasFindingsAtOrAbove(SeverityMedium) {
		t.Fatal("expected medium finding to trigger medium threshold")
	}
	if rep.HasFindingsAtOrAbove(SeverityHigh) {
		t.Fatal("did not expect medium finding to trigger high threshold")
	}
}
