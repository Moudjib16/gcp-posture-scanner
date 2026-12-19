package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Moudjib16/gcp-posture-scanner/internal/scanner"
)

func TestDemoReportAndWriters(t *testing.T) {
	rep, err := DemoReport("0.1.0")
	if err != nil {
		t.Fatalf("DemoReport() error = %v", err)
	}
	if rep.Summary.Total != 9 {
		t.Fatalf("expected 9 demo findings, got %d", rep.Summary.Total)
	}

	var jsonBuf bytes.Buffer
	if err := WriteJSON(&jsonBuf, rep); err != nil {
		t.Fatalf("WriteJSON() error = %v", err)
	}
	var roundTrip scanner.Report
	if err := json.Unmarshal(jsonBuf.Bytes(), &roundTrip); err != nil {
		t.Fatalf("failed to unmarshal rendered JSON: %v", err)
	}
	if roundTrip.Summary.Total != 9 {
		t.Fatalf("round-trip total = %d, want 9", roundTrip.Summary.Total)
	}

	var htmlBuf bytes.Buffer
	if err := WriteHTML(&htmlBuf, rep); err != nil {
		t.Fatalf("WriteHTML() error = %v", err)
	}
	html := htmlBuf.String()
	for _, want := range []string{"GCP Security Posture Report", "GCS-001", "FW-001", "not a formal compliance certification"} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML report missing expected text %q", want)
		}
	}
}

func TestWriteHTML_EscapesUntrustedData(t *testing.T) {
	rep := scanner.Report{
		Tool:        "gcp-posture-scanner",
		ToolVersion: "0.1.0",
		ProjectID:   "test-proj",
		Findings: []scanner.Finding{
			{
				RuleID:   "GCS-001",
				Title:    "Public bucket",
				Severity: scanner.SeverityCritical,
				Resource: "<script>alert(1)</script>",
				Detail:   "<b>raw</b>",
			},
		},
	}

	var buf bytes.Buffer
	if err := WriteHTML(&buf, rep); err != nil {
		t.Fatalf("WriteHTML() error = %v", err)
	}
	if strings.Contains(buf.String(), "<script>alert(1)</script>") {
		t.Fatal("HTML output did not escape script tag in Resource")
	}
}
