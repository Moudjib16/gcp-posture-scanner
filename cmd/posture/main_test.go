package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRun_DemoMode(t *testing.T) {
	dir := t.TempDir()
	outBase := filepath.Join(dir, "demo-out")

	var stdout, stderr bytes.Buffer
	code := run([]string{"-demo", "-format", "both", "-out", outBase}, &stdout, &stderr)
	if code != exitFindings {
		t.Fatalf("exit code = %d, want %d (stderr: %s)", code, exitFindings, stderr.String())
	}

	for _, ext := range []string{".json", ".html"} {
		if _, err := os.Stat(outBase + ext); err != nil {
			t.Errorf("expected output file %s to exist: %v", outBase+ext, err)
		}
	}
	if !strings.Contains(stdout.String(), "total     9") {
		t.Errorf("expected summary total 9 in stdout, got:\n%s", stdout.String())
	}
}

func TestRun_FlagValidation(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want int
	}{
		{name: "missing project", args: []string{}, want: exitError},
		{name: "invalid format", args: []string{"-demo", "-format", "xml"}, want: exitError},
		{name: "invalid severity", args: []string{"-demo", "-min-severity", "bogus"}, want: exitError},
		{name: "version", args: []string{"-version"}, want: exitClean},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if got := run(tt.args, &stdout, &stderr); got != tt.want {
				t.Fatalf("run(%v) = %d, want %d (stderr: %s)", tt.args, got, tt.want, stderr.String())
			}
		})
	}
}
