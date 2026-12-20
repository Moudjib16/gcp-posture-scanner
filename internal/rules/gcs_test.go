package rules

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/Moudjib16/gcp-posture-scanner/internal/gcp"
	"github.com/Moudjib16/gcp-posture-scanner/internal/scanner"
)

func mustReadFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return b
}

func TestGCSRules(t *testing.T) {
	bucketsJSON := mustReadFixture(t, "gcs_buckets.json")
	publicIAM := mustReadFixture(t, "gcs_iam_public.json")
	privateIAM := mustReadFixture(t, "gcs_iam_private.json")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/b", "/storage/v1/b":
			_, _ = w.Write(bucketsJSON)
		case "/b/demo-public-bucket/iam", "/storage/v1/b/demo-public-bucket/iam":
			_, _ = w.Write(publicIAM)
		case "/b/demo-private-bucket/iam", "/storage/v1/b/demo-private-bucket/iam":
			_, _ = w.Write(privateIAM)
		default:
			t.Logf("unexpected path: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := gcp.NewTestClient(context.Background(), "demo-project", srv.URL, srv.Client())
	if err != nil {
		t.Fatalf("NewTestClient: %v", err)
	}

	t.Run("GCS-001 flags public bucket only", func(t *testing.T) {
		findings, err := (GCSPublicBucketRule{Client: client}).Evaluate(context.Background())
		if err != nil {
			t.Fatalf("Evaluate() error = %v", err)
		}
		if len(findings) != 1 {
			t.Fatalf("got %d findings, want 1: %+v", len(findings), findings)
		}
		if findings[0].RuleID != "GCS-001" || findings[0].Severity != scanner.SeverityCritical {
			t.Fatalf("unexpected finding: %+v", findings[0])
		}
		if findings[0].Resource != "//storage.googleapis.com/demo-public-bucket" {
			t.Fatalf("unexpected resource: %s", findings[0].Resource)
		}
	})

	t.Run("GCS-002 flags bucket without uniform access", func(t *testing.T) {
		findings, err := (GCSUniformAccessRule{Client: client}).Evaluate(context.Background())
		if err != nil {
			t.Fatalf("Evaluate() error = %v", err)
		}
		if len(findings) != 1 {
			t.Fatalf("got %d findings, want 1: %+v", len(findings), findings)
		}
		if findings[0].RuleID != "GCS-002" || findings[0].Severity != scanner.SeverityMedium {
			t.Fatalf("unexpected finding: %+v", findings[0])
		}
	})
}
