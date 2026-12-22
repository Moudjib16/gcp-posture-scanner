package rules

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Moudjib16/gcp-posture-scanner/internal/gcp"
)

func TestIAMRules(t *testing.T) {
	policyJSON := mustReadFixture(t, "project_iam_policy.json")
	saJSON := mustReadFixture(t, "iam_service_accounts.json")
	keysJSON := mustReadFixture(t, "iam_sa_keys.json")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/projects/demo-project:getIamPolicy"):
			_, _ = w.Write(policyJSON)
		case strings.HasSuffix(r.URL.Path, "/projects/demo-project/serviceAccounts"):
			_, _ = w.Write(saJSON)
		case strings.HasSuffix(r.URL.Path, "/keys"):
			_, _ = w.Write(keysJSON)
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

	t.Run("IAM-001 flags primitive role on user only", func(t *testing.T) {
		findings, err := (IAMPrimitiveUserRule{Client: client}).Evaluate(context.Background())
		if err != nil {
			t.Fatalf("Evaluate() error = %v", err)
		}
		if len(findings) != 1 || !strings.Contains(findings[0].Detail, "user:alice@example.com") {
			t.Fatalf("expected 1 finding for alice, got %+v", findings)
		}
	})

	t.Run("IAM-003 flags primitive role on service account only", func(t *testing.T) {
		findings, err := (IAMPrimitiveServiceAccountRule{Client: client}).Evaluate(context.Background())
		if err != nil {
			t.Fatalf("Evaluate() error = %v", err)
		}
		if len(findings) != 1 || !strings.Contains(findings[0].Detail, "serviceAccount:app@") {
			t.Fatalf("expected 1 finding for service account, got %+v", findings)
		}
	})

	t.Run("IAM-002 flags user-managed key older than 90 days", func(t *testing.T) {
		fixedNow := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
		rule := IAMOldServiceAccountKeyRule{
			Client: client,
			Now:    func() time.Time { return fixedNow },
		}
		findings, err := rule.Evaluate(context.Background())
		if err != nil {
			t.Fatalf("Evaluate() error = %v", err)
		}
		if len(findings) != 1 || !strings.Contains(findings[0].Resource, "old-key-1") {
			t.Fatalf("expected 1 finding for old-key-1, got %+v", findings)
		}
	})
}
