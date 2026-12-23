package rules

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Moudjib16/gcp-posture-scanner/internal/gcp"
)

func TestAuditLogsRule(t *testing.T) {
	t.Run("LOG-001 flags missing auditConfigs", func(t *testing.T) {
		policyJSON := mustReadFixture(t, "project_iam_policy.json")
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(policyJSON)
		}))
		defer srv.Close()

		client, err := gcp.NewTestClient(context.Background(), "demo-project", srv.URL, srv.Client())
		if err != nil {
			t.Fatalf("NewTestClient: %v", err)
		}

		findings, err := (AuditLogsRule{Client: client}).Evaluate(context.Background())
		if err != nil {
			t.Fatalf("Evaluate() error = %v", err)
		}
		if len(findings) != 1 || findings[0].RuleID != "LOG-001" {
			t.Fatalf("expected 1 LOG-001 finding, got %+v", findings)
		}
	})

	t.Run("LOG-001 clean when auditConfigs present", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"auditConfigs":[{"service":"allServices","auditLogConfigs":[{"logType":"DATA_READ"}]}]}`))
		}))
		defer srv.Close()

		client, err := gcp.NewTestClient(context.Background(), "demo-project", srv.URL, srv.Client())
		if err != nil {
			t.Fatalf("NewTestClient: %v", err)
		}

		findings, err := (AuditLogsRule{Client: client}).Evaluate(context.Background())
		if err != nil {
			t.Fatalf("Evaluate() error = %v", err)
		}
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings, got %+v", findings)
		}
	})
}

func TestDefaultNetworkRule(t *testing.T) {
	netJSON := mustReadFixture(t, "compute_networks.json")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/projects/demo-project/global/networks") {
			_, _ = w.Write(netJSON)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	client, err := gcp.NewTestClient(context.Background(), "demo-project", srv.URL, srv.Client())
	if err != nil {
		t.Fatalf("NewTestClient: %v", err)
	}

	findings, err := (DefaultNetworkRule{Client: client}).Evaluate(context.Background())
	if err != nil {
		t.Fatalf("Evaluate() error = %v", err)
	}
	if len(findings) != 1 || findings[0].RuleID != "NET-001" {
		t.Fatalf("expected 1 NET-001 finding, got %+v", findings)
	}
	if !strings.Contains(findings[0].Detail, "2 active subnet(s)") {
		t.Fatalf("unexpected detail: %s", findings[0].Detail)
	}

	if got := len(All(client)); got != 10 {
		t.Fatalf("All() returned %d rules, want 10", got)
	}
}
