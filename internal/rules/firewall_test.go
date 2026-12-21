package rules

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Moudjib16/gcp-posture-scanner/internal/gcp"
)

func TestFirewallRules(t *testing.T) {
	fwJSON := mustReadFixture(t, "compute_firewalls.json")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/projects/demo-project/global/firewalls") {
			_, _ = w.Write(fwJSON)
			return
		}
		t.Logf("unexpected path: %s", r.URL.Path)
		http.NotFound(w, r)
	}))
	defer srv.Close()

	client, err := gcp.NewTestClient(context.Background(), "demo-project", srv.URL, srv.Client())
	if err != nil {
		t.Fatalf("NewTestClient: %v", err)
	}

	t.Run("FW-001 flags only enabled public ingress SSH", func(t *testing.T) {
		findings, err := NewFirewallSSHRule(client).Evaluate(context.Background())
		if err != nil {
			t.Fatalf("Evaluate() error = %v", err)
		}
		if len(findings) != 1 || !strings.Contains(findings[0].Resource, "allow-ssh-public") {
			t.Fatalf("expected 1 finding for allow-ssh-public, got %+v", findings)
		}
	})

	t.Run("FW-002 flags IPv6 ::/0 RDP", func(t *testing.T) {
		findings, err := NewFirewallRDPRule(client).Evaluate(context.Background())
		if err != nil {
			t.Fatalf("Evaluate() error = %v", err)
		}
		if len(findings) != 1 || !strings.Contains(findings[0].Detail, "::/0 -> tcp:3389") {
			t.Fatalf("expected 1 finding for allow-rdp-ipv6, got %+v", findings)
		}
	})

	t.Run("FW-003 matches single port and port range", func(t *testing.T) {
		findings, err := NewFirewallDBRule(client).Evaluate(context.Background())
		if err != nil {
			t.Fatalf("Evaluate() error = %v", err)
		}
		if len(findings) != 2 {
			t.Fatalf("expected 2 findings (3306 and 5432), got %d: %+v", len(findings), findings)
		}
	})
}
