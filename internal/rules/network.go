package rules

import (
	"context"
	"fmt"

	"github.com/Moudjib16/gcp-posture-scanner/internal/gcp"
	"github.com/Moudjib16/gcp-posture-scanner/internal/scanner"
)

// DefaultNetworkRule (NET-001) flags projects where the default VPC network
// still exists with active subnetworks.
type DefaultNetworkRule struct {
	Client *gcp.Client
}

func (r DefaultNetworkRule) ID() string    { return "NET-001" }
func (r DefaultNetworkRule) Title() string { return "Default VPC network still exists with subnets" }

func (r DefaultNetworkRule) Evaluate(ctx context.Context) ([]scanner.Finding, error) {
	var findings []scanner.Finding

	req := r.Client.Compute.Networks.List(r.Client.ProjectID).Context(ctx)
	for {
		resp, err := req.Do()
		if err != nil {
			return nil, fmt.Errorf("list compute networks: %w", err)
		}

		for _, net := range resp.Items {
			if net.Name == "default" && len(net.Subnetworks) > 0 {
				findings = append(findings, scanner.Finding{
					RuleID:      r.ID(),
					Title:       r.Title(),
					Severity:    scanner.SeverityMedium,
					Resource:    fmt.Sprintf("//compute.googleapis.com/projects/%s/global/networks/default", r.Client.ProjectID),
					Detail:      fmt.Sprintf("default VPC network exists with %d active subnet(s)", len(net.Subnetworks)),
					Remediation: "Replace the default VPC with a custom-mode VPC and explicit least-privilege firewall rules.",
					Docs:        "https://cloud.google.com/vpc/docs/vpc#default-network",
				})
			}
		}

		if resp.NextPageToken == "" {
			break
		}
		req.PageToken(resp.NextPageToken)
	}

	return findings, nil
}
