package rules

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"google.golang.org/api/compute/v1"

	"github.com/Moudjib16/gcp-posture-scanner/internal/gcp"
	"github.com/Moudjib16/gcp-posture-scanner/internal/scanner"
)

// FirewallPortRule checks enabled ingress VPC firewall rules that expose one or
// more target TCP ports to 0.0.0.0/0 or ::/0.
type FirewallPortRule struct {
	Client      *gcp.Client
	RuleID      string
	RuleTitle   string
	TargetPorts []int
	Remediation string
}

func (r FirewallPortRule) ID() string    { return r.RuleID }
func (r FirewallPortRule) Title() string { return r.RuleTitle }

// NewFirewallSSHRule returns FW-001 (public SSH tcp/22).
func NewFirewallSSHRule(c *gcp.Client) FirewallPortRule {
	return FirewallPortRule{
		Client:      c,
		RuleID:      "FW-001",
		RuleTitle:   "SSH port 22 open to the internet",
		TargetPorts: []int{22},
		Remediation: "Restrict sourceRanges to trusted office/VPN CIDRs or use Identity-Aware Proxy (IAP) TCP forwarding.",
	}
}

// NewFirewallRDPRule returns FW-002 (public RDP tcp/3389).
func NewFirewallRDPRule(c *gcp.Client) FirewallPortRule {
	return FirewallPortRule{
		Client:      c,
		RuleID:      "FW-002",
		RuleTitle:   "RDP port 3389 open to the internet",
		TargetPorts: []int{3389},
		Remediation: "Remove 0.0.0.0/0 access to port 3389 and tunnel RDP over IAP or a private VPN.",
	}
}

// NewFirewallDBRule returns FW-003 (public database ports).
func NewFirewallDBRule(c *gcp.Client) FirewallPortRule {
	return FirewallPortRule{
		Client:      c,
		RuleID:      "FW-003",
		RuleTitle:   "Database port open to the internet",
		TargetPorts: []int{3306, 5432, 1433, 27017, 6379},
		Remediation: "Restrict database ingress to internal VPC subnets or application service accounts only.",
	}
}

func (r FirewallPortRule) Evaluate(ctx context.Context) ([]scanner.Finding, error) {
	var findings []scanner.Finding

	req := r.Client.Compute.Firewalls.List(r.Client.ProjectID).Context(ctx)
	for {
		resp, err := req.Do()
		if err != nil {
			return nil, fmt.Errorf("list compute firewalls: %w", err)
		}

		for _, fw := range resp.Items {
			if fw.Disabled || !strings.EqualFold(fw.Direction, "INGRESS") {
				continue
			}
			publicCIDR := firstPublicCIDR(fw.SourceRanges)
			if publicCIDR == "" {
				continue
			}

			for _, port := range matchedPorts(fw.Allowed, r.TargetPorts) {
				findings = append(findings, scanner.Finding{
					RuleID:      r.RuleID,
					Title:       r.RuleTitle,
					Severity:    scanner.SeverityCritical,
					Resource:    fmt.Sprintf("//compute.googleapis.com/projects/%s/global/firewalls/%s", r.Client.ProjectID, fw.Name),
					Detail:      fmt.Sprintf("%s -> tcp:%d on enabled ingress firewall rule %q", publicCIDR, port, fw.Name),
					Remediation: r.Remediation,
					Docs:        "https://cloud.google.com/vpc/docs/firewalls",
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

func firstPublicCIDR(ranges []string) string {
	for _, r := range ranges {
		trimmed := strings.TrimSpace(r)
		if trimmed == "0.0.0.0/0" || trimmed == "::/0" {
			return trimmed
		}
	}
	return ""
}

func matchedPorts(allowed []*compute.FirewallAllowed, targets []int) []int {
	var hits []int
	seen := make(map[int]bool, len(targets))

	for _, a := range allowed {
		proto := strings.ToLower(strings.TrimSpace(a.IPProtocol))
		if proto != "tcp" && proto != "all" {
			continue
		}
		for _, target := range targets {
			if seen[target] {
				continue
			}
			if portAllowed(a.Ports, target) {
				seen[target] = true
				hits = append(hits, target)
			}
		}
	}
	return hits
}

func portAllowed(specs []string, target int) bool {
	// An empty ports list in GCP means all ports for that protocol.
	if len(specs) == 0 {
		return true
	}
	for _, spec := range specs {
		spec = strings.TrimSpace(spec)
		if startStr, endStr, ok := strings.Cut(spec, "-"); ok {
			start, err1 := strconv.Atoi(strings.TrimSpace(startStr))
			end, err2 := strconv.Atoi(strings.TrimSpace(endStr))
			if err1 == nil && err2 == nil && target >= start && target <= end {
				return true
			}
			continue
		}
		if p, err := strconv.Atoi(spec); err == nil && p == target {
			return true
		}
	}
	return false
}
