package rules

import (
	"context"
	"fmt"

	"google.golang.org/api/cloudresourcemanager/v1"

	"github.com/Moudjib16/gcp-posture-scanner/internal/gcp"
	"github.com/Moudjib16/gcp-posture-scanner/internal/scanner"
)

// AuditLogsRule (LOG-001) checks that the project IAM policy explicitly configures
// Data Access audit logs via auditConfigs.
// Note: Admin Activity audit logs are always enabled by GCP; Data Access logs are opt-in.
type AuditLogsRule struct {
	Client *gcp.Client
}

func (r AuditLogsRule) ID() string { return "LOG-001" }
func (r AuditLogsRule) Title() string {
	return "Cloud Audit Logs Data Access config is not configured"
}

func (r AuditLogsRule) Evaluate(ctx context.Context) ([]scanner.Finding, error) {
	pol, err := r.Client.CRM.Projects.GetIamPolicy(r.Client.ProjectID, &cloudresourcemanager.GetIamPolicyRequest{}).Context(ctx).Do()
	if err != nil {
		return nil, fmt.Errorf("get project IAM policy: %w", err)
	}

	for _, cfg := range pol.AuditConfigs {
		if len(cfg.AuditLogConfigs) > 0 {
			return nil, nil
		}
	}

	return []scanner.Finding{
		{
			RuleID:      r.ID(),
			Title:       r.Title(),
			Severity:    scanner.SeverityMedium,
			Resource:    fmt.Sprintf("//cloudresourcemanager.googleapis.com/projects/%s", r.Client.ProjectID),
			Detail:      "project IAM policy has no auditConfigs entries",
			Remediation: "Configure Data Access audit logs for sensitive services (for example, allServices or storage.googleapis.com).",
			Docs:        "https://cloud.google.com/logging/docs/audit/configure-data-access",
		},
	}, nil
}
