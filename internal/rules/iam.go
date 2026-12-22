package rules

import (
	"context"
	"fmt"
	"strings"
	"time"

	"google.golang.org/api/cloudresourcemanager/v1"

	"github.com/Moudjib16/gcp-posture-scanner/internal/gcp"
	"github.com/Moudjib16/gcp-posture-scanner/internal/scanner"
)

const maxSAKeyAge = 90 * 24 * time.Hour

// IAMPrimitiveUserRule (IAM-001) flags users or groups holding roles/owner or roles/editor.
type IAMPrimitiveUserRule struct {
	Client *gcp.Client
}

func (r IAMPrimitiveUserRule) ID() string { return "IAM-001" }
func (r IAMPrimitiveUserRule) Title() string {
	return "User or group holds primitive owner/editor role"
}

func (r IAMPrimitiveUserRule) Evaluate(ctx context.Context) ([]scanner.Finding, error) {
	return evalPrimitiveRoles(ctx, r.Client, r.ID(), r.Title(),
		func(member string) bool {
			return strings.HasPrefix(member, "user:") || strings.HasPrefix(member, "group:")
		},
		"Replace roles/owner and roles/editor with least-privilege predefined or custom roles.",
		"https://cloud.google.com/iam/docs/understanding-roles",
	)
}

// IAMPrimitiveServiceAccountRule (IAM-003) flags service accounts holding roles/owner or roles/editor.
type IAMPrimitiveServiceAccountRule struct {
	Client *gcp.Client
}

func (r IAMPrimitiveServiceAccountRule) ID() string { return "IAM-003" }
func (r IAMPrimitiveServiceAccountRule) Title() string {
	return "Service account holds primitive owner/editor role"
}

func (r IAMPrimitiveServiceAccountRule) Evaluate(ctx context.Context) ([]scanner.Finding, error) {
	return evalPrimitiveRoles(ctx, r.Client, r.ID(), r.Title(),
		func(member string) bool {
			return strings.HasPrefix(member, "serviceAccount:")
		},
		"Grant the service account only the specific predefined roles its workload requires.",
		"https://cloud.google.com/iam/docs/best-practices-service-accounts",
	)
}

func evalPrimitiveRoles(
	ctx context.Context,
	client *gcp.Client,
	ruleID, title string,
	matchMember func(string) bool,
	remediation, docs string,
) ([]scanner.Finding, error) {
	pol, err := client.CRM.Projects.GetIamPolicy(client.ProjectID, &cloudresourcemanager.GetIamPolicyRequest{}).Context(ctx).Do()
	if err != nil {
		return nil, fmt.Errorf("get project IAM policy: %w", err)
	}

	resource := fmt.Sprintf("//cloudresourcemanager.googleapis.com/projects/%s", client.ProjectID)
	var findings []scanner.Finding

	for _, b := range pol.Bindings {
		if b.Role != "roles/owner" && b.Role != "roles/editor" {
			continue
		}
		for _, m := range b.Members {
			if matchMember(m) {
				findings = append(findings, scanner.Finding{
					RuleID:      ruleID,
					Title:       title,
					Severity:    scanner.SeverityHigh,
					Resource:    resource,
					Detail:      fmt.Sprintf("%s holds %s", m, b.Role),
					Remediation: remediation,
					Docs:        docs,
				})
			}
		}
	}

	return findings, nil
}

// IAMOldServiceAccountKeyRule (IAM-002) flags user-managed service account keys older than 90 days.
type IAMOldServiceAccountKeyRule struct {
	Client *gcp.Client
	Now    func() time.Time
}

func (r IAMOldServiceAccountKeyRule) ID() string { return "IAM-002" }
func (r IAMOldServiceAccountKeyRule) Title() string {
	return "User-managed service account key is older than 90 days"
}

func (r IAMOldServiceAccountKeyRule) Evaluate(ctx context.Context) ([]scanner.Finding, error) {
	nowFn := r.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	now := nowFn().UTC()

	projectResource := "projects/" + r.Client.ProjectID
	var findings []scanner.Finding

	req := r.Client.IAM.Projects.ServiceAccounts.List(projectResource).Context(ctx)
	for {
		resp, err := req.Do()
		if err != nil {
			return nil, fmt.Errorf("list service accounts: %w", err)
		}

		for _, sa := range resp.Accounts {
			keysResp, err := r.Client.IAM.Projects.ServiceAccounts.Keys.List(sa.Name).
				KeyTypes("USER_MANAGED").
				Context(ctx).
				Do()
			if err != nil {
				return nil, fmt.Errorf("list keys for %s: %w", sa.Email, err)
			}

			for _, k := range keysResp.Keys {
				if k.KeyType != "" && k.KeyType != "USER_MANAGED" {
					continue
				}
				created, err := time.Parse(time.RFC3339, k.ValidAfterTime)
				if err != nil {
					continue
				}
				age := now.Sub(created)
				if age > maxSAKeyAge {
					days := int(age.Hours() / 24)
					findings = append(findings, scanner.Finding{
						RuleID:      r.ID(),
						Title:       r.Title(),
						Severity:    scanner.SeverityHigh,
						Resource:    fmt.Sprintf("//iam.googleapis.com/%s", k.Name),
						Detail:      fmt.Sprintf("user-managed key for %s is %d days old (created %s)", sa.Email, days, created.Format("2006-01-02")),
						Remediation: "Rotate or delete the static key and prefer Workload Identity Federation where possible.",
						Docs:        "https://cloud.google.com/iam/docs/best-practices-for-managing-service-account-keys",
					})
				}
			}
		}

		if resp.NextPageToken == "" {
			break
		}
		req.PageToken(resp.NextPageToken)
	}

	return findings, nil
}
