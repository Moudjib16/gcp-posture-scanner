package rules

import (
	"context"
	"fmt"

	"github.com/Moudjib16/gcp-posture-scanner/internal/gcp"
	"github.com/Moudjib16/gcp-posture-scanner/internal/scanner"
)

// GCSPublicBucketRule (GCS-001) flags Cloud Storage buckets that grant access to
// allUsers or allAuthenticatedUsers in their IAM policy.
type GCSPublicBucketRule struct {
	Client *gcp.Client
}

func (r GCSPublicBucketRule) ID() string    { return "GCS-001" }
func (r GCSPublicBucketRule) Title() string { return "Cloud Storage bucket is publicly accessible" }

func (r GCSPublicBucketRule) Evaluate(ctx context.Context) ([]scanner.Finding, error) {
	var findings []scanner.Finding

	req := r.Client.Storage.Buckets.List(r.Client.ProjectID).Context(ctx)
	for {
		resp, err := req.Do()
		if err != nil {
			return nil, fmt.Errorf("list storage buckets: %w", err)
		}

		for _, b := range resp.Items {
			pol, err := r.Client.Storage.Buckets.GetIamPolicy(b.Name).Context(ctx).Do()
			if err != nil {
				return nil, fmt.Errorf("get IAM policy for bucket %q: %w", b.Name, err)
			}

			for _, binding := range pol.Bindings {
				for _, member := range binding.Members {
					if member == "allUsers" || member == "allAuthenticatedUsers" {
						findings = append(findings, scanner.Finding{
							RuleID:      r.ID(),
							Title:       r.Title(),
							Severity:    scanner.SeverityCritical,
							Resource:    fmt.Sprintf("//storage.googleapis.com/%s", b.Name),
							Detail:      fmt.Sprintf("%s holds %s on the bucket", member, binding.Role),
							Remediation: "Remove allUsers and allAuthenticatedUsers bindings unless the bucket intentionally hosts public static assets.",
							Docs:        "https://cloud.google.com/storage/docs/access-control/iam",
						})
					}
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

// GCSUniformAccessRule (GCS-002) flags Cloud Storage buckets where uniform
// bucket-level access is disabled, leaving legacy object ACLs active.
type GCSUniformAccessRule struct {
	Client *gcp.Client
}

func (r GCSUniformAccessRule) ID() string    { return "GCS-002" }
func (r GCSUniformAccessRule) Title() string { return "Uniform bucket-level access is disabled" }

func (r GCSUniformAccessRule) Evaluate(ctx context.Context) ([]scanner.Finding, error) {
	var findings []scanner.Finding

	req := r.Client.Storage.Buckets.List(r.Client.ProjectID).Context(ctx)
	for {
		resp, err := req.Do()
		if err != nil {
			return nil, fmt.Errorf("list storage buckets: %w", err)
		}

		for _, b := range resp.Items {
			enabled := b.IamConfiguration != nil &&
				b.IamConfiguration.UniformBucketLevelAccess != nil &&
				b.IamConfiguration.UniformBucketLevelAccess.Enabled

			if !enabled {
				findings = append(findings, scanner.Finding{
					RuleID:      r.ID(),
					Title:       r.Title(),
					Severity:    scanner.SeverityMedium,
					Resource:    fmt.Sprintf("//storage.googleapis.com/%s", b.Name),
					Detail:      "iamConfiguration.uniformBucketLevelAccess.enabled is false",
					Remediation: "Enable uniform bucket-level access so legacy ACLs cannot grant hidden permissions.",
					Docs:        "https://cloud.google.com/storage/docs/uniform-bucket-level-access",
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
