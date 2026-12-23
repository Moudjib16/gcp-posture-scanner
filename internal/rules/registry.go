package rules

import (
	"github.com/Moudjib16/gcp-posture-scanner/internal/gcp"
	"github.com/Moudjib16/gcp-posture-scanner/internal/scanner"
)

// All returns the full set of 10 baseline posture rules wired to client.
func All(client *gcp.Client) []scanner.Rule {
	return []scanner.Rule{
		GCSPublicBucketRule{Client: client},
		GCSUniformAccessRule{Client: client},
		NewFirewallSSHRule(client),
		NewFirewallRDPRule(client),
		NewFirewallDBRule(client),
		IAMPrimitiveUserRule{Client: client},
		IAMOldServiceAccountKeyRule{Client: client},
		IAMPrimitiveServiceAccountRule{Client: client},
		AuditLogsRule{Client: client},
		DefaultNetworkRule{Client: client},
	}
}
