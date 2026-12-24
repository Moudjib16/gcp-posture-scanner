# Terraform Misconfiguration Lab

This lab creates free-tier, metadata-only GCP resources (no VMs, no load balancers) so you can verify `posture` before and after remediation at `$0` cost.

## Prerequisites

1. A dedicated GCP project (e.g. `posture-demo`) with a billing account linked and a `$1` budget alert set.
2. Required APIs enabled:
   ```bash
   gcloud services enable \
     cloudresourcemanager.googleapis.com \
     storage.googleapis.com \
     compute.googleapis.com \
     iam.googleapis.com \
     --project=YOUR_PROJECT_ID
   ```
3. Authenticated locally (`gcloud auth application-default login`) or running in Google Cloud Shell.

## Before / After Workflow

```bash
cd terraform
terraform init

# 1. Provision deliberate misconfigurations
terraform apply -var="project_id=YOUR_PROJECT_ID"

# 2. Scan before remediation (expect critical/high/medium findings)
go run ../cmd/posture -project YOUR_PROJECT_ID -format both -out ../scan-before -verbose

# 3. Apply remediated configuration
terraform apply -var="project_id=YOUR_PROJECT_ID" -var="remediated=true"

# 4. Scan after remediation (only NET-001 remains if the default VPC is still present)
go run ../cmd/posture -project YOUR_PROJECT_ID -format both -out ../scan-after -verbose

# 5. Clean up immediately
terraform destroy -var="project_id=YOUR_PROJECT_ID"
```

Note: `IAM-002` (service account keys older than 90 days) cannot be created on demand and is verified via offline fixture tests in `internal/rules/iam_test.go`.
