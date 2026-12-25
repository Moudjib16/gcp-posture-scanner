# gcp-posture-scanner

[![CI](https://github.com/Moudjib16/gcp-posture-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/Moudjib16/gcp-posture-scanner/actions/workflows/ci.yml)

A read-only Google Cloud Platform security posture scanner written in Go, paired with a `$0` Terraform misconfiguration lab.

It audits a single GCP project against 10 baseline rules across Cloud Storage, VPC firewalls, IAM, Cloud Audit Logs, and the default network, then writes deterministic JSON and offline single-file HTML reports with CI-friendly exit codes (`0` clean, `1` findings at/above threshold, `2` usage/runtime error).

```text
$ posture -demo -format both -out demo-report

gcp-posture-scanner 0.1.0
project: demo-project
scanned in 2ms

  CRITICAL  4
  HIGH      2
  MEDIUM    3
  LOW       0
  --------  -
  total     9

report written to demo-report.json
report written to demo-report.html
```

## Quick Start (No GCP Account Required)

Run the bundled offline demo dataset in a few seconds:

```bash
go run ./cmd/posture -demo -format both -out demo-report
```

A pre-generated sample report is available at [`docs/demo-report.html`](docs/demo-report.html).

## Architecture

```text
cmd/posture (flags, Ctrl-C context, exit codes 0/1/2)
  └── internal/scanner (bounded errgroup worker pool, per-rule error isolation, deterministic sort)
        ├── internal/rules (10 checks across GCS, VPC, IAM, Logging, Network)
        │     └── internal/gcp (read-only REST clients via google.golang.org/api + ADC)
        └── internal/report (pretty JSON schema v1 + self-contained HTML via html/template)
```

Key design choices:

- **Read-only by construction:** the GCP client requests `cloud-platform.read-only` scope and only invokes `list`, `get`, and `getIamPolicy`.
- **Per-rule error isolation:** a `403` permission error or disabled API on one service is recorded under `rule_errors` rather than aborting the scan or faking a clean result.
- **Deterministic output:** findings are sorted by severity (descending), rule ID, resource path, and detail so before/after diffs are clean.
- **Offline tests:** every rule is tested against local `httptest.Server` fixtures under `testdata/` with no cloud credentials required.

## Baseline Rules

| ID | Service | Severity | What It Checks |
|---|---|---|---|
| `GCS-001` | Cloud Storage | Critical | Bucket IAM grants `allUsers` or `allAuthenticatedUsers` |
| `GCS-002` | Cloud Storage | Medium | Uniform bucket-level access is disabled (legacy ACLs active) |
| `FW-001` | VPC Firewall | Critical | Enabled ingress rule exposes `tcp/22` (SSH) to `0.0.0.0/0` or `::/0` |
| `FW-002` | VPC Firewall | Critical | Enabled ingress rule exposes `tcp/3389` (RDP) to `0.0.0.0/0` or `::/0` |
| `FW-003` | VPC Firewall | Critical | Enabled ingress rule exposes database ports (`3306, 5432, 1433, 27017, 6379`) publicly |
| `IAM-001` | IAM | High | User or group holds `roles/owner` or `roles/editor` |
| `IAM-002` | IAM | High | User-managed service account key is older than 90 days |
| `IAM-003` | IAM | High | Service account holds `roles/owner` or `roles/editor` |
| `LOG-001` | Cloud Logging | Medium | Project IAM policy has no Data Access `auditConfigs` entries |
| `NET-001` | VPC Network | Medium | `default` VPC network still exists with active subnets |

## Scanning a Real GCP Project

1. Authenticate with Application Default Credentials (never create a static service account key just to scan locally):
   ```bash
   gcloud auth application-default login
   ```
2. Ensure your identity has read-only access (`roles/viewer` + `roles/iam.securityReviewer` on the target project).
3. Run the scanner:
   ```bash
   go build -o posture ./cmd/posture
   ./posture -project YOUR_PROJECT_ID -format both -out scan-report -min-severity high -verbose
   ```

### Flags

| Flag | Default | Description |
|---|---|---|
| `-project` | *(none)* | GCP project ID to scan (required unless `-demo` is set) |
| `-demo` | `false` | Run against bundled sample dataset without GCP credentials |
| `-format` | `json` | Output format: `json`, `html`, or `both` |
| `-out` | `report` | Output file prefix (`.json` / `.html` appended automatically) |
| `-min-severity` | `low` | Minimum severity that triggers exit code `1` (`low`, `medium`, `high`, `critical`) |
| `-verbose` | `false` | Print per-rule progress and timing to stderr |
| `-version` | `false` | Print version and exit |

## Terraform Verification Lab

The [`terraform/`](terraform/) directory contains a `$0` (metadata-only, zero-VM) GCP lab controlled by a single `remediated` boolean variable (`false` = deliberately misconfigured, `true` = remediated). See [`terraform/README.md`](terraform/README.md) for the full `apply` -> `scan` -> `remediate` -> `scan` -> `destroy` workflow.

## Testing

```bash
go vet ./...
go test -cover ./...
```

On 64-bit Linux/macOS/Windows (and in GitHub Actions CI):

```bash
go test -race -cover ./...
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
```

## Limitations & Scope

This is a focused baseline scanner, not a replacement for Prowler, ScoutSuite, or Security Command Center:

- Scans one project at a time (no organization/folder traversal).
- No automatic remediation (`--fix`).
- Only supports Application Default Credentials (no static key file flag or OIDC federation).
- `IAM-002` (keys older than 90 days) cannot be created on demand in a fresh Terraform lab and is verified through offline unit fixtures with an injected clock.
- Output is a point-in-time posture snapshot, not a formal compliance certification.

## License

MIT — see [`LICENSE`](LICENSE).
