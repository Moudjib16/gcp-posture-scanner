output "bucket_name" {
  description = "Name of the demo Cloud Storage bucket"
  value       = google_storage_bucket.demo.name
}

output "project_id" {
  description = "Target GCP project ID"
  value       = var.project_id
}

output "remediated" {
  description = "Whether the lab is currently in remediated mode"
  value       = var.remediated
}

output "service_account_email" {
  description = "Email of the demo workload service account"
  value       = google_service_account.demo_app.email
}
