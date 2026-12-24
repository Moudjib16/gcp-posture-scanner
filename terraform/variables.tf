variable "project_id" {
  description = "Dedicated GCP project ID used for the posture scanner lab"
  type        = string
}

variable "region" {
  description = "GCP region for the free-tier Cloud Storage bucket"
  type        = string
  default     = "US"
}

variable "remediated" {
  description = "When false, provisions deliberate misconfigurations; when true, applies remediated settings"
  type        = bool
  default     = false
}

variable "test_user_email" {
  description = "Optional user email granted roles/editor when remediated=false to test IAM-001"
  type        = string
  default     = ""
}
