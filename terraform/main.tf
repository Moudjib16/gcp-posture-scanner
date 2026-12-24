# $0 GCP misconfiguration lab (no VMs, no load balancers, no paid compute).
# Run with remediated=false first, scan, then re-apply with remediated=true and scan again.

resource "google_storage_bucket" "demo" {
  name                        = "${var.project_id}-posture-demo"
  location                    = var.region
  force_destroy               = true
  uniform_bucket_level_access = var.remediated
}

resource "google_storage_bucket_iam_member" "public_read" {
  count = var.remediated ? 0 : 1

  bucket = google_storage_bucket.demo.name
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}

resource "google_compute_firewall" "allow_ssh" {
  count = var.remediated ? 0 : 1

  name          = "posture-demo-allow-ssh"
  network       = "default"
  direction     = "INGRESS"
  source_ranges = ["0.0.0.0/0"]

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

resource "google_compute_firewall" "allow_rdp" {
  count = var.remediated ? 0 : 1

  name          = "posture-demo-allow-rdp"
  network       = "default"
  direction     = "INGRESS"
  source_ranges = ["0.0.0.0/0"]

  allow {
    protocol = "tcp"
    ports    = ["3389"]
  }
}

resource "google_compute_firewall" "allow_mysql" {
  count = var.remediated ? 0 : 1

  name          = "posture-demo-allow-mysql"
  network       = "default"
  direction     = "INGRESS"
  source_ranges = ["0.0.0.0/0"]

  allow {
    protocol = "tcp"
    ports    = ["3306"]
  }
}

resource "google_service_account" "demo_app" {
  account_id   = "posture-demo-app"
  display_name = "Posture Scanner Demo Workload"
}

# Uses additive google_project_iam_member (never authoritative google_project_iam_policy).
resource "google_project_iam_member" "sa_role" {
  project = var.project_id
  role    = var.remediated ? "roles/storage.objectViewer" : "roles/editor"
  member  = "serviceAccount:${google_service_account.demo_app.email}"
}

resource "google_project_iam_member" "test_user_editor" {
  count = (!var.remediated && var.test_user_email != "") ? 1 : 0

  project = var.project_id
  role    = "roles/editor"
  member  = "user:${var.test_user_email}"
}

resource "google_project_iam_audit_config" "data_access" {
  count = var.remediated ? 1 : 0

  project = var.project_id
  service = "storage.googleapis.com"

  audit_log_config {
    log_type = "DATA_READ"
  }
}
