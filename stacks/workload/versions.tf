# Adapted from OpenKubes OK-RKE2. See THIRD_PARTY_NOTICES.md for provenance.
terraform {
  required_version = "~> 1.13.0"

  # Local state per lab, bound by bin/lab only (init -backend-config=path=$OK_LAB_HOME/workload-<lab>/state/
  # terraform.tfstate); never a path here. bin/lab reads the backend type from this line: switching it back to
  # 'backend "http" {}' restores the GitLab-managed mode (state ok-lab-workload-<lab> in the workload project).
  backend "local" {}

  required_providers {
    scaleway = {
      source  = "scaleway/scaleway"
      version = "2.92.1"
    }
  }
}
