# Adapted from OpenKubes OK-RKE2. See THIRD_PARTY_NOTICES.md for provenance.
terraform {
  required_version = "~> 1.13.0"

  # GitLab-managed state, bound by bin/lab only: address and lock settings via -backend-config at init, the token
  # only via TF_HTTP_PASSWORD; exactly one state identity: ok-lab-mgmt. Never put an address or token here.
  backend "http" {}

  required_providers {
    scaleway = {
      source  = "scaleway/scaleway"
      version = "2.92.1"
    }
  }
}
