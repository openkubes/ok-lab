# Adapted from OpenKubes OK-RKE2. See THIRD_PARTY_NOTICES.md for provenance.
terraform {
  required_version = "~> 1.13.0"

  # bin/lab binds an explicit state path or stages a reviewed HTTP declaration.
  backend "local" {}

  required_providers {
    scaleway = {
      source  = "scaleway/scaleway"
      version = "2.92.1"
    }
  }
}
