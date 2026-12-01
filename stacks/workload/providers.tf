# Adapted from OpenKubes OK-RKE2. See THIRD_PARTY_NOTICES.md for provenance.
# Credentials: SCW_ACCESS_KEY from the environment, SCW_SECRET_KEY injected by bin/lab into the tofu process only.
provider "scaleway" {
  project_id = var.project_id
  zone       = var.zone
  region     = var.management.region
}
