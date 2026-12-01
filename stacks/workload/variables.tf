# Adapted from OpenKubes OK-RKE2. See THIRD_PARTY_NOTICES.md for provenance.
# Stack B: workload (disposable). One state per lab instance (ok-lab-workload-<lab_name>). Inputs live in the
# private $OK_LAB_HOME/workload-<lab_name>/workload.tfvars; 'management' is generated from Stack A's output by
# 'bin/lab workload <lab_name> sync'. Profiles and every size/count are inputs: no code change to switch.

variable "project_id" {
  type        = string
  description = "Required. Scaleway project (UUID); must equal Stack A's project."
  validation {
    condition     = can(regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", var.project_id)) && var.project_id != "00000000-0000-0000-0000-000000000000"
    error_message = "project_id must be a real Scaleway project UUID."
  }
}

variable "zone" {
  type        = string
  description = "Required. Zone of the workload nodes; must be in the Private Network's region."
  validation {
    condition     = can(regex("^[a-z]{2}-[a-z]{3}-[0-9]+$", var.zone))
    error_message = "zone must be a Scaleway zone such as fr-par-2."
  }
}

variable "lab_name" {
  type        = string
  description = "Required. Lab instance name: prefix of every resource name and part of the state identity."
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,19}$", var.lab_name)) && !contains(["mgmt", "ok-lab", "gw"], var.lab_name) && !endswith(var.lab_name, "-")
    error_message = "lab_name must be 2-20 characters [a-z0-9-], start with a letter, and must not be mgmt, ok-lab or gw."
  }
}

variable "profile" {
  type        = string
  description = "Required. ha-vm or cli-baremetal. Changing the profile of an existing lab is refused by bin/lab: destroy first."
  validation {
    condition     = contains(["ha-vm", "cli-baremetal"], var.profile)
    error_message = "profile must be ha-vm or cli-baremetal."
  }
}

variable "management" {
  description = "Stack A's output management_contract (generated; do not edit by hand)."
  type = object({
    project_id            = string
    region                = string
    zone                  = string
    vpc_id                = string
    private_network_id    = string
    pn_cidr               = string
    gateway_private_ip    = string
    gateway_public_ip     = string
    wireguard_cidr        = string
    wireguard_gateway_ip  = string
    wireguard_port        = number
    workload_cp_ips       = list(string)
    workload_api_endpoint = string
    kind_api_endpoint     = string
    ssh_admin_cidrs       = list(string)
    protected_ids         = list(string)
  })
}

# ---- profile overrides (null = profile default) ------------------------------------------------------------------

variable "control_plane_count" {
  type        = number
  default     = null
  description = "Control-plane VMs (stacked etcd): 1, 3 or 5, at most the number of addresses Stack A reserves."
  validation {
    condition     = var.control_plane_count == null || try(contains([1, 3, 5], var.control_plane_count), false)
    error_message = "control_plane_count must be 1, 3 or 5 (etcd quorum)."
  }
}

variable "control_plane_type" {
  type    = string
  default = null
}

variable "worker_count" {
  type        = number
  default     = null
  description = "Worker VMs."
  validation {
    condition     = var.worker_count == null || try(var.worker_count >= 0 && var.worker_count <= 10 && floor(var.worker_count) == var.worker_count, false)
    error_message = "worker_count must be an integer 0-10."
  }
}

variable "worker_type" {
  type    = string
  default = null
}

variable "baremetal_worker_count" {
  type        = number
  default     = null
  description = "CPU Elastic Metal workers (hourly offer only)."
  validation {
    condition     = var.baremetal_worker_count == null || try(var.baremetal_worker_count >= 0 && var.baremetal_worker_count <= 4 && floor(var.baremetal_worker_count) == var.baremetal_worker_count, false)
    error_message = "baremetal_worker_count must be an integer 0-4."
  }
}

variable "baremetal_offer" {
  type        = string
  default     = null
  description = "Elastic Metal offer name, e.g. EM-A116X-SSD. Only its hourly variant is ever used."
}

# ---- node settings -------------------------------------------------------------------------------------------------

variable "vm_image" {
  type    = string
  default = "ubuntu_noble"
}

variable "vm_root_volume_type" {
  type        = string
  default     = "l_ssd"
  description = "l_ssd (local, included in DEV1 price) or sbs_volume (billed separately)."
  validation {
    condition     = contains(["l_ssd", "sbs_volume"], var.vm_root_volume_type)
    error_message = "vm_root_volume_type must be l_ssd or sbs_volume."
  }
}

variable "root_volume_gb" {
  type        = map(number)
  default     = { "control-plane" = 40, worker = 20 }
  description = "Root volume size per VM role (DEV1-M allows up to 40 GB local SSD, DEV1-S up to 20 GB)."
}

variable "baremetal_os_version" {
  type    = string
  default = "24.04 LTS (Noble Numbat)"
}

variable "ssh_key_ids" {
  type        = list(string)
  default     = []
  description = "IDs of project SSH keys for Elastic Metal servers (required when baremetal workers exist). VMs receive the project's keys automatically."
  validation {
    condition     = alltrue([for k in var.ssh_key_ids : can(regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", k))])
    error_message = "ssh_key_ids must be SSH key UUIDs."
  }
}

variable "worker_hostnum_base" {
  type        = number
  default     = 21
  description = "Worker VM n gets host number base+n-1 in the Private Network."
}

variable "baremetal_hostnum_base" {
  type    = number
  default = 41
}

variable "dns_servers" {
  type        = list(string)
  default     = []
  description = "Optional resolvers for VM nodes (reached through the gateway NAT). Empty = the Private Network's DHCP-provided resolver."
  validation {
    condition     = alltrue([for d in var.dns_servers : can(cidrhost("${d}/32", 0)) && cidrhost("${d}/32", 0) == d])
    error_message = "dns_servers must be plain IPv4 addresses."
  }
}
