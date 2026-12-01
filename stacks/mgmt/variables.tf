# Adapted from OpenKubes OK-RKE2. See THIRD_PARTY_NOTICES.md for provenance.
# Stack A: management. Account- and operator-specific inputs have no defaults; they live in the private
# $OK_LAB_HOME/mgmt/mgmt.tfvars (outside Git, see mgmt.tfvars.example). Invalid values fail before any provider call.

variable "project_id" {
  type        = string
  description = "Required. Scaleway project (UUID) that owns the lab."
  validation {
    condition     = can(regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", var.project_id)) && var.project_id != "00000000-0000-0000-0000-000000000000"
    error_message = "project_id must be a real Scaleway project UUID."
  }
}

variable "zone" {
  type        = string
  description = "Required. Scaleway zone of the gateway VM, e.g. fr-par-2. The Private Network is created in its region."
  validation {
    condition     = can(regex("^[a-z]{2}-[a-z]{3}-[0-9]+$", var.zone))
    error_message = "zone must be a Scaleway zone such as fr-par-2."
  }
}

variable "wireguard_peers" {
  type = list(object({
    name       = string
    public_key = string
    address    = string
  }))
  description = "Required. WireGuard clients (the operator Macs): public key and tunnel address. Public keys only; private keys never leave the client."
  validation {
    condition     = length(var.wireguard_peers) >= 1 && alltrue([for p in var.wireguard_peers : can(regex("^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$", p.public_key)) && can(regex("^[a-z0-9][a-z0-9-]{0,30}$", p.name))])
    error_message = "wireguard_peers needs at least one peer with a lowercase name and a 44-character base64 WireGuard public key."
  }
  validation {
    condition     = length(distinct([for p in var.wireguard_peers : p.address])) == length(var.wireguard_peers) && length(distinct([for p in var.wireguard_peers : p.public_key])) == length(var.wireguard_peers)
    error_message = "wireguard_peers addresses and public keys must be unique."
  }
}

variable "ssh_admin_cidrs" {
  type        = list(string)
  description = "Required, explicit decision: single public IPv4 addresses (/32) allowed to reach SSH on the gateway's public IP. The first WireGuard setup (scripts/mgmt/remote.sh wg-config) needs one; set [] once WireGuard works (SSH then only over WireGuard/Private Network)."
  validation {
    condition     = alltrue([for c in var.ssh_admin_cidrs : can(regex("^([0-9]{1,3}\\.){3}[0-9]{1,3}/32$", c)) && can(cidrhost(c, 0)) && cidrhost(c, 0) == split("/", c)[0] && !startswith(c, "0.0.0.0/")])
    error_message = "ssh_admin_cidrs entries must be single IPv4 hosts written as a.b.c.d/32 (no ranges, no IPv6, no 0.0.0.0)."
  }
}

variable "pn_cidr" {
  type        = string
  description = "IPv4 subnet of the lab Private Network."
  default     = "172.16.0.0/22"
  validation {
    condition     = can(cidrhost(var.pn_cidr, 0)) && tonumber(split("/", var.pn_cidr)[1]) >= 20 && tonumber(split("/", var.pn_cidr)[1]) <= 26
    error_message = "pn_cidr must be an IPv4 CIDR between /20 and /26."
  }
}

variable "gateway_hostnum" {
  type        = number
  description = "Host number of the gateway inside pn_cidr. The gateway's private IP is the default route, NAT and API endpoint of every workload node."
  default     = 10
}

variable "workload_cp_hostnums" {
  type        = list(number)
  description = "Host numbers inside pn_cidr reserved for workload control-plane nodes. HAProxy balances over these fixed addresses; Stack B places its control planes on them."
  default     = [11, 12, 13]
  validation {
    condition     = length(var.workload_cp_hostnums) >= 1 && length(distinct(var.workload_cp_hostnums)) == length(var.workload_cp_hostnums)
    error_message = "workload_cp_hostnums must be a non-empty list of unique host numbers."
  }
}

variable "wireguard_cidr" {
  type        = string
  description = "WireGuard tunnel subnet; the gateway is its first host."
  default     = "192.168.99.0/24"
  validation {
    condition     = can(cidrhost(var.wireguard_cidr, 1))
    error_message = "wireguard_cidr must be an IPv4 CIDR."
  }
}

variable "wireguard_port" {
  type    = number
  default = 51820
}

variable "docker_address_pool" {
  type        = string
  description = "Docker default address pool on the gateway (kind network). Must not overlap any lab or workload range."
  default     = "10.201.0.0/16"
}

variable "workload_pod_cidr" {
  type        = string
  description = "Pod CIDR the workload clusters will use (checked here for overlaps only)."
  default     = "10.244.0.0/16"
}

variable "workload_service_cidr" {
  type        = string
  description = "Service CIDR the workload clusters will use (checked here for overlaps only)."
  default     = "10.96.0.0/12"
}

variable "kind_api_port" {
  type        = number
  description = "Port of the management kind API on the gateway's private IP."
  default     = 6444
}

variable "workload_api_port" {
  type        = number
  description = "HAProxy port of the workload Kubernetes API endpoint on the gateway's private IP."
  default     = 6443
  validation {
    condition     = var.workload_api_port != var.kind_api_port
    error_message = "workload_api_port and kind_api_port must differ."
  }
}

variable "gateway_type" {
  type        = string
  description = "Instance type of the management VM (kind + CAPI + BYOH, WireGuard, HAProxy, NAT)."
  default     = "DEV1-M"
  validation {
    condition     = can(regex("^[A-Z0-9][A-Z0-9-]*$", var.gateway_type))
    error_message = "gateway_type must be a Scaleway instance type such as DEV1-M."
  }
}

variable "gateway_image" {
  type    = string
  default = "ubuntu_noble"
}

variable "gateway_root_volume_type" {
  type        = string
  description = "l_ssd (local, included in DEV1 price) or sbs_volume (billed separately)."
  default     = "l_ssd"
  validation {
    condition     = contains(["l_ssd", "sbs_volume"], var.gateway_root_volume_type)
    error_message = "gateway_root_volume_type must be l_ssd or sbs_volume."
  }
}

variable "gateway_root_volume_gb" {
  type    = number
  default = 40
}

variable "gateway_protected" {
  type        = bool
  description = "Scaleway deletion protection of the management VM. Destroying or replacing it needs a separate, approved 'bin/lab mgmt plan --unprotect' first."
  default     = true
}
