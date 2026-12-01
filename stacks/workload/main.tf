# Adapted from OpenKubes OK-RKE2. See THIRD_PARTY_NOTICES.md for provenance.
# Stack B - workload (disposable). Creates only its own nodes and their private addresses inside Stack A's
# Private Network. The Private Network is a data source here: this state can never change or delete it, nor the
# gateway, the VPN or any other Stack A resource.
#
# VM nodes have no public IP: their default route, DNS-reachable egress and NAT go through the gateway; kubeadm and
# kubelet therefore pick the private address. Elastic Metal workers keep their built-in public IPv4 for egress and
# get the private address on a VLAN interface (scripts/node/baremetal-prep.sh, which also pins kubelet --node-ip).

locals {
  stack_tag    = "ok-lab-stack=workload"
  instance_tag = "ok-lab-instance=${var.lab_name}"
  tags         = ["openkubes", "ok-lab", "disposable", local.stack_tag, local.instance_tag, "ok-lab-profile=${var.profile}"]

  profiles = {
    "ha-vm" = {
      control_plane_count = 3, control_plane_type = "DEV1-M"
      worker_count        = 2, worker_type = "DEV1-S"
      baremetal_count     = 0, baremetal_offer = "EM-A116X-SSD"
    }
    "cli-baremetal" = {
      control_plane_count = 1, control_plane_type = "DEV1-M"
      worker_count        = 0, worker_type = "DEV1-S"
      baremetal_count     = 1, baremetal_offer = "EM-A116X-SSD"
    }
  }
  p = local.profiles[var.profile]

  control_plane_count = coalesce(var.control_plane_count, local.p.control_plane_count)
  control_plane_type  = coalesce(var.control_plane_type, local.p.control_plane_type)
  worker_count        = coalesce(var.worker_count, local.p.worker_count)
  worker_type         = coalesce(var.worker_type, local.p.worker_type)
  baremetal_count     = coalesce(var.baremetal_worker_count, local.p.baremetal_count)
  baremetal_offer     = coalesce(var.baremetal_offer, local.p.baremetal_offer)

  pn_prefix = tonumber(split("/", var.management.pn_cidr)[1])

  vm_nodes = merge(
    { for i in range(local.control_plane_count) : "${var.lab_name}-cp-${i + 1}" => {
      role = "control-plane", type = local.control_plane_type, ip = try(var.management.workload_cp_ips[i], null)
    } },
    { for i in range(local.worker_count) : "${var.lab_name}-w-${i + 1}" => {
      role = "worker", type = local.worker_type, ip = cidrhost(var.management.pn_cidr, var.worker_hostnum_base + i)
    } },
  )
  baremetal_nodes = { for i in range(local.baremetal_count) : "${var.lab_name}-bm-${i + 1}" => {
    role = "worker", ip = cidrhost(var.management.pn_cidr, var.baremetal_hostnum_base + i)
  } }
  node_ips = concat([for n in local.vm_nodes : n.ip], [for n in local.baremetal_nodes : n.ip])

  node_env = { for name, n in local.vm_nodes : name => <<-EOT
    NODE_NAME=${name}
    NODE_ROLE=${n.role}
    NODE_PRIVATE_IP=${n.ip == null ? "" : n.ip}
    PN_CIDR=${var.management.pn_cidr}
    GATEWAY_PRIVATE_IP=${var.management.gateway_private_ip}
    DNS_SERVERS="${join(" ", var.dns_servers)}"
  EOT
  }
}

data "scaleway_vpc_private_network" "mgmt" {
  private_network_id = var.management.private_network_id
  region             = var.management.region

  lifecycle {
    precondition {
      condition     = var.management.project_id == var.project_id
      error_message = "project_id differs from Stack A's project."
    }
    precondition {
      condition     = startswith(var.zone, "${var.management.region}-")
      error_message = "zone ${var.zone} is not in the Private Network's region ${var.management.region}."
    }
    precondition {
      condition     = local.control_plane_count <= length(var.management.workload_cp_ips)
      error_message = "control_plane_count exceeds the ${length(var.management.workload_cp_ips)} control-plane addresses that Stack A reserves (HAProxy backends)."
    }
    precondition {
      condition     = alltrue([for t in [local.control_plane_type, local.worker_type, local.baremetal_offer] : can(regex("^[A-Z0-9][A-Z0-9-]*$", t))])
      error_message = "instance types and the baremetal offer must look like DEV1-M / EM-A116X-SSD."
    }
    precondition {
      condition     = length(distinct(local.node_ips)) == length(local.node_ips) && !contains(local.node_ips, var.management.gateway_private_ip)
      error_message = "node addresses collide with each other or with the gateway; check worker_hostnum_base / baremetal_hostnum_base."
    }
    precondition {
      condition = alltrue([for h in concat(
        [for i in range(local.worker_count) : var.worker_hostnum_base + i],
        [for i in range(local.baremetal_count) : var.baremetal_hostnum_base + i],
      ) : h >= 2 && h < pow(2, 32 - local.pn_prefix) - 1 && !contains(var.management.workload_cp_ips, cidrhost(var.management.pn_cidr, h))])
      error_message = "worker addresses must be inside the Private Network and outside the reserved control-plane addresses."
    }
    precondition {
      condition     = local.baremetal_count == 0 || length(var.ssh_key_ids) > 0
      error_message = "baremetal workers need ssh_key_ids."
    }
    postcondition {
      condition     = contains(self.tags, "ok-lab-stack=mgmt") && self.ipv4_subnet[0].subnet == var.management.pn_cidr
      error_message = "The Private Network is not Stack A's (tag ok-lab-stack=mgmt and subnet must match the contract)."
    }
  }
}

# ---- VM nodes ------------------------------------------------------------------------------------------------------

resource "scaleway_ipam_ip" "vm" {
  for_each   = local.vm_nodes
  address    = each.value.ip
  project_id = var.project_id
  region     = var.management.region
  tags       = concat(local.tags, ["ok-lab-node=${each.key}"])

  source {
    private_network_id = data.scaleway_vpc_private_network.mgmt.id
  }
}

resource "scaleway_instance_server" "vm" {
  for_each          = local.vm_nodes
  name              = each.key
  project_id        = var.project_id
  zone              = var.zone
  type              = each.value.type
  image             = var.vm_image
  enable_dynamic_ip = false
  tags              = concat(local.tags, ["ok-lab-role=${each.value.role}"])

  root_volume {
    volume_type           = var.vm_root_volume_type
    size_in_gb            = var.root_volume_gb[each.value.role]
    delete_on_termination = true
  }

  cloud_init = templatefile("${path.module}/templates/node-cloud-init.yaml.tftpl", {
    node_env    = local.node_env[each.key]
    node_script = file("${path.module}/../../scripts/node/ok-lab-node-net.sh")
  })
}

resource "scaleway_instance_private_nic" "vm" {
  for_each           = local.vm_nodes
  server_id          = scaleway_instance_server.vm[each.key].id
  private_network_id = data.scaleway_vpc_private_network.mgmt.id
  ipam_ip_ids        = [scaleway_ipam_ip.vm[each.key].id]
  zone               = var.zone
  tags               = local.tags
}

# ---- Elastic Metal workers -----------------------------------------------------------------------------------------

data "scaleway_baremetal_offer" "worker" {
  count               = local.baremetal_count > 0 ? 1 : 0
  zone                = var.zone
  name                = local.baremetal_offer
  subscription_period = "hourly" # never fall back to a monthly commitment

  lifecycle {
    postcondition {
      condition     = self.stock != "empty"
      error_message = "Elastic Metal offer ${local.baremetal_offer} is out of stock in ${var.zone}."
    }
  }
}

data "scaleway_baremetal_os" "ubuntu" {
  count   = local.baremetal_count > 0 ? 1 : 0
  zone    = var.zone
  name    = "Ubuntu"
  version = var.baremetal_os_version
}

data "scaleway_baremetal_option" "private_network" {
  count = local.baremetal_count > 0 ? 1 : 0
  zone  = var.zone
  name  = "Private Network"
}

resource "scaleway_ipam_ip" "baremetal" {
  for_each   = local.baremetal_nodes
  address    = each.value.ip
  project_id = var.project_id
  region     = var.management.region
  tags       = concat(local.tags, ["ok-lab-node=${each.key}"])

  source {
    private_network_id = data.scaleway_vpc_private_network.mgmt.id
  }
}

resource "scaleway_baremetal_server" "worker" {
  for_each    = local.baremetal_nodes
  name        = each.key
  hostname    = each.key
  description = "Disposable OpenKubes lab worker (${var.lab_name}); delete after testing"
  project_id  = var.project_id
  zone        = var.zone
  # offer_id/option_id are what the live-proven ok-rke2 lab used; id (same zonal ID) is only the mock-test fallback.
  offer       = coalesce(data.scaleway_baremetal_offer.worker[0].offer_id, data.scaleway_baremetal_offer.worker[0].id)
  os          = data.scaleway_baremetal_os.ubuntu[0].id
  ssh_key_ids = var.ssh_key_ids
  tags        = concat(local.tags, ["ok-lab-role=worker"])

  options {
    id = coalesce(data.scaleway_baremetal_option.private_network[0].option_id, data.scaleway_baremetal_option.private_network[0].id)
  }

  private_network {
    id          = data.scaleway_vpc_private_network.mgmt.id
    ipam_ip_ids = [scaleway_ipam_ip.baremetal[each.key].id]
  }
}
