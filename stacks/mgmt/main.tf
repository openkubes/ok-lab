# Stack A - management (lab-persistent). One VPC + Private Network, one gateway VM with a public routed IPv4.
# The gateway runs WireGuard (Mac access), NAT for the private workload nodes, HAProxy (workload API endpoint on
# fixed control-plane addresses) and, after 'scripts/mgmt/bootstrap.sh', the kind management cluster.
# Nothing here reads Stack B; Stack B reads this stack's output 'management_contract'.

locals {
  region = join("-", slice(split("-", var.zone), 0, 2))

  stack_tag    = "ok-lab-stack=mgmt"
  instance_tag = "ok-lab-instance=mgmt"
  tags         = ["openkubes", "ok-lab", local.stack_tag, local.instance_tag]

  gateway_private_ip   = cidrhost(var.pn_cidr, var.gateway_hostnum)
  workload_cp_ips      = [for n in var.workload_cp_hostnums : cidrhost(var.pn_cidr, n)]
  wireguard_gateway_ip = cidrhost(var.wireguard_cidr, 1)
  pn_prefix            = tonumber(split("/", var.pn_cidr)[1])

  # IPv4 ranges as [first, last] integers, for the overlap check below.
  cidrs = {
    private_network = var.pn_cidr
    wireguard       = var.wireguard_cidr
    docker_pool     = var.docker_address_pool
    pods            = var.workload_pod_cidr
    services        = var.workload_service_cidr
  }
  range_start = { for k, c in local.cidrs : k => sum([for i, o in split(".", cidrhost(c, 0)) : tonumber(o) * pow(256, 3 - i)]) }
  ranges      = { for k, c in local.cidrs : k => [local.range_start[k], local.range_start[k] + pow(2, 32 - tonumber(split("/", c)[1])) - 1] }
  range_names = sort(keys(local.ranges))
  overlaps = flatten([
    for i, a in local.range_names : [
      for b in slice(local.range_names, i + 1, length(local.range_names)) :
      "${a}/${b}" if local.ranges[a][0] <= local.ranges[b][1] && local.ranges[b][0] <= local.ranges[a][1]
    ]
  ])

  wireguard_peers_env = join(" ", [for p in var.wireguard_peers : "${p.name}|${p.public_key}|${p.address}"])

  gateway_env = <<-EOT
    PN_CIDR=${var.pn_cidr}
    GATEWAY_PRIVATE_IP=${local.gateway_private_ip}
    WG_CIDR=${var.wireguard_cidr}
    WG_GATEWAY_IP=${local.wireguard_gateway_ip}
    WG_PORT=${var.wireguard_port}
    WG_PEERS="${local.wireguard_peers_env}"
    WORKLOAD_API_PORT=${var.workload_api_port}
    WORKLOAD_CP_IPS="${join(" ", local.workload_cp_ips)}"
    KIND_API_PORT=${var.kind_api_port}
    DOCKER_ADDRESS_POOL=${var.docker_address_pool}
  EOT
}

resource "scaleway_vpc" "lab" {
  name       = "ok-lab-vpc"
  project_id = var.project_id
  region     = local.region
  tags       = local.tags

  lifecycle {
    precondition {
      condition     = length(local.overlaps) == 0
      error_message = "Overlapping address ranges: ${join(", ", local.overlaps)}."
    }
    precondition {
      condition     = alltrue([for n in concat([var.gateway_hostnum], var.workload_cp_hostnums) : n >= 2 && n < pow(2, 32 - local.pn_prefix) - 1])
      error_message = "gateway_hostnum and workload_cp_hostnums must be usable host numbers inside pn_cidr."
    }
    precondition {
      condition     = !contains(var.workload_cp_hostnums, var.gateway_hostnum)
      error_message = "gateway_hostnum must not be one of workload_cp_hostnums."
    }
    precondition {
      condition     = alltrue([for p in var.wireguard_peers : can(cidrhost("${p.address}/32", 0)) && cidrhost(var.wireguard_cidr, 0) == cidrhost("${p.address}/${split("/", var.wireguard_cidr)[1]}", 0) && p.address != local.wireguard_gateway_ip])
      error_message = "Every wireguard_peers address must be a host inside wireguard_cidr other than the gateway's first host."
    }
  }
}

resource "scaleway_vpc_private_network" "lab" {
  name       = "ok-lab-pn"
  project_id = var.project_id
  region     = local.region
  vpc_id     = scaleway_vpc.lab.id
  tags       = local.tags

  ipv4_subnet {
    subnet = var.pn_cidr
  }
}

# The gateway's private address is reserved independently of the VM, so a rebuilt gateway keeps the address that
# every workload node uses as default route and API endpoint.
resource "scaleway_ipam_ip" "gateway" {
  address    = local.gateway_private_ip
  project_id = var.project_id
  region     = local.region
  tags       = local.tags

  source {
    private_network_id = scaleway_vpc_private_network.lab.id
  }
}

resource "scaleway_instance_ip" "gateway" {
  type       = "routed_ipv4"
  project_id = var.project_id
  zone       = var.zone
  tags       = local.tags
}

# Applies to the public interface only (Scaleway security groups do not filter Private Network traffic).
resource "scaleway_instance_security_group" "gateway" {
  name                    = "ok-lab-gw"
  project_id              = var.project_id
  zone                    = var.zone
  stateful                = true
  inbound_default_policy  = "drop"
  outbound_default_policy = "accept"
  tags                    = local.tags

  inbound_rule {
    action   = "accept"
    protocol = "UDP"
    port     = var.wireguard_port
  }

  dynamic "inbound_rule" {
    for_each = var.ssh_admin_cidrs
    content {
      action   = "accept"
      protocol = "TCP"
      port     = 22
      ip_range = inbound_rule.value
    }
  }
}

resource "scaleway_instance_server" "gateway" {
  name              = "ok-lab-gw"
  project_id        = var.project_id
  zone              = var.zone
  type              = var.gateway_type
  image             = var.gateway_image
  ip_id             = scaleway_instance_ip.gateway.id
  security_group_id = scaleway_instance_security_group.gateway.id
  protected         = var.gateway_protected
  tags              = local.tags

  root_volume {
    volume_type           = var.gateway_root_volume_type
    size_in_gb            = var.gateway_root_volume_gb
    delete_on_termination = true
  }

  # First boot only. Later configuration changes are pushed with 'scripts/mgmt/remote.sh reconfigure', so a changed
  # template never triggers an update or reboot of the persistent management VM.
  cloud_init = templatefile("${path.module}/templates/gw-cloud-init.yaml.tftpl", {
    gateway_env = local.gateway_env
    gw_script   = file("${path.module}/../../scripts/mgmt/ok-lab-gw.sh")
  })

  lifecycle {
    ignore_changes = [cloud_init, user_data, image]
  }
}

resource "scaleway_instance_private_nic" "gateway" {
  server_id          = scaleway_instance_server.gateway.id
  private_network_id = scaleway_vpc_private_network.lab.id
  ipam_ip_ids        = [scaleway_ipam_ip.gateway.id]
  zone               = var.zone
  tags               = local.tags
}
