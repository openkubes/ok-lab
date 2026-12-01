output "stack" {
  value = "mgmt"
}

# The only interface between the stacks. bin/lab writes it into the private inputs of every Stack B instance
# ('bin/lab workload <lab> sync'); Stack B never reads this state directly. No credentials.
output "management_contract" {
  description = "Network contract and protected resource IDs for Stack B."
  value = {
    project_id            = var.project_id
    region                = local.region
    zone                  = var.zone
    vpc_id                = scaleway_vpc.lab.id
    private_network_id    = scaleway_vpc_private_network.lab.id
    pn_cidr               = var.pn_cidr
    gateway_private_ip    = local.gateway_private_ip
    gateway_public_ip     = scaleway_instance_ip.gateway.address
    wireguard_cidr        = var.wireguard_cidr
    wireguard_gateway_ip  = local.wireguard_gateway_ip
    wireguard_port        = var.wireguard_port
    workload_cp_ips       = local.workload_cp_ips
    workload_api_endpoint = "${local.gateway_private_ip}:${var.workload_api_port}"
    kind_api_endpoint     = "${local.gateway_private_ip}:${var.kind_api_port}"
    ssh_admin_cidrs       = var.ssh_admin_cidrs
    # Everything Stack B must never touch. bin/lab's scope check refuses any Stack B plan that changes one of them.
    protected_ids = [
      scaleway_vpc.lab.id,
      scaleway_vpc_private_network.lab.id,
      scaleway_ipam_ip.gateway.id,
      scaleway_instance_ip.gateway.id,
      scaleway_instance_security_group.gateway.id,
      scaleway_instance_server.gateway.id,
      scaleway_instance_private_nic.gateway.id,
    ]
  }
}

# Rendered /etc/ok-lab/gw.env for 'scripts/mgmt/remote.sh reconfigure' (public keys and addresses only).
output "gateway_env" {
  value = local.gateway_env
}

output "gateway" {
  value = {
    id         = scaleway_instance_server.gateway.id
    name       = scaleway_instance_server.gateway.name
    public_ip  = scaleway_instance_ip.gateway.address
    private_ip = local.gateway_private_ip
    protected  = scaleway_instance_server.gateway.protected
  }
}
