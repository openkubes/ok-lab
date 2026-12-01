output "stack" {
  value = "workload"
}

# bin/lab's scope check compares these with the requested lab and profile: a profile change is a controlled rebuild.
output "lab_name" {
  value = var.lab_name
}

output "profile" {
  value = var.profile
}

output "control_plane_endpoint" {
  description = "Stable workload API endpoint (HAProxy on the gateway) for KubeadmControlPlane.controlPlaneEndpoint."
  value       = var.management.workload_api_endpoint
}

output "nodes" {
  description = "Per node: role, kind, type and private address (BYOH host inventory input). No credentials."
  value = merge(
    { for name, n in local.vm_nodes : name => {
      role = n.role, kind = "vm", type = n.type, private_ip = n.ip, id = scaleway_instance_server.vm[name].id
    } },
    { for name, n in local.baremetal_nodes : name => {
      role = n.role, kind = "baremetal", type = local.baremetal_offer, private_ip = n.ip, id = scaleway_baremetal_server.worker[name].id
    } },
  )
}

# Inputs for scripts/node/baremetal-prep.sh (VLAN interface, kubelet --node-ip).
output "baremetal" {
  value = { for name, n in local.baremetal_nodes : name => {
    public_ipv4 = one([for ip in scaleway_baremetal_server.worker[name].ipv4 : ip.address])
    private_ip  = n.ip
    prefix      = local.pn_prefix
    vlan        = one([for pn in scaleway_baremetal_server.worker[name].private_network : pn.vlan])
  } }
}
