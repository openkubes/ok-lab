# Adapted from OpenKubes OK-RKE2. See THIRD_PARTY_NOTICES.md for provenance.
# Offline tests of Stack A (mock provider: no credentials, no API, no state). Run: tests/run.sh (or 'tofu test'
# after an offline 'tofu init -backend=false').

mock_provider "scaleway" {}

variables {
  project_id      = "33333333-3333-4333-8333-333333333333"
  zone            = "fr-par-2"
  ssh_admin_cidrs = ["203.0.113.10/32"]
  wireguard_peers = [
    { name = "mac", public_key = "YmFzZTY0LWVuY29kZWQtdGVzdC1rZXktMDAwMDAwMDA=", address = "192.168.99.2" },
  ]
}

run "defaults_plan" {
  command = plan

  assert {
    condition     = scaleway_instance_server.gateway.type == "DEV1-M" && scaleway_instance_server.gateway.image == "ubuntu_noble"
    error_message = "gateway must default to DEV1-M with Ubuntu 24.04"
  }
  assert {
    condition     = scaleway_instance_server.gateway.protected == true
    error_message = "gateway must be deletion-protected by default"
  }
  assert {
    condition     = scaleway_vpc_private_network.lab.ipv4_subnet[0].subnet == "172.16.0.0/22" && scaleway_ipam_ip.gateway.address == "172.16.0.10"
    error_message = "unexpected Private Network subnet or gateway address"
  }
  assert {
    condition     = scaleway_instance_ip.gateway.type == "routed_ipv4"
    error_message = "gateway needs one routed public IPv4"
  }
  assert {
    condition = alltrue([for t in [
      scaleway_vpc.lab.tags, scaleway_vpc_private_network.lab.tags, scaleway_ipam_ip.gateway.tags, scaleway_instance_ip.gateway.tags,
      scaleway_instance_security_group.gateway.tags, scaleway_instance_server.gateway.tags, scaleway_instance_private_nic.gateway.tags,
    ] : contains(t, "ok-lab-stack=mgmt") && contains(t, "ok-lab-instance=mgmt")])
    error_message = "every Stack A resource must carry the mgmt ownership tags"
  }
  assert {
    condition     = scaleway_instance_security_group.gateway.inbound_default_policy == "drop"
    error_message = "public interface must default to drop"
  }
  assert {
    condition = length(scaleway_instance_security_group.gateway.inbound_rule) == 2 && alltrue([
      for r in scaleway_instance_security_group.gateway.inbound_rule :
      (r.protocol == "UDP" && r.port == 51820) || (r.protocol == "TCP" && r.port == 22 && r.ip_range == "203.0.113.10/32")
    ])
    error_message = "only WireGuard (any source) and SSH (admin CIDRs) may be open"
  }
}

run "cloud_init_is_valid_and_secret_free" {
  command = plan

  assert {
    condition     = startswith(scaleway_instance_server.gateway.cloud_init, "#cloud-config\n") && can(yamldecode(scaleway_instance_server.gateway.cloud_init))
    error_message = "gateway cloud-init must be valid YAML"
  }
  assert {
    condition     = yamldecode(scaleway_instance_server.gateway.cloud_init).ssh.emit_keys_to_console == true
    error_message = "host key fingerprints must be printed to the console for first-contact verification"
  }
  assert {
    condition     = yamldecode(scaleway_instance_server.gateway.cloud_init).write_files[0].path == "/etc/ok-lab/gw.env"
    error_message = "gw.env must be written first"
  }
  assert {
    condition = alltrue([for s in [
      "GATEWAY_PRIVATE_IP=172.16.0.10", "WORKLOAD_CP_IPS=\"172.16.0.11 172.16.0.12 172.16.0.13\"", "KIND_API_PORT=6444",
      "WG_PEERS=\"mac|YmFzZTY0LWVuY29kZWQtdGVzdC1rZXktMDAwMDAwMDA=|192.168.99.2\"",
    ] : strcontains(yamldecode(scaleway_instance_server.gateway.cloud_init).write_files[0].content, s)])
    error_message = "gw.env misses an expected setting"
  }
  assert {
    condition     = !strcontains(scaleway_instance_server.gateway.cloud_init, "PrivateKey") && !strcontains(base64decode(yamldecode(scaleway_instance_server.gateway.cloud_init).write_files[1].content), "PrivateKey =")
    error_message = "cloud-init must never carry a WireGuard private key"
  }
}

run "contract_outputs" {
  command = apply

  assert {
    condition     = output.management_contract.workload_cp_ips == ["172.16.0.11", "172.16.0.12", "172.16.0.13"]
    error_message = "contract must expose the fixed control-plane addresses"
  }
  assert {
    condition     = output.management_contract.workload_api_endpoint == "172.16.0.10:6443" && output.management_contract.kind_api_endpoint == "172.16.0.10:6444"
    error_message = "unexpected API endpoints"
  }
  assert {
    condition     = length(output.management_contract.protected_ids) == 7 && contains(output.management_contract.protected_ids, scaleway_vpc_private_network.lab.id) && contains(output.management_contract.protected_ids, scaleway_instance_server.gateway.id)
    error_message = "contract must list every Stack A resource as protected"
  }
  assert {
    condition     = output.management_contract.region == "fr-par" && output.management_contract.private_network_id == scaleway_vpc_private_network.lab.id
    error_message = "unexpected region or Private Network in the contract"
  }
}

run "placeholder_project_rejected" {
  command = plan
  variables { project_id = "00000000-0000-0000-0000-000000000000" }
  expect_failures = [var.project_id]
}

run "ssh_open_to_internet_rejected" {
  command = plan
  variables { ssh_admin_cidrs = ["0.0.0.0/0"] }
  expect_failures = [var.ssh_admin_cidrs]
}

run "ssh_range_rejected" {
  command = plan
  variables { ssh_admin_cidrs = ["203.0.113.0/24"] }
  expect_failures = [var.ssh_admin_cidrs]
}

run "ssh_ipv6_rejected" {
  command = plan
  variables { ssh_admin_cidrs = ["2001:db8::1/32"] }
  expect_failures = [var.ssh_admin_cidrs]
}

run "malformed_wireguard_key_rejected" {
  command = plan
  variables { wireguard_peers = [{ name = "mac", public_key = "not-a-key", address = "192.168.99.2" }] }
  expect_failures = [var.wireguard_peers]
}

run "peer_outside_wireguard_cidr_rejected" {
  command = plan
  variables { wireguard_peers = [{ name = "mac", public_key = "YmFzZTY0LWVuY29kZWQtdGVzdC1rZXktMDAwMDAwMDA=", address = "10.9.9.9" }] }
  expect_failures = [scaleway_vpc.lab]
}

run "overlapping_ranges_rejected" {
  command = plan
  variables { workload_pod_cidr = "172.16.0.0/16" }
  expect_failures = [scaleway_vpc.lab]
}

run "gateway_inside_cp_range_rejected" {
  command = plan
  variables { gateway_hostnum = 11 }
  expect_failures = [scaleway_vpc.lab]
}
