# Offline tests of Stack B (mock provider: no credentials, no API, no state). Run: tests/run.sh.

mock_provider "scaleway" {
  mock_data "scaleway_vpc_private_network" {
    defaults = {
      id          = "fr-par/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
      tags        = ["openkubes", "ok-lab", "ok-lab-stack=mgmt", "ok-lab-instance=mgmt"]
      ipv4_subnet = [{ subnet = "172.16.0.0/22", address = "172.16.0.0", prefix_length = 22, id = "s", srn = "", created_at = "", updated_at = "", subnet_mask = "255.255.252.0" }]
    }
  }
  mock_data "scaleway_baremetal_os" {
    defaults = { id = "fr-par-2/22222222-2222-4222-8222-222222222222" }
  }
  mock_resource "scaleway_ipam_ip" {
    defaults = { id = "fr-par/bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb" }
  }
  mock_data "scaleway_baremetal_offer" {
    defaults = { stock = "available" }
  }
}

override_data {
  target = data.scaleway_baremetal_offer.worker
  values = { id = "fr-par-2/44444444-4444-4444-8444-444444444444", stock = "available" }
}

override_data {
  target = data.scaleway_baremetal_option.private_network
  values = { id = "fr-par-2/55555555-5555-4555-8555-555555555555" }
}

variables {
  project_id  = "33333333-3333-4333-8333-333333333333"
  zone        = "fr-par-2"
  lab_name    = "ha1"
  profile     = "ha-vm"
  ssh_key_ids = ["66666666-6666-4666-8666-666666666666"]
  management = {
    project_id            = "33333333-3333-4333-8333-333333333333"
    region                = "fr-par"
    zone                  = "fr-par-2"
    vpc_id                = "fr-par/99999999-9999-4999-8999-999999999999"
    private_network_id    = "fr-par/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    pn_cidr               = "172.16.0.0/22"
    gateway_private_ip    = "172.16.0.10"
    gateway_public_ip     = "192.0.2.10"
    wireguard_cidr        = "192.168.99.0/24"
    wireguard_gateway_ip  = "192.168.99.1"
    wireguard_port        = 51820
    workload_cp_ips       = ["172.16.0.11", "172.16.0.12", "172.16.0.13"]
    workload_api_endpoint = "172.16.0.10:6443"
    kind_api_endpoint     = "172.16.0.10:6444"
    ssh_admin_cidrs       = []
    protected_ids         = ["fr-par/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"]
  }
}

run "ha_vm_profile" {
  command = plan

  assert {
    condition     = keys(scaleway_instance_server.vm) == ["ha1-cp-1", "ha1-cp-2", "ha1-cp-3", "ha1-w-1", "ha1-w-2"]
    error_message = "ha-vm must be 3 control planes + 2 workers"
  }
  assert {
    condition     = alltrue([for k in ["ha1-cp-1", "ha1-cp-2", "ha1-cp-3"] : scaleway_instance_server.vm[k].type == "DEV1-M"]) && scaleway_instance_server.vm["ha1-w-1"].type == "DEV1-S"
    error_message = "ha-vm types must be DEV1-M (CP) and DEV1-S (worker)"
  }
  assert {
    condition     = length(scaleway_baremetal_server.worker) == 0
    error_message = "ha-vm has no baremetal worker"
  }
  assert {
    condition = [for k in ["ha1-cp-1", "ha1-cp-2", "ha1-cp-3", "ha1-w-1", "ha1-w-2"] : scaleway_ipam_ip.vm[k].address] == [
    "172.16.0.11", "172.16.0.12", "172.16.0.13", "172.16.0.21", "172.16.0.22"]
    error_message = "control planes must use Stack A's HAProxy backend addresses, workers the worker range"
  }
  assert {
    condition     = alltrue([for s in scaleway_instance_server.vm : s.enable_dynamic_ip == false && s.ip_id == null && length(coalesce(s.ip_ids, [])) == 0])
    error_message = "workload VMs must not get a public IP"
  }
  assert {
    condition     = alltrue([for n in scaleway_instance_private_nic.vm : n.private_network_id == "fr-par/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"])
    error_message = "every VM must attach to Stack A's Private Network"
  }
  assert {
    condition = alltrue([for t in concat(
      [for s in scaleway_instance_server.vm : s.tags], [for n in scaleway_instance_private_nic.vm : n.tags], [for i in scaleway_ipam_ip.vm : i.tags],
    ) : contains(t, "ok-lab-stack=workload") && contains(t, "ok-lab-instance=ha1") && contains(t, "disposable")])
    error_message = "every Stack B resource must carry the workload ownership tags"
  }
  assert {
    condition     = alltrue([for s in scaleway_instance_server.vm : s.root_volume[0].delete_on_termination])
    error_message = "root volumes must be deleted with the VM"
  }
  assert {
    condition     = output.control_plane_endpoint == "172.16.0.10:6443" && output.profile == "ha-vm" && output.lab_name == "ha1"
    error_message = "unexpected identity outputs"
  }
}

run "node_cloud_init" {
  command = plan

  assert {
    condition     = can(yamldecode(scaleway_instance_server.vm["ha1-w-2"].cloud_init))
    error_message = "node cloud-init must be valid YAML"
  }
  assert {
    condition = alltrue([for s in ["NODE_PRIVATE_IP=172.16.0.22", "GATEWAY_PRIVATE_IP=172.16.0.10", "PN_CIDR=172.16.0.0/22"] :
    strcontains(yamldecode(scaleway_instance_server.vm["ha1-w-2"].cloud_init).write_files[0].content, s)])
    error_message = "node.env misses an expected setting"
  }
}

run "cli_baremetal_profile" {
  command = plan
  variables {
    lab_name = "cli1"
    profile  = "cli-baremetal"
  }

  assert {
    condition     = keys(scaleway_instance_server.vm) == ["cli1-cp-1"] && scaleway_instance_server.vm["cli1-cp-1"].type == "DEV1-M"
    error_message = "cli-baremetal must have one DEV1-M control plane"
  }
  assert {
    condition     = keys(scaleway_baremetal_server.worker) == ["cli1-bm-1"]
    error_message = "cli-baremetal must have one baremetal worker"
  }
  assert {
    condition     = scaleway_baremetal_server.worker["cli1-bm-1"].offer == "fr-par-2/44444444-4444-4444-8444-444444444444"
    error_message = "baremetal worker must use the hourly offer lookup"
  }
  assert {
    condition     = scaleway_ipam_ip.baremetal["cli1-bm-1"].address == "172.16.0.41" && scaleway_ipam_ip.vm["cli1-cp-1"].address == "172.16.0.11"
    error_message = "unexpected cli-baremetal addresses"
  }
  assert {
    condition     = one(scaleway_baremetal_server.worker["cli1-bm-1"].private_network).id == "fr-par/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    error_message = "baremetal worker must join Stack A's Private Network"
  }
}

run "overrides_without_code_change" {
  command = plan
  variables {
    lab_name               = "cli2"
    profile                = "cli-baremetal"
    control_plane_type     = "DEV1-L"
    worker_count           = 1
    worker_type            = "DEV1-M"
    baremetal_worker_count = 2
    baremetal_offer        = "EM-B112X-SSD"
  }

  assert {
    condition     = keys(scaleway_instance_server.vm) == ["cli2-cp-1", "cli2-w-1"] && scaleway_instance_server.vm["cli2-cp-1"].type == "DEV1-L" && scaleway_instance_server.vm["cli2-w-1"].type == "DEV1-M"
    error_message = "type/count overrides not applied"
  }
  assert {
    condition     = keys(scaleway_baremetal_server.worker) == ["cli2-bm-1", "cli2-bm-2"] && data.scaleway_baremetal_offer.worker[0].name == "EM-B112X-SSD"
    error_message = "baremetal overrides not applied"
  }
}

run "ha_vm_single_cp_override" {
  command = plan
  variables { control_plane_count = 1 }

  assert {
    condition     = keys(scaleway_instance_server.vm) == ["ha1-cp-1", "ha1-w-1", "ha1-w-2"]
    error_message = "control_plane_count override not applied"
  }
}

run "more_cps_than_reserved_addresses_rejected" {
  command = plan
  variables { control_plane_count = 5 }
  expect_failures = [data.scaleway_vpc_private_network.mgmt]
}

run "even_cp_count_rejected" {
  command = plan
  variables { control_plane_count = 2 }
  expect_failures = [var.control_plane_count]
}

run "lab_name_mgmt_rejected" {
  command = plan
  variables { lab_name = "mgmt" }
  expect_failures = [var.lab_name]
}

run "unknown_profile_rejected" {
  command = plan
  variables { profile = "gpu" }
  expect_failures = [var.profile]
}

run "foreign_project_rejected" {
  command = plan
  variables { project_id = "77777777-7777-4777-8777-777777777777" }
  expect_failures = [data.scaleway_vpc_private_network.mgmt]
}

run "zone_outside_region_rejected" {
  command = plan
  variables { zone = "nl-ams-1" }
  expect_failures = [data.scaleway_vpc_private_network.mgmt]
}

run "worker_range_overlapping_cp_addresses_rejected" {
  command = plan
  variables { worker_hostnum_base = 12 }
  expect_failures = [data.scaleway_vpc_private_network.mgmt]
}

run "baremetal_without_ssh_key_rejected" {
  command = plan
  variables {
    profile     = "cli-baremetal"
    ssh_key_ids = []
  }
  expect_failures = [data.scaleway_vpc_private_network.mgmt]
}

run "malformed_dns_server_rejected" {
  command = plan
  variables { dns_servers = ["1.1.1.1\nDNSStubListener=no"] }
  expect_failures = [var.dns_servers]
}

run "valid_dns_servers_rendered_as_data" {
  command = plan
  variables { dns_servers = ["1.1.1.1", "9.9.9.9"] }

  assert {
    condition     = strcontains(yamldecode(scaleway_instance_server.vm["ha1-cp-1"].cloud_init).write_files[0].content, "DNS_SERVERS=\"1.1.1.1 9.9.9.9\"")
    error_message = "dns_servers not rendered into node.env"
  }
}
