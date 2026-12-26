# BYOH node networking acceptance

The v1.2.0 BYOH bootstrap used the private inventory address for enrollment and let kubelet select its own node address. On dual-NIC guests, hostname resolution could return the masquerade uplink first. Kubernetes advertised the uplink for kubelet access and Cilium used it for VXLAN. The failure could leave both Kubernetes Nodes Ready while logs, DNS and pod traffic timed out.

The installer verifies the IPv4 from `private_ip` over the existing pinned root SSH session. It stages that address in the selected host's agent state and uses a CAPI pre-kubeadm command to set `nodeRegistration.kubeletExtraArgs` in the host's init or join configuration. kubeadm writes the flag to its normal persistent kubelet environment file. Inventory still provides one private IPv4 per host. Ubuntu cloud images include `python3-yaml` through cloud-init. Enrollment checks it explicitly on minimal images.

### Hosts with multiple interfaces and addresses

The inventory IPv4 can be on any up interface, including a secondary IPv4 on
a NIC. The check matches the exact address across all up interfaces. NIC
names, listing order, address order and the default route do not determine
`--node-ip`. The kubelet keeps the same configuration across restarts. If the
address disappears before bootstrap or a conflicting kubelet argument is
detected, provisioning stops. Kubernetes and Cilium must then advertise the
inventoried peer IPv4 for readiness to pass.

Management, Kubernetes peer traffic, storage and the default route can use
different interfaces when the host routes, firewalls and Cilium configuration
permit the required traffic. Setting `--node-ip` configures the advertised node
address. It leaves interface configuration, routing and service endpoints to
their existing configuration. Local-path storage uses the node's disk.

Guests can have IPv6 addresses alongside their inventoried IPv4. BYOH
provisions an IPv4 cluster in that case. IPv6-only inventory, IPv6 pod or
Service networks and Kubernetes Dual Stack require a separate qualification
and implementation workstream.

The provisioning gate compares Kubernetes and Cilium addresses to inventory, checks API-to-kubelet health, waits for Cilium peer health and runs the pinned networking fixture on each node. The fixture checks the pod and Service matrix, DNS over UDP and TCP, and kubectl logs, exec and port-forward. It uses a restricted temporary namespace and verifies cleanup before sealing success. The private evidence includes the failed stage if a check stops. Follow the diagnostic and continue the original authorized run. Verify ownership before removing any probe namespace left by an interrupted process.

## Founder acceptance after approval

1. Use a fresh isolated Ubuntu 24.04 management host, control plane and worker under a new installation context. On the dual-NIC control plane and worker, configure a reachable peer network and an uplink whose address appears first in hostname resolution. Record peer IPs and the competing uplink IPs. Use the existing authorized root SSH workflow and ensure the workstation, or a Linux operator host within that network, can reach the private workload API. Both the probe image and existing cluster images must be reachable from the guests.
2. Select the approved v1.2.1 CLI and authenticated runtime, follow the BYOH lesson in the Trainer, and use the native host inventory with the peer addresses. Review the provisioning approval, including the temporary networking fixture.

```sh
ok version
ok init --context byoh-v121-acceptance --inventory hosts.yaml
ok up
ok status
ok kubeconfig
```

3. Use the path reported by `ok kubeconfig` for `KUBECONFIG`. Confirm that both Node InternalIPs match the inventoried peer IPs. Save the provisioning output and the sealed `network.json` alongside the topology receipt. It must report `PASS`, verified fixture cleanup, both node UIDs, the matrix, the cross-node DNS probes and all three Kubernetes access operations. Check that the Console was absent while this gate ran.

```sh
export KUBECONFIG=/absolute/path/reported/by/ok-kubeconfig
kubectl get nodes -o wide
kubectl get ciliumnodes -o wide
kubectl get --raw=/readyz
```

4. On the fresh acceptance hosts, check the `--node-ip` value in `/var/lib/kubelet/kubeadm-flags.env`. Restart each kubelet one at a time during the acceptance window and check both InternalIPs, the two kubelet health paths and Cilium after each restart. After the dual-NIC run, repeat installation on a single-NIC topology to confirm the same workflow and compare the results. A fixture with an inventory IP absent from the trusted guest must stop before kubeadm.
5. On the accepted workload cluster, install the separately approved default Console Helm chart. The qualified OCI chart takes no custom values. Watch the original migration and check that all pods are Ready, the Console discovers Local Cluster, login works and Resource Explorer lists resources.

```sh
helm install ok-console oci://ghcr.io/openkubes/charts/ok-console \
  --version 0.1.0 --namespace openkubes --create-namespace --wait --timeout 10m
kubectl -n openkubes get pods
kubectl -n openkubes logs deploy/ok-console-console -c migrate
```

Use a default StorageClass that can bind the Console PostgreSQL PVC. Preserve TLS and NetworkPolicy during qualification. The founder's fresh install is the release acceptance evidence, alongside the offline and hosted regressions.
