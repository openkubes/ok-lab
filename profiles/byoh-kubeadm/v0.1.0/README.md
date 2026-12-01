# BYOH kubeadm ClusterClass v0.1.0

`make provision-plan INVENTORY=/path/to/nodes.json CLUSTER=/path/to/cluster.yaml`
validates the inputs offline and prints a private plan plus the namespaced profile objects.
It uses Python with PyYAML, which is also used by the lab's existing workload tests.
The plan contains host addresses and identity references. It does not enroll, apply, or
authorize anything.

The inventory is the existing hostname-keyed nodes mapping, in JSON or YAML. Each entry
provides `private_ip` (an IP address or DNS name), the expected host `machine_id`,
and either a single `role` or a `roles` list of distinct values from `control-plane`
and `worker`. A plain UUID in the existing `id` field is accepted
as an expected machine identity. Opaque inventory asset IDs need an explicit `machine_id`.
`pool` defaults to the requested pool. Use `reserved: true` to exclude a host. Extra
inventory fields are not carried into the plan. Inventory claims still require independent
SSH host-key and machine identity verification before use.

Use a single native `cluster.x-k8s.io/v1beta2` Cluster document with an explicit name and
namespace, `spec.topology.classRef.name: openkubes-byoh-kubeadm-v0.1.0`,
`version: v1.36.6` and explicit control-plane replicas. Omit `spec.topology.workers`
for control-plane-only intent. When present, `workers.machineDeployments` must
contain 1 to 2000 entries under the pinned CAPI schema. This profile requires class
`byoh-worker` and explicit replicas for each entry. The class namespace defaults
to the Cluster namespace. Set the topology variable `hostPool` to the label value used to
commission eligible hosts and `apiEndpoint` to the external `{host, port}`. The profile
uses stacked etcd, disables automatic remediation by omitting health checks, and allows
multiple worker groups to share the same worker pool. The supported Cluster shape includes
only `metadata.name` and `metadata.namespace`, optional native `spec.clusterNetwork` and
the topology fields described above. Paused intent, authored metadata customizations,
rollout and health-check overrides, and MachinePools are rejected.

The plan reports each role's eligible capacity and verifies that the two roles can be
filled using distinct hosts. The role counts can overlap. Independent eligibility labels
allow a host to match both native selectors. BYOH takes the first free matching host and
does not optimize across roles. A feasible inventory can stall if BYOH claims a
dual-eligible host for a role with other choices.

## Mandatory WP2 integration gate

Before applying any Cluster, verify that no reserved or foreign hosts match its
effective BYOH selectors. For the initial qualification run, verify that the effective
control-plane and worker selectors match disjoint sets of hosts. Block the apply if
these checks fail. Live overlapping eligibility remains disabled until the pinned
BYOH provider passes an adverse claim-order test. Native BYOH remains the only
allocator. The subsequent provisioning work package uses the existing HA
ClusterResourceSet mechanism for early Cilium bootstrap.

## Fresh provisioning and readiness (WP2, lab only)

Run the offline plan first. When live provisioning is separately authorized, use
the same inventory and intent with the existing management plane and administrator
SSH pins:

```sh
make provision INVENTORY=/path/to/nodes.json CLUSTER=/path/to/cluster.yaml \
  MGMT_KUBECONFIG=/path/to/management.kubeconfig MGMT_CONTEXT=your-context \
  MGMT_API=https://management.example.test:6443 MGMT_CA_SHA256=your-ca-pem-sha256 \
  KNOWN_HOSTS=/path/to/known_hosts AGENT_DIR=/path/to/verified-agent-bundle
```

Use an existing dedicated workload namespace with exclusive lifecycle write
access for the authorized operator and controllers. The API endpoint and
independent CA hash must be pinned before the run. Management CAPI, KCP, and
CABPK must already be v1.14.4, with ClusterTopology enabled on core and KCP.
The BYOH deployment and eligible hosts must use the HA controller and agent
locks. The external workload endpoint must already be configured and listening.
Fresh provisioning requires exactly one IPv4 network CIDR for pods and one
for services. The ranges must be disjoint. Use a pod prefix from /8 through /24,
with enough /24 node networks for the requested replicas, and a service prefix
from /12 through /28. Choose ranges that also avoid your underlay and other routed
networks. The pinned Cilium render uses Kubernetes IPAM and requires the kubeadm
kube-proxy add-on, with Cilium kube-proxy replacement disabled. Readiness requires
the kube-proxy DaemonSet to be ready on every requested Node.

Enroll and configure the eligible hosts beforehand. Use the existing
`lib/byoh_grants.py` per-host Roles and `lib/byoh_enroll.py` plan, stage, start,
CSR check and revoke actions. These commands accept explicit context, namespace,
host, address, agent lock values, and SSH pins. Supply `--machine-id` for the
provider-neutral enrollment path. Keep CSR approval a separate manual decision.
WP2 verifies that registered agents have the locked installer-enabled
configuration, expected machine identity, and revoked bootstrap credentials.
It reuses the HA supervised grants watcher and verified revocation. It leaves
managed grants for excluded hosts alone.

`make provision` requires a typed approval tied to the submitted intent digest.
It creates only the versioned profile, scoped Cilium resources, and native
Cluster intent, and writes placement labels to the verified hosts. The pinned
HA ClusterResourceSet is the only installer. It is present before Cluster creation
so it can reconcile as soon as the initialized workload API answers with valid
TLS, before the workflow waits for Ready Nodes. The namespace must start free
of other provisioning objects and automatic remediation. The workflow checks
the actual namespace selectors again before creating the Cluster.

The final gate checks the requested control-plane and individual worker
replicas, workload Node and BYOH claim identities, healthy etcd, the Cilium
binding and pinned controller images, Ready Cilium and CoreDNS, and revocation
of temporary host Secret access. It verifies UID-bound controller ownership from each Machine to its
KubeadmControlPlane or through its MachineSet to its MachineDeployment. The
Machine, ByoMachine and Node must carry the same nonempty provider ID. The
pinned CAPI Machine NodeRef supplies the Node name. The evidence records the
Node's own UID. The private run directory contains the
authorized intent, profile hashes and identity/readiness outcome. The generated
workload credential stays in the temporary directory. An existing Cluster or
recorded partial run blocks automatic retry. Review the recorded outcome and
any remaining grants before another operation.

### Functional qualification plan

1. Use the approved five-host inventory to create the initial Cluster with one
   control plane and two workers. Keep the other two eligible control-plane
   hosts unallocated. Use the same ClusterClass, endpoint and inventory in all
   phases.
2. Qualify Kubernetes, Cilium, DNS and cross-node networking with a representative
   workload. Save the baseline Machine, ByoMachine, ByoHost and Node UIDs.
3. Under separately authorized lab operation, use native Cluster topology to
   increase the same Cluster to three control planes, with the same two workers.
   Reuse the per-host grant watch and revocation for bootstrap. Keep existing
   protection intact. Perform this scale-out before final protection activation
   unless a protected scaling mechanism has already been qualified.
4. Verify all previous UIDs are preserved, both new control planes use the
   intended hosts, and three etcd members are healthy. Confirm there was no
   unintended replacement. The profile keeps the pinned KCP bootstrap surge
   setting. A singleton cannot use zero surge. Compare results to the same
   readiness and identity criteria. WP2 adds no scale-out automation.
5. Qualify ClusterClass-driven Kubernetes upgrades separately. Follow with
   operator-controlled hard reset and cleanup using the existing mechanisms.
   Verify clean hosts, then repeat fresh provisioning. Host reuse automation
   is deferred.
6. Qualify additional hardening and the protection handoff in WP3.

MVP-A15 applies to varied input sizes and worker groups. MVP-A16 requires
disjoint **effective** selectors and exclusion of reserved or foreign hosts
before apply. The two live topology shapes above are qualification scenarios.
A successful WP2 run reports lab readiness. Production readiness and
protection activation require separate qualification.
