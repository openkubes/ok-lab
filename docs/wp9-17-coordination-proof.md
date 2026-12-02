# WP9.17 native coordination proof

Run the disposable loopback API fixture with local envtest binaries. The proof was run with Kubernetes v1.35.0 and etcd 3.6.6. It uses synthetic identities, disposable TLS, and disposable RBAC identities.

```bash
KUBEBUILDER_ASSETS=/path/to/envtest/bin python3 -B tests/test_wp917_primitives.py
```

- Deterministic management-scoped identities and atomic creation rejected the second namespace claiming the same synthetic asset key or canonical endpoint. Real asset attestation, identity rotation and endpoint-alias ownership remain to be qualified.
- A Lease retained its holder after expiry. Lease and target-object compare-and-set rejected stale resourceVersions. Recovery still needs authority and positive quiescence.
- A permitted stale-epoch client with a fresh resourceVersion could still write. An already dispatched subprocess representing a host effect completed after the Lease changed. Any implementation must fence those channels independently.
- An unrelated namespace write succeeded while the Lease was held. Proving independent **CAPI** reconciliation requires the pinned provider/controller fixture. The test only proves API behavior.

This test exercises storage and authorization boundaries. It does not hand a cluster or host to a successor. Keep shared lifecycle mutations gated while proving who can reserve assets and endpoints, how previous API credentials and reconciliation effects are fenced, how to verify host quiescence, and how to recover epochs after management restore. Reuse scoped credentials, native controller ownership and the existing UID-bound recovery evidence as candidates for each channel.

A companion disposable Kind smoke test ran the digest-pinned CAPI v1.14.4 core controller with the pinned cert-manager bundle. It used the ByoCluster schema from BYOH `a2e4289813cf5392f9383deb246aea7ab608a63a` with the contract label from `config/crd/kustomization.yaml`. With the same inert Lease held, the fixture changed provider readiness on two synthetic Clusters named `fixture` in distinct namespaces. CAPI set `status.initialization.infrastructureProvisioned` on both and left the Lease unchanged. The fixture supplied infrastructure status directly. Native BYOH claim progression, actual remote host effects and fencing of operation-triggered CAPI reconciliation still require separate qualification.

## Minimum authority and recovery boundary

The development profile should use one management-wide operation record held by an explicitly authorized operator. A successor needs a new, incremented authority value and an explicit recovery decision. Preserve the predecessor's identity, sealed scope and unresolved write references until recovery completes. An expired holder remains unresolved. A restored management database must be treated as unresolved until the operator reconciles its authority with surviving host and workload evidence. A restored counter alone cannot prove monotonicity.

| Effect channel | Candidate enforcement and required recovery proof |
| --- | --- |
| Direct API writes | Give each run a distinct principal and a narrowly scoped, explicitly revocable binding. After removal, check effective denial for the actual principal and every allowed mutation in scope. Preserve and fence recorded in-flight writes using object UID/resourceVersion tests. For creates, require deterministic names and a positive create reconciliation or a durable collision fence. A standing administrator credential cannot qualify as a revocable run principal. |
| Operation-triggered CAPI reconciliation | Keep CAPI running. Stop new writes for the predecessor, reconcile the exact accepted parent generation through its UID-owned descendants, including pending deletes, claims and hooks, and verify an operation-specific terminal state. An unchanged parent snapshot or a generic Ready condition is insufficient. A delayed reconcile that can still change an authoritative object keeps recovery unresolved. Prove this in the two-cluster fixture before enabling transfer. |
| SSH and BYOH agent effects | Revoke forward dispatch rights and verify effective denial. Reconcile already dispatched work against sealed host IDs, operation receipts and actual host unit or process state. Existing run-specific systemd units help prove completion for the in-place executor. SSH disconnect, grant expiry and API RBAC revocation give no proof that an already started effect has finished. Untagged or ambiguous work leaves the operation unresolved. |

## Reservation proof and remaining trust input

A management administrator must provide a stable, opaque asset identifier from the authoritative asset inventory or attested provisioning records. The existing pinned SSH key and machine ID bind the current installation to that authority record. They are unsuitable as the stable key because both can change after reprovisioning. Resolve the enrolled identity through that record and reject unknown or conflicting bindings before enrollment. Endpoint reservations need the analogous authority record for the network/routing domain and actual listener, so different DNS aliases or IP spellings for one listener reserve the same key. DNS responses alone do not prove ownership or permanence. The fixture supplied synthetic authority mappings and did not verify physical inventory or network ownership.

Use a coordination-namespace object per deterministic authority key. Atomic creation selects one owner across workspaces. Bind it to the verified namespace UID and the enrolled host or workload Cluster UID once available. Transfer only after verified detach or listener release, using the original object UID and resourceVersion. Retain the reservation on failed or ambiguous verification. Exclude workload and host identities from reservation mutation. The fixture verified conflict on stale transfer and release and RBAC denial for record creation by the scoped operation principal. Kubernetes RBAC does not validate reservation payloads or restrict create by resource name. The management administrator and verification path remain trusted for canonical identity mapping and create scope.

The API fixture now uses RBAC. It tested effective denial after RoleBinding removal and modeled an already authorized PATCH with a privileged replay of the exact old request. After the target fence that replay received a conflict. The successor then wrote through its own binding. This proves the pattern for a known object, with no claim about arbitrary previously authorized writes, controller effects or remote completion.
