# WP9.17 native coordination proof

Run the disposable loopback API fixture with local envtest binaries. The proof was run with Kubernetes v1.35.0 and etcd 3.6.6. It uses synthetic identities, disposable TLS, and the fixture's permissive authorization policy.

```bash
KUBEBUILDER_ASSETS=/path/to/envtest/bin python3 -B tests/test_wp917_primitives.py
```

- Deterministic management-scoped identities and atomic creation rejected the second namespace claiming the same synthetic asset key or canonical endpoint. Real asset attestation, identity rotation and endpoint-alias ownership remain to be qualified.
- A Lease retained its holder after expiry. Lease and target-object compare-and-set rejected stale resourceVersions. Recovery still needs authority and positive quiescence.
- A permitted stale-epoch client with a fresh resourceVersion could still write. An already dispatched subprocess representing a host effect completed after the Lease changed. Any implementation must fence those channels independently.
- An unrelated namespace write succeeded while the Lease was held. Proving independent **CAPI** reconciliation requires the pinned provider/controller fixture. The test only proves API behavior.

This test exercises storage and authorization boundaries. It does not hand a cluster or host to a successor. Keep shared lifecycle mutations gated while proving who can reserve assets and endpoints, how previous API credentials and reconciliation effects are fenced, how to verify host quiescence, and how to recover epochs after management restore. Reuse scoped credentials, native controller ownership and the existing UID-bound recovery evidence as candidates for each channel.

A companion disposable Kind smoke test ran the digest-pinned CAPI v1.14.4 core controller with the pinned cert-manager bundle. It used the ByoCluster schema from BYOH `a2e4289813cf5392f9383deb246aea7ab608a63a` with the contract label from `config/crd/kustomization.yaml`. With the same inert Lease held, the fixture changed provider readiness on two synthetic Clusters named `fixture` in distinct namespaces. CAPI set `status.initialization.infrastructureProvisioned` on both and left the Lease unchanged. The fixture supplied infrastructure status directly. Native BYOH claim progression, actual remote host effects and fencing of operation-triggered CAPI reconciliation still require separate qualification.
