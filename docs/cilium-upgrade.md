# Cilium upgrade procedure

## Why
The locked transition pairs Kubernetes v1.36.6 to v1.37.2 with a Cilium
upgrade from 1.20.5 to the explicitly accepted 1.21.0-pre.4. The upstream
compatibility tables for those versions include Kubernetes 1.36 and 1.37,
respectively. This is an experimental path. The BYOH preflight requires the
pinned agent and operator digests and `OKX_CILIUM_PRERELEASE=1.21.0-pre.4`.
Changing to a different Cilium release requires reviewing and updating the pins.

## Secret access in the authenticated BYOH runtime

The pinned BYOH renders disable Cilium TLS Secret synchronization and restrict
policy Secret reads to the dedicated `cilium-secrets` namespace. The Cilium
operator has no Secret permissions. BYOH uses the Kubernetes network and
NetworkPolicy datapath. The shipped profiles do not enable Cilium Gateway API,
Ingress, or TLS interception policies that depend on synchronization.

The protected Kubernetes upgrade checks the Cilium identities and effective
Secret permissions on the workload API before granting access or changing the
cluster. An unsafe or unverifiable installation stops. Have the cluster
administrator review existing Cilium configuration and RBAC under its original
ownership model. An additive apply by itself can leave older namespaced RBAC
grants in place.

## Remediate an existing installation that fails the Secret-access check

1. Select the affected installation and verify the workload TLS endpoint and
   cluster identity. Export its workload kubeconfig to a private file with
   `ok kubeconfig --cluster <workload> --output <private-path>`. Use this explicit
   kubeconfig for all workload API commands. Review whether the cluster uses
   Cilium TLS interception, Ingress or Gateway API features that rely on Secret
   synchronization before changing permissions. Resolve those dependencies first.
2. Use the existing Cilium owner and its established change process. For an
   OpenKubes ApplyOnce installation, reconcile the narrow manifest differences
   against live resources as the workload administrator. Preserve the existing
   ClusterResourceSet, its binding, chart version and image digests. For an
   existing Helm or GitOps installation, make the equivalent change in that
   owner's source and reconcile through it. The Helm settings are
   `tls.secretSync.enabled=false` and
   `tls.readSecretsOnlyFromSecretsNamespace=true`.
3. Remove `secrets` from the core API resource list of ClusterRole
   `cilium-operator`. Preserve the other resources and verbs in that rule.
   Remove the obsolete `cilium-operator-tlsinterception-secrets` RoleBinding and
   Role in namespace `cilium-secrets` after confirming their ownership and
   subjects. Retain the Cilium agent's read-only binding in `cilium-secrets`.
   Inspect any other grants to the two service accounts, including inherited
   group, wildcard and name-scoped grants. Remove conflicting grants through
   the owner of the binding or authorization policy.
4. Ensure `kube-system/cilium-config` has `enable-policy-secrets-sync` set to
   `"false"` or absent, `policy-secrets-only-from-secrets-namespace` set to
   `"true"`, and `policy-secrets-namespace` set to `cilium-secrets`. Reconcile
   or restart the `kube-system/cilium-operator` Deployment through its existing
   owner, then wait for the operator and agent rollout status to be healthy.
   Verify workload connectivity before proceeding.
5. In the verified named context, rerun
   `ok upgrade check --cluster <workload> --kubernetes-version <target>`.
   Confirm the technical result includes `Cilium Secret access verified on the live workload API`.
   Any remaining Secret-access failure holds the upgrade. A first read-only check
   can also report that the upgrade's drainer and netcheck fixtures are absent.
   The supported `ok upgrade run` creates those fixtures under the normal
   authorization and repeats the Cilium check before upgrade writes.

## Order
Cilium first, on Kubernetes v1.36.6 (1.21 also lists 1.36), verified on its own; the Kubernetes upgrade is a
later, separate gate. Cilium upgrades and rolls back one minor at a time (1.20 ↔ 1.21).

## Lock (offline gate for 1.21.0-pre.4)
`scripts/mgmt/cilium-1.21.0-pre.4.lock`: chart URL and sha256 (helm.cilium.io index digest = sha256 of the
downloaded .tgz), the agent and operator images with the chart's digests, and the files below with their sha256.
- `clusters/ha1/cni/cilium-values.yaml` — the shared 1.20.5 values, including the TLS settings above.
- `clusters/ha1/cni/cilium-1.21.0-pre.4/upgrade-values.yaml` — the pins. `helm template` cannot see the installed
  release and would otherwise apply the 1.21 defaults for new deployments (BPF masquerading, BPF host routing):
  `upgradeCompatibility: "1.20"`, `bpf.masquerade: false`, `bpf.hostLegacyRouting: true` (verify iptables masquerading and legacy host routing with
  `cilium-dbg status`) and `maxUnavailable: 1`.
- `clusters/ha1/cni/cilium-1.21.0-pre.4/cilium.yaml` — the render; byte-identical for `--kube-version` v1.36.6 and
  v1.37.2; the same object set as the hardened 1.20.5 render.
- `clusters/ha1/cni/cilium-1.21.0-pre.4/preflight.yaml` (+ `preflight-values.yaml`) — the image pre-pull.

The example assumes no mutual authentication, ClusterMesh, Gateway API, L7 or
`toServices` policies, CiliumNodeConfig, or custom CNI configuration. Review the
upstream upgrade notes against your workload before proceeding. `tests/test_cilium_upgrade.py` checks the
lock, the pins, the shared base values and object set, and re-renders from the verified chart when it is cached
(`$OK_LAB_ARTIFACTS/cilium-1.21.0-pre.4.tgz`).

## ClusterResourceSet and operator responsibilities
- **Install:** the ClusterResourceSet `ha1-cilium` (strategy `ApplyOnce`) applied the ConfigMap `ha1-cilium` (the
  1.20.5 render) once, at bootstrap. It is not a Helm release (no release Secrets): `helm upgrade/rollback` do not
  apply.
- **Upgrade and rollback:** only the operator, by server-side apply of a locked render (field manager
  `ok-lab-cilium`). The CRS and its ConfigMap stay on the 1.20.5 bootstrap render during the experiment.
- **Why the CRS cannot put 1.20.5 back** (CAPI v1.14.4, `core/reconcilers/clusterresourceset`): an `ApplyOnce`
  resource is applied again only while its binding entry is not `applied`; the content hash is ignored. Even then
  it only **creates** objects and ignores AlreadyExists — it never updates an existing DaemonSet, Deployment or
  ConfigMap. `strategy` and `clusterSelector` are immutable (admission webhook).
- **What could still re-apply 1.20.5:** a deleted Cilium object (the CRS would recreate it from the 1.20.5 render if
  its binding were reset), a deleted binding or CRS combined with missing objects, or another CRS selecting ha1
  (e.g. one created with `Reconcile`). Hence: never delete Cilium objects (apply only, no prune), never touch the
  CRS, its binding or its ConfigMap during the window, never add a CRS in `ha1`.
- **Check:** `scripts/mgmt/remote.sh cilium-ownership ha1` (read-only, `lib/cilium_ownership.py`) before and after
  each Cilium step: exactly one CRS selects ha1 (`ha1-cilium`; matchExpressions count as selecting), ApplyOnce,
  only the ConfigMap `ha1-cilium`, applied in the binding, holding a locked render, every object of that render
  present in the workload cluster, running images locked. Any FAIL stops the step.

## Live steps (each separately approved; stop on any failed check)
1. Baseline: `cilium-ownership ha1` PASS; DaemonSet and operator Ready (5/5, 1/1); `cilium-dbg status` on every agent;
   API `/readyz` through HAProxy; Node and Machine UIDs (`hack/inplace/uids.py snapshot`); the connectivity and
   policy regression workload.
2. Pre-flight: apply `cilium-1.21.0-pre.4/preflight.yaml` (sha256 checked against the lock) to pre-pull the pinned
   images on all five nodes; wait until it is Ready on every node; delete exactly its objects.
3. Upgrade: `kubectl apply --server-side --field-manager=ok-lab-cilium --force-conflicts -f
   clusters/ha1/cni/cilium-1.21.0-pre.4/cilium.yaml` (sha256 checked against the lock immediately before) with the
   workload kubeconfig and its context named. The agents roll one node at a time.
4. Watch per node: the agent pod restarts once, Ready, `cilium-dbg status` OK (Tunnel/vxlan, Host Legacy,
   Masquerading IPTables), `cilium-health` all nodes reachable, connectivity probe, API `/readyz` continuous,
   HAProxy 3 active.
5. Post: operator and agents on the locked 1.21 digests, `cilium-ownership ha1` PASS, UIDs unchanged, regression
   suite PASS, `preflight.sh v1.37.2` Cilium check PASS with `OKX_CILIUM_PRERELEASE=1.21.0-pre.4`.

## Recovery
Forward fix on the same version first. Rollback to 1.20.5 (separate approval): pre-pull the 1.20.5 images, then
server-side apply of the locked `clusters/ha1/cni/cilium.yaml` (scripts/mgmt/cilium-1.20.5.lock) with the same field
manager; `cilium-ownership ha1` before and after. That render keeps the chart default `maxUnavailable: 2` (two agents
at a time; it is the bootstrap render and is not changed). Cilium supports the rollback for one minor; if 1.21-only features
had been enabled they must be disabled first (none are in the render). No Node, Machine or VM is ever replaced for a
CNI problem.
