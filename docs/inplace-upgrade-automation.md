# In-place Kubernetes upgrade of a lab cluster: operator targets

Isolated DEV/E2E lab, one operator, experimental. **Not a statement about production readiness.**

`scripts/upgrade/upgrade.sh` puts the validated upgrade of ok-baremetal-byoh (`hack/inplace`; mechanism and recovery:
see the [BYOH upgrade guide](https://github.com/openkubes/ok-baremetal-byoh/blob/main/docs/inplace-upgrade.md)) behind Make targets.
It does not upgrade anything itself: every check, the per-host gate, the typed host approval and the verification are
the tooling's own scripts, run unchanged. The script adds the order of the gates, the binding of a run to its
cluster, the two upgrade grants and version patches, resume, cleanup and the evidence.

The authenticated direct Day-0 route through `ok upgrade run` presents one
cluster-wide plan in Production Mode. It still runs the native gate and binds
each CAPI-selected host patch to the reviewed UID and resourceVersion. Verified
closure revokes the original grants without a separate prompt. The individual
manual Make targets below retain their own confirmation behavior.

## Targets

| Target | What it does | Phrase |
|---|---|---|
| `make upgrade-check K8S_VERSION=vX.Y.Z` | Read-only: every prerequisite, every blocker. | - |
| `make upgrade-prepare K8S_VERSION=vX.Y.Z` | KCP `maxSurge` 0 (`remote.sh`, its own phrase; a single control plane keeps 1), drainer identity (48 h token), netcheck workload. Idempotent, recorded. | `UPGRADE-PREPARE <lab> <version>` |
| `make upgrade K8S_VERSION=vX.Y.Z` | Opens the window; all gates; control-plane grant and version patch. Again after the last control plane: all gates; worker grant and version patch. | `UPGRADE <lab> <version>`, later `UPGRADE-WORKERS <lab> <version>` |
| `make upgrade-host K8S_VERSION=vX.Y.Z HOST=<name>` | The host Cluster API selected: per-host gate, the tooling's approval, wait, verify, connectivity. | `APPROVE <host> <version>` (asked by `host-step.sh` at the terminal) |
| `make upgrade-status` | Read-only: recorded run, the Machine Cluster API selected, progress. | - |
| `make upgrade-monitor` | Read-only, own terminal: API `/readyz`, etcd and Nodes into the evidence. | - |
| `make upgrade-verify` | Final identity comparison, rollout state, guard proof, connectivity. | - |
| `make upgrade-close` | Verifies again, revokes the drainer, removes the netcheck workload, reconciles the grants. | `UPGRADE-CLOSE <lab>` |

`LAB` defaults to `ha1`. Exit codes: `0` done or ready, `1` STOP, `2` blocked (not ready), `3` nothing to do yet (a run
is in progress, Cluster API has not selected a host, a host is still running, or the closure is pending).

## Sequence

```
make upgrade-check   K8S_VERSION=v1.37.2 [CILIUM_PRERELEASE=1.21.0-pre.4]
make upgrade-prepare K8S_VERSION=v1.37.2 [CILIUM_PRERELEASE=...]
# if the check names Cilium: upgrade it by docs/cilium-upgrade.md, then upgrade-prepare again
make upgrade         K8S_VERSION=v1.37.2 [CILIUM_PRERELEASE=...]
make upgrade-monitor                                   # second terminal
make upgrade-status                                    # shows "selected by Cluster API now: <host>"
make upgrade-host    K8S_VERSION=v1.37.2 HOST=<that host>      # repeat status + host for each control plane
make upgrade         K8S_VERSION=v1.37.2               # worker grant and version patch
make upgrade-status ; make upgrade-host K8S_VERSION=v1.37.2 HOST=<that host>   # for each worker
make upgrade-verify
make upgrade-close                                     # exit 3 while a grant is usable; again after its end
```

Every changing target runs only from a committed revision of this repository (no uncommitted changes).

## ClusterClass patch upgrade example

The example topology-managed transition is Kubernetes `v1.36.6 → v1.36.7` with
Cilium 1.20.5 and containerd 2.4.2. Leave `CILIUM_PRERELEASE` unset. Both
kubeadm releases select etcd `3.6.8-0` and CoreDNS `v1.14.2`. Kubernetes
components including kube-proxy advance to `v1.36.7`.

Prerequisites after independent review and separate live authorization:

1. Publish the BYOH revision with `config/inplace/base/packages-v1.36.7.json`
   via the existing main-branch image workflow. Reproduce and pin the guard
   and extension images from that revision as usual. The default bundle
   selection remains v1.37.2 for direct-CAPI users. Select v1.36.7 explicitly
   to build this run's bundle and then roll out the existing extension step:

   ```sh
   K8S_VERSION=v1.36.7 scripts/mgmt/remote.sh inplace "$LAB" build
   scripts/mgmt/remote.sh inplace "$LAB" extension
   ```

   The build reads the live Cluster UID. The lock file must be present in
   the archived BYOH commit, and `upgrade-check` verifies the mounted bytes
   against it. A patch-review branch can build and render locally for review.
   An installable bundle requires the published, independently reproduced
   images and the existing main-branch provenance check.
2. Publish only the updated ClusterClass document in the workload namespace
   on the management cluster. Set `MGMT_KUBECONFIG`, `MGMT_CONTEXT`, and `LAB` to your explicitly verified deployment values.
   The templates keep their names and contents. The optional variable needs
   no default entry on the Cluster.

   ```sh
   python3 -c 'import json,sys,yaml; print(json.dumps(next(d for d in yaml.safe_load_all(sys.stdin) if d["kind"] == "ClusterClass")))' \
     < profiles/byoh-kubeadm/v0.1.0/clusterclass.yaml | \
     kubectl --kubeconfig "$MGMT_KUBECONFIG" \
       --context "$MGMT_CONTEXT" -n "$LAB" apply --server-side -f -
   ```

3. Use the existing targets. Initial preparation can report missing
   protection after selecting surge zero and creating the normal fixtures.
   Check that KCP has reconciled surge zero and is stable before protection.
   Resolve any other blocker before opening the upgrade window.

   ```sh
   make upgrade-prepare LAB="$LAB" K8S_VERSION=v1.36.7
   make protect LAB="$LAB"
   make upgrade-check LAB="$LAB" K8S_VERSION=v1.36.7
   make upgrade LAB="$LAB" K8S_VERSION=v1.36.7
   make upgrade-status LAB="$LAB"
   # Set SELECTED_HOST to the host reported by upgrade-status.
   make upgrade-host LAB="$LAB" K8S_VERSION=v1.36.7 HOST="$SELECTED_HOST"
   # Repeat status and host for each control plane. Then release the workers.
   make upgrade LAB="$LAB" K8S_VERSION=v1.36.7
   make upgrade-status LAB="$LAB"
   make upgrade-host LAB="$LAB" K8S_VERSION=v1.36.7 HOST="$SELECTED_HOST"
   # Repeat status and host for each worker.
   make upgrade-verify LAB="$LAB"
   make upgrade-close LAB="$LAB"
   ```

The protected path requires a stable control plane (one, or three and more) and one
topology worker group. For HA, preparation sets `inPlaceControlPlane=true` on that
Cluster. A single control plane keeps surge one (see below). The control-plane grant precedes the single native topology
version write, which also places a run-bound hold on the worker topology.
The worker grant precedes removal of that hold after all control planes pass
verification. CAPI writes the generated KCP and MachineDeployment versions.
The recorded topology scope must still match when each patch is built. A
resourceVersion conflict stops the command. On a new invocation, the workflow
validates the same approved scope and grant again.
The existing guard, host approvals, backup, package, identity, RBAC, and
network gates apply throughout. Close follows the existing grant expiration
rules. Record the containerd versions and the etcd, CoreDNS and Cilium
images before and after qualification and compare them to the baseline.

## Extension routing (both protection modes)

Cluster API asks the in-place extension only for Machines in a namespace that its ExtensionConfig selects. Elsewhere,
or with `InPlaceUpdates` off, it replaces Machines without asking. Since BYOH v1.3.0 the ExtensionConfig names the
workload namespaces (`kubernetes.io/metadata.name In [...]`), not the Guard label. A workload with `protection: none`
is therefore routed exactly like a protected one, and no unnamed namespace is. The Guard stays optional.

The route follows the lifecycle:
- A standalone management bootstrap installs the ExtensionConfig with its own system namespace only. No workload is
  routed yet.
- Day-0 workload setup adds its namespace, in both protection modes. It keeps every namespace already routed (a
  compare-and-swap patch), so a second workload on the same management does not unroute the first.
- The OKLab rollout step does the same for its lab. A re-run writes nothing. A failed lookup writes nothing; a
  confirmed absent ExtensionConfig is only created, never written over one that appeared meanwhile.
- Workload teardown keeps the namespace and its route. A route to a namespace without Machines has no effect.
- An older installation that routes by the Guard label keeps it at workload setup. The rollout of a v1.3.0 extension
  converts it to a name route of every protected namespace plus its lab. An older bundle never replaces a live name
  route.

Readiness, and the gates before every version change (also on resume), require:
- the ExtensionConfig routes by namespace name (or, older source, by the Guard label); a cluster-wide, NotIn or other
  selector is refused;
- the API server selects the workload namespace with that selector;
- the ExtensionConfig is Discovered from the expected service with exactly the three in-place hooks;
- no other registration serves those hooks;
- `InPlaceUpdates` is on for both controllers, and `RuntimeSDK` on core.

With an older Guard-label route, only protected namespaces are routed, so existing protected HA routing keeps
working, also with several protected workloads. With `protection: none` it blocks.

## Single control plane

The same targets upgrade a cluster with one control plane. KubeadmControlPlane admission rejects `maxSurge` 0
below three replicas, so a single control plane keeps `maxSurge` 1. It is updated in place, not replaced, when all
of the following hold. Readiness checks each of them, preparation stops before it writes anything, and the gates
check them again right before each version change, also on resume:

- The extension is routed to the namespace (above).
- The pinned BYOH tooling declares `# OKX_SINGLE_CONTROL_PLANE: v1`. That extension commit allows only an in-place
  update for the only control-plane Machine. This also applies when it declines the change: Cluster API then blocks
  the rollout visibly instead of replacing.
- The management KubeadmControlPlane controller runs exactly the A1 image of `tools.env KCP_A1_LOCK`. A1 updates a
  single replica in place when the extension allows no Replace.
- `maxSurge` is 1 and no surge-zero intent is set.
- The Machine is eligible for an in-place update. A1 replaces it without asking the extension when KubeadmControlPlane
  `rollout.after` is set, when its certificates fall within `rollout.before` (plus one day for the run), or when it
  carries a delete or remediate annotation.

Preparation never writes surge zero for a single control plane.

The workload API is unavailable while the only control plane restarts. The run reads the agent from
management, then requires, in this order:

1. the workload `/readyz`;
2. VERIFY PASS and the static pods;
3. the original kube-system UID, the same etcd members and etcd health.

Only then does it release the workers. If the API does not return within the host wait, the run stops (exit 3) and
no worker is approved. Two control planes are refused, because restarting one loses etcd quorum.

The checks are the same with and without the Guard. The limits of `protection: none`:
- Nothing on the API server enforces the conditions above between the checks. If someone changes the routing, the
  gates, `rollout.after`/`rollout.before` or the annotations during a run, Cluster API may scale up a replacement.
- A replacement needs a spare host. On isolated hosts (interim condition HR-1) it stays pending and the original
  control plane keeps running. With the Guard, the deletion of the original is denied as well.
- HA workers and HA control planes are replaced where the extension declines, as Cluster API does without the
  Guard.

## What a run is bound to

The direct-management path requires locked BYOH tooling that provides the direct
API health gate. It matches every live control-plane Node to its approved
address, checks the authenticated workload listener, and checks each control
plane directly using the same CA and workload identity. The upgrade journal
binds the endpoint health mode and backend set. Gateway-based runs use their
existing HAProxy gate. A lock with older BYOH tooling still blocks
direct-management writes at B-1.

Installer-authenticated OKLab uses the operator tooling from the frozen
in-place bundle. The extension lock selects the operator tooling and the
package manifests. The signed runtime, lock digests and frozen file manifest
must agree. Development source workflows continue to verify the locked Git
tree. Run 8 qualification requires rebuilding the affected bundle with the
approved direct-capable pin.

When a run begins it records the Cluster UID, the UIDs of the KubeadmControlPlane and MachineDeployment, every host
with the UIDs of its ByoHost, ByoMachine and Machine, the management server and CA, the tooling commit with a digest
of its file list, and the sha256 of the guard and extension locks. Every later command compares all of it. The order
of the hosts is **not** part of it: `upgrade-check` prints a preview, Cluster API decides.

The tooling is taken with `git archive` from the commit named by the in-place locks, which must match the sha256 that
`tools.env` pins, and every file is compared with that commit before each command. No environment variable replaces
the tooling, `kubectl`, `remote.sh` or `bin/lab`. The log records the sha256 of the repository scripts, of every
tooling file and of the executables found in `PATH`, and the image IDs the guard and extension pods run; those must
be the images of the locks.

## Gates before every version change

Both version changes (control planes, workers) are preceded by all of their gates **at that moment**, on the first
attempt and on every resume:

- guard and extension run the locked images; no host Role has a Secret rule, and the API server denies every host
  identity every Secret of the namespace; the package lock is the one the extension serves;
- no ByoHost carries an approval annotation that this run did not write;
- control planes: `preflight.sh` READY (compatibility, etcd, Cilium) and an idle cluster; workers: every control
  plane verified again now (its request and status, its three static pods, `host-step.sh verify`);
- `negative-tests.sh`: the guard denies every case, and at least one case ran;
- connectivity (below) and the backup (below).

A target that is already at the new version without the run's record is adopted only if the run recorded its intent
for that object, its patch is in the evidence and its claimed grant is on the API server; then phrase
`UPGRADE-RECOVER <lab> <version>` and a health check. Otherwise it is a change from outside and nothing continues.

## Hosts

`make upgrade-host` authorizes the host whose Machine Cluster API is updating now. Another `HOST` is refused with the
name of the selected one; before a selection it exits 3. The reviewed identities (ByoHost UID and resourceVersion,
ByoMachine UID, Machine UID, Node) are stored before the approval. The upgrade counts only if the in-place request
names exactly this Cluster, Machine, ByoMachine and Node, and its status belongs to that request. A leftover approval
annotation or a status of an earlier cluster never counts. Control planes additionally need their three static pods
Ready at the target; an empty list is not a pass.

## Connectivity

`netcheck.sh` is accepted only with exact coverage: one Ready echo, allowed and denied pod on every Node, and exactly
one PASS line for every client class, client Node and target (for five Nodes: 70 per mode). In policy mode every
denied client must also show a dropped connection (`TIMEOUT`) when asked directly; an exec or API error is not a
denial. The open check must be a result of this run: if the policies already exist, they are removed for it and
applied again. Each result is stored under the operation it belongs to, with its sha256 in the state.

`NETCHECK_CONCURRENCY` accepts 1 through 16 and defaults to 1. For example,
`make upgrade-run LAB="$LAB" K8S_VERSION="$K8S_VERSION" NETCHECK_CONCURRENCY=4`
runs up to four matrix probes at a time when the pinned BYOH tooling supports it.
The runner emits results in matrix order. Every existing invocation and the
additional serial denied-Service checks still run. With an older tooling pin,
a value above 1 stops before any mutation. The commit, image and tooling
provenance gates continue to apply.
With the WP1 runner, a denial requires the pinned agnhost timeout and
kubectl's matching remote exit status. Exec-stream errors, incomplete
results and connection refusals fail the denied probe. A successful connect
requires the exact in-container acknowledgment and exit status 0. Benchmark
serial and parallel probes on the same stable cluster before opening an
upgrade window. Report runner wall time for the complete netcheck invocation.

On a stable five-node qualification cluster, run the standalone benchmark
from the lab checkout after authorizing its temporary fixtures. Set `HI` to
the pinned BYOH checkout's `hack/inplace` directory, `WP1_BYOH_REV` to its exact
published revision, and `evidence` to a private directory outside Git. Use
the verified management kubeconfig and context and the Cluster UID from the
completed provisioning checkpoint.

```sh
MGMT_KUBECONFIG="$MGMT_KUBECONFIG" MGMT_CONTEXT="$MGMT_CONTEXT" \
  NS="$NS" CLUSTER="$CLUSTER" CLUSTER_UID="$CLUSTER_UID" \
  HI="$HI" WP1_BYOH_REV="$WP1_BYOH_REV" evidence="$evidence" \
  bash scripts/upgrade/standalone-network-benchmark.sh
```

The gateway-verified identity resolver supplies the endpoint and decoded CA
pin. The benchmark checks these against the selected context before deriving
the encoded CA digest required by the pinned BYOH tools.

## Backup

The snapshot goes through the backup gate of the reset (`scripts/host-reuse/backup-gate.sh`, MR 17): private, sha256
as recorded, the workload reached only through the kubeconfig Secret owned by the Cluster's KubeadmControlPlane, the
cluster identity in the snapshot and in the data restored by `etcdutl` in a container without network. Before a
version change the run's snapshot must be the newest file and younger than one hour, or a new one is taken.

## Grants and identities

The grant is rendered by `render_grant.py` for the live Cluster and target UIDs, created with a token of
`okx-upgrade-approver` and claimed with a token of `okx-upgrade-initiator` (600 s each, each identity read back with
`kubectl auth whoami`, kept only in the command's temporary directory). Both tokens are minted by the lab's platform
administrator: the separation is technical, not personal. A create or claim whose answer is an error is judged from
what the API server holds. A usable grant of the target that this run did not create is not used and not doubled.

**A grant cannot be revoked** (the guard denies deleting or changing it); it ends at its `notAfter`
(`UPGRADE_WINDOW_HOURS`, default 6, at most 24). If a window ends during the rollout, `upgrade-host` refuses and
`make upgrade` creates a new grant (`UPGRADE-RENEW <lab> <version>`).

## Closing

`make upgrade-close`:

1. **Completed run:** the final verification runs again first. Then only the objects this run recorded (by UID) are
   removed: the drainer Secret and ServiceAccount, and the netcheck namespace. The drainer token itself must be
   rejected by the workload cluster afterwards, and the namespace must be gone.
2. **Grants:** every grant of this Cluster UID that the guard would still accept is listed, whoever created it.
   While one exists the run is `closure-pending` (exit 3), not closed, and no new run starts. Run the target again
   after the printed time.
3. **Abandoned preparation or window** (no version changed): same cleanup, outcome `abandoned-before-any-version-change`.
4. **Replaced or deleted cluster:** the run is archived locally (`UPGRADE-ARCHIVE <lab>`); no request is sent to the
   present cluster.

For a completed manual FULL run, the close command records the confirmation, verified run identity and full
verification fingerprints before requesting any deletion. It records each original fixture UID before deleting it.
After an interruption, rerun `make upgrade-close` in the same workspace. The command rechecks live identity,
health, guard denials and Secret access, then resumes UID-bound cleanup without rerunning the full network
matrix against deleted fixtures. It retains the original drainer Secret until the rejected-token observation
is durable. Closure still waits for all usable grants to expire. Missing fixtures without a recorded cleanup
intent, replaced fixtures, or changed verification evidence require reconciliation before continuing.

A run whose version patch is applied and that is not verified is never closed: it is finished host by host.

## Cilium pre-release

A Cilium that does not list the target minor blocks. A pre-release passes only when it is pinned in the tooling's
`cilium-compat.json` **and** the operator passes `CILIUM_PRERELEASE=<version>`; the acceptance is recorded and printed
by every target. No upstream support statement covers such a build. The Cilium upgrade itself is
[cilium-upgrade.md](cilium-upgrade.md).

## Upgrade and host reuse

The two exclude each other: each takes its own lock and then looks at the other's, and neither starts a changing
command while a run of the other is unfinished (`make reset` refuses while an upgrade run is not closed).
A released reset continues to block upgrade until a subsequent reprovision completes.

## Evidence

`$OKLAB_WORKSPACE/workload-<lab>/upgrade/<UTC>-<command>/log` per command, and `.../upgrade/run-<id>/` per run: UID
baseline and final comparison, preflight, guard proof, every connectivity result, snapshot output, grants with their
request and approval records, patches, per-host review and verification, closure results, `SHA256SUMS` at the end.
Evidence is written completely before the checkpoint that relies on it. If sealing fails after cleanup,
rerun `make upgrade-close` to finish sealing and record the closed checkpoint.

## Limitations and technical debt

- **Dependencies on the pinned tooling** (candidates for one focused upstream PR; mitigated here, not fixed there):
  The serial-only `netcheck.sh` pin reports any failed connection of a denied client as a denial and can pass with zero client pods.
  `host-step.sh verify` passes the static-pod check when no static pod is found; `host-step.sh approve` binds the
  annotation to the resourceVersion it reads itself. The lab preserves the pinned helper’s health checks and
  terminal prompt, and submits its approval as a patch conditional on both the reviewed ByoHost UID and resourceVersion.
- The denial signature is asked for the Service of each denied client, not for every echo pod.
- The host status start time is compared with this workstation's clock with a tolerance of five minutes; the binding
  of request and status to the Machine UID is the primary proof.
- A change of this repository's revision during a run is allowed and reported, not refused (the tooling commit and
  locks may not change).
- `maxSurge` stays 0 afterwards (the guard denies raising it); a single control plane keeps 1. The blueprint keeps its version: a later
  `make reprovision` builds that version again.
- One lab, one cluster, one operator. No multi-cluster support.
