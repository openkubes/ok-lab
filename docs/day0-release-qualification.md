# Day-0 release qualification

Use the source, artifact locks, and deployment profile selected for the release. Record their hashes with the test results. Qualify changes to enrollment, persistence, protection, reset, and retirement together when they share an identity or authorization boundary.

## Offline release gate

Run `bash tests/run.sh --release` in a fresh source export and an isolated
operator environment. A missing dependency, failed test, or skipped check
fails qualification. The plain `bash tests/run.sh` command is for development
and reports optional checks it could not exercise. Retirement revalidates the
pins against the reviewed Git checkout at runtime. The export tests exercise
that check in a disposable fixture containing the reviewed pin files.

Set `OK_LAB_BYOH_REPO` to a public companion checkout containing the pinned
commits. Run `make kustomize` in that checkout, then set `OK_LAB_KUSTOMIZE`
if the binary is elsewhere. Provide OpenTofu 1.13.9, its lock-verified provider
mirror (`TOFU_MIRROR`), Git, jq, Helm, kubectl, OpenSSL, shellcheck, and Python
3.12 or newer with PyYAML. Set `KUBEBUILDER_ASSETS` to a directory with
executable envtest `kube-apiserver` and `etcd` binaries.

Use a dedicated local Docker context (`OK_LAB_DOCKER_CONTEXT`) with the images
named in the clusterctl, host-tools and host-reuse tests. The clusterctl test
image is pinned for Linux arm64. Make the isolated scratch and artifact paths
available for container mounts. Set `OK_LAB_ARTIFACTS` to verified CAPI and
BYOH component bundles and both locked Cilium charts, with their lock-defined
names. Keep credentials, kubeconfigs, and deployment evidence outside the
source export. Record the full logs, exit codes, and process and container
inventories before, during, and after the run. Retain the separate
`bash tests/test_backend_real.sh` result for the loopback backend check.

## Integration dependencies

Use the versioned Make entry points, artifact locks and the management install,
native ClusterClass, hard reset and retirement helpers. Confirm the persistence implementation uses the fleet finalization gate after the scoped
401 and certificate checks. Require active fleet authorization for new unit
enablement, including a separate scope-bound migration authorization where
the enrollment itself is already complete. Revalidate the host certificate,
ByoHost UID, management identity, pinned SSH trust, unit digest and revocation
before enablement. Record verified old and new unit state and reconcile a
lost enable response. Preserve reset and retirement behavior and re-stage
with the unit disabled on a new enrollment.

## Local security and persistence

Use an isolated Kind
management API and two disposable Ubuntu Linux VMs in
[Day-0 qualification](day0-qualification.md). Pin the AMD64 agent, use real
systemd and keep Kind separate from the guest being rebooted. Time a run
and collect a separate independent token probe before allowing the executor
to advance in the isolated boundary trials. Use a disposable request observer
and an explicit isolated interruption barrier for time-tight transitions.
Do not claim either boundary if the observed checkpoint already advanced.

Verify both CSR interruption cases, partial fleet recovery, completed reruns
with zero new approvals or bootstrap credentials, stale and unexpected CSRs,
expired authorization, namespace/host/trust replacement, initial token
authentication and pre-expiry HTTP 401, scoped certificate authentication,
and automatic recovery after a guest Linux reboot.

Before reboot, record `/proc/sys/kernel/random/boot_id`, the pinned unit
hash, the link under `multi-user.target.wants`, and the original SSH and
machine identities, ByoHost and CSR UIDs and issued certificate fingerprint.
After the authorized guest reboot, take all verification evidence before
running enrollment or manually starting, restarting or enabling the service.
Require a changed boot ID, the same boot link and unit, and an active agent
with startup recorded in `journalctl -b -u byoh-hostagent.service`. Verify
the original enrollment identities, successful host certificate
authentication and no new bootstrap request, token or CSR. Qualify cloud-specific reboot behavior separately.

## Existing-cluster transition

After independent acceptance, use read-only discovery to establish the exact
current management API, CA, kube-system UID, provider images and rollout,
namespace UID, enrollment receipts, ByoHost UIDs, certificate fingerprints,
Node identity and full control-plane health. Compare with the release candidate's lockfiles. Reuse existing pinned components where they agree.
Any actual provider or agent binary drift requires its own approved
component-specific rollout and compatibility check. This transition does
not change `Cluster.spec.topology.version`.

Exercise enablement of an already enrolled host locally first. The live
approach requires separate, explicit scope-bound authorization. Bind the
decision to the management and namespace identities, ByoHost UIDs, SSH and
machine identities, certificate fingerprints, original CSR UIDs and unit
hash. Use an enable-only operation for healthy running agents. Confirm the
same PID and process start time before and after, preserve certificates and
CSRs, and verify the expected boot link and original, non-deleting ByoHost.
Mark the HTTP 401 gate as unverified if the probe was missed.
Stop on unexpected drift or revoked or changed credentials. Check all
identity chains, Ready nodes and etcd before and after. For rollback, use the
recorded prior unit state and a separately authorized instance-bound action.
The old source revision alone does not undo systemd enablement. Keep the records in private storage. Scope and approve any migration separately.

## Fresh 3+2 qualification

Use a dedicated management identity and a clean, authorized disposable
five-host fleet. Stage the reviewed locks and install the prerequisites in
[Day-0 deployment](day0-deployment.md). Pin SSH identities out of band and
verify the external HA API endpoint, IPv4 network and disjoint host eligibility.
Use a private `day0.yaml`, `inventory.yaml` and a native Cluster YAML with
three control planes and two workers. Use a new owner-only workspace.

```bash
make bootstrap PYTHON="$PYTHON" DAY0_CONFIG="$DAY0_CONFIG" INVENTORY="$INVENTORY"
make enroll PYTHON="$PYTHON" DAY0_CONFIG="$DAY0_CONFIG" INVENTORY="$INVENTORY"
make provision PYTHON="$PYTHON" DAY0_CONFIG="$DAY0_CONFIG" INVENTORY="$INVENTORY" CLUSTER="$CLUSTER"
```

Stop on any failed gate. Require three normal confirmations, verified
enrollment and persistence of all five agents, native 3+2 reconciliation,
unchanged enrollment identity chains, a TLS-verified API, five Ready nodes,
three healthy etcd members, healthy Cilium, kube-proxy and CoreDNS, and
verified scoped grant cleanup. Preserve per-target and end-to-end timings,
operator inputs counted without recording their values, and separate private
audit logs. Record interruptions and retries independently of the normal path.
Full networking policy qualification, protection and Kubernetes version
upgrades keep their own acceptance gates.

## Clean-slate operator run (G-5)

The clean-slate gate proves that an independent operator rebuilds and operates from Make and YAML only. Write the
operator plan as Make steps of the [operator contract](operator-ux-contract.md), one per line, each with the directory
it runs in:

```text
/abs/checkout: make init WORKSPACE=/abs/mgmt
/abs/mgmt: make bootstrap
/abs/mgmt: make commission
/abs/checkout: make init WORKSPACE=/abs/cluster-a MANAGEMENT=/abs/mgmt
/abs/mgmt: make authorize WORKLOAD=/abs/cluster-a
/abs/cluster-a: make bootstrap
/abs/cluster-a: make reserve
```

Check it with `tests/e2e-clean-slate.sh --check PLAN EVIDENCE`, then run it as
`tests/e2e-clean-slate.sh --candidate TREE PLAN EVIDENCE` (live and separately authorized) from a fresh clone of the
reviewed candidate, where `TREE` is the reviewed Git tree. Each step runs under `env -i` in its directory with the
operator's terminal for confirmations. The harness records `transcript.log`, `steps.json` (candidate commit and tree,
the digests of `make` and the other executables it starts, per step the exit code, duration and workspace digest),
`workspaces.json` and `SHA256SUMS` in the new evidence directory.

A `PASS` attests to reviewed execution only. The run fails before its first step unless the checkout is a Git checkout
without changed, untracked or ignored files at the given tree. It fails a step before `make` starts unless the
workspace's only makefile entry (by its actual name, in any letter case, so also on case-insensitive filesystems) is
the `Makefile` link that `make init` made to that checkout. It fails on any non-Make step: a plan line outside the
contract, an argument other than `WORKSPACE`, `MANAGEMENT` or `WORKLOAD`, a failing step or one that cannot start, a
changed bound executable (content, or type, mode, owner or group of its PATH entry, its target or their directories),
or a change between steps to the checkout or to a workspace (its `.venv` and each workspace root included; content, or
type, mode, owner or group, read without following links) other than the operator's `day0.yaml`, inventory,
`cluster.yaml` and the reservation authority file, which the operator may create, edit or remove between steps as
plain regular files at the top of the workspace; a directory, link, FIFO, socket or device never qualifies. The
authority file is exempt only as linked Make itself reads it, through Day-0's own checks: the `reservation.authority`
of a valid fresh management `day0.yaml`, which is a regular file, not a symlink, that only its owner can change, in an
owner-only workspace below directories no other user can change; not hidden, `Makefile` or `known_hosts`. Text
elsewhere in the file exempts nothing, and a configuration that Make refuses exempts nothing either. Trust comes
before execution: the harness records the workspaces without running anything, checks the bound executables (also
before its final Git check), and runs Day-0 to name the authority only when every change has that shape. Day-0 then
runs from a private copy of the reviewed tree's Git objects (never the checkout's files), in the workspace `.venv`
only after the base `python3` verified it with `workspace_tools.py check-venv` as Make does (without a `.venv`, in the
base interpreter), and reads or writes no bytecode. Once the new evidence directory exists, every failure, a refused
or unreadable plan included, leaves `steps.json` with the failed step, if any, and the `FAIL` result under
`SHA256SUMS`. An evidence directory that exists already or cannot be created gets no receipt and stays untouched;
`--check` writes nothing. The offline tests run it against a recording stand-in for `make` and, end to end, against
the real `Makefile` in a Git export of the checkout (`tests/test_e2e_clean_slate.py`).
