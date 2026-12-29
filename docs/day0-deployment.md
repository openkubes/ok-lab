# Day-0 deployment on existing infrastructure

Use a clean, reviewed checkout and one private operator workspace. Keep other
writers out of its management controllers, namespace and fleet while deploying.
Copy the examples to private storage and replace all sample values.

| Input | Example |
| --- | --- |
| Deployment settings for a fresh management cluster | [Fresh configuration](examples/day0-fresh.yaml) |
| Deployment settings for existing management | [Existing configuration](examples/day0-existing.yaml) |
| Fresh management gateway resolver input | [Gateway contract](examples/day0-gateway-contract.json) |
| Trusted, hostname-keyed enrollment inventory | [Five-host YAML](examples/day0-inventory.yaml) |
| Native three-control-plane, two-worker Cluster intent | [Cluster YAML](examples/day0-cluster.yaml) |

JSON and YAML inventories use the same schema. The deployment lab, Cluster
name and namespace must match, and the Cluster host pool must match the
deployment host pool. Use clean, installer-compatible Ubuntu amd64 hosts with
working DNS, time synchronization, package/image egress and noninteractive root
SSH. The pinned agent and installer select the BYOH host identities and
network interface. Verify the actual hostnames, machine IDs and keys through a
trusted channel. Management API access from the hosts and a preconfigured
workload API TCP frontend for every control plane are prerequisites: three or
more for HA, or the one control plane of a single-control-plane workload, whose
workload endpoint is on TCP 6443.
Use a single disjoint IPv4 pod CIDR and Service CIDR. Reserve hosts in the
inventory to exclude them from enrollment and placement.

### Run a signed installer release

Use the separately installed OK CLI to launch the runtime by its signed
digest. Obtain the verified cache directory with
`ok installer verify sha256:<digest> --json`. For initialization, run
`ok installer run sha256:<digest> make -C <verified-directory>/oklab init WORKSPACE=/absolute/workspace`.
For later targets, run the packaged Make against the workspace with
`ok installer run sha256:<digest> make -C /absolute/workspace TARGET`.
Management and workload workspaces bind to the verified runtime manifest.
The launcher and OKLab authenticate the release with the OK CLI's current
trust root before accepting its tools, bundles or reviewed sources.

For a named installation, `ok init` saves configuration without a lifecycle
approval. Production `ok up`, `ok upgrade run`, and `ok down` each ask once
when there is work to authorize. The approved plan binds the runtime, target,
and scope. The engine rechecks that scope before applying each phase. A
changed scope stops the operation. Read-only status and automatic closure of
the verified upgrade grants do not ask for approval. An authenticated
Development Mode session does not prompt.

For CI or a non-interactive operator, pass `--yes` to `ok up`, `ok upgrade run`,
or `ok down`. The CLI approves only the verified plan for that invocation and
records the explicit option in the receipt. It stops if the runtime lacks
this capability or the engine requests a different or additional approval.

### Verify workload access and networking

From the workload workspace after successful provisioning and with the lifecycle
slot idle, run `make kubeconfig`. OKLab checks the completed Cluster UID, the
referenced control plane's ownership of the CAPI kubeconfig and CA Secrets,
the declared API endpoint and TLS readiness. It exports
`<cluster>.kubeconfig` with mode `0600` and prints the absolute path and a
command with an explicit kubeconfig and context. An identical private file
can be reused. If credentials have changed, move the old file to a private
backup before retrying. Keep this credential file out of Git and evidence
archives. The user's global kubeconfig and current context are untouched.

After registering and protecting the workload, choose an approved TCP egress
destination that should be reachable from every workload node. Add to the
workload's `day0.yaml`:

```yaml
networkCheck: {egressHost: approved-egress.example.test}
```

Run `make network-check` and review the plan before entering `ok`.
It uses the reviewed BYOH source already cached in the workload workspace.
It checks TLS API readiness, Cilium on each node, Pod-to-Pod and Pod-to-Service
traffic, cluster DNS, and TCP egress to port 443 from each node. A one-node
cluster records zero cross-node probes. The egress check measures TCP
reachability. HTTPS application and NetworkPolicy qualification remain separate.

The test uses the dedicated `okx-netcheck` namespace and refuses an existing
one. It removes its own fixture using the namespace UID and verifies that the
namespace is gone. If cleanup is unconfirmed after a failure or interruption,
keep the receipt and reconcile the reported namespace with the recorded run
and UID before retrying. The private, credential-free result is in
`workload-<cluster>/network-check/`. This is development evidence.

### Select a workload placement

The inventory defines the enrollment scope. Keep that scope when running
`make bootstrap` and `make enroll`. For workload placement, mark eligible
entries with `selected: true` in the same inventory.

```yaml
node-a:
  machine_id: "00000000000000000000000000000001"
  private_ip: 192.0.2.11
  role: control-plane
  selected: true
node-b:
  machine_id: "00000000000000000000000000000002"
  private_ip: 192.0.2.12
  role: worker
  selected: true
node-c:
  machine_id: "00000000000000000000000000000003"
  private_ip: 192.0.2.13
  role: worker
  selected: false
```

With any `selected` field present, hosts without `selected: true` stay outside
the workload placement. A placement view may omit unselected entries already
covered by the completed bootstrap receipt. With no `selected` fields, the
existing inventory-wide behavior applies. A reserved host cannot be selected.
New hosts need verified enrollment in the approved scope before selection.

```sh
make provision-plan
make handoff-check
make provision
```

The plan checks capacity against the native Cluster topology. OpenKubes
provides one stable selector for the verified candidate set, with disjoint
control-plane and worker eligibility. BYOH makes the claims. Select exactly
the replica count per role when exact host allocation is required. If you
select spare candidates for later scale-out, BYOH determines the claim order
within each role. Keep that candidate set fixed for the live cluster.

Native reset, hard cleanup and retirement use the original placement recorded
for the workload generation. Handoff checks the previous generation's evidence
against its original UIDs and checks the next placement independently. After
the verified handoff, the next generation may use a different cohort already
covered by enrollment. Keep the original ByoHost registrations and reset
receipts available until their handoff has completed.

Management mode determines these additional prerequisites:

- **Fresh.** Supply a prepared amd64 Docker gateway that passes the existing
  `ok-lab-gw ready` check. Prepare its `/etc/ok-lab/gw.env`, private interfaces,
  WireGuard, firewall, and HAProxy using the existing gateway setup outside
  these targets. The private gateway contract names its reachable SSH address
  and private kind API. The stock bootstrap uses the kind name in
  `scripts/mgmt/tools.env`. Set `OK_LAB_GW_VIA=public` only for a preapproved
  public SSH path. CAPI and BYOH provider installation uses the existing locked
  bundles and provenance checks. A read-only probe over the pinned gateway SSH
  connection runs before any artifact upload or tool installation. A fresh
  gateway must have no kind containers, management API listener or orphan
  checkpoint. An interrupted Day-0 bootstrap resumes only with its matching
  gateway checkpoint, CA and kube-system UID and a management scope free of
  disposable markers. A legacy or ambiguous checkpoint requires separate
  administrator verification. An existing RAW cluster blocks even when no
  operator kubeconfig is present.
- **Existing.** Supply a kubeconfig, explicit context, independently trusted
  HTTPS endpoint and SHA256 of the decoded embedded CA. The management cluster
  must already have the healthy pinned CAPI v1.14.4 and BYOH providers. The
  management administrator must enable `ClusterTopology=true` on CAPI core
  and KCP, verify both rollouts and harden BYOH RBAC before using Day-0. This
  mode issues namespace-scoped grants after verification. Controller patches,
  rollouts and global RBAC hardening on existing management belong to a
  separate administrator action. Installing providers into an independent
  management cluster also remains an operator prerequisite. The administrator
  must install the pinned No-Replacement Guard with its fail-closed webhooks
  before bootstrap. Day-0 checks the running guard and reports missing or
  mismatched prerequisites before namespace or grant writes.

On the operator machine, install Bash, Make, Git, OpenSSH, OpenSSL and
CPython 3.12, 3.13 or 3.14 (the releases with wheels in the lock; Python 3.12, 3.13 or 3.14 only,
`make init` refuses any other version before it changes anything). `make init`
prepares the rest of the workspace:

- `.venv`, created with `pip install --require-hashes --only-binary :all:`
  from `lib/requirements.lock` (PyYAML, every distribution hash-pinned);
- `bin/kubectl` and `bin/kustomize` for this machine, each downloaded and
  accepted only if its archive matches the digest in `scripts/mgmt/tools.env`
  (kubectl: the SHA-512 published in the Kubernetes changelog; kustomize: the
  SHA-256 from its release checksums) and the extracted binary matches its
  version-controlled SHA-256 there (`KUBECTL_BINARY_SHA256_*`,
  `KUSTOMIZE_BINARY_SHA256_*`, derived from those verified archives for each
  supported platform). Before any tool runs, every Make target compares the
  installed binaries with these `tools.env` digests; `bin/tools.json` only
  records the installation.

Every Make target first checks `.venv` with your own base interpreter
(`python3` on PATH, or `PYTHON`), before anything inside `.venv` runs: every
entry must be yours and not writable by others, its interpreter trusted, the
only links its interpreter names (`python`, `python3`, `python3.N`, and `𝜋thon`,
which CPython 3.14 adds) all resolving to that interpreter, no
system site-packages, `.pth` or customization code, PyYAML equal to its
installation record, and the marker equal to the current lock. A workspace
with `kind` runs only in that `.venv`; one without `kind` and without `.venv`
keeps using the base interpreter. Every Python that Make, Day-0 and their
engines start runs source only, with the fixed flags `-B -X pycache_prefix=/dev/null`
that no inherited setting changes: it neither reads nor writes bytecode, so the verified
PyYAML and the reviewed checkout run from their source and never from a cached
copy that no check covers; existing caches stay unused. The same holds for
`python -m venv` and pip during `make init`, whose own subprocesses get no inherited
Python setting. Day-0 then checks the
recorded tools and stops with `run make init` if anything is missing or changed. Python's `urllib` must trust the
download hosts; on macOS run the Python installer's `Install Certificates`
step once if HTTPS verification fails.

Fresh artifact builds also need registry, source and module access, cosign for
the CAPI bundle, and a usable Docker context for BYOH binary reproduction.
A management or workload workspace selects the BYOH source in `day0.yaml`:

```yaml
artifacts:
  developmentSource:
    url: https://github.com/openkubes/ok-baremetal-byoh
    commit: <full reviewed main commit>
```

Make keeps a private source cache in `mgmt/sources/`. It fetches `main`,
requires the commit to be on it, and points the cache's `origin/main` at that
commit. The existing bundle verifiers then accept only locked commits with
their locked trees that are on the reviewed commit. Bootstrap, enrollment,
Guard registration, protection, reset, reset recovery and upgrade print
`ARTIFACTS DEVELOPMENT …` before their first write; so does
`make lifecycle-status`. This is development evidence, not GA evidence.
`artifacts.release` is reserved for the BYOH release packaging and stops until
that packaging is available. A workload workspace takes `artifacts` from its
management workspace at `make init MANAGEMENT=…` and stops if they differ
later. Configurations without a workspace kind keep using `OK_LAB_BYOH_REPO`
and report `ARTIFACTS UNMANAGED`; `OK_LAB_BYOH_REPO` together with `artifacts`
stops. Set `OK_LAB_DOCKER_CONTEXT` when the existing
default is unsuitable. Previously verified bundles can be staged in
`$OKLAB_WORKSPACE/mgmt/artifacts/`; a present but invalid bundle blocks rather
than being replaced. No OpenTofu initialization is required.

Set up the private workspace and pin the gateway in fresh mode and each host
before its first use. Repeat the trust command using the exact inventory SSH
address and fingerprint obtained independently, for example from the VM console.
Day-0 uses the supplied known-hosts file and a new SSH connection for every
check. It ignores SSH client configuration files, global host keys, DNS host-key
verification and control sockets. Supply SSH authentication through an agent
or default identity file and use directly reachable addresses.

From the reviewed checkout, initialize a private deployment workspace with
Python 3.12, 3.13 or 3.14 on PATH (or supplied through `PYTHON`) and network
access to PyPI, dl.k8s.io and GitHub:

```sh
make init WORKSPACE=/absolute/private/operator MANAGEMENT_MODE=fresh
```

Use `MANAGEMENT_MODE=existing` for administrator-managed Kubernetes. The
initializer copies the existing examples, links the reviewed Makefile and
prepares `.venv` and `bin/` as described above. `make init` is one
transaction: it downloads, verifies and builds everything in a private staging
directory first, verifies the new `.venv` there, then publishes `.venv` and the
tools, adds the missing example files and the Makefile link with the new
`.venv`, and verifies the result. If any step fails or is interrupted, it puts
back what it replaced (a `.venv` link from an earlier initialization, its
target untouched, and earlier tools) and removes what it added, so a failed
`make init` leaves the workspace exactly as it was and reports a `STOP` with a
non-zero status (130 when interrupted); the workspace directory and any parent
directories it created are removed again, an existing directory never. If the
restore cannot finish, for example on a filesystem error, the `STOP` says so,
names what is left and where any replaced entry is kept, and never claims that
the workspace is as before; a directory it created that now holds someone
else's files is kept and named. The
Day-0 message ("workspace prepared") appears only after all of this succeeded.
A controlled interruption (Ctrl-C/SIGINT, SIGTERM or SIGHUP) takes effect only
at the next safe point and never during the restore. One that arrives after
`make init` completed undoes nothing and is reported; so is a
staging directory it cannot remove after success, with a `WARNING` that names it
(the init still succeeded). The transaction assumes
that nothing else changes the workspace meanwhile. It does not cover SIGKILL, a
crash of the process or the machine, or a power loss: after one of those,
inspect the workspace, where an unfinished `.init.*` directory holds the
replaced entries, before running `make init` again. A `.venv` that `make init`
did not create stops. It preserves existing inputs and does not generate credentials,
enroll hosts or contact infrastructure. Replace the example values and
establish SSH trust before bootstrap. Keep the checkout and link pinned for the
lifetime of the deployment. `make init` is repeatable: a rerun restores missing
example files, including the default gateway contract when `day0.yaml`
references it. Supply any missing custom contract separately. An explicit
absolute `make -f "/path with spaces/Makefile" init` also works from the
private workspace.

```sh
cd /absolute/private/operator
make provision-plan
make bootstrap
make enroll
make provision
make lifecycle-status
```

The linked Makefile selects the current directory, reads `day0.yaml`,
prefers `inventory.yaml` then `inventory.yml` or `inventory.json`, and uses
`cluster.yaml` for topology intent. Run `make help` there for the Day-0
lifecycle targets. For example, use `make scale CLUSTER=scaled.yaml` for
separate desired scale intent or `make upgrade-run K8S_VERSION=v1.36.7`
when the target is approved. Keep explicit operation inputs such as upgrade
versions, per-host selections and recovery run IDs where required.

`PYTHON`, `INVENTORY` and `CLUSTER` are optional overrides. An explicit
`LAB` must match `day0.yaml`. When running from the deployment directory,
`OKLAB_WORKSPACE` must refer to that same directory and an alternate
`DAY0_CONFIG` must describe the same deployment. Management, enrollment
and lifecycle identity checks still run. The original repository-root
invocation remains available for explicit workspaces and legacy workflows.

### Workspace inputs: files only

A management or workload workspace (`make init WORKSPACE=…`, `make init
WORKSPACE=… MANAGEMENT=…`) takes every input from its own files: `day0.yaml`,
`inventory.yaml` and `cluster.yaml`. Its targets need nothing from the
environment and also run under `env -i PATH="$PATH" HOME="$HOME"`. The Make
settings of the legacy workflow (lab, configuration, inventory, Cluster intent,
known-hosts file, management pins, agent bundle, reservation authority,
protected scale addition, reset and retirement backup decisions, upgrade and
benchmark settings) stop before anything is read or written. The selectors of
the granular recovery targets (`HOST`, `RUN_ID`) remain. Day-0 always runs the
kubectl and kustomize that `make init` installed against their `tools.env`
pins; there is no override.

A workload sets in `day0.yaml`:

```yaml
reservation: {sha256: <digest>}     # the independently verified digest of the reservation authority
administrator: {sha256: <digest>}   # the digest of the binding the management administrator issued for this lab
retirement: {withoutBackup: false}  # retirement after a native reset without a recovery backup
reset: {verifyBackup: false}        # verify the recovery backup during reset
upgrade: {kubernetesVersion: v1.36.7, approval: manual}   # optional: ciliumPrerelease, windowHours, networkCheckConcurrency
```

The management workspace names the reservation authority file inside it,
`reservation: {authority: authority.json, sha256: <digest>}`. The
administrator places the binding for a workload at `admin/<lab>.json` in the
management workspace. A workload checks both files against its own digests.
Enrollment, provisioning and protection of a workload use the shared lifecycle
slot of the management cluster; there is no separate switch. Protected
scale-out and the benchmark options are not workspace inputs; `make scale-out`
follows separately.

### Prepare existing BYOH hosts

After management `BOOTSTRAP PASS` and before `make commission`, write `hosts.yaml`
in the management workspace. Supply each address and an ED25519 SHA-256
fingerprint verified independently, for example from the host console or an
approved host record. OKLab authenticates SSH with that fingerprint and gathers
the hostname, machine ID, fingerprint and boot state. If you already have a
trusted machine ID, add `machine_id` as a quoted 32-digit hexadecimal string to
require a match. Keep each `asset_id` stable. It defaults to the declared hostname.

```yaml
hosts:
  edge-a:
    private_ip: 192.0.2.21
    ssh_fingerprint: "SHA256:<verified fingerprint>"
    reboot: true
  edge-b:
    private_ip: 192.0.2.22
    ssh_fingerprint: "SHA256:<verified fingerprint>"
workloads:
  example-workload:
    edge-a: control-plane
    edge-b: worker
listeners:
  example-api:
    - {host: 192.0.2.21, port: 6443}
```

Declare every host and listener planned for the authority. Hosts without a workload
assignment are included in the authority and excluded from workload inventories.
Workload keys name the later workspace directories. Role assignments describe
inventory membership. The supported topology and replica checks still run from
each workload's `cluster.yaml`.

The guided CLI accepts the same declaration with `ok init --inventory hosts.yaml`.
It retains a private digest-bound copy and generates intent from the selected
workload's role assignments and listener. The single `ok up` approval covers
the declared management and workload roles. Native Day-0 gates still verify
each step.

For fresh single-control-plane installations with a compatible runtime, the
[optional private workload API endpoint](byoh-private-workload-api.md) uses this
same listener declaration.

```sh
make hosts-plan
make hosts-prepare
```

`make hosts-plan` verifies the declared targets without issuing service or host
changes. `make hosts-prepare` requires `ok` for the printed list. It only reboots
unused hosts with both a pending reboot marker (`/run/reboot-required`) and
`reboot: true`. It confirms each new boot ID and the original identity before
advancing. It refuses to prepare the management host, and it stops if it finds
existing enrollment, workload or local Kubernetes state. Host preparation does
not upgrade packages. If a reboot cannot be verified, keep the receipt and run
`make hosts-plan` again after the host is reachable. A request with an unresolved
outcome is never automatically repeated.

A host that a completed enrollment retirement returned keeps its retirement seal
under `/var/lib/okx-hard-reset/`. Retirements from earlier releases also left an
empty `/root/.byoh` and an empty `/etc/byoh-hostagent` holding only the empty
`.okx-bootstrap-removal` quarantine directory. `make hosts-plan` names that
residue. `make hosts-prepare` removes only those empty directories after a
separate `ok`, keeps the seal and then applies the unchanged first-time checks.
Any other file, a missing or changed seal or a running agent stops preparation.

**An existing installation bound to an earlier signed release.** Keep that
release, workspace and running management cluster. Install the fixed release
alongside the original in the same installer cache. Verify both releases with
the installed OK CLI. From the original management workspace, run the fixed
Makefile only for the residue cleanup. Set `ORIGINAL_RELEASE` and `FIXED_RELEASE`
to their exact digests and `FIXED_RELEASE_DIR` to the verified directory from
`ok installer verify "$FIXED_RELEASE"`.

```sh
ok installer run "$FIXED_RELEASE" make -f "$FIXED_RELEASE_DIR/oklab/Makefile" \
  hosts-prepare-retired ORIGINAL_RELEASE="$ORIGINAL_RELEASE"
ok installer run "$ORIGINAL_RELEASE" make hosts-plan
ok installer run "$ORIGINAL_RELEASE" make hosts-prepare
```

The first command verifies the completed original bootstrap and its pins, checks
the management API and live host identities, and asks for approval to remove only
the verified empty residue. It applies the unchanged readiness probe after
cleanup. It leaves the original workspace binding, Guard, audit collector and
Reservation Authority intact. The original release continues to run the ordinary
targets. Run this before commissioning, without any workload or enrollments in
management.

Review the generated owner-only `authority.json` and the inventories under
`mgmt/host-preparation/<workload>/`. They are created only after the hosts pass
the checks, and existing conflicting files stop preparation. Independently
verify the authority against the trusted records and set its digest in
management `day0.yaml`. Run `make commission` separately to seal it. A new
`make init WORKSPACE=… MANAGEMENT=…` whose workspace directory matches a
declared workload imports its verified `inventory.yaml`. It preserves any
inventory already present. After setting the workload intent, authorize it
from management and record the authorization digest in the workload YAML.
Then run `make bootstrap` in that workload workspace before `make reserve`.

To extend a commissioned management, update `hosts.yaml` with the added assets,
workload inventories and listeners and run `ok hosts prepare`. Existing asset
declarations may be referenced in a new inventory using their original SSH and
machine identities. Preparation checks readiness only for added assets and
preserves the original inventories and authority file. Review the staged SHA-256
and run `ok commission`. Commissioning publishes the additive revision under
the original lifecycle slot. Retry the same command after an interruption.
Initialize the new workload and set its `reservation.sha256` to the published
digest before running `ok authorize`. Existing workloads continue to use their
original digest and catalog UID.

### Protected management release transition

Use this before creating workload workspaces against the new release. Management bootstrap and its audit collector must already verify. Any workload or enrollment objects, an outstanding reservation, or an active lifecycle operation stops the transition. A commissioned idle lifecycle slot and authority are retained. The source and destination must be installed, authenticated releases for the same platform with identical runtime components and security pins.

From the canonical management workspace, use the signed **destination** release to run the engine. Set `ORIGINAL_RELEASE` to the currently bound release and `TARGET_RELEASE` to the approved successor. Use the exact authenticated indexes.

```bash
ok installer verify "$ORIGINAL_RELEASE"
TARGET_TREE=$(ok installer verify "$TARGET_RELEASE" --json | jq -er .directory)
ok installer run "$TARGET_RELEASE" make -f "$TARGET_TREE/oklab/Makefile" \
  transition-release ORIGINAL_RELEASE="$ORIGINAL_RELEASE"
```

Review the two release indexes, the management UID and the local binding changes in the plan. Authorize once with `ok`. The engine prepares the destination's locked Python environment from its packaged wheels and publishes the local workspace binding. The bootstrap receipt, original configuration bytes, and source release identity remain available for provenance verification. The existing pinned tools, hosts, Kubernetes installations, network, and audit archives are kept.

If interrupted, repeat the same invocation from the same workspace to reconcile the durable authorization and binding. A completed transition reports `RELEASE TRANSITION VERIFIED` with no new plan or approval. For each later transition, the currently bound release becomes its source. Each new receipt binds the previous receipt and has its own retained Python environment. Keep every release in the chain installed. The engine verifies each hop against both signed releases and checks the bootstrap against the signed release that actually created it. The regular `ok up` uses the current release and verifies completed management and collector state before skipping these steps.

### Protected workload release transition

After the management transition, adopt the **same** verified release from the
existing retired or unused workload workspace. Keep the workload administrator
binding, inventory, intent, management UID and original destroy evidence.
Finish any interrupted workload operation before changing releases.

Use the same signed destination invocation as for management. The completed
destroy must be recorded in the current workspace; the engine finds it directly
and verifies the old signed release, exact destroy scope, retirement seal, idle
slot and retained audit records. v1.1.0 has no locator for a destroy recorded
in another workspace. Release transitions are qualified separately from the
v1.1.0 lifecycle acceptance.

Review the plan as the workload operator and enter `ok` once. If interrupted,
continue with the same signed invocation. A repeated completed transition
verifies the existing binding without prompting. Keep prior releases installed
for historical verification. Run ordinary `ok up` and `ok down` from the
transitioned workload workspace. Repeated `ok up` verifies the active generation
without prompting. After a completed destroy, the next `ok up` finds and verifies
the retired generation automatically.

A failed collector segment transfer can leave `.segments` and `.incoming`.
The reprovision plan lists their paths, sizes and SHA-256 values separately from
the original audit seal. The engine verifies the old seal, binds the two
transfer files to the stopped observer, and preserves them in the private
retired generation archive. Unexpected paths or changed contents stop the plan.

### Continue an interrupted provisioning

Run the regular `ok up` (`make up`) again in the same workload workspace. When
provisioning stopped on this workspace's active claim, for example after Ctrl-C,
a lost connection or the end of the execution deadline, the engine shows a
continuation plan for the verified rest: provisioning, audit collector
registration, Guard registration and protection. Authorize it once with `ok`.

Before the plan, the engine verifies read-only that the earlier run was
personally authorized for this workspace and release and stopped at
provisioning. It also checks that the completed steps before it are intact,
and that the active slot, Cluster UID, topology checkpoint, host identities,
reservations and Secret fence are unchanged. Completed steps are neither
repeated nor authorized again. Pending native placement completes under the
original administrator binding. An ambiguous placement submission, a changed
identity or a missing run record stops for reconciliation and writes nothing.
A repeated `ok up` after completion is a verified no-op.

The unified run is named in `workload-<lab>/unified-up-run.json` before its
first mutation; the original run directory under `$XDG_STATE_HOME/ok/runs`
must stay in place.

**Limitation in v1.1.0: no abort of an unfinished provisioning.** `ok down` (`make destroy`) does not tear down a
workload whose provisioning has not completed. It stops before any change and names the supported way:
1. Finish the provisioning with `ok up`, which continues as described above.
2. Then remove the workload with the regular `ok down`.

The regular destroy needs a reachable workload API and claimed hosts that report their reset; an unfinished
provisioning has neither. A provisioning that stopped before its Cluster was applied (no topology checkpoint
`applied`) cannot be continued either. It stops for reconciliation and writes nothing.

**Deadlines.** A unified plan keeps three separate limits:
- The **authorization window** is the plan's `expires_at`, 30 minutes from the
  plan output. A late `ok` is refused and needs a new plan.
- The **execution deadline** is 30 minutes from the personal `ok`. No new
  mutating step starts after it. The rest continues as above, with a new plan
  and one `ok`.
- **Short-lived grants**, such as the enrollment authorization and temporary
  Secret access, keep their own narrower validity and revocation checks. They
  never outlive the execution deadline.

### Tear down and reinstall standalone management

Finish workload teardown in each workload workspace first. A management teardown
requires positive readback that workloads, outstanding enrollments and reservations
are absent. An unresolved lifecycle operation, unrelated workload on management,
unavailable API or changed management identity stops the plan.

From the management workspace, run `make destroy`. Review the host, API endpoint,
management UID and Kind container ID, then type `ok` to approve that exact
teardown. On the host, the runner locks the operation, verifies the same identity
and rechecks the empty management scope. It fences new OKLab lifecycle operations
before removing the exact Kind control-plane container and its anonymous volumes.
Shared networks, named volumes, images, system packages, SSH, host networking, and
the underlying machine stay in place.

Require `MANAGEMENT DESTROYED`. The runner verifies that the original container,
its Kind cluster and the management API listener are gone. The host retains its
bootstrap state, kubeconfig and audit evidence under `/root/ok-lab/teardown/<UID>`.
The operator workspace retains its active installation records and administrator
bindings under `mgmt/teardown/<UID>` as private archives. Keep these directories
restricted. The workspace keeps its configuration, verified artifact cache and
SSH trust. An interrupted or unverified teardown keeps its receipt. Run `make
destroy` again from the same reviewed checkout and workspace to reconcile it.

After the verified result, run `make bootstrap` in the same management workspace
to build a fresh management cluster. A new management UID requires its own
commissioning and new workload workspaces bound to its receipt. Preserve the old
workload workspaces as evidence. Existing bootstrap checks still apply to the
host, including its checks for unrelated Kind clusters and listeners.

### Fresh management on a dedicated host

For a standalone installation, create a management workspace from the
reviewed checkout. The host can come from any infrastructure provider. Set up
ordinary routed SSH and HTTPS reachability and verify host identities
independently. Keep both workspaces outside any infrastructure home. The host
handoff uses the inventory and explicit SSH and API endpoints.

The management workspace contains only management settings:

```sh
make init WORKSPACE=/absolute/private/mgmt
```

```yaml
kind: management
apiAudit: true
management:
  mode: fresh
  sshHost: mgmt.example.test
  sshFingerprint: "SHA256:<from-the-host-console>"
  api: https://192.0.2.15:6443
```

With both `lab` and `hostPool` omitted, `make bootstrap` installs and verifies
Kind, the pinned providers, topology gates, global BYOH RBAC hardening and
the Guard with an empty registry. It runs without `inventory.yaml` or
`cluster.yaml`. It creates no workload namespace, per-host grant, enrollment
credential or reservation. Keep the management receipt and kubeconfig under
the private workspace's `mgmt/` directory. After `BOOTSTRAP PASS`, create one
workspace per workload cluster:

```sh
make init WORKSPACE=/absolute/private/cluster-a MANAGEMENT=/absolute/private/mgmt
```

The workload `day0.yaml` receives the management API, decoded CA SHA256,
management UID, kubeconfig and context from the completed management receipt.
`MANAGEMENT` must be the canonical path of the management workspace. Symlinked
paths, including a symlinked `mgmt/` receipt directory, are refused. The
workspace and its `mgmt/` directory must be owner-only directories owned by
the operator, and the receipt and kubeconfig owner-only files. None of
them may carry an ACL that grants access (macOS: any non-deny entry; Linux:
POSIX, NFSv4 or rich ACLs). `day0.yaml` must not be writable by others.
Workspace paths are resolved component by component. Every directory
passed must be owned by root or the operator, must not be writable by
other users unless it is sticky like `/tmp`, and must carry no granting
ACL. Every symlink passed must be owned by root or the operator. A `..`
below a component that does not exist yet is refused. `DAY0_CONFIG` itself
must be a regular file, not a symlink, that only its owner can change. An alias
through a directory that another user controls is refused. Everything is
checked before any content is read or any directory is created. A
`kind: workload` configuration without these pins is refused instead of
being validated as a hand-written existing-management block. Do not edit them. Every workload target compares them with that receipt
before contacting management, then checks the live `kube-system` UID, and
stops on any difference. A missing or incomplete receipt stops `make init`
before it writes any file. Configurations without `kind` keep their previous
behavior.

### Local storage for a fresh BYOH workload

Fresh workload provisioning installs Rancher Local Path Provisioner v0.0.39
from the manifest embedded in the runtime. Allow the workload nodes to pull
the pinned provisioner and BusyBox helper images from Docker Hub. The upstream
helper needs workload Pod admission that permits its provisioner-managed
host-path mount. The installer leaves Pod Security and admission policy intact.

Provisioning waits for the controller, uses a disposable PVC and a scheduled
consumer to check binding and volume writes and reads, then verifies reclaim.
It promotes `local-path` only if no default was configured. Existing classes
remain intact. An existing, independently managed Rancher provisioner is a
configuration conflict and is preserved. Set `localPathStorage: false` in the
workload's `day0.yaml` before bootstrap when choosing a different storage
provider or managing Rancher yourself. The guided CLI exposes the equivalent
`ok init --no-local-path` or `"local_path_storage": false` profile option.
This stage applies only to initial workload provisioning and its continuation.
If it fails, inspect the Deployment and events in `local-path-storage`, resolve
the failure, then resume the same approved operation. A retry leaves existing
objects intact and reclaims any leftover qualification resources for that run.

Volumes are non-replicated and tied to the selected node. The provisioner
uses the `Delete` reclaim policy. It places data under the BYOH-owned kubelet
data directory in a subdirectory scoped to the workload Cluster UID. The
existing guarded host reset removes that directory as Kubernetes state. Back
up important data before teardown. Local-path storage does not add a backup or
replication service.

The standalone Guard system namespace, Deployment and webhook are each
created exactly once, and the UID returned by each CREATE is recorded on the
management host before the installer waits for it. If a standalone run stops,
retry `make bootstrap` with the original workspace and approval checkpoint. An
existing namespace, Deployment or webhook is resumed only when it still has its
recorded UID, and the namespace must still be Active. The Deployment and webhook
are then patched from the verified bundle with their recorded `metadata.uid`. The
API server rejects that write for any other object, and a patch never recreates
a missing one. If a CREATE response was lost before its UID was recorded,
or an object exists without its checkpoint, was replaced or disappeared,
preserve the checkpoint and ask a management administrator to reconcile the
outcome. Such objects are never adopted.

For the existing combined deployment, keep `lab`, `hostPool` and your
workload inventory. After `make init`, replace only the `management` section
in `day0.yaml`:

```yaml
management:
  mode: fresh
  sshHost: mgmt.example.test
  sshFingerprint: "SHA256:<from-the-host-console>"
  api: https://192.0.2.15:6443
```

Set `sshHost` to an SSH IPv4 address or DNS name. Set `api` to an HTTPS
endpoint using a non-loopback, locally assigned IPv4 address and explicit port.
The targets may use different addresses. The operator needs SSH and API
reachability, and enrolled hosts need API reachability. Normal routed access
is sufficient. The dedicated host path uses no gateway contract or services.
The original combined gateway procedure is historical. New management workspaces
use the dedicated host and API above. Reopening an existing combined deployment
requires its explicit contract and its separate OKLab workspace.

Prepare a dedicated Ubuntu 24.04 LTS AMD64 host with root SSH access, Bash,
Python 3, curl, iproute2, tar and util-linux `flock`. Docker is not required
beforehand.
Use a private, owner-only workspace. Read the management host's ED25519
fingerprint from its console and record it as `management.sshFingerprint`.
Inventory hosts may record theirs as `ssh_fingerprint`. Before the first SSH
command, `make` pins each recorded key in the workspace `known_hosts` with
`remote.sh trust-host`, only when the scanned ED25519 key matches. An existing
pin must equal the recorded value and is never replaced. Without a recorded
value an existing pin is required. `~/.ssh` and SSH client configuration are
never used. Stage the verified CAPI, BYOH and Guard inputs for the exact
reviewed checkout and provide the pinned binaries and images through the
existing artifact paths.

The approved `scripts/mgmt/tools.env` pins the host OS (`MGMT_HOST_OS`) and the
Ubuntu packages `docker.io`, `containerd` and `runc` (`MGMT_*_VERSION`). The
installation plan shows them. Under the direct host lock, after the staged
archive matches its approved digest, bootstrap:

- refuses any other OS release;
- installs only absent pinned packages, with `apt-get --no-remove` from the
  host's configured Ubuntu archive;
- holds all three and starts containerd and Docker;
- persists at least 524288 inotify watches and 512 instances in
  `/etc/sysctl.d/90-ok-lab-mgmt.conf` and applies them, keeping higher values.

A pinned package in another version, a half-installed package or a container
runtime that the pinned packages did not install stops bootstrap before any
package or service change. Reconcile it on the host, then rerun. Bootstrap
does not upgrade, downgrade, remove or replace packages, and does not
configure the firewall. Discovery before approval stays read-only.

Run `make bootstrap` in the workspace. Review the printed host, HTTPS endpoint
and installation plan, then type `ok`. Expect `BOOTSTRAP PASS` only after
the management identity, providers, topology gates, scoped RBAC and unarmed
Guard are verified. Set `apiAudit: true` at the top level before the initial
bootstrap if required. WP9.17 off-host audit collection has a separate
verification procedure.

A `STOP` before upload reports conditions such as an unpinned SSH key,
an unassigned API address, missing host tools, a stopped Docker, an occupied API
port or foreign or orphaned management state. Correct the prerequisite and
rerun the same command with the original inputs. The host serializes direct
bootstrap and Guard installation across workspaces. It rechecks scope under
the lock and verifies the complete staged archive before running an installer.
If the host is busy or SSH disconnects, preserve the original plan. A remote
installer child can still own the lock after the local command exits. Once
it exits, the recorded intent still binds resume to the approved plan.
Failed or interrupted installs can leave root-only staging material for
investigation.

On a recognized remote
checkpoint, the installer verifies the original approved plan, listener,
CA and management UID before resuming the provider stages. If Kind was
created but its identity checkpoint is missing, preserve the state for
administrator reconciliation. Do not retry with a changed plan or clear
bootstrap evidence. This path changes management bootstrap only. Upgrade
prerequisites are documented separately.

### Explicit workspace and SSH pinning

For initial SSH pinning, or when using the repository-root invocation,
select the workspace explicitly:

```sh
export OKLAB_WORKSPACE=/absolute/private/operator
export DAY0_CONFIG="$OKLAB_WORKSPACE/day0.yaml"
export PYTHON=/absolute/path/to/python-with-pyyaml
install -d -m 700 "$OKLAB_WORKSPACE"
scripts/mgmt/remote.sh trust-host "$ADDRESS" "$CONSOLE_FINGERPRINT"

make bootstrap INVENTORY="$OKLAB_WORKSPACE/inventory.yaml"
make enroll INVENTORY="$OKLAB_WORKSPACE/inventory.yaml"
make provision INVENTORY="$OKLAB_WORKSPACE/inventory.yaml" CLUSTER="$OKLAB_WORKSPACE/cluster.yaml"
```

On an uninterrupted fresh run, each target displays its plan and requests the
exact word `ok` once. Verified no-op reruns and read-only planning do not
prompt. A recovered bootstrap with a pre-existing gateway checkpoint can
require separate confirmations for gateway and namespace changes. Retirement
of previous provisioning artifacts retains its own destructive confirmation.

Bootstrap binds the confirmation to the effective configuration, gateway
identity, inventory and trust file before remote writes. In fresh mode,
global BYOH hardening requires zero enrolled hosts and bootstrap requests.
The same confirmation also authorizes the existing pinned guard installer
with an empty registry. Bootstrap waits for the guard rollout, serving
certificate and six fail-closed webhooks. Fresh standalone direct management
also installs the pinned in-place Extension, enables the required CAPI
feature gates and verifies discovery of all three upgrade hooks under the
same approval. It serves the package lock for the shipped profile's
`v1.36.6` to `v1.36.7` upgrade. Workload bootstrap installs the locked upgrade permissions
in its own namespace. Protection is activated separately by the workload
lifecycle. Gateway bootstrap retains its separate upgrade administrator step.
For existing management, the topology gates and global hardening remain
administrator-provided prerequisites.

Enrollment confirms the verified fleet once for 30 minutes. It uses strict
SSH trust, checks machine identities, verifies pinned tools and installs only
missing tools. It validates each CSR and patches only its verified UID and
resourceVersion. Day-0 revalidates the pinned BYOH rollout and manual CSR
mode before issuing a token, starting an agent or approving a pending CSR.
The host checks the same fleet deadline immediately before each authorized
write, including after artifact transfer. A delayed SSH session or expired
target clock check stops the operation. The operator and enrolled hosts
require trusted synchronized clocks.
Runtime evidence requires successful authentication of the original token,
HTTP 401 before its original expiry, removal of the temporary credential
and continued authentication with the issued host certificate. Ubuntu hosts
need Bash, curl and Python 3 for the on-host checks. Per-host preflight and
enrollment progress appears in the terminal. Detailed CSR diagnostics are in
the owner-only `csr-<host>.log` files beside the enrollment receipts.

Fresh enrollment enables the original pinned unit only after those checks.
It verifies the actual `multi-user.target.wants` symlink and re-reads the
management scope and original, non-deleting ByoHost before marking the
receipt complete. A failed readback preserves the partial receipt for
reconciliation. A completed rerun is read-only and verifies the scope and
ByoHost again. A legacy completed receipt does not authorize unit enablement.

Provision binds confirmation to the sealed native Cluster intent, then
performs the existing preflight, allocation, early Cilium bootstrap,
readiness and grant cleanup. It can directly submit 3+2. The wait display
uses existing observations and includes elapsed time, observed replica
readiness, host claims and add-on progress. `PROVISION PASS` is the lab
installation gate.

Keep the same inventory, private workspace and live identities on retry. The
Day-0 records under `$OKLAB_WORKSPACE/workload-<lab>/day0/` bind management and
namespace UIDs, fleet, SSH identity, bootstrap request, CSR and ByoHost UIDs.
They contain no tokens or private keys. A lost response resumes against the
same recorded request or certificate. An expired bootstrap request, unexpected
registration, changed identity or conflicting API response blocks automatic
progression. A resumed fleet with an expired operator authorization requires
fresh confirmation for the same plan. Changed scope requires reconciliation
of the original workspace and receipts. A bootstrap create with a lost
response and no observable original request stops for reconciliation.
The workflow never creates a replacement under that intent. Server-side
revocation of an already approved request can proceed after operator
authorization expires. Removal of the host file requires an active fleet
authorization. Once HTTP 401 is recorded, retry can resume without reading
the original credential again.
If pre-expiry token denial cannot be proved, enrollment remains incomplete.
The original root-only host bootstrap file can still be used to retry proof
against the original expiry after server-side revocation. Preserve the
records and use scoped recovery if the proof window was missed. Enrollment
does not backfill a missing historical probe for completed legacy receipts.
The original file is sealed by device, inode and content hash. Host cleanup
requires an exact root-owned regular mode-0600 file and uses a no-symlink
directory path and a private same-directory quarantine. It verifies the
moved inode again before unlinking. An absent file with no pending removal is
a no-op. A substituted or ambiguous file is preserved for reconciliation.

Use a single designated operator workspace. Its owner holds the management
and root SSH credentials and is trusted to preserve the local evidence and
avoid concurrent writes. Scope hashes and UID/RV tests guard supported
transitions. They cannot make SSH, Kubernetes admissions and changes by
external writers atomic. The host-side expiry check is immediately before the
mutation. It cannot make the clock test and the OS or systemd operation one
atomic action. The protected host directories and exclusive root access are
part of the cleanup trust boundary.
If provisioning stops after the Cluster UID and all host placements were
confirmed, keep the workspace and evidence in place and run `make provision`
again. Review the resume prompt and type `ok` to continue the original
operation. The run verifies the original lifecycle slot, Cluster and host UIDs,
reservations and artifacts, and confirms a fresh Secret revocation fence before
starting temporary grants. It keeps the existing Cluster and reservations.
An unconfirmed Cluster creation, incomplete host placement or changed authority
stops for reconciliation. Protection and network qualification follow provisioning.

The previous explicit-parameter `make provision` path remains available
without `DAY0_CONFIG`. It also supports previously enrolled fleets. The
Day-0 path requires its own enrollment receipts. RAW preparation has its own
targets and credentials.


### Lifecycle commands

| Workspace | Target | Effect |
| --- | --- | --- |
| management | `make commission` | Administrator: initialize the reservation authority and lifecycle slot, or publish a staged additive revision. |
| management | `make authorize WORKLOAD=/absolute/workload` | Administrator: seal `admin/<lab>.json` for one workload and print its digest for the workload's `administrator.sha256`. |
| workload | `make scale-out` | One worker on the protected path (see below); once per workload in this release (GA blocker S-1). |
| workload | `make upgrade` | The approved in-place run to `upgrade.kubernetesVersion`: prerequisites, run, closure. |
| workload | `make destroy` | Native reset (withdraws the Guard registration and protection), hard clean and verification, retirement of the enrollments, release of the recorded reservations. The management cluster, the namespace and its receipts and the infrastructure stay. |
| both | `make recover` | Reconcile the recorded destroy, reset, upgrade closure or standalone bootstrap Guard step. |
| workload | `make scale-in` | Not available in this release (post-GA); it changes nothing. |

Every changing operation shows its scope for approval. Before the initial approval Make may pin a host key whose
fingerprint is in YAML when the plan needs that host.

A repeated standalone workload `ok up` checks the completed `bootstrap`, `reserve`, `enroll`, `provision`,
`register-guard` and `protect` steps against their original receipts and live identities. It verifies the recorded
topology, audit observers and effective denial of temporary host Secret access. Protection stays in place. The Guard
proof uses a server-side dry run. Missing or divergent completion evidence on a protected workload stops execution.
If provisioning is complete and only the collector join is pending on an unprotected workload, continue the collector
join under its existing authorization step.

**Coordinated workload destroy.** Run `make destroy` from the target workload workspace using the same management
authority used for Guard registration. For a commissioned workload, review the target, host fleet, reservations and
backup disposition and enter `ok` once for the bound plan. The lifecycle claim covers the target Guard withdrawal,
native reset and hard clean, enrollment retirement, and reservation release. Each step verifies the original claim.
The shared
Guard loads a target-only registry change, and every sibling must retain its namespace and Cluster identities, claims,
reservations, API readiness, and Guard denial before the claim can close.

An interrupted run keeps its claim and checkpoints. Before the Cluster delete, `make recover` restores the target
Guard registration, protection and host eligibility after fencing any unconfirmed write. Use `make destroy` to continue
the same claim. After the delete was submitted, recovery verifies its result against the recorded UID and version and
continues the recorded steps while the original approval is valid. The approval allows new destructive steps for
up to 30 minutes. After expiry the engine stops before a new destructive step. Keep the original workspace and
checkpoints for reconciliation. Already recorded closure is verified without extending approval. Earlier
checkpoints with step-by-step approval retain their original confirmation requirements.

### Continue a destroy with missing local retirement evidence

Use the qualified signed Installer release from the original workload workspace. Obtain the original release digest
and the SHA-256 of the original `destroy.json` from the retained evidence. Verify both releases with the installed
Installer. Use the same private state and data roots as the original run.

```bash
continuation_tree=$(ok installer verify "$CONTINUATION_RELEASE" --json | jq -er .directory)
ok installer run "$CONTINUATION_RELEASE" make -f "$continuation_tree/oklab/Makefile" resume-destroy \
  ORIGINAL_RELEASE="$ORIGINAL_RELEASE" ORIGINAL_JOURNAL_SHA256="$ORIGINAL_JOURNAL_SHA256"
```

The continuation verifies the original signed runtime, unchanged configuration and inputs, exact active lifecycle
slot, completed reset and original host identity. It reads the remote retirement seal and binds the readback to a
new scoped plan. Enter `ok` personally for that plan. The recorded reset and proven retirement are skipped. The
engine verifies the remaining host retirement, removes the original enrollment and reservation records, closes
the target audit observer and verifies slot closure. Both workspace release bindings and the historical evidence
remain in place. The separate `destroy-continuation.json` records authorization and readback. A verified finished
continuation returns without a new plan.

**Scale-out.** `cluster.yaml` and `inventory.yaml` stay the only description of the topology and the hosts. Add
one worker to `inventory.yaml` with its `machine_id`, `ssh_fingerprint` and the physical `asset_id`, and raise the
replicas of the worker group in `cluster.yaml` by one. `make scale-out` derives the addition from the difference to
the baseline that the administrator binding authorizes (Day-0 keeps a sealed copy of it) and prints the plan.
The administrator authorizes the plan with `make authorize WORKLOAD=...`; set the printed digest as
`administrator.sha256` and run `make scale-out` again. It pins the new host key, reserves the asset and scales with
the protected engine. After the verified scale-out the administrator runs `make authorize` once more, which seals
the new files as the next baseline. On failure or a declined step the authorized baseline stays as it was. A rerun
before that seal reports `SCALE-OUT VERIFIED` for the same request only; a journal of another request stops.

**Limit (GA blocker S-1).** The engines bind every workload operation to the fleet of the completed bootstrap. Once a
scale-out has completed, the workload's lifecycle commands (reset, destroy, upgrade, protect, a further scale-out) stop
before any change with `GA blocker S-1` until the release that closes it.

**Workload upgrade.** `make upgrade-check` reports the in-place prerequisites. Until GA blocker B-1 is closed,
`make upgrade` stops before any change and says so.

### Reset an audited partial management bootstrap

Use this recovery when the original signed release reached the recorded BYOH
provider checkpoint and stopped before it wrote the management receipt or
installed Guard. A management kubeconfig that the bootstrap fetched before it
stopped is allowed: the reset accepts it only if its single cluster names exactly
the planned management API and CA, binds its digest to the approval, and moves it
into the teardown archive. Any other kubeconfig stops the reset. Keep the
original management workspace, including `day0.yaml`, `known_hosts`, the
bootstrap receipt and the prepared Guard bundle.
Keep both releases installed in the same installer cache and verifiable by the
installed OK CLI.

In the original management workspace, set `ORIGINAL_RELEASE` to the digest that
ran bootstrap, and `FIXED_RELEASE` to the release containing this command. Use the
verified directory reported by `ok installer verify "$FIXED_RELEASE"` for
`FIXED_RELEASE_DIR`. Run the fixed Makefile explicitly so the original workspace
configuration still binds to the old runtime.

```sh
ok installer run "$FIXED_RELEASE" make -f "$FIXED_RELEASE_DIR/oklab/Makefile" \
  reset-partial-management ORIGINAL_RELEASE="$ORIGINAL_RELEASE"
```

Review the SSH target, API endpoint, cluster UID, container ID, original release
and bootstrap plan digest before confirming. The host runner checks that
workloads, reservations, enrollment and Guard changes are absent. It fences the
operation, pauses the one owned Kind container, archives the original active
and rotated API audit files under `/root/ok-lab/teardown/<management-uid>/api-audit/`,
and verifies the per-file SHA-256 manifest before removing the container. Host
packages, networks and other runtime resources stay in place.

If the command is interrupted, keep both release digests and run the same
command from the same workspace. The receipts distinguish an interrupted pause,
archival and removal. If the identity or evidence differs, preserve the receipts
and resolve the discrepancy before proceeding. After `PARTIAL MANAGEMENT RESET
VERIFIED`, retain the local receipt and remote audit archive, then start a
fresh management installation with the fixed release.

#### Guided installations (`ok init` / `ok up`)

A guided management bootstrap that stopped on a defect of its signed release
stays `management bootstrapping`. `ok down` then reports "management bootstrap
may still be open; run ok recover before teardown". `ok recover`, however,
resumes the bootstrap with the same bound release and stops again on the same
defect. A context also cannot be bound to another release. Install the fixed
release next to the original one and run the audited reset above from the
context's management workspace (`$XDG_STATE_HOME`, by default `~/.local/state`):

```sh
ok installer pull "<registry>/<repository>@$FIXED_RELEASE" --version <version>
ok installer verify "$FIXED_RELEASE"
cd "$XDG_STATE_HOME/ok/installations/<context>/management"
ok installer run "$FIXED_RELEASE" make -f "$FIXED_RELEASE_DIR/oklab/Makefile" \
  reset-partial-management ORIGINAL_RELEASE="$ORIGINAL_RELEASE"
```

With the OK CLI of the fixed release, `ok init --context <context>` then verifies
the archived reset and reports that the installation has a verified teardown.
`ok status` of that context still runs its original release and does not report
the reset. Start the fresh installation in a new context with the same inputs,
`ok init --context <new-context> ...`, followed by `ok up`.

## First-boot API audit logs

Set `apiAudit: true` at the top level of the private `day0.yaml` before running
`make bootstrap` in the fresh management workspace and in each workload
workspace. Omit the field for the existing behavior. `make provision-plan`
displays the policy digest and renders the same first-boot API audit settings
used by `make provision`. The management bootstrap and workload provisioning
checkpoints bind the choice and policy digest. Changing the setting on an
existing deployment does not retrofit audit history and is rejected on resume.

Fresh Kind management mounts the policy and log directory from the installation
host before the first API-server process starts. In existing-management mode the
administrator must already have deployed the same metadata-only policy and
host-backed paths. The optional preflight needs read access to kube-system
Pods. The Make workflow verifies the serving static Pods, audit flags and mounts.
For existing management, the administrator must also verify the actual policy
bytes and log collection independently. Day-0 makes no management changes to
install auditing in this mode.

Kubeadm writes the workload policy through the native control-plane
configuration before `kubeadm init`. The API servers audit write requests and
Secret get/list/watch at `Metadata` level. Request and response bodies are never
included by this policy. The API server uses `blocking-strict` and rotates its
JSON logs at 50 MB with a maximum of 16 rotated files and 30 days of retention.
The installation host stores management logs in `/root/ok-lab/api-audit`. Each workload
control-plane host stores its logs in `/var/log/openkubes/audit`. These paths are
root-only and persist across API-server container restarts. For a new management
bootstrap, archive existing logs outside the active directory before proceeding.

Local retention is the default in Production and Development Mode. The
existing Kubernetes API audit policy remains mandatory. The API servers
must use the pinned audit settings and durable host mounts. Teardown retains
the underlying workload audit logs and records their checksums. The
management audit logs are retained with the verified teardown archive on the
management host. This evidence shares the hosts' failure domains and remains
subject to the existing log rotation limits.

For qualification that requires independent off-host protection, begin
off-host capture before opening lifecycle operations.
Use the existing pinned SSH route and keep the destination outside Git with mode
0700. For each API server, set `host`, `known_hosts`, `log_path` and `archive` to
its sealed values. Run the observer independently from a trusted collector:

```bash
umask 077
ssh -n -F /dev/null -o "UserKnownHostsFile=$known_hosts" \
  -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes \
  -o HostKeyAlgorithms=ssh-ed25519 -o UpdateHostKeys=no -o ControlMaster=no \
  -o ControlPath=none -o KnownHostsCommand=none -o VerifyHostKeyDNS=no \
  -o BatchMode=yes "root@$host" "tail -n +1 -F -- '$log_path/api.ndjson'" \
  >> "$archive/api.ndjson" 2>> "$archive/observer.log"
```

Keep the original rotated segments as well. After a disconnect, reconcile the
archive against the original segments by API-server identity, `auditID` and
stage before relying on coverage. A running observer or an audit mount does not
establish complete collection. Qualify request and terminal-event correlation
and off-host retention on all APIs before relying on the resulting evidence.

### Off-host collector (management and workload workspaces)

Select `ok init --audit-collector` or configure the collector in the management
profile. The existing `--audit-local` option still runs the collector on a
separate Linux operator host. Workloads inherit the management audit policy.
The configured collector, its SSH fingerprint and the archive path are bound
to the original bootstrap. An existing installation stops if that configuration
is removed or replaced. A deployment using an independent collector specifies:

```yaml
apiAudit: true
audit:
  collector: {sshHost: audit.example.test, sshFingerprint: "SHA256:...", path: /srv/okx-audit}
```

`make bootstrap` ends by joining the management API server, and `make provision`
ends by joining the workload's control-plane API servers. A fresh standalone
management bootstrap includes the collector address, SSH fingerprint and
archive path in its single approval. The engine rechecks the approved inputs
and the resulting management identity before the collector join. If bootstrap
was already completed and the collector join is pending, the next invocation
asks once for the pending join. Before `ok` Make only
checks an existing collector pin; after one `ok`, it pins the collector key from
`sshFingerprint`, takes each API server's host key only from the workspace
`known_hosts`, and installs:

- on each API server host, a read-only forced command (`okx-audit-export`) and
  the collector's key restricted to it (`restrict,command=...`);
- on the collector, one systemd observer per API server running the command
  above, and a timer that archives each rotated segment once and never replaces
  a stored one. A differing copy stops that unit.

An observer that reconnects reads the active log again from its start, so the
followed copy can repeat lines; the archived rotated segments are exact copies.

`make status` (management) and `make lifecycle-status` (workload) read the
coverage back from the collector: `AUDIT COVERED` needs an active observer and
archived bytes; everything else is `AUDIT NOT COVERED`. Make never removes the
durable host copies or the archive.

The collector binds each observer to the management UID and, for workloads, the
workload Cluster UID. A coordinated workload destroy stops only that workload's
observers after its teardown has been verified. Management destroy then stops
the management observer. Both verify the exact units and original source
binding, retire the scoped host pins from active collector trust and record
those pins with the retained archive checksums. A source from an earlier release
that lacks a generation binding requires reconciliation before it can be
stopped automatically. Routing, firewall state, VPN, and other observers are
outside the shutdown scope.

#### Recover a collector blocked by legacy observers

Use the signed recovery release from the **existing management workspace**.
Verify both its bound release and the legacy release in the installed
installer cache. Supply the original legacy workspaces directory, containing
the archived management teardown and its workload workspaces, and the old
management UID from the teardown receipt.

```sh
RECOVERY_TREE=$(ok installer verify "$RECOVERY_RELEASE" --json | jq -er .directory)
ok installer run "$RECOVERY_RELEASE" make -f "$RECOVERY_TREE/oklab/Makefile" \
  reconcile-legacy-audit ORIGINAL_RELEASE="$WORKSPACE_RELEASE" \
  LEGACY_RELEASE="$LEGACY_RELEASE" LEGACY_WORKSPACES="$LEGACY_WORKSPACES" \
  LEGACY_MANAGEMENT_UID="$LEGACY_MANAGEMENT_UID"
```

The plan verifies the empty, uncommissioned live management API, the old
management archive on its pinned host and the matching workload closure
receipts. Review the cohort and type `ok`. The recovery stops only those
observer instances and their timers. It preserves their checksummed files
under `.legacy-<old-management-uid>` in the collector's existing archive.
The previously staged `management.env.new`, if it matches the live
generation, is preserved beside the source files with a generation-qualified
name. The old management archive can already contain lines collected from the
live API before reconciliation. Preserve those lines with the historical
archive, with attribution unresolved.

Repeat the same recovery command if it is interrupted. It verifies the
recorded boundary and asks again before continuing an incomplete operation.

To continue an interrupted run with a corrected signed recovery release,
verify the previous recovery release in the installer cache and add
`PREVIOUS_RECOVERY_RELEASE` and `PREVIOUS_JOURNAL_SHA256` to the same command.
Use the previous release digest and the SHA-256 of the existing collector
`plan.json` from trusted read-only evidence. The corrected runtime verifies
that journal and the original source scope, then presents a new plan for
personal `ok` authorization. It verifies already stopped observers without
starting them and preserves the original journal and audit archive.
A completed retry verifies archived bytes without stopping any observers.
After `LEGACY AUDIT RECONCILED`, resume from the same management workspace.
If its original signed release stops on the completed bootstrap plan after
adding the approved collector SSH pin, use the fixed signed release:

```sh
RECOVERY_TREE=$(ok installer verify "$RECOVERY_RELEASE" --json | jq -er .directory)
ok installer run "$RECOVERY_RELEASE" make -f "$RECOVERY_TREE/oklab/Makefile" \
  resume-management-bootstrap ORIGINAL_RELEASE="$WORKSPACE_RELEASE"
```

The recovery verifies the saved bootstrap receipt and the management host
checkpoint. It allows only the single, independently pinned collector SSH
entry appended after the completed bootstrap. The existing workspace binding
and historical audit archive stay in place. An installed collector is
verified using its generation, active units and restricted access. A
completed join reports `AUDIT COLLECTOR VERIFIED` without an approval prompt.
Review the plan and type one `ok` only if the collector still needs to join.
Expect `BOOTSTRAP PASS: existing verified management` and
`AUDIT COVERED: management` once the observer has collected bytes.

## Supply-chain limits of the development installer

These exceptions apply to the pinned development BYOH installer and Cilium
renders on isolated, disposable hosts. Review the [qualification gates](day0-release-qualification.md)
before operating a lab. The historical references in the installer, CAPI, and
Cilium locks identify the original verification notes. The locks retain their
exact bytes.

- The connected BYOH installer checks the containerd and runc downloads against
  checksum files fetched from the same GitHub release. These checks detect
  mismatched bytes. A compromised publisher or download origin could supply
  both changed binaries and matching checksums. The installer does not enforce
  the reviewed hashes or independently verify release signatures before execution.
- The connected installer fetches the Kubernetes package repository signing
  key over TLS and gives it to APT without checking a separately pinned
  fingerprint first. APT verifies repository metadata against that key. A
  substituted key and repository could therefore pass the installation check.
- The Cilium chart archive and image digests pin the reviewed bytes. This path
  does not verify publisher signatures on the charts or images. Digest equality
  establishes byte identity and depends on how the approved pins were obtained.

For the development workflow, run
`scripts/mgmt/remote.sh byoh-install-verify <lab> <host>` over pinned SSH for
each installed host using the corresponding installer lock. Confirm the
runtime hashes and versions, package versions and integrity, and APT source and
key fingerprint before proceeding. This verification happens after installation
and cannot prevent bytes from having run with root privileges. Treat a mismatch
as a failed gate and replace or investigate the disposable host before reuse.

For production, require verified mirrors or pre-execution verification that
enforces reviewed digests, independently trusted release signatures and
repository key fingerprints. Apply publisher signature verification to the
Cilium charts and images, and pin the kubeadm image set by digest. The
[artifact bundle workflow](airgap-bundle.md) verifies its own pinned files,
repository metadata and named OCI evidence. Those checks apply to that workflow
and do not change the connected installer or make these DEV-only exceptions
acceptable for production.

## Provisioning handoff and residual race boundaries

The Python entry point hands the existing provisioning engine an owner-only
contract sealed with a SHA256 digest. It binds the management kube-system UID,
namespace UID, enrolled ByoHost UIDs, TLS and SSH pins, and exact inventory and
Cluster input bytes. The engine checks the live identities before the first
mutation, after operator confirmation and immediately before Cluster creation.
Grant cleanup checks the management and namespace identities before making
writes and leaves the checkpoint unclear on verification failure.

Kubernetes applies resourceVersion and UID preconditions to individual objects.
ByoHost label writes use the observed resourceVersion, CSR approval uses
JSON Patch tests for both UID and resourceVersion, and credential and retained
artifact deletes use object preconditions. Namespace, management and host
reads and the subsequent Cluster POST are separate requests. A namespace or
host replacement, or a provider rollout between the last check and the write,
can still race the client. The same boundary applies to gateway discovery and
the first upload. Use one designated operator workspace and exclude
concurrent lifecycle, controller-configuration and gateway writers. The
[disposable API-server qualification plan](day0-qualification.md) covers the
server-enforced parts of the contract.

### Operate the native workload

Use the same private workspace and deployment configuration throughout.
These targets resolve the original management and enrollment receipts, YAML
or JSON inventory and dedicated SSH trust ledger. Use `ok` at each
Day-0 confirmation. The reset, protection, artifact-retirement and enrollment
retirement authorizations remain separate.

```sh
make lifecycle-status LAB="$LAB"
make scale LAB="$LAB" CLUSTER=/absolute/private/scale-intent.yaml
make protect LAB="$LAB"
make upgrade-check LAB="$LAB" K8S_VERSION="$TARGET"
make upgrade-run LAB="$LAB" K8S_VERSION="$TARGET"
```

Scale before activating protection. The current scaling target refuses
protected namespaces. Protection requires a completed native provisioning
receipt and a guard registry containing either no entries or just this
Cluster UID. For existing management, have the administrator register the
exact Cluster UID before running `make protect`. The target verifies that
the guard denies a server dry-run Machine delete.

Upgrade still requires the approved package lock, compatible Cilium,
pinned Extension and discovered hooks, RuntimeSDK and InPlaceUpdates
feature gates, a protected namespace and live datastore, drain and networking
checks. The signed direct workflow leaves backups outside OpenKubes.
Legacy upgrade commands retain their existing backup gate. For gateway and
other independently prepared management, the in-place installer remains
the separate administrator step for the Extension, controller gates and
ExtensionConfig. On existing management, supply a `management.gatewayContract`
when using the pinned HAProxy host-step checks. It names the prepared
gateway and uses the independently pinned SSH ledger. This setting grants
no authority to alter controllers or gateway configuration.

For fresh management created by the Day-0 gateway bootstrap, use the
existing installer with the same private gateway contract declared in
`day0.yaml`. The build is local and verifies the pinned artifacts. Each
write requests its own `ok`. Use these steps before upgrade preparation.

```sh
export OKC_DAY0_CONFIG="$DAY0_CONFIG"
export OK_LAB_MGMT_CONTRACT=/absolute/private/gateway-contract.json
K8S_VERSION="$TARGET" scripts/mgmt/remote.sh inplace "$LAB" build
scripts/mgmt/remote.sh inplace "$LAB" extension
scripts/mgmt/remote.sh inplace "$LAB" gates
scripts/mgmt/remote.sh inplace "$LAB" extensionconfig
```

If a bundle already exists, verify that it has the intended Cluster UID and
package lock before use. Existing independent management must use its
administrator-approved installation procedure; the gateway installer
accepts only the management it bootstrapped.

### Reset and clean an existing Day-0 deployment

Use the original private workspace, management and enrollment receipts, and SSH
trust ledger for the same lab. The reset targets read `day0.yaml` and prefer
`inventory.yaml`, then `inventory.yml` or `inventory.json` in `OKLAB_WORKSPACE`.
Use `DAY0_CONFIG` and `INVENTORY` for explicit paths. They check the recorded
management, namespace, and ByoHost identities with the same strict SSH policy
as Day-0 provisioning. No infrastructure provisioning state is required.

Day-0 bootstrap prepares the management providers and scoped RBAC. If the
guard has never been installed on that bootstrap-managed cluster, install
the reset prerequisite with `make install-reset-guard LAB="$LAB"` using the
same `DAY0_CONFIG` and `INVENTORY`. This uses the existing pinned in-place
bundle builder and guard installer and asks the operator to type `ok`.
It leaves the workload namespace unlabelled and the extension undeployed.
The installer needs the existing cert-manager CRD and a verified bundle
or the usual independent image reproduction prerequisites.

```sh
make reset
```

From the linked Day-0 workspace, `make reset` runs native reset, hard cleanup
and clean-host verification under the existing lifecycle lock. It stops at
the first failed phase and prints `RESET PASS` only after the phases and
release checks succeed. Rerun from the same workspace to resume. The existing
release checkpoint and host cleanup evidence determine what can be skipped.
Each destructive gate retains its own confirmation. Reset deletes workload
data and preserves management, enrollments, host identities and deployment
configuration.

`make native-reset`, `make hard-reset` and `make verify-clean` remain available
for individual operations and recovery. The legacy `make reset LAB=...`
from the repository checkout retains its native reset and backup workflow.
Day-0 reset can proceed without an etcd snapshot. The workload kubeconfig
must use the Cluster's HTTPS endpoint, embedded CA and inline client
credentials. The Guard and upgrade interlocks still apply. A hard reset can
start with native reset or resume from its completed checkpoint. Clean
verification is read-only and accepts an optional `HOST`. Optional reset
backup verification reuses the private workload kubeconfig that already
passed strict validation. Reset records each active guard apply with UID
and resourceVersion before sending it. Recovery waits for verified fencing
and the guard rollout before reporting completion. A newly staged registry
ConfigMap can be left unused after interruption. It cannot change the
active registry without the bound Deployment apply. An opened reset from
older code without a guard checkpoint needs operator reconciliation before
resuming. Keep one designated
operator workspace with no concurrent writers. Identity reads and operations
on separate Kubernetes resources remain separate API requests. If the scope
changes mid-reset, preserve the checkpoint and reconcile before proceeding.
Quarantine and protection label writes test both the observed UID and
resourceVersion. The reset checkpoint records each patch before submission.
On resume or recovery, the workflow checks the same object's version. If
the version is unchanged, a UID- and version-bound metadata annotation
advances it so the original patch cannot apply later. The workflow verifies
the new version before clearing the pending intent and planning further
writes. A failed read or fence leaves the intent open. Use the existing
`make reset-recover LAB="$LAB"` to restore protection explicitly.
An interrupted reset checkpoint created before label intents were recorded
requires manual reconciliation because it lacks the original patch evidence.

The legacy `make reset` path and upgrades still require their existing backup checks.


After a successful hard reset, verify the same namespace and fleet before
reusing the enrolled hosts.

```sh
make handoff-check LAB="$LAB" CLUSTER="$CLUSTER"
make provision INVENTORY="$INVENTORY" CLUSTER="$CLUSTER"
```

Provisioning verifies the original generation, archives its receipts, and
asks separately before retiring its approvals and retained artifacts.
For deliberate enrollment retirement instead of host reuse, provide a
fresh recovery snapshot qualified before deletion. An operator can opt in
to validating an existing snapshot with `make native-reset LAB="$LAB"
VERIFY_RESET_BACKUP=1` or `make reset VERIFY_RESET_BACKUP=1` from the linked
workspace. The standard destructive reset still permits proceeding without
a snapshot. Retirement accepts that reset recovery receipt or a verified,
closed upgrade backup
for the same Cluster, within the existing 24-hour freshness window.
For a completed native reset intentionally performed without a backup, pass
`RETIRE_WITHOUT_BACKUP=1` to retire that Day-0 enrollment. The workflow
verifies the original reset, cleanup, UID and host evidence, seals the
no-backup decision into the retirement plan and warns of data loss before
the separate confirmation. This option cannot override recorded recovery
evidence or authorize a legacy or RAW retirement. An open, incomplete or
inconsistent upgrade history blocks the exception. Any recorded run must
match its sealed closure and the workspace's management pins.

| Field | Management CA representation |
| --- | --- |
| `mgmtCA` in sealed WP2 upgrade records | SHA256 of the exact embedded Base64 CA text |
| `caSHA256` in the Day-0 management scope | SHA256 of decoded CA bytes |
| `managementCADecodedSHA256` in the retirement plan | SHA256 of decoded CA bytes |
| `OKC_MGMT_CA_SHA256` supplied to upgrade tooling | SHA256 of decoded CA bytes |

Retirement verifies the decoded CA pin and management endpoint first. It
then hashes the exact embedded Base64 text from that same validated
kubeconfig to check `mgmtCA`. The decoded hash is never accepted for
`mgmtCA`. Keeping the WP2 representation preserves the original sealed
state and makes both current and archived records verifiable without a
schema migration.

```sh
make retire-enrollments LAB="$LAB"
# Explicit recovery for just one selected host
make retire-enrollments LAB="$LAB" HOST="$HOST"
```

Retirement verifies the cleaned native reset, exact enrollment identities,
effective SSH trust, snapshot checksum and sealed fleet scope. It records
per-host results, resumes only when receipts and current state agree, and
keeps the 30-minute operator authorization. The retired management or
namespace is handled separately. Keep the designated workspace exclusive.
Namespace, host, registry and Cluster admission reads are separate
requests, so per-object preconditions cannot fence an external writer
across those resources.
