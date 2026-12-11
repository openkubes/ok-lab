# WP9.17 real-host development demonstration

**Status: historical Scaleway demonstration.** For current installations use the
[standalone operator contract](operator-ux-contract.md). The historical steps
below document their original reviewed checkout. Use a single authorized operator and an exclusive execution window. Stop the entire run on any failure, lost or ambiguous response, or unexplained lifecycle effect. Keep the existing slot and journals. Do not retry a failed lifecycle operation, clear a slot or grant takeover authority.

## Existing Scaleway environment

Reuse the established private network, gateway and single management cluster. Use four existing Ubuntu AMD64 hosts, split into two one-control-plane, one-worker cohorts. Keep the fifth host outside both enrollment inventories. No new VM, public IP, gateway or load balancer is part of this plan. The operator must independently verify two distinct, stable workload API listeners. Test reachability from the operator, management plane and the appropriate BYOH hosts before admission. The prototype uses distinct control-plane private addresses on TCP 6443, subject to routing and TLS verification. The two workload networks must be distinct from each other and the infrastructure networks.

The previous WP8 workload was reset, both host enrollments were retired, and all five physical hosts passed SSH identity and networking verification. Historical unclaimed ByoHost objects remain in the old namespaces. Verify the retained retirement receipts and effective permissions before permitting new enrollment. Do not remove historical objects by hand.

The approved WP9 provider rollout is complete on the original management cluster. CAPI and KCP remain at v1.14.4 with ClusterTopology enabled. Manual BYOH CSR mode, hardened RBAC, the pinned Guard and management TLS identity were preserved. The live BYOH serving endpoint and certificate passed independent verification. Keep the existing provider pins and preserve the rollout receipts. The lifecycle coordination namespace and its reservation authority must be commissioned separately before shared enrollment or provisioning.

## Operator command sequence

The first block creates private workspace templates only. Use `PYTHON` explicitly if the selected checkout's default Python cannot import PyYAML.

```bash
OKLAB=/absolute/path/to/reviewed/ok-lab
DEMO=/absolute/private/wp917-demo
make -C "$OKLAB" init WORKSPACE="$DEMO/a" MANAGEMENT_MODE=existing
make -C "$OKLAB" init WORKSPACE="$DEMO/b" MANAGEMENT_MODE=existing
```

Fill each `day0.yaml` with the same independently verified management API/context and CA, and a distinct lab/host-pool name. Supply `inventory.yaml` with precisely two eligible hosts per namespace and `cluster.yaml` with one control plane, one worker and the approved singleton endpoint. Use the same independently authenticated owner-only `authority.json` in both workspaces. Its `assets` object maps stable hypervisor IDs to `machineID` and `sshFingerprint`. Its `listeners` object maps stable listener IDs to arrays of exact `{host, port}` endpoint aliases. The expected hash comes from independent administrator verification of one authority document covering both workspaces. The document author attests the actual VM and listener identities. Repository-local names, DNS resolution and SSH pins alone cannot provide that attestation.

Pin each host with the fingerprint independently read from its VM console, then validate the native intent before requesting approval.

```bash
OK_LAB_HOME="$workspace" DAY0_CONFIG="$workspace/day0.yaml" \
  "$OKLAB/scripts/mgmt/remote.sh" trust-host "$ADDRESS" "$CONSOLE_FINGERPRINT"
(cd "$DEMO/a" && make provision-plan)
(cd "$DEMO/b" && make provision-plan)
```

For this disposable Scaleway lab, the owner explicitly waived backup, snapshot and migration requirements. The waiver is scoped to the current lab. It leaves normal reset and upgrade recovery policies intact. Preserve qualification evidence and verify the exact active Cluster UID before requesting the separate workload-reset authorization.

**Historical cleanup command sequence, already completed.** For a separately authorized reset and retirement of this exact generation, the reviewed legacy workspace was at `266c7520cfc6ecc6dceb7937f1987a6a7d263f10`. Execute one target at a time and stop on failure. The no-backup retirement opt-in still requires the original completed no-backup reset checkpoint and unambiguous upgrade history.

```bash
cd "$HOME/.ok-scaleway-lab/wp8-live-1plus1"
make native-reset
make hard-reset
make verify-clean
make retire-enrollments RETIRE_WITHOUT_BACKUP=1
```

Keep the five VMs, management VM and existing network in place. If the in-place transition cannot complete, request separate explicit authorization for the exact six-VM destruction and recreation scope before invoking infrastructure automation. Do not remove historical registrations manually.

The completed management rollout used the existing hardened BYOH installer with the lock-verified WP9 install bundle. A future rollout requires separate management authorization. The raw locked manifest contains broad legacy host bindings. The installer filters these on a hardened deployment. Verify the management/gateway identity, prior Deployment UID, CAPI pin, controller bundle provenance and exact WP9 digest. Require manual CSR mode, healthy serving webhook endpoints and CA, and continued broad Secret denial. Keep the Guard, extension and agent pins unchanged. Do not recreate Kind as part of the controller rollout.

## Authorized demonstration

Before approval, independently authenticate all four VM asset bindings and both API listeners. The prepared Scaleway example uses one direct singleton control-plane address per workload. The pinned control-plane host must own the address and TCP 6443 must refuse connections before provisioning. The existing native readiness path verifies the enrolled workload API with TLS once it starts. Other endpoint topologies remain outside this demonstration.

The operator confirms exclusive control of management writes, SSH mutations and endpoint assignments for the entire window. Preserve steady-state CAPI reconciliation. Establish the initial immutable catalog and slot once with `make demo-commission`. The catalog hash comes from independently verified asset and listener evidence. Never recreate these objects to unlock an aborted run. Use the existing qualified BYOH source checkout only for the already pinned registry renderer and reuse the qualified agent bundle.

```bash
# Set DEMO, AUTHORITY, AUTHORITY_SHA256, AGENT and BYOH from the approved private inputs.
run_cluster() (
  cd "$DEMO/$1" &&
  WP917_DEMO=1 make bootstrap &&
  make reserve RESERVATION_AUTHORITY="$AUTHORITY" RESERVATION_AUTHORITY_SHA256="$AUTHORITY_SHA256" &&
  WP917_DEMO=1 make enroll AGENT_DIR="$AGENT" RESERVATION_AUTHORITY="$AUTHORITY" RESERVATION_AUTHORITY_SHA256="$AUTHORITY_SHA256" &&
  WP917_DEMO=1 make provision AGENT_DIR="$AGENT" RESERVATION_AUTHORITY="$AUTHORITY" RESERVATION_AUTHORITY_SHA256="$AUTHORITY_SHA256" &&
  OK_LAB_BYOH_REPO="$BYOH" make register-guard &&
  WP917_DEMO=1 make protect RESERVATION_AUTHORITY="$AUTHORITY" RESERVATION_AUTHORITY_SHA256="$AUTHORITY_SHA256" &&
  make lifecycle-status
)
(cd "$DEMO/a" && make demo-commission RESERVATION_AUTHORITY="$AUTHORITY" RESERVATION_AUTHORITY_SHA256="$AUTHORITY_SHA256") &&
run_cluster a && run_cluster b
```

The commissioning command must succeed before starting the function. At each `Okay` prompt, authorize only the displayed scope. Registration and protection remain distinct administrator and operator actions. Require all three `DEMO ... QUIESCENT` results and `GUARD REGISTRATION VERIFIED` for A before starting B. Enrollment requires the original completed host receipts, absent bootstrap requests and a passing Secret denial audit. Provisioning requires terminal native topology, workload readiness and exact claims after the grant watcher stops and temporary grants are revoked. Protection requires a UID-bound namespace label write and verified Guard denial. Guard registration must preserve sibling entries and protection during B's rollout.

If the command fails, preserve the original receipts and any occupied slot. This successful-path demonstration never uses timeout or administrator override to take over, and it does not qualify interrupted-operation recovery. Operation fencing across interrupted API, CAPI and remote-host effects, and management disaster recovery with original reservation and coordination identities, remain mandatory GA follow-ups under OKLab issue #3. Production activation and final signing remain gated.
