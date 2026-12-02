# WP9.17 real-host development demonstration

**Status: NO-GO for execution.** This plan is for operator approval after the outstanding coordination and registration gates close. The disposable fixture established management-side reconciliation and a sampled Guard rollout. It supplied synthetic hosts and endpoint intents and created no workload nodes.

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

**After approval and a reviewed end-to-end fencing path**, bootstrap both scopes and acquire the authoritative reservations before enrollment. In the management coordination namespace `okx-lifecycle-system`, the administrator must protect the immutable `reservation-authority` ConfigMap containing the approved `managementUID` and `authoritySHA256`. The management administrator also establishes the `lifecycle-operation` ConfigMap bound to the same management UID, starting with epoch `0` and phase `idle` for a new management record. Only scoped trusted coordinator writers may patch the existing slot or create reservations. The slot is retained across runs. Its UID and epoch must survive recommissioning, with explicit recovery after a management restore. Never recreate the slot or replace the catalog to unlock an unresolved operation. Prevent deletion and renaming of reserved keys during this phase. Create-only delayed requests are fenced by the continued presence of the exact immutable records. Reservation release and transfer need separate qualification.

```bash
AUTHORITY="$DEMO/authority.json"
# Set AUTHORITY_SHA256 from the independent administrator approval.
(cd "$DEMO/a" && make bootstrap)
(cd "$DEMO/b" && make bootstrap)
(cd "$DEMO/a" && make reserve RESERVATION_AUTHORITY="$AUTHORITY" RESERVATION_AUTHORITY_SHA256="$AUTHORITY_SHA256")
(cd "$DEMO/b" && make reserve RESERVATION_AUTHORITY="$AUTHORITY" RESERVATION_AUTHORITY_SHA256="$AUTHORITY_SHA256")
(cd "$DEMO/a" && make reservation-plan RESERVATION_AUTHORITY="$AUTHORITY" RESERVATION_AUTHORITY_SHA256="$AUTHORITY_SHA256")
(cd "$DEMO/b" && make reservation-plan RESERVATION_AUTHORITY="$AUTHORITY" RESERVATION_AUTHORITY_SHA256="$AUTHORITY_SHA256")
```

Require every asset and listener binding to read back as `bound`. The workspace records the first verified reservation UIDs and requires the same objects on resume and before enrollment. An exact payload on a replacement ConfigMap is insufficient. Resume an interrupted reservation only in the same workspace and against the original authority and scope. No expiry takeover or manual checkpoint removal. This candidate implements coordination for reservation acquisition only. A complete reservation set does not authorize either workload operation by itself.

The sequence below remains **NO-GO** after the reservation checks. Shared enrollment still stops before issuing bootstrap credentials or dispatching host changes. Explicit provisioning still stops before submitting a Cluster or authorizing BYOH claims. Protection also retains its shared-management gate. The missing lifecycle handoffs must prove the original API writes are fenced, operation-triggered CAPI effects have settled, and enrolled hosts cannot receive or finish stale dispatches. Steady-state CAPI reconciliation remains enabled.

For an already provisioned, unprotected target, a management administrator can use `make register-guard` with the qualified BYOH source checkout and pinned Kustomize used by the existing registry renderer. This Make path takes the shared slot after an `Okay` confirmation, records the original plan, stages an immutable ConfigMap, and submits one UID/resourceVersion-bound Deployment pointer patch. It releases the slot only after exact pointer readback, the ready pinned serving endpoints, and continued sibling Machine-delete denial. Guard registration does not authorize or activate workload protection.

On a lost response or interrupted rollout, rerun `make register-guard` in the same workspace. If the switch was observed exactly and the checks pass, the rerun closes the original operation. An unchanged pointer with the original resourceVersion is unresolved. A changed resourceVersion with the old pointer fences the patch but still stops automation. If a failure cannot be reconciled, terminate this disposable run and preserve both the journal and slot. The flow never rebases a pending patch or takes over an occupied slot. During the demonstration, the designated administrator must be the sole writer to the Guard Deployment, registry ConfigMaps and lifecycle slot. Kubernetes does not offer a transaction spanning those objects, the target namespace and Cluster. The Guard-only closure does not establish quiescence for enrollment, provisioning or reset.

```bash
cd "$DEMO/a"
make enroll RESERVATION_AUTHORITY="$AUTHORITY" RESERVATION_AUTHORITY_SHA256="$AUTHORITY_SHA256"
make handoff-check
make provision
make register-guard
make protect
make lifecycle-status

cd "$DEMO/b"
make enroll RESERVATION_AUTHORITY="$AUTHORITY" RESERVATION_AUTHORITY_SHA256="$AUTHORITY_SHA256"
make handoff-check
make provision
make register-guard
make protect
make lifecycle-status
```

Run sequentially and stop on the first failure. Check both workloads' verified TLS APIs, both nodes Ready in each, native owner and provider IDs, exact claims, Cilium and DNS. Keep A's observer active during B registration and test expected Machine-delete denials on both scopes after protection. Do not approve a successor on expired lease alone. Require effective API revocation/fencing, terminal proof for the operation's CAPI descendants and host dispatch denial plus verified completion of dispatched effects. Preserve unresolved intents. Reset or optional scaling requires its own separate approval.

## Approval checklist

Bind approval to the isolated management kube-system UID and CA, private workspaces, exact candidate commit and component pins, four authoritative VM IDs and both listeners, separate namespace UIDs and both intent hashes. No shared forward writes before durable Guard switch recovery, reservation acquisition, and all three lifecycle effect gates pass in the integrated environment. Retain issue #3 for combined GA qualification. No production activation, final signing, extension upgrade or paid cloud allocation is authorized by this plan.
