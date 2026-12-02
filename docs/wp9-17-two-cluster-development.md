# WP9.17 two-cluster development milestone

The fixture models two minimal workload Clusters on one disposable management plane using distinct namespaces, endpoint intents and planned two-host inventories. A real-host demonstration requires separate operator workspaces and verified listeners. The Day-0 planner and workspace SSH pins verify the current installations against the administrator's fixture ledger. Each reserved key binds to the namespace UID and is linked to the Cluster UID after it exists. In a real deployment acquire reservations before enrollment or opening the workload listener. A different name or DNS alias cannot be used to acquire the same asset or listener twice. The fixture ledger does not attest physical infrastructure.

## Development gate

`make register-guard` verifies the completed native provisioning checkpoint, exact Cluster UID and pinned serving Guard. The designated management administrator confirms an exact switch plan. The shared lifecycle slot covers immutable registry staging, one Deployment pointer update and verified closure. An ambiguous switch keeps its original intent and slot. The same Make invocation can reconcile a completed rollout and close the original operation after proving sibling protection. See the [real-host runbook](wp9-17-real-host-runbook.md) for the operator sequence and remaining workload gates.

## Real-host operator approval boundary

Seal one approval for the isolated management identity, both namespace UIDs, both workload intents, the disjoint authoritative asset cohorts, the separately reserved API endpoints and exact component pins. Infrastructure must already have independently verified SSH trust and isolated network paths. Verify that neither cohort nor endpoint serves another workload. Keep any credentials and detailed run receipts in the private workspaces.

After the lifecycle gate closes, qualify one operation at a time. Provision A and verify its ownership and API, then register and protect A. Repeat for B while observing A's Guard denials and availability. Change one target at a time and verify sibling identity, protection, claims, endpoint and CAPI reconciliation. Exercise an interrupted registration and an interrupted mutating operation before granting successor authority. Require positive quiescence or a proven fence for each effect channel before the other workload's operation. Leave the unresolved operation sealed if the proof is incomplete. Reset and cleanup require their own explicit destructive authorization.

Two real workload clusters, interrupted-operation recovery, and the rest of the combined GA evidence are tracked in OKLab issue #3. This development increment does not change pins or reopen WP4 evidence.

## Observed in the disposable integration fixture

Two native Cluster and ByoCluster objects reached infrastructure readiness through the running CAPI and BYOH controllers. The existing lock verified the AMD64 manifest bytes. Its controller crashed under local AMD64 emulation, so the fixture used the published ARM64 digest from the hash-verified locked index. The substituted fixture manifest is separate from the locked installable manifest and manual CSR approval stayed enabled. Both endpoint intents used documentation addresses, and no agents or workload nodes were enrolled.

The fixture bound four asset reservations and two endpoint reservations to the actual fixture namespace and Cluster UIDs. It discarded the acknowledgement after the scoped administrator changed the Guard pointer, re-read the Deployment UID and exact immutable payload, and verified that replay of the original request failed. The sibling's dry-run Machine deletions stayed denied through sampled overlap. The original AMD64 Guard pin was retained. This models readback after an interrupted response. The subsequent Make recovery is covered by offline regressions. Real-host execution of that Make path remains outstanding.

A run-specific Linux systemd fixture unit was still active after the Lease expired. The fixture retained the predecessor and verified the exact unit's successful completion and inactive state. This was an observation of one known unit dispatched in the disposable environment. It did not prove that stale SSH or BYOH dispatch is fenced, or that operation-triggered CAPI effects have reached a safe terminal state. These remain successor-authority gates.
