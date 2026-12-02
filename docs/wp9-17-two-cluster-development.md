# WP9.17 two-cluster development milestone

The fixture models two minimal workload Clusters on one disposable management plane. Each namespace has a separate operator workspace, endpoint and two-host inventory. The Day-0 planner and workspace SSH pins verify the current installations against the administrator's fixture ledger. Each reserved key binds to the namespace UID. A different name or DNS alias cannot be used to acquire the same asset or listener twice. The fixture ledger does not attest physical infrastructure.

## Development gate

`make register-guard` now resolves the Day-0 workspace. It verifies the completed native provisioning checkpoint, exact live Cluster UID and pinned serving Guard. It can verify an existing registration and refuses a new write while management-wide recovery is unqualified. The separate protection gate remains in effect.

Before enabling registration writes, reuse the existing immutable registry staging and exact Deployment write-intent mechanism. Record the original Deployment UID/resourceVersion, original registry identity and contents, and verified target namespace/Cluster UIDs before submission. A matching destination pointer is only a candidate for recovery until the immutable payload, serving rollout and sibling protection verify. If the previous write is still ambiguous, keep the intent and fence the exact old resourceVersion before clearing it. Never rebase over a new sibling registry or treat an unchanged pointer as proof of nonexecution. Confirm this through the linked Make entry point, including lost responses and interrupted rollouts.

## Real-host operator approval boundary

Seal one approval for the isolated management identity, both namespace UIDs, both workload intents, the disjoint authoritative asset cohorts, the separately reserved API endpoints and exact component pins. Infrastructure must already have independently verified SSH trust and isolated network paths. Verify that neither cohort nor endpoint serves another workload. Keep any credentials and detailed run receipts in the private workspaces.

After the lifecycle gate closes, qualify one operation at a time. Provision A and verify its ownership and API, then register and protect A. Repeat for B while observing A's Guard denials and availability. Change one target at a time and verify sibling identity, protection, claims, endpoint and CAPI reconciliation. Exercise an interrupted registration and an interrupted mutating operation before granting successor authority. Require positive quiescence or a proven fence for each effect channel before the other workload's operation. Leave the unresolved operation sealed if the proof is incomplete. Reset and cleanup require their own explicit destructive authorization.

Two real workload clusters, interrupted-operation recovery, and the rest of the combined GA evidence are tracked in OKLab issue #3. This development increment does not change pins or reopen WP4 evidence.
