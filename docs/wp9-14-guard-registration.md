# WP9.14 Guided Guard registration and protection

Status: proposed for review. Registration and protection remain separately authorized.

```sh
make register-guard
make protect
make lifecycle-status
```

Run these targets from the existing Day-0 deployment workspace. The management administrator runs registration using an authorized management identity. The workload operator confirms protection separately. Registration leaves the workload namespace label unchanged. The status target remains read-only.

## Minimal implementation

1. Add `register-guard` to the linked-workspace Make dispatch and route it through `lib/day0.py` and the current host-reuse entry point. Reuse the checked management and namespace scope, completed native provisioning receipt, live Cluster lookup, pinned Guard readiness and field ownership checks. Resolve the exact namespace, name and UID from the validated workload scope. Refuse terminating, replaced or ambiguous objects and conflicting lifecycle state. Check the effective management permissions needed for Guard ConfigMap creation and Deployment update. Display the exact operation plan and require the existing `Okay` confirmation. Reread the approved scope immediately before mutation and stop on drift.
2. Read the registry actually mounted by the verified Deployment. Preserve each other namespace entry. Append only the exact target registration. An identical entry succeeds after verifying the serving Guard and scope. A different Cluster name or UID in the same namespace, duplicates, malformed data or unknown field ownership stops the operation. Report conflicts for administrator reconciliation.
3. Reuse the pinned registry renderer and existing reset Guard staging, checkpoint and fencing primitives in `scripts/host-reuse/host-reuse.sh` and `host_reuse_judge.py`. Extract only the operations shared with registration and preserve the reset-specific state checks. Give registration its own operation record in the existing private lifecycle state machinery. Seal management, namespace and Cluster identities, the original Deployment and ConfigMap identities and registry content, and the intended destination. Stage the generated ConfigMap with create-only semantics and verify its exact payload. Before switching the mounted registry, persist the exact Deployment write intent and send a UID/resourceVersion-bound write under the existing field manager. Refuse unrelated Deployment changes, image drift or field adoption. The existing Guard image, RBAC, webhook and certificates are reused.
4. On resume, reconcile the original intent first. A matching live pointer and payload must still pass rollout and identity verification. If the previous write may still arrive, use the existing resourceVersion fencing mechanism and prove it can no longer take effect before clearing the intent. Stop on unknown state or drift and preserve the checkpoint. Never expand scope or silently regenerate the authorized plan. Require renewed confirmation for a new write after reconciliation. Confirm the Guard rollout, pinned serving Deployment and exact registered payload, including unchanged peer entries. Record completion only after those checks.
5. In the Day-0 `protect` path, compare the exact target entry inside the validated registry instead of comparing the entire registry to a single-entry document. Leave peer entries untouched. In existing-management mode, a missing entry directs the operator to ask the management administrator to run `make register-guard` in this workspace. A conflicting entry directs the administrator to reconcile it. Preserve the existing confirmation, namespace UID/resourceVersion write and Guard denial proof. Preserve existing fresh-management behavior, including its registration path, while ensuring it also leaves peer entries intact. Extend `lifecycle-status` only as needed to show whether the current live UID is registered and whether the namespace is protected.

The pinned Guard reads its registry at startup, so registration requires a rollout to load the new registry. An in-place edit of the mounted ConfigMap is insufficient. Require exclusive Guard registry administration for the operation. The existing workspace lock alone cannot serialize independent workspaces. The Deployment write is fenced at the Kubernetes API, but Kubernetes does not atomically check the Cluster, namespace, ConfigMaps and Deployment in one write. Keep immediate scope revalidation, fail-closed drift handling and Guard-side live UID checks. Native reset retains its existing shared-registry restrictions. This proposal does not enable reset on shared management scopes that it currently refuses.

## Review tests

- Exercise the actual linked Makefile with an arbitrary workspace and Cluster name. Cover an empty registry, a registry with unrelated entries, and an idempotent retry. Verify exact peer entries, no namespace label write, no reinstall and no unrelated writes.
- Assert zero Guard writes for insufficient permissions, invalid confirmation, an opened reset or conflicting lifecycle state, replaced Cluster or namespace, stale target UID, ambiguous registry, wrong Guard image or field owner, and drift after confirmation.
- Reproduce lost ConfigMap-create and Deployment-write responses, delayed Deployment execution after restart, resourceVersion conflicts and rollout failure. Verify the original intent remains recoverable and that completion is refused without a verified active registry and rollout.
- Verify `make protect` provides the actionable error before mutation, accepts a correctly registered target with peer entries present, requests its separate confirmation, and still proves the dry-run denial. Run affected Day-0 and Guard/reset recovery regressions offline.

WP4 is independent. No implementation, deployment or live qualification is part of proposal review.
