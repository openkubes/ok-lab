# WP9.17 additive protected scale-out

The candidate uses native CAPI for a single authorized worker increase. On an unresolved effect it preserves the consumed grant, original journal and occupied lifecycle slot. The live Guard rollout, single-host reservation and scale-out each require separate authorization.

## Run the read-only plan

From Cluster A's private Day-0 workspace:

```bash
make protected-scale-plan \
  RESERVATION_AUTHORITY="$AUTHORITY" RESERVATION_AUTHORITY_SHA256="$AUTHORITY_SHA256" \
  SCALE_ADDITION="$ADDITION" SCALE_ADDITION_SHA256="$ADDITION_SHA256" \
  SCALE_CLUSTER="$TARGET_CLUSTER"
```

Use the original authority file, original workspace inventory and original Cluster intent. The addition file supplies one host, its normalized inventory input, its authoritative physical asset ID and its previously verified SSH fingerprint. The target intent contains exactly one more replica in the existing worker group. The result binds the prospective asset key to the original management and workload identities, reservation UIDs, endpoint, Guard registration and placement generation. It deliberately keeps the original selector cohort identifier. A fresh ClusterClass render derives a different cohort identifier when the inventory changes, so it cannot be applied to this Cluster.

## Administrator authorization and reservation

The append uses one immutable ConfigMap at the ordinary global physical-asset key. Its creation both appends the binding and reserves the asset to the exact Cluster and namespace. The original authority object and all existing reservations are retained. The gateway administrator rechecks the approved plan, management identity, namespace, Cluster, active slot, and original reservation UIDs immediately before submitting the create. An outstanding request keeps the slot and receipt.

For a separate reservation approval, extend the existing approved private administrator binding with `scaleAddition: {"planSHA256": "<canonical plan SHA256>"}` under the exact workload. Seal its new digest independently. Keep the original inventory and Cluster intent in the workspace while invoking:

```bash
WP917_ADMIN_BINDING="$APPROVED_BINDING" WP917_ADMIN_BINDING_SHA256="$BINDING_SHA256" \
  make reserve RESERVATION_AUTHORITY="$AUTHORITY" RESERVATION_AUTHORITY_SHA256="$AUTHORITY_SHA256" \
  SCALE_ADDITION="$ADDITION" SCALE_ADDITION_SHA256="$ADDITION_SHA256" SCALE_CLUSTER="$TARGET_CLUSTER"
```

This command extends the reservation set only. No live reservation was submitted during implementation.

## Execution boundaries

1. **Guard admission.** Bind one unexpired scale-out grant to the active lifecycle slot, original Cluster, MachineDeployment and current MachineSet, baseline Machine UIDs and the added, reserved ByoHost. Verify the entire live scope at every privileged admission. Only a native controller may make the expected replica increases. A scale grant never authorizes delete, a downscale, a template change or replacement of a baseline Machine.
2. **Native reconciliation.** CAPI v1.14.4 computes a name, applies a KubeadmConfig and ByoMachine with the MachineSet as their initial owner, then applies the Machine. ByoMachine and bootstrap reconciliation wait for a Machine owner before allocation and bootstrap issuance. This does not fence same-name clone replacement: CAPI's Machine references carry group, kind and name, not clone UIDs. The standalone Guard's Machine CREATE exception must verify the live clone identities, then bind the single grant claim to both clone UIDs and the exact Machine UID and admission request. The claim primitive and ConfigMap field policy fence the successful creation path. Failure cleanup that cannot prove the identity or outcome of the original request remains a stop condition. If CAPI retries with a new name after a persisted claim, the original grant stays spent and the slot stays occupied.
3. **Reservation extension and enrollment.** Append a separately authorized immutable asset binding that retains the base catalog UID and hash. Acquire the original global physical-asset key create-only and bind it to Cluster A and the active slot. Enroll only the new worker in the protected namespace and preserve the original enrollment and reservation receipts. The append and reservation share a create-only object and a scoped administrator handoff. The execution path reuses verified single-host enrollment, permanent certificate readback and pre-expiry bootstrap revocation.
4. **Existing Make scale.** Use the existing explicit placement and grant-watcher machinery. Preserve the Cluster, MachineDeployment, MachineSet and template selectors. Authorize the new ByoHost against the original placement generation, then change only native parent worker replicas. Keep both workload APIs under independent TLS observation. Close after A reaches three Ready nodes, B retains both Ready nodes and its original claims, both Guards still deny Machine deletion, cross-namespace Secret checks pass and temporary credentials and grants are unusable. Release the slot only after successful closure. Require the live closure preflight before authorization.

### Pinned-source checks for the admission boundary

- CAPI v1.14.4, `core/reconcilers/machineset/machineset_controller.go`, `syncReplicas`, `createBootstrapConfig` and `createInfraMachine`: bootstrap and infrastructure are applied before Machine CREATE. If Machine apply fails, the reconciler attempts deletion of both clones. A later reconcile can generate another name.
- CAPI v1.14.4, `bootstrap/kubeadm/reconcilers/kubeadmconfig/configowner.go`, `getConfigOwner`: a MachineSet owner does not authorize bootstrap issuance. A Machine owner is resolved using namespace and name.
- BYOH, `controllers/infrastructure/byomachine_controller.go`, `Reconcile`: a MachineSet-only owner does not trigger a host claim. The allocation path starts after Machine owner resolution. The admission path must therefore fence clone ownership and identity until controller use, even after a Machine CREATE was allowed.

### Disposable API-server findings

The lock-pinned CAPI v1.14.4 controller ran against Kubernetes v1.36.4 in a separate ARM64 Kind cluster. In the successful fixture, the API audit showed bootstrap CREATE and managed-fields UPDATE, infrastructure CREATE and managed-fields UPDATE, then Machine CREATE. Validating admission observed both the Machine UID and the AdmissionReview UID. The persisted Machine retained its admitted UID. An independent envtest regression also confirmed that dry-run and distinct retries receive fresh identities, even for the same name.

In the denied fixture, the pinned controller sent 20 successful prerequisite DELETEs without UID or resourceVersion preconditions and retried with new names. A namespace-scoped test policy requiring both preconditions rejected four native DELETEs. One clone pair remained and no Machine was persisted for that MachineSet. The reconciler then retried orphan cleanup rather than advancing. These were wire-behavior probes with native CAPI and a recording webhook. They did not exercise the production Guard claim or real BYOH allocation.

For the disposable demonstration, deny the controller's unfenced prerequisite DELETEs and retain the operation on an ambiguous create, cleanup or host effect. Preserve the original grant and slot, report `INDETERMINATE`, and stop. A fresh Machine name never reuses a consumed claim. Native failure cleanup and positive-quiescence recovery remain GA qualification work.

The standalone Guard uses four distinct authenticated ServiceAccounts: CAPI core, CABPK bootstrap, BYOH and the per-operation Guard claim writer. Its infrastructure webhook also watches KubeadmConfig status updates so native data references are published only after UID-bound discovery is persisted. Protected-scale preflight requires the exact webhook routes and verifies the native bootstrap Deployment, running image pinned by CAPI v1.14.4, and ServiceAccount.

The disposable API-server test instantiates the actual CAPI v1.14.4 CABPK reconciler with production Guard handlers. It verifies successful discovery, denial after fencing, and pre-expiry HTTP 401 after UID/RV-bound token removal. The fixture controls the only token issuer and removes the denied attempt's management data Secret. The rest of the BYOH install path is fixture-driven.

## Architecture decision and qualification status

ADR-047 retains the PR #55 claim at `7f7e4c3ae7d903b390e882f338bb5703cdb655b9` (tree `89dd1ccf41a2baa262a029a84aa1c57d67ef53a5`). Both original source findings are closed. Native ResourceQuota admitted 1 of 16 simultaneous Machine CREATE requests in each of two fixtures with one free slot. It counted an out-of-scope host reference and charged a failed duplicate-name CREATE before storage returned HTTP 409. It is an optional cardinality backstop. The current workflow uses the durable claim for the admission-request and Machine identity, including through ambiguous persistence. The quota PoC evidence remains separate from the source qualification.

## Operator-controlled bootstrap credential recovery

1. Preserve the existing operation journal, consumed grant, claim and occupied slot in `INDETERMINATE`. Recheck the sealed management identity, namespace and Cluster UIDs, original claimed Machine and KubeadmConfig UIDs, and the Machine owner chain. Verify the workload TLS endpoint and CA using the existing workload kubeconfig validator.
2. Establish that the identified CABPK instance can neither mint nor refresh a credential for this operation. The demonstrated attributable case had a verified NodeRef and a quiescent isolated reconciler. An expiry, a pause request alone, or a temporarily absent object cannot establish quiescence. Leave the slot occupied if there are unresolved controller, API or host effects.
3. Derive the exact token only from the verified original KubeadmConfig discovery. Read only the corresponding workload Secret. Compare both in-memory token components, type, UID, resourceVersion and expiry. Obtain explicit recovery authorization bound to this intent. Revalidate it immediately before submitting a DeleteOptions request with both UID and resourceVersion preconditions. On conflict, substitution or ambiguous identity, stop. A lost delete response requires secure readback and the original token's TLS-authenticated HTTP 401 proof. Preserve credential material only in protected process memory and record identifiers and verdicts in the recovery evidence.
4. Verify rejection before the exact Secret expiry used at the revocation checkpoint. If an expired or unavailable credential prevents that proof, record the different outcome and retain the operation for reconciliation. Never treat Secret absence as an authentication result. Close only after the remaining Secret-denial, native state, Guard, grant and sibling checks pass.
5. If discovery never persisted and no trusted operation-bound credential evidence exists, perform no token cleanup and leave the occupied slot and consumed grant intact. No token sweep, authorization renewal, replacement grant or retry that creates a new Machine is authorized in this state.

The disposable supplemental proof ran the exact pinned CABPK against frozen PR #55 through a test overlay. It selected the attributable credential through the original discovery reference, rejected stale UID and resourceVersion preconditions, proved pre-expiry HTTP 401, and verified no token recreation after the NodeRef and a further reconcile. When discovery failed, it selected no Secret, performed no cleanup and verified that the slot and consumed claim were retained. This proves the guarded procedure for an attributable credential and the required stop when attribution is missing. It does not qualify positive quiescence across live hosts after an ambiguous failure.

## Execute after the rollout and qualification gates

From the same workspace and with the same sealed reservation inputs:

```bash
WP917_ADMIN_BINDING="$APPROVED_BINDING" WP917_ADMIN_BINDING_SHA256="$BINDING_SHA256" \
  make scale RESERVATION_AUTHORITY="$AUTHORITY" RESERVATION_AUTHORITY_SHA256="$AUTHORITY_SHA256" \
  SCALE_ADDITION="$ADDITION" SCALE_ADDITION_SHA256="$ADDITION_SHA256" SCALE_CLUSTER="$TARGET_CLUSTER"
```

The operation verifies the siblings, prepares the reserved worker and submits only the native parent worker replica increase. A fresh worker is enrolled and authorized at the existing placement generation. A worker preserved by an explicitly reconciled pre-grant stop can reuse its original enrollment and placement. The current idle epoch, archived journal, immutable reservation, completed enrollment receipt, live ByoHost, strict SSH and certificate authentication must agree. The prior grant and bootstrap request, token and temporary key must be absent. The worker must be unclaimed, and Secret denial is checked before the slot is acquired and again before progression. No enrollment or placement write runs on this path. Closure requires native identity and readiness, pre-expiry HTTP 401 for the exact kubeadm workload token, host Secret denial, and loss of effective Guard grant-patch access. The consumed grant remains as evidence.

CABPK can mint a token before persisting its discovery update. A denied or lost discovery update can leave a token without an operation-bound reference. The operational path retains the slot and grant and reports `INDETERMINATE` after ambiguous effects. The original disposable fixture's sole-issuer cleanup remains qualification evidence. The operational path uses exact discovery attribution or stops. This failure boundary and exact-pin worker join remain live qualification gates.

The Guard-only source review is [BYOH PR #55](https://github.com/openkubes/ok-baremetal-byoh/pull/55). The checked-in mixed pin changes only the Guard. Existing live deployments retain the previous Guard until their authorized rollout.

## Artifact delta

Qualify a new standalone No-Replacement Guard binary and digest-pinned image plus its rendered admission and RBAC delta, and update the OKLab Guard lock. Use pinned CAPI/BYOH in a disposable qualification environment. The claiming Machine webhook must declare `NoneOnDryRun` and skip all writes on dry run. The standalone Guard may patch only the named grant. The fail-closed grant webhook must enforce the field transition as well as actor, scope and expiry. The source implements the opt-in route. The existing live pin and protected scale execution remain unchanged. The workload admission must fail when Guard capability, identity or scope verification fails. Test the successful +1 path along with denied replacement, deletion, wrong host, wrong owner, expired grant and concurrent extra CREATE.

The mixed pin retains the controller, extension, agent, migration-agent and installer. The Guard-only delta renderer independently resolves both locked source revisions and rejects any changed retained object. The candidate binds the standalone Guard to the published source and exact extension lock bytes. Use the existing renderer with the original live registry and pinned native controller ServiceAccounts:
```bash
python3 -I lib/inplace_bundle.py render-guard-delta \
  "$OLD_GUARD_LOCK" "$NEW_GUARD_LOCK" "$RETAINED_EXTENSION_LOCK" \
  "$LAB" "$VERIFIED_REGISTRY" "$APPROVED_SCALE_ACTORS" > "$GUARD_DELTA"
```

The optional actors file is a checked YAML or JSON mapping with exactly four keys, `BYOH_SCALE_CAPI_USER`, `BYOH_SCALE_PROVIDER_USER`, `BYOH_SCALE_BOOTSTRAP_USER` and `BYOH_SCALE_CLAIM_USER`. The latter must match the standalone Guard ServiceAccount. The existing scale preflight verifies the other principals against the pinned running CAPI and BYOH Deployments. Seal the principals, exact delta and registry identity before approval.

The combined installer accepts the exact mixed pair for a fresh installation. The existing shared Guard needs a registry-preserving update of its ClusterRole, Deployment and webhook configuration. Preserve the active registry ConfigMap and mounts, CA, Service, selectors and all sibling registrations. Hold the exclusive lifecycle slot through rollout and verify sibling Machine deletion denial before releasing it.

After reservation, rerun `make protected-scale-plan CHECK_SCALE_CLOSURE=1` with the same sealed inputs. It requires the exact serving Guard and native principals, an idle slot, a single ED25519 key matching the reserved worker fingerprint in the effective SSH trust ledger, healthy protected workloads, the original completed provisioning manifest, verified workload TLS, and the scoped permissions needed to verify and revoke the operation-bound bootstrap credential. Any missing gate stops the operation.

The permission preflight uses the management operator, the verified gateway administrator, the dedicated grant approver and the bound workload kubeconfig. Namespace-scoped CREATE is paired with a fail-closed admission policy. The policy restricts the approver to scale-grant ConfigMaps in the target namespace with the original namespace and Cluster UIDs in the canonical grant payload. The existing Guard strictly parses the payload and binds its UIDs to live state before use. The permission preflight reads back the exact policy and RoleBinding and uses an unrelated ConfigMap server dry-run to verify the denial before the lifecycle slot is acquired.
