# Lifecycle execution profiles

Existing lifecycle targets and defaults remain interactive with FULL verification. The new profiles are review candidates. Their capability checks require the reviewed BYOH tooling to be published and verified through the existing build, provenance and pinning workflow before live use.

## Upgrade

    make upgrade-run LAB=<lab> K8S_VERSION=<target> APPROVAL_MODE=automatic \
      VERIFICATION_PROFILE=operational RUN_AUTH=/absolute/private/upgrade.json \
      UPGRADE_WINDOW_HOURS=<authorized-hours> NETCHECK_CONCURRENCY=4

Use VERIFICATION_PROFILE=full to retain the complete existing check schedule. For interactive OPERATIONAL omit APPROVAL_MODE and supply APPLICATION_URL and APPLICATION_BODY_SHA256. There is no generic gate-skip option. Direct-CAPI interactive behavior is preserved. Noninteractive execution supports the existing native HA contract, with one native worker deployment and all registered hosts attached to the approved Cluster.

RUN_AUTH is a canonical, owner-only (0600) JSON file created and approved by the designated operator. Keep it outside Git with the separate credential files. Use actual UUIDs and SHA256 digests. It authorizes one durable run, using id as the lifecycle run ID. Required fields for AUTOMATIC upgrade:

| Field | Value |
|---|---|
| mode, id, workspace, namespace, version | automatic, unique UUID, canonical lab workspace, exact namespace, target Kubernetes version |
| clusterUID, kcpUID, mdUID | Exact Cluster and native generated control-plane and worker UIDs |
| managementUID, namespaceUID | Management kube-system UID and authorized namespace UID |
| managementServer, managementCA | Exact verified management endpoint and SHA256 of the embedded certificate-authority-data string |
| identity | Map by ByoHost name. Each record has byoHostUID, byoMachineUID, machineUID, node and nodeUID |
| packageSHA256, windowHours, expiresAt | Exact approved BYOH lock SHA256, same grant hours as the command, UTC authorization expiry beyond grant lifetime |
| application | A url and bodySHA256 for a TLS-verified HTTPS request returning HTTP 200 with the exact expected bytes |

Protect the operator workspace, kubeconfigs, authorization file and run checkpoints. Use one designated lifecycle writer. RUN_AUTH is an operator-controlled local record, without a separate signer or API identity. The operator kubeconfig can mint the approver and initiator tokens, retrieve the CAPI-owned workload kubeconfig and submit ByoHost approval and fixture cleanup writes. The separate service accounts and admission rules enforce scoped requests even though the same trusted operator invokes them. This workflow does not constrain an operator who already holds equivalent Kubernetes privileges. An operator with access to that account or its local files is inside the trust boundary. Native CAPI chooses the next host. The pinned BYOH helper runs its live approval health gate read-only, then the operator's authorized workflow submits a UID/resourceVersion-bound ByoHost patch with a run receipt. The PDB-aware drainer, guard, native topology worker hold and all quorum/readiness requirements still apply. After a failed or interrupted command, rerun the same command and exact authorization while valid. Each phase seals one rendered grant and claim intent before their writes. A lost response is reconciled against the recorded name, UID, data and claim. An absent grant can only be retried with the same grant bytes and original deadline, before its UID has ever been observed. A foreign or expired grant blocks progression. No automatic renewal is permitted.

If a version patch response is lost, keep the original checkpoint and its patch evidence. Rerun the same command to reconcile it. A still-unchanged parent leaves the request unresolved, even if the resourceVersion changed or the grant expired. The workflow stops without reissuing the patch or replacing the grant. If the intended state appears, the original grant and the existing recovery gates must still pass. A definitive API rejection with no observed client retries is archived before the attempt is retired. If there is no durable rejection receipt, treat the request as unresolved.

Isolated lab qualification accepts a residual timing gap. The client checks the grant and operator authorization just before sending a parent Cluster write. The pinned admission guard checks expiry on KubeadmControlPlane and MachineDeployment requests. A parent promotion or worker release can still persist after grant expiry. While a parent topology patch intent remains unresolved, **never issue a matching grant outside this workflow**. Preserve the evidence and stop for operator review if reconciliation cannot proceed.

A successful operational run may exit nonzero while authorization closure remains pending. For an automatic run, use the scoped administrative recovery command after both recorded grant windows end, even if the operator authorization has expired or its file is unavailable.

    make upgrade-close-recover LAB=<lab> RUN_ID=<original-run-uuid>

This command uses the trusted operator credentials. It requires the original verified run and live Cluster and fixture identities, checks recorded expiry and current grant usability, and only removes run-owned fixtures using UID preconditions. Retry the exact command if interrupted. Automatic cleanup deletes the original ServiceAccount first, tests the former token using the original Secret, and records a UID-bound Unauthorized receipt before deleting that Secret. The receipt contains no credential. An already missing Secret without a receipt blocks verified closure. A closed retry checks the receipt and absence of fixtures without changing them. Independent API and app observers use their own lifecycle and artifacts. The synchronous availability check gates individual lifecycle writes without managing the observers.

## Operational verification

The first window retains the full open and policy matrices and the guard negative suite. Every upgraded host runs the existing health gates plus a 16-case smoke matrix across the upgraded Node and a distinct peer. Both client classes cover both echo destinations, the Service and DNS. The pinned classifier requires execution acknowledgment or a verified policy timeout. An ambiguous result stops. Final verification reruns the full policy matrix and guard negatives. Close reuses that just-completed result for the same uninterrupted session after checking the live fingerprint and repeating mandatory live checks.

The policy fingerprint covers policy types/specifications and UIDs, Cilium configuration and the DNS Service. The lifecycle separately binds the native topology, generated owners and hosts. A mismatch stops and requires full verification and operator review. The run does not silently adopt new policy or topology. After an interruption or failed gate, resume verifies the original scope and reruns the supplemental suite before subsequent approval. A same-session snapshot can serve both phases only if its originally measured restore was successful, it remains private, fresh and unchanged, and the live UID-bound recovery contract still matches. The checkpoint records the workload kube-system UID and the original capture time of the qualified snapshot. Reuse checks its age from that capture time, private permissions and original SHA256, along with the live workload UID, etcd member identities and endpoint health. OPERATIONAL rechecks the policy fingerprint and the backup after grant claim and immediately before each version write. All automatic profiles perform the same backup revalidation at their version writes. After the live safety gates, both phases recheck the original grant and operator authorization expiry immediately before submitting the version patch. On interrupted OPERATIONAL sessions the worker phase repeats the restore gate.

On the five-node WP1 run the five per-host full matrices consumed 365 seconds at concurrency 4. That is a measured ceiling for substituting the host matrices and gives no time credit for WP1's prior serial-to-parallel savings. The uninterrupted five-node profile changes the planned primary verdict count from 700 to 290, independent of retries or supplementary Service checks. Actual WP2 wall savings require an approved like-for-like live comparison. Offline fixture wall times serve test diagnosis only.

## Disposable RAW benchmark

Use a separate operator workspace and management and workload credentials. Prepare a dedicated management cluster, namespace and enrolled fleet out of band. A common UUID under benchmark.openkubes.org/disposable must be present on management kube-system, the benchmark namespace and every registered ByoHost. LAB, namespace and Cluster name must match the explicit okx-bench-* designation. The raw dispatcher verifies exact UIDs and the pinned management identity. The lifecycle does not label infrastructure as disposable for you.

    make benchmark-provision LAB=<disposable> INVENTORY=<inventory.yaml> CLUSTER=<initial.yaml> \
      RUN_AUTH=<private-provision-auth> CACHE_MODE=cold CACHE_EVIDENCE=<private-receipt>
    make benchmark-scale LAB=<disposable> INVENTORY=<inventory.yaml> CLUSTER=<expanded.yaml> \
      RUN_AUTH=<private-scale-auth> CACHE_MODE=cold CACHE_EVIDENCE=<private-receipt>
    make benchmark-upgrade LAB=<disposable> INVENTORY=<inventory.yaml> K8S_VERSION=<target> \
      RUN_AUTH=<private-upgrade-auth> CACHE_MODE=cold CACHE_EVIDENCE=<private-receipt> \
      UPGRADE_WINDOW_HOURS=<authorized-hours>

Use existing management identity options on provision and scale. Use the existing legacy gateway/inventory adapter for upgrade and pass PYTHON with the existing PyYAML environment if required. The verified legacy inventory must match the supplied YAML or JSON. The same capacity, native allocation, enrollment, lifecycle, readiness and scoped Secret checks apply.

Authorization for each raw operation also records operation, disposable UUID, inventorySHA256, intentSHA256 (empty for upgrade), cacheMode, cacheSHA256 and hosts (a map of ByoHost name to UID). Provision has empty clusterUID and requires Cluster absence. Scale and upgrade require the UID returned by the preceding step and the completed preceding raw receipt. Provision and scale also record the Cluster intent's version, expiry, namespace and management bindings. Raw upgrade adds all automatic fields with mode=raw. Preserve the exact authorization, prior receipts and logs when resuming. An ambiguous initial native create stops at the existing provision recovery interlock.

Run separate lifecycle sequences for cold and warm. The cache receipt must cover every sealed host and report packages/images as absent for cold and verified for warm. It is a hash-bound operator attestation. Prove the actual target package and runtime image cache status from saved logs. A warm upgrade can only avoid the package fetch when the existing agent recognizes the verified packages in its request-bound cache. No code seeds caches or changes package policy. Include all cache setup in the full elapsed clock and identify missing or incomplete observations.

Raw skips netcheck fixtures, matrices and the supplemental guard negative suites, while retaining effective access checks, backup policy, native grants and live safety. Backup creation and independent restore qualification occur once in reported setup before the technical clock. The same snapshot is revalidated at version writes. Cleanup and authorization closure are timed separately. Readiness, native topology admission, grant and host timings are recorded as monotonic events. Component events and host journals provide installation, downloads and systemd timings; BYOH logs per-package cache observations and per-step monotonic durations. Collection runs after operational cleanup. Observer logs remain independently managed and must be retained with the run before claiming qualified results.

Spare registered hosts remain supported by provision and scale. The existing upgrade planner requires every registered ByoHost in its namespace to belong to the workload during an upgrade. Warm/cold, actual savings, availability and uninterrupted timing require designated live qualification after review.


## Future live qualification

On explicitly designated disposable infrastructure, exercise a worker drain with a test workload whose PDB blocks eviction. Verify that it holds the selected host, no force deletion or replacement occurs, and no later host receives approval. Keep the independent API and application observers running throughout. Restore allowed disruptions using the workload's approved recovery procedure and verify the same UID-bound run can resume safely. Perform this case separately from clean performance measurements.
