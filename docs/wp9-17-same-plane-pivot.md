# WP9.17 and Same Plane pivot follow-up

WP9.17 is a mandatory GA gate for multiple workload clusters using one management cluster. It covers shared Guard and artifact ownership, isolated operator and host identities, endpoint ownership, management-wide fencing, and negative isolation and two-cluster lifecycle qualification.

Same Plane pivot requires separate design and review. A source receipt can establish provenance. Authority to claim hosts in the target management scope must come from an explicit target-side authorization using the target API, CA, management and namespace UIDs, current workload Cluster UID, and actual local host UIDs, role and generation. Fence source authorization and account for claims, temporary grants and enrollment credentials before target authorization. A copied placement marker or a same-name object never carries authority into the target.

## Run 8 self-pivot preflight

Run `make pivot-plan` from the protected workload workspace on a dedicated
management domain with exactly one workload. The inspection reports the
source and target API identities, the original workload and BYOH bindings,
the idle lifecycle slot and the reserved identities. It requires completed
native provisioning, Guard registration, off-host audit and a closed upgrade
journal when one exists. The target is the verified workload API that would
become self-managed. Its kubeconfig is private to the inspection.

The preflight reports a blocked move. Effective source denial, a verified
target write barrier, target-side reservation and enrollment authority, and
recoverable CAPI object transfer are required before enabling a mutation.
Cluster API can reconcile on the target after a move and can assign new API
object UIDs. The live workload identity and host membership must be checked
independently of the source CAPI object UIDs. [Cluster API move behavior](https://main.cluster-api.sigs.k8s.io/reference/clusterctl/commands/move)

The pilot belongs to Standalone Mode and uses the existing OKLab lifecycle
contract. The connected interface is a separate post-acceptance initiative.
[OpenKubes One API architecture](https://kubernauts.atlassian.net/wiki/spaces/OpenKubes/pages/3200843825)
