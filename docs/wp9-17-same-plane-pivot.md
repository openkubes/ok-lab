# WP9.17 and Same Plane pivot follow-up

WP9.17 is a mandatory GA gate for multiple workload clusters using one management cluster. It covers shared Guard and artifact ownership, isolated operator and host identities, endpoint ownership, management-wide fencing, and negative isolation and two-cluster lifecycle qualification.

Same Plane pivot requires separate design and review. A source receipt can establish provenance. Authority to claim hosts in the target management scope must come from an explicit target-side authorization using the target API, CA, management and namespace UIDs, current workload Cluster UID, and actual local host UIDs, role and generation. Fence source authorization and account for claims, temporary grants and enrollment credentials before target authorization. A copied placement marker or a same-name object never carries authority into the target. No pivot workflow is enabled by this change.
