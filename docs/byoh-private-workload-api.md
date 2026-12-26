# Optional private workload API endpoint

The default BYOH workflow uses the control plane's private inventory address
on TCP 6443. Use a separate endpoint when a fresh single-control-plane
installation needs a stable address reachable from the operator, management
controllers, workload nodes, and authorized workstations.

## Prepare the private frontend

Reserve one RFC 1918 IPv4 address on TCP 6443, outside the host addresses and
the workload pod and Service networks. Keep it separate from management and
audit. Forward TCP to the selected control plane and pass TLS through. Keep
network access restricted to the approved sources. The customer owns the
frontend, forwarding, and return routes. BYOH uses the same inventory and
reservation contract for any compatible frontend.

Before provisioning, verify the path from the operator, the management
controller network, the worker, the control plane itself, and an authorized
workstation. Verify return traffic and that an unauthorized source is denied.
A temporary TCP probe on the assigned control-plane backend can help verify
these paths. Remove the probe before starting `ok up`. An unused frontend must
then forward far enough to return a TCP refusal from the operator's path. A
timeout, or a frontend that accepts connections before the workload API
starts, stops a fresh run.

## Declare and use the listener

Use the [native inventory](day0-deployment.md) with the normal host entries,
workload assignments, and SSH identity verification. Set the workload's existing
listener entry to the reserved address. For example, for workload `example`:

```yaml
listeners:
  example:
    - host: 10.40.0.30
      port: 6443
```

Keep the host entries pointed at their verified private peer addresses. Use
the existing installer workflow with a runtime that supports the separate
listener:

```sh
ok init --context example --inventory hosts.yaml
ok up
umask 077
ok kubeconfig --cluster example --output ./example.kubeconfig
kubectl --kubeconfig ./example.kubeconfig get --raw=/readyz
kubectl --kubeconfig ./example.kubeconfig get nodes -o wide
```

Review the listener in the approval plan. The approved address is passed to
CAPI and included in API TLS alongside the control plane's peer IP. Native
export verifies that the kubeconfig uses the approved listener and the CA
from the expected workload. Use securely distributed client credentials
appropriate for each authorized workstation. Workload access and access to
the temporary management API are separate.

## Lifecycle and failure recovery

Keep the reserved listener and the frontend alive through guarded workload
teardown. If the private path fails, restore the same approved listener and
backend path before continuing an interrupted run. Check the original
approval and receipts. Converting a live workload to another endpoint is
outside the fresh-install workflow.

Keep the frontend independent of a temporary management VM. Protected Move,
in-place upgrades and Same-Plane Management with a separate listener require
their own qualification. The endpoint remains stable across a successful
restart of a single control plane, with an API interruption during the restart.
