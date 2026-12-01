# Scaleway adapter state

New standalone deployments use local OpenTofu state for both stacks. Run
`bin/lab mgmt init` and `bin/lab workload <lab> init` with the same private
`OK_LAB_HOME`. State lives in `mgmt/state/terraform.tfstate` and
`workload-<lab>/state/terraform.tfstate`, respectively. Keep the directory
private, backed up and on a filesystem that supports atomic directory creation
and OpenTofu locking. Use one operator workspace for the deployment. OpenTofu
locks each state and OKLab uses `$OK_LAB_HOME/change.lock` across both stacks.

## Shared HTTP state

Before running either init, save an operator-owned, mode-600
`$OK_LAB_HOME/backend.json`. Use a trusted HTTPS service that supports the
OpenTofu HTTP state protocol, atomic locks, and the authorization contract
below. Register every workload identity in the deployment before its first
init. Replace the example origin and paths with your service's endpoints.

```json
{
  "mode": "http",
  "management": {
    "address": "https://state.example.org/state/management",
    "lock_address": "https://state.example.org/locks/management",
    "unlock_address": "https://state.example.org/locks/management"
  },
  "workloads": {
    "example-lab": {
      "address": "https://state.example.org/state/example-lab",
      "lock_address": "https://state.example.org/locks/example-lab",
      "unlock_address": "https://state.example.org/locks/example-lab"
    }
  },
  "coordination": {
    "lock_address": "https://state.example.org/locks/deployment",
    "unlock_address": "https://state.example.org/locks/deployment"
  },
  "authorization_url": "https://state.example.org/authorize",
  "lock_method": "LOCK",
  "unlock_method": "UNLOCK"
}
```

All endpoints must use the same canonical HTTPS origin with distinct paths for
each state, its native lock, deployment coordination and authorization. A lock
and its corresponding unlock may share a path. Use either `LOCK`/`UNLOCK`
or `POST`/`DELETE` for both lock layers. The service must answer successful
locks and unlocks with HTTP 200, reject conflicting lock requests, require the
same lock ID on unlock, and retain locks until explicitly released. Endpoint
URLs must omit user information, query strings, fragments and escapes. Operate
the service without endpoint redirects. Use separate deployments for unrelated
management stacks and share the same coordination endpoint and profile among
all operators of a single deployment. All state writers must respect the
deployment lock.

Set the following scoped Basic Auth pairs via your credential manager. Keep
them out of the profile, shell history, checkout and evidence.

| Environment variable prefix | Required server-side grant |
| --- | --- |
| `OK_LAB_STATE_MGMT` | Read and write the management state and use its native lock |
| `OK_LAB_STATE_WORKLOAD` | Read and write the selected workload state and use its native lock; supply that lab's credentials |
| `OK_LAB_STATE_MGMT_READER` | Read the management state for workload contract sync and validation |
| `OK_LAB_STATE_LOCK` | Acquire and release the deployment-wide lock |

For each prefix supply `_USERNAME` and `_PASSWORD`. State credentials are
passed only to the client that needs them. Use a distinct principal for each row
and each workload. Backend credentials do not belong in OpenTofu options.
Provision versioned backups, access controls and TLS on the service, and verify
that server logs redact authorization headers.

The authenticated authorization endpoint must return a JSON object with
`profile_sha256`, `read`, `write` and `lock`. Compute `profile_sha256` from
the server-configured profile serialized as UTF-8 compact JSON with sorted
object keys and no trailing newline. The other fields are arrays of exact
endpoint URLs derived from the caller's effective server-side grants. Return
empty arrays for capabilities the caller lacks. The service must validate the
same policy for actual state and lock requests, including denied access
elsewhere in the deployment. OKLab fails closed when the authorization
endpoint is missing, unreachable or returns broader or narrower grants.
The state protocol alone supplies no way to attest those permissions.

## Recovery and migration

Recover native state locks using the typed `bin/lab … force-unlock <id>`
workflow after verifying that the holder has stopped. For the deployment lock,
inspect the owner and operation before clearing a stale lock through the
coordinator. In local mode, inspect `change.lock/info` and verify the PID
against the operator host before removing the stale directory. Restore from a
verified backup before planning if state is lost, and keep both stacks on the
same backend profile.

OKLab rejects changes to an initialized backend profile, a state identity or
the data directory's binding. For an existing deployment, schedule an explicit
offline migration. Quiesce both stacks, retain verified state backups, migrate
each state separately under operator review, and verify lineage, serial,
resources, outputs, grants and locking before resuming. Use a newly bound
operator workspace for the verified destination and invalidate all old plans
and approvals. Never point a fresh initialization at an empty destination for
resources you already manage. Existing initialized local workspaces can be
adopted in place only when all existing bindings match the local paths.
