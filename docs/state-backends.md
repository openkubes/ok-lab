# Scaleway adapter state

> Historical infrastructure tooling. The standalone OKLab operator workflow
> uses Make and private workspaces. For new Scaleway infrastructure, see
> [ok-scaleway-lab](https://gitlab.com/kubernauts/ok-scaleway-lab).


New standalone deployments use local OpenTofu state for both stacks. Run
`bin/lab mgmt init` and `bin/lab workload <lab> init` with the same private
`OK_LAB_HOME`. State lives in `mgmt/state/terraform.tfstate` and
`workload-<lab>/state/terraform.tfstate`, respectively. Keep the directory
private, backed up and on a filesystem that supports atomic directory creation
and OpenTofu locking. Use one operator workspace for the deployment. OpenTofu
locks each state and OKLab uses `$OK_LAB_HOME/change.lock` across both stacks.

## Existing HTTP profiles and bindings

This version of the CLI accepts local OpenTofu state only. Use the implicit
local default or put `{"mode":"local"}` in a mode-600 `$OK_LAB_HOME/backend.json`.
OpenTofu 1.13.9 can follow redirects on native HTTP state and lock requests,
including HTTPS-to-HTTP redirects. OKLab therefore rejects HTTP profiles and
persisted non-local deployment or stack bindings before initiating any backend
request. The workspace scan checks both stacks, including when a command
targets just one of them.

Keep any existing HTTP profile, backend metadata, state, and recovery files
intact. To adopt a deployment that already uses HTTP state, arrange an
explicit offline migration into a separate private local workspace after
reconciling any outstanding recovery. A newly initialized empty state is
unsafe for infrastructure already under management.

## Recovery and migration

Recover native state locks using the typed `bin/lab … force-unlock <id>`
workflow after verifying that the holder has stopped. For the deployment lock,
inspect `change.lock/info` and verify the PID against the operator host before
removing the stale directory. Restore from a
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

### Recovery for earlier remote applies

The earlier HTTP apply workflow used a private
`$OK_LAB_HOME/.state-recovery-pending` directory containing the backend
binding, deployment lease and staged module. A failed or interrupted apply
can leave the directory and lease, including `errored.tfstate` and related
files OpenTofu wrote. When OpenTofu used its console fallback, the wrapper
saved it privately as
`emergency-state-output` and suppressed the failed command output in the
terminal and approval evidence. A failed apply can leave a pending record
without a recovery file. Treat that state as unresolved too.

1. Pause every writer. Verify the failed OpenTofu process and its providers
   have stopped, including any process that survived interruption. Keep the
   deployment lease held. Use the pending record's `binding.json` to identify
   the exact state and `lease.json` to identify the coordinator lock.
2. With the backend administrator, securely compare recovery files, the
   current remote state, versioned backups and actual infrastructure. Check
   lineage, serial and resource identities. Reconcile only the recorded state
   using the backend's supported recovery path. A controlled OpenTofu
   `state push` with that verified binding is another option when the backend
   supports it. Keep native state locking enabled. Resolve any stale native
   state lock with the administrator while the deployment lease is still held.
   If no complete recovery file exists, reconcile from the backend and actual
   resources before resuming.
3. Verify the reconciled state independently. Have the administrator release
   only the recorded deployment lease using its original lock ID and move
   the pending directory into a private, mode-700 archive outside evidence
   or source. Generate and approve a fresh plan afterwards.

The pending directory blocks changes from this workspace after restart.
Other operator workspaces are blocked by the same deployment lease. The
coordinator must retain it across restarts without expiry or administrative
override until recovery is complete. Keep recovery files and fallback output
out of logs, approval evidence, and shared artifacts.
