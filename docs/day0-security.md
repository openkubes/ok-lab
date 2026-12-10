# Day-0 security rationale

Why the [operator contract](operator-ux-contract.md) looks the way it does. The guiding rule: simple outside, secure
inside. An operator types Make commands and edits YAML; every decision underneath is pinned, verified and recorded.

## Inputs come only from the workspace files

`day0.yaml`, `inventory.yaml`, `cluster.yaml` and `known_hosts` of the workspace are the only inputs, and each must
resolve inside the workspace through every link of the file and its directories. Make settings
and environment values are refused on every entry, including the repository root and direct calls. Day-0's own
re-entries from its engines take no selection at all: they read the workspace files again and compare them with the
hashes Day-0 sealed before it started the engine. A workspace that `make init` created never falls back to another
configuration when its `day0.yaml` is missing. A workspace stores its pinned tools and runs only them.

## Trust is pinned, never learned

Host keys, the collector key and the management endpoint are pinned from fingerprints that the operator reads from an
independent source and writes into YAML. A scanned key that differs stops before any write; nothing is trusted on
first use. Artifacts come from a pinned source and are verified against their locks.

## Two roles

The Management Administrator owns the management cluster and its trust roots; the Workload Operator owns one workload.

- `make commission` creates the reservation authority and the management-wide lifecycle slot once. They are the trust
  root and the mutual exclusion of all workloads of this management, so no workload operation may create or replace
  them: an implicit creation would trust the first caller. A run that stopped is never unblocked by recreating them.
- `make authorize` seals the administrator binding of one workload: its inventory and intent digests, its reserved
  assets and endpoint, the live management identity and the commissioned catalog and slot. The Workload Operator puts
  only its digest into `day0.yaml`; Day-0 verifies the binding before any use.

## Every change is fenced

Lifecycle operations claim the management-wide slot with UID and resourceVersion preconditions, record their intent
durably before acting and judge a lost response by reading back. They resume only what they recorded and never adopt
an unrecorded or ambiguous resource; anything else stops for reconciliation (`make recover`). Every changing step asks
for `Okay` once; declining changes no host, no management object and no workload record. The one local step that can
come before `Okay` is pinning a host key whose fingerprint the operator wrote in YAML, when the plan needs that host;
the audit collector's key is pinned only after `Okay`.

## Scale-out keeps one source of truth

`cluster.yaml` and `inventory.yaml` describe the desired topology. Day-0 keeps a sealed copy of the state that the
administrator binding authorizes; the one added host and the target intent are the difference to it. The administrator
authorizes that plan, the protected engines reserve and scale, and only after verification does the administrator seal
the new state as the next baseline. A failure or a decline leaves the authorized state unchanged. The binding, never a
sealed copy of another state, decides the baseline, and a completed scale-out answers only its own request. The
engines bind every workload operation to the fleet of the completed bootstrap, so a scaled-out workload stops before
any change until GA blocker S-1 is closed.

## Destroy removes only the workload

The native reset withdraws the Guard registration and protection, the hosts are hard-cleaned and verified, the
enrollments are retired, and only the reservations that this workload recorded are released under the slot with
UID preconditions. The management cluster, the namespace with its receipts and the infrastructure stay as evidence.

## Audit leaves the cluster

API servers write their audit logs locally. The off-host collector reads them with a key that the audited host
restricts to one read-only command (follow the active log, list and read rotated segments). Rotated segments are
archived once and never replaced. Coverage is read back from the collector, never assumed.

## Unavailable means fail closed

A capability that is not ready stops before any change and says so: the Workload Upgrade until GA blocker B-1 is
resolved, and scale-in in this release.
