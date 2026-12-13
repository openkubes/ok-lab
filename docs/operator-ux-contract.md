# Operator contract

OpenKubes is operated with Make and YAML only. There are two roles and two kinds of workspace. Every command runs
inside its workspace without arguments, except `make init` and `make authorize`. Every change shows its plan and asks
for `ok`; declining changes no host, no management object and no workload record. Before `ok`, Make may only pin
a host key whose fingerprint you wrote in YAML, when the command needs that host to plan. The rationale is in
[day0-security.md](day0-security.md).

## Workspaces

```bash
make init WORKSPACE=/absolute/mgmt                                 # once, from the reviewed checkout
make init WORKSPACE=/absolute/cluster-a MANAGEMENT=/absolute/mgmt   # once per workload, after make bootstrap
```

Run commands from the initialized workspace. Make selects that directory
for its helpers. An infrastructure home, its descendants and symlink aliases
into it are refused before workspace setup or use.

OKLab accepts existing Linux hosts from any provider. Hand over only the
provider-neutral host inventory, independently verified SSH identities and
explicit API endpoints. The management workspace uses the dedicated SSH host
and HTTPS API in `day0.yaml`. The workload uses its pinned management receipt.
The infrastructure provisioner owns its credentials, configuration, state,
evidence and teardown. OKLab keeps its workspace, receipts, kubeconfigs and
lifecycle cleanup separate.

## Commands

**Management workspace (Management Administrator)**

| Command | Effect |
| --- | --- |
| `make bootstrap` | Installs and verifies the management cluster, then joins it to the audit collector. |
| `make hosts-plan` | Reads `hosts.yaml`, verifies the declared hosts over independently pinned SSH, and reports pending reboots before commissioning. |
| `make hosts-prepare` | Confirms the selected reboots, verifies each host after restart, and generates the inventory and authority drafts for review. |
| `make hosts-prepare-retired ORIGINAL_RELEASE=sha256:…` | [Confirm and clean empty retirement residue](day0-deployment.md#prepare-existing-byoh-hosts) from the fixed signed release while preserving the original management workspace binding. |
| `make reconcile-legacy-audit` | [Confirm legacy collector recovery](day0-deployment.md#recover-a-collector-blocked-by-legacy-observers) through the signed recovery release with the original management workspace binding. |
| `make resume-management-bootstrap ORIGINAL_RELEASE=sha256:…` | [Verify the completed management bootstrap and confirm its collector join](day0-deployment.md#recover-a-collector-blocked-by-legacy-observers) from the fixed signed release while preserving the original workspace binding. |
| `make transition-release ORIGINAL_RELEASE=sha256:…` | [Adopt a compatible authenticated release](day0-deployment.md#protected-management-release-transition) with one management administrator approval. Keeps the completed bootstrap and its historical provenance. |
| `make commission` | Once per management: the reservation authority and the lifecycle slot. They are never recreated. |
| `make authorize WORKLOAD=/absolute/workload` | Seals the administrator binding of one workload and prints its digest. Run it again to authorize a scale-out plan and, after the scale-out, its new baseline. |
| `make status` | Read-only: management identity and audit coverage. |
| `make recover` | Continues the recorded interrupted bootstrap step. |
| `make destroy` | Verifies that standalone management has no remaining workload, BYOH enrollment or reservation. After confirmation it removes the owned Kind runtime, verifies cleanup and archives the installation state. Run the same command to reconcile an interrupted management teardown. |
| `make reset-partial-management ORIGINAL_RELEASE=sha256:…` | Resets an [audited pre-Guard bootstrap](day0-deployment.md#reset-an-audited-partial-management-bootstrap) after verifying and archiving the original state. Run from the original workspace through the fixed authenticated release. |

**Workload workspace (Workload Operator)**

| Command | Effect |
| --- | --- |
| `make transition-release ORIGINAL_RELEASE=sha256:…` | [Adopt the same authenticated release as management](day0-deployment.md#protected-workload-release-transition) with one workload operator approval for a retired or unused workload. Use `REPROVISION_FROM=/absolute/previous-workload` here when the previous generation was destroyed in another workspace. |
| `ok up` | Shows one bound plan for the pending workload stages. The operator enters `ok` once. The original verified management setup and a prior administrator grant for Guard registration are required. A verified repeat needs no input. |
| `make bootstrap`, `make reserve`, `make enroll`, `make provision`, `make register-guard`, `make protect` | The Day-0 sequence, in this order. Workload bootstrap prepares the namespace and scoped grants on the existing management cluster. Provision joins the control-plane API servers to the audit collector. |
| Repeat the Day-0 sequence | Verify completed receipts against the live workload and report each verified step without another authorization. Keep the existing Guard protection. A discrepancy stops before re-entering the completed operation. |
| `make provision` after an interruption | Resumes the original applied Cluster when its lifecycle slot, placement receipts, reservations, and evidence still agree. Review and confirm the resume plan. |
| `make lifecycle-status` | Read-only: lifecycle state and audit coverage. |
| `make kubeconfig` | Verify workload TLS and export a private kubeconfig. Prints its path and an explicit kubectl command. |
| `make network-check` | After confirmation, verify workload networking and remove the temporary fixtures. Requires `networkCheck.egressHost`. |
| `make scale-out` | One worker. Add the host to `inventory.yaml` (with `asset_id` and `ssh_fingerprint`) and raise the worker replicas in `cluster.yaml` by one. The first run prints the plan for the Management Administrator; after `make authorize` the next run reserves and scales, and a rerun reports `SCALE-OUT VERIFIED`. In this release a workload is scaled out once: afterwards its lifecycle commands stop (GA blocker S-1). |
| `make upgrade` | Workload Upgrade to `upgrade.kubernetesVersion`. Not available yet (GA blocker B-1): it stops before any change. |
| `make reset` | Native reset, hard clean and clean-host verification. |
| `make destroy` | Removes the workload: reset, retirement of its enrollments, release of its reservations. Management, the namespace receipts and the infrastructure stay. |
| `make resume-destroy` | [Continue a verified partial teardown](day0-deployment.md#continue-a-destroy-with-missing-local-retirement-evidence) through the compatible signed Installer release. Keeps the original release binding and skips verified retirement. |
| `make recover` | Continues only the recorded interrupted step. |
| `make scale-in` | Not available in this release. |

After a completed coordinated destroy, `ok up` can start another generation of the same workload. The
plan binds the original Namespace UID and the sealed provisioning artifacts that remain from the destroy.
It retires those artifacts under the original lifecycle slot and records the former generation in the
bootstrap receipt. The administrator binding can be reused while its authorized scope remains valid.
If the completed destroy is recorded in another workspace, select that workspace explicitly as the
previous workload. The engine verifies the evidence at that location and preserves it there.

`make help` lists these commands; `make help-recovery` lists the granular targets that a recovery step may ask for.

## YAML

Management `day0.yaml`:

```yaml
kind: management
management: {mode: fresh, sshHost: mgmt.example.test, sshFingerprint: "SHA256:...", api: https://192.0.2.15:6443}
apiAudit: true
audit:
  collector: {sshHost: audit.example.test, sshFingerprint: "SHA256:...", path: /srv/okx-audit}
artifacts:
  developmentSource: {url: https://github.com/openkubes/ok-baremetal-byoh, commit: <commit>}
reservation: {authority: authority.json, sha256: <digest>}
```

Workload `day0.yaml` (`make init` writes `management` and `artifacts`):

```yaml
kind: workload
lab: cluster-a
hostPool: pool-a
apiAudit: true
reservation: {sha256: <digest>}       # the same independently verified authority digest
administrator: {sha256: <digest>}     # printed by make authorize
upgrade: {kubernetesVersion: v1.36.7}
retirement: {withoutBackup: false}
networkCheck: {egressHost: approved-egress.example.test}
```

`inventory.yaml` lists every host with `role`, `private_ip`, `machine_id` and `ssh_fingerprint`; `cluster.yaml` is
the native Cluster intent. These files are the only source: Make takes no settings from the command line or the
environment.

## Prerequisites

- The reviewed checkout, `make` and Python 3. `make init` creates the workspace environment and the pinned tools.
- Root SSH to the management host, the workload hosts and the collector host. Fingerprints and digests come from an
  independent source (console, administrator) and are written into YAML; Make never trusts a key on first use.
- The reservation authority file, prepared and verified by the Management Administrator.

See [host preparation](day0-deployment.md#prepare-existing-byoh-hosts) for the
provider-neutral `hosts.yaml` and the generated inventory handoff.

## Recovery

Run `make recover` in the workspace that stopped. It continues only what was recorded; anything else stops with what
to reconcile. Never delete workspace files or `workload-*/day0` records to retry.

A direct recovery invocation prints its private lifecycle evidence directory. Keep its `events.ndjson` and
`result.json` with the original operation receipts. The terminal result belongs to that recovery invocation.

## Errors

| Message (after `STOP:`) | Action |
| --- | --- |
| `workspace targets take no settings from make or the environment` | Put the setting into `day0.yaml`; run without it. |
| `the workspace has no day0.yaml` | Restore the workspace's `day0.yaml`; nothing else replaces it. |
| `no reservation authority: set reservation.sha256 in day0.yaml` | Write the verified digest into `day0.yaml`. |
| `no administrator binding: set administrator.sha256 in day0.yaml` | Ask the Management Administrator for `make authorize`. |
| `the management administrator authorizes this scale-out first` | The administrator runs `make authorize`; update `administrator.sha256`, run again. |
| `management administrator must establish the immutable reservation authority` | The administrator runs `make commission` once. |
| `workload upgrade is not available yet for this workload (GA blocker B-1)` | Nothing changed. Wait for the release that closes B-1. |
| `scale-in is not available in this release` | Nothing changed. |
| `authorization declined` | Nothing changed; a host key you declared in YAML may already be pinned. |
| `resolves outside its workspace` | Keep `inventory.yaml`, `cluster.yaml` and `known_hosts` as files inside the workspace. |
| `the completed scale-out belongs to other workspace files` | Restore `inventory.yaml` and `cluster.yaml` to the scaled-out state; the administrator seals it. |
| `do not cover the added worker in this release (GA blocker S-1)` | Nothing changed. Wait for the release that closes S-1. |
| `is unconfirmed; run make destroy again` | Run `make destroy` again; it resumes the recorded release. |
| `preserve the operation for reconciliation` | Do not retry. Run `make recover` or reconcile as reported. |
