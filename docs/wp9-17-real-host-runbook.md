# WP9.17 real-host development demonstration

**Status: NO-GO for execution.** This plan is for operator approval after the outstanding coordination and registration gates close. The disposable fixture established management-side reconciliation and a sampled Guard rollout. It supplied synthetic hosts and endpoint intents and created no workload nodes.

## Smallest isolated environment

Use one available native AMD64 machine with Linux virtualization or a dedicated existing AMD64 lab. Prefer Multipass on an AMD64 system where the approved Ubuntu image boots natively. The inspected Apple Silicon Multipass guest is ARM64. The approved agent and installer locks are AMD64; the previously observed AMD64 BYOH controller crash under ARM emulation makes this Mac an unsuitable basis for the exact-pin real-host demo. Do not repurpose that existing guest, change pins, or buy infrastructure for this run.

| Role | Count | Proposed per-VM budget |
| --- | ---: | --- |
| Shared management running isolated Kind | 1 | 4 vCPU, 8 GiB RAM, 40 GiB disk |
| Workload control plane | 2 | 2 vCPU, 4 GiB RAM, 32 GiB disk |
| Workload worker | 2 | 2 vCPU, 3 GiB RAM, 24 GiB disk |
| Optional spare worker, assigned to A only after separate scale approval | 0–1 | 2 vCPU, 3 GiB RAM, 24 GiB disk |

Base budget is 12 vCPU, 22 GiB RAM and 152 GiB guest disk, plus hypervisor headroom. These are starting allocations for qualification. Run Ubuntu 24.04 AMD64 on the BYOH hosts. Require unshared VM asset identifiers from the hypervisor, console-pinned ED25519 keys, distinct machine IDs, synchronized clocks, strict root SSH and clean-host checks. Keep management and both workload API endpoints stable and independently TLS-pinned. Each singleton endpoint is that workload's only control plane reachable on TCP 6443. This demonstration makes no HA or endpoint failover claim. Use direct routes for operator SSH, host-to-management HTTPS and each workload’s control-plane, kubelet and CNI traffic. Verify IPv4 pod and Service CIDRs are separate from one another and from the management, host and endpoint networks. Keep DNS, NTP, and the locked package and registry sources reachable. Verify the pinned Cilium profile before any enrollment. A dedicated gateway, VPN or HAProxy is unnecessary for this existing-management profile.

The shared management administrator must establish CAPI v1.14.4 with topology enabled, the reviewed BYOH controller `a2e4289813cf`, cert-manager, manual CSR mode, global BYOH RBAC hardening and the existing Guard with an empty registry. Use the previously verified installable manifests, unchanged agent and installer locks, and strict kubeconfig verification. Keep the extension pin unchanged and deploy it only if a later upgrade is separately authorized. Management installation on a directly reachable Kind host is an administrator step in the current Day-0 existing-management workflow. See [Day-0 deployment prerequisites](day0-deployment.md).

## Operator command sequence

The first block creates private workspace templates only. Use `PYTHON` explicitly if the selected checkout's default Python cannot import PyYAML.

```bash
OKLAB=/absolute/path/to/reviewed/ok-lab
DEMO=/absolute/private/wp917-demo
make -C "$OKLAB" init WORKSPACE="$DEMO/a" MANAGEMENT_MODE=existing
make -C "$OKLAB" init WORKSPACE="$DEMO/b" MANAGEMENT_MODE=existing
```

Fill each `day0.yaml` with the same independently verified management API/context and CA, and a distinct lab/host-pool name. Supply `inventory.yaml` with precisely two eligible hosts per namespace and `cluster.yaml` with one control plane, one worker and the approved singleton endpoint. Use the same independently authenticated owner-only `authority.json` in both workspaces. Its `assets` object maps stable hypervisor IDs to `machineID` and `sshFingerprint`. Its `listeners` object maps stable listener IDs to arrays of exact `{host, port}` endpoint aliases. The expected hash comes from independent administrator verification of one authority document covering both workspaces. The document author attests the actual VM and listener identities. Repository-local names, DNS resolution and SSH pins alone cannot provide that attestation.

Pin each host with the fingerprint independently read from its VM console, then validate the native intent before requesting approval.

```bash
OK_LAB_HOME="$workspace" DAY0_CONFIG="$workspace/day0.yaml" \
  "$OKLAB/scripts/mgmt/remote.sh" trust-host "$ADDRESS" "$CONSOLE_FINGERPRINT"
(cd "$DEMO/a" && make provision-plan)
(cd "$DEMO/b" && make provision-plan)
```

**After approval and a reviewed end-to-end fencing path**, bootstrap both scopes and preflight the authoritative reservation set before starting enrollment. `reservation-plan` is read-only and reports `absent` or `bound` for the expected keys. Treat `absent` as a stop. A gated workflow must create those bindings before enrollment. An operator must not create records directly to satisfy the check.

```bash
AUTHORITY="$DEMO/authority.json"
# Set AUTHORITY_SHA256 from the independent administrator approval.
(cd "$DEMO/a" && make bootstrap)
(cd "$DEMO/b" && make bootstrap)
(cd "$DEMO/a" && make reservation-plan RESERVATION_AUTHORITY="$AUTHORITY" RESERVATION_AUTHORITY_SHA256="$AUTHORITY_SHA256")
(cd "$DEMO/b" && make reservation-plan RESERVATION_AUTHORITY="$AUTHORITY" RESERVATION_AUTHORITY_SHA256="$AUTHORITY_SHA256")
```

The intended workflow is below. The current draft does not grant permission to execute it. In particular `make register-guard` verifies an existing exact registration and blocks a new write. The workflow must validate the original checkpoint and resume interrupted registration without changing sibling entries before this block is executable.

```bash
cd "$DEMO/a"
make enroll
make handoff-check
make provision
make register-guard
make protect
make lifecycle-status

cd "$DEMO/b"
make enroll
make handoff-check
make provision
make register-guard
make protect
make lifecycle-status
```

Run sequentially and stop on the first failure. Check both workloads' verified TLS APIs, both nodes Ready in each, native owner and provider IDs, exact claims, Cilium and DNS. Keep A's observer active during B registration and test expected Machine-delete denials on both scopes after protection. Do not approve a successor on expired lease alone. Require effective API revocation/fencing, terminal proof for the operation's CAPI descendants and host dispatch denial plus verified completion of dispatched effects. Preserve unresolved intents. Reset or optional scaling requires its own separate approval.

## Approval checklist

Bind approval to the isolated management kube-system UID and CA, private workspaces, exact candidate commit and component pins, four authoritative VM IDs and both listeners, separate namespace UIDs and both intent hashes. No shared forward writes before durable Guard switch recovery, reservation acquisition, and all three lifecycle effect gates pass in the integrated environment. Retain issue #3 for combined GA qualification. No production activation, final signing, extension upgrade or paid cloud allocation is authorized by this plan.
