# OpenKubes OK Lab

OpenKubes OK Lab uses Cluster API (CAPI) and Bring Your Own Host (BYOH) to operate Kubernetes clusters on existing Linux hosts. The lifecycle covers enrollment, provisioning, scaling, protection, reset, host reuse, and in-place upgrades. The artifact tooling builds, verifies, distributes, and preloads bundles for connected and air-gapped workflows.

## Operate

Operation uses Make and YAML only, with two roles: the Management Administrator in the management workspace and
the Workload Operator in each workload workspace. The one-page [operator contract](docs/operator-ux-contract.md)
lists every command, the YAML, the prerequisites, recovery and the error catalogue; the
[security rationale](docs/day0-security.md) explains why.

```sh
make init WORKSPACE=/absolute/mgmt                                  # then, in it: make bootstrap
make init WORKSPACE=/absolute/cluster-a MANAGEMENT=/absolute/mgmt    # then, in it: make reserve ... make protect
```

## Start with an offline plan

Install Git, Make, Bash, and Python 3.12, 3.13 or 3.14. From the source checkout:

```sh
make init WORKSPACE="$HOME/ok-lab-plan" MANAGEMENT_MODE=existing
make -C "$HOME/ok-lab-plan" provision-plan
```

`make init` creates the workspace `.venv` from the hash-locked `lib/requirements.lock` and installs the pinned
kubectl and kustomize into the workspace `bin/` (see [Day-0 deployment](docs/day0-deployment.md)).

The example uses a synthetic inventory. The plan checks the requested topology and prints the intended objects without contacting a cluster or enrolling hosts. Replace the sample values in the private workspace before operating a deployment. The workspace links to this checkout, so keep the checkout available.

[Day-0 deployment](docs/day0-deployment.md) covers existing management clusters and the prepared-gateway path. It explains how to set up a trusted inventory, pin the management API CA and SSH host keys, and prepare operator access to compatible Ubuntu amd64 hosts and a workload API endpoint. Host provisioning and management infrastructure can come from your own environment.

## Lifecycle and artifact workflows

- Follow the [lifecycle guide](docs/make-lifecycle.md) for provisioning, scaling, protection, reset, verification, recovery, and enrollment retirement.
- Follow the [in-place upgrade guide](docs/inplace-upgrade-automation.md) for the version gates, authorizations, and recovery steps. The [kubeadm profile](profiles/byoh-kubeadm/v0.1.0/README.md) lists the supported input shape and current placement restrictions.
- Follow the [artifact bundle guide](docs/airgap-bundle.md) for dependency discovery, reproducible inputs, and verified OCI and non-OCI distribution to a registry you control. The [runtime preload guide](docs/airgap-preload.md) covers the Linux amd64 staging path.

For commands that reproduce BYOH binaries or render or run its pinned tooling, clone the public companion repository into a location you choose and set the explicit checkout path:

```sh
git clone https://github.com/openkubes/ok-baremetal-byoh.git "$HOME/ok-baremetal-byoh"
export OK_LAB_BYOH_REPO="$HOME/ok-baremetal-byoh"
```

Keep the locked commits available on the checkout's `origin/main`. The builders verify the commit, tree, and relevant artifact digests. For Kustomize-dependent commands, run `make -C "$OK_LAB_BYOH_REPO" kustomize` in the companion checkout or set `OK_LAB_KUSTOMIZE` to a verified executable of the pinned version. Follow the workflow guide for Docker, cosign, and other tool requirements. You can also stage previously verified component bundles from your own environment. The source distribution supplies the build and verification code and pins. Prebuilt release bundles have a separate distribution scope.

## Scaleway adapter and recovery

The optional Scaleway OpenTofu adapter provisions a management gateway and VM or Elastic Metal workload hosts. Each stack uses its own [local state](docs/state-backends.md). Both stacks share a deployment lock. The CLI currently requires local state. The provider-neutral lifecycle above also works with existing hosts and needs no cloud account.

Use OpenTofu 1.13.9, Python, OpenSSH, and WireGuard tools. Choose your own project, regions and zones, addresses, and SSH keys. Protect inputs and evidence in a private operator directory. The adapter verifies its chosen state backend, holds the relevant change lock, and applies only a saved, explicitly approved plan.

```sh
export OK_LAB_HOME="$HOME/ok-lab-scaleway"
umask 077
mkdir -p "$OK_LAB_HOME/mgmt" "$OK_LAB_HOME/workload-example-lab"
cp stacks/mgmt/mgmt.tfvars.example "$OK_LAB_HOME/mgmt/mgmt.tfvars"
cp stacks/workload/workload.tfvars.example "$OK_LAB_HOME/workload-example-lab/workload.tfvars"
```

Supply Scaleway credentials using `OK_LAB_SCW_ACCESS_KEY_MGMT` and `OK_LAB_SCW_SECRET_KEY_MGMT` or the supported Keychain entry for the secret. For a separate workload Scaleway credential, set the corresponding `_WORKLOAD` variables. Keep credentials outside the checkout.

Fill in the copied inputs. Run `bin/lab mgmt init` and `bin/lab mgmt plan`. Review the plan before applying it with `bin/lab mgmt apply --plan <evidence-dir> --approve <manifest-sha256>` and the typed confirmation. Pin the gateway SSH fingerprint from an independent source and verify gateway readiness. Then use `bin/lab workload example-lab init`, `sync`, and `plan` for the workload stack. Its inputs come from the management contract, so repeat `sync` after approved management changes. See `bin/lab --help` and [Day-0 deployment](docs/day0-deployment.md) for the subsequent provider and enrollment workflow.

The optional `clusters/ha1` example starts with one control plane and no workers. Follow the [HA scale plan](docs/examples/ha-scale-plan.yaml) to move directly from one to three control planes. Verify all three etcd members are healthy before adding workers. Use the provider-neutral Day-0 profile when deploying from your own inventory.

After an interrupted apply, retain the evidence and inspect state before preparing a fresh plan. Restore missing local state from a verified backup before continuing. Use `force-unlock` only after confirming the state lock is stale. Review lifecycle cleanup and workload destruction before planning management destruction.

The adapter incorporates work from OpenKubes OK-RKE2. See [Third-party notices](THIRD_PARTY_NOTICES.md) for the upstream revision, attribution, and Cilium render provenance. OKLab's own contributions are released under [Apache-2.0](LICENSE).

## Qualification

Run `bash tests/run.sh` for development checks. It reports optional checks skipped when the environment lacks their dependencies, including the public BYOH checkout set by `OK_LAB_BYOH_REPO`. Use `bash tests/run.sh --release` for the [release gate](docs/day0-release-qualification.md), which requires every check to run.
