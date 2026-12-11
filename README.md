# OpenKubes OK Lab

OpenKubes OK Lab uses Cluster API (CAPI) and Bring Your Own Host (BYOH) to operate Kubernetes clusters on existing Linux hosts. The lifecycle covers enrollment, provisioning, scaling, protection, reset, host reuse, and in-place upgrades. The artifact tooling builds, verifies, distributes, and preloads bundles for connected and air-gapped workflows.

## Install Kubernetes on existing BYOH hosts

OKLab operates Kubernetes on existing Linux hosts. Use a management host and
workload hosts reachable over ordinary routed SSH and HTTPS. The hosts can be
bare metal, VMs, or instances from any cloud. OKLab uses the inventory and
pinned management identity as its inputs. It does not need a Scaleway account,
OpenTofu, GitLab state, a Scaleway gateway, or the provisioner's files.

With Git, Make, Bash, OpenSSH and CPython 3.12, 3.13 or 3.14 available, follow
the [operator contract](docs/operator-ux-contract.md) and
[dedicated-host walkthrough](docs/day0-deployment.md#fresh-management-on-a-dedicated-host).
The Management Administrator and Workload Operator keep separate private workspaces.

1. From the reviewed checkout run `make init WORKSPACE=/absolute/mgmt`.
   Set the management SSH host, independently verified fingerprint, HTTPS API
   endpoint and reviewed artifact source in its `day0.yaml`.
2. In that workspace run `make bootstrap`. After `BOOTSTRAP PASS`, put the
   independently trusted host fingerprints, workload assignments and planned API
   listeners in `hosts.yaml`. Run `make hosts-plan` and `make hosts-prepare`.
   Review the generated authority and its digest, set `reservation` in `day0.yaml`,
   then run `make commission`. See [host preparation](docs/day0-deployment.md#prepare-existing-byoh-hosts).
3. From the checkout run
   `make init WORKSPACE=/absolute/cluster-a MANAGEMENT=/absolute/mgmt`.
   Name the directory after the workload in `hosts.yaml` to import its inventory.
   Set the cluster intent, host pool and reservation digest. From management run
   `make authorize WORKLOAD=/absolute/cluster-a` and record the resulting digest
   in the workload YAML.
4. In the workload workspace run `make bootstrap`, `make reserve`, `make enroll`, `make provision`,
   `make register-guard`, `make protect` and `make lifecycle-status`.
   Review the plan before each confirmation. Run `make kubeconfig` to export
   verified workload access. Set `networkCheck.egressHost` in the workload YAML
   and run `make network-check` for [functional networking checks](docs/day0-deployment.md#verify-workload-access-and-networking).

## Start with an offline plan

Install Git, Make, Bash, and Python 3.12, 3.13 or 3.14. From the source checkout:

```sh
make init WORKSPACE="$HOME/ok-lab-plan" MANAGEMENT_MODE=existing
make -C "$HOME/ok-lab-plan" provision-plan
```

`make init` creates the workspace `.venv` from the hash-locked `lib/requirements.lock` and installs the pinned
kubectl and kustomize into the workspace `bin/` (see [Day-0 deployment](docs/day0-deployment.md)).

The example uses a synthetic inventory. The plan checks the requested topology and prints the intended objects without contacting a cluster or enrolling hosts. Replace the sample values in the private workspace before operating a deployment. The workspace links to this checkout, so keep the checkout available.

[Day-0 deployment](docs/day0-deployment.md) explains how to prepare a trusted inventory, pin management identity and SSH host keys, and prepare compatible Ubuntu amd64 hosts and the workload API endpoint.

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

## Optional infrastructure provisioning

[ok-scaleway-lab](https://gitlab.com/kubernauts/ok-scaleway-lab) is a separate
Scaleway OpenTofu provisioner for operators who need it. Follow that repository
for infrastructure installation, credentials, INFRA HOME, state, evidence and
teardown. Hand over verified host identities, addresses and fingerprints in
the OKLab inventory and supply explicit SSH and HTTPS endpoints. Infrastructure
state, credentials and gateway plans stay with the infrastructure operator.

The old infrastructure examples retained here are historical. See
[historical backend documentation](docs/state-backends.md) and the
[third-party notices](THIRD_PARTY_NOTICES.md).

## Qualification

Run `bash tests/run.sh` for contributor qualification, which includes historical OpenTofu fixtures. It reports optional checks skipped when the environment lacks their dependencies, including the public BYOH checkout set by `OK_LAB_BYOH_REPO`. Use `bash tests/run.sh --release` for the [release gate](docs/day0-release-qualification.md), which requires every check to run.
