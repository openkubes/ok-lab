# Third-party notices

## OpenKubes ok-rke2

The Scaleway adapter uses material from the OpenKubes ok-rke2 project under
Apache-2.0. The source reference is revision
`90abad19d9f685ae7162cacf5cb5606c8a522863`, with Scaleway subtree
`430dc0f8e18cccbfac1b15e7d872e7c70e94da16`. Software copyright in the original OK-RKE2 implementation is held by Kubernauts GmbH.

The management and workload provider locks retain the upstream Scaleway
provider version and checksums and change the version constraint to an exact
pin. The adapter adapts HCL for provider inputs and validation and for
hourly Elastic Metal provisioning. It uses saved-plan checks, Scaleway
inventory checks and offline test patterns from the same upstream project.
OKLab adds separate management and workload states, management networking,
lab-specific ownership and scope checks, and separate lifecycle tests.
See the included Apache-2.0 license text.

## Cilium

The following files contain material produced from the Cilium Helm chart
under Apache-2.0:

| Chart | Paths |
| --- | --- |
| [Cilium 1.20.5](https://helm.cilium.io/cilium-1.20.5.tgz) | `clusters/ha1/cni/cilium.yaml`, `clusters/ha1/cni/cilium-configmap.yaml` |
| [Cilium 1.21.0-pre.4](https://helm.cilium.io/cilium-1.21.0-pre.4.tgz) | `clusters/ha1/cni/cilium-1.21.0-pre.4/cilium.yaml`, `clusters/ha1/cni/cilium-1.21.0-pre.4/preflight.yaml` |

The renders use OKLab configuration values. The ConfigMap includes the
Cilium 1.20.5 render as its embedded YAML payload. The chart licenses were
verified in the archives identified by the checked-in chart locks. See the
included Apache-2.0 license text.

## Rancher Local Path Provisioner

`clusters/byoh/local-path/v0.0.39.yaml` adapts the Apache-2.0 manifest in
Rancher Local Path Provisioner at commit `21f7208e29e88c314e9bf29829860c44831bd57d`.
The original file has SHA-256 `6e588dc255fea9799e13e5d34336fbd84fe1d9a9700acf61c6dd6138cc754103`.
The runtime pins the provisioner and helper OCI image indexes by digest and
sets a Cluster-UID-scoped local data directory.

## AI-assisted development

Some contributions were developed with assistance from OpenAI Codex and
Anthropic Claude. Kubernauts GmbH reviewed the contributions and approved
release of its own work under Apache-2.0. Applicable third-party notices and
terms continue to govern the respective third-party material.

## Upstream dependencies

The source distribution includes locks and references for independently
obtained tools, providers and images. Each dependency is governed by its own
license. This review covers the source distribution. A release carrying
third-party artifacts requires a separate notice and license set for the
actual contents, including applicable notices from the pinned
[OpenKubes BYOH companion](https://github.com/openkubes/ok-baremetal-byoh/blob/7c8b292bde1e1ec59863e5a64e22fa65fcf8c416/NOTICE)
and corresponding-source arrangements as required.
