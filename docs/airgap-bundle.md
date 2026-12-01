# Local artifact bundle

The artifact commands require Python 3.12 or newer. Building a bundle also
requires PyYAML, Git, curl, GnuPG, and a local Docker engine. Provide a checkout
containing the commit named by the BYOH locks and the already verified CAPI,
BYOH controller, and host-agent directories. Their names
are the selected lock filenames without `.lock`. The existing component
builders can produce those directories separately.

Use `python3 -B scripts/airgap-bundle.py discover` with the selected profile,
tools, BYOH repo, Cilium lock and versions. Add `--write-image-lock PATH` to
resolve upstream tags and capture the required OCI evidence in a new lock
file. Review that file before passing it to the build.

```sh
make airgap-bundle BUNDLE_ARGS='
  --profile path/to/clusterclass.yaml
  --tools path/to/tools.env
  --byoh-repo path/to/byoh
  --cilium-lock path/to/cilium.lock
  --source-version vX.Y.Z
  --target-version vX.Y.W
  --image-lock path/to/approved-image-lock.json
  --components path/to/component-bundles
  --ubuntu-base docker.io/library/ubuntu@sha256:<pinned-index>
  --ubuntu-snapshot https://snapshot.ubuntu.com/ubuntu/<timestamp>/
  --output path/to/new-bundle'
```

Omit `--target-version` for a source-only bundle. The profile must admit each
selected version and provide the corresponding exact package locks. The
packager supports Ubuntu 24.04 amd64 and forward patch upgrades within one
minor. It rejects existing output directories and publishes an output only
after the checks pass. Use `PYTHON` to select an existing PyYAML environment and
`--docker-context` to select a local engine. The Docker base is pinned, and
APT replays inside an isolated container using the amd64 base's package inventory.
This proves dependency resolution and archive availability for that base.

Discovery combines effective renders and component locks with indirect
references such as kubeadm's default images, the runtime sandbox image, and
cert-manager's solver from the CAPI lock. Images selected at runtime by an
operator, plugin or external workload can require an explicit input. Add
those images with `--extra-image IMAGE@sha256:DIGEST` or scan their effective
render with `--manifest FILE`. Pass the same overrides to discovery and build.

Build requires exactly the planned image set and any declared digest pins to
match the approved lock. It fetches by digest, retains the original index
bytes and every platform child, and carries embedded attestations plus the
detached OCI evidence required by the selected CAPI lock. An optional
`--oci-cache` supplies bytes from a local layout; those bytes still have to
pass digest and graph checks. Keep the approved JSON alongside the selected
profile and pins or in another retained build-input location, and pass its
path with `--image-lock` on each rebuild. The lock records image references and
digests without machine-local paths. The bundle includes a checksummed copy at
`image-lock.json` that can be saved separately for this purpose.

The Ubuntu snapshot is timestamped. The Kubernetes minor APT repository is
rolling. Build retains its original signed metadata and checks exact Kubernetes
DEB pins. Rebuilding with the same image lock does not freeze the APT index or
unpinned dependencies. A required locked package that disappears from the
signed index fails the build. Compare the package closure if rebuilding later,
and retain the verified bundle for unchanged package bytes.

The bundle contains a standard OCI Image Layout, original signed APT metadata,
DEBs, tools, manifests and runtime files. `manifest.json` records inputs,
resolved digests and check results. Run `shasum -a 256 -c SHA256SUMS` from the
bundle directory for an independent file check. Site-specific in-place registry
and identity data stays outside the portable templates. A supplied
`--inplace-bundle` may be verified with the existing verifier without copying
its site-bound overlay.

## Publish OCI artifacts

**Operator prerequisites**

- Use ORAS 1.3.0 and credentials with read and write access to the destination.
- Ensure exclusive write access to the destination prefix from preflight through
  read-back. Pause other users and automation that can modify those tags.
- Confirm that existing packages are private and that new packages will be
  private by default. Verify visibility with the registry's package tools
  after publication.

```sh
make airgap-publish PUBLISH_ARGS='
  --bundle path/to/verified-bundle
  --destination registry.example.org/project/prefix
  --referrers-mode v1.1-referrers-tag
  --oras path/to/oras-1.3.0'
```

Use `v1.1-referrers-api` for a registry with the native API. The publisher
checks the complete bundle and its image lock before any registry writes.
The lock must use canonical `registry/repository:tag` references with an
explicit registry hostname, lowercase repository path and explicit tag.
The destination preserves the upstream hostname as a path component, so it
supports a port on the destination registry only.

The publisher checks for conflicts before copying and reuses exact matches.
A recognized transport failure permits up to two push retries. Before each
retry the publisher rechecks the image and its evidence at the destination.
ORAS copies full indexes, OCI referrers and legacy Cosign signature tags.
Read-back uses a fresh OCI layout per repository and compares its objects
byte for byte with the bundle. Use `--jobs 1` for serial transfers.

This target distributes only OCI content. The original bundle remains
available for local import and as the source of the non-OCI artifacts.

## Distribute non-OCI files

Use a trusted ORAS 1.3.0 executable with existing registry credentials.
Verify the ORAS release archive against its publisher's SHA-256 checksum
before extracting and running it. The command checks the reported version
at startup. For publication, confirm exclusive write access to the
versioned tag and private package visibility.
Obtain the trusted SHA-256 of the original `SHA256SUMS` independently from
the archive or registry. An existing local archive can be reused with
`--archive PATH` after verification against the complete source bundle.

```sh
make airgap-publish-files FILES_ARGS="--bundle \"$BUNDLE\" \
  --repository \"$REPOSITORY\" --tag \"$VERSION_TAG\" \
  --checksums-sha256 \"$APPROVED_SUMS_SHA256\" --oras \"$ORAS_130\""

make airgap-pull-files FILES_ARGS="--repository \"$REPOSITORY\" \
  --digest \"$APPROVED_MANIFEST_DIGEST\" --stage \"$STAGE\" \
  --checksums-sha256 \"$APPROVED_SUMS_SHA256\" --oras \"$ORAS_130\""
```

A matching archive is reused at the destination. A conflicting tag fails.
Pull requires the approved OCI manifest digest and validates the archive,
original checksum list, file inventory and file modes before exposing the
stage. Use a staging parent owned by the invoking user with group and other
write permissions disabled. Keep its ancestors trusted and ensure any ACLs
also exclude unrelated writers. Newly created stage
directories are `0755` under any umask, and APT files must be readable by the
sandbox user. If using the stage directly via `file:`, give `_apt` search
access on its ancestors or bind-mount the verified stage read-only at an
accessible path. A repeated pull rechecks the pinned archive and reuses
staging only if its files and directory permissions still match. Every
staged file and directory must be owned by the invoking user or root. The
staged tree retains the original signed APT metadata and relative paths.

SIGINT and SIGTERM clean up the current operation's temporary files. After
SIGKILL or power loss, rerun the command and verify the stage. A private
`.airgap-files-*` directory can remain beside the stage, or an
`airgap-files-publish-*` directory in the system temporary area. Remove
only the specific directory after confirming its original process and any
ORAS child have exited and no active operation uses it. Keep other
operations' directories. The full bundle remains usable from disk.

## Future deployment modes

The existing deployment or bootstrap YAML will declare the installation mode
and, for Air-Gap Mode, the artifact source type. Make and the future OK CLI
will consume the same YAML.

| Mode | Artifact source |
| --- | --- |
| Connected (default) | Use the existing upstream sources when no artifact configuration is supplied. |
| Air-Gap / Registry | Use a private OCI registry and private APT and file repositories. Google Artifact Registry is the intended first target. Artifactory, zot, Harbor and other compatible registries remain interchangeable. |
| Air-Gap / Bundle | Use the portable bundle from local storage or an internal file server. Import images directly into the target runtime without an OCI registry. Use local DEBs with their original signed APT metadata, and consume runtime archives, binaries, charts and manifests from the bundle. |

The same OCI Image Layout and manifest must support registry publication and
direct runtime import. Preserve original OCI digests and the image references needed
by the runtime. Pre-stage images in the image store used by each consumer,
including the outer engine for the Kind node image and the CRI inside Kind
for management workloads. The bundle carries source identities and relative
paths. Site endpoints, credentials and runtime settings are deployment inputs.

A jump host can collect and verify the complete bundle while it has temporary
Internet access. After disconnection, the bundle can be verified and consumed
locally or served over the internal network. It can also be copied on approved
media to a fully disconnected environment. Carry the expected checksum through
a trusted handoff and verify the bundle again at the destination, including the
vendor signatures and applicable freshness checks for APT metadata.

For either Air-Gap source type, verify and pre-stage the required artifacts
before management bootstrap, provisioning, scaling, reprovisioning and in-place
upgrades. An internal file server must be able to supply the verified bundle
to newly provisioned or scaled hosts. Missing content or an unavailable source
must stop the operation. Air-Gap Mode prohibits public Internet fallback.
Both modes retain native CAPI, BYOH and kubeadm behavior and existing
integrity, signature and lifecycle authorization checks.

The current tools package and verify bundles, publish OCI and non-OCI payloads, and preload verified images. YAML-driven selection of the artifact source remains future work.
