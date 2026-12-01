# Verify and preload bundle images

Run on the runtime host with Python 3.12+. Before starting, confirm the exact
runtime target and arrange exclusive write access to its image store for the
entire command. For Docker, confirm that the Docker and managed containerd
sockets belong to the same daemon. For Kind, confirm the named node on that
Docker daemon. For workload containerd, confirm that the supplied socket is
the intended host's Kubernetes runtime.

Keep the approved image lock and SHA-256 of the complete `SHA256SUMS` from an
independent trusted source, and keep the bundle read-only during preload.
Use `TMPDIR` (default `/tmp`) on a filesystem with enough space for the selected
platform's image tar. Give an absolute, symlink-free path whose directories
are owned by root or the invoking effective user and writable only by their
owner. Root-owned sticky directories such as Linux `/tmp` are also accepted.
The preloader uses a private 0700 directory and passes verified archives to
the runtime through unnamed 0600 files.

```sh
common='--bundle /media/ok-lab/bundle --image-lock /trusted/approved-image-lock.json --checksums-sha256 <approved SHA-256 hex>'
make airgap-preload PRELOAD_ARGS="$common --target outer --containerd-socket /var/run/docker/containerd/containerd.sock"
make airgap-preload PRELOAD_ARGS="$common --target kind --kind-node <existing-kind-node>"
make airgap-preload PRELOAD_ARGS="$common --target workload --containerd-socket /run/containerd/containerd.sock"
```

Set `PYTHON` on the Make invocation to select a local interpreter. The default
Docker socket is `/var/run/docker.sock`. Use `--docker-socket` for a different
local daemon and supply that same daemon's managed containerd socket for
`outer`. Use Docker's containerd image store with platform-aware image load
and inspect. The Kind and workload targets need native `ctr` and `crictl`,
containerd with the overlayfs snapshotter, and a working CRI image service.
The qualified platform is Linux amd64, also the default for `--platform`.

The preloader verifies the entire portable bundle, approved image lock and
locked OCI evidence closure first. It selects Docker's Kind node from the
bundled tool pin, Kind CRI images from the bundled CAPI, BYOH, guard and
extension lock provenance, and workload images from the other locked
references. The workload group includes locked images for both source and
target Kubernetes versions and any included qualification images.

A temporary OCI archive retains each original image root. Only the selected
platform's config, manifest and layers are staged for import. Both CRI
targets use `k8s.io` and retain repository references for the original root
and selected manifest digests. Runtime read-back checks the tag target,
selected image identity, local blob hashes and sizes, and snapshot readiness.
The command reports source verification, runtime precheck, staging, import
and runtime verification separately.

Already verified images and aliases are reused. If interrupted, let the
runtime finish canceling the original import and rerun with the same approved
inputs. An incomplete import can leave verified objects or references in the
runtime that the rerun can complete. A conflicting reference or corrupt
existing object stops the run for operator investigation. Controlled
interruption removes the temporary tar files. After SIGKILL, remove only the
specific `wp4-preload-*` temporary directory once its owning process has
exited. Use this as a standalone artifact staging command before the relevant
operator lifecycle operation.
