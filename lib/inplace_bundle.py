#!/usr/bin/env python3
"""In-place bundle: the No-Replacement guard and the in-place extension of BYOH (runs on the operator's Mac; the
gateway only re-checks hashes and the running images).

  inplace_bundle.py build GUARD_LOCK EXTENSION_LOCK LAB REGISTRY_JSON OUT [K8S_VERSION]
                                    verify both published images, rebuild both binaries independently, render the
                                    commit's lab overlay (or the scoped ha1 template) with pinned images and the
                                    reviewed registry; write OUT (must not exist), split into the rollout steps
  inplace_bundle.py verify GUARD_LOCK EXTENSION_LOCK DIR
                                    offline: DIR is a bundle of exactly these locks, built as REPRODUCED
  inplace_bundle.py freeze GUARD_LOCK EXTENSION_LOCK OUT
                                    release producer: reproduce both binaries and freeze their rendering inputs
  inplace_bundle.py verify-frozen GUARD_LOCK EXTENSION_LOCK DIR
                                    offline package check; release authentication is the installer's responsibility
  inplace_bundle.py inspect COMPONENT COMMIT
                                    lock authoring: print the image and binary records of guard|extension at COMMIT

Source: only 'git archive <source_commit>' of the BYOH repository ($OK_LAB_BYOH_REPO); both locks name the same commit,
which must have the locked tree and be on origin/main. The working tree is never read or changed.
Images: ghcr.io/openkubes/no-replacement-guard and ghcr.io/openkubes/inplace-extension, tag git-<commit[:12]> only;
index -> exactly one linux/amd64 manifest -> config, all digests as locked; the BuildKit provenance must name
linux/amd64, the source commit and the locked base images (lib/byoh_bundle.py check_image). The images are not signed,
so trust comes from the rebuild: each binary is extracted from the verified layers (never run) and rebuilt from the
archive in the locked golang image with the build line of its Dockerfile (modules checked against go.sum, then an
offline build for linux/amd64). Equal sha256 -> REPRODUCED. Any difference stops and writes no bundle.
Manifest: 'kustomize build' of the commit's lab overlay, or its ha1 overlay retargeted to the lab only in RBAC,
with both images pinned by their linux/amd64 digest and
REGISTRY_JSON as the No-Replacement registry. REGISTRY_JSON holds the live Cluster UID, so the manifest is not locked
in advance: it is checked (exactly the two pinned images, the registry as given, six guard webhooks with
failurePolicy Fail, only known objects) and its sha256 is recorded in the bundle. The objects are split into the
steps of the rollout plan (Phase B5/B6); an object that belongs to no step stops the build.
Tests: OK_LAB_BUNDLE_TEST_ENDPOINT (registry), OK_LAB_DOCKER (docker binary), OK_LAB_KUSTOMIZE.
"""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from byoh_bundle import check_image, export_source, rmtree, source_checkout  # noqa: E402
from capi_bundle import HEX, INDEX_TYPES, MANIFEST_TYPES, Stop, amd64_of, extract_member, fetch, read, sha, split_ref  # noqa: E402

COMPONENTS = {
    "guard": {"repo": "ghcr.io/openkubes/no-replacement-guard", "binary": "/no-replacement-guard", "pkg": "./cmd/no-replacement-guard"},
    "extension": {"repo": "ghcr.io/openkubes/inplace-extension", "binary": "/inplace-extension", "pkg": "./cmd/inplace-extension"},
}
SYSTEM_NS = "okx-inplace-system"
EXTRA = {"PROVENANCE.txt", "SHA256SUMS"}
WEBHOOKS = 6
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
NAME = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

# The steps of the rollout plan, in their order, and the objects of each: (kind, name); a name ending in '-*' is a
# ConfigMap that kustomize names with a content hash. Every rendered object must be listed exactly once.
STEPS = [
    ("10-namespace", [("Namespace", SYSTEM_NS)]),
    ("20-identities", [("ConfigMap", "okx-inplace-authorized-identities")]),
    ("30-policies", [(k, n) for n in ("okx-inplace-byohost-writes", "okx-inplace-grant-identities", "okx-inplace-protected-config")
                     for k in ("ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding")]),
    ("40-guard", [("ServiceAccount", "no-replacement-guard"), ("ClusterRole", "okx-no-replacement-guard"),
                  ("ClusterRoleBinding", "okx-no-replacement-guard"), ("Issuer", "okx-inplace-selfsigned"),
                  ("Certificate", "no-replacement-guard-serving-cert"), ("Service", "no-replacement-guard-webhook-service"),
                  ("ConfigMap", "okx-no-replacement-registry-*"), ("Deployment", "no-replacement-guard"),
                  ("ServiceAccount", "okx-upgrade-approver"), ("ServiceAccount", "okx-upgrade-initiator"),
                  ("Role", "okx-upgrade-approver"), ("Role", "okx-upgrade-initiator"),
                  ("RoleBinding", "okx-upgrade-approver"), ("RoleBinding", "okx-upgrade-initiator")]),
    ("50-webhooks", [("ValidatingWebhookConfiguration", "okx-no-replacement-guard")]),
    ("60-extension", [("ServiceAccount", "inplace-extension"), ("Role", "okx-inplace-extension"),
                      ("RoleBinding", "okx-inplace-extension"), ("Role", "okx-inplace-extension-kubeconfig"),
                      ("RoleBinding", "okx-inplace-extension-kubeconfig"),
                      ("Certificate", "inplace-extension-serving-cert"), ("Service", "inplace-extension-webhook-service"),
                      ("ConfigMap", "okx-inplace-packages-*"), ("Deployment", "inplace-extension")]),
    ("70-extensionconfig", [("ExtensionConfig", "okx-inplace-extension")]),
]
FILES = {f"manifest/{step}.yaml" for step, _ in STEPS}


def parse_lock(path, component):
    """a guard or extension lock: meta, base, image and binary records; data only, never evaluated"""
    c = COMPONENTS[component]
    lock = {"meta": {}, "base": {}, "image": None, "binary": None, "component": component}
    for n, line in enumerate(read(path, "r").splitlines(), 1):
        f = line.split()
        if not f or f[0].startswith("#"):
            continue
        if {"meta": 3, "base": 4, "image": 6, "binary": 3}.get(f[0]) != len(f):
            raise Stop(f"{path}:{n}: malformed '{f[0]}' record")
        if f[0] == "meta":
            if f[1] in lock["meta"]:
                raise Stop(f"{path}:{n}: duplicate meta record {f[1]}")
            lock["meta"][f[1]] = f[2]
        elif f[0] == "base":
            lock["base"][f[1]] = {"ref": f[2], "digest": f[3]}
        elif f[0] == "image":
            lock["image"] = dict(zip(("ref", "index", "amd64", "config", "policy"), f[1:]))
        else:
            lock["binary"] = {"path": f[1], "sha256": "sha256:" + f[2]}
    m, img = lock["meta"], lock["image"]
    for k in ("source_commit", "source_tree", "build_provenance"):
        if k not in m:
            raise Stop(f"{path}: lock lacks meta {k}")
    if m["build_provenance"] != "REPRODUCED":
        raise Stop(f"{path}: build_provenance {m['build_provenance']}: only REPRODUCED is installable (CI-PUBLISHED/UNSIGNED needs review)")
    if not re.fullmatch(r"[0-9a-f]{40}", m["source_commit"]) or not re.fullmatch(r"[0-9a-f]{40}", m["source_tree"]):
        raise Stop(f"{path}: source_commit and source_tree must be full 40-hex git ids")
    if not img or not lock["binary"] or set(lock["base"]) != {"golang", "distroless"}:
        raise Stop(f"{path}: lock needs image, binary and the golang/distroless base records")
    if img["ref"] != f"{c['repo']}:git-{m['source_commit'][:12]}" or img["policy"] != "reproduced":
        raise Stop(f"{path}: image must be {c['repo']}:git-{m['source_commit'][:12]} with policy reproduced (not a {component} lock, or an unexpected image source)")
    if lock["binary"]["path"] != c["binary"]:
        raise Stop(f"{path}: binary must be {c['binary']}")
    digests = [img["index"], img["amd64"], img["config"], lock["binary"]["sha256"]] + [b["digest"] for b in lock["base"].values()]
    if not all(HEX.match(x) for x in digests):
        raise Stop(f"{path}: every digest must be sha256:<64 hex>")
    return lock


def parse_locks(guard_path, extension_path):
    guard, extension = parse_lock(guard_path, "guard"), parse_lock(extension_path, "extension")
    if mixed_sources((guard, extension)):
        if guard["meta"]["source_commit"] == extension["meta"]["source_commit"]:
            raise Stop("locks for the same commit name different source_tree values")
        if guard["meta"].get("compatible_extension_sha256") != hashlib.sha256(read(extension_path)).hexdigest():
            raise Stop("the guard and the extension lock name different sources without an exact compatibility pin")
    return guard, extension


def mixed_sources(locks):
    return any(locks[0]["meta"][key] != locks[1]["meta"][key] for key in ("source_commit", "source_tree"))


def pinned(lock):
    return f"{COMPONENTS[lock['component']]['repo']}@{lock['image']['amd64']}"


def rebuild(src, work, golang, component):
    """the Dockerfile's builder stage: modules natively (go.sum-verified), then an offline build for linux/amd64"""
    c = COMPONENTS[component]
    docker = [os.environ.get("OK_LAB_DOCKER", "docker"), "--context", os.environ.get("OK_LAB_DOCKER_CONTEXT", "colima")]
    ws, mod, out = (os.path.join(work, x) for x in ("ws", "gomod", "out"))
    shutil.copytree(src, ws)   # the Dockerfile copies the whole context; -trimpath keeps its path out of the binary
    for d in (mod, out):
        os.makedirs(d)
        os.chmod(d, 0o777)
    for root, dirs, files in os.walk(work):
        for x in dirs + files:
            p = os.path.join(root, x)
            os.chmod(p, os.stat(p).st_mode | 0o055 if os.path.isdir(p) else os.stat(p).st_mode | 0o044)
    os.chmod(work, 0o755)
    name = c["binary"].lstrip("/")
    base = ["run", "--rm", "-v", f"{ws}:/src:ro", "-v", f"{mod}:/go/pkg/mod", "-w", "/src", "--entrypoint", "/bin/sh"]
    steps = [([], "go mod download && go mod verify"),
             (["-v", f"{out}:/out", "-e", "CGO_ENABLED=0", "-e", "GOOS=linux", "-e", "GOARCH=amd64", "-e", "GOPROXY=off",
               "-e", "GOFLAGS=-mod=readonly"],
              f"go env GOHOSTARCH && go build -trimpath -buildvcs=false -ldflags='-s -w' -o /out/{name} {c['pkg']}")]
    host = "?"
    for extra, cmd in steps:
        r = subprocess.run(docker + base[:2] + extra + base[2:] + [golang, "-c", cmd], capture_output=True, text=True)
        if r.returncode != 0:
            raise Stop(f"{component}: rebuild step '{cmd}' failed: {(r.stderr.strip().splitlines() or ['?'])[-1][:200]}")
        host = (r.stdout.strip().splitlines() or [host])[-1]
    if not os.path.isfile(os.path.join(out, name)):
        raise Stop(f"{component}: rebuild step wrote no {name}")
    return read(os.path.join(out, name)), host


def reproduce(lock, src, work, results):
    """published image and binary as locked, and the binary bit-identical to an independent rebuild"""
    c, m = COMPONENTS[lock["component"]], lock["meta"]
    host, repo, man = check_image(lock, results)
    published = extract_member(host, repo, man, c["binary"])
    if published[:4] != b"\x7fELF" or int.from_bytes(published[18:20], "little") != 0x3E:
        raise Stop(f"published {c['binary']} is not an x86-64 ELF binary (wrong architecture)")
    if sha(published) != lock["binary"]["sha256"]:
        raise Stop(f"published {c['binary']} has sha256 {sha(published)}, lock says {lock['binary']['sha256']}")
    golang = "{}@{}".format(lock["base"]["golang"]["ref"].rsplit(":", 1)[0], lock["base"]["golang"]["digest"])
    rebuilt, build_host = rebuild(src, os.path.join(work, "rebuild-" + lock["component"]), golang, lock["component"])
    if sha(rebuilt) != sha(published):
        raise Stop(f"BUILD_PROVENANCE=CI-PUBLISHED/UNSIGNED: the rebuilt {c['binary']} ({sha(rebuilt)}) differs from the published "
                   f"one ({sha(published)}) at {m['source_commit']}; stop for review, no bundle written")
    results.append(f"BINARY {c['binary']} published={sha(published)} rebuilt={sha(rebuilt)} IDENTICAL "
                   f"(golang {golang}, build host {build_host} vs CI amd64, go.sum-verified modules, offline go build)")


def registry_entries(body):
    """Validate the retained Guard registry contract before selecting or changing an entry."""
    def unique_fields(pairs):
        values = dict(pairs)
        if len(values) != len(pairs):
            raise ValueError("duplicate JSON field")
        return values

    try:
        reg = json.loads(body, object_pairs_hook=unique_fields)
    except ValueError as exc:
        raise Stop(f"registry is not valid JSON: {exc}") from exc
    if not isinstance(reg, dict) or set(reg) != {"registrations"} or not isinstance(reg["registrations"], list):
        raise Stop("registry must declare its registrations")
    entries = {}
    uids = set()
    for entry in reg["registrations"]:
        if not isinstance(entry, dict) or set(entry) != {"namespace", "clusterName", "clusterUID"}:
            raise Stop("invalid registry entry")
        ns, name, uid = (entry[key] for key in ("namespace", "clusterName", "clusterUID"))
        if (not isinstance(ns, str) or not NAME.fullmatch(ns) or len(ns) > 63
                or not isinstance(name, str) or len(name) > 253
                or not all(NAME.fullmatch(label) and len(label) <= 63 for label in name.split("."))
                or not isinstance(uid, str) or not UUID.fullmatch(uid)):
            raise Stop("invalid registry namespace, Cluster name or UID")
        if ns in entries:
            raise Stop(f"duplicate namespace registration {ns}")
        if uid in uids:
            raise Stop("duplicate Cluster UID in Guard registry")
        uids.add(uid)
        entries[ns] = entry
    return entries


def selected_registration(entries, lab, uid):
    selected = entries.get(lab)
    if selected is not None and selected != {"namespace": lab, "clusterName": lab, "clusterUID": uid}:
        raise Stop("guard registry is outside the selected Cluster scope")
    return selected


def register_in_registry(body, lab, uid):
    entries = registry_entries(body)
    selected_registration(entries, lab, uid)
    if not NAME.fullmatch(lab) or len(lab) > 63 or not UUID.fullmatch(uid):
        raise Stop("invalid target registration")
    if any(ns != lab and entry["clusterUID"] == uid for ns, entry in entries.items()):
        raise Stop("Cluster UID is registered in another namespace")
    entries[lab] = {"namespace": lab, "clusterName": lab, "clusterUID": uid}
    return {"registrations": list(entries.values())}


def reset_registry(original, current, lab, uid, action):
    """Allow only the sealed registry or its exact target-only withdrawal on retry."""
    sealed, live = registry_entries(original), registry_entries(current)
    selected_registration(sealed, lab, uid)
    withdrawn = {ns: entry for ns, entry in sealed.items() if ns != lab}
    if live != sealed and live != withdrawn:
        raise Stop("guard registry changed outside the recorded withdrawal")
    if action == "verify" and live != withdrawn:
        raise Stop("selected Guard registration was not withdrawn")
    if action not in ("verify", "withdraw", "restore"):
        raise Stop("invalid Guard reset action")
    return {"registrations": list((sealed if action == "restore" else withdrawn).values())}


def check_registry(body, lab, *, bootstrap=False):
    """Shared component installation retains its empty/single-registration gate."""
    entries = registry_entries(body)
    if bootstrap:
        if entries:
            raise Stop("bootstrap guard requires an empty registry")
        return "bootstrap-empty"
    if len(entries) != 1:
        raise Stop("registry must hold exactly one registration")
    entry = entries.get(lab)
    if entry is None or entry["clusterName"] != lab:
        raise Stop(f"registry must register namespace and cluster {lab} with its clusterUID, nothing else")
    return entry["clusterUID"]


def overlay_path(src, lab):
    if not NAME.fullmatch(lab):
        raise Stop(f"LAB {lab!r} is not a namespace name")
    root = os.path.join(src, "config/inplace/overlays")
    overlay = os.path.join(root, lab)
    if not os.path.lexists(overlay):
        overlay = os.path.join(root, "ha1")
    if not os.path.isfile(os.path.join(overlay, "kustomization.yaml")):
        raise Stop(f"the locked overlay {os.path.basename(overlay)} has no kustomization.yaml")
    return overlay


# The ExtensionConfig routes workload namespaces by their names (BYOH v1.3.0 and later): independent of the Guard label,
# so protection: none is routed like a protected workload, and no unnamed namespace is. The bundle routes its own LAB:
# the standalone bootstrap okx-inplace-system (no workload), the OKLab rollout its lab. Workload setup then adds its
# namespace to the live route and keeps every namespace already routed (route_patch; inplace-up.sh for the rollout).
# An older source routes the namespaces with the Guard label (protected workloads only).
NAME_ROUTE_SOURCE = '      - key: kubernetes.io/metadata.name\n        operator: In\n        values: ["{}"]\n'
NAME_ROUTE = "    matchExpressions:\n    - key: kubernetes.io/metadata.name\n      operator: In\n      values:\n      - {}\n"
GUARD_LABEL_ROUTE = '    matchLabels:\n      safety.openkubes.org/in-place-only: "true"\n'


def retarget_route(text, lab):
    """the locked base ExtensionConfig, routed to LAB by name; an older source (Guard label route) stays unchanged"""
    count = text.count(NAME_ROUTE_SOURCE.format("ha1"))
    if count == 0 and "kubernetes.io/metadata.name" not in text and text.count(GUARD_LABEL_ROUTE) == 1:
        return text
    if count != 1:
        raise Stop("the locked ExtensionConfig has an unexpected namespace route")
    return text.replace(NAME_ROUTE_SOURCE.format("ha1"), NAME_ROUTE_SOURCE.format(lab))


def extension_route(manifest, lab):
    """independent of the renderer: the ExtensionConfig routes exactly LAB by name, or (older source) the Guard label"""
    found = re.findall(r"(?m)^  namespaceSelector:\n((?:    .*\n)+)", manifest)
    if found == [NAME_ROUTE.format(lab)]:
        return "name"
    if found == [GUARD_LABEL_ROUTE]:
        return "guard-label"
    raise Stop(f"the ExtensionConfig must route exactly the namespace {lab} by its name (or, older source, the Guard label)")


EXTENSION_SERVICE = {"name": "inplace-extension-webhook-service", "namespace": SYSTEM_NS, "port": 443}


def route_names(selector):
    """the namespaces a live route names, or None for the Guard-label route of an older source; anything else refused"""
    if selector == {"matchLabels": {"safety.openkubes.org/in-place-only": "true"}}:
        return None
    terms = selector.get("matchExpressions") if isinstance(selector, dict) else None
    if (isinstance(terms, list) and set(selector) == {"matchExpressions"} and len(terms) == 1
            and isinstance(terms[0], dict) and set(terms[0]) == {"key", "operator", "values"}
            and terms[0]["key"] == "kubernetes.io/metadata.name" and terms[0]["operator"] == "In"
            and isinstance(terms[0]["values"], list) and terms[0]["values"]
            and all(isinstance(name, str) and NAME.fullmatch(name) for name in terms[0]["values"])):
        return terms[0]["values"]
    raise Stop("the ExtensionConfig must route namespaces by name (or, older source, by the Guard label); refused")


def route_patch(extension, lab):
    """the JSON patch (compare-and-swap) that adds LAB to the live route of the in-place extension and keeps every
    namespace it routes; None when LAB is routed already or an older source routes by the Guard label"""
    if not NAME.fullmatch(lab) or lab == SYSTEM_NS:
        raise Stop("the in-place extension is routed to workload namespaces only")
    spec = (extension or {}).get("spec") or {}
    if (extension or {}).get("metadata", {}).get("name") != "okx-inplace-extension" or \
            spec.get("clientConfig", {}).get("service") != EXTENSION_SERVICE:
        raise Stop("the ExtensionConfig okx-inplace-extension of the management does not serve the in-place extension")
    names = route_names(spec.get("namespaceSelector"))
    if names is None or lab in names:
        return None
    route = {"matchExpressions": [{"key": "kubernetes.io/metadata.name", "operator": "In", "values": sorted({*names, lab})}]}
    return [{"op": "test", "path": "/metadata/resourceVersion", "value": extension["metadata"]["resourceVersion"]},
            {"op": "test", "path": "/spec/namespaceSelector", "value": spec["namespaceSelector"]},
            {"op": "replace", "path": "/spec/namespaceSelector", "value": route}]


def render(src, lab, registry, locks, kustomize, package_target=None):
    overlay = overlay_path(src, lab)
    if lab != "ha1":
        # The disposable git archive, never the live checkout.
        path = os.path.join(src, "config/inplace/base/extensionconfig.yaml")
        route = retarget_route(read(path, "r"), lab)
        with open(path, "w") as fh:
            fh.write(route)
    if os.path.basename(overlay) != lab:
        # Retarget only the eight namespaced Roles/RoleBindings and the one allowed Secret name.
        # This is the disposable git archive, never the live checkout.
        path = os.path.join(overlay, "rbac.yaml")
        rbac = read(path, "r")
        rbac, namespaces = re.subn(r"(?m)^  namespace: ha1$", f"  namespace: {lab}", rbac)
        rbac, secrets = re.subn(r'(?m)^    resourceNames: \["ha1-inplace-drainer"\]$',
                                f'    resourceNames: ["{lab}-inplace-drainer"]', rbac)
        if (namespaces, secrets) != (8, 1):
            raise Stop("the locked ha1 template has an unexpected RBAC scope")
        with open(path, "w") as fh:
            fh.write(rbac)
    kfile = os.path.join(overlay, "kustomization.yaml")
    text = read(kfile, "r")
    for lock in locks:
        repo = COMPONENTS[lock["component"]]["repo"]
        old = f"  - name: {repo}\n    newTag: UNPINNED\n"
        if text.count(old) != 1:
            raise Stop(f"overlay kustomization does not hold the UNPINNED image entry of {repo} exactly once")
        text = text.replace(old, f"  - name: {repo}\n    digest: {lock['image']['amd64']}\n")
    with open(kfile, "w") as fh:
        fh.write(text)
    with open(os.path.join(overlay, "registry.json"), "wb") as fh:
        fh.write(registry)
    if package_target:
        base = os.path.join(src, "config/inplace/base")
        if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", package_target):
            raise Stop("K8S_VERSION must be vX.Y.Z")
        name = f"packages-{package_target}.json"
        if not os.path.isfile(os.path.join(base, name)):
            raise Stop(f"{name} is absent from the locked source")
        kfile = os.path.join(base, "kustomization.yaml")
        text, count = re.subn(r"(?m)^(\s*- packages\.json=)packages-v[0-9]+\.[0-9]+\.[0-9]+\.json$",
                              lambda m: m[1] + name, read(kfile, "r"))
        if count != 1:
            raise Stop("the locked source must contain exactly one packages.json generator")
        with open(kfile, "w") as fh:
            fh.write(text)
    r = subprocess.run([kustomize, "build", overlay], capture_output=True, text=True)
    if r.returncode != 0:
        raise Stop(f"kustomize build failed: {r.stderr.strip()[-200:]}")
    return r.stdout


def documents(text):
    """the objects of a kustomize rendering: [(kind, name, namespace, text)]; only the object's own metadata is read"""
    out = []
    for doc in re.split(r"(?m)^---\s*$", text):
        if not doc.strip():
            continue
        kind = re.findall(r"(?m)^kind: (\S+)\s*$", doc)
        meta = re.search(r"(?ms)^metadata:\n(.*?)(?=^\S|\Z)", doc)
        name = re.findall(r"(?m)^  name: (\S+)\s*$", meta.group(1)) if meta else []
        namespace = re.findall(r"(?m)^  namespace: (\S+)\s*$", meta.group(1)) if meta else []
        if len(kind) != 1 or len(name) != 1 or len(namespace) > 1:
            raise Stop("manifest holds an object without exactly one kind and name")
        out.append((kind[0], name[0], namespace[0] if namespace else "", doc.strip("\n") + "\n"))
    return out


def compare_guard_delta(baseline, candidate, guard, extension):
    """Emit only standalone Guard changes and require exact retained objects."""
    mutable = {("Deployment", "no-replacement-guard", SYSTEM_NS),
               ("ClusterRole", "okx-no-replacement-guard", ""),
               ("ValidatingWebhookConfiguration", "okx-no-replacement-guard", "")}

    def index(text):
        rows = documents(text)
        result = {(kind, name, ns): body for kind, name, ns, body in rows}
        if len(result) != len(rows):
            raise Stop("duplicate object in mixed-pin rendering")
        return result

    old, new = index(baseline), index(candidate)
    if old.keys() != new.keys():
        raise Stop("mixed-pin Guard replacement changes the manifest object inventory")
    changed = {key for key, body in new.items() if old[key] != body}
    if not changed <= mutable:
        raise Stop("mixed-pin Guard replacement changes retained components or shared configuration")
    images = sorted(re.findall(r"(?m)^\s*(?:- )?image:\s*(\S+)\s*$", candidate))
    if images != sorted((pinned(guard), pinned(extension))):
        raise Stop("mixed-pin rendering differs from the exact image pins")
    webhook = new.get(("ValidatingWebhookConfiguration", "okx-no-replacement-guard", ""), "")
    if re.findall(r"(?m)^\s*failurePolicy: (\S+)\s*$", webhook) != ["Fail"] * WEBHOOKS:
        raise Stop("mixed-pin Guard webhooks must all fail closed")
    return "---\n".join(new[key] for key in sorted(changed))


SCALE_ACTORS = ("BYOH_SCALE_CAPI_USER", "BYOH_SCALE_PROVIDER_USER",
                "BYOH_SCALE_BOOTSTRAP_USER", "BYOH_SCALE_CLAIM_USER")
SERVICE_ACCOUNT = re.compile(r"system:serviceaccount:[a-z0-9][a-z0-9-]*:[a-z0-9][a-z0-9-]*")


def scale_guard_manifest(manifest, actors_path):
    """Add the approved protected-scale actors to the standalone Deployment only."""
    import yaml
    from provision_inputs import UniqueKeyLoader

    actors = yaml.load(read(actors_path), Loader=UniqueKeyLoader)
    return render_scale_actors(manifest, actors)


def render_scale_actors(manifest, actors):
    import yaml

    if (not isinstance(actors, dict) or set(actors) != set(SCALE_ACTORS)
            or any(not isinstance(actor, str) or not SERVICE_ACCOUNT.fullmatch(actor) for actor in actors.values())
            or len(set(actors.values())) != len(SCALE_ACTORS)):
        raise Stop("protected scale requires four distinct exact ServiceAccount identities")
    deployment_key = ("Deployment", "no-replacement-guard", SYSTEM_NS)
    rows = documents(manifest)
    if sum((kind, name, ns) == deployment_key for kind, name, ns, _ in rows) != 1:
        raise Stop("standalone Guard Deployment is missing or ambiguous")
    routes = [yaml.safe_load(body) for kind, name, _, body in rows
              if kind == "ValidatingWebhookConfiguration" and name == "okx-no-replacement-guard"]
    if len(routes) != 1:
        raise Stop("protected scale requires the standalone Guard webhooks")
    hooks = {item["name"]: item for item in routes[0]["webhooks"]}
    machine = hooks.get("vmachine.no-replacement.openkubes.org", {})
    prerequisites = hooks.get("vbyomachine.no-replacement.openkubes.org", {}).get("rules", [])
    if (machine.get("sideEffects") != "NoneOnDryRun" or
            not any(rule.get("resources") == ["kubeadmconfigs/status"] and rule.get("operations") == ["UPDATE"]
                    for rule in prerequisites)):
        raise Stop("locked Guard source lacks the protected-scale admission routes")
    result = []
    for kind, name, ns, body in rows:
        if (kind, name, ns) == deployment_key:
            doc = yaml.safe_load(body)
            spec = doc["spec"]["template"]["spec"]
            [container] = spec["containers"]
            expected = f'system:serviceaccount:{ns}:{spec["serviceAccountName"]}'
            env = container.setdefault("env", [])
            if actors["BYOH_SCALE_CLAIM_USER"] != expected or any(e["name"] in SCALE_ACTORS for e in env):
                raise Stop("the scale actor contract conflicts with the rendered Guard ServiceAccount or environment")
            env.extend({"name": name, "value": actors[name]} for name in SCALE_ACTORS)
            body = yaml.safe_dump(doc, sort_keys=False)
        result.append(body)
    return "---\n".join(result)


def preserve_scale_actors(manifest, live_path, guard):
    deployment = json.loads(read(live_path))
    [container] = deployment["spec"]["template"]["spec"]["containers"]
    entries = [item for item in container.get("env", []) if item["name"] in SCALE_ACTORS]
    if not entries:
        return manifest
    if (container["image"] != pinned(guard) or len(entries) != len(SCALE_ACTORS)
            or any(set(item) != {"name", "value"} for item in entries)):
        raise Stop("live protected-scale actors differ from the pinned Guard contract")
    return render_scale_actors(manifest, {item["name"]: item["value"] for item in entries})


def render_guard_delta(old_guard_path, new_guard_path, extension_path, lab, registry_path, actors_path=None):
    """Render a Guard-only update without reproducing or rebuilding the retained extension."""
    old_guard, extension = parse_locks(old_guard_path, extension_path)
    new_guard, _ = parse_locks(new_guard_path, extension_path)
    registry = read(registry_path)
    if not NAME.fullmatch(lab) or len(lab) > 31:
        raise Stop("invalid Guard rollout namespace")
    entries = registry_entries(registry)
    if lab not in entries:
        raise Stop("the original target must remain registered in the Guard delta")
    repo = source_checkout()
    kustomize = os.environ.get("OK_LAB_KUSTOMIZE", os.path.join(repo, "bin/kustomize-v5.7.0"))
    with tempfile.TemporaryDirectory(prefix="guard-pin-") as work:
        renders = []
        for label, guard in (("current", old_guard), ("candidate", new_guard)):
            src = os.path.join(work, label)
            export_source(repo, guard["meta"], src)
            manifest = render(src, lab, registry, (guard, extension), kustomize)
            if label == "candidate" and actors_path is not None:
                manifest = scale_guard_manifest(manifest, actors_path)
            split(manifest)
            renders.append(manifest)
    return compare_guard_delta(*renders, new_guard, extension)


def split(text):
    """every object into its step; an unknown, missing or repeated object stops"""
    steps = {step: [] for step, _ in STEPS}
    for kind, name, namespace, doc in documents(text):
        hits = [step for step, objs in STEPS for k, n in objs
                if k == kind and (name == n or (n.endswith("-*") and name.startswith(n[:-1]) and NAME.match(name)))]
        if len(hits) != 1:
            raise Stop(f"manifest object {kind} {namespace}/{name} belongs to {len(hits)} rollout steps (unknown object: review the rollout plan)")
        steps[hits[0]].append((kind, name, namespace, doc))
    for step, objs in STEPS:
        found = {(k, n if not any(w.endswith("-*") and n.startswith(w[:-1]) for _, w in objs) else
                  next(w for _, w in objs if w.endswith("-*") and n.startswith(w[:-1]))) for k, n, _, _ in steps[step]}
        if found != set(objs):
            raise Stop(f"rollout step {step}: missing {sorted(set(objs) - found)}")
    return {f"manifest/{step}.yaml": "---\n".join(doc for _, _, _, doc in objs).encode() for step, objs in steps.items()}


def check_manifests(files, locks, lab, registry=None, *, bootstrap=False, original_bootstrap=False):
    """independent of the renderer: the two pinned images only, Fail webhooks, the known namespaces, the registry"""
    text = "---\n".join(files[f].decode() for f in sorted(files))
    images = sorted(re.findall(r"(?m)^\s*(?:- )?image:\s*(\S+)\s*$", text))
    if images != sorted(pinned(lock) for lock in locks):
        raise Stop(f"manifest images {images}, expected exactly {sorted(pinned(lock) for lock in locks)}")
    if "UNPINNED" in text or "${" in text:
        raise Stop("manifest has unresolved image tags or substitutions")
    hooks = files["manifest/50-webhooks.yaml"].decode()
    policies = re.findall(r"(?m)^\s*failurePolicy: (\S+)\s*$", hooks)
    if policies != ["Fail"] * WEBHOOKS:
        raise Stop(f"guard webhooks have the failure policies {policies}, expected {WEBHOOKS} times Fail")
    policy = files["manifest/30-policies.yaml"].decode()
    if (re.findall(r"(?m)^  failurePolicy: (\S+)\s*$", policy) != ["Fail"] * 3 or
            re.findall(r"(?ms)^  validationActions:\n((?:  - \S+\n)+)", policy) != ["  - Deny\n"] * 3 or
            policy.count("parameterNotFoundAction: Deny") != 3):
        raise Stop("the admission policies do not all fail closed (failurePolicy Fail, validationActions Deny, parameterNotFoundAction Deny)")
    spaces = {ns for _, _, ns, _ in documents(text) if ns}
    if not spaces <= {SYSTEM_NS, lab} or SYSTEM_NS not in spaces:
        raise Stop(f"manifest objects in the namespaces {sorted(spaces)}, expected only {SYSTEM_NS} and {lab}")
    if "manifest/70-extensionconfig.yaml" in files:
        extension_route(files["manifest/70-extensionconfig.yaml"].decode(), lab)
    guard = files["manifest/40-guard.yaml"].decode()
    if bootstrap and lab == SYSTEM_NS and not original_bootstrap:
        bootstrap_registry(guard, verify=True)
    found = re.findall(r"(?m)^  registry\.json: (.*)$", guard)
    if len(found) != 1:
        raise Stop("guard step does not hold exactly one registry.json")
    value = found[0].strip()
    if value in ("|", "|-", "|+"):
        block = re.search(r"(?m)^  registry\.json: \|[-+]?\n((?:    .*\n?)+)", guard)
        value = "\n".join(line[4:] for line in block.group(1).splitlines()) if block else ""
    elif value[:1] in ("'", '"'):
        value = json.loads(value) if value[0] == '"' else value[1:-1].replace("''", "'")
    uid = check_registry(value, lab, bootstrap=bootstrap)
    if registry is not None and json.loads(value) != json.loads(registry):
        raise Stop("the registry in the manifest is not the reviewed registry")
    return uid


def bootstrap_registry(manifest, *, verify=False):
    rows = documents(manifest)
    [record] = [row for row in rows if row[0] == "ConfigMap" and row[2] == SYSTEM_NS
                and re.fullmatch(r"okx-no-replacement-registry-[a-z0-9]+", row[1])]
    body = record[3]
    fields = re.findall(r"(?m)^immutable:[ \t]*(.*)$", body)
    if fields == ["true"]:
        return manifest
    if fields or verify:
        raise Stop("standalone bootstrap requires exactly one immutable Guard registry")
    return "---\n".join(("immutable: true\n" + row[3]) if row == record else row[3] for row in rows)


def sums(files):
    return "".join(f"{sha(files[f])[7:]}  {f}\n" for f in sorted(files)).encode()


def reproduce_sources(locks, repo, work, results):
    meta = locks[0]["meta"]
    src = os.path.join(work, "src")
    export_source(repo, meta, src)
    results.append(f"SOURCE {meta['source_commit']} tree={meta['source_tree']} (git archive; on origin/main)")
    extension_src = src
    if mixed_sources(locks):
        extension_src = os.path.join(work, "extension-src")
        ext_meta = locks[1]["meta"]
        export_source(repo, ext_meta, extension_src)
        results.append(f"EXTENSION SOURCE {ext_meta['source_commit']} tree={ext_meta['source_tree']} (git archive; on origin/main)")
    reproduce(locks[0], src, work, results)
    reproduce(locks[1], extension_src, work, results)
    return src, extension_src


def frozen_pins(guard, extension, locks):
    return {
        "format": "oklab-inplace-inputs/v1",
        "locks": {"guard": sha(read(guard)), "extension": sha(read(extension))},
        "sources": {name: {key: lock["meta"][key] for key in ("source_commit", "source_tree")}
                    for name, lock in zip(COMPONENTS, locks)},
        "images": {name: pinned(lock) for name, lock in zip(COMPONENTS, locks)},
        "buildProvenance": "REPRODUCED",
    }


def frozen_files(root):
    files = {}
    if not stat.S_ISDIR(root.lstat().st_mode):
        raise Stop("frozen in-place inputs must be a real directory")
    for parent, directories, filenames in os.walk(root):
        for name in sorted(directories + filenames):
            path = Path(parent) / name
            mode = path.lstat().st_mode
            if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
                raise Stop(f"unsafe entry in frozen in-place inputs: {path.relative_to(root)}")
            if stat.S_ISREG(mode) and path != root / "frozen-inplace.json":
                files[path.relative_to(root).as_posix()] = sha(path.read_bytes())
    return files


def verify_frozen(guard, extension, directory):
    locks = parse_locks(guard, extension)
    root = Path(directory)
    files = frozen_files(root)
    required = {"guard/config/inplace/overlays/ha1/kustomization.yaml", "reproduction.txt"}
    if mixed_sources(locks):
        required.add("extension/config/inplace/overlays/ha1/kustomization.yaml")
    if not required <= files.keys():
        raise Stop("frozen in-place inputs are incomplete")
    manifest = json.loads((root / "frozen-inplace.json").read_bytes())
    if manifest != {**frozen_pins(guard, extension, locks), "files": files}:
        raise Stop("frozen in-place input pins or contents differ from the package record")
    return locks


def upgrade_inputs(guard, extension):
    """Resolve operator tooling in the authenticated runtime, without a source checkout."""
    from release_runtime import verified_runtime
    import upgrade_runtime_tools
    from workspace_tools import Stop as RuntimeStop, verify_tools

    try:
        runtime = verified_runtime()
        if runtime is None:
            raise Stop("upgrade runtime inputs require an authenticated OKLab release")
        package = runtime.bundle(Path(guard).stem)
        kubectl = verify_tools(Path(os.environ["OKLAB_WORKSPACE"]))["kubectl"]
        upgrade_dir = runtime.directory / upgrade_runtime_tools.DIRECTORY
        jq = upgrade_runtime_tools.verify_tools(upgrade_dir)
    except RuntimeStop as error:
        raise Stop(str(error)) from error
    locks = verify_frozen(guard, extension, package)
    source = package / ("extension" if mixed_sources(locks) else "guard")
    required = ("lib.sh", "kubeconfig_identity.py", "host-step.sh", "host_step.py", "preflight.sh",
                "render_grant.py", "uids.py", "cilium_compat.py", "cilium-compat.json", "etcd-snapshot.sh",
                "drainer-credential.sh", "negative-tests.sh", "progress.sh", "monitor.sh", "netcheck.sh",
                "netcheck/workload.yaml", "netcheck/policy.yaml")
    if not all((source / "hack/inplace" / name).is_file() for name in required):
        raise Stop("the signed runtime does not include locked upgrade tooling")
    frozen_sha = sha((package / "frozen-inplace.json").read_bytes())
    inputs = json.dumps({"frozen": frozen_sha, "upgradeTools": jq}, sort_keys=True, separators=(",", ":")).encode()
    return {"revision": runtime.commit, "directory": str(source), "toolingDigest": sha(inputs)[7:],
            "kubectl": str(kubectl), "upgradeTools": str(upgrade_dir)}


def freeze(guard, extension, out):
    """Run the same producer checks, with no lab name or live registry inputs."""
    locks = parse_locks(guard, extension)
    output = Path(out).absolute()
    if os.path.lexists(output):
        raise Stop(f"{output} exists: freeze into a new directory")
    repo = source_checkout()
    with tempfile.TemporaryDirectory(prefix=".inplace-freeze.", dir=output.parent) as stage:
        package = Path(stage) / "package"
        work = Path(stage) / "work"
        work.mkdir()
        results = []
        src, extension_src = reproduce_sources(locks, repo, work, results)
        inputs = [("guard", src)]
        if extension_src != src:
            inputs.append(("extension", extension_src))
        for name, source in inputs:
            shutil.copytree(Path(source) / "config/inplace", package / name / "config/inplace", symlinks=True)
        tooling = package / ("extension" if extension_src != src else "guard") / "hack/inplace"
        shutil.copytree(Path(extension_src) / "hack/inplace", tooling, symlinks=True,
                        ignore=shutil.ignore_patterns("test", "__pycache__"))
        if extension_src != src:
            guard_tooling = package / "guard/hack/inplace"
            (guard_tooling / "netcheck").mkdir(parents=True)
            for name in ("netcheck.sh", "netcheck/workload.yaml"):
                source = Path(src) / "hack/inplace" / name
                if not stat.S_ISREG(source.lstat().st_mode):
                    raise Stop(f"locked networking input is not a regular file: {name}")
                shutil.copyfile(source, guard_tooling / name)
        (package / "reproduction.txt").write_text("\n".join(results) + "\n")
        record = {**frozen_pins(guard, extension, locks), "files": frozen_files(package)}
        (package / "frozen-inplace.json").write_text(json.dumps(record, sort_keys=True, indent=2) + "\n")
        verify_frozen(guard, extension, package)
        os.rename(package, output)


def render_checked_sources(src, extension_src, lab, registry, locks, kustomize, package_target, bootstrap):
    manifest = render(src, lab, registry, locks, kustomize, package_target)
    if mixed_sources(locks):
        retained = render(extension_src, lab, registry, locks, kustomize, package_target)
        compare_guard_delta(retained, manifest, *locks)
    if bootstrap and lab == SYSTEM_NS:
        manifest = bootstrap_registry(manifest)
    files = split(manifest)
    check_manifests(files, locks, lab, registry, bootstrap=bootstrap)
    return files


@contextmanager
def copied_frozen_sources(directory, locks):
    with tempfile.TemporaryDirectory(prefix="inplace-render-") as work:
        package = Path(directory)
        src = Path(work) / "guard"
        extension_src = Path(work) / "extension" if mixed_sources(locks) else src
        for target in {src, extension_src}:
            shutil.copytree(package / target.name, target, copy_function=shutil.copyfile)
            for parent, _, _ in os.walk(target):
                os.chmod(parent, 0o700)
        yield src, extension_src


def render_frozen(guard, extension, directory, lab, registry, kustomize, package_target=None, *, bootstrap=False):
    """Render from an installer-authenticated package without running a build or modifying its inputs."""
    locks = verify_frozen(guard, extension, directory)
    check_registry(registry, lab, bootstrap=bootstrap)
    with copied_frozen_sources(directory, locks) as (src, extension_src):
        return render_checked_sources(src, extension_src, lab, registry, locks, kustomize, package_target, bootstrap)


def upgrade_namespace_permissions(guard, extension, directory, lab, kustomize):
    """Select only the existing workload Roles and RoleBindings from the locked overlay."""
    import yaml

    if lab == SYSTEM_NS:
        raise Stop("upgrade permissions require a workload namespace")
    files = render_frozen(guard, extension, directory, lab, b'{"registrations":[]}', kustomize, bootstrap=True)
    names = {"okx-upgrade-approver", "okx-upgrade-initiator",
             "okx-inplace-extension", "okx-inplace-extension-kubeconfig"}
    expected = {(kind, name) for kind in ("Role", "RoleBinding") for name in names}
    roles = [(kind, name, body) for step in ("40-guard", "60-extension")
             for kind, name, namespace, body in documents(files[f"manifest/{step}.yaml"].decode())
             if namespace == lab]
    if len(roles) != len(expected) or {(kind, name) for kind, name, _ in roles} != expected:
        raise Stop("locked upgrade overlay differs from its workload permission scope")
    return [yaml.safe_load(body) for _, _, body in roles]


def registry_from_release(guard, extension, lab, registry, live=None):
    from release_runtime import verified_runtime
    from workspace_tools import verify_tools

    runtime = verified_runtime()
    if runtime is None:
        raise Stop("registry rendering requires an authenticated release")
    package = runtime.bundle(Path(guard).stem)
    locks = verify_frozen(guard, extension, package)
    kustomize = verify_tools(Path(os.environ["OKLAB_WORKSPACE"]))["kustomize"]
    body = read(registry)
    registry_entries(body)
    with copied_frozen_sources(package, locks) as (src, extension_src):
        manifest = render(src, lab, body, locks, kustomize)
        if mixed_sources(locks):
            compare_guard_delta(render(extension_src, lab, body, locks, kustomize), manifest, *locks)
        split(manifest)
        return preserve_scale_actors(manifest, live, locks[0]) if live else manifest


def build(guard_path, extension_path, lab, registry_path, out, package_target=None, *, bootstrap=False):
    locks = parse_locks(guard_path, extension_path)
    if not NAME.match(lab):
        raise Stop(f"LAB {lab!r} is not a namespace name")
    if os.path.lexists(out):
        raise Stop(f"{out} exists: build into a new directory")
    registry = read(registry_path)
    uid = check_registry(registry, lab, bootstrap=bootstrap)
    from release_runtime import verified_runtime
    runtime = verified_runtime()
    if runtime is None:
        repo = source_checkout()
        kustomize = os.environ.get("OK_LAB_KUSTOMIZE", os.path.join(repo, "bin/kustomize-v5.7.0"))
    else:
        from workspace_tools import verify_tools
        kustomize = verify_tools(Path(os.environ["OKLAB_WORKSPACE"]))["kustomize"]
    parent = os.path.dirname(os.path.abspath(out))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix=".inplace-bundle.", dir=parent)   # under $HOME: Docker (Colima) can mount it
    work = tempfile.mkdtemp(prefix=".inplace-work.", dir=parent)
    try:
        meta, results = locks[0]["meta"], []
        if runtime is None:
            src, extension_src = reproduce_sources(locks, repo, work, results)
            files = render_checked_sources(src, extension_src, lab, registry, locks, kustomize, package_target, bootstrap)
        else:
            package = runtime.bundle(Path(guard_path).stem)
            src = package / "guard"
            files = render_frozen(guard_path, extension_path, package, lab, registry, kustomize,
                                  package_target, bootstrap=bootstrap)
            results.extend((f"INSTALLER_RELEASE={runtime.digest}", f"INSTALLER_TREE={runtime.tree}"))
        overlay = os.path.relpath(overlay_path(src, lab), src)
        results.append(f"MANIFEST {overlay} (commit's kustomize config scoped to {lab}; images by digest; {WEBHOOKS} webhooks Fail; "
                       f"registry of Cluster {lab} uid={uid})")
        kv = subprocess.run([kustomize, "version"], capture_output=True, text=True).stdout.strip()
        os.makedirs(os.path.join(tmp, "manifest"), mode=0o700)
        prov = [f"GUARD_LOCK_SHA256={hashlib.sha256(read(guard_path)).hexdigest()}",
                f"EXTENSION_LOCK_SHA256={hashlib.sha256(read(extension_path)).hexdigest()}",
                f"SOURCE_COMMIT={meta['source_commit']}", f"EXTENSION_SOURCE_COMMIT={locks[1]['meta']['source_commit']}",
                f"LAB={lab}", f"CLUSTER_UID={uid}",
                f"REGISTRY_SHA256={hashlib.sha256(registry).hexdigest()}",
                f"GUARD_IMAGE={pinned(locks[0])}", f"EXTENSION_IMAGE={pinned(locks[1])}",
                "INPLACE_BUILD_PROVENANCE=REPRODUCED",
                "IMAGE_SIGNATURE=NONE (CI-published, unsigned; trust from the independent rebuilds)",
                f"TEST_ENDPOINT={os.environ.get('OK_LAB_BUNDLE_TEST_ENDPOINT', 'none')}", f"KUSTOMIZE={kv}",
                f"BUILT_UTC={time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}"] + results
        written = dict(files)
        written["PROVENANCE.txt"] = ("\n".join(prov) + "\n").encode()
        written["SHA256SUMS"] = sums(files)
        for name, data in written.items():
            with open(os.open(os.path.join(tmp, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as fh:
                fh.write(data)
        os.rename(tmp, out)
        os.chmod(out, 0o700)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    finally:
        rmtree(work)
    verify(guard_path, extension_path, out, bootstrap=bootstrap)
    print(f"bundle {out}: guard and extension REPRODUCED at {meta['source_commit'][:12]}, registry of Cluster {lab} ({uid})")


def verify(guard_path, extension_path, d, approval=None, *, bootstrap=False, original_bootstrap=False):
    locks = parse_locks(guard_path, extension_path)
    if not os.path.isdir(d) or os.path.islink(d):
        raise Stop(f"bundle {d} is missing (build it: lib/inplace_bundle.py build)")
    found = set()
    for root, dirs, names in os.walk(d):
        for n in dirs + names:
            if os.path.islink(os.path.join(root, n)):
                raise Stop(f"bundle: symlink {os.path.join(root, n)}")
        found.update(os.path.relpath(os.path.join(root, n), d) for n in names)
    if found != FILES | EXTRA:
        raise Stop(f"bundle {d}: missing {sorted(FILES | EXTRA - found)}, unexpected {sorted(found - FILES - EXTRA)}")
    files = {f: read(os.path.join(d, f)) for f in FILES}
    manifest_sums = read(os.path.join(d, "SHA256SUMS"))
    if manifest_sums != sums(files):
        raise Stop("bundle: the manifests do not have the sha256 of SHA256SUMS")
    provenance = read(os.path.join(d, "PROVENANCE.txt"))
    prov = dict(x.split("=", 1) for x in provenance.decode().splitlines() if re.match(r"^[A-Z_0-9]+=", x))
    for key, path in (("GUARD_LOCK_SHA256", guard_path), ("EXTENSION_LOCK_SHA256", extension_path)):
        if prov.get(key) != hashlib.sha256(read(path)).hexdigest():
            raise Stop(f"bundle was built from a different lock ({key})")
    if mixed_sources(locks) and (prov.get("SOURCE_COMMIT") != locks[0]["meta"]["source_commit"]
                                 or prov.get("EXTENSION_SOURCE_COMMIT") != locks[1]["meta"]["source_commit"]):
        raise Stop("mixed in-place bundle provenance differs from the locked source commits")
    if prov.get("INPLACE_BUILD_PROVENANCE") != "REPRODUCED":
        raise Stop(f"bundle build provenance {prov.get('INPLACE_BUILD_PROVENANCE')}: only REPRODUCED is installable")
    lab = prov.get("LAB", "")
    if not NAME.match(lab):
        raise Stop("bundle names no lab")
    for step, doc in files.items():   # each file holds exactly the objects of its step
        if split("---\n".join(files[f].decode() for f in sorted(files)))[step] != doc:
            raise Stop(f"bundle: {step} does not hold exactly the objects of its rollout step")
    uid = check_manifests(files, locks, lab, bootstrap=bootstrap, original_bootstrap=original_bootstrap)
    if prov.get("CLUSTER_UID") != uid:
        raise Stop("bundle: the registry is not the one of its provenance record")
    bundle_sha = hashlib.sha256(hashlib.sha256(manifest_sums).digest() + hashlib.sha256(provenance).digest()).hexdigest()
    if approval not in (None, "--digest", bundle_sha):
        raise Stop("staged Guard bundle differs from the approved digest")
    print(f"bundle {d}: guard and extension of {os.path.basename(guard_path)} and {os.path.basename(extension_path)} "
          f"(REPRODUCED), registry of Cluster {lab} ({uid})")
    if approval == "--digest":
        print(bundle_sha)


def inspect(component, commit):
    if component not in COMPONENTS or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise Stop("usage: inspect guard|extension <40-hex commit>")
    c = COMPONENTS[component]
    ref = f"{c['repo']}:git-{commit[:12]}"
    host, repo = split_ref(ref)
    index = sha(fetch(f"https://{host}/v2/{repo}/manifests/git-{commit[:12]}", INDEX_TYPES + MANIFEST_TYPES))
    amd64, man = amd64_of(host, repo, index)
    binary = extract_member(host, repo, man, c["binary"])
    print(f"image {ref} {index} {amd64} {man['config']['digest']} reproduced")
    print(f"binary {c['binary']} {sha(binary)[7:]}")


def main(argv):
    try:
        if len(argv) in (6, 7) and argv[0] == "build":
            build(*argv[1:])
        elif len(argv) in (6, 7) and argv[0] == "build-bootstrap-guard":
            build(*argv[1:], bootstrap=True)
        elif len(argv) in (4, 5) and argv[0] == "verify":
            verify(*argv[1:])
        elif len(argv) in (4, 5) and argv[0] == "verify-bootstrap-guard":
            verify(*argv[1:], bootstrap=True)
        elif len(argv) == 4 and argv[0] == "freeze":
            freeze(*argv[1:])
        elif len(argv) == 4 and argv[0] == "verify-frozen":
            verify_frozen(*argv[1:])
            print(f"frozen in-place inputs {argv[3]} match both locks and the package record")
        elif len(argv) == 3 and argv[0] == "upgrade-inputs":
            print(json.dumps(upgrade_inputs(*argv[1:])))
        elif len(argv) == 3 and argv[0] == "inspect":
            inspect(*argv[1:])
        elif len(argv) in (6, 7) and argv[0] == "render-guard-delta":
            sys.stdout.write(render_guard_delta(*argv[1:]))
        elif len(argv) in (7, 8) and argv[0] == "render-registry":
            _, guard, extension, lab, registry, src, kustomize, *live = argv
            locks = parse_locks(guard, extension)
            manifest = render(src, lab, read(registry), locks, kustomize)
            if live:
                manifest = preserve_scale_actors(manifest, live[0], locks[0])
            sys.stdout.write(manifest)
        elif len(argv) in (5, 6) and argv[0] == "render-verified-registry":
            sys.stdout.write(registry_from_release(*argv[1:]))
        elif len(argv) == 4 and argv[0] == "check-registration":
            _, path, lab, uid = argv
            selected = selected_registration(registry_entries(read(path)), lab, uid)
            print("registered" if selected else "absent")
        elif len(argv) == 4 and argv[0] == "register-registry":
            _, path, lab, uid = argv
            print(json.dumps(register_in_registry(read(path), lab, uid), separators=(",", ":")))
        elif len(argv) == 6 and argv[0] == "reset-registry":
            _, original, current, lab, uid, action = argv
            print(json.dumps(reset_registry(read(original), read(current), lab, uid, action)))
        else:
            print("\n".join(__doc__.strip().splitlines()[3:11]), file=sys.stderr)
            return 2
    except (Stop, OSError, ValueError, subprocess.CalledProcessError) as e:
        print(f"STOP: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
