# shellcheck shell=bash disable=SC2015,SC2034
# The backup gate and the ownership-verified workload kubeconfig, shared by scripts/host-reuse/host-reuse.sh (reset)
# and scripts/upgrade/upgrade.sh (in-place upgrade). Sourced; it uses the caller's: LAB, TMPD, WORKDIR, KUBECTL, KC,
# KCTX, DOCKER (array), SNAPSHOT, RESTORE_DIR (removed by the caller's exit trap), BACKUP_RESTORE_PARENT (a directory
# under $HOME that the container runtime can mount), and the functions k, kjson, stop, modes and backup_judge
# (scripts/host-reuse/host_reuse_judge.py).
# Negotiate metadata at the API server. kubectl output projections still download the Secret.
kubeconfig_metadata() (
	local path="/api/v1/namespaces/$LAB/secrets" socket=$TMPD/api.sock pid i
	rm -f "$socket"   # the gate may run more than once in a command: never wait on, or ask, a socket of an earlier call
	(exec "$KUBECTL" --kubeconfig "$KC" --context "$KCTX" --request-timeout=30s proxy --unix-socket "$socket" --accept-paths "^$path$" --reject-methods '^(POST|PUT|PATCH|DELETE|CONNECT|OPTIONS|TRACE)$') > "$TMPD/proxy.log" 2>&1 &
	pid=$!
	trap 'kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true' EXIT
	for ((i = 0; i < 50; i++)); do
		[ ! -S "$socket" ] || break
		kill -0 "$pid" 2>/dev/null || return 1
		sleep 0.1
	done
	curl -q --noproxy '*' --fail --silent --show-error --max-time 30 --unix-socket "$socket" \
		-H 'Accept: application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1' --get \
		--data-urlencode "fieldSelector=metadata.name=$LAB-kubeconfig,type=cluster.x-k8s.io/secret" "http://localhost$path"
)
# The kubeconfig of the workload cluster behind the SELECTED Cluster object, in $TMPD/cluster.kubeconfig: read only
# through the kubeconfig Secret controlled by the Cluster's referenced KubeadmControlPlane (which must be owned by
# the selected Cluster UID), metadata first, then exactly the judged version; its server must be the Cluster endpoint.
cluster_kubeconfig() {   # CLUSTER_UID   (needs $TMPD/objects.json with the Cluster)
	local cuid=$1 kcp rv ep
	kcp=$(backup_judge snapshot-control-plane "$TMPD/objects.json" "$LAB" "$cuid") || stop "the selected Cluster has no valid KubeadmControlPlane reference"
	kjson "$TMPD/snapshot-kcp.json" -n "$LAB" get kubeadmcontrolplanes.controlplane.cluster.x-k8s.io "$kcp"
	kubeconfig_metadata > "$TMPD/kubeconfig-metadata.json" || stop "cannot read the kubeconfig Secret metadata"
	rv=$(backup_judge snapshot-owner "$TMPD/objects.json" "$TMPD/snapshot-kcp.json" "$TMPD/kubeconfig-metadata.json" "$LAB" "$cuid") ||
		stop "the kubeconfig Secret ownership chain to the selected Cluster could not be verified"
	# Use only the version whose type and ownership we just checked. A concurrent change requires a retry.
	k -n "$LAB" get secret "$LAB-kubeconfig" -o "go-template={{if eq .metadata.resourceVersion \"$rv\"}}{{.data.value}}{{end}}" > "$TMPD/wk.b64" 2> "$TMPD/kerr" &&
		base64 -d < "$TMPD/wk.b64" > "$TMPD/cluster.kubeconfig" && [ -s "$TMPD/cluster.kubeconfig" ] ||
		stop "the kubeconfig of Cluster $cuid could not be read"
	chmod 600 "$TMPD/cluster.kubeconfig"; rm -f "$TMPD/wk.b64"
	ep=$(python3 -c 'import json, sys
c = [i for i in json.load(open(sys.argv[1]))["items"] if i["kind"] == "Cluster" and i["metadata"]["uid"] == sys.argv[2]][0]["spec"]["controlPlaneEndpoint"]
print("https://%s:%s" % (c["host"], c["port"]))' "$TMPD/objects.json" "$cuid") || stop "the selected Cluster has no control plane endpoint"
	[ "$(sed -n 's/^ *server: *//p' "$TMPD/cluster.kubeconfig" | sort -u)" = "$ep" ] || stop "the kubeconfig of the selected Cluster does not point at its endpoint $ep"
}
# The backup gate. The newest snapshot of the last 24 h must be private (600 in a 700 directory) and match its sha256
# record. It is tied to the SELECTED Cluster object: the workload cluster is reached only through the kubeconfig
# Secret controlled by its referenced KubeadmControlPlane, which must be owned by the selected Cluster UID. Its server
# must be the Cluster endpoint. The kube-system UID read there must be in the snapshot AND in the data that etcdutl restores
# from it (the cluster's own etcd image, a container without network).
snapshot_gate() {   # CLUSTER_UID [reuse-validated-kubeconfig]
	local cuid=$1 d=$WORKDIR/etcd-snapshots snap nsuid image perm uid gid
	snap=$(find "$d" -maxdepth 1 -name 'etcd-*.db' -mmin -1440 2> /dev/null | sort | tail -1)
	[ -n "$snap" ] || stop "no etcd snapshot of the last 24 h in $d (BYOH hack/inplace/etcd-snapshot.sh save)"
	perm=$(modes "$d" "$snap")
	[ "$perm" = "700 600" ] || stop "the snapshot or its directory is readable by others (modes: $perm; wanted 700 and 600)"
	[ -f "$snap.sha256" ] && [ "$(shasum -a 256 "$snap" | cut -d' ' -f1)" = "$(cut -d' ' -f1 "$snap.sha256")" ] || stop "$snap does not match its sha256 record"
	[ -z "$(find "$WORKDIR" -maxdepth 1 -name 'kubeconfig*' ! -perm 600 2> /dev/null)" ] || stop "a kubeconfig under $WORKDIR is not private (mode 600)"
	# Native reset already fetched and strictly validated this private copy.
	# Fetching again here could pick up a different Secret version.
	[ "${2:-}" = reuse-validated-kubeconfig ] || cluster_kubeconfig "$cuid"
	ck() { "$KUBECTL" --kubeconfig "$TMPD/cluster.kubeconfig" --request-timeout=30s "$@"; }
	ck get namespace kube-system -o json > "$TMPD/kube-system.json" 2> "$TMPD/kerr" || stop "cannot read the workload cluster of Cluster $cuid: $(tail -1 "$TMPD/kerr")"
	nsuid=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["metadata"]["uid"])' "$TMPD/kube-system.json") || nsuid=""
	[[ "$nsuid" =~ ^[0-9a-f-]{36}$ ]] || stop "the kube-system UID of the workload cluster could not be read"
	LC_ALL=C grep -a -q -- "$nsuid" "$snap" || stop "$snap is not a snapshot of the cluster of Cluster $cuid (it does not hold its kube-system UID $nsuid)"
	ck -n kube-system get pods -l component=etcd -o json > "$TMPD/etcd-pods.json" 2> "$TMPD/kerr" || stop "cannot read the etcd pods: $(tail -1 "$TMPD/kerr")"
	image=$(python3 -c 'import json, sys; print(sorted({c["image"] for i in json.load(open(sys.argv[1]))["items"] for c in i["spec"]["containers"]})[0])' "$TMPD/etcd-pods.json") || stop "no etcd image found"
	uid=$(id -u) && gid=$(id -g) || stop "cannot determine the operator UID/GID for the backup restore"
	RESTORE_DIR=$(mktemp -d "$BACKUP_RESTORE_PARENT/.restore.XXXXXX")   # under $HOME (the container runtime can mount it); removed on exit
	"${DOCKER[@]}" run --rm --network none --user "$uid:$gid" -v "$d:/in:ro" -v "$RESTORE_DIR:/out" --entrypoint etcdutl "$image" snapshot restore "/in/$(basename "$snap")" --data-dir /out/data > "$TMPD/restore.log" 2>&1 ||
		{ tail -3 "$TMPD/restore.log"; stop "$snap does not restore with $image: no reset without a restorable backup"; }
	[ -s "$RESTORE_DIR/data/member/snap/db" ] && LC_ALL=C grep -a -q -- "$nsuid" "$RESTORE_DIR/data/member/snap/db" ||
		stop "the data restored from $snap does not hold the kube-system UID $nsuid of the selected cluster: no reset on this backup"
	rm -rf "$RESTORE_DIR" || stop "cannot remove the temporary backup restore directory"
	RESTORE_DIR=""
	SNAPSHOT=$snap; SNAPSHOT_UID=$nsuid
	echo "PASS etcd snapshot $(basename "$snap"): private, sha256 as recorded; restored with $image, and the restored data holds the kube-system UID $nsuid of the cluster behind Cluster $cuid"
}
