# shellcheck shell=bash disable=SC2015
# Sourced only by explicit benchmark entry points, under their lifecycle lock.
raw_input() {
	local operation=$1 intent=$2 version=$3
	local auth=${OKX_RAW_AUTH:-} mode=${OKX_RAW_CACHE_MODE:-} cache=${OKX_RAW_CACHE_EVIDENCE:-}
	[ -n "$auth" ] && [ -n "$OKC_INVENTORY" ] && [ -n "$mode" ] && [ -n "$cache" ] || stop "set RUN_AUTH, INVENTORY, CACHE_MODE and CACHE_EVIDENCE"
	local args=("$operation" "$LAB" "$OK_LAB_HOME" "$OKC_INVENTORY" "$intent" "$version" "$mode" "$cache")
	raw_py input "$auth" "${args[@]}" || stop "invalid disposable benchmark authorization"
	cp "$auth" "$TMPD/raw-auth.json"
	RAW_AUTH_COPY=$(cd "$TMPD" && pwd -P)/raw-auth.json
	chmod 600 "$RAW_AUTH_COPY"
	cmp -s "$auth" "$RAW_AUTH_COPY" || stop "authorization changed during read"
	raw_py input "$RAW_AUTH_COPY" "${args[@]}" || stop "authorization changed during read"
	RAW_OPERATION=$operation
	RAW_EVENTS=$WORKDIR/.raw-$RAW_OPERATION-events.jsonl
	RAW_JOURNAL_SINCE=$(date -u "+%Y-%m-%d %H:%M:%S UTC")
	shasum -a 256 "$ROOT/scripts/benchmark/"{raw.sh,raw.py}
	raw_event setup_begin "$operation"
	raw_event attempt "$(basename "$LOGD")"
}

# SEC-1 (OK-241): source only, with the policy that Make and Day-0 pass as OKC_PYTHON_FLAGS.
raw_py() {
	local flags
	read -r -a flags <<< "${OKC_PYTHON_FLAGS-}"
	"${OKC_PYTHON:-python3}" -BI ${flags[@]+"${flags[@]}"} "$ROOT/scripts/benchmark/raw.py" "$@"
}
raw_current() { raw_py current "$RAW_AUTH_COPY" || stop "benchmark authorization expired"; }

raw_scope() {
	local uid=$1
	k config view --raw --minify -o json | jq '{clusters}' > "$TMPD/raw-context.json" ||
		stop "cannot pin the disposable management identity"
	kjson "$TMPD/raw-namespaces.json" get namespace kube-system "$LAB"
	kjson "$TMPD/raw-objects.json" -n "$LAB" get "clusters.cluster.x-k8s.io,byohosts.$INFRA"
	raw_py scope "$RAW_AUTH_COPY" "$TMPD/raw-context.json" "$TMPD/raw-namespaces.json" "$TMPD/raw-objects.json" \
		"$uid" "$WORKDIR/.raw-$RAW_OPERATION" || stop "disposable benchmark scope changed"
}

raw_event() {
	raw_py event "$1" "$2" | tee -a "$RAW_EVENTS"
}

raw_copy_inputs() {
	local intent=$1
	cp "${OKC_INVENTORY:?set INVENTORY}" "$TMPD/raw-inventory.${OKC_INVENTORY##*.}"
	OKC_INVENTORY=$TMPD/raw-inventory.${OKC_INVENTORY##*.}
	if [ -n "$intent" ]; then
		RAW_INTENT=$TMPD/raw-intent.${intent##*.}
		cp "$intent" "$RAW_INTENT"
	fi
}

raw_plan_hosts() {
	jq -en --slurpfile auth "$RAW_AUTH_COPY" --slurpfile plan "$1" \
		'($auth[0].hosts | keys) == ($plan[0].hosts | keys)' >/dev/null ||
		stop "inventory host set differs from sealed disposable host set"
}

raw_receipt() {
	raw_py receipt "$RAW_AUTH_COPY" "$WORKDIR/.raw-$2-done" "$1" "$3" "$2" ||
		stop "raw lifecycle receipt is missing or differs"
}

raw_provision_journals() {
	local h
	raw_event collection_begin bootstrap
	k -n "$LAB" get events -o json > "$LOGD/management-events.json" || raw_event telemetry_unavailable management-events
	wk -n kube-system get events -o json > "$LOGD/component-events.json" || raw_event telemetry_unavailable component-events
	while read -r h _; do
		node "$h" "journalctl --no-pager -o short-iso-precise --since '$RAW_JOURNAL_SINCE' -u byoh-hostagent.service -u kubelet.service -u containerd.service" \
			> "$LOGD/$h-bootstrap.journal" 2>&1 || raw_event telemetry_unavailable "$h"
	done < "$TMPD/hosts"
	raw_event collection_end bootstrap
}

raw_upgrade_scope() {
	[ -n "$P_CLASS" ] && [ "$N_CP" -ge 3 ] || stop "benchmark upgrades require native HA topology"
	raw_scope "$P_UID"
	local pkg=$TOOLDIR/config/inplace/base/packages-$TARGET.json
	[ -s "$pkg" ] || stop "missing pinned package lock"
	raw_py upgrade "$RAW_AUTH_COPY" "$P_UID" "$P_KCP_UID" "$P_MD_UID" "$(sha "$pkg")" "$WINDOW" "${1:-}" ||
		stop "benchmark upgrade scope changed"
}

raw_inventory() {
	raw_py inventory "$OKC_INVENTORY" "$TMPD/hosts" "$TMPD/plan.json" "$RAW_AUTH_COPY" ||
		stop "legacy upgrade adapter does not match authorized inventory"
}

raw_prepare_backup() {
	raw_upgrade_scope
	raw_event backup_qualification_begin upgrade
	RUN=$(sget runDir)
	if [ -z "$(sget snapshot)" ]; then backup; fi
	raw_event backup_qualification_end upgrade
}

raw_upgrade_journals() {
	local h ip
	raw_event collection_begin upgrade
	for h in $(tr ',' ' ' <<< "$P_SEQ"); do
		ip=$(host_ip "$h")
		if ! ssh-keygen -F "$ip" -f "$KNOWN" >/dev/null 2>&1; then
			raw_event telemetry_unavailable "$h"
			continue
		fi
		# shellcheck disable=SC2086
		ssh -n $SSH_OPTS "root@$ip" "journalctl --no-pager -o short-iso-precise --since '$RAW_JOURNAL_SINCE' -u byoh-hostagent.service -u 'okx-inplace-*.service' -u kubelet.service -u containerd.service" \
			> "$RUN/upgrade-$h.journal" 2>&1 || raw_event telemetry_unavailable "$h"
	done
	raw_event collection_end upgrade
}

raw_owned_grant() {
	usable_grant "$1" "$2" "$3" &&
		[ "$(jget "$TMPD/grants.json" usable.name)" = "$(sget "$4"Grant)" ] &&
		[[ "$(jget "$TMPD/grants.json" usable.claim)" == "$INITIATOR/$(sget runId)-$4/"* ]] ||
		stop "the usable grant does not belong to this raw run"
}

authorized_input() {
	local auth=${OKX_RAW_AUTH:?set RUN_AUTH}
	raw_py automatic-input "$auth" "$LAB" "$OK_LAB_HOME" "$TARGET" || stop "invalid automatic upgrade authorization"
	RAW_AUTH_COPY=$(cd "$TMPD" && pwd -P)/upgrade-auth.json
	cp "$auth" "$RAW_AUTH_COPY"
	chmod 600 "$RAW_AUTH_COPY"
	cmp -s "$auth" "$RAW_AUTH_COPY" || stop "authorization changed during read"
	raw_py automatic-input "$RAW_AUTH_COPY" "$LAB" "$OK_LAB_HOME" "$TARGET" || stop "invalid automatic upgrade authorization"
	shasum -a 256 "$ROOT/scripts/benchmark/"{raw.sh,raw.py}
}

authorized_scope() {
	[ -n "$P_CLASS" ] && [ "$N_CP" -ge 3 ] || stop "noninteractive upgrade requires native HA topology"
	if [ -n "$RAW" ]; then raw_upgrade_scope "${1:-}"; fi
	k config view --raw --minify -o json | jq '{clusters}' > "$TMPD/approval-context.json" ||
		stop "cannot pin management identity for automatic approval"
	kjson "$TMPD/approval-namespaces.json" get namespace kube-system "$LAB"
	workload; wjson "$TMPD/approval-nodes.json" get nodes
	local pkg=$TOOLDIR/config/inplace/base/packages-$TARGET.json
	[ -s "$pkg" ] || stop "missing pinned package lock"
	raw_py automatic-scope "$RAW_AUTH_COPY" "$TMPD/approval-context.json" "$TMPD/approval-namespaces.json" \
		"$TMPD/plan.json" "$TMPD/approval-nodes.json" "$(sha "$pkg")" "$WINDOW" "${1:-}" ||
		stop "automatic approval scope changed"
}

authorized_application() {
	raw_py application "$RAW_AUTH_COPY" || stop "application availability gate failed"
}

authorized_host_receipt() {
	[ -s "$RUN/approval-$HOST.json" ] &&
		jq -e --arg host "$HOST" --arg uid "$P_UID" --arg run "$AUTH_ID" \
			--slurpfile approval "$RUN/approval-$HOST.json" \
			'.items[] | select(.kind == "ByoHost" and .metadata.name == $host)
			 | .metadata.uid == $approval[0].byoHostUID
			 and $approval[0].clusterUID == $uid
			 and .metadata.annotations["inplace.openkubes.org/approval-run"] == $run' \
			"$TMPD/objects.json" >/dev/null || stop "live approval is not attributable to the recorded run intent"
}

pinned_use() {
	raw_py pinned "$TOOLDIR" "$TOOL_TREE" "$@" || stop "tooling no longer matches its verified commit"
}

op_input() {
	RAW_EVENTS=$UPDIR/operational-events.jsonl
	OP_SESSION=$(python3 -I -c 'import uuid; print(uuid.uuid4())')
	OP_APP=${OKX_APPLICATION_URL:-}
	OP_BODY=${OKX_APPLICATION_BODY_SHA256:-}
	if [ -n "$AUTO" ]; then
		OP_APP=$(jget "$RAW_AUTH_COPY" application.url)
		OP_BODY=$(jget "$RAW_AUTH_COPY" application.bodySHA256)
	fi
	raw_py app-config "$OP_APP" "$OP_BODY" || stop "operational verification requires a pinned application"
	OP_APP_ID=$(printf '%s\n%s\n' "$OP_APP" "$OP_BODY" | shasum -a 256 | cut -d' ' -f1)
	raw_event setup_begin operational
}

op_network_digest() {
	workload
	wjson "$TMPD/policy-state.json" get networkpolicies,ciliumnetworkpolicies,ciliumclusterwidenetworkpolicies -A
	wjson "$TMPD/cilium-state.json" -n kube-system get configmap cilium-config
	wjson "$TMPD/dns-state.json" -n kube-system get service kube-dns
	kjson "$TMPD/operational-cluster.json" -n "$LAB" get cluster "$LAB"
	raw_py network-state "$TMPD/policy-state.json" "$TMPD/cilium-state.json" "$TMPD/dns-state.json" "$TMPD/operational-cluster.json" "$P_UID"
}

op_check_fingerprint() {
	local expected actual
	expected=$(sget operationalNetwork)
	actual=$(op_network_digest) || stop "operational network state cannot be determined"
	if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
		sset operationalRequalify=yes
		stop "networking or policy drift requires separate full verification"
	fi
}

op_verify_boundary() {
	op_check_fingerprint
	[ "$(sget operationalApp)" = "$OP_APP_ID" ] || stop "operational application changed"
	raw_py probe "$OP_APP" "$OP_BODY" || stop "application availability gate failed"
	if [ "$(sget operationalRequalify)" = yes ]; then
		say "full requalification required since an interrupted or failed gate"
		tool negative-tests.sh > "$LOGD/requalification-guard.txt" 2>&1 &&
			grep -q -E '^RESULT: [1-9][0-9]* denied by the guard, 0 not$' "$LOGD/requalification-guard.txt" ||
			stop "guard requalification failed"
		network policy "policy-requalification-$(date -u +%Y%m%dT%H%M%S)"
		op_check_fingerprint
		sset operationalRequalify=
	fi
}

op_verify_host() {
	local start=$1 out="$LOGD/operational-smoke.txt"
	op_verify_boundary
	raw_event smoke_begin "$start"
	tool netcheck.sh smoke "$start" > "$out" 2>&1 &&
		raw_py smoke "$out" "$start" || { tail -18 "$out"; stop "operational smoke check failed"; }
	raw_event smoke_end "$start"
}

op_backup() {
	if [ "$(sget operationalBackupSession)" = "$OP_SESSION" ]; then
		backup_receipt
		pass "same-run restore receipt is current; live revalidation follows grant claim"
	else
		backup
		sset "operationalBackupSession=$OP_SESSION"
	fi
}
