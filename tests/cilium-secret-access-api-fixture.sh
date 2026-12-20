#!/usr/bin/env bash
# Run only against the disposable loopback RBAC API created by test_host_reuse_flow.sh.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
scratch=$1
port=$2
[[ "$port" =~ ^[0-9]+$ ]]
kubeconfig=$scratch/cilium-access.kubeconfig
umask 077
cat > "$kubeconfig" <<EOF
apiVersion: v1
kind: Config
current-context: local-fixture
clusters:
- name: local-fixture
  cluster:
    server: https://127.0.0.1:$port
    certificate-authority: $scratch/certs/apiserver.crt
contexts:
- name: local-fixture
  context: {cluster: local-fixture, user: synthetic}
users:
- name: synthetic
  user: {token: tok}
EOF
k=(kubectl --kubeconfig "$kubeconfig" --request-timeout=10s)
check=(python3 -IB "$root/lib/cilium_secret_access.py" "$(command -v kubectl)" "$kubeconfig")
"${k[@]}" create -f "$root/clusters/ha1/cni/cilium.yaml" >/dev/null
"${check[@]}"
"${k[@]}" create namespace cilium-access-fixture >/dev/null
"${k[@]}" -n cilium-access-fixture create role named-read --verb=get --resource=secrets --resource-name=fixture >/dev/null
"${k[@]}" -n cilium-access-fixture create rolebinding named-read --role=named-read --group system:serviceaccounts:kube-system >/dev/null
if "${check[@]}" >"$scratch/cilium-access-stop.log" 2>&1 ||
   ! grep -F 'has unexpected Secret access in cilium-access-fixture' "$scratch/cilium-access-stop.log"; then
    cat "$scratch/cilium-access-stop.log"
    exit 1
fi
"${k[@]}" -n cilium-access-fixture delete rolebinding named-read >/dev/null
"${k[@]}" create clusterrole broad-read --verb=get,list,watch --resource=secrets >/dev/null
"${k[@]}" create clusterrolebinding broad-read --clusterrole=broad-read --serviceaccount=kube-system:cilium-operator >/dev/null
if "${check[@]}" >"$scratch/cilium-access-stop.log" 2>&1 ||
   ! grep -F 'cilium-operator can get Secrets cluster-wide' "$scratch/cilium-access-stop.log"; then
    cat "$scratch/cilium-access-stop.log"
    exit 1
fi
"${k[@]}" delete clusterrolebinding broad-read >/dev/null
"${check[@]}"
