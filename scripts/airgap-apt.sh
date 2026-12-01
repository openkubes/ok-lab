#!/bin/sh
set -eu
VERIFY_DOWNLOADS=$1
mkdir -p /tmp/empty /tmp/lists/partial /tmp/archives/partial
cp /bundle/apt/baseline/dpkg-status.amd64 /tmp/status
cat > /tmp/resolve.conf <<'CONF'
APT::Architecture "amd64";
APT::Architectures { "amd64"; };
Dir::State::status "/tmp/status";
Dir::State::lists "/tmp/lists";
Dir::Cache::archives "/tmp/archives";
Dir::Etc::sourcelist "/tmp/sources.list";
Dir::Etc::sourceparts "/tmp/empty";
Acquire::Languages "none";
Acquire::By-Hash "false";
Debug::NoLocking "true";
CONF
for suite in noble noble-updates noble-security noble-backports; do
  echo "deb [arch=amd64 signed-by=/bundle/apt/keys/ubuntu-archive-keyring.gpg] file:/bundle/apt/ubuntu $suite main restricted universe multiverse"
done > /tmp/sources.list
echo 'deb [arch=amd64 signed-by=/bundle/apt/keys/kubernetes.gpg] file:/bundle/apt/kubernetes /' >> /tmp/sources.list
apt-get --version | head -1
apt-get -c /tmp/resolve.conf update
solve() {
  label=$1; shift
  echo "WP4-SOLUTION $label"
  apt-get -c /tmp/resolve.conf -s install "$@"
  echo "WP4-URIS $label"
  apt-get -c /tmp/resolve.conf --print-uris --download-only -y install "$@"
  if [ "${VERIFY_DOWNLOADS}" = 1 ]; then
    apt-get -c /tmp/resolve.conf --download-only -y install "$@"
    rm -f /tmp/archives/*.deb
  fi
  echo "WP4-END $label"
}
