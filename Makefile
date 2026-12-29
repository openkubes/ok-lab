# Host reuse of a BYOH lab cluster: Decommission -> Reset -> Clean & Verify -> Reprovision (docs/make-lifecycle.md).
# Every target that changes something asks for a typed phrase; read-only targets are marked. LAB selects the lab,
# HOST one host of it (cleanup, verify, hosts-install-hard-clean).
quote_path = '$(subst ','"'"',$(1))'
makefile_dir := $(shell file=$$(printf '%s' $(call quote_path,$(MAKEFILE_LIST)) | sed 's/^ *//'); \
	[ -f "$$file" ] || file=$(call quote_path,$(lastword $(MAKEFILE_LIST))); \
	[ -f "$$file" ] || exit 1; \
	while [ -L "$$file" ]; do \
		target=$$(readlink "$$file") || exit 1; \
		if [ "$$(printf '%.1s' "$$target")" = / ]; then file=$$target; else file=$$(dirname "$$file")/$$target; fi; \
	done; cd "$$(dirname "$$file")" && pwd -P)
ifeq ($(makefile_dir),)
$(error Could not resolve the reviewed Makefile)
endif
working_dir := $(shell pwd -P)

# SEC-1 (OK-241): every Python that Make starts runs source only: it reads and writes no bytecode
# (lib/workspace_tools.py SOURCE_ONLY, the same flags). Neither the environment nor the command line can change it;
# separate override and export directives, as GNU Make 3.81 (macOS) and 4.x both read them.
override OKC_PYTHON_FLAGS := -B -X pycache_prefix=/dev/null
export OKC_PYTHON_FLAGS

# Initial setup uses the same file from the reviewed checkout.
.DEFAULT_GOAL := help
.PHONY: init
init: export OKC_INIT_WORKSPACE = $(WORKSPACE)
init: export OKC_INIT_MODE = $(MANAGEMENT_MODE)
init: export OKC_INIT_MANAGEMENT = $(MANAGEMENT)
init: export OKC_INSTALLATION_PROFILE = $(INSTALLATION_PROFILE)
init: export OKC_INIT_PYTHON = $(PYTHON)
init:
	@exec "$${OKC_INIT_PYTHON:-python3}" -I $(OKC_PYTHON_FLAGS) $(call quote_path,$(makefile_dir)/lib/workspace_tools.py) init

# The original workspace still belongs to the old signed release. Run this recovery from the
# new authenticated Makefile without rebinding the workspace or running its old virtualenv.
.PHONY: reset-partial-management
reset-partial-management: export OKC_ORIGINAL_RELEASE = $(ORIGINAL_RELEASE)
reset-partial-management:
	@exec python3 -I $(OKC_PYTHON_FLAGS) $(call quote_path,$(makefile_dir)/lib/partial_management_reset.py) "$$OKC_ORIGINAL_RELEASE"

# Verify the completed bootstrap through its original signed plan, then confirm the collector join.
.PHONY: resume-management-bootstrap
resume-management-bootstrap: export OKC_ORIGINAL_RELEASE = $(ORIGINAL_RELEASE)
resume-management-bootstrap:
	@exec python3 -I $(OKC_PYTHON_FLAGS) $(call quote_path,$(makefile_dir)/lib/day0.py) resume-management-bootstrap "$$OKC_ORIGINAL_RELEASE"

# Resume only the recorded workload destroy, without changing its original release binding.
.PHONY: resume-destroy
resume-destroy: export OKC_ORIGINAL_RELEASE = $(ORIGINAL_RELEASE)
resume-destroy: export OKC_ORIGINAL_JOURNAL_SHA256 = $(ORIGINAL_JOURNAL_SHA256)
resume-destroy:
	@exec python3 -I $(OKC_PYTHON_FLAGS) $(call quote_path,$(makefile_dir)/lib/day0.py) resume-destroy "$$OKC_ORIGINAL_RELEASE" "$$OKC_ORIGINAL_JOURNAL_SHA256"

.PHONY: up-from-development
up-from-development: export OKC_ORIGINAL_RELEASE = $(ORIGINAL_RELEASE)
up-from-development:
	@exec python3 -I $(OKC_PYTHON_FLAGS) $(call quote_path,$(makefile_dir)/lib/day0.py) up-from-development "$$OKC_ORIGINAL_RELEASE"

# Start only the original upgraded workload's coordinated teardown from a compatible signed engine.
.PHONY: destroy-from-release
destroy-from-release: export OKC_ORIGINAL_RELEASE = $(ORIGINAL_RELEASE)
destroy-from-release:
	@exec python3 -I $(OKC_PYTHON_FLAGS) $(call quote_path,$(makefile_dir)/lib/day0.py) destroy-from-release "$$OKC_ORIGINAL_RELEASE"

# Resume a receipted, unapplied Production provisioning claim in a compatible signed runtime.
.PHONY: up-from-release
up-from-release: export OKC_ORIGINAL_RELEASE = $(ORIGINAL_RELEASE)
up-from-release:
	@exec python3 -I $(OKC_PYTHON_FLAGS) $(call quote_path,$(makefile_dir)/lib/day0.py) up-from-release "$$OKC_ORIGINAL_RELEASE"

# Run through the verified destination release. The source remains bound until authorized.
.PHONY: transition-release
transition-release: export OKC_ORIGINAL_RELEASE = $(ORIGINAL_RELEASE)
transition-release:
	@exec python3 -I $(OKC_PYTHON_FLAGS) $(call quote_path,$(makefile_dir)/lib/day0.py) transition-release "$$OKC_ORIGINAL_RELEASE"

# AF-2: one management and its one active workload adopt a compatible signed release together (run in management).
.PHONY: transition-installation
transition-installation: export OKC_ORIGINAL_RELEASE = $(ORIGINAL_RELEASE)
transition-installation: export OKC_TRANSITION_WORKLOAD = $(WORKLOAD)
transition-installation:
	@exec python3 -I $(OKC_PYTHON_FLAGS) $(call quote_path,$(makefile_dir)/lib/day0.py) transition-installation "$$OKC_ORIGINAL_RELEASE" "$$OKC_TRANSITION_WORKLOAD"

# Keep the original management release binding. Only this authenticated recovery target spans releases.
.PHONY: hosts-prepare-retired
hosts-prepare-retired: export OKC_ORIGINAL_RELEASE = $(ORIGINAL_RELEASE)
hosts-prepare-retired:
	@exec python3 -I $(OKC_PYTHON_FLAGS) $(call quote_path,$(makefile_dir)/lib/day0.py) hosts-prepare-retired "$$OKC_ORIGINAL_RELEASE"

# Execute the signed recovery against the existing management workspace without rebinding it.
.PHONY: reconcile-legacy-audit
reconcile-legacy-audit: export OKC_ORIGINAL_RELEASE = $(ORIGINAL_RELEASE)
reconcile-legacy-audit: export OKC_LEGACY_RELEASE = $(LEGACY_RELEASE)
reconcile-legacy-audit: export OKC_LEGACY_WORKSPACES = $(LEGACY_WORKSPACES)
reconcile-legacy-audit: export OKC_LEGACY_MANAGEMENT_UID = $(LEGACY_MANAGEMENT_UID)
reconcile-legacy-audit: export OKC_PREVIOUS_RECOVERY_RELEASE = $(PREVIOUS_RECOVERY_RELEASE)
reconcile-legacy-audit: export OKC_PREVIOUS_JOURNAL_SHA256 = $(PREVIOUS_JOURNAL_SHA256)
reconcile-legacy-audit:
	@exec python3 -I $(OKC_PYTHON_FLAGS) $(call quote_path,$(makefile_dir)/lib/legacy_audit.py) "$$OKC_ORIGINAL_RELEASE" "$$OKC_LEGACY_RELEASE" "$$OKC_LEGACY_WORKSPACES" "$$OKC_LEGACY_MANAGEMENT_UID" "$$OKC_PREVIOUS_RECOVERY_RELEASE" "$$OKC_PREVIOUS_JOURNAL_SHA256"

# Inspect the authoritative binding even when the workspace runtime needs recovery.
.PHONY: workspace-info
workspace-info:
	@exec python3 -I $(OKC_PYTHON_FLAGS) $(call quote_path,$(makefile_dir)/lib/day0.py) workspace-info

.PHONY: installation-info installation-authority installation-add installation-validate installation-retired
installation-info installation-authority installation-add installation-validate installation-retired: export OKC_INSTALLATION_PROFILE = $(INSTALLATION_PROFILE)
installation-retired: export OKC_INSTALLATION_ORIGINAL = $(ORIGINAL_RELEASE)
installation-info installation-authority installation-add installation-validate installation-retired:
	@exec python3 -I $(OKC_PYTHON_FLAGS) $(call quote_path,$(makefile_dir)/lib/day0.py) $@

retire-enrollments: export OKX_RETIRE_WITHOUT_BACKUP = $(RETIRE_WITHOUT_BACKUP)

# A private deployment can link to this file and invoke the same Day-0 entry
# point directly. Never fall through to the legacy lab from that directory.
ifneq ($(makefile_dir),$(working_dir))

.PHONY: help help-recovery
help:
	@echo 'Management workspace (Management Administrator):'
	@echo '  make bootstrap                          install and verify the management cluster, then join the audit collector'
	@echo '  make hosts-plan                         verify hosts.yaml identities and report maintenance before commissioning'
	@echo '  make hosts-prepare                      confirm selected reboots and generate inventory and authority drafts'
	@echo '  make transition-release                 verify and confirm a compatible signed management release transition'
	@echo '  make commission                         once: the reservation authority and the lifecycle slot'
	@echo '  make authorize WORKLOAD=/abs/workload   seal the administrator binding of one workload; prints its digest'
	@echo '  make status                             read-only: management identity and audit coverage'
	@echo '  make recover                            continue the recorded interrupted bootstrap step'
	@echo '  make destroy                            verify management is empty, confirm teardown and archive its state'
	@echo '  make reset-partial-management           recover an audited pre-Guard bootstrap from an older signed release'
	@echo 'Workload workspace (Workload Operator):'
	@echo '  ok up                                    review one bound workload plan or verify completed steps'
	@echo '  make bootstrap reserve enroll provision register-guard protect    the Day-0 sequence, in this order'
	@echo '  make lifecycle-status                   read-only: lifecycle state and audit coverage'
	@echo '  make kubeconfig                         verify and export private workload access'
	@echo '  make network-check                      confirm temporary fixtures, then verify workload networking'
	@echo '  make scale-out | upgrade | reset | destroy | recover'
	@echo '  make scale-in                           not available in this release'
	@echo 'Recovery and diagnostics: make help-recovery.  Contract: docs/operator-ux-contract.md'

help-recovery:
	@echo 'Granular targets (unchanged; use them only as a recovery step asks for):'
	@echo '  provision-plan reservation-plan protected-scale-plan scale handoff-check install-reset-guard retire-enrollments'
	@echo '  native-reset hard-reset verify-clean reset-recover'
	@echo '  upgrade-check upgrade-prepare upgrade-run upgrade-host upgrade-status upgrade-monitor upgrade-verify'
	@echo '  upgrade-close upgrade-close-recover upgrade-abandon'

# Post-GA (OK-241 D2): no Day-0 code runs, nothing is read or written.
.PHONY: scale-in
scale-in:
	@echo 'STOP: scale-in is not available in this release (OK-241: post-GA)' >&2; exit 1

day0_targets := kubeconfig network-check hosts-plan hosts-prepare commission authorize scale-out destroy recover up bootstrap enroll provision-plan protected-scale-plan demo-commission reservation-plan reserve provision scale register-guard protect lifecycle-status status reset native-reset hard-reset verify-clean reset-recover handoff-check retire-enrollments install-reset-guard pivot-plan
day0_upgrades := upgrade-run upgrade-check upgrade-prepare upgrade upgrade-host upgrade-status upgrade-monitor upgrade-verify upgrade-close upgrade-close-recover upgrade-abandon
.PHONY: $(day0_targets) $(day0_upgrades)
# Operator-facing settings that a management or workload workspace refuses (OK-241 WP-5): Day-0 learns which of them
# the operator set on the command line or in the environment, never their values.
operator_settings := LAB DAY0_CONFIG INVENTORY CLUSTER KNOWN_HOSTS AGENT_DIR MGMT_KUBECONFIG MGMT_CONTEXT MGMT_API \
	MGMT_CA_SHA256 RESERVATION_AUTHORITY RESERVATION_AUTHORITY_SHA256 SCALE_ADDITION SCALE_ADDITION_SHA256 SCALE_CLUSTER \
	CHECK_SCALE_CLOSURE RETIRE_WITHOUT_BACKUP VERIFY_RESET_BACKUP K8S_VERSION CILIUM_PRERELEASE UPGRADE_WINDOW_HOURS \
	NETCHECK_CONCURRENCY APPROVAL_MODE RUN_AUTH VERIFICATION_PROFILE APPLICATION_URL APPLICATION_BODY_SHA256
$(day0_targets) $(day0_upgrades): export OKX_MAKE_SETTINGS = $(strip $(foreach setting,$(operator_settings),$(if \
	$(and $(filter command line environment environment override,$(origin $(setting))),$($(setting))),$(setting))))
$(day0_targets) $(day0_upgrades): export OKC_DAY0_CONFIG = $(DAY0_CONFIG)
$(day0_targets) $(day0_upgrades): export OKC_INVENTORY = $(INVENTORY)
$(day0_targets) $(day0_upgrades): export OKC_CLUSTER = $(CLUSTER)
$(day0_targets) $(day0_upgrades): export OKX_EXPLICIT_LAB = $(LAB)
$(day0_targets) $(day0_upgrades): export OKC_PYTHON = $(PYTHON)
$(day0_targets) $(day0_upgrades): export OKC_MGMT_KUBECONFIG = $(MGMT_KUBECONFIG)
$(day0_targets) $(day0_upgrades): export OKC_MGMT_CONTEXT = $(MGMT_CONTEXT)
$(day0_targets) $(day0_upgrades): export OKC_MGMT_API = $(MGMT_API)
$(day0_targets) $(day0_upgrades): export OKC_MGMT_CA_SHA256 = $(MGMT_CA_SHA256)
$(day0_targets) $(day0_upgrades): export OKC_KNOWN_HOSTS = $(KNOWN_HOSTS)
$(day0_targets) $(day0_upgrades): export OKC_AGENT_DIR = $(AGENT_DIR)
# The one argument of an administrator target, like WORKSPACE of make init: the workload workspace to authorize.
authorize: export OKC_AUTHORIZE_WORKLOAD = $(WORKLOAD)
lifecycle-status: export OKC_INSTALLATION_PROFILE = $(INSTALLATION_PROFILE)
reset native-reset hard-reset: export OKX_VERIFY_RESET_BACKUP = $(VERIFY_RESET_BACKUP)
$(day0_upgrades): export OKX_NETCHECK_CONCURRENCY = $(or $(NETCHECK_CONCURRENCY),1)
upgrade upgrade-check upgrade-run: export OKC_UPGRADE_TARGET_VERSION = $(if $(filter command line,$(origin UPGRADE_TARGET_VERSION)),$(UPGRADE_TARGET_VERSION))
upgrade-run: export OKX_APPROVAL_MODE = $(APPROVAL_MODE)
upgrade-run: export OKX_RAW_AUTH = $(RUN_AUTH)
upgrade-run: export OKX_VERIFICATION_PROFILE = $(VERIFICATION_PROFILE)
upgrade-run: export OKX_APPLICATION_URL = $(APPLICATION_URL)
upgrade-run: export OKX_APPLICATION_BODY_SHA256 = $(APPLICATION_BODY_SHA256)
upgrade-close-recover: export OKX_CLOSE_RUN_ID = $(RUN_ID)

# The base interpreter (PYTHON, else python3 on PATH) verifies the workspace .venv before anything in it runs
# (lib/workspace_tools.py check-venv); without .venv, Day-0 runs in the base interpreter and refuses workspace kinds.
define day0_run
	@set -eu; workspace=$$(pwd -P); \
	if [ -n "$${OKLAB_WORKSPACE:-}" ] && [ "$$(cd "$$OKLAB_WORKSPACE" && pwd -P)" != "$$workspace" ]; then \
		echo 'STOP: the environment selects another deployment directory than the current one' >&2; exit 1; \
	fi; \
	export OKLAB_WORKSPACE="$$workspace"; \
	base="$${OKC_PYTHON:-python3}"; \
	"$$base" -I $(OKC_PYTHON_FLAGS) $(call quote_path,$(makefile_dir)/lib/workspace_tools.py) check-workspace >/dev/null || exit 1; \
	if [ ! -f "$$workspace/day0.yaml" ]; then \
		echo 'STOP: the current deployment directory requires day0.yaml' >&2; exit 1; \
	fi; \
	if [ -e "$$workspace/.venv" ] || [ -L "$$workspace/.venv" ]; then \
		OKC_PYTHON=$$("$$base" -I $(OKC_PYTHON_FLAGS) $(call quote_path,$(makefile_dir)/lib/workspace_tools.py) check-venv); \
	else \
		OKC_PYTHON=$$base; \
	fi; \
	"$$OKC_PYTHON" -I $(OKC_PYTHON_FLAGS) -c 'import yaml' 2>/dev/null || { \
		echo 'STOP: Python with PyYAML is required: run make init' >&2; exit 1; }; \
	export OKC_PYTHON; \
	exec "$$OKC_PYTHON" -I $(OKC_PYTHON_FLAGS) $(call quote_path,$(makefile_dir)/lib/day0.py) $(1)
endef

protected-scale-plan demo-commission reservation-plan reserve enroll provision protect scale: export OKX_RESERVATION_AUTHORITY = $(RESERVATION_AUTHORITY)
protected-scale-plan demo-commission reservation-plan reserve enroll provision protect scale: export OKX_RESERVATION_AUTHORITY_SHA256 = $(RESERVATION_AUTHORITY_SHA256)
protected-scale-plan reserve scale: export OKX_SCALE_ADDITION = $(SCALE_ADDITION)
protected-scale-plan reserve scale: export OKX_SCALE_ADDITION_SHA256 = $(SCALE_ADDITION_SHA256)
protected-scale-plan reserve scale: export OKX_SCALE_CLUSTER = $(SCALE_CLUSTER)
protected-scale-plan: export OKX_CHECK_SCALE_CLOSURE = $(CHECK_SCALE_CLOSURE)
$(day0_targets):
	$(call day0_run,$(patsubst status,lifecycle-status,$(patsubst reset,hard-reset,$@)) "$$OKX_EXPLICIT_LAB" $(if $(filter verify-clean retire-enrollments,$@),"$${HOST:-}"))

$(filter-out upgrade upgrade-run,$(day0_upgrades)):
	$(call day0_run,upgrade "$$OKX_EXPLICIT_LAB" $(patsubst upgrade-%,%,$@))
upgrade:
	$(call day0_run,upgrade "$$OKX_EXPLICIT_LAB" start)
upgrade-run:
	$(call day0_run,upgrade "$$OKX_EXPLICIT_LAB" run)

else

EXPLICIT_LAB := $(LAB)
LAB ?= ha1
HOST ?=
HR := scripts/host-reuse/host-reuse.sh
REMOTE := scripts/mgmt/remote.sh

UP := scripts/upgrade/upgrade.sh
# In-place Kubernetes upgrade (docs/inplace-upgrade-automation.md): K8S_VERSION is the one target version,
# CILIUM_PRERELEASE the explicit acceptance of a pinned Cilium pre-release, UPGRADE_WINDOW_HOURS the grant lifetime.
K8S_VERSION ?=
CILIUM_PRERELEASE ?=
UPGRADE_WINDOW_HOURS ?= 6
NETCHECK_CONCURRENCY ?= 1
UPENV := K8S_VERSION='$(K8S_VERSION)' HOST='$(HOST)' CILIUM_PRERELEASE='$(CILIUM_PRERELEASE)' UPGRADE_WINDOW_HOURS='$(UPGRADE_WINDOW_HOURS)'

.PHONY: help status shims hosts-install-hard-clean hosts-verify-hard-clean reset reset-recover cleanup verify reprovision-check reprovision protect provision-plan provision test
.PHONY: upgrade-check upgrade-prepare upgrade upgrade-host upgrade-status upgrade-verify upgrade-close upgrade-abandon upgrade-monitor
.PHONY: scale handoff-check upgrade-run native-reset hard-reset verify-clean lifecycle-status
.PHONY: install-reset-guard register-guard demo-commission reservation-plan reserve

help:
	@echo 'make init WORKSPACE=/absolute/mgmt                           standalone management workspace'
	@echo 'make init WORKSPACE=/absolute/workload MANAGEMENT=/absolute/mgmt  workload workspace pinned to that management'
	@echo 'make init WORKSPACE=/absolute/path MANAGEMENT_MODE=existing        offline combined planning example'
	@echo "make status                    read-only: cluster objects, ByoHosts, guard, host tools of LAB=$(LAB)"
	@echo "make hosts-install-hard-clean  install or update okx-host-hard-clean (entry point, scripts, host configuration,"
	@echo "                               sha256 checked on the host) on all registered hosts, or HOST=<name>; idempotent,"
	@echo "                               starts no cleanup. Also run automatically by 'remote.sh byoh-enroll LAB HOST stage'"
	@echo "make hosts-verify-hard-clean   read-only: the installed tool is the pinned one on every host"
	@echo "make shims                     read-only: leftover containerd shims on every host"
	@echo "make reset                     delete the cluster LAB and let every host be reset by its agent (2 phrases);"
	@echo "                               run again after an interruption: it resumes"
	@echo "make reset-recover             only after a reset that stopped before its delete: guard, label and roles back"
	@echo "make cleanup [HOST=<name>]     okx-host-hard-clean clean + verify, one host at a time"
	@echo "make verify [HOST=<name>]      read-only: okx-host-hard-clean verify on the host(s)"
	@echo "make reprovision-check         read-only: everything reprovision needs, with a server dry run"
	@echo "make reprovision               create LAB again from clusters/LAB on its registered hosts; resumes after an"
	@echo "                               interruption, never re-applies or replaces"
	@echo "make bootstrap INVENTORY=...    prepare management and scoped RBAC (DAY0_CONFIG)"
	@echo "make enroll INVENTORY=...       trusted enrollment, with individual CSR approvals (DAY0_CONFIG)"
	@echo "make provision-plan INVENTORY=... CLUSTER=...  offline ClusterClass profile and capacity plan"
	@echo "make provision INVENTORY=... CLUSTER=...  authorized lab ClusterClass provisioning"
	@echo "make protect                   put the new Cluster under the No-Replacement guard"
	@echo "make upgrade-check K8S_VERSION=vX.Y.Z    read-only: everything the in-place upgrade needs, every blocker"
	@echo "make upgrade-prepare K8S_VERSION=vX.Y.Z  KCP maxSurge 0 (HA; one control plane keeps 1), drainer identity, netcheck workload"
	@echo "make upgrade K8S_VERSION=vX.Y.Z          open the window (backup, baselines), control-plane grant and version"
	@echo "                                         patch; again after the control planes: worker grant and patch"
	@echo "make upgrade-host K8S_VERSION=vX.Y.Z HOST=<name>   one host: gate, typed approval, wait, verify, connectivity"
	@echo "make upgrade-status                      read-only: recorded run, progress, the next step"
	@echo "make upgrade-monitor                     read-only, own terminal: API and etcd monitor of the open window"
	@echo "make upgrade-verify                      final identity comparison, versions, guard, connectivity"
	@echo "make upgrade-close                       revoke the drainer, remove the netcheck workload, seal the evidence"
	@echo "                                         (a pinned Cilium pre-release needs CILIUM_PRERELEASE=<version> on"
	@echo "                                         upgrade-check, upgrade-prepare and upgrade)"
	@echo "make test                      the offline test suite (tests/run.sh)"
	@echo "make scale INVENTORY=... CLUSTER=...    authorized native ClusterClass scale-out"
	@echo "make upgrade-run LAB=... K8S_VERSION=...  run or resume the approved upgrade and close workflow"
	@echo "make native-reset LAB=...                native BYOH reset with checkpoint recovery"
	@echo "make install-reset-guard LAB=...         install the guard prerequisite on a Day-0 management cluster"
	@echo "make handoff-check LAB=...      read-only native reset verification with configured lab defaults"
	@echo "make hard-reset LAB=...                  native reset, hard cleanup and clean-host verification"
	@echo "make retire-enrollments                 retire the authenticated transition fleet after hard reset"
	@echo "make verify-clean LAB=...                read-only clean-host verification"
	@echo "make lifecycle-status LAB=...            read-only lab and lifecycle checkpoint status"
	@echo "make benchmark-provision | benchmark-scale | benchmark-upgrade   disposable raw benchmarks"
	@echo "make upgrade-run APPROVAL_MODE=automatic VERIFICATION_PROFILE=operational   opt-in, requires RUN_AUTH"

status:
	@$(HR) $(LAB) status
shims:
	@$(HR) $(LAB) shims
hosts-install-hard-clean:
	@$(REMOTE) host-tools $(LAB) $(if $(HOST),$(HOST),all) install
hosts-verify-hard-clean:
	@$(REMOTE) host-tools $(LAB) $(if $(HOST),$(HOST),all) verify
reset:
	@$(HR) $(LAB) reset
reset-recover:
	@$(HR) $(LAB) reset-recover
cleanup:
	@$(HR) $(LAB) cleanup $(HOST)
verify:
	@$(HR) $(LAB) verify $(HOST)
reprovision-check:
	@$(HR) $(LAB) reprovision-check
reprovision:
	@$(HR) $(LAB) reprovision
protect:
	@$(HR) $(LAB) protect

# Explicit inputs for the opt-in topology path. Existing lab targets do not consume them.
EXPLICIT_PYTHON := $(PYTHON)
PYTHON ?= python3
bootstrap enroll provision-plan provision scale handoff-check native-reset hard-reset verify-clean reset-recover install-reset-guard: export OKC_INVENTORY = $(INVENTORY)
enroll provision-plan reservation-plan reserve provision scale handoff-check: export OKC_CLUSTER = $(CLUSTER)
provision-plan:
	@test -n "$$OKC_INVENTORY" && test -n "$$OKC_CLUSTER" || { echo "usage: make provision-plan INVENTORY=... CLUSTER=..." >&2; exit 1; }
	@$(PYTHON) -I $(OKC_PYTHON_FLAGS) lib/provision_inputs.py -- "$$OKC_INVENTORY" "$$OKC_CLUSTER"
bootstrap enroll provision scale: export OKC_PYTHON = $(PYTHON)
handoff-check: export OKC_PYTHON = $(EXPLICIT_PYTHON)
provision scale handoff-check: export OKC_MGMT_KUBECONFIG = $(MGMT_KUBECONFIG)
provision scale handoff-check: export OKC_MGMT_CONTEXT = $(MGMT_CONTEXT)
provision scale handoff-check: export OKC_MGMT_API = $(MGMT_API)
provision scale handoff-check: export OKC_MGMT_CA_SHA256 = $(MGMT_CA_SHA256)
provision scale handoff-check: export OKC_KNOWN_HOSTS = $(KNOWN_HOSTS)
enroll provision scale handoff-check: export OKC_AGENT_DIR = $(AGENT_DIR)
.PHONY: bootstrap enroll
DAY0_LIFECYCLE := demo-commission reservation-plan reserve register-guard protect scale handoff-check lifecycle-status upgrade-run upgrade-check upgrade-prepare upgrade upgrade-host upgrade-status upgrade-verify upgrade-close upgrade-monitor upgrade-close-recover upgrade-abandon retire-enrollments
bootstrap enroll provision native-reset hard-reset verify-clean reset-recover install-reset-guard $(DAY0_LIFECYCLE): export OKC_DAY0_CONFIG = $(DAY0_CONFIG)
$(filter-out scale handoff-check,$(DAY0_LIFECYCLE)): export OKC_INVENTORY = $(INVENTORY)
$(filter-out scale handoff-check,$(DAY0_LIFECYCLE)): export OKC_PYTHON = $(PYTHON)
bootstrap: export OKX_EXPLICIT_LAB = $(EXPLICIT_LAB)
bootstrap enroll:
	@$(PYTHON) -I $(OKC_PYTHON_FLAGS) lib/day0.py $@
demo-commission reservation-plan reserve enroll provision protect: export OKX_RESERVATION_AUTHORITY = $(RESERVATION_AUTHORITY)
demo-commission reservation-plan reserve enroll provision protect: export OKX_RESERVATION_AUTHORITY_SHA256 = $(RESERVATION_AUTHORITY_SHA256)
demo-commission reservation-plan reserve register-guard: export OKX_EXPLICIT_LAB = $(EXPLICIT_LAB)
demo-commission reservation-plan reserve register-guard:
	@$(PYTHON) -I $(OKC_PYTHON_FLAGS) lib/day0.py $@ "$$OKX_EXPLICIT_LAB"
install-reset-guard: export OKX_EXPLICIT_LAB = $(EXPLICIT_LAB)
install-reset-guard:
	@$(PYTHON) -I $(OKC_PYTHON_FLAGS) lib/day0.py $@ "$${OKX_EXPLICIT_LAB:?set LAB explicitly}"
# Only an explicit DAY0_CONFIG or exported OKLAB_WORKSPACE selects Day-0; no default home does.
provision:
	@if [ -n "$$OKC_DAY0_CONFIG" ] || { [ -n "$${OKLAB_WORKSPACE:-}" ] && { [ -e "$$OKLAB_WORKSPACE/day0.yaml" ] || [ -L "$$OKLAB_WORKSPACE/day0.yaml" ]; }; }; then $(PYTHON) -I $(OKC_PYTHON_FLAGS) lib/day0.py provision; else $(HR) provision; fi
scale: export OKX_RESERVATION_AUTHORITY = $(RESERVATION_AUTHORITY)
scale: export OKX_RESERVATION_AUTHORITY_SHA256 = $(RESERVATION_AUTHORITY_SHA256)
scale: export OKX_SCALE_ADDITION = $(SCALE_ADDITION)
scale: export OKX_SCALE_ADDITION_SHA256 = $(SCALE_ADDITION_SHA256)
scale: export OKX_SCALE_CLUSTER = $(SCALE_CLUSTER)
scale: export OKX_EXPLICIT_LAB = $(EXPLICIT_LAB)
scale:
	@if [ -n "$$OKC_DAY0_CONFIG" ] || { [ -n "$${OKLAB_WORKSPACE:-}" ] && { [ -e "$$OKLAB_WORKSPACE/day0.yaml" ] || [ -L "$$OKLAB_WORKSPACE/day0.yaml" ]; }; }; then $(PYTHON) -I $(OKC_PYTHON_FLAGS) lib/day0.py scale "$$OKX_EXPLICIT_LAB"; else $(HR) scale; fi
handoff-check: export OKX_EXPLICIT_LAB = $(EXPLICIT_LAB)
handoff-check:
	@$(HR) handoff-check "$$OKX_EXPLICIT_LAB"

upgrade-run native-reset hard-reset verify-clean lifecycle-status: export OKX_EXPLICIT_LAB = $(EXPLICIT_LAB)
upgrade-check upgrade-prepare upgrade upgrade-host upgrade-verify upgrade-close upgrade-abandon upgrade-run: export OKX_NETCHECK_CONCURRENCY = $(NETCHECK_CONCURRENCY)
upgrade-run: export K8S_VERSION := $(K8S_VERSION)
upgrade-run: export CILIUM_PRERELEASE := $(CILIUM_PRERELEASE)
upgrade-run: export UPGRADE_WINDOW_HOURS := $(UPGRADE_WINDOW_HOURS)
upgrade-run: export OKX_APPROVAL_MODE = $(APPROVAL_MODE)
upgrade-run: export OKX_RAW_AUTH = $(RUN_AUTH)
upgrade-run: export OKX_VERIFICATION_PROFILE = $(VERIFICATION_PROFILE)
upgrade-run: export OKX_APPLICATION_URL = $(APPLICATION_URL)
upgrade-run: export OKX_APPLICATION_BODY_SHA256 = $(APPLICATION_BODY_SHA256)
upgrade-run:
	@case "$$OKX_APPROVAL_MODE" in \
	  ""|manual) $(UP) "$$OKX_EXPLICIT_LAB" run ;; \
	  automatic) $(UP) "$$OKX_EXPLICIT_LAB" automatic-run ;; \
	  *) echo "APPROVAL_MODE must be manual or automatic" >&2; exit 2 ;; \
	esac
native-reset hard-reset: export OKX_VERIFY_RESET_BACKUP = $(VERIFY_RESET_BACKUP)
native-reset hard-reset verify-clean reset reset-recover: export OKC_PYTHON = $(PYTHON)
verify-clean: export OKX_VERIFY_HOST = $(HOST)
native-reset hard-reset verify-clean:
	@$(HR) "$${OKX_EXPLICIT_LAB:?set LAB explicitly}" $@ $(if $(filter verify-clean,$@),"$$OKX_VERIFY_HOST")
lifecycle-status:
	@$(HR) "$${OKX_EXPLICIT_LAB:?set LAB explicitly}" lifecycle-status

.PHONY: retire-enrollments
retire-enrollments: export OKX_RETIRE_HOST = $(HOST)
retire-enrollments: export OKX_EXPLICIT_LAB = $(EXPLICIT_LAB)
retire-enrollments:
	@bash scripts/host-reuse/retire-enrollments.sh "$$OKX_RETIRE_HOST" "$$OKX_EXPLICIT_LAB"

test:
	@tests/run.sh

upgrade-check:
	@$(UPENV) $(UP) $(LAB) check
upgrade-prepare:
	@$(UPENV) $(UP) $(LAB) prepare
upgrade:
	@$(UPENV) $(UP) $(LAB) start
upgrade-host:
	@$(UPENV) $(UP) $(LAB) host
upgrade-status:
	@$(UPENV) $(UP) $(LAB) status
upgrade-verify:
	@$(UPENV) $(UP) $(LAB) verify
upgrade-close:
	@$(UPENV) $(UP) $(LAB) close
upgrade-abandon:
	@$(UPENV) $(UP) $(LAB) abandon
upgrade-monitor:
	@$(UPENV) $(UP) $(LAB) monitor

# Disposable benchmarks use explicit subcommands and inputs. No production
# target inherits the benchmark authorization or its execution policy.
.PHONY: benchmark-provision benchmark-scale benchmark-upgrade
benchmark-provision benchmark-scale benchmark-upgrade: export OKX_RAW_AUTH = $(RUN_AUTH)
benchmark-provision benchmark-scale benchmark-upgrade: export OKX_RAW_CACHE_MODE = $(CACHE_MODE)
benchmark-provision benchmark-scale benchmark-upgrade: export OKX_RAW_CACHE_EVIDENCE = $(CACHE_EVIDENCE)
benchmark-provision benchmark-scale benchmark-upgrade: export OKX_EXPLICIT_LAB = $(EXPLICIT_LAB)
benchmark-provision benchmark-scale benchmark-upgrade: export OKC_INVENTORY = $(INVENTORY)
benchmark-provision benchmark-scale: export OKC_CLUSTER = $(CLUSTER)
benchmark-provision benchmark-scale benchmark-upgrade: export OKC_PYTHON = $(PYTHON)
benchmark-provision benchmark-scale: export OKC_MGMT_KUBECONFIG = $(MGMT_KUBECONFIG)
benchmark-provision benchmark-scale: export OKC_MGMT_CONTEXT = $(MGMT_CONTEXT)
benchmark-provision benchmark-scale: export OKC_MGMT_API = $(MGMT_API)
benchmark-provision benchmark-scale: export OKC_MGMT_CA_SHA256 = $(MGMT_CA_SHA256)
benchmark-provision benchmark-scale: export OKC_KNOWN_HOSTS = $(KNOWN_HOSTS)
benchmark-provision benchmark-scale: export OKC_AGENT_DIR = $(AGENT_DIR)
benchmark-provision benchmark-scale:
	@$(HR) raw-$(patsubst benchmark-%,%,$@) "$$OKX_EXPLICIT_LAB"

benchmark-upgrade: export K8S_VERSION := $(K8S_VERSION)
benchmark-upgrade: export CILIUM_PRERELEASE := $(CILIUM_PRERELEASE)
benchmark-upgrade: export UPGRADE_WINDOW_HOURS := $(UPGRADE_WINDOW_HOURS)
benchmark-upgrade:
	@$(UP) "$$OKX_EXPLICIT_LAB" raw-run

.PHONY: upgrade-close-recover
upgrade-close-recover: export OKX_CLOSE_LAB = $(EXPLICIT_LAB)
upgrade-close-recover: export OKX_CLOSE_RUN_ID = $(RUN_ID)
upgrade-close-recover:
	@$(UP) "$$OKX_CLOSE_LAB" close-recover

# Standalone artifact packaging. Does not invoke lifecycle targets.
.PHONY: airgap-bundle
airgap-bundle:
	@$(PYTHON) $(OKC_PYTHON_FLAGS) scripts/airgap-bundle.py build $(BUNDLE_ARGS)

.PHONY: airgap-publish
airgap-publish:
	@$(PYTHON) $(OKC_PYTHON_FLAGS) scripts/airgap-publish.py $(PUBLISH_ARGS)

.PHONY: airgap-publish-files airgap-pull-files
airgap-publish-files:
	@$(PYTHON) $(OKC_PYTHON_FLAGS) scripts/airgap-files.py publish $(FILES_ARGS)

airgap-pull-files:
	@$(PYTHON) $(OKC_PYTHON_FLAGS) scripts/airgap-files.py pull $(FILES_ARGS)

.PHONY: airgap-preload
airgap-preload:
	@$(PYTHON) $(OKC_PYTHON_FLAGS) scripts/airgap-preload.py $(PRELOAD_ARGS)

endif
