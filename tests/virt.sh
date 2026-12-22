#!/usr/bin/env bash
# @@License : WTFPL
##@Version           :  202612030000-git
VERSION="202612030000-git"
set -euo pipefail

MODE=${1:-all}
case "$MODE" in
  systemd | openrc) MODES=("$MODE") ;;
  all) MODES=(systemd openrc) ;;
  *)
    printf 'Usage: %s [systemd|openrc|all]\n' "$0" >&2
    exit 2
    ;;
esac
case "${VIRT_SECUREBOOT:-default}" in
  default | off) ;;
  *)
    printf '%s\n' 'ERROR: VIRT_SECUREBOOT must be default or off' >&2
    exit 2
    ;;
esac

PROJECT_DIR=$(git rev-parse --show-toplevel)
cd "$PROJECT_DIR"
PROJECT_NAME=$(awk '$1 == "project_name:" {print $2; exit}' IDEA.md)
PROJECT_ORG=$(awk '$1 == "project_org:" {print $2; exit}' IDEA.md)
INTERNAL_NAME=$(awk '$1 == "internal_name:" {print $2; exit}' IDEA.md)
INTERNAL_ORG=$(awk '$1 == "internal_org:" {print $2; exit}' IDEA.md)
PROJECT_NAME=${PROJECT_NAME:-${PROJECT_DIR##*/}}
PROJECT_PARENT=${PROJECT_DIR%/*}
PROJECT_ORG=${PROJECT_ORG:-${PROJECT_PARENT##*/}}
INTERNAL_NAME=${INTERNAL_NAME:-$PROJECT_NAME}
INTERNAL_ORG=${INTERNAL_ORG:-$PROJECT_ORG}
PROJECT_TMP_DIR=${TMPDIR:-$HOME/.local/tmp}/$PROJECT_ORG/$INTERNAL_NAME
RUNS_DIR=$PROJECT_TMP_DIR/runs
GO_CACHE=${GO_CACHE:-$PROJECT_TMP_DIR/go/mod}
GO_BUILD=${GO_BUILD:-$PROJECT_TMP_DIR/go/build}
BIN_DIR=$PROJECT_TMP_DIR/go/bin
VIRT_CPUS=${VIRT_CPUS:-2}
VIRT_MEM_MB=${VIRT_MEM_MB:-4096}
VIRT_DISK_GB=${VIRT_DISK_GB:-10}
VIRT_CPU_SHARES=${VIRT_CPU_SHARES:-256}
VM_BOOT_WAIT=${VM_BOOT_WAIT:-180}
VIRT_OP_TIMEOUT=${VIRT_OP_TIMEOUT:-600}
DOCKER_TIMEOUT=${DOCKER_TIMEOUT:-1800}
INCUS_IMAGE_SYSTEMD=images:debian/trixie
INCUS_IMAGE_OPENRC=images:alpine/3.25
SSH_USER=root
SSH_KEY=
SSH_PUB=
RUN_DIR=
VMS=()
BACKEND=
LIBVIRT_ADDRESS=
NETWORK_CREATED=0
__random_suffix() { od -An -N4 -tx1 /dev/urandom | tr -d ' \n'; }
INCUS_NETWORK=${PROJECT_NAME}-$(__random_suffix)
__probe_ssh_tools() {
  local tool
  for tool in ssh scp ssh-keygen; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      printf '%s is not installed' "$tool"
      return 1
    fi
  done
}

__probe_incus() {
  command -v incus >/dev/null 2>&1 || {
    printf '%s' 'incus is not installed'
    return 1
  }
  timeout 60 incus info >/dev/null 2>&1 || {
    printf '%s' 'the Incus daemon is not reachable'
    return 1
  }
  [ -w /dev/kvm ] || {
    printf '%s' '/dev/kvm is missing or not writable'
    return 1
  }
}
__probe_libvirt() {
  command -v virsh >/dev/null 2>&1 || {
    printf '%s' 'virsh is not installed'
    return 1
  }
  command -v virt-install >/dev/null 2>&1 || {
    printf '%s' 'virt-install is not installed'
    return 1
  }
  virsh -c qemu:///system uri >/dev/null 2>&1 || {
    printf '%s' 'libvirt qemu:///system is not reachable'
    return 1
  }
  __probe_ssh_tools || return 1
  [ -r "${VIRT_IMAGE_SYSTEMD:-}" ] || {
    printf '%s' 'VIRT_IMAGE_SYSTEMD is unset or unreadable'
    return 1
  }
  [ -r "${VIRT_IMAGE_OPENRC:-}" ] || {
    printf '%s' 'VIRT_IMAGE_OPENRC is unset or unreadable'
    return 1
  }
}
__probe_virtualbox() {
  command -v VBoxManage >/dev/null 2>&1 || {
    printf '%s' 'VBoxManage is not installed'
    return 1
  }
  [ "$(uname -s)" != Linux ] || [ -c /dev/vboxdrv ] || {
    printf '%s' 'the vboxdrv kernel module is not loaded'
    return 1
  }
  command -v cloud-localds >/dev/null 2>&1 || {
    printf '%s' 'cloud-localds is required to create the SSH cloud-init seed'
    return 1
  }
  __probe_ssh_tools || return 1
  [ -r "${VIRT_IMAGE_SYSTEMD:-}" ] || {
    printf '%s' 'VIRT_IMAGE_SYSTEMD is unset or unreadable'
    return 1
  }
  [ -r "${VIRT_IMAGE_OPENRC:-}" ] || {
    printf '%s' 'VIRT_IMAGE_OPENRC is unset or unreadable'
    return 1
  }
}

__detect_backend() {
  local requested=${VIRT_BACKEND:-auto} backend reason report=
  case "$requested" in
    auto | incus | libvirt | virtualbox) ;;
    *)
      printf '%s\n' 'ERROR: VIRT_BACKEND must be auto, incus, libvirt, or virtualbox' >&2
      exit 2
      ;;
  esac
  for backend in incus libvirt virtualbox; do
    [ "$requested" = auto ] || [ "$requested" = "$backend" ] || continue
    if reason=$(__probe_"$backend"); then
      BACKEND=$backend
      return 0
    fi
    report+="  $backend: $reason"$'\n'
  done
  printf 'ERROR: no supported hypervisor on this host (VIRT_BACKEND=%s):\n%s' "$requested" "$report" >&2
  exit 69
}

__detect_backend
if [ "$BACKEND" != incus ]; then
  mkdir -p "$RUNS_DIR"
  RUN_DIR=$(mktemp -d "$RUNS_DIR/${PROJECT_NAME}-virt-XXXXXX")
  chmod 0700 "$RUN_DIR"
  chmod 0700 "$PROJECT_TMP_DIR" "$RUNS_DIR"
  mkdir -p "$RUN_DIR/ssh" "$RUN_DIR/cloud-init" "$BIN_DIR" "$GO_CACHE" "$GO_BUILD"
  chmod 0700 "$RUN_DIR/ssh" "$RUN_DIR/cloud-init"
  SSH_KEY=$RUN_DIR/ssh/id_ed25519
  SSH_PUB=$SSH_KEY.pub
  ssh-keygen -q -t ed25519 -N '' -f "$SSH_KEY"
  chmod 0600 "$SSH_KEY"
  chmod 0644 "$SSH_PUB"
  cat >"$RUN_DIR/cloud-init/user-data" <<EOF_CLOUD
#cloud-config
users:
  - default
  - name: root
    lock_passwd: true
    ssh_authorized_keys:
      - $(<"$SSH_PUB")
ssh_pwauth: false
disable_root: false
EOF_CLOUD
  cat >"$RUN_DIR/cloud-init/meta-data" <<EOF_META
instance-id: ${PROJECT_NAME}-virt
local-hostname: ${PROJECT_NAME}-virt
EOF_META
  if [ "$BACKEND" = virtualbox ]; then
    cloud-localds "$RUN_DIR/cloud-init/seed.iso" "$RUN_DIR/cloud-init/user-data" "$RUN_DIR/cloud-init/meta-data"
  fi
else
  mkdir -p "$BIN_DIR" "$GO_CACHE" "$GO_BUILD" "$RUNS_DIR"
  RUN_DIR=$(mktemp -d "$RUNS_DIR/${PROJECT_NAME}-virt-XXXXXX")
  chmod 0700 "$RUN_DIR"
fi

__incus_create() {
  local args=()
  [ "${VIRT_SECUREBOOT:-default}" != off ] || args+=(-c security.secureboot=false -c security.csm=true)
  timeout "$VIRT_OP_TIMEOUT" incus launch "$2" "$1" --vm --network "$INCUS_NETWORK" -c "limits.cpu=$VIRT_CPUS" \
    -c "limits.memory=${VIRT_MEM_MB}MiB" -d "root,size=${VIRT_DISK_GB}GiB" "${args[@]}"
}
__incus_wait() {
  local vm=$1
  for _ in $(seq 1 "$VM_BOOT_WAIT"); do
    timeout 30 incus exec "$vm" -- true >/dev/null 2>&1 && return 0
    sleep 1
  done
  printf 'ERROR: %s did not boot within %ss\n' "$vm" "$VM_BOOT_WAIT" >&2
  return 1
}
__incus_exec() {
  local vm=$1
  shift
  timeout "$VIRT_OP_TIMEOUT" incus exec "$vm" -- "$@"
}
__incus_push() { timeout "$VIRT_OP_TIMEOUT" incus file push "$2" "$1$3"; }
__incus_cycle() { timeout "$VIRT_OP_TIMEOUT" incus stop --force "$1" && timeout "$VIRT_OP_TIMEOUT" incus start "$1"; }
__incus_delete() {
  local vm=$1 instances
  if ! instances=$(timeout 30 incus list --format csv -c n); then return 1; fi
  if ! printf '%s\n' "$instances" | grep -Fxq -- "$vm"; then return 0; fi
  timeout "$VIRT_OP_TIMEOUT" incus delete --force "$vm"
}
__incus_network_delete() {
  local networks
  if ! networks=$(timeout 30 incus network list --format csv -c n); then return 1; fi
  if ! printf '%s\n' "$networks" | grep -Fxq -- "$INCUS_NETWORK"; then return 0; fi
  timeout 60 incus network delete "$INCUS_NETWORK"
}

__libvirt_addr() {
  timeout 30 virsh -c qemu:///system domifaddr "$1" --source lease 2>/dev/null |
    awk '$0 ~ /([0-9]{1,3}\.){3}[0-9]{1,3}\// {match($0, /([0-9]{1,3}\.){3}[0-9]{1,3}/); print substr($0, RSTART, RLENGTH); exit}'
}
__libvirt_ssh() {
  local address=$1 command
  shift
  printf -v command '%q ' "$@"
  timeout "$VIRT_OP_TIMEOUT" ssh -i "$SSH_KEY" -o BatchMode=yes -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 "$SSH_USER@$address" "$command"
}
__libvirt_create() {
  local vm=$1 image=$2 firmware=()
  if [ "${VIRT_SECUREBOOT:-default}" = off ]; then
    firmware=(--boot 'firmware=efi,firmware.feature0.name=secure-boot,firmware.feature0.enabled=no')
  fi
  timeout "$VIRT_OP_TIMEOUT" virt-install --connect qemu:///system --name "$vm" \
    --memory "$VIRT_MEM_MB" --vcpus "$VIRT_CPUS" --import \
    --disk "size=${VIRT_DISK_GB},backing_store=$image,format=qcow2" --os-variant generic \
    --cloud-init "root-ssh-key=$SSH_PUB,disable=on" "${firmware[@]}" --noautoconsole
  timeout 30 virsh -c qemu:///system schedinfo "$vm" --live --config "cpu_shares=$VIRT_CPU_SHARES"
}
__libvirt_wait() {
  local vm=$1 address
  for _ in $(seq 1 "$VM_BOOT_WAIT"); do
    address=$(__libvirt_addr "$vm")
    if [ -n "$address" ] && __libvirt_ssh "$address" true >/dev/null 2>&1; then
      LIBVIRT_ADDRESS=$address
      return 0
    fi
    sleep 1
  done
  printf 'ERROR: %s did not accept SSH within %ss\n' "$vm" "$VM_BOOT_WAIT" >&2
  return 1
}
__libvirt_exec() {
  local vm=$1
  shift
  __libvirt_ssh "$LIBVIRT_ADDRESS" "$@"
}
__libvirt_push() {
  timeout "$VIRT_OP_TIMEOUT" scp -i "$SSH_KEY" -o BatchMode=yes -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null "$2" "$SSH_USER@$LIBVIRT_ADDRESS:$3"
}
__libvirt_cycle() {
  timeout "$VIRT_OP_TIMEOUT" virsh -c qemu:///system destroy "$1" >/dev/null 2>&1 || true
  timeout "$VIRT_OP_TIMEOUT" virsh -c qemu:///system start "$1"
}
__libvirt_delete() {
  local vm=$1 instances
  if ! instances=$(timeout 30 virsh -c qemu:///system list --all --name); then return 1; fi
  if ! printf '%s\n' "$instances" | grep -Fxq -- "$vm"; then return 0; fi
  timeout "$VIRT_OP_TIMEOUT" virsh -c qemu:///system destroy "$vm" >/dev/null 2>&1 || true
  timeout "$VIRT_OP_TIMEOUT" virsh -c qemu:///system undefine "$vm" --remove-all-storage --nvram
}

__vbox_port() { printf '%s' "$((20000 + (16#$(od -An -N2 -tx1 /dev/urandom | tr -d ' \n') % 40000)))"; }
__vbox_create() {
  local vm=$1 image=$2
  timeout "$VIRT_OP_TIMEOUT" VBoxManage import "$image" --vsys 0 --vmname "$vm" --cpus "$VIRT_CPUS" --memory "$VIRT_MEM_MB"
  timeout 30 VBoxManage modifyvm "$vm" --nic1 nat --natpf1 "ssh,tcp,127.0.0.1,${VBOX_PORT},,22" --vm-process-priority low
  if [ "${VIRT_SECUREBOOT:-default}" = off ]; then
    timeout 30 VBoxManage modifyvm "$vm" --firmware efi
    timeout 30 VBoxManage modifynvram "$vm" inituefivarstore
  fi
  timeout "$VIRT_OP_TIMEOUT" VBoxManage storagectl "$vm" --name cloudinit --add sata --controller IntelAhci
  timeout "$VIRT_OP_TIMEOUT" VBoxManage storageattach "$vm" --storagectl cloudinit --port 0 --device 0 --type dvddrive --medium "$RUN_DIR/cloud-init/seed.iso"
  timeout "$VIRT_OP_TIMEOUT" VBoxManage startvm "$vm" --type headless >/dev/null
}
__vbox_wait() {
  local vm=$1
  for _ in $(seq 1 "$VM_BOOT_WAIT"); do
    if timeout 15 ssh -i "$SSH_KEY" -p "$VBOX_PORT" -o BatchMode=yes -o StrictHostKeyChecking=no \
      -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 "$SSH_USER@127.0.0.1" true >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  printf 'ERROR: %s did not accept SSH within %ss\n' "$vm" "$VM_BOOT_WAIT" >&2
  return 1
}
__vbox_exec() {
  local vm=$1 command
  shift
  printf -v command '%q ' "$@"
  timeout "$VIRT_OP_TIMEOUT" ssh -i "$SSH_KEY" -p "$VBOX_PORT" -o BatchMode=yes \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "$SSH_USER@127.0.0.1" "$command"
}
__vbox_push() { timeout "$VIRT_OP_TIMEOUT" scp -i "$SSH_KEY" -P "$VBOX_PORT" -o BatchMode=yes \
  -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "$2" "$SSH_USER@127.0.0.1:$3"; }
__vbox_cycle() {
  timeout "$VIRT_OP_TIMEOUT" VBoxManage controlvm "$1" poweroff >/dev/null 2>&1 || true
  timeout "$VIRT_OP_TIMEOUT" VBoxManage startvm "$1" --type headless >/dev/null
}
__vbox_delete() {
  local vm=$1 instances
  if ! instances=$(timeout 30 VBoxManage list vms); then return 1; fi
  if ! printf '%s\n' "$instances" | sed -n 's/^"\(.*\)" .*/\1/p' | grep -Fxq -- "$vm"; then return 0; fi
  timeout "$VIRT_OP_TIMEOUT" VBoxManage controlvm "$vm" poweroff >/dev/null 2>&1 || true
  timeout "$VIRT_OP_TIMEOUT" VBoxManage unregistervm "$vm" --delete
}

__vm_create() { "__${BACKEND}_create" "$@"; }
__vm_wait() { "__${BACKEND}_wait" "$@"; }
__vm_exec() { "__${BACKEND}_exec" "$@"; }
__vm_push() { "__${BACKEND}_push" "$@"; }
__vm_cycle() { "__${BACKEND}_cycle" "$@"; }
__vm_delete() { "__${BACKEND}_delete" "$@"; }
__vm_absent() {
  local vm=$1
  case "$BACKEND" in
    incus) ! timeout 30 incus list --format csv -c n | rg -x -- "$vm" ;;
    libvirt) ! timeout 30 virsh -c qemu:///system list --all --name | rg -x -- "$vm" ;;
    virtualbox) ! timeout 30 VBoxManage list vms | sed -n 's/^"\(.*\)" .*/\1/p' | rg -x -- "$vm" ;;
  esac
}

__cleanup() {
  local status=$? vm
  trap - EXIT INT TERM
  for vm in "${VMS[@]}"; do
    if ! __vm_delete "$vm"; then
      printf 'ERROR: could not remove VM %s\n' "$vm" >&2
      status=1
    fi
  done
  if [ "$NETWORK_CREATED" -eq 1 ] && ! __incus_network_delete; then
    printf 'ERROR: could not remove Incus test network %s\n' "$INCUS_NETWORK" >&2
    status=1
  fi
  if [ -n "$RUN_DIR" ] && [ -d "$RUN_DIR" ] && ! rm -r -- "$RUN_DIR"; then status=1; fi
  exit "$status"
}
trap __cleanup EXIT INT TERM

if [ "$BACKEND" = incus ]; then
  timeout 60 incus network create "$INCUS_NETWORK"
  NETWORK_CREATED=1
fi

VBOX_PORT=$(__vbox_port)
mkdir -p "$BIN_DIR" "$GO_CACHE" "$GO_BUILD"
if [ "$BACKEND" = incus ]; then
  mkdir -p "$RUNS_DIR"
  chmod 0700 "$PROJECT_TMP_DIR" "$RUNS_DIR"
fi
mkdir -p "$RUN_DIR/bin"
# shellcheck disable=SC2016
timeout -k 30 "$DOCKER_TIMEOUT" docker run --rm --no-healthcheck --name "${PROJECT_NAME}-$(__random_suffix)" \
  --memory=8g --cpus=2 --cpu-shares=256 -v "$PROJECT_DIR:/app" -v "$RUN_DIR:/run-output" \
  -v "$GO_CACHE:/usr/local/share/go/pkg/mod" -v "$GO_BUILD:/usr/local/share/go/cache" \
  -w /app -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false -e GOMODCACHE=/usr/local/share/go/pkg/mod \
  -e GOCACHE=/usr/local/share/go/cache casjaysdev/go:latest sh -ec '
    go build -buildvcs=false -gcflags "all=-N -l" -o "/run-output/bin/$1" ./src
    if [ -d src/client ]; then go build -buildvcs=false -gcflags "all=-N -l" -o "/run-output/bin/$1-cli" ./src/client; fi
  ' sh "$PROJECT_NAME"
if [ -f "$RUN_DIR/bin/$PROJECT_NAME-cli" ]; then BIN_CLIENT=$RUN_DIR/bin/$PROJECT_NAME-cli; else BIN_CLIENT=''; fi

source "$PROJECT_DIR/tests/incus_guest.sh"

__remote() {
  local vm=$1 init=$2
  shift 2
  printf '%s\n' "$@" | __vm_exec "$vm" env INIT_MODE="$init" PROJECT_NAME="$PROJECT_NAME" \
    PROJECT_ORG="$PROJECT_ORG" INTERNAL_NAME="$INTERNAL_NAME" INTERNAL_ORG="$INTERNAL_ORG" \
    REQUIRE_OVERLAY="${REQUIRE_OVERLAY:-0}" TOR_WAIT="${TOR_WAIT:-300}" I2P_WAIT="${I2P_WAIT:-600}" bash -s
}

__run_mode() {
  local init=$1 image vm
  if [ "$init" = systemd ]; then image=$INCUS_IMAGE_SYSTEMD; else image=$INCUS_IMAGE_OPENRC; fi
  if [ "$BACKEND" = libvirt ]; then
    if [ "$init" = systemd ]; then image=$VIRT_IMAGE_SYSTEMD; else image=$VIRT_IMAGE_OPENRC; fi
  elif [ "$BACKEND" = virtualbox ]; then
    if [ "$init" = systemd ]; then image=$VIRT_IMAGE_SYSTEMD; else image=$VIRT_IMAGE_OPENRC; fi
  fi
  vm="${PROJECT_NAME}-$(__random_suffix)-${init}"
  VMS+=("$vm")
  printf '=== [%s] Creating VM %s on %s ===\n' "$init" "$vm" "$BACKEND"
  if ! __vm_create "$vm" "$image"; then
    printf 'ERROR: %s could not create a VM from %s\n' "$BACKEND" "$image" >&2
    return 69
  fi
  __vm_wait "$vm"
  __vm_exec "$vm" sh -c 'grep -qw -- hypervisor /proc/cpuinfo'
  __vm_exec "$vm" sh -c '! grep -qE -- "lxc|docker" /proc/1/cgroup'
  if [ "$init" = systemd ]; then
    __vm_exec "$vm" sh -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl jq file tor i2pd'
    __vm_exec "$vm" systemctl disable --now tor.service tor@default.service i2pd.service
  else
    __vm_exec "$vm" sh -c 'apk add --no-cache bash curl jq file tor i2pd tzdata ca-certificates'
    __vm_exec "$vm" sh -c '
      rc-service tor stop >/dev/null 2>&1 || true
      rc-service i2pd stop >/dev/null 2>&1 || true
      rc-update del tor default >/dev/null 2>&1 || true
      rc-update del i2pd default >/dev/null 2>&1 || true
    '
  fi
  __vm_push "$vm" "$RUN_DIR/bin/$PROJECT_NAME" /usr/local/bin/
  __vm_exec "$vm" chmod 0755 "/usr/local/bin/$PROJECT_NAME"
  if [ -n "$BIN_CLIENT" ]; then
    __vm_push "$vm" "$BIN_CLIENT" /usr/local/bin/
    __vm_exec "$vm" chmod 0755 "/usr/local/bin/${PROJECT_NAME}-cli"
  fi
  __remote "$vm" "$init" "$REMOTE_LIB" "$REMOTE_MAIN"
  printf '=== [%s] Cold power cycle ===\n' "$init"
  __vm_cycle "$vm"
  __vm_wait "$vm"
  __remote "$vm" "$init" "$REMOTE_LIB" "$REMOTE_AFTER"
  __vm_delete "$vm"
  __vm_absent "$vm" || {
    printf 'ERROR: VM %s remains after cleanup\n' "$vm" >&2
    return 1
  }
  VMS=()
  printf 'PASS: VM %s completed the shared Incus guest suite and cold power cycle\n' "$init"
}

for init in "${MODES[@]}"; do __run_mode "$init"; done
printf 'VM tests completed successfully for %s with script version %s\n' "$BACKEND" "$VERSION"
