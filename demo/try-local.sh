#!/usr/bin/env bash
# Try Cela on one local Lima VM (macOS 15+ on Apple M3 or newer).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VM=cela-1

usage() {
  cat <<USAGE
usage: ./demo/try-local.sh            create a local node in the Lima VM $VM
       ./demo/try-local.sh --destroy  delete the VM

environment:
  CELA_BIN        cela CLI (default: cela on PATH, then ./cela)
  CELA_LINUX_BIN  local Linux node binary, passed as --binary
  CELA_VERSION    release version of the node binary, passed as --version
  CELA_BASE_URL   release download URL, passed as --base-url
  CELA_CONFIG     config file to write (default: ~/.config/cela/config.yaml)

A released cela downloads its matching node binary. A cela built from source
needs CELA_LINUX_BIN, CELA_VERSION, or CELA_BASE_URL.
USAGE
}

die() { echo "error: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "$1 not found${2:+ ($2)}"; }

# Prints the VM status, or nothing if it does not exist.
vm_status() {
  limactl list --format '{{.Name}} {{.Status}}' 2>/dev/null | awk -v n="$VM" '$1 == n {print $2}'
}

# --workdir / because the host's working directory is not mounted in the VM.
vm_run() { limactl shell --workdir / "$VM" "$@"; }

# Skips Lima's own 192.168.5.0/24 user-mode network, which only its VM can reach.
vm_ip() {
  vm_run hostname -I | tr ' ' '\n' |
    awk '/^[0-9]+(\.[0-9]+)+$/ && !/^127\./ && !/^192\.168\.5\./ && !ip {ip = $0} END {print ip}'
}

start_vm() {
  local ip
  case "$(vm_status)" in
    Running) echo "$VM is already running" ;;
    "")
      limactl start --tty=false --name="$VM" "$SCRIPT_DIR/lima.yaml" ||
        die "could not start $VM (nested virtualization needs an Apple M3 or newer and macOS 15+)"
      # A new VM can reuse a deleted VM's IP, so drop that IP's old host key.
      ip="$(vm_ip)"
      if [ -n "$ip" ]; then ssh-keygen -R "$ip" >/dev/null 2>&1 || true; fi
      ;;
    *) limactl start --tty=false "$VM" || die "could not start $VM" ;;
  esac
}

destroy() {
  need limactl
  if [ -n "$(vm_status)" ]; then limactl delete -f "$VM"; fi
}

case "${1:-}" in
  "") ;;
  --destroy) destroy; exit ;;
  -h|--help) usage; exit ;;
  *) usage >&2; exit 2 ;;
esac

[ "$(uname -s)" = Darwin ] || die "demo/lima.yaml uses Apple's vz driver; on Linux run cela init against a VM with /dev/kvm"
need limactl "brew install lima"

if [ -z "${CELA_BIN:-}" ]; then
  if command -v cela >/dev/null 2>&1; then CELA_BIN=cela
  elif [ -x ./cela ]; then CELA_BIN=./cela
  else die "cela not found; install it, build ./cela, or set CELA_BIN"
  fi
fi
need "$CELA_BIN"

start_vm

# cela init calls plain ssh, so offer Lima's key through an agent that lives only as long as this script.
LIMA_KEY="${LIMA_HOME:-$HOME/.lima}/_config/user"
eval "$(ssh-agent -s)" >/dev/null
trap 'ssh-agent -k >/dev/null' EXIT
ssh-add -q "$LIMA_KEY"

IP="$(vm_ip)"
[ -n "$IP" ] || die "$VM has no vzNAT IP"
TARGET="$(vm_run id -un)@$IP"
ssh -o BatchMode=yes -o ConnectTimeout=3 -o StrictHostKeyChecking=accept-new "$TARGET" true ||
  die "cannot ssh to $TARGET; if ~/.ssh/config sets IdentityAgent or IdentitiesOnly, add 'IdentityFile $LIMA_KEY' for host $IP"

INIT_ARGS=(init)
if [ -n "${CELA_LINUX_BIN:-}" ]; then INIT_ARGS+=(--binary "$CELA_LINUX_BIN"); fi
if [ -n "${CELA_VERSION:-}" ]; then INIT_ARGS+=(--version "$CELA_VERSION"); fi
if [ -n "${CELA_BASE_URL:-}" ]; then INIT_ARGS+=(--base-url "$CELA_BASE_URL"); fi
"$CELA_BIN" "${INIT_ARGS[@]}" "$TARGET"

echo "Next: ${CELA_BIN} demo"
