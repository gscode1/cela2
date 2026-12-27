#!/usr/bin/env bash
# Try Cela on local Lima VMs (macOS 15+ on Apple M3 or newer).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ALL_VMS=(cela-1 cela-2 cela-3)
MINIO_NAME=cela-minio
MINIO_USER=celaadmin
MINIO_PASSWORD=celapassword123
BUCKET=cela-state

usage() {
  cat <<USAGE
usage: ./demo/try-local.sh [1|3]      create 1 (default) or 3 local nodes
       ./demo/try-local.sh --destroy  delete the VMs and the ${MINIO_NAME} container

Run --destroy before switching between 1 and 3 nodes.

environment:
  CELA_BIN        cela CLI (default: cela on PATH, then ./cela)
  CELA_LINUX_BIN  local Linux node binary, passed as --binary
  CELA_BASE_URL   release download URL, passed as --base-url
  CELA_CONFIG     config file to write (default: ~/.config/cela/config.yaml)
USAGE
}

die() { echo "error: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "$1 not found${2:+ ($2)}"; }

# Prints the instance status, or nothing if it does not exist.
vm_status() {
  limactl list --format '{{.Name}} {{.Status}}' 2>/dev/null | awk -v n="$1" '$1 == n {print $2}'
}

# --workdir / because the host's working directory is not mounted in the VM.
vm_run() { local vm="$1"; shift; limactl shell --workdir / "$vm" "$@"; }

minio_exists() { docker container inspect "$MINIO_NAME" >/dev/null 2>&1; }

destroy() {
  need limactl
  local vm
  for vm in "${ALL_VMS[@]}"; do
    if [ -n "$(vm_status "$vm")" ]; then limactl delete -f "$vm"; fi
  done
  if command -v docker >/dev/null 2>&1 && minio_exists; then
    docker rm -f "$MINIO_NAME"
  fi
}

# Skips Lima's own 192.168.5.0/24 user-mode network, which only its VM can reach.
vm_ip() {
  vm_run "$1" hostname -I | tr ' ' '\n' |
    awk '/^[0-9]+(\.[0-9]+)+$/ && !/^127\./ && !/^192\.168\.5\./ && !ip {ip = $0} END {print ip}'
}

start_vm() {
  local vm="$1" ip
  case "$(vm_status "$vm")" in
    Running) echo "$vm is already running" ;;
    "")
      limactl start --tty=false --name="$vm" "$SCRIPT_DIR/lima.yaml" ||
        die "could not start $vm (nested virtualization needs an Apple M3 or newer and macOS 15+)"
      # A new VM can reuse a deleted VM's IP, so drop that IP's old host key.
      ip="$(vm_ip "$vm")"
      if [ -n "$ip" ]; then ssh-keygen -R "$ip" >/dev/null 2>&1 || true; fi
      ;;
    *) limactl start --tty=false "$vm" || die "could not start $vm" ;;
  esac
}

start_minio() {
  if minio_exists; then
    docker start "$MINIO_NAME" >/dev/null
  else
    docker run -d --name "$MINIO_NAME" -p 0.0.0.0:9000:9000 \
      -e MINIO_ROOT_USER="$MINIO_USER" -e MINIO_ROOT_PASSWORD="$MINIO_PASSWORD" \
      minio/minio:latest server /data >/dev/null
  fi

  echo "waiting for MinIO..."
  local i
  for ((i = 0; i < 30; i++)); do
    if curl -fsS -m 2 http://127.0.0.1:9000/minio/health/ready >/dev/null 2>&1; then return; fi
    sleep 1
  done
  die "MinIO is not ready (see: docker logs $MINIO_NAME)"
}

create_bucket() {
  S3_USER="$MINIO_USER" S3_PASSWORD="$MINIO_PASSWORD" python3 - 127.0.0.1:9000 "$BUCKET" <<'PY'
import datetime, hashlib, hmac, os, sys, urllib.error, urllib.request

host, bucket = sys.argv[1:]
user, password = os.environ["S3_USER"], os.environ["S3_PASSWORD"]
now = datetime.datetime.now(datetime.timezone.utc)
stamp, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
body_hash = hashlib.sha256(b"").hexdigest()
scope = f"{day}/us-east-1/s3/aws4_request"
signed = "host;x-amz-content-sha256;x-amz-date"
request = (
    f"PUT\n/{bucket}\n\nhost:{host}\nx-amz-content-sha256:{body_hash}\n"
    f"x-amz-date:{stamp}\n\n{signed}\n{body_hash}"
)
to_sign = f"AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{hashlib.sha256(request.encode()).hexdigest()}"
key = ("AWS4" + password).encode()
for part in (day, "us-east-1", "s3", "aws4_request"):
    key = hmac.new(key, part.encode(), hashlib.sha256).digest()
signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
headers = {
    "x-amz-content-sha256": body_hash,
    "x-amz-date": stamp,
    "Authorization": f"AWS4-HMAC-SHA256 Credential={user}/{scope}, SignedHeaders={signed}, Signature={signature}",
}
try:
    urllib.request.urlopen(
        urllib.request.Request(f"http://{host}/{bucket}", method="PUT", headers=headers), timeout=10
    )
except urllib.error.HTTPError as e:
    body = e.read().decode(errors="replace")
    if "BucketAlreadyOwnedByYou" not in body:
        sys.exit(f"create bucket {bucket}: HTTP {e.code}: {body}")
PY
}

case "${1:-1}" in
  1|3) MODE="${1:-1}" ;;
  --destroy) destroy; exit ;;
  -h|--help) usage; exit ;;
  *) usage >&2; exit 2 ;;
esac

[ "$(uname -s)" = Darwin ] || die "demo/lima.yaml uses Apple's vz driver; on Linux run cela init against a VM with /dev/kvm"
need limactl "brew install lima"
if [ "$MODE" = 3 ]; then
  need docker
  need python3
fi

if [ -z "${CELA_BIN:-}" ]; then
  if command -v cela >/dev/null 2>&1; then CELA_BIN=cela
  elif [ -x ./cela ]; then CELA_BIN=./cela
  else die "cela not found; install it, build ./cela, or set CELA_BIN"
  fi
fi
need "$CELA_BIN"

VMS=("${ALL_VMS[@]:0:MODE}")
for vm in "${VMS[@]}"; do start_vm "$vm"; done

# cela init calls plain ssh, so offer Lima's key through an agent that lives only as long as this script.
LIMA_KEY="${LIMA_HOME:-$HOME/.lima}/_config/user"
eval "$(ssh-agent -s)" >/dev/null
trap 'ssh-agent -k >/dev/null' EXIT
ssh-add -q "$LIMA_KEY"

TARGETS=()
for vm in "${VMS[@]}"; do
  ip="$(vm_ip "$vm")"
  [ -n "$ip" ] || die "$vm has no vzNAT IP"
  target="$(vm_run "$vm" id -un)@$ip"
  ssh -o BatchMode=yes -o ConnectTimeout=3 -o StrictHostKeyChecking=accept-new "$target" true ||
    die "cannot ssh to $target; if ~/.ssh/config sets IdentityAgent or IdentitiesOnly, add 'IdentityFile $LIMA_KEY' for host $ip"
  TARGETS+=("$target")
done

if [ "$MODE" = 3 ]; then
  start_minio
  create_bucket
  # The vzNAT gateway is this Mac, as seen from the VMs.
  HOST_IP="$(vm_run cela-1 ip -4 route show default | awk '$3 !~ /^192\.168\.5\./ && !ip {ip = $3} END {print ip}')"
  [ -n "$HOST_IP" ] || die "cannot find the host IP from cela-1"
  S3_ENDPOINT="http://$HOST_IP:9000"
  vm_run cela-1 curl -fsS -m 5 "$S3_ENDPOINT/minio/health/ready" >/dev/null ||
    die "cela-1 cannot reach MinIO at $S3_ENDPOINT (check the macOS firewall)"
fi

INIT_ARGS=(init)
if [ -n "${CELA_LINUX_BIN:-}" ]; then INIT_ARGS+=(--binary "$CELA_LINUX_BIN"); fi
if [ -n "${CELA_BASE_URL:-}" ]; then INIT_ARGS+=(--base-url "$CELA_BASE_URL"); fi
"$CELA_BIN" "${INIT_ARGS[@]}" "${TARGETS[@]}"

if [ "$MODE" = 3 ]; then
  printf '%s\n%s\n' "$MINIO_USER" "$MINIO_PASSWORD" |
    "$CELA_BIN" s3 set --endpoint "$S3_ENDPOINT" --bucket "$BUCKET"
fi

echo "Next: ${CELA_BIN} demo"
