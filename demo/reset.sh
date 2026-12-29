#!/usr/bin/env bash
# Reset the 3 demo VMs (cela-1, cela-2, cela-3) and local VHS demo state between takes.
# WARNING: wipes all Cela data (/var/lib/cela, /run/cela, /etc/cela/secrets.key) on all 3 VMs.
set -euo pipefail

NODES=(192.168.7.69 192.168.7.74 192.168.7.75)
DEMO_DIR="${HOME}/.config/cela-demo"
DEMO_HOME="/tmp/cela-demo/home"
DEMO_OUT="/tmp/cela-demo/out"
DEMO_PORT=8088
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new)

die() { echo "error: $*" >&2; exit 1; }

for node in "${NODES[@]}"; do
  ssh "${SSH_OPTS[@]}" "root@${node}" true ||
    die "cannot ssh to root@${node}"
done

python3 -c '
import socket, sys
s = socket.socket()
try:
    s.bind(("127.0.0.1", int(sys.argv[1])))
except OSError:
    sys.exit(1)
finally:
    s.close()
' "$DEMO_PORT" || die "local port 127.0.0.1:${DEMO_PORT} is already in use"

S3_FILE="${DEMO_DIR}/s3.txt"
LITELLM_FILE="${DEMO_DIR}/litellm.txt"
[ -f "$S3_FILE" ] || die "missing ${S3_FILE} (2 lines: MinIO access key, then secret key)"
[ -f "$LITELLM_FILE" ] || die "missing ${LITELLM_FILE} (1 line: Bearer sk-...)"

s3_lines="$(grep -c '[^[:space:]]' "$S3_FILE" || true)"
[ "$s3_lines" -ge 2 ] || die "${S3_FILE} must contain at least 2 non-empty lines (access key, secret key)"
llm_lines="$(grep -c '[^[:space:]]' "$LITELLM_FILE" || true)"
[ "$llm_lines" -ge 1 ] || die "${LITELLM_FILE} must contain a non-empty line (Bearer sk-...)"
if ! grep -q '^Bearer ' "$LITELLM_FILE"; then
  echo "warn: ${LITELLM_FILE} does not start with 'Bearer ' (cela sends the header value verbatim)" >&2
fi

# Delete chat-agent while the previous cluster is still up so its S3 archives are cleaned up.
OLD_CFG="${DEMO_HOME}/.config/cela/config.yaml"
if [ -f "$OLD_CFG" ]; then
  CELA_BIN=""
  if [ -x "${DEMO_HOME}/.local/bin/cela" ]; then
    CELA_BIN="${DEMO_HOME}/.local/bin/cela"
  elif [ -x "${HOME}/.local/bin/cela" ]; then
    CELA_BIN="${HOME}/.local/bin/cela"
  elif command -v cela >/dev/null 2>&1; then
    CELA_BIN="$(command -v cela)"
  fi
  if [ -n "$CELA_BIN" ]; then
    CELA_CONFIG="$OLD_CFG" "$CELA_BIN" delete chat-agent >/dev/null 2>&1 || true
  fi
fi

# Match `cela init --reset`, plus remove any leftover demo-mock drop-in.
for node in "${NODES[@]}"; do
  echo "wiping ${node}..."
  ssh "${SSH_OPTS[@]}" "root@${node}" \
    'systemctl stop cela-sandbox.service cela.service 2>/dev/null || true; rm -rf /var/lib/cela /run/cela /etc/cela/secrets.key /etc/systemd/system/cela.service.d/demo-mock.conf; systemctl daemon-reload'
done

rm -rf "$DEMO_HOME"
mkdir -p "$DEMO_OUT"

echo "Reset complete. Run: vhs demo/demo.tape"
