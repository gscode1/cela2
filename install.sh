#!/bin/sh
set -eu

VERSION="${CELA_VERSION:-v0.1.0-alpha.2}"
REPO="${CELA_REPO:-gscode1/cela2}"
BASE_URL="${CELA_BASE_URL:-https://github.com/${REPO}/releases/download/${VERSION}}"
INSTALL_DIR="${CELA_INSTALL_DIR:-${HOME}/.local/bin}"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$OS" in
  darwin|linux) ;;
  *) echo "unsupported OS: $OS" >&2; exit 1 ;;
esac

ARCH="$(uname -m)"
case "$ARCH" in
  arm64|aarch64) ARCH="arm64" ;;
  x86_64|amd64)  ARCH="amd64" ;;
  *) echo "unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

BIN_NAME="cela-${OS}-${ARCH}"
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

echo "Downloading ${BIN_NAME} (${VERSION})..."
if [ -t 2 ]; then
  curl -fL --progress-bar "${BASE_URL}/${BIN_NAME}" -o "${TMPDIR}/${BIN_NAME}"
else
  curl -fsSL "${BASE_URL}/${BIN_NAME}" -o "${TMPDIR}/${BIN_NAME}"
fi
curl -fsSL "${BASE_URL}/SHA256SUMS" -o "${TMPDIR}/SHA256SUMS"

EXPECTED="$(awk -v name="$BIN_NAME" '$2 == name || $2 == "*" name {print $1}' "${TMPDIR}/SHA256SUMS" | head -n 1)"
if [ -z "$EXPECTED" ]; then
  echo "checksum entry not found for ${BIN_NAME} in SHA256SUMS" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMPDIR}/${BIN_NAME}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "${TMPDIR}/${BIN_NAME}" | awk '{print $1}')"
else
  echo "sha256sum or shasum is required to verify download" >&2
  exit 1
fi

if [ "$ACTUAL" != "$EXPECTED" ]; then
  echo "checksum mismatch for ${BIN_NAME}: expected ${EXPECTED}, got ${ACTUAL}" >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR"
chmod 0755 "${TMPDIR}/${BIN_NAME}"
mv "${TMPDIR}/${BIN_NAME}" "${INSTALL_DIR}/cela"
echo "Installed cela (${VERSION}, ${OS}/${ARCH}) to ${INSTALL_DIR}/cela"

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    {
      echo
      echo "warning: ${INSTALL_DIR} is not on your PATH. Run this, and add it to ~/.zshrc or ~/.bashrc:"
      echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
      echo
    } >&2
    ;;
esac

echo "Next: cela init root@<vm-ip> && cela demo"
