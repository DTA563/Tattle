#!/bin/sh
set -eu

REPO="DTA563/Tattle"
INSTALL_DIR="${TATTLE_INSTALL_DIR:-$HOME/.local/bin}"

OS="$(uname -s)"
ARCH="$(uname -m)"
case "${OS}_${ARCH}" in
  Linux_x86_64)
    TARGET="x86_64-unknown-linux-gnu"
    LIB_FILE="libtattle_linux_env_preload.so"
    ;;
  Linux_aarch64|Linux_arm64)
    TARGET="aarch64-unknown-linux-gnu"
    LIB_FILE="libtattle_linux_env_preload.so"
    ;;
  Darwin_arm64|Darwin_aarch64)
    TARGET="aarch64-apple-darwin"
    LIB_FILE="libtattle_macos_preload.dylib"
    ;;
  *)
    echo "tattle install: unsupported platform: ${OS} ${ARCH}" >&2
    exit 1
    ;;
esac

if [ -n "${TATTLE_VERSION:-}" ]; then
  TAG="${TATTLE_VERSION}"
else
  TAG="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
fi

if [ -z "${TAG}" ]; then
  echo "tattle install: failed to determine latest release tag" >&2
  exit 1
fi

ARCHIVE="tattle-${TAG}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "Downloading ${ARCHIVE}..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

EXPECTED="$(awk -v f="${ARCHIVE}" '$2 == f { print $1 }' "${TMP_DIR}/SHA256SUMS.txt")"
if [ -z "${EXPECTED}" ]; then
  echo "tattle install: checksum for ${ARCHIVE} not found in SHA256SUMS.txt" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
else
  ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
fi

if [ "${EXPECTED}" != "${ACTUAL}" ]; then
  echo "tattle install: SHA-256 mismatch for ${ARCHIVE}" >&2
  echo "  expected: ${EXPECTED}" >&2
  echo "  actual:   ${ACTUAL}" >&2
  exit 1
fi

mkdir -p "${INSTALL_DIR}"
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}"
cp "${TMP_DIR}/tattle" "${INSTALL_DIR}/tattle"
cp "${TMP_DIR}/${LIB_FILE}" "${INSTALL_DIR}/${LIB_FILE}"
chmod +x "${INSTALL_DIR}/tattle"

echo "Installed Tattle ${TAG} (verified SHA-256) to ${INSTALL_DIR}"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Add ${INSTALL_DIR} to your PATH:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
