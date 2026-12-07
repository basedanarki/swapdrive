#!/usr/bin/env sh
set -eu

REPO="basedanarki/swapdrive"
BIN="swapdrive"
INSTALL_DIR="${SWAPDRIVE_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${SWAPDRIVE_VERSION:-latest}"

need_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "error: required command '$1' not found" >&2
        exit 1
    fi
}

need_cmd curl
need_cmd tar
need_cmd uname

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
    Darwin)
        case "$ARCH" in
            arm64|aarch64) TARGET="aarch64-apple-darwin" ;;
            x86_64)        TARGET="x86_64-apple-darwin" ;;
            *)
                echo "error: unsupported macOS architecture: $ARCH" >&2
                exit 1
                ;;
        esac
        ;;
    Linux)
        case "$ARCH" in
            x86_64|amd64)  TARGET="x86_64-unknown-linux-gnu" ;;
            arm64|aarch64) TARGET="aarch64-unknown-linux-gnu" ;;
            *)
                echo "error: unsupported Linux architecture: $ARCH" >&2
                exit 1
                ;;
        esac
        ;;
    *)
        echo "error: unsupported operating system: $OS" >&2
        exit 1
        ;;
esac

if [ "$VERSION" = "latest" ]; then
    FINAL_URL="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")"
    TAG="${FINAL_URL##*/}"
    case "$TAG" in
        v*) ;;
        *)
            echo "error: could not resolve latest release tag from ${FINAL_URL}" >&2
            exit 1
            ;;
    esac
else
    case "$VERSION" in
        v*) TAG="$VERSION" ;;
        *)  TAG="v${VERSION}" ;;
    esac
fi

ARCHIVE="${BIN}-${TAG}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT INT TERM

echo "Downloading ${BIN} ${TAG} (${TARGET})..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMPDIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMPDIR}/SHA256SUMS.txt"

EXPECTED_SHA="$(awk -v f="$ARCHIVE" '$2 == f || $2 == "*"f { print $1; exit }' "${TMPDIR}/SHA256SUMS.txt")"
if [ -z "$EXPECTED_SHA" ]; then
    echo "error: checksum entry for ${ARCHIVE} not found in SHA256SUMS.txt" >&2
    exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL_SHA="$(sha256sum "${TMPDIR}/${ARCHIVE}" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
    ACTUAL_SHA="$(shasum -a 256 "${TMPDIR}/${ARCHIVE}" | awk '{ print $1 }')"
else
    echo "error: neither sha256sum nor shasum found to verify download" >&2
    exit 1
fi

if [ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]; then
    echo "error: SHA-256 mismatch for ${ARCHIVE}" >&2
    echo "  expected: ${EXPECTED_SHA}" >&2
    echo "  actual:   ${ACTUAL_SHA}" >&2
    exit 1
fi

tar -xzf "${TMPDIR}/${ARCHIVE}" -C "$TMPDIR"

SRC_BIN="${TMPDIR}/${BIN}-${TAG}-${TARGET}/${BIN}"
if [ ! -f "$SRC_BIN" ]; then
    echo "error: expected binary missing inside archive: ${SRC_BIN}" >&2
    exit 1
fi

mkdir -p "$INSTALL_DIR"
chmod +x "$SRC_BIN"
mv -f "$SRC_BIN" "${INSTALL_DIR}/${BIN}"

echo "Installed $("${INSTALL_DIR}/${BIN}" --version) to ${INSTALL_DIR}/${BIN}"

case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
        echo "Add ${INSTALL_DIR} to your PATH:"
        echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
        ;;
esac
