#!/usr/bin/env sh
# SilkGate Linux static binary installer (`https://silkgate.io/install.sh`)
# Usage:
#   curl -fsSL https://silkgate.io/install.sh | sudo sh

set -eu

BASE_URL="${SILKGATE_DOWNLOAD_BASE:-https://silkgate.io/downloads}"
BIN_DIR="${SILKGATE_BIN_DIR:-/usr/local/bin}"
CONF_DIR="/etc/silkgate"
DATA_DIR="/var/lib/silkgate/data"

log() {
  printf '%s\n' "==> [silkgate] $*"
}

fail() {
  printf '%s\n' "error: $*" >&2
  exit 1
}

OS="$(uname -s 2>/dev/null || echo unknown)"
[ "$OS" = "Linux" ] || fail "prebuilt binary packages currently target Linux (detected: $OS)"

RAW_ARCH="$(uname -m 2>/dev/null || echo unknown)"
case "$RAW_ARCH" in
  x86_64|amd64)
    PKG_ARCH="linux-x86_64"
    ;;
  aarch64|arm64)
    PKG_ARCH="linux-arm64"
    ;;
  *)
    fail "unsupported CPU architecture: $RAW_ARCH (supported: x86_64, aarch64)"
    ;;
esac

ARCHIVE="silkgate-${PKG_ARCH}.tar.gz"
TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

fetch_file() {
  url="$1"
  out="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$out"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$out" "$url"
  else
    fail "either curl or wget is required to download SilkGate"
  fi
}

log "Downloading ${ARCHIVE} from ${BASE_URL} ..."
fetch_file "${BASE_URL}/${ARCHIVE}" "${TMP_DIR}/${ARCHIVE}"
fetch_file "${BASE_URL}/SHA256SUMS" "${TMP_DIR}/SHA256SUMS"

EXPECTED_SUM="$(awk -v f="$ARCHIVE" '$2 == f || $2 == ("*" f) { print $1; exit }' "${TMP_DIR}/SHA256SUMS")"
[ -n "$EXPECTED_SUM" ] || fail "checksum entry for ${ARCHIVE} missing from SHA256SUMS"

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SUM="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SUM="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{ print $1 }')"
else
  fail "sha256sum (or shasum) is required to verify binary integrity"
fi

[ "$ACTUAL_SUM" = "$EXPECTED_SUM" ] || fail "SHA-256 mismatch for ${ARCHIVE} (expected ${EXPECTED_SUM}, got ${ACTUAL_SUM})"
log "SHA-256 checksum verified (${ACTUAL_SUM})."

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"

mkdir -p "$BIN_DIR"
install -m 0755 "${TMP_DIR}/silkgate" "${BIN_DIR}/silkgate"
log "Installed binary to ${BIN_DIR}/silkgate ($("${BIN_DIR}/silkgate" version))"

if [ "$(id -u)" -eq 0 ]; then
  if ! id -u silkgate >/dev/null 2>&1; then
    if command -v useradd >/dev/null 2>&1; then
      useradd --system --home-dir /var/lib/silkgate --no-create-home --shell /usr/sbin/nologin silkgate 2>/dev/null || \
        useradd --system --home-dir /var/lib/silkgate --no-create-home --shell /sbin/nologin silkgate
    elif command -v adduser >/dev/null 2>&1; then
      adduser -S -D -H -h /var/lib/silkgate -s /sbin/nologin silkgate
    fi
  fi

  SG_OWNER="root"
  SG_GROUP="root"
  if id -u silkgate >/dev/null 2>&1; then
    SG_OWNER="silkgate"
    SG_GROUP="silkgate"
  fi

  install -d -m 0750 -o "$SG_OWNER" -g "$SG_GROUP" "$CONF_DIR" /var/lib/silkgate
  install -d -m 0700 -o "$SG_OWNER" -g "$SG_GROUP" "$DATA_DIR"

  if [ ! -f "${CONF_DIR}/silkgate.toml" ]; then
    sed 's|\./data/|/var/lib/silkgate/data/|g' "${TMP_DIR}/silkgate.example.toml" > "${TMP_DIR}/silkgate.installed.toml"
    install -m 0640 -o "$SG_OWNER" -g "$SG_GROUP" "${TMP_DIR}/silkgate.installed.toml" "${CONF_DIR}/silkgate.toml"
    log "Created starter config at ${CONF_DIR}/silkgate.toml (default: protection_mode = \"observe\")"
  else
    log "Preserved existing config at ${CONF_DIR}/silkgate.toml"
  fi

  if [ -d /etc/systemd/system ] && [ -f "${TMP_DIR}/silkgate.service" ]; then
    sed "s|/usr/local/bin/silkgate|${BIN_DIR}/silkgate|g" "${TMP_DIR}/silkgate.service" > "${TMP_DIR}/silkgate.installed.service"
    install -m 0644 "${TMP_DIR}/silkgate.installed.service" /etc/systemd/system/silkgate.service
    if command -v systemctl >/dev/null 2>&1; then
      systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    log "Installed systemd unit at /etc/systemd/system/silkgate.service"
  fi

  printf '\n%s\n' "Next steps:"
  printf '%s\n' "  1. Point target to your origin in /etc/silkgate/silkgate.toml (default: http://127.0.0.1:3000)"
  printf '%s\n' "  2. Validate config : sudo -u ${SG_OWNER} silkgate check --config /etc/silkgate/silkgate.toml"
  printf '%s\n' "  3. Start service   : sudo systemctl enable --now silkgate"
  printf '%s\n' "  4. Console URL & sgadmin password (first run): sudo journalctl -u silkgate -n 30 --no-pager"
  printf '%s\n' "  5. Sign in to the Web Console to manage routes, GeoIP and policies visually (0ms hot reload)."
else
  if [ ! -f "./silkgate.toml" ] && [ -f "${TMP_DIR}/silkgate.example.toml" ]; then
    install -m 0600 "${TMP_DIR}/silkgate.example.toml" "./silkgate.toml"
    log "Created starter config at ./silkgate.toml (default: protection_mode = \"observe\")"
  fi
  printf '\n%s\n' "Binary installed without root service setup. Run with:"
  printf '%s\n' "  ${BIN_DIR}/silkgate check --config ./silkgate.toml && ${BIN_DIR}/silkgate serve --config ./silkgate.toml"
fi
