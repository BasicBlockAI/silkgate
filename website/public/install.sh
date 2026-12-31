#!/usr/bin/env sh
# SilkGate Linux static binary installer & zero-loss updater (`https://silkgate.io/install.sh`)
# Usage (install or upgrade in place):
#   curl -fsSL https://silkgate.io/install.sh | sudo sh

set -eu

BASE_URL="${SILKGATE_DOWNLOAD_BASE:-https://silkgate.io/downloads}"
BIN_DIR="${SILKGATE_BIN_DIR:-/usr/local/bin}"
CONF_DIR="${SILKGATE_CONF_DIR:-/etc/silkgate}"
DATA_DIR="${SILKGATE_DATA_DIR:-/var/lib/silkgate/data}"
SYSTEMD_DIR="${SILKGATE_SYSTEMD_DIR:-/etc/systemd/system}"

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
STAGED_NEW_BIN=""
cleanup() {
  if [ -n "$STAGED_NEW_BIN" ] && [ -f "$STAGED_NEW_BIN" ]; then
    rm -f "$STAGED_NEW_BIN"
  fi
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
TARGET_BIN="${BIN_DIR}/silkgate"
PREV_BIN="${BIN_DIR}/silkgate.prev"
OLD_VERSION=""
HAD_PREV_BIN=0

if [ -x "$TARGET_BIN" ]; then
  OLD_VERSION="$("$TARGET_BIN" version 2>/dev/null || echo "previous")"
  STAGED_PREV="${BIN_DIR}/.silkgate.prev.$$"
  cp -p "$TARGET_BIN" "$STAGED_PREV"
  chmod 0755 "$STAGED_PREV"
  mv -f "$STAGED_PREV" "$PREV_BIN"
  HAD_PREV_BIN=1
fi

# Stage inside BIN_DIR and atomically rename to avoid Linux ETXTBSY ("Text file busy") on live upgrades.
STAGED_NEW_BIN="${BIN_DIR}/.silkgate.new.$$"
install -m 0755 "${TMP_DIR}/silkgate" "$STAGED_NEW_BIN"
mv -f "$STAGED_NEW_BIN" "$TARGET_BIN"
STAGED_NEW_BIN=""
NEW_VERSION="$("$TARGET_BIN" version)"

if [ "$HAD_PREV_BIN" -eq 1 ]; then
  log "Updated binary at ${TARGET_BIN} (${OLD_VERSION} -> ${NEW_VERSION}; backup saved at ${PREV_BIN})"
else
  log "Installed binary to ${TARGET_BIN} (${NEW_VERSION})"
fi

run_config_check() {
  owner_user="$1"
  cfg_path="$2"
  if [ "$owner_user" != "root" ] && command -v runuser >/dev/null 2>&1; then
    runuser -u "$owner_user" -- "$TARGET_BIN" check --config "$cfg_path"
  elif [ "$owner_user" != "root" ] && command -v su >/dev/null 2>&1; then
    su -s /bin/sh "$owner_user" -c "\"$TARGET_BIN\" check --config \"$cfg_path\""
  else
    "$TARGET_BIN" check --config "$cfg_path"
  fi
}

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

  DATA_PARENT="$(dirname "$DATA_DIR")"
  install -d -m 0750 -o "$SG_OWNER" -g "$SG_GROUP" "$CONF_DIR" "$DATA_PARENT"
  install -d -m 0700 -o "$SG_OWNER" -g "$SG_GROUP" "$DATA_DIR"

  CONF_FILE="${CONF_DIR}/silkgate.toml"
  IS_UPGRADE=0
  if [ -f "$CONF_FILE" ]; then
    IS_UPGRADE=1
    log "Preserved existing config at ${CONF_FILE} (credentials, master.key, trends, and GeoIP data untouched)"
  else
    sed "s|\\./data/|${DATA_DIR}/|g" "${TMP_DIR}/silkgate.example.toml" > "${TMP_DIR}/silkgate.installed.toml"
    install -m 0640 -o "$SG_OWNER" -g "$SG_GROUP" "${TMP_DIR}/silkgate.installed.toml" "$CONF_FILE"
    log "Created starter config at ${CONF_FILE} (default: protection_mode = \"observe\")"
  fi

  if [ -d "$SYSTEMD_DIR" ] && [ -f "${TMP_DIR}/silkgate.service" ]; then
    sed \
      -e "s|/usr/local/bin/silkgate|${TARGET_BIN}|g" \
      -e "s|/etc/silkgate|${CONF_DIR}|g" \
      -e "s|/var/lib/silkgate|${DATA_PARENT}|g" \
      "${TMP_DIR}/silkgate.service" > "${TMP_DIR}/silkgate.installed.service"
    install -m 0644 "${TMP_DIR}/silkgate.installed.service" "${SYSTEMD_DIR}/silkgate.service"
    if command -v systemctl >/dev/null 2>&1; then
      systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    log "Installed systemd unit at ${SYSTEMD_DIR}/silkgate.service"
  fi

  if [ "$IS_UPGRADE" -eq 1 ]; then
    log "Validating existing configuration against ${NEW_VERSION} ..."
    if ! run_config_check "$SG_OWNER" "$CONF_FILE"; then
      if [ "$HAD_PREV_BIN" -eq 1 ] && [ -x "$PREV_BIN" ]; then
        STAGED_RESTORE="${BIN_DIR}/.silkgate.restore.$$"
        cp -p "$PREV_BIN" "$STAGED_RESTORE"
        chmod 0755 "$STAGED_RESTORE"
        mv -f "$STAGED_RESTORE" "$TARGET_BIN"
        log "Rolled back ${TARGET_BIN} to ${OLD_VERSION}; running service was NOT restarted."
      fi
      fail "configuration check failed under ${NEW_VERSION}; fix ${CONF_FILE} before upgrading"
    fi

    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet silkgate 2>/dev/null; then
      log "Restarting running silkgate.service ..."
      if ! systemctl restart silkgate || ! systemctl is-active --quiet silkgate; then
        printf '\n%s\n' "warning: silkgate.service failed to restart cleanly. Check logs with:" >&2
        printf '%s\n' "  sudo journalctl -u silkgate -n 40 --no-pager" >&2
        if [ "$HAD_PREV_BIN" -eq 1 ]; then
          printf '%s\n' "To roll back immediately:" >&2
          printf '%s\n' "  sudo install -m 0755 ${PREV_BIN} ${TARGET_BIN} && sudo systemctl restart silkgate" >&2
        fi
        exit 1
      fi
      log "Upgrade complete (${OLD_VERSION:-previous} -> ${NEW_VERSION}); service is active and existing visitor sessions remain valid."
      if [ "$HAD_PREV_BIN" -eq 1 ]; then
        printf '%s\n' "  Rollback if ever needed: sudo install -m 0755 ${PREV_BIN} ${TARGET_BIN} && sudo systemctl restart silkgate"
      fi
    else
      log "Configuration validated for ${NEW_VERSION} (silkgate.service is not currently running)."
      printf '%s\n' "  Start service when ready: sudo systemctl enable --now silkgate"
    fi
  else
    printf '\n%s\n' "Next steps:"
    printf '%s\n' "  1. Point target to your origin in ${CONF_FILE} (default: http://127.0.0.1:3000)"
    printf '%s\n' "  2. Validate config : sudo -u ${SG_OWNER} silkgate check --config ${CONF_FILE}"
    printf '%s\n' "  3. Start service   : sudo systemctl enable --now silkgate"
    printf '%s\n' "  4. Console URL & sgadmin password (first run): sudo journalctl -u silkgate -n 30 --no-pager"
    printf '%s\n' "  5. Sign in to the Web Console to manage routes, GeoIP and policies visually (0ms hot reload)."
  fi
else
  LOCAL_CONF="./silkgate.toml"
  if [ -f "$LOCAL_CONF" ]; then
    log "Preserved existing config at ${LOCAL_CONF}"
    if ! "$TARGET_BIN" check --config "$LOCAL_CONF"; then
      if [ "$HAD_PREV_BIN" -eq 1 ] && [ -x "$PREV_BIN" ]; then
        STAGED_RESTORE="${BIN_DIR}/.silkgate.restore.$$"
        cp -p "$PREV_BIN" "$STAGED_RESTORE"
        chmod 0755 "$STAGED_RESTORE"
        mv -f "$STAGED_RESTORE" "$TARGET_BIN"
        log "Rolled back ${TARGET_BIN} to ${OLD_VERSION}."
      fi
      fail "configuration check failed under ${NEW_VERSION}"
    fi
    printf '\n%s\n' "Binary upgraded (${OLD_VERSION:-previous} -> ${NEW_VERSION}). Restart your running process to apply."
  else
    if [ -f "${TMP_DIR}/silkgate.example.toml" ]; then
      install -m 0600 "${TMP_DIR}/silkgate.example.toml" "$LOCAL_CONF"
      log "Created starter config at ${LOCAL_CONF} (default: protection_mode = \"observe\")"
    fi
    printf '\n%s\n' "Binary installed without root service setup. Run with:"
    printf '%s\n' "  ${TARGET_BIN} check --config ./silkgate.toml && ${TARGET_BIN} serve --config ./silkgate.toml"
  fi
fi
