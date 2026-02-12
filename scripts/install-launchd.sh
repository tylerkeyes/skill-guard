#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_SRC="${ROOT_DIR}/target/release/skill-guard-daemon"
BIN_DST="/usr/local/bin/skill-guard-daemon"
CONF_DIR="/etc/skill-guard"
CONF_DST="${CONF_DIR}/skill-guard.toml"
PLIST_SRC="${ROOT_DIR}/config/com.skill-guard.daemon.plist"
PLIST_DST="/Library/LaunchDaemons/com.skill-guard.daemon.plist"
LOG_DIR="/usr/local/var/log/skill-guard"

if [[ "${EUID}" -ne 0 ]]; then
  echo "This installer must run as root."
  echo "Usage: sudo ./scripts/install-launchd.sh"
  exit 1
fi

if [[ ! -x "${BIN_SRC}" ]]; then
  echo "Missing release binary at ${BIN_SRC}"
  echo "Build first: cargo build --release"
  exit 1
fi

install -d /usr/local/bin
install -d "${CONF_DIR}"
install -d "${LOG_DIR}"

install -m 0755 "${BIN_SRC}" "${BIN_DST}"
if [[ ! -f "${CONF_DST}" ]]; then
  install -m 0644 "${ROOT_DIR}/config/skill-guard.toml" "${CONF_DST}"
fi
install -m 0644 "${PLIST_SRC}" "${PLIST_DST}"

launchctl unload "${PLIST_DST}" >/dev/null 2>&1 || true
launchctl load -w "${PLIST_DST}"

echo "Installed skill-guard daemon."
echo "Binary: ${BIN_DST}"
echo "Config: ${CONF_DST}"
echo "Launchd: ${PLIST_DST}"
