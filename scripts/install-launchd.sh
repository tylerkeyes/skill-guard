#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONF_DIR="/etc/skill-guard"
LOG_DIR="/usr/local/var/log/skill-guard"

if [[ "${EUID}" -ne 0 ]]; then
  echo "This installer must run as root."
  echo "Usage: sudo ./scripts/install-launchd.sh"
  exit 1
fi

install_daemon() {
  local name="$1"
  local bin_src="$2"
  local bin_dst="$3"
  local conf_src="$4"
  local conf_dst="$5"
  local plist_src="$6"
  local plist_dst="$7"

  if [[ ! -x "${bin_src}" ]]; then
    echo "Skipping ${name}: missing release binary at ${bin_src}"
    echo "Build first: cargo build --release"
    return 0
  fi

  install -d /usr/local/bin
  install -d "${CONF_DIR}"
  install -d "${LOG_DIR}"

  install -m 0755 "${bin_src}" "${bin_dst}"
  if [[ ! -f "${conf_dst}" ]]; then
    install -m 0644 "${conf_src}" "${conf_dst}"
  fi
  install -m 0644 "${plist_src}" "${plist_dst}"

  launchctl unload "${plist_dst}" >/dev/null 2>&1 || true
  launchctl load -w "${plist_dst}"

  echo "Installed ${name}."
  echo "Binary: ${bin_dst}"
  echo "Config: ${conf_dst}"
  echo "Launchd: ${plist_dst}"
}

install_daemon \
  "skill-guard daemon" \
  "${ROOT_DIR}/target/release/skill-guard-daemon" \
  "/usr/local/bin/skill-guard-daemon" \
  "${ROOT_DIR}/config/skill-guard.toml" \
  "${CONF_DIR}/skill-guard.toml" \
  "${ROOT_DIR}/config/com.skill-guard.daemon.plist" \
  "/Library/LaunchDaemons/com.skill-guard.daemon.plist"

install_daemon \
  "skill-guard file daemon" \
  "${ROOT_DIR}/target/release/skill-guard-file-daemon" \
  "/usr/local/bin/skill-guard-file-daemon" \
  "${ROOT_DIR}/config/skill-guard-file-daemon.toml" \
  "${CONF_DIR}/skill-guard-file-daemon.toml" \
  "${ROOT_DIR}/config/com.skill-guard.file-daemon.plist" \
  "/Library/LaunchDaemons/com.skill-guard.file-daemon.plist"
