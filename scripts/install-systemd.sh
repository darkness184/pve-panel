#!/usr/bin/env bash
set -euo pipefail

# Idempotent Linux systemd installer for pve-panel.
# Usage: sudo ./scripts/install-systemd.sh [path-to-pve-panel-binary]

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  printf 'Usage: %s [path-to-pve-panel-binary]\n' "${0:-scripts/install-systemd.sh}"
  exit 0
fi

BINARY_SRC="${1:-target/release/pve-panel}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-}")" && pwd)"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root (e.g. sudo ${0:-scripts/install-systemd.sh} ${BINARY_SRC})" >&2
  exit 1
fi

if [[ ! -x "${BINARY_SRC}" ]]; then
  echo "Error: executable binary not found at '${BINARY_SRC}'." >&2
  echo "Build it first with: cargo build --release" >&2
  exit 1
fi

if ! id -u pve-panel >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin pve-panel
fi

install -d -m 0750 -o root -g pve-panel /etc/pve-panel
install -m 0755 -o root -g root "${BINARY_SRC}" /usr/local/bin/pve-panel

if [[ ! -f /etc/pve-panel/config.toml ]]; then
  install -m 0640 -o root -g pve-panel "${SCRIPT_DIR}/config.example.toml" /etc/pve-panel/config.toml
  echo "Created /etc/pve-panel/config.toml — edit pve_urls and TLS settings before exposing."
else
  echo "Preserving existing /etc/pve-panel/config.toml"
fi

install -m 0644 -o root -g root "${SCRIPT_DIR}/pve-panel.service" /etc/systemd/system/pve-panel.service

systemctl daemon-reload
systemctl enable --now pve-panel.service
systemctl status --no-pager pve-panel.service || true

echo ""
echo "pve-panel installed. View logs with: journalctl -u pve-panel -f"
