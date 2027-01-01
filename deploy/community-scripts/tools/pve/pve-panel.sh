#!/usr/bin/env bash
# Copyright (c) 2026 pve-panel contributors
# License: MIT
# SPDX-License-Identifier: MIT
# Proxmox VE Host Tool / Direct-on-Node Installer for pve-panel
#
# Installs pve-panel directly onto a Proxmox VE host node as a hardened systemd service
# (alternative to ct/pve-panel.sh which deploys inside an isolated Debian LXC container).
#
# Maintainers: set/override PVE_PANEL_REPO when targeting a custom fork/mirror:
#   PVE_PANEL_REPO="my-org/pve-panel" bash tools/pve/pve-panel.sh

# shellcheck shell=bash
set -Eeuo pipefail

# Centralized, user-overridable upstream repository and release base URL
export PVE_PANEL_REPO="${PVE_PANEL_REPO:-darkness184/pve-panel}"
export PVE_PANEL_RELEASE_BASE_URL="${PVE_PANEL_RELEASE_BASE_URL:-https://github.com/${PVE_PANEL_REPO}/releases}"
export PVE_PANEL_VERSION="${PVE_PANEL_VERSION:-latest}"

INSTALL_ROOT="${PVE_PANEL_INSTALL_ROOT:-}"
SYSTEMCTL_BIN="${PVE_PANEL_SYSTEMCTL_BIN:-systemctl}"
SERVICE_NAME="pve-panel"
SERVICE_USER="pve-panel"
SERVICE_GROUP="pve-panel"
BIN_PATH="${INSTALL_ROOT}/usr/local/bin/pve-panel"
SELF_INSTALL_PATH="${INSTALL_ROOT}/usr/local/sbin/pve-panel-host-tool"
CONFIG_DIR="${INSTALL_ROOT}/etc/pve-panel"
CONFIG_FILE="${CONFIG_DIR}/config.toml"
ENV_FILE="${CONFIG_DIR}/pve-panel.env"
TOKEN_FILE="${CONFIG_DIR}/token"
COPIED_PVE_CA="${CONFIG_DIR}/pve-root-ca.pem"
DATA_DIR="${INSTALL_ROOT}/var/lib/pve-panel"
LOG_DIR="${INSTALL_ROOT}/var/log/pve-panel"
UNIT_PATH="${INSTALL_ROOT}/etc/systemd/system/pve-panel.service"
F2B_DIR="${INSTALL_ROOT}/etc/fail2ban"
F2B_FILTER="${F2B_DIR}/filter.d/pve-panel.conf"
F2B_JAIL="${F2B_DIR}/jail.d/pve-panel.conf"

# Core required variables (same interface as CT wrapper + installer)
var_port="${var_port:-${PVE_PANEL_PORT:-8007}}"
var_bind="${var_bind:-${PVE_PANEL_BIND:-}}"
var_pve_url="${var_pve_url:-${PVE_PANEL_PVE_URL:-https://127.0.0.1:8006}}"
var_profile="${var_profile:-${PVE_PANEL_PROFILE:-}}"
var_public_mode="${var_public_mode:-${PVE_PANEL_PUBLIC_MODE:-}}"
var_insecure="${var_insecure:-${PVE_PANEL_INSECURE:-false}}"
var_token="${var_token:-${PVE_PANEL_TOKEN:-}}"
var_panel_password="${var_panel_password:-${PVE_PANEL_PANEL_PASSWORD:-}}"
var_brand_title="${var_brand_title:-${PVE_PANEL_BRAND_TITLE:-PVE Panel}}"
var_tls_cert="${PVE_PANEL_TLS_CERT:-}"
var_tls_key="${PVE_PANEL_TLS_KEY:-}"

TMP_DIR=""
ACTION="install"
PURGE_DATA="false"
ASSUME_YES="false"
ALLOW_NON_PVE="false"

cleanup() {
  if [[ -n "${TMP_DIR}" && -d "${TMP_DIR}" ]]; then
    rm -rf "${TMP_DIR}"
  fi
}
trap cleanup EXIT

log_info() {
  printf '[INFO] %s\n' "${1:-}"
}

log_ok() {
  printf '[ OK ] %s\n' "${1:-}"
}

log_warn() {
  printf '[WARN] %s\n' "${1:-}" >&2
}

log_err() {
  printf '[ERR ] %s\n' "${1:-}" >&2
}

read_tty() {
  local prompt="${1:-}"
  local secret="${2:-false}"
  REPLY=""
  if [[ ! -r /dev/tty ]]; then
    return 0
  fi
  if [[ "${secret}" == "true" ]]; then
    read -r -s -p "${prompt}" REPLY </dev/tty || REPLY=""
  else
    read -r -p "${prompt}" REPLY </dev/tty || REPLY=""
  fi
}

usage() {
  cat <<'EOF'
Usage: pve-panel.sh [OPTIONS]

Proxmox VE Host Tool / Direct Installer for pve-panel (runs directly on a PVE 6/7/8/9 node).
Unlike ct/pve-panel.sh (which creates an unprivileged LXC container), this tool installs
pve-panel natively on the Proxmox VE host with a hardened systemd service, SHA256SUMS
verification, automatic Proxmox Root CA copy (/etc/pve/pve-root-ca.pem), and optional fail2ban.

Options:
  --update          Download & verify target release, atomically swap binary, preserve
                    config/data, restart service, and roll back automatically on failure
  --uninstall       Stop/disable/remove systemd unit, binary, and fail2ban files
                    (preserves /etc/pve-panel and /var/lib/pve-panel by default)
  --purge           Used with --uninstall to remove /etc/pve-panel, /var/lib/pve-panel, /var/log/pve-panel
  --allow-non-pve   Proceed even if /etc/pve or pveversion is not detected on this host
  -y, --yes         Non-interactive confirmation for destructive operations (--purge)
  -h, --help        Show this help text and exit (requires neither root nor network)

Environment Variables:
  var_profile                 "local" (Local / LAN Comfort, HTTP default) or
                              "public" (Public / Internet Fortress, native TLS 1.3 HTTPS)
  var_public_mode             Boolean alias ("true" -> public, "false" -> local)
  var_pve_url                 Upstream Proxmox VE URL (default: https://127.0.0.1:8006)
  var_bind                    Listen IP (default: 0.0.0.0 on host for LAN/WAN access, or 127.0.0.1)
  var_port                    Listen TCP port 1..65535 (default: 8007)
  var_insecure                Accept self-signed upstream PVE TLS ("true"|"false", default: false)
  var_token / PVE_PANEL_TOKEN Optional PVE API token for Mode B (written 0600 to /etc/pve-panel/token)
  var_panel_password          Optional Mode B panel password (written to 0600 config.toml)
  PVE_PANEL_TLS_CERT          Optional explicit PEM certificate chain path (pair with TLS_KEY)
  PVE_PANEL_TLS_KEY           Optional explicit PEM private key path (pair with TLS_CERT)
  PVE_PANEL_NONINTERACTIVE    Set to "1" to skip TTY prompts and use env/defaults

Release Source & Offline Verification Overrides:
  PVE_PANEL_REPO              GitHub owner/repo slug (default: darkness184/pve-panel)
  PVE_PANEL_VERSION           Release tag (e.g. v0.1.0) or "latest" (default: latest)
  PVE_PANEL_RELEASE_BASE_URL  Custom mirror base URL ending in /releases
  PVE_PANEL_BINARY            Optional local binary path (MUST pair with PVE_PANEL_SHA256SUMS)
  PVE_PANEL_SHA256SUMS        Optional local SHA256SUMS file (checksum is always verified)
EOF
}

require_root() {
  if [[ -n "${INSTALL_ROOT}" && "${PVE_PANEL_SKIP_ROOT_CHECK:-0}" == "1" ]]; then
    return 0
  fi
  if [[ "${EUID}" -ne 0 ]]; then
    log_err "Root privileges are required on the Proxmox VE host (use --help for usage)."
    return 1
  fi
}

check_pve_host() {
  if [[ "${ALLOW_NON_PVE}" == "true" ]]; then
    return 0
  fi
  if [[ ! -d /etc/pve ]] && ! command -v pveversion >/dev/null 2>&1; then
    log_err "This host does not appear to be a Proxmox VE node (/etc/pve and pveversion absent)."
    log_info "Use install/pve-panel-install.sh for generic Debian/Ubuntu/LXC hosts, or pass --allow-non-pve."
    return 1
  fi
}

toml_escape() {
  local raw="${1:-}"
  if [[ "${raw}" == *$'\n'* || "${raw}" == *$'\r'* ]]; then
    log_err "TOML string value cannot contain newline characters"
    return 1
  fi
  local escaped="${raw//\\/\\\\}"
  escaped="${escaped//\"/\\\"}"
  printf '%s' "${escaped}"
}

validate_port() {
  local p="${1:-}"
  if [[ ! "${p}" =~ ^[0-9]+$ ]] || (( p < 1 || p > 65535 )); then
    log_err "Invalid port '${p}': must be an integer between 1 and 65535"
    return 1
  fi
}

validate_ip() {
  local ip="${1:-}"
  if [[ -z "${ip}" || "${ip}" =~ [[:space:]\"\'\\] ]]; then
    log_err "Invalid bind IP '${ip}'"
    return 1
  fi
  if [[ "${ip}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    local o1 o2 o3 o4
    IFS='.' read -r o1 o2 o3 o4 <<< "${ip}"
    if (( o1 <= 255 && o2 <= 255 && o3 <= 255 && o4 <= 255 )); then
      return 0
    fi
    log_err "Invalid IPv4 bind address '${ip}'"
    return 1
  fi
  if [[ "${ip}" == *:* && "${ip}" =~ ^[0-9a-fA-F:.]+$ ]]; then
    return 0
  fi
  log_err "Invalid bind IP '${ip}': expected IPv4 or IPv6 literal"
  return 1
}

validate_pve_url() {
  local u="${1:-}"
  if [[ -z "${u}" ]]; then
    log_err "Upstream Proxmox VE URL (var_pve_url) cannot be empty"
    return 1
  fi
  if [[ "${u}" =~ [[:space:]\"\'\\] ]] || [[ "${u}" == *$'\n'* || "${u}" == *$'\r'* ]]; then
    log_err "Invalid var_pve_url: must not contain whitespace, quotes, or control characters"
    return 1
  fi
  if [[ "${u}" != http://* && "${u}" != https://* ]]; then
    log_err "Invalid var_pve_url '${u}': must begin with http:// or https://"
    return 1
  fi
  local rest="${u#*://}"
  local authority="${rest%%/*}"
  if [[ -z "${authority}" ]]; then
    log_err "Invalid var_pve_url '${u}': missing host"
    return 1
  fi
  if [[ "${authority}" == *@* ]]; then
    log_err "Invalid var_pve_url: embedded credentials (user:pass@) are forbidden"
    return 1
  fi
}

normalize_bool() {
  local raw="${1:-false}"
  local lower
  lower="$(printf '%s' "${raw}" | tr '[:upper:]' '[:lower:]')"
  case "${lower}" in
    "true" | "1" | "yes" | "y") printf '%s' "true" ;;
    "false" | "0" | "no" | "n" | "") printf '%s' "false" ;;
    *)
      log_err "Invalid boolean '${raw}': expected true or false"
      return 1
      ;;
  esac
}

normalize_profile() {
  local raw="${1:-}"
  local lower
  lower="$(printf '%s' "${raw}" | tr '[:upper:]' '[:lower:]')"
  case "${lower}" in
    "" | "local" | "comfort" | "false" | "0" | "no") printf '%s' "local" ;;
    "public" | "fortress" | "https" | "true" | "1" | "yes") printf '%s' "public" ;;
    *)
      log_err "Invalid profile '${raw}': expected 'local' or 'public'"
      return 1
      ;;
  esac
}

validate_tls_pair() {
  if [[ -n "${var_tls_cert}" || -n "${var_tls_key}" ]]; then
    if [[ -z "${var_tls_cert}" || -z "${var_tls_key}" ]]; then
      log_err "PVE_PANEL_TLS_CERT and PVE_PANEL_TLS_KEY must both be specified together"
      return 1
    fi
    if [[ ! -r "${var_tls_cert}" || ! -r "${var_tls_key}" ]]; then
      log_err "Explicit TLS certificate or key file is not readable"
      return 1
    fi
  fi
}

detect_asset_name() {
  local arch
  arch="$(uname -m)"
  case "${arch}" in
    x86_64 | amd64) printf '%s' "pve-panel-x86_64-unknown-linux-musl" ;;
    aarch64 | arm64) printf '%s' "pve-panel-aarch64-unknown-linux-musl" ;;
    *)
      log_err "Unsupported architecture '${arch}' (supported: x86_64, aarch64)"
      return 1
      ;;
  esac
}

ensure_dependencies() {
  local missing=()
  if ! command -v curl >/dev/null 2>&1; then
    missing+=("curl")
  fi
  if ! command -v sha256sum >/dev/null 2>&1; then
    missing+=("coreutils")
  fi
  if [[ ! -d /etc/ssl/certs ]]; then
    missing+=("ca-certificates")
  fi
  if (( ${#missing[@]} > 0 )); then
    if command -v apt-get >/dev/null 2>&1; then
      log_info "Installing required packages: ${missing[*]}"
      export DEBIAN_FRONTEND=noninteractive
      apt-get update -qq
      apt-get install -y -qq --no-install-recommends "${missing[@]+"${missing[@]}"}"
    else
      log_err "Missing required dependencies: ${missing[*]}"
      return 1
    fi
  fi
}

verify_asset_checksum() {
  local work_dir="${1:-}"
  local asset_name="${2:-}"
  local sums_file="${work_dir}/SHA256SUMS"
  local asset_file="${work_dir}/${asset_name}"

  if [[ ! -s "${asset_file}" || ! -s "${sums_file}" ]]; then
    log_err "Release binary or SHA256SUMS is missing or empty"
    return 1
  fi

  local match_count
  match_count="$(awk -v target="${asset_name}" 'NF == 2 { f = $2; sub(/^\*/, "", f); if (f == target) c++ } END { print c + 0 }' "${sums_file}")"
  if [[ "${match_count}" -ne 1 ]]; then
    log_err "SHA256SUMS must contain exactly one entry for '${asset_name}' (found ${match_count})"
    return 1
  fi

  local expected_sha
  expected_sha="$(awk -v target="${asset_name}" 'NF == 2 { f = $2; sub(/^\*/, "", f); if (f == target) print $1 }' "${sums_file}")"
  if [[ ! "${expected_sha}" =~ ^[0-9a-fA-F]{64}$ ]]; then
    log_err "Malformed SHA-256 digest in SHA256SUMS for '${asset_name}'"
    return 1
  fi

  (
    cd "${work_dir}" || exit 1
    printf '%s  %s\n' "${expected_sha}" "${asset_name}" | sha256sum -c --strict - >/dev/null
  ) || {
    log_err "SHA-256 checksum verification FAILED for '${asset_name}'; aborting"
    return 1
  }
  log_ok "Verified SHA-256 checksum for ${asset_name}"
}

fetch_and_verify_release() {
  local work_dir="${1:-}"
  local asset_name="${2:-}"

  if [[ -n "${PVE_PANEL_BINARY:-}" || -n "${PVE_PANEL_SHA256SUMS:-}" ]]; then
    if [[ -z "${PVE_PANEL_BINARY:-}" || -z "${PVE_PANEL_SHA256SUMS:-}" ]]; then
      log_err "Offline install requires BOTH PVE_PANEL_BINARY and PVE_PANEL_SHA256SUMS"
      return 1
    fi
    if [[ ! -r "${PVE_PANEL_BINARY}" || ! -r "${PVE_PANEL_SHA256SUMS}" ]]; then
      log_err "PVE_PANEL_BINARY or PVE_PANEL_SHA256SUMS is not readable"
      return 1
    fi
    cp "${PVE_PANEL_BINARY}" "${work_dir}/${asset_name}"
    cp "${PVE_PANEL_SHA256SUMS}" "${work_dir}/SHA256SUMS"
    verify_asset_checksum "${work_dir}" "${asset_name}"
    return 0
  fi

  local dl_base=""
  if [[ -z "${PVE_PANEL_VERSION}" || "${PVE_PANEL_VERSION}" == "latest" ]]; then
    dl_base="${PVE_PANEL_RELEASE_BASE_URL}/latest/download"
  else
    local tag="${PVE_PANEL_VERSION}"
    if [[ "${tag}" != v* ]]; then
      tag="v${tag}"
    fi
    if [[ ! "${tag}" =~ ^v[0-9A-Za-z._-]+$ || "${tag}" == *..* ]]; then
      log_err "Invalid PVE_PANEL_VERSION '${PVE_PANEL_VERSION}'"
      return 1
    fi
    dl_base="${PVE_PANEL_RELEASE_BASE_URL}/download/${tag}"
  fi

  log_info "Downloading ${asset_name} from ${dl_base}"
  curl -fsSL --retry 3 --retry-delay 2 -o "${work_dir}/${asset_name}" "${dl_base}/${asset_name}"
  log_info "Downloading SHA256SUMS from ${dl_base}"
  curl -fsSL --retry 3 --retry-delay 2 -o "${work_dir}/SHA256SUMS" "${dl_base}/SHA256SUMS"

  verify_asset_checksum "${work_dir}" "${asset_name}"
}

prompt_configuration() {
  local chosen_profile=""
  if [[ -n "${var_profile}" ]]; then
    chosen_profile="$(normalize_profile "${var_profile}")"
  elif [[ -n "${var_public_mode}" ]]; then
    chosen_profile="$(normalize_profile "${var_public_mode}")"
  fi

  if [[ -r /dev/tty && "${PVE_PANEL_NONINTERACTIVE:-0}" != "1" ]]; then
    if [[ -z "${chosen_profile}" ]]; then
      printf '\nChoose pve-panel security profile for this Proxmox VE host:\n'
      printf '  1) Local / LAN Comfort        (HTTP default, 480m idle, loopback jail-exempt)\n'
      printf '  2) Public / Internet Fortress  (Native TLS 1.3 HTTPS, HSTS, Secure cookies, 30m idle)\n'
      local p_choice=""
      read_tty "Profile [1/2] (default: 1): "
      p_choice="${REPLY:-}"
      case "${p_choice:-1}" in
        1 | local | Local) chosen_profile="local" ;;
        2 | public | Public) chosen_profile="public" ;;
        *)
          log_err "Invalid selection '${p_choice}'"
          return 1
          ;;
      esac
    fi

    local default_bind="0.0.0.0"
    if [[ -n "${var_bind}" ]]; then
      default_bind="${var_bind}"
    fi
    local in_bind=""
    read_tty "Host listen bind IP [${default_bind}]: "
    in_bind="${REPLY:-}"
    var_bind="${in_bind:-${default_bind}}"

    local in_port=""
    read_tty "Panel listen TCP port [${var_port}]: "
    in_port="${REPLY:-}"
    var_port="${in_port:-${var_port}}"

    local in_url=""
    read_tty "Upstream Proxmox VE URL [${var_pve_url}]: "
    in_url="${REPLY:-}"
    var_pve_url="${in_url:-${var_pve_url}}"

    if [[ -z "${var_token}" ]]; then
      local in_token=""
      read_tty "Optional PVE API token for Mode B (Enter to use native Mode A PVE login): " true
      in_token="${REPLY:-}"
      printf '\n'
      if [[ -n "${in_token}" ]]; then
        var_token="${in_token}"
        if [[ -z "${var_panel_password}" ]]; then
          local in_pw=""
          read_tty "Optional Mode B panel password (Enter to skip): " true
          in_pw="${REPLY:-}"
          printf '\n'
          var_panel_password="${in_pw}"
        fi
      fi
    fi
  else
    chosen_profile="${chosen_profile:-local}"
    var_bind="${var_bind:-0.0.0.0}"
  fi

  var_profile="${chosen_profile}"
  if [[ "${var_profile}" == "public" ]]; then
    var_public_mode="true"
  else
    var_public_mode="false"
  fi
  var_insecure="$(normalize_bool "${var_insecure}")"

  validate_pve_url "${var_pve_url}"
  validate_ip "${var_bind}"
  validate_port "${var_port}"
  validate_tls_pair
}

ensure_service_user_and_dirs() {
  if ! getent group "${SERVICE_GROUP}" >/dev/null 2>&1; then
    groupadd --system "${SERVICE_GROUP}"
  fi
  if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
    useradd \
      --system \
      --gid "${SERVICE_GROUP}" \
      --home-dir "${DATA_DIR}" \
      --no-create-home \
      --shell /usr/sbin/nologin \
      "${SERVICE_USER}"
  fi

  install -d -m 0750 -o root -g "${SERVICE_GROUP}" "${CONFIG_DIR}"
  install -d -m 0750 -o "${SERVICE_USER}" -g "${SERVICE_GROUP}" "${DATA_DIR}"
  install -d -m 0750 -o "${SERVICE_USER}" -g "${SERVICE_GROUP}" "${LOG_DIR}"
}

write_config_toml() {
  local target_cfg="${1:-}"
  local escaped_url escaped_bind escaped_brand
  escaped_url="$(toml_escape "${var_pve_url}")"
  escaped_bind="$(toml_escape "${var_bind}")"
  escaped_brand="$(toml_escape "${var_brand_title}")"

  local ca_line="# ca_cert = \"${COPIED_PVE_CA}\""
  if [[ "${var_insecure}" == "false" && -r /etc/pve/pve-root-ca.pem ]]; then
    install -m 0644 -o root -g "${SERVICE_GROUP}" /etc/pve/pve-root-ca.pem "${COPIED_PVE_CA}"
    ca_line="ca_cert = \"${COPIED_PVE_CA}\""
    log_info "Copied Proxmox Root CA to ${COPIED_PVE_CA} for strict upstream TLS verification"
  fi

  local token_line="# token_file = \"${TOKEN_FILE}\""
  if [[ -n "${var_token}" ]]; then
    (
      umask 0077
      install -m 0600 -o "${SERVICE_USER}" -g "${SERVICE_GROUP}" /dev/null "${TOKEN_FILE}"
      printf '%s\n' "${var_token}" > "${TOKEN_FILE}"
    )
    token_line="token_file = \"${TOKEN_FILE}\""
  fi

  local password_line="# panel_password = \"\""
  if [[ -n "${var_panel_password}" ]]; then
    local escaped_pw
    escaped_pw="$(toml_escape "${var_panel_password}")"
    password_line="panel_password = \"${escaped_pw}\""
  fi

  local tls_block=""
  if [[ -n "${var_tls_cert}" && -n "${var_tls_key}" ]]; then
    local escaped_cert escaped_key
    escaped_cert="$(toml_escape "${var_tls_cert}")"
    escaped_key="$(toml_escape "${var_tls_key}")"
    tls_block="$(printf 'tls_cert = "%s"\ntls_key = "%s"' "${escaped_cert}" "${escaped_key}")"
  else
    tls_block="# tls_cert = \"/etc/pve-panel/tls/fullchain.pem\"
# tls_key = \"/etc/pve-panel/tls/privkey.pem\""
  fi

  (
    umask 0077
    install -m 0600 -o "${SERVICE_USER}" -g "${SERVICE_GROUP}" /dev/null "${target_cfg}"
    cat > "${target_cfg}" <<EOF
# pve-panel Proxmox VE host configuration generated by tools/pve/pve-panel.sh
# Precedence: Defaults -> config.toml -> PVE_PANEL_* env vars -> CLI flags
schema_version = 2

public_mode = ${var_public_mode}
auto_tls = false
${tls_block}

bind = "${escaped_bind}"
port = ${var_port}
brand_title = "${escaped_brand}"
data_dir = "${DATA_DIR}"

pve_urls = ["${escaped_url}"]
insecure = ${var_insecure}
${ca_line}
use_system_proxy = false

${token_line}
${password_line}
require_tfa = false
log_level = "info"

update_check = true
update_channel = "stable"
self_update_enabled = true
EOF
  )
}

write_systemd_unit() {
  if [[ ! -f "${ENV_FILE}" ]]; then
    (
      umask 0077
      install -m 0600 -o "${SERVICE_USER}" -g "${SERVICE_GROUP}" /dev/null "${ENV_FILE}"
      cat > "${ENV_FILE}" <<'EOF'
# Optional environment overrides for pve-panel.service (PVE_PANEL_* variables).
EOF
    )
  fi

  cat > "${UNIT_PATH}" <<'EOF'
[Unit]
Description=pve-panel - Single-Binary Rust Web Control Panel for Proxmox VE
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=pve-panel
Group=pve-panel
WorkingDirectory=/var/lib/pve-panel
EnvironmentFile=-/etc/pve-panel/pve-panel.env
ExecStart=/usr/local/bin/pve-panel --config /etc/pve-panel/config.toml
Restart=on-failure
RestartSec=3
TimeoutStopSec=15
KillSignal=SIGTERM
LimitNOFILE=65536
UMask=0077

# Security hardening (bind IP, port, TLS profile, and PVE URLs are driven by config.toml)
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
RestrictSUIDSGID=true
RestrictNamespaces=true
RestrictRealtime=true
LockPersonality=true
MemoryDenyWriteExecute=true
ReadWritePaths=/var/lib/pve-panel /var/log/pve-panel
ReadOnlyPaths=/etc/pve-panel

# Uncomment AmbientCapabilities and CapabilityBoundingSet below if binding a privileged port (< 1024, e.g. 443):
# AmbientCapabilities=CAP_NET_BIND_SERVICE
# CapabilityBoundingSet=CAP_NET_BIND_SERVICE
#
# Note on Proxmox VE host TLS certificates:
# In public_mode = true, pve-panel checks explicit tls_cert/tls_key first, then readable
# /etc/pve/local/pveproxy-ssl.pem (pmxcfs is root:www-data 0640), and otherwise automatically
# generates and persists an ECDSA P-256 TLS 1.3 cert under /var/lib/pve-panel/tls/.
# To use custom or ACME-issued certs under /etc/pve-panel/tls/, set tls_cert and tls_key in config.toml.

[Install]
WantedBy=multi-user.target
EOF
  chmod 0644 "${UNIT_PATH}"
  chown root:root "${UNIT_PATH}"
}

install_fail2ban_optional() {
  if [[ ! -d "${F2B_DIR}" ]]; then
    return 0
  fi

  install -d -m 0755 -o root -g root "${F2B_DIR}/filter.d" "${F2B_DIR}/jail.d"

  cat > "${F2B_FILTER}" <<'EOF'
# Fail2Ban filter for pve-panel structured authentication audit logs

[Init]
journalmatch = _SYSTEMD_UNIT=pve-panel.service

[Definition]
failregex = ^[^\r\n]*?\bevent="?AUTH_FAIL"?\s+ip="?<HOST>"?(?:\s|$)
            ^[^\r\n]*?\bevent="?AUTH_LOCKOUT"?\s+ip="?<HOST>"?(?:\s|$)
            ^[^\r\n]*?\bevent="?MCP_AUTH_FAIL"?\s+ip="?<HOST>"?(?:\s|$)

ignoreregex = ^[^\r\n]*?\bevent="?(?:AUTH_OK|MCP_AUTH_OK|MCP_TOOL_CALL|MUTATION)"?\b
EOF
  chmod 0644 "${F2B_FILTER}"

  cat > "${F2B_JAIL}" <<'EOF'
# Fail2Ban jail for pve-panel (complements built-in HTTP 429 LoginJail)

[pve-panel]
enabled = true
filter = pve-panel
backend = systemd
banaction = %(banaction_allports)s
ignoreip = 127.0.0.1/8 ::1
maxretry = 5
findtime = 300
bantime = 900
EOF
  chmod 0644 "${F2B_JAIL}"

  if command -v fail2ban-client >/dev/null 2>&1; then
    fail2ban-client reload >/dev/null 2>&1 || log_warn "fail2ban-client reload did not succeed (service may be inactive)"
  fi
}

wait_service_active() {
  local tries=0
  local max_tries="${PVE_PANEL_SERVICE_WAIT_TRIES:-10}"
  while (( tries < max_tries )); do
    if "${SYSTEMCTL_BIN}" is-active --quiet "${SERVICE_NAME}.service"; then
      return 0
    fi
    sleep 1
    tries=$((tries + 1))
  done
  return 1
}

install_self_helper() {
  if [[ -f "${BASH_SOURCE[0]:-}" && -r "${BASH_SOURCE[0]:-}" && "${BASH_SOURCE[0]:-}" != "${SELF_INSTALL_PATH}" ]]; then
    install -d -m 0755 -o root -g root "$(dirname "${SELF_INSTALL_PATH}")"
    install -m 0755 -o root -g root "${BASH_SOURCE[0]:-}" "${SELF_INSTALL_PATH}"
  else
    log_warn "Host tool was not run from a regular file; skipping ${SELF_INSTALL_PATH} helper copy (re-run from a file to enable --update later)"
  fi
}

display_host_for_url() {
  if [[ "${var_bind}" == "0.0.0.0" || "${var_bind}" == "::" ]]; then
    local host_ip=""
    if command -v hostname >/dev/null 2>&1; then
      local ips=""
      ips="$(hostname -I 2>/dev/null || true)"
      host_ip="${ips%% *}"
    fi
    printf '%s' "${host_ip:-<pve-host-ip>}"
  elif [[ "${var_bind}" == *:* ]]; then
    printf '[%s]' "${var_bind}"
  else
    printf '%s' "${var_bind}"
  fi
}

run_install() {
  require_root
  check_pve_host
  prompt_configuration
  ensure_dependencies

  local asset_name
  asset_name="$(detect_asset_name)"

  TMP_DIR="$(mktemp -d)"
  fetch_and_verify_release "${TMP_DIR}" "${asset_name}"

  ensure_service_user_and_dirs

  install -m 0755 -o root -g root "${TMP_DIR}/${asset_name}" "${TMP_DIR}/pve-panel.new"
  mv -f "${TMP_DIR}/pve-panel.new" "${BIN_PATH}"
  log_ok "Installed binary to ${BIN_PATH}"

  if [[ ! -f "${CONFIG_FILE}" ]]; then
    write_config_toml "${CONFIG_FILE}"
    log_ok "Wrote ${CONFIG_FILE} (mode 0600, owned by ${SERVICE_USER}:${SERVICE_GROUP})"
  else
    log_info "Preserving existing ${CONFIG_FILE}"
  fi

  write_systemd_unit
  install_self_helper
  install_fail2ban_optional

  systemctl daemon-reload
  systemctl enable --now "${SERVICE_NAME}.service"
  if wait_service_active; then
    log_ok "${SERVICE_NAME}.service is active on this Proxmox VE host"
  else
    log_err "${SERVICE_NAME}.service failed to start. Run: journalctl -u ${SERVICE_NAME}.service -n 50 --no-pager"
    return 1
  fi

  local scheme="http"
  local profile_label="Local / LAN Comfort"
  if [[ "${var_public_mode}" == "true" ]]; then
    scheme="https"
    profile_label="Public / Internet Fortress (TLS 1.3)"
  elif [[ -n "${var_tls_cert}" ]]; then
    scheme="https"
  fi
  local host_display
  host_display="$(display_host_for_url)"

  printf '\n'
  log_ok "pve-panel Proxmox VE host installation complete!"
  printf '  Panel URL : %s://%s:%s\n' "${scheme}" "${host_display}" "${var_port}"
  printf '  Profile   : %s\n' "${profile_label}"
  printf '  Config    : %s\n' "${CONFIG_FILE}"
  printf '  Status    : systemctl status %s\n' "${SERVICE_NAME}"
  printf '  Logs      : journalctl -u %s -f\n' "${SERVICE_NAME}"
  printf '  Update    : %s --update\n' "${SELF_INSTALL_PATH}"
}

rollback_previous_binary() {
  local prev_bin="${1:-}"
  if [[ -f "${prev_bin}" ]]; then
    cp -pf "${prev_bin}" "${BIN_PATH}"
    chmod 0755 "${BIN_PATH}"
    if [[ "${EUID}" -eq 0 ]]; then
      chown root:root "${BIN_PATH}"
    fi
  fi
}

run_update() {
  require_root
  ensure_dependencies

  if [[ ! -x "${BIN_PATH}" ]]; then
    log_err "No existing installation found at ${BIN_PATH}"
    return 1
  fi

  local asset_name
  asset_name="$(detect_asset_name)"

  TMP_DIR="$(mktemp -d)"
  fetch_and_verify_release "${TMP_DIR}" "${asset_name}"

  local bin_dir staged_bin prev_bin
  bin_dir="$(dirname "${BIN_PATH}")"
  staged_bin="${bin_dir}/.pve-panel.update.$$.tmp"
  prev_bin="${BIN_PATH}.prev"

  install -m 0755 "${TMP_DIR}/${asset_name}" "${staged_bin}"
  if [[ "${EUID}" -eq 0 ]]; then
    chown root:root "${staged_bin}"
  fi

  if ! "${staged_bin}" --self-test >/dev/null; then
    rm -f "${staged_bin}"
    log_err "Staged ${SERVICE_NAME} binary failed --self-test; aborting update (live binary and config untouched)"
    return 1
  fi
  log_ok "Verified staged binary via --self-test"

  cp -pf "${BIN_PATH}" "${prev_bin}"
  chmod 0755 "${prev_bin}"
  mv -f "${staged_bin}" "${BIN_PATH}"
  log_info "Atomically swapped ${BIN_PATH} (previous binary preserved at ${prev_bin}; ${CONFIG_FILE}, ${TOKEN_FILE}, ${ENV_FILE}, TLS certs, and ${DATA_DIR} untouched)"

  if ! "${BIN_PATH}" --self-test >/dev/null; then
    log_err "Installed ${SERVICE_NAME} binary failed post-swap --self-test; rolling back to ${prev_bin}"
    rollback_previous_binary "${prev_bin}"
    return 1
  fi

  if [[ -f "${CONFIG_FILE}" ]]; then
    if ! "${BIN_PATH}" config migrate --config "${CONFIG_FILE}"; then
      log_err "Config schema migration failed for ${CONFIG_FILE}; rolling back to ${prev_bin}"
      rollback_previous_binary "${prev_bin}"
      return 1
    fi
  fi

  "${SYSTEMCTL_BIN}" daemon-reload
  if "${SYSTEMCTL_BIN}" restart "${SERVICE_NAME}.service" && wait_service_active; then
    log_ok "Updated ${SERVICE_NAME} on Proxmox VE host (config, tokens, TLS, and data preserved)"
    return 0
  fi

  log_err "Updated binary failed to become active; rolling back to ${prev_bin}"
  rollback_previous_binary "${prev_bin}"
  "${SYSTEMCTL_BIN}" restart "${SERVICE_NAME}.service" || true
  return 1
}

run_uninstall() {
  require_root

  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now "${SERVICE_NAME}.service" >/dev/null 2>&1 || true
    rm -f "${UNIT_PATH}"
    systemctl daemon-reload || true
  fi

  rm -f "${BIN_PATH}" "${SELF_INSTALL_PATH}"
  if [[ -f "${F2B_FILTER}" || -f "${F2B_JAIL}" ]]; then
    rm -f "${F2B_FILTER}" "${F2B_JAIL}"
    if command -v fail2ban-client >/dev/null 2>&1; then
      fail2ban-client reload >/dev/null 2>&1 || true
    fi
  fi

  local do_purge="${PURGE_DATA}"
  if [[ "${do_purge}" == "true" && "${ASSUME_YES}" != "true" && -r /dev/tty ]]; then
    local confirm=""
    read_tty "Permanently delete ${CONFIG_DIR}, ${DATA_DIR}, and ${LOG_DIR}? [y/N]: "
    confirm="${REPLY:-}"
    if [[ ! "${confirm}" =~ ^[Yy]$ ]]; then
      do_purge="false"
    fi
  fi

  if [[ "${do_purge}" == "true" ]]; then
    rm -rf "${CONFIG_DIR}" "${DATA_DIR}" "${LOG_DIR}"
    log_ok "Uninstalled ${SERVICE_NAME} and purged config/data directories"
  else
    log_ok "Uninstalled ${SERVICE_NAME} binary and service"
    log_info "Preserved ${CONFIG_DIR} and ${DATA_DIR} (pass --uninstall --purge to remove)"
  fi
}

# Standard community-scripts update hook
update_script() {
  run_update
}

parse_args() {
  while (( $# > 0 )); do
    case "${1:-}" in
      --update)
        ACTION="update"
        ;;
      --uninstall)
        ACTION="uninstall"
        ;;
      --purge)
        PURGE_DATA="true"
        ;;
      --allow-non-pve)
        ALLOW_NON_PVE="true"
        ;;
      -y | --yes)
        ASSUME_YES="true"
        ;;
      -h | --help)
        ACTION="help"
        ;;
      *)
        log_err "Unknown option '${1:-}' (run with --help for usage)"
        return 1
        ;;
    esac
    shift
  done
}

main() {
  parse_args "$@"
  case "${ACTION}" in
    help)
      usage
      ;;
    install)
      run_install
      ;;
    update)
      run_update
      ;;
    uninstall)
      run_uninstall
      ;;
  esac
}

if [[ -z "${BASH_SOURCE[0]:-}" || "${BASH_SOURCE[0]:-}" == "${0:-}" ]]; then
  main "$@"
fi
