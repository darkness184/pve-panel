#!/usr/bin/env bash
# Copyright (c) 2026 pve-panel contributors
# License: MIT
# SPDX-License-Identifier: MIT
# Standalone Linux / LXC Container Installer for pve-panel
#
# Maintainers: set/override PVE_PANEL_REPO when using a custom fork/mirror:
#   PVE_PANEL_REPO="my-org/pve-panel" sudo bash pve-panel-install.sh

# shellcheck shell=bash
set -Eeuo pipefail

# Centralized, user-overridable upstream repository and release base URL
export PVE_PANEL_REPO="${PVE_PANEL_REPO:-darkness184/pve-panel}"
export PVE_PANEL_RELEASE_BASE_URL="${PVE_PANEL_RELEASE_BASE_URL:-https://github.com/${PVE_PANEL_REPO}/releases}"
export PVE_PANEL_VERSION="${PVE_PANEL_VERSION:-latest}"

# Standard installation paths (unprivileged LXC-safe static user; see deploy/systemd/pve-panel.service for bare-metal)
INSTALL_ROOT="${PVE_PANEL_INSTALL_ROOT:-}"
SYSTEMCTL_BIN="${PVE_PANEL_SYSTEMCTL_BIN:-systemctl}"
SERVICE_NAME="pve-panel"
SERVICE_USER="pvepanel"
SERVICE_GROUP="pvepanel"
BIN_PATH="${INSTALL_ROOT}/usr/local/bin/pve-panel"
SELF_INSTALL_PATH="${INSTALL_ROOT}/usr/local/sbin/pve-panel-install"
CONFIG_DIR="${INSTALL_ROOT}/etc/pve-panel"
CONFIG_FILE="${CONFIG_DIR}/config.toml"
ENV_FILE="${CONFIG_DIR}/pve-panel.env"
TOKEN_FILE="${CONFIG_DIR}/token"
DATA_DIR="${INSTALL_ROOT}/var/lib/pve-panel"
LOG_DIR="${INSTALL_ROOT}/var/log/pve-panel"
UNIT_PATH="${INSTALL_ROOT}/etc/systemd/system/pve-panel.service"
F2B_DIR="${INSTALL_ROOT}/etc/fail2ban"
F2B_FILTER="${F2B_DIR}/filter.d/pve-panel.conf"
F2B_JAIL="${F2B_DIR}/jail.d/pve-panel.conf"

# Input configuration variables (compatible with community-scripts CT wrapper env vars)
var_port="${var_port:-${PVE_PANEL_PORT:-8007}}"
var_bind="${var_bind:-${PVE_PANEL_BIND:-0.0.0.0}}"
var_pve_url="${var_pve_url:-${PVE_PANEL_PVE_URL:-}}"
var_profile="${var_profile:-${PVE_PANEL_PROFILE:-}}"
var_public_mode="${var_public_mode:-${PVE_PANEL_PUBLIC_MODE:-}}"
var_insecure="${var_insecure:-${PVE_PANEL_INSECURE:-false}}"
var_trusted_proxies="${var_trusted_proxies:-${PVE_PANEL_TRUSTED_PROXIES:-}}"
var_public_origins="${var_public_origins:-${PVE_PANEL_PUBLIC_ORIGINS:-}}"
var_ca_cert="${var_ca_cert:-${PVE_PANEL_CA_CERT:-}}"
var_token="${var_token:-${PVE_PANEL_TOKEN:-}}"
var_panel_password="${var_panel_password:-${PVE_PANEL_PANEL_PASSWORD:-}}"
var_brand_title="${var_brand_title:-${PVE_PANEL_BRAND_TITLE:-PVE Panel}}"
var_tls_cert="${PVE_PANEL_TLS_CERT:-}"
var_tls_key="${PVE_PANEL_TLS_KEY:-}"

TMP_DIR=""
ACTION="install"
PURGE_DATA="false"
ASSUME_YES="false"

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
Usage: pve-panel-install.sh [OPTIONS]

Standalone Linux / LXC container installer for pve-panel.
Downloads a verified musl release binary, checks SHA256SUMS, writes /etc/pve-panel/config.toml,
installs a hardened systemd service, and configures optional fail2ban protection.

Options:
  --update          Download & verify target release, atomically replace binary, preserve
                    config/data, restart service, and automatically roll back on failure
  --uninstall       Stop/disable/remove systemd unit, binary, and fail2ban files
                    (preserves /etc/pve-panel and /var/lib/pve-panel by default)
  --purge           Used with --uninstall to also remove /etc/pve-panel, /var/lib/pve-panel,
                    and /var/log/pve-panel
  -y, --yes         Non-interactive confirmation for destructive operations (--purge)
  -h, --help        Show this help message and exit (requires neither root nor network)

Environment Variables:
  var_profile                 "local" (Local / LAN Comfort, HTTP default) or
                              "public" (Public / Internet Fortress, native TLS 1.3 HTTPS)
  var_public_mode             Boolean alias ("true" -> public, "false" -> local)
  var_pve_url                 Upstream Proxmox VE URL (e.g. https://192.168.1.10:8006)
  var_bind                    Listen IP address (default: 0.0.0.0)
  var_port                    Listen TCP port 1..65535 (default: 8007)
  var_insecure                Accept self-signed upstream PVE TLS ("true"|"false", default: false)
  var_trusted_proxies         Optional comma-separated reverse-proxy IPs/CIDRs
  var_public_origins          Optional comma-separated allowed external browser origins
  var_ca_cert                 Optional PEM CA bundle path for upstream PVE TLS verification
  var_token / PVE_PANEL_TOKEN Optional PVE API token for Mode B (written 0600 to /etc/pve-panel/token)
  var_panel_password          Optional Mode B panel password (written to 0600 config.toml)
  var_brand_title             Optional custom panel brand title (default: "PVE Panel")
  PVE_PANEL_TLS_CERT          Optional explicit PEM certificate chain path (pair with TLS_KEY)
  PVE_PANEL_TLS_KEY           Optional explicit PEM private key path (pair with TLS_CERT)
  PVE_PANEL_NONINTERACTIVE    Set to "1" to skip TTY prompts and rely solely on env/defaults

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
    log_err "Root privileges are required. Run with sudo or as root (use --help for usage)."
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

csv_to_toml_array() {
  local csv="${1:-}"
  if [[ -z "${csv}" ]]; then
    return 0
  fi
  local items=()
  local raw_item=""
  local trimmed=""
  local escaped=""
  IFS=',' read -r -a items <<< "${csv}"
  local out="["
  local first="true"
  for raw_item in "${items[@]+"${items[@]}"}"; do
    trimmed="${raw_item#"${raw_item%%[![:space:]]*}"}"
    trimmed="${trimmed%"${trimmed##*[![:space:]]}"}"
    if [[ -z "${trimmed}" ]]; then
      continue
    fi
    escaped="$(toml_escape "${trimmed}")"
    if [[ "${first}" == "true" ]]; then
      out="${out}\"${escaped}\""
      first="false"
    else
      out="${out}, \"${escaped}\""
    fi
  done
  out="${out}]"
  if [[ "${first}" == "false" ]]; then
    printf '%s' "${out}"
  fi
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
  log_err "Invalid bind IP '${ip}': expected valid IPv4 or IPv6 address"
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
    log_err "Invalid var_pve_url '${u}': must start with http:// or https://"
    return 1
  fi
  local rest="${u#*://}"
  local authority="${rest%%/*}"
  if [[ -z "${authority}" ]]; then
    log_err "Invalid var_pve_url '${u}': missing host"
    return 1
  fi
  if [[ "${authority}" == *@* ]]; then
    log_err "Invalid var_pve_url: embedded credentials (user:pass@) are rejected"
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
      log_err "Invalid boolean value '${raw}': expected true or false"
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
      log_err "Invalid security profile '${raw}': expected 'local' or 'public'"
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
    if [[ ! -r "${var_tls_cert}" ]]; then
      log_err "PVE_PANEL_TLS_CERT is not readable: ${var_tls_cert}"
      return 1
    fi
    if [[ ! -r "${var_tls_key}" ]]; then
      log_err "PVE_PANEL_TLS_KEY is not readable: ${var_tls_key}"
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
      log_err "Unsupported architecture '${arch}'. Supported Linux targets: x86_64, aarch64."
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
      log_err "Missing required tools/packages: ${missing[*]}. Install them and re-run."
      return 1
    fi
  fi
}

verify_asset_checksum() {
  local work_dir="${1:-}"
  local asset_name="${2:-}"
  local sums_file="${work_dir}/SHA256SUMS"
  local asset_file="${work_dir}/${asset_name}"

  if [[ ! -s "${asset_file}" ]]; then
    log_err "Downloaded binary is missing or empty: ${asset_file}"
    return 1
  fi
  if [[ ! -s "${sums_file}" ]]; then
    log_err "SHA256SUMS manifest is missing or empty: ${sums_file}"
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
    log_err "SHA-256 checksum verification FAILED for '${asset_name}'; aborting installation"
    return 1
  }
  log_ok "Verified SHA-256 checksum for ${asset_name}"
}

fetch_and_verify_release() {
  local work_dir="${1:-}"
  local asset_name="${2:-}"

  if [[ -n "${PVE_PANEL_BINARY:-}" || -n "${PVE_PANEL_SHA256SUMS:-}" ]]; then
    if [[ -z "${PVE_PANEL_BINARY:-}" || -z "${PVE_PANEL_SHA256SUMS:-}" ]]; then
      log_err "Offline install requires BOTH PVE_PANEL_BINARY and PVE_PANEL_SHA256SUMS (checksum verification cannot be bypassed)"
      return 1
    fi
    if [[ ! -r "${PVE_PANEL_BINARY}" || ! -r "${PVE_PANEL_SHA256SUMS}" ]]; then
      log_err "PVE_PANEL_BINARY or PVE_PANEL_SHA256SUMS is not readable"
      return 1
    fi
    log_info "Staging local release artifact for mandatory SHA256SUMS verification"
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

  local default_pve_url="https://127.0.0.1:8006"

  if [[ -r /dev/tty && "${PVE_PANEL_NONINTERACTIVE:-0}" != "1" ]]; then
    if [[ -z "${chosen_profile}" ]]; then
      printf '\nChoose pve-panel security profile:\n'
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

    if [[ -z "${var_pve_url}" ]]; then
      local in_url=""
      read_tty "Upstream Proxmox VE URL [${default_pve_url}]: "
      in_url="${REPLY:-}"
      var_pve_url="${in_url:-${default_pve_url}}"
    fi

    local in_bind=""
    read_tty "Listen bind IP [${var_bind}]: "
    in_bind="${REPLY:-}"
    var_bind="${in_bind:-${var_bind}}"

    local in_port=""
    read_tty "Listen TCP port [${var_port}]: "
    in_port="${REPLY:-}"
    var_port="${in_port:-${var_port}}"

    local in_insecure=""
    read_tty "Accept self-signed upstream PVE TLS cert? [y/N]: "
    in_insecure="${REPLY:-}"
    if [[ "${in_insecure}" =~ ^[Yy]$ ]]; then
      var_insecure="true"
    fi

    if [[ -z "${var_token}" ]]; then
      local in_token=""
      read_tty "Optional PVE API token for Mode B Appliance Mode (Enter to skip for Mode A PVE login): " true
      in_token="${REPLY:-}"
      printf '\n'
      if [[ -n "${in_token}" ]]; then
        var_token="${in_token}"
        if [[ -z "${var_panel_password}" ]]; then
          local in_pw=""
          read_tty "Optional Mode B panel password (recommended if non-loopback; Enter to skip): " true
          in_pw="${REPLY:-}"
          printf '\n'
          var_panel_password="${in_pw}"
        fi
      fi
    fi
  else
    chosen_profile="${chosen_profile:-local}"
    var_pve_url="${var_pve_url:-${default_pve_url}}"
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

resolve_nologin_shell() {
  if [[ -x /usr/sbin/nologin ]]; then
    printf '%s' "/usr/sbin/nologin"
  elif [[ -x /sbin/nologin ]]; then
    printf '%s' "/sbin/nologin"
  else
    printf '%s' "/bin/false"
  fi
}

ensure_service_user_and_dirs() {
  if [[ "${EUID}" -eq 0 ]]; then
    local nologin_shell
    nologin_shell="$(resolve_nologin_shell)"
    if ! getent group "${SERVICE_GROUP}" >/dev/null 2>&1; then
      groupadd --system "${SERVICE_GROUP}"
    fi
    if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
      useradd \
        --system \
        --gid "${SERVICE_GROUP}" \
        --home-dir /var/lib/pve-panel \
        --no-create-home \
        --shell "${nologin_shell}" \
        "${SERVICE_USER}"
    fi
  fi

  install -d -m 0755 "$(dirname "${BIN_PATH}")"
  install -d -m 0755 "$(dirname "${UNIT_PATH}")"
  install -d -m 0750 "${CONFIG_DIR}"
  install -d -m 0750 "${DATA_DIR}"
  install -d -m 0750 "${LOG_DIR}"

  if [[ "${EUID}" -eq 0 ]]; then
    chown root:"${SERVICE_GROUP}" "${CONFIG_DIR}"
    chmod 0750 "${CONFIG_DIR}"
    chown -R "${SERVICE_USER}:${SERVICE_GROUP}" "${DATA_DIR}" "${LOG_DIR}"
    chmod 0750 "${DATA_DIR}" "${LOG_DIR}"
    local cfg_item
    for cfg_item in "${CONFIG_FILE}" "${TOKEN_FILE}" "${ENV_FILE}"; do
      if [[ -f "${cfg_item}" ]]; then
        chown "${SERVICE_USER}:${SERVICE_GROUP}" "${cfg_item}"
        chmod 0600 "${cfg_item}"
      fi
    done
  fi
}

write_config_toml() {
  local target_cfg="${1:-}"
  local escaped_url escaped_bind escaped_brand
  escaped_url="$(toml_escape "${var_pve_url}")"
  escaped_bind="$(toml_escape "${var_bind}")"
  escaped_brand="$(toml_escape "${var_brand_title}")"

  local token_line="# token_file = \"${TOKEN_FILE}\""
  if [[ -n "${var_token}" ]]; then
    (
      umask 0077
      install -m 0600 /dev/null "${TOKEN_FILE}"
      printf '%s\n' "${var_token}" > "${TOKEN_FILE}"
      if [[ "${EUID}" -eq 0 ]]; then
        chown "${SERVICE_USER}:${SERVICE_GROUP}" "${TOKEN_FILE}"
      fi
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

  local ca_line="# ca_cert = \"/etc/pve-panel/pve-root-ca.pem\""
  if [[ -n "${var_ca_cert}" ]]; then
    local escaped_ca
    escaped_ca="$(toml_escape "${var_ca_cert}")"
    ca_line="ca_cert = \"${escaped_ca}\""
  fi

  local tp_line="# trusted_proxies = []"
  if [[ -n "${var_trusted_proxies}" ]]; then
    local tp_arr
    tp_arr="$(csv_to_toml_array "${var_trusted_proxies}")"
    if [[ -n "${tp_arr}" ]]; then
      tp_line="trusted_proxies = ${tp_arr}"
    fi
  fi

  local po_line="# public_origins = []"
  if [[ -n "${var_public_origins}" ]]; then
    local po_arr
    po_arr="$(csv_to_toml_array "${var_public_origins}")"
    if [[ -n "${po_arr}" ]]; then
      po_line="public_origins = ${po_arr}"
    fi
  fi

  (
    umask 0077
    install -m 0600 /dev/null "${target_cfg}"
    cat > "${target_cfg}" <<EOF
# pve-panel configuration generated by pve-panel-install.sh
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
${ca_line}
insecure = ${var_insecure}
use_system_proxy = false

${tp_line}
${po_line}

${token_line}
${password_line}
require_tfa = false
log_level = "info"

update_check = true
update_channel = "stable"
self_update_enabled = true
EOF
    if [[ "${EUID}" -eq 0 ]]; then
      chown "${SERVICE_USER}:${SERVICE_GROUP}" "${target_cfg}"
    fi
  )
}

# Unprivileged Proxmox LXC containers cannot create mount/user namespaces, so systemd units
# with DynamicUser=yes or mount-namespace flags (ProtectSystem, ProtectHome, PrivateTmp,
# PrivateDevices, ProtectKernelTunables, ProtectKernelModules, ProtectKernelLogs,
# ProtectControlGroups, ReadOnlyPaths, ReadWritePaths, RestrictNamespaces, LockPersonality,
# MemoryDenyWriteExecute, ProtectProc, ProcSubset, PrivateUsers) fail with status=226/NAMESPACE.
# Bare-metal / VM hosts retain full namespace sandboxing in deploy/systemd/pve-panel.service.
write_systemd_unit() {
  if [[ ! -f "${ENV_FILE}" ]]; then
    (
      umask 0077
      install -m 0600 /dev/null "${ENV_FILE}"
      cat > "${ENV_FILE}" <<'EOF'
# Optional environment overrides for pve-panel.service (PVE_PANEL_* variables).
# File is loaded via EnvironmentFile=-/etc/pve-panel/pve-panel.env
EOF
      if [[ "${EUID}" -eq 0 ]]; then
        chown "${SERVICE_USER}:${SERVICE_GROUP}" "${ENV_FILE}"
      fi
    )
  fi

  install -d -m 0755 "$(dirname "${UNIT_PATH}")"
  cat > "${UNIT_PATH}" <<'EOF'
[Unit]
Description=pve-panel - Single-Binary Rust Web Control Panel for Proxmox VE
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=pvepanel
Group=pvepanel
WorkingDirectory=/var/lib/pve-panel
EnvironmentFile=-/etc/pve-panel/pve-panel.env
ExecStart=/usr/local/bin/pve-panel --config /etc/pve-panel/config.toml
Restart=on-failure
RestartSec=3
TimeoutStopSec=15
KillSignal=SIGTERM
LimitNOFILE=65536
UMask=0077
NoNewPrivileges=true

# Unprivileged LXC compatibility note:
# Runs under static system user/group `pvepanel` and intentionally omits mount/user-namespace
# directives so unprivileged Proxmox LXC containers start cleanly without status=226/NAMESPACE.
# Bare-metal and VM hosts can use the full sandboxed unit in deploy/systemd/pve-panel.service.
#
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
  if [[ "${EUID}" -eq 0 ]]; then
    chown root:root "${UNIT_PATH}"
  fi
}

install_fail2ban_optional() {
  if [[ ! -d "${F2B_DIR}" ]]; then
    return 0
  fi

  install -d -m 0755 -o root -g root "${F2B_DIR}/filter.d" "${F2B_DIR}/jail.d"

  cat > "${F2B_FILTER}" <<'EOF'
# Fail2Ban filter for pve-panel structured authentication audit logs
# Install to: /etc/fail2ban/filter.d/pve-panel.conf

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
    if fail2ban-client reload >/dev/null 2>&1; then
      log_ok "Installed and reloaded fail2ban filter + jail for ${SERVICE_NAME}"
    else
      log_warn "Installed fail2ban configs at ${F2B_FILTER} and ${F2B_JAIL}, but fail2ban-client reload did not succeed (service may be stopped)"
    fi
  else
    log_warn "Installed fail2ban configs, but fail2ban-client was not found on PATH"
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
    install -d -m 0755 "$(dirname "${SELF_INSTALL_PATH}")"
    install -m 0755 "${BASH_SOURCE[0]:-}" "${SELF_INSTALL_PATH}"
    if [[ "${EUID}" -eq 0 ]]; then
      chown root:root "${SELF_INSTALL_PATH}"
    fi
  else
    log_warn "Installer was not run from a regular file; skipping ${SELF_INSTALL_PATH} helper copy (re-run from a file to enable --update later)"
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
    printf '%s' "${host_ip:-<host-ip>}"
  elif [[ "${var_bind}" == *:* ]]; then
    printf '[%s]' "${var_bind}"
  else
    printf '%s' "${var_bind}"
  fi
}

run_install() {
  require_root
  prompt_configuration
  ensure_dependencies

  local asset_name
  asset_name="$(detect_asset_name)"

  TMP_DIR="$(mktemp -d)"
  fetch_and_verify_release "${TMP_DIR}" "${asset_name}"

  ensure_service_user_and_dirs

  install -m 0755 "${TMP_DIR}/${asset_name}" "${TMP_DIR}/pve-panel.new"
  if [[ "${EUID}" -eq 0 ]]; then
    chown root:root "${TMP_DIR}/pve-panel.new"
  fi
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

  "${SYSTEMCTL_BIN}" daemon-reload
  "${SYSTEMCTL_BIN}" enable --now "${SERVICE_NAME}.service"
  if wait_service_active; then
    log_ok "${SERVICE_NAME}.service is active"
  else
    log_err "${SERVICE_NAME}.service did not become active. Inspect logs with: journalctl -u ${SERVICE_NAME}.service -n 50 --no-pager"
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
  log_ok "pve-panel installation complete!"
  printf '  Panel URL : %s://%s:%s\n' "${scheme}" "${host_display}" "${var_port}"
  printf '  Profile   : %s\n' "${profile_label}"
  printf '  Config    : %s\n' "${CONFIG_FILE}"
  printf '  Data dir  : %s\n' "${DATA_DIR}"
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
    log_err "Existing installation not found at ${BIN_PATH}; run without --update to install first"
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

  # Refresh static pvepanel user/ownership and LXC-safe systemd unit cleanly on upgrade
  ensure_service_user_and_dirs
  write_systemd_unit

  "${SYSTEMCTL_BIN}" daemon-reload
  if "${SYSTEMCTL_BIN}" restart "${SERVICE_NAME}.service" && wait_service_active; then
    log_ok "Updated ${SERVICE_NAME} successfully (config, tokens, TLS, and data preserved)"
    return 0
  fi

  log_err "New ${SERVICE_NAME} binary failed to become active; rolling back to ${prev_bin}"
  rollback_previous_binary "${prev_bin}"
  if "${SYSTEMCTL_BIN}" restart "${SERVICE_NAME}.service" && wait_service_active; then
    log_warn "Rollback succeeded; previous ${SERVICE_NAME} binary is active again"
  else
    log_err "Rollback restart also failed; inspect journalctl -u ${SERVICE_NAME}.service -n 50 --no-pager"
  fi
  return 1
}

run_uninstall() {
  require_root

  if command -v systemctl >/dev/null 2>&1; then
    if systemctl list-unit-files "${SERVICE_NAME}.service" >/dev/null 2>&1; then
      systemctl disable --now "${SERVICE_NAME}.service" >/dev/null 2>&1 || true
    fi
    rm -f "${UNIT_PATH}"
    systemctl daemon-reload || true
  fi

  rm -f "${BIN_PATH}" "${SELF_INSTALL_PATH}"
  if [[ -f "${F2B_FILTER}" || -f "${F2B_JAIL}" ]]; then
    rm -f "${F2B_FILTER}" "${F2B_JAIL}"
    if command -v fail2ban-client >/dev/null 2>&1; then
      fail2ban-client reload >/dev/null 2>&1 || log_warn "fail2ban-client reload skipped/failed"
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
    log_info "Preserved ${CONFIG_DIR} and ${DATA_DIR} (re-run with --uninstall --purge to remove)"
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
      -y | --yes)
        ASSUME_YES="true"
        ;;
      -h | --help)
        ACTION="help"
        ;;
      *)
        log_err "Unknown argument '${1:-}' (run with --help for usage)"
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
