#!/usr/bin/env bash
# Copyright (c) 2026 pve-panel contributors
# License: MIT
# SPDX-License-Identifier: MIT
# Proxmox VE Community-Scripts LXC Container Wrapper for pve-panel
#
# Maintainers: override PVE_PANEL_REPO to point at a fork or mirror:
#   PVE_PANEL_REPO="my-org/pve-panel" bash ct/pve-panel.sh

# shellcheck shell=bash
set -Eeuo pipefail

# Upstream repository slug (single centralized, user-overridable source)
export PVE_PANEL_REPO="${PVE_PANEL_REPO:-darkness184/pve-panel}"
export PVE_PANEL_RELEASE_BASE_URL="${PVE_PANEL_RELEASE_BASE_URL:-https://github.com/${PVE_PANEL_REPO}/releases}"
export PVE_PANEL_VERSION="${PVE_PANEL_VERSION:-latest}"

# Standard community-scripts LXC container metadata
export APP="pve-panel"
export var_tags="${var_tags:-pve-panel;proxmox;management;rust}"
export var_cpu="${var_cpu:-1}"
export var_ram="${var_ram:-256}"
export var_disk="${var_disk:-2}"
export var_os="${var_os:-debian}"
export var_version="${var_version:-12}"
export var_unprivileged="${var_unprivileged:-1}"

# pve-panel application configuration variables (inherited by install/pve-panel-install.sh)
export var_port="${var_port:-8007}"
export var_bind="${var_bind:-0.0.0.0}"
export var_pve_url="${var_pve_url:-}"
export var_profile="${var_profile:-}"
export var_public_mode="${var_public_mode:-}"
export var_insecure="${var_insecure:-false}"
export var_trusted_proxies="${var_trusted_proxies:-${PVE_PANEL_TRUSTED_PROXIES:-}}"
export var_public_origins="${var_public_origins:-${PVE_PANEL_PUBLIC_ORIGINS:-}}"
export var_token="${var_token:-${PVE_PANEL_TOKEN:-}}"
export var_panel_password="${var_panel_password:-${PVE_PANEL_PANEL_PASSWORD:-}}"

TMP_DIR=""

cleanup() {
  if [[ -n "${TMP_DIR}" && -d "${TMP_DIR}" ]]; then
    rm -rf "${TMP_DIR}"
  fi
}
trap cleanup EXIT

usage() {
  cat <<'EOF'
Usage: pve-panel.sh [OPTIONS]

Community-Scripts LXC Container wrapper for pve-panel (Proxmox VE control panel).

Options:
  --update          Run verified in-place binary update inside an existing pve-panel CT
  --uninstall       Remove an existing pve-panel installation inside the current CT
  -h, --help        Show this help text and exit (requires neither root nor network)

Container Metadata Environment Variables:
  var_cpu           vCPU cores for LXC CT (default: 1)
  var_ram           RAM in MiB for LXC CT (default: 256)
  var_disk          Root disk size in GiB (default: 2)
  var_os            Container OS template (default: debian)
  var_version       Container OS version (default: 12)
  var_unprivileged  1 = unprivileged CT (default: 1)

pve-panel Configuration Environment Variables:
  var_profile       Deployment profile: "local" (Local / LAN Comfort, HTTP default)
                    or "public" (Public / Internet Fortress, native TLS 1.3 HTTPS)
  var_public_mode   Boolean alias for var_profile ("true" -> public, "false" -> local)
  var_pve_url       Upstream Proxmox VE URL (e.g. https://192.168.1.10:8006)
  var_bind          Listen IP inside the container (default: 0.0.0.0)
  var_port          Listen TCP port 1..65535 (default: 8007)
  var_insecure      Accept self-signed upstream PVE TLS cert ("true" or "false", default: false)
  var_trusted_proxies Optional comma-separated reverse-proxy IPs/CIDRs
  var_public_origins  Optional comma-separated allowed external browser origins
  var_token         Optional PVE API token for Mode B Appliance Mode (stored 0600 in token file)
  var_panel_password Optional panel login password in Mode B Appliance Mode

Release Source Overrides:
  PVE_PANEL_REPO              GitHub owner/repo slug (default: darkness184/pve-panel)
  PVE_PANEL_VERSION           Release tag (e.g. v0.1.0) or "latest" (default: latest)
  PVE_PANEL_RELEASE_BASE_URL  Custom mirror base URL ending in /releases
  COMMUNITY_SCRIPTS_BUILD_FUNC Optional local path to community-scripts misc/build.func
EOF
}

# Fallback helper stubs when community-scripts misc/build.func is not sourced locally
header_info() {
  printf '\n=== %s (LXC Container Wrapper) ===\n' "${APP}"
}

color() {
  :
}

catch_errors() {
  :
}

msg_info() {
  printf '[INFO] %s\n' "${1:-}"
}

msg_ok() {
  printf '[ OK ] %s\n' "${1:-}"
}

msg_error() {
  printf '[ERR ] %s\n' "${1:-}" >&2
}

read_tty() {
  local prompt="${1:-}"
  REPLY=""
  if [[ ! -r /dev/tty ]]; then
    return 0
  fi
  read -r -p "${prompt}" REPLY </dev/tty || REPLY=""
}

load_community_scripts_framework() {
  if [[ -n "${COMMUNITY_SCRIPTS_BUILD_FUNC:-}" ]]; then
    if [[ ! -r "${COMMUNITY_SCRIPTS_BUILD_FUNC}" ]]; then
      msg_error "COMMUNITY_SCRIPTS_BUILD_FUNC is set but not readable: ${COMMUNITY_SCRIPTS_BUILD_FUNC}"
      return 1
    fi
    # shellcheck source=/dev/null
    source "${COMMUNITY_SCRIPTS_BUILD_FUNC}"
  fi
}

validate_port() {
  local p="${1:-}"
  if [[ ! "${p}" =~ ^[0-9]+$ ]] || (( p < 1 || p > 65535 )); then
    msg_error "Invalid port '${p}': expected integer in range 1..65535"
    return 1
  fi
}

validate_ip() {
  local ip="${1:-}"
  if [[ -z "${ip}" || "${ip}" =~ [[:space:]\"\'\\] ]]; then
    msg_error "Invalid bind IP '${ip}'"
    return 1
  fi
  if [[ "${ip}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    local o1 o2 o3 o4
    IFS='.' read -r o1 o2 o3 o4 <<< "${ip}"
    if (( o1 <= 255 && o2 <= 255 && o3 <= 255 && o4 <= 255 )); then
      return 0
    fi
    msg_error "Invalid IPv4 bind address '${ip}'"
    return 1
  fi
  if [[ "${ip}" == *:* && "${ip}" =~ ^[0-9a-fA-F:.]+$ ]]; then
    return 0
  fi
  msg_error "Invalid bind IP '${ip}': expected IPv4 or IPv6 literal"
  return 1
}

validate_pve_url() {
  local u="${1:-}"
  if [[ -z "${u}" ]]; then
    msg_error "Upstream Proxmox VE URL (var_pve_url) cannot be empty"
    return 1
  fi
  if [[ "${u}" =~ [[:space:]\"\'\\] ]]; then
    msg_error "Invalid var_pve_url: must not contain whitespace, quotes, or backslashes"
    return 1
  fi
  if [[ "${u}" != http://* && "${u}" != https://* ]]; then
    msg_error "Invalid var_pve_url '${u}': must begin with http:// or https://"
    return 1
  fi
  local rest="${u#*://}"
  local authority="${rest%%/*}"
  if [[ -z "${authority}" ]]; then
    msg_error "Invalid var_pve_url '${u}': missing host"
    return 1
  fi
  if [[ "${authority}" == *@* ]]; then
    msg_error "Invalid var_pve_url: embedded credentials (user:pass@) are forbidden"
    return 1
  fi
}

normalize_profile() {
  local raw="${1:-}"
  local lower
  lower="$(printf '%s' "${raw}" | tr '[:upper:]' '[:lower:]')"
  case "${lower}" in
    "" | "local" | "comfort" | "false" | "0" | "no")
      printf '%s' "local"
      ;;
    "public" | "fortress" | "https" | "true" | "1" | "yes")
      printf '%s' "public"
      ;;
    *)
      msg_error "Invalid profile '${raw}': expected 'local' or 'public'"
      return 1
      ;;
  esac
}

detect_default_pve_url() {
  local host_ip=""
  if command -v hostname >/dev/null 2>&1; then
    local ips=""
    ips="$(hostname -I 2>/dev/null || true)"
    host_ip="${ips%% *}"
  fi
  if [[ -n "${host_ip}" ]]; then
    printf 'https://%s:8006' "${host_ip}"
  else
    printf '%s' "https://127.0.0.1:8006"
  fi
}

configure_panel_vars() {
  local chosen_profile=""
  local default_pve_url
  default_pve_url="$(detect_default_pve_url)"

  if [[ -n "${var_profile}" ]]; then
    chosen_profile="$(normalize_profile "${var_profile}")"
  elif [[ -n "${var_public_mode}" ]]; then
    chosen_profile="$(normalize_profile "${var_public_mode}")"
  fi

  if [[ -r /dev/tty && "${PVE_PANEL_NONINTERACTIVE:-0}" != "1" ]]; then
    if [[ -z "${chosen_profile}" ]]; then
      printf '\nSelect pve-panel security profile:\n'
      printf '  1) Local / LAN Comfort       (HTTP default, 480m idle, loopback jail-exempt)\n'
      printf '  2) Public / Internet Fortress (Native TLS 1.3 HTTPS, HSTS, Secure cookies, 30m idle)\n'
      local choice=""
      read_tty "Profile [1/2] (default: 1): "
      choice="${REPLY:-}"
      case "${choice:-1}" in
        1 | local | Local) chosen_profile="local" ;;
        2 | public | Public) chosen_profile="public" ;;
        *)
          msg_error "Invalid selection '${choice}'"
          return 1
          ;;
      esac
    fi

    if [[ -z "${var_pve_url}" ]]; then
      local input_url=""
      read_tty "Upstream Proxmox VE URL [${default_pve_url}]: "
      input_url="${REPLY:-}"
      var_pve_url="${input_url:-${default_pve_url}}"
    fi

    local input_bind=""
    read_tty "Container bind IP [${var_bind}]: "
    input_bind="${REPLY:-}"
    var_bind="${input_bind:-${var_bind}}"

    local input_port=""
    read_tty "Panel listen port [${var_port}]: "
    input_port="${REPLY:-}"
    var_port="${input_port:-${var_port}}"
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

  validate_pve_url "${var_pve_url}"
  validate_ip "${var_bind}"
  validate_port "${var_port}"

  export var_profile var_public_mode var_pve_url var_bind var_port var_insecure var_trusted_proxies var_public_origins
}

detect_asset_name() {
  local arch
  arch="$(uname -m)"
  case "${arch}" in
    x86_64 | amd64) printf '%s' "pve-panel-x86_64-unknown-linux-musl" ;;
    aarch64 | arm64) printf '%s' "pve-panel-aarch64-unknown-linux-musl" ;;
    *)
      msg_error "Unsupported CPU architecture '${arch}' (supported: x86_64, aarch64)"
      return 1
      ;;
  esac
}

update_script() {
  header_info
  if [[ "${EUID}" -ne 0 ]]; then
    msg_error "update_script must be executed as root inside the pve-panel container"
    return 1
  fi
  if [[ ! -x /usr/local/bin/pve-panel && ! -f /etc/pve-panel/config.toml ]]; then
    msg_error "No existing ${APP} installation found (/usr/local/bin/pve-panel or /etc/pve-panel/config.toml missing)"
    return 1
  fi

  if [[ -x /usr/local/sbin/pve-panel-install ]]; then
    msg_info "Running verified in-place update via /usr/local/sbin/pve-panel-install --update"
    /usr/local/sbin/pve-panel-install --update
    msg_ok "Updated ${APP} successfully"
    return 0
  fi

  local asset_name
  asset_name="$(detect_asset_name)"
  local dl_base
  if [[ -z "${PVE_PANEL_VERSION}" || "${PVE_PANEL_VERSION}" == "latest" ]]; then
    dl_base="${PVE_PANEL_RELEASE_BASE_URL}/latest/download"
  else
    local tag="${PVE_PANEL_VERSION}"
    if [[ "${tag}" != v* ]]; then
      tag="v${tag}"
    fi
    if [[ ! "${tag}" =~ ^v[0-9A-Za-z._-]+$ || "${tag}" == *..* ]]; then
      msg_error "Invalid PVE_PANEL_VERSION '${PVE_PANEL_VERSION}'"
      return 1
    fi
    dl_base="${PVE_PANEL_RELEASE_BASE_URL}/download/${tag}"
  fi

  TMP_DIR="$(mktemp -d)"
  msg_info "Downloading ${asset_name} and SHA256SUMS from ${dl_base}"
  curl -fsSL --retry 3 --retry-delay 2 -o "${TMP_DIR}/${asset_name}" "${dl_base}/${asset_name}"
  curl -fsSL --retry 3 --retry-delay 2 -o "${TMP_DIR}/SHA256SUMS" "${dl_base}/SHA256SUMS"

  local match_count=""
  match_count="$(awk -v target="${asset_name}" 'NF == 2 { f = $2; sub(/^\*/, "", f); if (f == target) c++ } END { print c + 0 }' "${TMP_DIR}/SHA256SUMS")"
  if [[ "${match_count}" -ne 1 ]]; then
    msg_error "SHA256SUMS must contain exactly one entry for '${asset_name}' (found ${match_count})"
    return 1
  fi
  local expected_sha=""
  expected_sha="$(awk -v target="${asset_name}" 'NF == 2 { f = $2; sub(/^\*/, "", f); if (f == target) print $1 }' "${TMP_DIR}/SHA256SUMS")"
  if [[ ! "${expected_sha}" =~ ^[0-9a-fA-F]{64}$ ]]; then
    msg_error "SHA256SUMS verification failed: missing or malformed checksum for ${asset_name}"
    return 1
  fi
  (
    cd "${TMP_DIR}" || exit 1
    printf '%s  %s\n' "${expected_sha}" "${asset_name}" | sha256sum -c --strict - >/dev/null
  )
  msg_ok "SHA256 checksum verified"

  local bin_path="/usr/local/bin/pve-panel"
  local config_file="/etc/pve-panel/config.toml"
  local staged_bin="/usr/local/bin/.pve-panel.update.$$.tmp"
  local prev_bin="${bin_path}.prev"

  install -m 0755 -o root -g root "${TMP_DIR}/${asset_name}" "${staged_bin}"
  if ! "${staged_bin}" --self-test >/dev/null; then
    rm -f "${staged_bin}"
    msg_error "Staged ${APP} binary failed --self-test; aborting update (live binary and config untouched)"
    return 1
  fi
  msg_ok "Verified staged binary via --self-test"

  if [[ -x "${bin_path}" ]]; then
    cp -pf "${bin_path}" "${prev_bin}"
    chmod 0755 "${prev_bin}"
  fi
  mv -f "${staged_bin}" "${bin_path}"

  if ! "${bin_path}" --self-test >/dev/null; then
    msg_error "Installed ${APP} binary failed post-swap --self-test; rolling back to ${prev_bin}"
    if [[ -f "${prev_bin}" ]]; then
      cp -pf "${prev_bin}" "${bin_path}"
      chmod 0755 "${bin_path}"
    fi
    return 1
  fi

  if [[ -f "${config_file}" ]]; then
    if ! "${bin_path}" config migrate --config "${config_file}"; then
      msg_error "Config schema migration failed for ${config_file}; rolling back to ${prev_bin}"
      if [[ -f "${prev_bin}" ]]; then
        cp -pf "${prev_bin}" "${bin_path}"
        chmod 0755 "${bin_path}"
      fi
      return 1
    fi
  fi

  systemctl daemon-reload
  if ! systemctl restart pve-panel.service || ! systemctl is-active --quiet pve-panel.service; then
    msg_error "pve-panel failed to restart after update; rolling back to ${prev_bin}"
    if [[ -f "${prev_bin}" ]]; then
      cp -pf "${prev_bin}" "${bin_path}"
      chmod 0755 "${bin_path}"
      systemctl restart pve-panel.service || true
    fi
    return 1
  fi
  msg_ok "Updated ${APP} and preserved /etc/pve-panel/config.toml, tokens, TLS, and /var/lib/pve-panel/"
}

main() {
  case "${1:-}" in
    -h | --help)
      usage
      return 0
      ;;
    --update)
      load_community_scripts_framework
      update_script
      return 0
      ;;
    --uninstall)
      if [[ "${EUID}" -ne 0 ]]; then
        msg_error "Run --uninstall as root inside the pve-panel container"
        return 1
      fi
      if [[ ! -x /usr/local/sbin/pve-panel-install ]]; then
        msg_error "Installer helper /usr/local/sbin/pve-panel-install not found; run the standalone installer inside the CT with --uninstall"
        return 1
      fi
      /usr/local/sbin/pve-panel-install --uninstall
      return $?
      ;;
    "")
      ;;
    *)
      msg_error "Unknown option '${1:-}' (run with --help for usage)"
      return 1
      ;;
  esac

  load_community_scripts_framework
  header_info
  color
  catch_errors

  if [[ "${EUID}" -ne 0 ]]; then
    msg_error "Run this script as root on a Proxmox VE host (or run with --help)"
    return 1
  fi

  configure_panel_vars

  if declare -F start >/dev/null 2>&1 && declare -F build_container >/dev/null 2>&1; then
    start
    build_container
    if declare -F description >/dev/null 2>&1; then
      description
    fi
    local scheme="http"
    if [[ "${var_public_mode}" == "true" ]]; then
      scheme="https"
    fi
    msg_ok "Completed ${APP} LXC setup (${var_profile} profile)"
    if [[ -n "${IP:-}" ]]; then
      msg_info "Access ${APP} at: ${scheme}://${IP}:${var_port}"
    fi
  else
    msg_error "community-scripts build.func runtime is not loaded (start/build_container unavailable)."
    msg_info "To provision an isolated LXC standalone on Proxmox VE 8/9 without build.func, run deploy/create-lxc.sh"
    msg_info "or set COMMUNITY_SCRIPTS_BUILD_FUNC=/path/to/misc/build.func, or run install/pve-panel-install.sh inside an existing CT."
    return 1
  fi
}

if [[ -z "${BASH_SOURCE[0]:-}" || "${BASH_SOURCE[0]:-}" == "${0:-}" ]]; then
  main "$@"
fi
