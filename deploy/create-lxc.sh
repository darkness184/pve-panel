#!/usr/bin/env bash
# Copyright (c) 2026-2027 pve-panel contributors
# License: MIT
# SPDX-License-Identifier: MIT
# Standalone Proxmox VE 8 / 9 Unprivileged LXC Provisioner for pve-panel
#
# Creates a dedicated, isolated, unprivileged Debian 12 LXC container running pve-panel,
# discovers the Proxmox host vmbr0 IPv4 address, verifies release SHA256SUMS inside the CT,
# optionally migrates an existing host pve-panel.service (preserving trusted_proxies and
# public_origins), and starts the service cleanly under static user pvepanel:pvepanel.
#
# Maintainers / Forks:
#   PVE_PANEL_REPO="my-org/pve-panel" bash deploy/create-lxc.sh

# shellcheck shell=bash
set -Eeuo pipefail

# Upstream repository and release defaults (centralized, user-overridable)
export PVE_PANEL_REPO="${PVE_PANEL_REPO:-darkness184/pve-panel}"
export PVE_PANEL_RELEASE_BASE_URL="${PVE_PANEL_RELEASE_BASE_URL:-https://github.com/${PVE_PANEL_REPO}/releases}"
export PVE_PANEL_VERSION="${PVE_PANEL_VERSION:-latest}"

# Container sizing & placement defaults (aligned with community-scripts json/pve-panel.json)
var_ctid="${var_ctid:-${PVE_PANEL_CTID:-}}"
var_hostname="${var_hostname:-${PVE_PANEL_CT_HOSTNAME:-pve-panel}}"
var_cpu="${var_cpu:-1}"
var_ram="${var_ram:-256}"
var_swap="${var_swap:-0}"
var_disk="${var_disk:-2}"
var_storage="${var_storage:-${PVE_PANEL_CT_STORAGE:-}}"
var_template_storage="${var_template_storage:-${PVE_PANEL_TEMPLATE_STORAGE:-local}}"
var_bridge="${var_bridge:-${PVE_PANEL_BRIDGE:-vmbr0}}"
var_net_ip="${var_net_ip:-${PVE_PANEL_CT_IP:-dhcp}}"
var_net_gw="${var_net_gw:-${PVE_PANEL_CT_GW:-}}"
var_vlan="${var_vlan:-${PVE_PANEL_CT_VLAN:-}}"
var_onboot="${var_onboot:-1}"
var_unprivileged="${var_unprivileged:-1}"
var_tags="${var_tags:-pve-panel}"

# Panel application configuration defaults
var_port="${var_port:-${PVE_PANEL_PORT:-8007}}"
var_bind="${var_bind:-${PVE_PANEL_BIND:-0.0.0.0}}"
var_pve_url="${var_pve_url:-${PVE_PANEL_PVE_URL:-}}"
var_profile="${var_profile:-${PVE_PANEL_PROFILE:-}}"
var_public_mode="${var_public_mode:-${PVE_PANEL_PUBLIC_MODE:-}}"
var_insecure="${var_insecure:-${PVE_PANEL_INSECURE:-false}}"
var_brand_title="${var_brand_title:-${PVE_PANEL_BRAND_TITLE:-PVE Panel}}"
var_trusted_proxies="${var_trusted_proxies:-${PVE_PANEL_TRUSTED_PROXIES:-}}"
var_public_origins="${var_public_origins:-${PVE_PANEL_PUBLIC_ORIGINS:-}}"
var_token="${var_token:-${PVE_PANEL_TOKEN:-}}"
var_panel_password="${var_panel_password:-${PVE_PANEL_PANEL_PASSWORD:-}}"

# Host paths (PVE_PANEL_HOST_ROOT allows offline mocked testing)
HOST_ROOT="${PVE_PANEL_HOST_ROOT:-}"
HOST_CONFIG_FILE="${HOST_ROOT}/etc/pve-panel/config.toml"
HOST_TOKEN_FILE="${HOST_ROOT}/etc/pve-panel/token"
HOST_UNIT_FILE="${HOST_ROOT}/etc/systemd/system/pve-panel.service"
HOST_BIN_FILE="${HOST_ROOT}/usr/local/bin/pve-panel"
HOST_PVE_ROOT_CA="${HOST_ROOT}/etc/pve/pve-root-ca.pem"
SYSTEMCTL_BIN="${PVE_PANEL_SYSTEMCTL_BIN:-systemctl}"

# Migration behavior flags
MIGRATE_HOST_CONFIG="${PVE_PANEL_MIGRATE_HOST_CONFIG:-}"
REMOVE_HOST_SERVICE="${PVE_PANEL_REMOVE_HOST_SERVICE:-}"
ALLOW_NON_PVE="false"
HOST_SERVICE_FOUND="false"
MIGRATED_TRUSTED_PROXIES_TOML=""
MIGRATED_PUBLIC_ORIGINS_TOML=""
MIGRATED_TOKEN_PATH=""
CREATED_CT="false"
TMP_DIR=""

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
  REPLY=""
  if [[ ! -r /dev/tty ]]; then
    return 0
  fi
  read -r -p "${prompt}" REPLY </dev/tty || REPLY=""
}

usage() {
  cat <<'EOF'
Usage: create-lxc.sh [OPTIONS]

Standalone Proxmox VE 8 / 9 host provisioner that creates an isolated, unprivileged
Debian 12 LXC container for pve-panel (recommended Option 1 deployment).

Default LXC Specification:
  unprivileged=1, cores=1, memory=256 MiB, swap=0, rootfs=2G, onboot=1, tags=pve-panel

Options:
  --allow-non-pve   Skip /etc/pve check (for mocked verification environments)
  -h, --help        Show this help text and exit (requires neither root nor network)

Container Environment Variables:
  var_ctid                Target CT ID (default: auto via `pvesh get /cluster/nextid`)
  var_hostname            LXC hostname (default: pve-panel)
  var_cpu                 vCPU cores (default: 1)
  var_ram                 Memory in MiB (default: 256)
  var_swap                Swap in MiB (default: 0)
  var_disk                Root disk size in GiB (default: 2)
  var_storage             Target rootfs storage (default: auto-detected local-lvm/local-zfs/local)
  var_template_storage    Storage for Debian 12 template cache (default: local)
  var_bridge              Host network bridge for CT NIC & IP discovery (default: vmbr0)
  var_net_ip              CT IPv4 config: "dhcp" or CIDR e.g. "192.168.1.50/24" (default: dhcp)
  var_net_gw              Optional CT IPv4 gateway (required when var_net_ip is static CIDR)
  var_vlan                Optional VLAN tag integer (1..4094)
  var_onboot              Start container at host boot (default: 1)
  var_tags                Proxmox CT tags (default: pve-panel)

pve-panel Configuration Environment Variables:
  var_profile             "local" (Local / LAN Comfort, HTTP default) or
                          "public" (Public / Internet Fortress, native TLS 1.3 HTTPS)
  var_public_mode         Boolean alias ("true" -> public, "false" -> local)
  var_pve_url             Upstream PVE URL (default: https://<vmbr0-ipv4>:8006)
  var_bind                Listen IP inside CT (default: 0.0.0.0)
  var_port                Listen port 1..65535 (default: 8007)
  var_insecure            Accept self-signed upstream PVE cert ("true"|"false", default: false)
  var_trusted_proxies     Comma-separated CIDRs/IPs to preserve in config.toml
  var_public_origins      Comma-separated allowed browser origins to preserve in config.toml
  var_brand_title         Custom UI brand title (default: "PVE Panel")
  PVE_PANEL_NONINTERACTIVE Set to "1" to skip TTY prompts and use env/safe defaults
  PVE_PANEL_MIGRATE_HOST_CONFIG  "yes" or "no" when existing host service is detected
  PVE_PANEL_REMOVE_HOST_SERVICE  "yes" or "no" to stop/disable/remove host service after CT is live

Release & Offline Verification Overrides:
  PVE_PANEL_REPO          GitHub owner/repo slug (default: darkness184/pve-panel)
  PVE_PANEL_VERSION       Release tag (e.g. v0.2.0) or "latest" (default: latest)
  PVE_PANEL_RELEASE_BASE_URL Custom mirror base URL ending in /releases
  PVE_PANEL_BINARY        Optional local binary pushed into CT (MUST pair with PVE_PANEL_SHA256SUMS)
  PVE_PANEL_SHA256SUMS    Optional local SHA256SUMS verified inside CT
EOF
}

require_root() {
  if [[ -n "${HOST_ROOT}" && "${PVE_PANEL_SKIP_ROOT_CHECK:-0}" == "1" ]]; then
    return 0
  fi
  if [[ "${EUID}" -ne 0 ]]; then
    log_err "Run create-lxc.sh as root on a Proxmox VE 8/9 host (or run with --help)."
    return 1
  fi
}

check_pve_host_tools() {
  if [[ "${ALLOW_NON_PVE}" != "true" && ! -d "${HOST_ROOT}/etc/pve" ]]; then
    log_err "Proxmox VE host directory ${HOST_ROOT}/etc/pve not found."
    log_info "Run this script on a Proxmox VE 8/9 host, or use deploy/community-scripts/install/pve-panel-install.sh inside an existing container."
    return 1
  fi

  local missing=()
  local cmd
  for cmd in pct pvesh pveam; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
      missing+=("${cmd}")
    fi
  done
  if (( ${#missing[@]} > 0 )); then
    log_err "Missing required Proxmox VE host CLI tool(s): ${missing[*]}"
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

validate_positive_int() {
  local name="${1:-}"
  local val="${2:-}"
  local min="${3:-1}"
  local max="${4:-999999}"
  if [[ ! "${val}" =~ ^[0-9]+$ ]] || (( val < min || val > max )); then
    log_err "Invalid ${name} '${val}': expected integer in range ${min}..${max}"
    return 1
  fi
}

validate_hostname() {
  local h="${1:-}"
  if [[ ! "${h}" =~ ^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$ ]]; then
    log_err "Invalid container hostname '${h}'"
    return 1
  fi
}

validate_port() {
  validate_positive_int "port" "${1:-}" 1 65535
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
    log_err "Upstream Proxmox VE URL cannot be empty"
    return 1
  fi
  if [[ "${u}" =~ [[:space:]\"\'\\] ]] || [[ "${u}" == *$'\n'* || "${u}" == *$'\r'* ]]; then
    log_err "Invalid upstream PVE URL: whitespace, quotes, and control characters are forbidden"
    return 1
  fi
  if [[ "${u}" != http://* && "${u}" != https://* ]]; then
    log_err "Invalid upstream PVE URL '${u}': must begin with http:// or https://"
    return 1
  fi
  local rest="${u#*://}"
  local authority="${rest%%/*}"
  if [[ -z "${authority}" ]]; then
    log_err "Invalid upstream PVE URL '${u}': missing host"
    return 1
  fi
  if [[ "${authority}" == *@* ]]; then
    log_err "Invalid upstream PVE URL: embedded credentials (user:pass@) are forbidden"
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
      log_err "Invalid security profile '${raw}': expected 'local' or 'public'"
      return 1
      ;;
  esac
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

extract_toml_array_raw() {
  local file="${1:-}"
  local key="${2:-}"
  if [[ ! -r "${file}" ]]; then
    return 0
  fi
  awk -v k="${key}" '
    BEGIN { collecting = 0; buf = "" }
    {
      line = $0
      sub(/#.*$/, "", line)
      if (!collecting) {
        if (line ~ "^[[:space:]]*" k "[[:space:]]*=[[:space:]]*\\[") {
          sub("^[[:space:]]*" k "[[:space:]]*=[[:space:]]*", "", line)
          buf = line
          if (index(buf, "]") > 0) {
            sub(/\].*$/, "]", buf)
            gsub(/[[:space:]]+/, " ", buf)
            print buf
            exit
          }
          collecting = 1
        }
      } else {
        buf = buf " " line
        if (index(buf, "]") > 0) {
          sub(/\].*$/, "]", buf)
          gsub(/[[:space:]]+/, " ", buf)
          print buf
          exit
        }
      }
    }
  ' "${file}"
}

extract_toml_scalar() {
  local file="${1:-}"
  local key="${2:-}"
  if [[ ! -r "${file}" ]]; then
    return 0
  fi
  awk -v k="${key}" '
    /^[[:space:]]*#/ { next }
    {
      line = $0
      if (line ~ "^[[:space:]]*" k "[[:space:]]*=") {
        sub("^[[:space:]]*" k "[[:space:]]*=[[:space:]]*", "", line)
        sub(/[[:space:]]+#.*$/, "", line)
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
        if (line ~ /^".*"$/) {
          sub(/^"/, "", line)
          sub(/"$/, "", line)
        }
        print line
        exit
      }
    }
  ' "${file}"
}

discover_host_ip() {
  local bridge="${1:-vmbr0}"
  local ip_addr=""

  if command -v ip >/dev/null 2>&1; then
    ip_addr="$(ip -4 -o addr show dev "${bridge}" scope global 2>/dev/null | awk '{split($4, a, "/"); print a[1]; exit}' || true)"
    if [[ -z "${ip_addr}" ]]; then
      ip_addr="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i=="src") {print $(i+1); exit}}' || true)"
    fi
  fi

  if [[ -z "${ip_addr}" ]] && command -v hostname >/dev/null 2>&1; then
    local ips=""
    ips="$(hostname -I 2>/dev/null || true)"
    ip_addr="${ips%% *}"
  fi

  printf '%s' "${ip_addr}"
}

detect_host_pve_panel_service() {
  local has_unit="false"
  local has_active="false"
  local has_cfg="false"

  if [[ -f "${HOST_UNIT_FILE}" ]]; then
    has_unit="true"
  fi
  if [[ -f "${HOST_CONFIG_FILE}" ]]; then
    has_cfg="true"
  fi
  if command -v "${SYSTEMCTL_BIN}" >/dev/null 2>&1; then
    if "${SYSTEMCTL_BIN}" is-active --quiet pve-panel.service 2>/dev/null || \
       "${SYSTEMCTL_BIN}" is-enabled --quiet pve-panel.service 2>/dev/null; then
      has_active="true"
    fi
  fi

  if [[ "${has_unit}" == "false" && "${has_active}" == "false" && "${has_cfg}" == "false" ]]; then
    return 0
  fi

  HOST_SERVICE_FOUND="true"
  log_warn "Detected an existing host-side pve-panel installation on this Proxmox node."
  if [[ "${has_cfg}" == "true" ]]; then
    log_info "  Host config : ${HOST_CONFIG_FILE}"
  fi
  if [[ "${has_unit}" == "true" || "${has_active}" == "true" ]]; then
    log_info "  Host service: pve-panel.service"
  fi

  local do_migrate="${MIGRATE_HOST_CONFIG}"
  local do_remove="${REMOVE_HOST_SERVICE}"

  if [[ -r /dev/tty && "${PVE_PANEL_NONINTERACTIVE:-0}" != "1" ]]; then
    if [[ -z "${do_migrate}" && "${has_cfg}" == "true" ]]; then
      read_tty "Migrate host settings (trusted_proxies, public_origins, profile, port) into the new LXC? [Y/n]: "
      case "${REPLY:-Y}" in
        [Nn]*) do_migrate="no" ;;
        *) do_migrate="yes" ;;
      esac
    fi
    if [[ -z "${do_remove}" ]]; then
      read_tty "Stop, disable, and remove the host pve-panel.service after the LXC is active? [y/N]: "
      case "${REPLY:-N}" in
        [Yy]*) do_remove="yes" ;;
        *) do_remove="no" ;;
      esac
    fi
  else
    if [[ -z "${do_migrate}" && "${has_cfg}" == "true" ]]; then
      do_migrate="yes"
    fi
    do_remove="${do_remove:-no}"
  fi

  MIGRATE_HOST_CONFIG="${do_migrate:-no}"
  REMOVE_HOST_SERVICE="${do_remove:-no}"

  if [[ "${MIGRATE_HOST_CONFIG}" == "yes" && "${has_cfg}" == "true" ]]; then
    log_info "Reading host configuration from ${HOST_CONFIG_FILE} for LXC migration"
    local h_tp h_po h_pm h_port h_brand h_insec h_tok
    h_tp="$(extract_toml_array_raw "${HOST_CONFIG_FILE}" "trusted_proxies")"
    h_po="$(extract_toml_array_raw "${HOST_CONFIG_FILE}" "public_origins")"
    h_pm="$(extract_toml_scalar "${HOST_CONFIG_FILE}" "public_mode")"
    h_port="$(extract_toml_scalar "${HOST_CONFIG_FILE}" "port")"
    h_brand="$(extract_toml_scalar "${HOST_CONFIG_FILE}" "brand_title")"
    h_insec="$(extract_toml_scalar "${HOST_CONFIG_FILE}" "insecure")"
    h_tok="$(extract_toml_scalar "${HOST_CONFIG_FILE}" "token_file")"

    if [[ -n "${h_tp}" && -z "${var_trusted_proxies}" ]]; then
      MIGRATED_TRUSTED_PROXIES_TOML="${h_tp}"
      log_ok "Preserving trusted_proxies from host config"
    fi
    if [[ -n "${h_po}" && -z "${var_public_origins}" ]]; then
      MIGRATED_PUBLIC_ORIGINS_TOML="${h_po}"
      log_ok "Preserving public_origins from host config"
    fi
    if [[ -n "${h_pm}" && -z "${var_profile}" && -z "${var_public_mode}" ]]; then
      var_public_mode="${h_pm}"
    fi
    if [[ -n "${h_port}" && "${var_port}" == "8007" && -z "${PVE_PANEL_PORT:-}" ]]; then
      var_port="${h_port}"
    fi
    if [[ -n "${h_brand}" && "${var_brand_title}" == "PVE Panel" && -z "${PVE_PANEL_BRAND_TITLE:-}" ]]; then
      var_brand_title="${h_brand}"
    fi
    if [[ -n "${h_insec}" && "${var_insecure}" == "false" && -z "${PVE_PANEL_INSECURE:-}" ]]; then
      var_insecure="${h_insec}"
    fi
    if [[ -n "${h_tok}" && -r "${HOST_ROOT}${h_tok}" ]]; then
      MIGRATED_TOKEN_PATH="${HOST_ROOT}${h_tok}"
      log_ok "Found host Mode B token file for secure migration"
    elif [[ -r "${HOST_TOKEN_FILE}" ]]; then
      MIGRATED_TOKEN_PATH="${HOST_TOKEN_FILE}"
      log_ok "Found host Mode B token file (${HOST_TOKEN_FILE}) for secure migration"
    fi
  fi
}

cleanup_host_service_if_requested() {
  if [[ "${HOST_SERVICE_FOUND}" != "true" || "${REMOVE_HOST_SERVICE}" != "yes" ]]; then
    return 0
  fi

  log_info "Stopping, disabling, and removing legacy host pve-panel.service"
  "${SYSTEMCTL_BIN}" stop pve-panel.service >/dev/null 2>&1 || true
  "${SYSTEMCTL_BIN}" disable pve-panel.service >/dev/null 2>&1 || true
  rm -f "${HOST_UNIT_FILE}" "${HOST_BIN_FILE}" "${HOST_ROOT}/usr/local/sbin/pve-panel-host-tool"
  "${SYSTEMCTL_BIN}" daemon-reload >/dev/null 2>&1 || true
  log_ok "Removed host pve-panel.service (host /etc/pve-panel preserved as backup)"
}

resolve_ctid() {
  if [[ -z "${var_ctid}" ]]; then
    var_ctid="$(pvesh get /cluster/nextid --noborder --noheader 2>/dev/null | tr -d '[:space:]' || true)"
    if [[ -z "${var_ctid}" ]]; then
      var_ctid="$(pvesh get /cluster/nextid 2>/dev/null | grep -Eo '[0-9]+' | head -n 1 || true)"
    fi
  fi
  validate_positive_int "var_ctid" "${var_ctid}" 100 999999999
  if pct status "${var_ctid}" >/dev/null 2>&1; then
    log_err "CT ID ${var_ctid} already exists on this host; choose another var_ctid"
    return 1
  fi
}

detect_rootfs_storage() {
  if [[ -n "${var_storage}" ]]; then
    return 0
  fi
  if command -v pvesm >/dev/null 2>&1; then
    local candidate=""
    candidate="$(pvesm status --content rootdir 2>/dev/null | awk 'NR > 1 && $3 == "active" { print $1 }' | head -n 1 || true)"
    if [[ -n "${candidate}" ]]; then
      var_storage="${candidate}"
      return 0
    fi
  fi
  var_storage="local-lvm"
}

ensure_debian12_template() {
  local tpl_name=""
  if command -v pveam >/dev/null 2>&1; then
    tpl_name="$(pveam list "${var_template_storage}" 2>/dev/null | awk '$1 ~ /debian-12-standard_/ { sub(/^[^:]+:vztmpl\//, "", $1); print $1 }' | sort -V | tail -n 1 || true)"
    if [[ -z "${tpl_name}" ]]; then
      log_info "Updating Proxmox appliance template catalog (pveam update)"
      pveam update >/dev/null
      tpl_name="$(pveam available --section system 2>/dev/null | awk '$2 ~ /^debian-12-standard_/ { print $2 }' | sort -V | tail -n 1 || true)"
      if [[ -z "${tpl_name}" ]]; then
        log_err "Unable to find a debian-12-standard template via pveam available"
        return 1
      fi
      log_info "Downloading Debian 12 template '${tpl_name}' to storage '${var_template_storage}'"
      pveam download "${var_template_storage}" "${tpl_name}"
    fi
  fi
  if [[ -z "${tpl_name}" ]]; then
    log_err "Debian 12 LXC template could not be resolved"
    return 1
  fi
  printf '%s:vztmpl/%s' "${var_template_storage}" "${tpl_name}"
}

detect_asset_name() {
  local arch
  arch="$(uname -m)"
  case "${arch}" in
    x86_64 | amd64) printf '%s' "pve-panel-x86_64-unknown-linux-musl" ;;
    aarch64 | arm64) printf '%s' "pve-panel-aarch64-unknown-linux-musl" ;;
    *)
      log_err "Unsupported host architecture '${arch}' (supported: x86_64, aarch64)"
      return 1
      ;;
  esac
}

configure_inputs() {
  local discovered_ip=""
  discovered_ip="$(discover_host_ip "${var_bridge}")"
  local default_pve_url="https://${discovered_ip:-127.0.0.1}:8006"

  local chosen_profile=""
  if [[ -n "${var_profile}" ]]; then
    chosen_profile="$(normalize_profile "${var_profile}")"
  elif [[ -n "${var_public_mode}" ]]; then
    chosen_profile="$(normalize_profile "${var_public_mode}")"
  fi

  if [[ -r /dev/tty && "${PVE_PANEL_NONINTERACTIVE:-0}" != "1" ]]; then
    if [[ -z "${chosen_profile}" ]]; then
      printf '\nSelect pve-panel security profile:\n'
      printf '  1) Local / LAN Comfort        (HTTP default, 480m idle, loopback jail-exempt)\n'
      printf '  2) Public / Internet Fortress  (Native TLS 1.3 HTTPS, HSTS, Secure cookies, 30m idle)\n'
      read_tty "Profile [1/2] (default: 1): "
      case "${REPLY:-1}" in
        1 | local | Local) chosen_profile="local" ;;
        2 | public | Public) chosen_profile="public" ;;
        *)
          log_err "Invalid selection '${REPLY:-}'"
          return 1
          ;;
      esac
    fi

    if [[ -z "${var_pve_url}" ]]; then
      read_tty "Upstream Proxmox VE URL [${default_pve_url}]: "
      var_pve_url="${REPLY:-${default_pve_url}}"
    fi

    read_tty "Container port [${var_port}]: "
    var_port="${REPLY:-${var_port}}"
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

  validate_hostname "${var_hostname}"
  validate_positive_int "var_cpu" "${var_cpu}" 1 128
  validate_positive_int "var_ram" "${var_ram}" 128 65536
  validate_positive_int "var_swap" "${var_swap}" 0 65536
  validate_positive_int "var_disk" "${var_disk}" 1 1024
  validate_pve_url "${var_pve_url}"
  validate_ip "${var_bind}"
  validate_port "${var_port}"

  if [[ "${var_net_ip}" != "dhcp" && -z "${var_net_gw}" ]]; then
    log_warn "Static var_net_ip='${var_net_ip}' set without var_net_gw; ensure the CT can reach ${var_pve_url}"
  fi
  if [[ -n "${var_vlan}" ]]; then
    validate_positive_int "var_vlan" "${var_vlan}" 1 4094
  fi
}

render_ct_config_toml() {
  local target_cfg="${1:-}"
  local has_pve_ca="${2:-false}"
  local has_token="${3:-false}"

  local escaped_url escaped_bind escaped_brand
  escaped_url="$(toml_escape "${var_pve_url}")"
  escaped_bind="$(toml_escape "${var_bind}")"
  escaped_brand="$(toml_escape "${var_brand_title}")"

  local tp_toml=""
  if [[ -n "${var_trusted_proxies}" ]]; then
    tp_toml="$(csv_to_toml_array "${var_trusted_proxies}")"
  elif [[ -n "${MIGRATED_TRUSTED_PROXIES_TOML}" ]]; then
    tp_toml="${MIGRATED_TRUSTED_PROXIES_TOML}"
  fi

  local po_toml=""
  if [[ -n "${var_public_origins}" ]]; then
    po_toml="$(csv_to_toml_array "${var_public_origins}")"
  elif [[ -n "${MIGRATED_PUBLIC_ORIGINS_TOML}" ]]; then
    po_toml="${MIGRATED_PUBLIC_ORIGINS_TOML}"
  fi

  local ca_line="# ca_cert = \"/etc/pve-panel/pve-root-ca.pem\""
  if [[ "${has_pve_ca}" == "true" && "${var_insecure}" == "false" ]]; then
    ca_line="ca_cert = \"/etc/pve-panel/pve-root-ca.pem\""
  fi

  local token_line="# token_file = \"/etc/pve-panel/token\""
  if [[ "${has_token}" == "true" ]]; then
    token_line="token_file = \"/etc/pve-panel/token\""
  fi

  local password_line="# panel_password = \"\""
  if [[ -n "${var_panel_password}" ]]; then
    local escaped_pw
    escaped_pw="$(toml_escape "${var_panel_password}")"
    password_line="panel_password = \"${escaped_pw}\""
  fi

  local tp_line="# trusted_proxies = []"
  if [[ -n "${tp_toml}" ]]; then
    tp_line="trusted_proxies = ${tp_toml}"
  fi

  local po_line="# public_origins = []"
  if [[ -n "${po_toml}" ]]; then
    po_line="public_origins = ${po_toml}"
  fi

  (
    umask 0077
    install -m 0600 /dev/null "${target_cfg}"
    cat > "${target_cfg}" <<EOF
# pve-panel configuration generated by deploy/create-lxc.sh
# Precedence: Defaults -> config.toml -> PVE_PANEL_* env vars -> CLI flags
schema_version = 2

public_mode = ${var_public_mode}
auto_tls = false

bind = "${escaped_bind}"
port = ${var_port}
brand_title = "${escaped_brand}"
data_dir = "/var/lib/pve-panel"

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
  )
}

render_ct_systemd_unit() {
  local target_unit="${1:-}"
  cat > "${target_unit}" <<'EOF'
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

[Install]
WantedBy=multi-user.target
EOF
}

resolve_download_base() {
  if [[ -z "${PVE_PANEL_VERSION}" || "${PVE_PANEL_VERSION}" == "latest" ]]; then
    printf '%s/latest/download' "${PVE_PANEL_RELEASE_BASE_URL}"
    return 0
  fi
  local tag="${PVE_PANEL_VERSION}"
  if [[ "${tag}" != v* ]]; then
    tag="v${tag}"
  fi
  if [[ ! "${tag}" =~ ^v[0-9A-Za-z._-]+$ || "${tag}" == *..* ]]; then
    log_err "Invalid PVE_PANEL_VERSION '${PVE_PANEL_VERSION}'"
    return 1
  fi
  printf '%s/download/%s' "${PVE_PANEL_RELEASE_BASE_URL}" "${tag}"
}

detect_ct_ip() {
  local ctid="${1:-}"
  local tries=0
  local ip_out=""
  while (( tries < 15 )); do
    ip_out="$(pct exec "${ctid}" -- sh -c 'hostname -I 2>/dev/null || true' 2>/dev/null | awk '{print $1}' || true)"
    if [[ -n "${ip_out}" && "${ip_out}" != "127.0.0.1" ]]; then
      printf '%s' "${ip_out}"
      return 0
    fi
    sleep 1
    tries=$((tries + 1))
  done
  if [[ "${var_net_ip}" != "dhcp" ]]; then
    printf '%s' "${var_net_ip%%/*}"
  fi
}

main() {
  while (( $# > 0 )); do
    case "${1:-}" in
      -h | --help)
        usage
        return 0
        ;;
      --allow-non-pve)
        ALLOW_NON_PVE="true"
        shift
        ;;
      *)
        log_err "Unknown option '${1:-}' (run with --help for usage)"
        return 1
        ;;
    esac
  done

  require_root
  check_pve_host_tools
  detect_host_pve_panel_service
  configure_inputs
  resolve_ctid
  detect_rootfs_storage

  local template_vol
  template_vol="$(ensure_debian12_template)"
  local asset_name
  asset_name="$(detect_asset_name)"
  local dl_base
  dl_base="$(resolve_download_base)"

  local net0="name=eth0,bridge=${var_bridge},ip=${var_net_ip}"
  if [[ -n "${var_net_gw}" ]]; then
    net0="${net0},gw=${var_net_gw}"
  fi
  if [[ -n "${var_vlan}" ]]; then
    net0="${net0},tag=${var_vlan}"
  fi

  log_info "Creating unprivileged LXC CT ${var_ctid} (${var_hostname}) on storage '${var_storage}' (${var_cpu} vCPU, ${var_ram} MiB RAM, ${var_disk} GiB rootfs)"
  pct create "${var_ctid}" "${template_vol}" \
    --hostname "${var_hostname}" \
    --unprivileged "${var_unprivileged}" \
    --cores "${var_cpu}" \
    --memory "${var_ram}" \
    --swap "${var_swap}" \
    --rootfs "${var_storage}:${var_disk}" \
    --net0 "${net0}" \
    --onboot "${var_onboot}" \
    --tags "${var_tags}" \
    --features nesting=1
  CREATED_CT="true"

  log_info "Starting LXC CT ${var_ctid}"
  pct start "${var_ctid}"

  TMP_DIR="$(mktemp -d)"

  local has_pve_ca="false"
  if [[ -r "${HOST_PVE_ROOT_CA}" && "${var_insecure}" == "false" ]]; then
    has_pve_ca="true"
  fi

  local has_token="false"
  local staged_token="${TMP_DIR}/token"
  if [[ -n "${var_token}" ]]; then
    (
      umask 0077
      printf '%s\n' "${var_token}" > "${staged_token}"
    )
    has_token="true"
  elif [[ -n "${MIGRATED_TOKEN_PATH}" && -r "${MIGRATED_TOKEN_PATH}" ]]; then
    (
      umask 0077
      cp "${MIGRATED_TOKEN_PATH}" "${staged_token}"
    )
    has_token="true"
  fi

  render_ct_config_toml "${TMP_DIR}/config.toml" "${has_pve_ca}" "${has_token}"
  render_ct_systemd_unit "${TMP_DIR}/pve-panel.service"

  local offline_mode="false"
  if [[ -n "${PVE_PANEL_BINARY:-}" || -n "${PVE_PANEL_SHA256SUMS:-}" ]]; then
    if [[ -z "${PVE_PANEL_BINARY:-}" || -z "${PVE_PANEL_SHA256SUMS:-}" ]]; then
      log_err "Offline provisioning requires BOTH PVE_PANEL_BINARY and PVE_PANEL_SHA256SUMS"
      return 1
    fi
    if [[ ! -r "${PVE_PANEL_BINARY}" || ! -r "${PVE_PANEL_SHA256SUMS}" ]]; then
      log_err "PVE_PANEL_BINARY or PVE_PANEL_SHA256SUMS is not readable"
      return 1
    fi
    offline_mode="true"
  fi

  log_info "Preparing directories and configuration inside CT ${var_ctid}"
  pct exec "${var_ctid}" -- bash -Eeuo pipefail -c '
    install -d -m 0750 /etc/pve-panel /var/lib/pve-panel /var/log/pve-panel
    install -d -m 0700 /tmp/pve-panel-stage
  '
  pct push "${var_ctid}" "${TMP_DIR}/config.toml" /etc/pve-panel/config.toml --perms 0600
  pct push "${var_ctid}" "${TMP_DIR}/pve-panel.service" /etc/systemd/system/pve-panel.service --perms 0644

  if [[ "${has_pve_ca}" == "true" ]]; then
    pct push "${var_ctid}" "${HOST_PVE_ROOT_CA}" /etc/pve-panel/pve-root-ca.pem --perms 0644
    log_ok "Copied Proxmox Root CA into CT ${var_ctid} (/etc/pve-panel/pve-root-ca.pem)"
  fi
  if [[ "${has_token}" == "true" ]]; then
    pct push "${var_ctid}" "${staged_token}" /etc/pve-panel/token --perms 0600
    log_ok "Provisioned Mode B API token file inside CT ${var_ctid} (0600)"
  fi
  if [[ "${offline_mode}" == "true" ]]; then
    pct push "${var_ctid}" "${PVE_PANEL_BINARY}" "/tmp/pve-panel-stage/${asset_name}" --perms 0755
    pct push "${var_ctid}" "${PVE_PANEL_SHA256SUMS}" /tmp/pve-panel-stage/SHA256SUMS --perms 0644
  fi

  log_info "Installing and verifying ${asset_name} (SHA256SUMS + --self-test) inside CT ${var_ctid}"
  pct exec "${var_ctid}" -- env \
    ASSET_NAME="${asset_name}" \
    DL_BASE="${dl_base}" \
    OFFLINE_MODE="${offline_mode}" \
    bash -Eeuo pipefail -s <<'CT_SCRIPT'
export DEBIAN_FRONTEND=noninteractive

if [[ "${OFFLINE_MODE}" != "true" ]]; then
  if ! command -v curl >/dev/null 2>&1 || [[ ! -d /etc/ssl/certs ]]; then
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends curl ca-certificates
  fi
  curl -fsSL --retry 3 --retry-delay 2 -o "/tmp/pve-panel-stage/${ASSET_NAME}" "${DL_BASE}/${ASSET_NAME}"
  curl -fsSL --retry 3 --retry-delay 2 -o /tmp/pve-panel-stage/SHA256SUMS "${DL_BASE}/SHA256SUMS"
fi

match_count="$(awk -v target="${ASSET_NAME}" 'NF == 2 { f = $2; sub(/^\*/, "", f); if (f == target) c++ } END { print c + 0 }' /tmp/pve-panel-stage/SHA256SUMS)"
if [[ "${match_count}" -ne 1 ]]; then
  printf '[ERR ] SHA256SUMS must contain exactly one entry for %s (found %s)\n' "${ASSET_NAME}" "${match_count}" >&2
  exit 1
fi
expected_sha="$(awk -v target="${ASSET_NAME}" 'NF == 2 { f = $2; sub(/^\*/, "", f); if (f == target) print $1 }' /tmp/pve-panel-stage/SHA256SUMS)"
if [[ ! "${expected_sha}" =~ ^[0-9a-fA-F]{64}$ ]]; then
  printf '[ERR ] Malformed SHA-256 digest in SHA256SUMS for %s\n' "${ASSET_NAME}" >&2
  exit 1
fi
(
  cd /tmp/pve-panel-stage || exit 1
  printf '%s  %s\n' "${expected_sha}" "${ASSET_NAME}" | sha256sum -c --strict - >/dev/null
)

install -m 0755 -o root -g root "/tmp/pve-panel-stage/${ASSET_NAME}" /usr/local/bin/pve-panel
rm -rf /tmp/pve-panel-stage

nologin_shell="/bin/false"
if [[ -x /usr/sbin/nologin ]]; then
  nologin_shell="/usr/sbin/nologin"
elif [[ -x /sbin/nologin ]]; then
  nologin_shell="/sbin/nologin"
fi

if ! getent group pvepanel >/dev/null 2>&1; then
  groupadd --system pvepanel
fi
if ! id -u pvepanel >/dev/null 2>&1; then
  useradd --system --gid pvepanel --home-dir /var/lib/pve-panel --no-create-home --shell "${nologin_shell}" pvepanel
fi

chown root:pvepanel /etc/pve-panel
chmod 0750 /etc/pve-panel
chown -R pvepanel:pvepanel /var/lib/pve-panel /var/log/pve-panel
chmod 0750 /var/lib/pve-panel /var/log/pve-panel

if [[ ! -f /etc/pve-panel/pve-panel.env ]]; then
  umask 0077
  install -m 0600 /dev/null /etc/pve-panel/pve-panel.env
  printf '# Optional PVE_PANEL_* environment overrides\n' > /etc/pve-panel/pve-panel.env
fi

for cfg_item in /etc/pve-panel/config.toml /etc/pve-panel/pve-panel.env /etc/pve-panel/token; do
  if [[ -f "${cfg_item}" ]]; then
    chown pvepanel:pvepanel "${cfg_item}"
    chmod 0600 "${cfg_item}"
  fi
done
if [[ -f /etc/pve-panel/pve-root-ca.pem ]]; then
  chown root:pvepanel /etc/pve-panel/pve-root-ca.pem
  chmod 0644 /etc/pve-panel/pve-root-ca.pem
fi

/usr/local/bin/pve-panel --self-test --config /etc/pve-panel/config.toml >/dev/null

systemctl daemon-reload
systemctl enable --now pve-panel.service
tries=0
while (( tries < 15 )); do
  if systemctl is-active --quiet pve-panel.service; then
    break
  fi
  sleep 1
  tries=$((tries + 1))
done
systemctl is-active --quiet pve-panel.service
CT_SCRIPT

  log_ok "Verified SHA256SUMS, ran --self-test, and started pve-panel.service inside CT ${var_ctid}"

  cleanup_host_service_if_requested

  local ct_ip=""
  ct_ip="$(detect_ct_ip "${var_ctid}")"
  local scheme="http"
  if [[ "${var_public_mode}" == "true" ]]; then
    scheme="https"
  fi

  printf '\n'
  log_ok "pve-panel unprivileged LXC provisioning complete!"
  printf '  CT ID          : %s\n' "${var_ctid}"
  printf '  Hostname       : %s\n' "${var_hostname}"
  printf '  LXC Panel URL  : %s://%s:%s\n' "${scheme}" "${ct_ip:-<ct-ip>}" "${var_port}"
  printf '  Upstream PVE   : %s\n' "${var_pve_url}"
  printf '  CT Config      : /etc/pve-panel/config.toml (inside CT %s)\n' "${var_ctid}"
  printf '  Resources      : unprivileged=%s, cores=%s, memory=%sMiB, swap=%sMiB, rootfs=%sG, onboot=%s, tags=%s\n' \
    "${var_unprivileged}" "${var_cpu}" "${var_ram}" "${var_swap}" "${var_disk}" "${var_onboot}" "${var_tags}"
  printf '  Inspect Logs   : pct exec %s -- journalctl -u pve-panel -f\n' "${var_ctid}"
  if [[ "${CREATED_CT}" == "true" ]]; then
    printf '  Tradeoff Note  : Isolated LXC mode protects the PVE host; bare-metal sysfs °C/W sensors are disabled inside LXC.\n'
  fi
}

if [[ -z "${BASH_SOURCE[0]:-}" || "${BASH_SOURCE[0]:-}" == "${0:-}" ]]; then
  main "$@"
fi
