//! Wave 3 (W3-3): Proxmox VE Visual Firewall Packet Tracer / Dry-Run Evaluation Engine.
//!
//! Faithfully mirrors Proxmox VE's `pve-firewall` evaluation chain:
//! 1. Enablement checks: Datacenter `enable` -> Node `enable` -> Guest `enable` + NIC `firewall=1`.
//! 2. Host Management IPSet / Anti-Lockout implicit rules (`+management` IPSet or `local_network` + cluster node IPs on configured PVE/panel management ports, SSH `22`, `3128`, `5900:5999`).
//! 3. Security Group recursive expansion (`GROUP-...` / `type == "group"`, safely cycle-bounded), Alias resolution (`alias` / `dc/alias`), and IPSet matching (`+ipset` / `-ipset`, IPv4/IPv6 `/24`, `/32`, IP ranges, and `nomatch=1` exclusions).
//! 4. Ordered rule evaluation (`IN`/`OUT`/`FORWARD`, `ACCEPT`/`DROP`/`REJECT`, macros, port lists/ranges, ICMP type).
//! 5. Default input/output policy (`DROP`/`ACCEPT`/`REJECT`).

use crate::error::AppError;
use crate::pve::propstring::PropString;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

const MAX_GROUP_DEPTH: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum SimDirection {
    In,
    Out,
}

impl SimDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::In => "IN",
            Self::Out => "OUT",
        }
    }

    pub fn pve_rule_type(self) -> &'static str {
        match self {
            Self::In => "in",
            Self::Out => "out",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum SimProtocol {
    Tcp,
    Udp,
    Icmp,
}

impl SimProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
            Self::Icmp => "ICMP",
        }
    }

    pub fn lower_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Icmp => "icmp",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct SimulateFirewallRawTarget {
    #[serde(default)]
    pub node: String,
    #[serde(default)]
    pub vmid: Option<serde_json::Value>,
    #[serde(default)]
    pub guest_type: Option<String>,
    #[serde(default)]
    pub nic: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SimulateFirewallRawRequest {
    #[serde(default)]
    pub direction: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub source_ip: String,
    #[serde(default)]
    pub dest_ip: Option<String>,
    #[serde(default)]
    pub dest_port: Option<serde_json::Value>,
    #[serde(default)]
    pub source_port: Option<serde_json::Value>,
    #[serde(default)]
    pub icmp_type: Option<serde_json::Value>,
    pub target: SimulateFirewallRawTarget,
    #[serde(default)]
    pub assume_enabled: bool,
}

#[derive(Debug, Clone)]
pub struct ValidatedSimTarget {
    pub node: String,
    pub vmid: Option<u32>,
    pub guest_type: Option<String>,
    pub nic: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ValidatedSimRequest {
    pub direction: SimDirection,
    pub protocol: SimProtocol,
    pub source_ip: IpAddr,
    pub dest_ip: Option<IpAddr>,
    pub dest_port: Option<u16>,
    pub source_port: Option<u16>,
    pub icmp_type: Option<String>,
    pub target: ValidatedSimTarget,
    pub assume_enabled: bool,
}

#[derive(Debug, Clone)]
pub struct GuestFirewallSnapshot {
    pub guest_type: String,
    pub vmid: u32,
    pub guest_name: String,
    pub options: serde_json::Value,
    pub rules: Vec<serde_json::Value>,
    pub config: serde_json::Value,
}

#[derive(Debug, Clone)]
pub struct FirewallConfigSnapshot {
    pub cluster_id: String,
    pub node: String,
    pub panel_mgmt_port: u16,
    pub pve_mgmt_ports: Vec<u16>,
    pub cluster_node_ips: Vec<IpAddr>,
    pub target_node_ip: Option<IpAddr>,
    pub cluster_options: serde_json::Value,
    pub cluster_rules: Vec<serde_json::Value>,
    pub groups: HashMap<String, Vec<serde_json::Value>>,
    pub aliases: HashMap<String, String>,
    pub ipsets: HashMap<String, Vec<(String, bool)>>,
    pub node_options: serde_json::Value,
    pub node_rules: Vec<serde_json::Value>,
    pub guest: Option<GuestFirewallSnapshot>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SimPacketMetadata {
    pub direction: &'static str,
    pub protocol: &'static str,
    pub source_ip: String,
    pub source_port: Option<u16>,
    pub dest_ip: Option<String>,
    pub dest_port: Option<u16>,
    pub icmp_type: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SimTargetMetadata {
    pub scope: &'static str,
    pub cluster_id: String,
    pub node: String,
    pub guest_type: Option<String>,
    pub vmid: Option<u32>,
    pub guest_name: Option<String>,
    pub nic: Option<String>,
    pub nic_firewall: Option<bool>,
    pub nic_bridge: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WinningRuleInfo {
    pub scope: String,
    pub pos: usize,
    pub action: String,
    #[serde(rename = "type")]
    pub rule_type: String,
    pub source: Option<String>,
    pub dest: Option<String>,
    pub proto: Option<String>,
    pub dport: Option<String>,
    #[serde(rename = "macro")]
    pub macro_name: Option<String>,
    pub iface: Option<String>,
    pub comment: Option<String>,
    pub group: Option<String>,
    pub group_rule_pos: Option<usize>,
    pub row_dom_id: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct EvaluatedRuleTrace {
    pub pos: usize,
    pub enabled: bool,
    pub direction: String,
    pub action: String,
    pub source: Option<String>,
    pub dest: Option<String>,
    pub proto: Option<String>,
    pub dport: Option<String>,
    #[serde(rename = "macro")]
    pub macro_name: Option<String>,
    pub iface: Option<String>,
    pub comment: Option<String>,
    pub matched: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FirewallSimHop {
    pub hop_id: String,
    pub index: usize,
    pub stage: &'static str,
    pub scope: String,
    pub title: String,
    pub outcome: &'static str,
    pub verdict: Option<String>,
    pub is_terminal: bool,
    pub rule_pos: Option<usize>,
    pub action: Option<String>,
    pub comment: Option<String>,
    pub group: Option<String>,
    pub group_rule_pos: Option<usize>,
    pub evaluated_rules: Vec<EvaluatedRuleTrace>,
    pub explanation: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FirewallSimResult {
    pub verdict: String,
    pub reason: &'static str,
    pub summary: String,
    pub assume_enabled: bool,
    pub packet: SimPacketMetadata,
    pub target: SimTargetMetadata,
    pub winning_rule: Option<WinningRuleInfo>,
    pub hops: Vec<FirewallSimHop>,
}

fn validate_node_segment(seg: &str) -> Result<String, AppError> {
    let trimmed = seg.trim();
    crate::security::validate_strict_identifier(trimmed, "target.node")?;
    Ok(trimmed.to_string())
}

fn parse_single_packet_ip(raw: &str, field: &str) -> Result<IpAddr, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest(format!(
            "invalid {field}: IPv4 or IPv6 address is required"
        )));
    }
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let ip: IpAddr = ip_part.parse().map_err(|_| {
            AppError::BadRequest(format!(
                "invalid {field} '{trimmed}': malformed IP address in CIDR"
            ))
        })?;
        let prefix: u8 = prefix_part.parse().map_err(|_| {
            AppError::BadRequest(format!(
                "invalid {field} '{trimmed}': malformed CIDR prefix length"
            ))
        })?;
        let canon = ip.to_canonical();
        match canon {
            IpAddr::V4(_) if prefix == 32 => Ok(canon),
            IpAddr::V6(_) if prefix == 128 => Ok(canon),
            IpAddr::V4(_) if prefix > 32 => Err(AppError::BadRequest(format!(
                "invalid {field} '{trimmed}': IPv4 CIDR prefix must be <= 32"
            ))),
            IpAddr::V6(_) if prefix > 128 => Err(AppError::BadRequest(format!(
                "invalid {field} '{trimmed}': IPv6 CIDR prefix must be <= 128"
            ))),
            _ => Err(AppError::BadRequest(format!(
                "invalid {field} '{trimmed}': packet address must be a single IP (or /32 for IPv4, /128 for IPv6)"
            ))),
        }
    } else {
        let ip: IpAddr = trimmed.parse().map_err(|_| {
            AppError::BadRequest(format!(
                "invalid {field} '{trimmed}': expected a valid IPv4 or IPv6 address"
            ))
        })?;
        Ok(ip.to_canonical())
    }
}

fn parse_optional_port(
    raw: &Option<serde_json::Value>,
    field: &str,
) -> Result<Option<u16>, AppError> {
    let Some(val) = raw else {
        return Ok(None);
    };
    match val {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::Number(n) => {
            let Some(u) = n.as_u64() else {
                return Err(AppError::BadRequest(format!(
                    "invalid {field}: port must be an integer between 1 and 65535"
                )));
            };
            if !(1..=65535).contains(&u) {
                return Err(AppError::BadRequest(format!(
                    "invalid {field} '{u}': port must be between 1 and 65535"
                )));
            }
            Ok(Some(u as u16))
        }
        serde_json::Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                return Ok(None);
            }
            let u: u64 = t.parse().map_err(|_| {
                AppError::BadRequest(format!(
                    "invalid {field} '{t}': port must be an integer between 1 and 65535"
                ))
            })?;
            if !(1..=65535).contains(&u) {
                return Err(AppError::BadRequest(format!(
                    "invalid {field} '{u}': port must be between 1 and 65535"
                )));
            }
            Ok(Some(u as u16))
        }
        _ => Err(AppError::BadRequest(format!(
            "invalid {field}: port must be an integer between 1 and 65535"
        ))),
    }
}

fn parse_optional_vmid(raw: &Option<serde_json::Value>) -> Result<Option<u32>, AppError> {
    let Some(val) = raw else {
        return Ok(None);
    };
    match val {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::Number(n) => {
            let Some(u) = n.as_u64() else {
                return Err(AppError::BadRequest(
                    "invalid target.vmid: must be an integer between 100 and 999999999".to_string(),
                ));
            };
            if !(100..=999_999_999).contains(&u) {
                return Err(AppError::BadRequest(format!(
                    "invalid target.vmid '{u}': must be between 100 and 999999999"
                )));
            }
            Ok(Some(u as u32))
        }
        serde_json::Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                return Ok(None);
            }
            let u: u64 = t.parse().map_err(|_| {
                AppError::BadRequest(format!(
                    "invalid target.vmid '{t}': must be an integer between 100 and 999999999"
                ))
            })?;
            if !(100..=999_999_999).contains(&u) {
                return Err(AppError::BadRequest(format!(
                    "invalid target.vmid '{u}': must be between 100 and 999999999"
                )));
            }
            Ok(Some(u as u32))
        }
        _ => Err(AppError::BadRequest(
            "invalid target.vmid: expected integer VMID".to_string(),
        )),
    }
}

fn parse_optional_nic(raw: &Option<serde_json::Value>) -> Result<Option<String>, AppError> {
    let Some(val) = raw else {
        return Ok(None);
    };
    match val {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::Number(n) => {
            let Some(idx) = n.as_u64() else {
                return Err(AppError::BadRequest(
                    "invalid target.nic: index must be 0..=31".to_string(),
                ));
            };
            if idx > 31 {
                return Err(AppError::BadRequest(format!(
                    "invalid target.nic '{idx}': NIC index must be between 0 and 31"
                )));
            }
            Ok(Some(format!("net{idx}")))
        }
        serde_json::Value::String(s) => {
            let t = s.trim().to_ascii_lowercase();
            if t.is_empty() {
                return Ok(None);
            }
            if let Ok(idx) = t.parse::<u32>() {
                if idx > 31 {
                    return Err(AppError::BadRequest(format!(
                        "invalid target.nic '{t}': NIC index must be between 0 and 31"
                    )));
                }
                return Ok(Some(format!("net{idx}")));
            }
            if let Some(rest) = t.strip_prefix("net")
                && let Ok(idx) = rest.parse::<u32>()
                && idx <= 31
            {
                return Ok(Some(format!("net{idx}")));
            }
            Err(AppError::BadRequest(format!(
                "invalid target.nic '{t}': expected 'net0'..'net31' or index 0..31"
            )))
        }
        _ => Err(AppError::BadRequest(
            "invalid target.nic: expected 'net0'..'net31' or index 0..31".to_string(),
        )),
    }
}

fn parse_optional_icmp_type(raw: &Option<serde_json::Value>) -> Result<Option<String>, AppError> {
    let Some(val) = raw else {
        return Ok(None);
    };
    match val {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::Number(n) => Ok(Some(n.to_string())),
        serde_json::Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                return Ok(None);
            }
            if t.len() > 32
                || !t
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/'))
            {
                return Err(AppError::BadRequest(format!(
                    "invalid icmp_type '{t}': contains disallowed characters"
                )));
            }
            Ok(Some(t.to_ascii_lowercase()))
        }
        _ => Err(AppError::BadRequest(
            "invalid icmp_type: expected string or numeric ICMP type".to_string(),
        )),
    }
}

/// Validates and normalizes an incoming `POST /api/firewall/simulate` payload.
pub fn parse_and_validate_sim_request(
    raw: SimulateFirewallRawRequest,
) -> Result<ValidatedSimRequest, AppError> {
    let direction = match raw.direction.trim().to_ascii_uppercase().as_str() {
        "IN" => SimDirection::In,
        "OUT" => SimDirection::Out,
        other => {
            return Err(AppError::BadRequest(format!(
                "invalid direction '{other}': expected 'IN' or 'OUT'"
            )));
        }
    };

    let protocol = match raw.protocol.trim().to_ascii_uppercase().as_str() {
        "TCP" => SimProtocol::Tcp,
        "UDP" => SimProtocol::Udp,
        "ICMP" => SimProtocol::Icmp,
        other => {
            return Err(AppError::BadRequest(format!(
                "invalid protocol '{other}': expected 'TCP', 'UDP', or 'ICMP'"
            )));
        }
    };

    let source_ip = parse_single_packet_ip(&raw.source_ip, "source_ip")?;
    let dest_ip = match raw.dest_ip.as_deref().map(str::trim) {
        Some(s) if !s.is_empty() => Some(parse_single_packet_ip(s, "dest_ip")?),
        _ => None,
    };

    let parsed_dest_port = parse_optional_port(&raw.dest_port, "dest_port")?;
    let dest_port = match protocol {
        SimProtocol::Tcp | SimProtocol::Udp => match parsed_dest_port {
            Some(p) => Some(p),
            None => {
                return Err(AppError::BadRequest(format!(
                    "dest_port (1..=65535) is required for {} protocol",
                    protocol.as_str()
                )));
            }
        },
        SimProtocol::Icmp => None,
    };

    let source_port = parse_optional_port(&raw.source_port, "source_port")?;
    let icmp_type = parse_optional_icmp_type(&raw.icmp_type)?;

    let node = validate_node_segment(&raw.target.node)?;
    let vmid = parse_optional_vmid(&raw.target.vmid)?;
    let guest_type = match raw.target.guest_type.as_deref().map(str::trim) {
        Some(gt) if !gt.is_empty() => {
            let lower = gt.to_ascii_lowercase();
            if lower != "qemu" && lower != "lxc" {
                return Err(AppError::BadRequest(format!(
                    "invalid target.guest_type '{gt}': expected 'qemu' or 'lxc'"
                )));
            }
            if vmid.is_none() {
                return Err(AppError::BadRequest(
                    "target.vmid is required when target.guest_type is set".to_string(),
                ));
            }
            Some(lower)
        }
        _ => None,
    };

    let nic = parse_optional_nic(&raw.target.nic)?;
    if vmid.is_none() && nic.is_some() {
        return Err(AppError::BadRequest(
            "target.nic is only valid for guest targets (specify target.vmid)".to_string(),
        ));
    }

    Ok(ValidatedSimRequest {
        direction,
        protocol,
        source_ip,
        dest_ip,
        dest_port,
        source_port,
        icmp_type,
        target: ValidatedSimTarget {
            node,
            vmid,
            guest_type,
            nic,
        },
        assume_enabled: raw.assume_enabled,
    })
}

fn json_bool_opt(obj: &serde_json::Value, key: &str) -> Option<bool> {
    match obj.get(key)? {
        serde_json::Value::Bool(b) => Some(*b),
        serde_json::Value::Number(n) => Some(n.as_u64().unwrap_or(0) != 0),
        serde_json::Value::String(s) => {
            let t = s.trim();
            Some(t == "1" || t.eq_ignore_ascii_case("true") || t.eq_ignore_ascii_case("yes"))
        }
        _ => None,
    }
}

fn is_rule_enabled(rule: &serde_json::Value) -> bool {
    json_bool_opt(rule, "enable").unwrap_or(true)
}

fn opt_str_field(rule: &serde_json::Value, key: &str) -> Option<String> {
    rule.get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn normalize_policy(raw: Option<&str>, fallback: &str) -> String {
    match raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback)
        .to_ascii_uppercase()
        .as_str()
    {
        "ACCEPT" => "ACCEPT".to_string(),
        "REJECT" => "REJECT".to_string(),
        "DROP" => "DROP".to_string(),
        _ => fallback.to_string(),
    }
}

fn normalize_alias_key(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("dc/") {
        rest.to_string()
    } else if let Some(rest) = lower.strip_prefix("guest/") {
        rest.to_string()
    } else {
        lower
    }
}

fn normalize_ipset_key(raw: &str) -> String {
    normalize_alias_key(raw)
}

/// Checks if `ip` matches a single IP, IPv4/IPv6 CIDR, or `start_ip-end_ip` range.
pub fn ip_matches_expr(ip: IpAddr, expr: &str) -> bool {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return true;
    }
    let ip = ip.to_canonical();
    if trimmed == "0.0.0.0/0" {
        return ip.is_ipv4();
    }
    if trimmed == "::/0" {
        return ip.is_ipv6();
    }
    if let Some((ip_str, prefix_str)) = trimmed.split_once('/') {
        let Ok(net_ip) = ip_str.trim().parse::<IpAddr>() else {
            return false;
        };
        let Ok(prefix) = prefix_str.trim().parse::<u32>() else {
            return false;
        };
        let net_ip = net_ip.to_canonical();
        return match (ip, net_ip) {
            (IpAddr::V4(c), IpAddr::V4(n)) if prefix <= 32 => {
                if prefix == 0 {
                    true
                } else {
                    let mask = u32::MAX << (32 - prefix);
                    (u32::from(c) & mask) == (u32::from(n) & mask)
                }
            }
            (IpAddr::V6(c), IpAddr::V6(n)) if prefix <= 128 => {
                if prefix == 0 {
                    true
                } else {
                    let mask = u128::MAX << (128 - prefix);
                    (u128::from(c) & mask) == (u128::from(n) & mask)
                }
            }
            _ => false,
        };
    }
    if let Some((lo_str, hi_str)) = trimmed.split_once('-')
        && let (Ok(lo_ip), Ok(hi_ip)) = (
            lo_str.trim().parse::<IpAddr>(),
            hi_str.trim().parse::<IpAddr>(),
        )
    {
        return match (ip, lo_ip.to_canonical(), hi_ip.to_canonical()) {
            (IpAddr::V4(c), IpAddr::V4(lo), IpAddr::V4(hi)) => {
                let cv = u32::from(c);
                let lov = u32::from(lo);
                let hiv = u32::from(hi);
                lov <= hiv && cv >= lov && cv <= hiv
            }
            (IpAddr::V6(c), IpAddr::V6(lo), IpAddr::V6(hi)) => {
                let cv = u128::from(c);
                let lov = u128::from(lo);
                let hiv = u128::from(hi);
                lov <= hiv && cv >= lov && cv <= hiv
            }
            _ => false,
        };
    }
    if let Ok(exact) = trimmed.parse::<IpAddr>() {
        return exact.to_canonical() == ip;
    }
    false
}

/// Evaluates whether `ip` matches a named Proxmox IPSet (honoring aliases and `nomatch=1` exclusions).
pub fn ip_matches_ipset(
    ip: IpAddr,
    ipset_name: &str,
    aliases: &HashMap<String, String>,
    ipsets: &HashMap<String, Vec<(String, bool)>>,
) -> (bool, Option<String>) {
    let key = normalize_ipset_key(ipset_name);
    let Some(entries) = ipsets.get(&key) else {
        return (false, Some(format!("IPSet '+{key}' not found")));
    };
    let mut included_by: Option<String> = None;
    let mut excluded_by: Option<String> = None;
    for (entry_raw, nomatch) in entries {
        let resolved = aliases
            .get(&normalize_alias_key(entry_raw))
            .map(String::as_str)
            .unwrap_or(entry_raw.as_str());
        if ip_matches_expr(ip, resolved) {
            if *nomatch {
                excluded_by = Some(entry_raw.clone());
            } else if included_by.is_none() {
                included_by = Some(entry_raw.clone());
            }
        }
    }
    if let Some(ex) = excluded_by {
        return (
            false,
            Some(format!(
                "excluded by nomatch entry '{ex}' in IPSet '+{key}'"
            )),
        );
    }
    if let Some(inc) = included_by {
        return (
            true,
            Some(format!("matched entry '{inc}' in IPSet '+{key}'")),
        );
    }
    (false, Some(format!("not in IPSet '+{key}'")))
}

/// Matches a packet IP against a Proxmox `source` or `dest` expression
/// supporting IPs, CIDRs, IP ranges, aliases (`alias`/`dc/alias`), `+ipset`, `-ipset`, `!+ipset`, and `!cidr`.
fn address_matches(
    ip: IpAddr,
    raw_expr: Option<&str>,
    aliases: &HashMap<String, String>,
    ipsets: &HashMap<String, Vec<(String, bool)>>,
) -> (bool, String) {
    let Some(expr) = raw_expr.map(str::trim).filter(|s| !s.is_empty()) else {
        return (true, "any address".to_string());
    };
    let tokens: Vec<&str> = expr
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if tokens.is_empty() {
        return (true, "any address".to_string());
    }

    let mut has_positive = false;
    let mut matched_positive: Option<String> = None;
    let mut negated_match: Option<String> = None;
    let mut miss_notes: Vec<String> = Vec::new();

    for tok in tokens {
        if let Some(neg_set) = tok
            .strip_prefix("-+")
            .or_else(|| tok.strip_prefix("!+"))
            .or_else(|| tok.strip_prefix('-'))
        {
            let (in_set, detail) = ip_matches_ipset(ip, neg_set, aliases, ipsets);
            if in_set {
                negated_match = Some(format!(
                    "negated IPSet '-{neg_set}' ({})",
                    detail.unwrap_or_default()
                ));
            } else {
                miss_notes.push(format!("not in excluded IPSet '-{neg_set}'"));
            }
            continue;
        }
        if let Some(neg_tok) = tok.strip_prefix('!') {
            let resolved = aliases
                .get(&normalize_alias_key(neg_tok))
                .map(String::as_str)
                .unwrap_or(neg_tok);
            if ip_matches_expr(ip, resolved) {
                negated_match = Some(format!("negated selector '!{neg_tok}'"));
            } else {
                miss_notes.push(format!("not excluded by '!{neg_tok}'"));
            }
            continue;
        }

        has_positive = true;
        if let Some(ipset_name) = tok.strip_prefix('+') {
            let (in_set, detail) = ip_matches_ipset(ip, ipset_name, aliases, ipsets);
            if in_set {
                matched_positive = Some(detail.unwrap_or_else(|| format!("IPSet '+{ipset_name}'")));
            } else if let Some(d) = detail {
                miss_notes.push(d);
            }
        } else {
            let alias_key = normalize_alias_key(tok);
            if let Some(alias_cidr) = aliases.get(&alias_key) {
                if ip_matches_expr(ip, alias_cidr) {
                    matched_positive = Some(format!("alias '{tok}' ({alias_cidr})"));
                } else {
                    miss_notes.push(format!("outside alias '{tok}' ({alias_cidr})"));
                }
            } else if ip_matches_expr(ip, tok) {
                matched_positive = Some(format!("'{tok}'"));
            } else {
                miss_notes.push(format!("outside '{tok}'"));
            }
        }
    }

    if let Some(neg) = negated_match {
        return (false, format!("{ip} excluded by {neg}"));
    }
    if has_positive {
        if let Some(pos) = matched_positive {
            (true, format!("{ip} matched {pos}"))
        } else {
            (
                false,
                format!(
                    "{ip} did not match '{expr}' ({})",
                    if miss_notes.is_empty() {
                        "no matching token".to_string()
                    } else {
                        miss_notes.join("; ")
                    }
                ),
            )
        }
    } else {
        // Purely negated selector (e.g. `-blocklist` or `!10.0.0.5`) passed when none of the negations matched
        (true, format!("{ip} passed negated selector '{expr}'"))
    }
}

#[derive(Debug, Clone, Copy)]
struct MacroSpec {
    tcp_ports: &'static str,
    udp_ports: &'static str,
    icmp: bool,
}

fn resolve_pve_macro(name: &str) -> Option<MacroSpec> {
    match name.trim().to_ascii_lowercase().as_str() {
        "ssh" => Some(MacroSpec {
            tcp_ports: "22",
            udp_ports: "",
            icmp: false,
        }),
        "http" => Some(MacroSpec {
            tcp_ports: "80",
            udp_ports: "",
            icmp: false,
        }),
        "https" => Some(MacroSpec {
            tcp_ports: "443",
            udp_ports: "",
            icmp: false,
        }),
        "web" => Some(MacroSpec {
            tcp_ports: "80,443",
            udp_ports: "",
            icmp: false,
        }),
        "ping" | "ping6" => Some(MacroSpec {
            tcp_ports: "",
            udp_ports: "",
            icmp: true,
        }),
        "dns" => Some(MacroSpec {
            tcp_ports: "53",
            udp_ports: "53",
            icmp: false,
        }),
        "ntp" => Some(MacroSpec {
            tcp_ports: "",
            udp_ports: "123",
            icmp: false,
        }),
        "rdp" => Some(MacroSpec {
            tcp_ports: "3389",
            udp_ports: "3389",
            icmp: false,
        }),
        "smb" | "cifs" => Some(MacroSpec {
            tcp_ports: "139,445",
            udp_ports: "137,138",
            icmp: false,
        }),
        "postgresql" => Some(MacroSpec {
            tcp_ports: "5432",
            udp_ports: "",
            icmp: false,
        }),
        "mysql" => Some(MacroSpec {
            tcp_ports: "3306",
            udp_ports: "",
            icmp: false,
        }),
        "redis" => Some(MacroSpec {
            tcp_ports: "6379",
            udp_ports: "",
            icmp: false,
        }),
        "mongodb" => Some(MacroSpec {
            tcp_ports: "27017",
            udp_ports: "",
            icmp: false,
        }),
        "vnc" => Some(MacroSpec {
            tcp_ports: "5900:5999",
            udp_ports: "",
            icmp: false,
        }),
        "spice" => Some(MacroSpec {
            tcp_ports: "3128",
            udp_ports: "",
            icmp: false,
        }),
        "telnet" => Some(MacroSpec {
            tcp_ports: "23",
            udp_ports: "",
            icmp: false,
        }),
        "smtp" => Some(MacroSpec {
            tcp_ports: "25",
            udp_ports: "",
            icmp: false,
        }),
        "smtps" => Some(MacroSpec {
            tcp_ports: "465,587",
            udp_ports: "",
            icmp: false,
        }),
        "imap" => Some(MacroSpec {
            tcp_ports: "143",
            udp_ports: "",
            icmp: false,
        }),
        "imaps" => Some(MacroSpec {
            tcp_ports: "993",
            udp_ports: "",
            icmp: false,
        }),
        "pop3" => Some(MacroSpec {
            tcp_ports: "110",
            udp_ports: "",
            icmp: false,
        }),
        "pop3s" => Some(MacroSpec {
            tcp_ports: "995",
            udp_ports: "",
            icmp: false,
        }),
        "snmp" => Some(MacroSpec {
            tcp_ports: "",
            udp_ports: "161,162",
            icmp: false,
        }),
        "ldap" => Some(MacroSpec {
            tcp_ports: "389",
            udp_ports: "389",
            icmp: false,
        }),
        "ldaps" => Some(MacroSpec {
            tcp_ports: "636",
            udp_ports: "",
            icmp: false,
        }),
        "openvpn" => Some(MacroSpec {
            tcp_ports: "1194",
            udp_ports: "1194",
            icmp: false,
        }),
        "wireguard" => Some(MacroSpec {
            tcp_ports: "",
            udp_ports: "51820",
            icmp: false,
        }),
        "corosync" => Some(MacroSpec {
            tcp_ports: "",
            udp_ports: "5404:5405",
            icmp: false,
        }),
        "ceph" => Some(MacroSpec {
            tcp_ports: "3300,6789,6800:7300",
            udp_ports: "",
            icmp: false,
        }),
        _ => None,
    }
}

/// Matches a packet port against a Proxmox port expression (single port, comma list `80,443`,
/// range `22:24` or `8000-8010`, or alias resolving to a single port).
pub fn port_matches_expr(port: u16, expr: &str, aliases: &HashMap<String, String>) -> bool {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return true;
    }
    for part in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let resolved = aliases
            .get(&normalize_alias_key(part))
            .map(String::as_str)
            .unwrap_or(part);
        if let Some((a, b)) = resolved
            .split_once(':')
            .or_else(|| resolved.split_once('-'))
        {
            if let (Ok(lo), Ok(hi)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>())
                && lo <= hi
                && port >= lo
                && port <= hi
            {
                return true;
            }
        } else if let Ok(p) = resolved.parse::<u16>()
            && p == port
        {
            return true;
        }
    }
    false
}

fn icmp_type_matches(packet_icmp: Option<&str>, rule_icmp: &str) -> bool {
    let r = rule_icmp.trim().to_ascii_lowercase();
    if r.is_empty() || r == "any" {
        return true;
    }
    let pkt = packet_icmp
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("echo-request")
        .to_ascii_lowercase();
    if pkt == r {
        return true;
    }
    matches!(
        (pkt.as_str(), r.as_str()),
        ("echo-request", "8")
            | ("8", "echo-request")
            | ("echo-reply", "0")
            | ("0", "echo-reply")
            | ("echo-request", "128")
            | ("128", "echo-request")
    )
}

fn is_host_mgmt_port(port: u16, snapshot: &FirewallConfigSnapshot) -> bool {
    port == snapshot.panel_mgmt_port
        || snapshot.pve_mgmt_ports.contains(&port)
        || matches!(port, crate::config::DEFAULT_SSH_PORT | 3128 | 5900..=5999)
}

fn format_host_mgmt_ports(
    snapshot: &FirewallConfigSnapshot,
    sep: &str,
    include_spice: bool,
) -> String {
    let mut parts: Vec<String> =
        crate::config::management_ports_for(snapshot.panel_mgmt_port, &snapshot.pve_mgmt_ports)
            .into_iter()
            .map(|p| p.to_string())
            .collect();
    if include_spice {
        parts.push("3128".to_string());
    }
    parts.push("5900:5999".to_string());
    parts.join(sep)
}

fn resolve_guest_target_ip(config: &serde_json::Value, nic: &str) -> Option<IpAddr> {
    if let Some(net_raw) = config.get(nic).and_then(|v| v.as_str()) {
        let ps = PropString::parse(net_raw);
        if let Some(ip_val) = ps.get("ip").or_else(|| ps.get("ip6"))
            && let Ok(ip) = parse_cidr_host_ip(ip_val)
        {
            return Some(ip);
        }
    }
    if let Some(idx_str) = nic.strip_prefix("net") {
        let ipcfg_key = format!("ipconfig{idx_str}");
        if let Some(ipcfg_raw) = config.get(&ipcfg_key).and_then(|v| v.as_str()) {
            let ps = PropString::parse(ipcfg_raw);
            if let Some(ip_val) = ps.get("ip").or_else(|| ps.get("ip6"))
                && let Ok(ip) = parse_cidr_host_ip(ip_val)
            {
                return Some(ip);
            }
        }
    }
    None
}

fn parse_cidr_host_ip(raw: &str) -> Result<IpAddr, ()> {
    let trimmed = raw.trim();
    let ip_part = trimmed
        .split_once('/')
        .map(|(a, _)| a)
        .unwrap_or(trimmed)
        .trim();
    ip_part
        .parse::<IpAddr>()
        .map(|ip| ip.to_canonical())
        .map_err(|_| ())
}

fn extract_group_name(rule: &serde_json::Value) -> Option<String> {
    let rtype = opt_str_field(rule, "type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let action = opt_str_field(rule, "action").unwrap_or_default();
    if rtype == "group" {
        let name = action
            .strip_prefix("GROUP-")
            .or_else(|| action.strip_prefix("group-"))
            .unwrap_or(&action)
            .trim();
        if !name.is_empty() {
            return Some(name.to_string());
        }
    }
    if let Some(rest) = action
        .strip_prefix("GROUP-")
        .or_else(|| action.strip_prefix("group-"))
    {
        let trimmed = rest.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    None
}

fn evaluate_single_rule(
    pos: usize,
    rule: &serde_json::Value,
    req: &ValidatedSimRequest,
    effective_dest_ip: Option<IpAddr>,
    target_nic: Option<&str>,
    aliases: &HashMap<String, String>,
    ipsets: &HashMap<String, Vec<(String, bool)>>,
) -> EvaluatedRuleTrace {
    let enabled = is_rule_enabled(rule);
    let direction = opt_str_field(rule, "type")
        .unwrap_or_else(|| "in".to_string())
        .to_ascii_lowercase();
    let action = opt_str_field(rule, "action")
        .unwrap_or_default()
        .to_ascii_uppercase();
    let source = opt_str_field(rule, "source");
    let dest = opt_str_field(rule, "dest");
    let proto = opt_str_field(rule, "proto");
    let dport = opt_str_field(rule, "dport");
    let sport = opt_str_field(rule, "sport");
    let macro_name = opt_str_field(rule, "macro");
    let iface = opt_str_field(rule, "iface");
    let comment = opt_str_field(rule, "comment");
    let icmp_type_rule = opt_str_field(rule, "icmp-type");

    let mk_trace = |matched: bool, reason: String| EvaluatedRuleTrace {
        pos,
        enabled,
        direction: direction.clone(),
        action: action.clone(),
        source: source.clone(),
        dest: dest.clone(),
        proto: proto.clone(),
        dport: dport.clone(),
        macro_name: macro_name.clone(),
        iface: iface.clone(),
        comment: comment.clone(),
        matched,
        reason,
    };

    if !enabled {
        return mk_trace(false, "Rule is disabled (enable=0)".to_string());
    }

    if let Some(ref rule_iface) = iface
        && let Some(tnic) = target_nic
        && !rule_iface.eq_ignore_ascii_case(tnic)
    {
        return mk_trace(
            false,
            format!("Interface mismatch (rule requires '{rule_iface}', packet target is '{tnic}')"),
        );
    }

    // Protocol & Macro evaluation
    let macro_spec = macro_name.as_deref().and_then(resolve_pve_macro);
    if let Some(ref p) = proto {
        let pl = p.to_ascii_lowercase();
        let proto_ok = match req.protocol {
            SimProtocol::Tcp => pl == "tcp" || pl == "6",
            SimProtocol::Udp => pl == "udp" || pl == "17",
            SimProtocol::Icmp => {
                pl == "icmp" || pl == "1" || pl == "icmpv6" || pl == "ipv6-icmp" || pl == "58"
            }
        };
        if !proto_ok {
            return mk_trace(
                false,
                format!(
                    "Protocol mismatch (rule requires '{p}', packet is {})",
                    req.protocol.as_str()
                ),
            );
        }
    } else if let Some(spec) = macro_spec {
        let macro_proto_ok = match req.protocol {
            SimProtocol::Tcp => !spec.tcp_ports.is_empty(),
            SimProtocol::Udp => !spec.udp_ports.is_empty(),
            SimProtocol::Icmp => spec.icmp,
        };
        if !macro_proto_ok {
            return mk_trace(
                false,
                format!(
                    "Macro '{}' does not apply to {} packets",
                    macro_name.as_deref().unwrap_or(""),
                    req.protocol.as_str()
                ),
            );
        }
    } else if let Some(ref m_raw) = macro_name {
        return mk_trace(false, format!("Unsupported firewall macro '{m_raw}'"));
    }

    // Source address match
    let (src_ok, src_note) = address_matches(req.source_ip, source.as_deref(), aliases, ipsets);
    if !src_ok {
        return mk_trace(false, format!("Source mismatch: {src_note}"));
    }

    // Destination address match (when rule restricts `dest`)
    let mut dest_note = String::new();
    if let Some(ref rule_dest) = dest {
        match effective_dest_ip {
            Some(dip) => {
                let (d_ok, d_msg) = address_matches(dip, Some(rule_dest.as_str()), aliases, ipsets);
                if !d_ok {
                    return mk_trace(false, format!("Destination mismatch: {d_msg}"));
                }
                dest_note = format!(", dest {d_msg}");
            }
            None => {
                return mk_trace(
                    false,
                    format!(
                        "Destination mismatch: rule requires dest '{rule_dest}', no packet dest_ip provided"
                    ),
                );
            }
        }
    }

    // Source port match (when rule restricts `sport`)
    if let Some(ref rule_sport) = sport {
        match (req.protocol, req.source_port) {
            (SimProtocol::Tcp | SimProtocol::Udp, Some(sp)) => {
                if !port_matches_expr(sp, rule_sport, aliases) {
                    return mk_trace(
                        false,
                        format!("Source port {sp} does not match rule sport '{rule_sport}'"),
                    );
                }
            }
            _ => {
                return mk_trace(false, format!("Rule requires source port '{rule_sport}'"));
            }
        }
    }

    // Destination port / ICMP type match
    let port_note = match req.protocol {
        SimProtocol::Tcp | SimProtocol::Udp => {
            let pkt_port = req.dest_port.unwrap_or(0);
            let effective_dport: Option<(&str, &str)> = if let Some(ref dp) = dport {
                Some((dp.as_str(), "dport"))
            } else if let Some(spec) = macro_spec {
                let mp = if req.protocol == SimProtocol::Tcp {
                    spec.tcp_ports
                } else {
                    spec.udp_ports
                };
                if mp.is_empty() {
                    return mk_trace(
                        false,
                        format!(
                            "Macro '{}' has no {} ports",
                            macro_name.as_deref().unwrap_or(""),
                            req.protocol.as_str()
                        ),
                    );
                }
                Some((mp, "macro"))
            } else {
                None
            };

            if let Some((expr, kind)) = effective_dport {
                if !port_matches_expr(pkt_port, expr, aliases) {
                    return mk_trace(
                        false,
                        format!("Port mismatch (packet :{pkt_port} not in {kind} '{expr}')"),
                    );
                }
                format!(", port :{pkt_port} matched {kind} '{expr}'")
            } else {
                ", any port".to_string()
            }
        }
        SimProtocol::Icmp => {
            // A rule specifying a numeric TCP/UDP dport cannot match ICMP packets.
            if let Some(ref dp) = dport {
                let is_numeric_port_rule = proto.is_none()
                    && dp
                        .split([',', ':', '-'])
                        .all(|p| p.trim().parse::<u16>().is_ok());
                if is_numeric_port_rule {
                    return mk_trace(
                        false,
                        format!("Rule specifies TCP/UDP dport '{dp}' which does not match ICMP"),
                    );
                }
                if !icmp_type_matches(req.icmp_type.as_deref(), dp) {
                    return mk_trace(false, format!("ICMP type does not match rule '{dp}'"));
                }
            }
            if let Some(ref it) = icmp_type_rule
                && !icmp_type_matches(req.icmp_type.as_deref(), it)
            {
                return mk_trace(
                    false,
                    format!("ICMP type does not match rule icmp-type '{it}'"),
                );
            }
            ", ICMP matched".to_string()
        }
    };

    if !matches!(action.as_str(), "ACCEPT" | "DROP" | "REJECT") {
        return mk_trace(false, format!("Non-terminal rule action '{action}'"));
    }

    mk_trace(
        true,
        format!("Matched {src_note}{dest_note}{port_note} -> {action}"),
    )
}

#[allow(clippy::too_many_arguments)]
fn expand_security_group(
    group_name: &str,
    groups: &HashMap<String, Vec<serde_json::Value>>,
    req: &ValidatedSimRequest,
    effective_dest_ip: Option<IpAddr>,
    target_nic: Option<&str>,
    aliases: &HashMap<String, String>,
    ipsets: &HashMap<String, Vec<(String, bool)>>,
    depth: usize,
    visited: &mut HashSet<String>,
    traces: &mut Vec<EvaluatedRuleTrace>,
) -> Option<(String, usize, EvaluatedRuleTrace)> {
    if depth >= MAX_GROUP_DEPTH {
        return None;
    }
    let key_lower = group_name.to_ascii_lowercase();
    if !visited.insert(key_lower.clone()) {
        return None;
    }

    let group_rules = groups.get(group_name).or_else(|| {
        groups
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(group_name))
            .map(|(_, v)| v)
    });

    let Some(rules) = group_rules else {
        visited.remove(&key_lower);
        return None;
    };

    let want_dir = req.direction.pve_rule_type();
    for (g_pos, rule) in rules.iter().enumerate() {
        if !is_rule_enabled(rule) {
            traces.push(evaluate_single_rule(
                g_pos,
                rule,
                req,
                effective_dest_ip,
                target_nic,
                aliases,
                ipsets,
            ));
            continue;
        }
        if let Some(nested_group) = extract_group_name(rule) {
            if let Some(hit) = expand_security_group(
                &nested_group,
                groups,
                req,
                effective_dest_ip,
                target_nic,
                aliases,
                ipsets,
                depth + 1,
                visited,
                traces,
            ) {
                visited.remove(&key_lower);
                return Some(hit);
            }
            continue;
        }

        let rdir = opt_str_field(rule, "type")
            .unwrap_or_else(|| "in".to_string())
            .to_ascii_lowercase();
        if rdir != want_dir {
            continue;
        }

        let trace = evaluate_single_rule(
            g_pos,
            rule,
            req,
            effective_dest_ip,
            target_nic,
            aliases,
            ipsets,
        );
        let matched = trace.matched;
        let act = trace.action.clone();
        traces.push(trace.clone());
        if matched {
            visited.remove(&key_lower);
            return Some((act, g_pos, trace));
        }
    }

    visited.remove(&key_lower);
    None
}

fn build_row_dom_id(scope: &str, snapshot: &FirewallConfigSnapshot, pos: usize) -> String {
    match scope {
        "datacenter" => format!("fw-rule-datacenter-{pos}"),
        "node" => format!("fw-rule-node-{}-{pos}", snapshot.node),
        _ => {
            if let Some(ref g) = snapshot.guest {
                format!("fw-rule-guest-{}-{}-{pos}", g.guest_type, g.vmid)
            } else {
                format!("fw-rule-guest-{pos}")
            }
        }
    }
}

/// Evaluates a simulated packet across Proxmox VE's real firewall evaluation chain.
pub fn evaluate_firewall_simulation(
    snapshot: &FirewallConfigSnapshot,
    req: &ValidatedSimRequest,
) -> Result<FirewallSimResult, AppError> {
    let is_guest = snapshot.guest.is_some();

    // Resolve guest NIC metadata if guest target
    let (resolved_nic, nic_firewall_opt, nic_bridge_opt, effective_dest_ip) =
        if let Some(ref g) = snapshot.guest {
            let nic_key = req.target.nic.clone().unwrap_or_else(|| {
                if g.config.get("net0").is_some() {
                    "net0".to_string()
                } else {
                    g.config
                        .as_object()
                        .and_then(|obj| {
                            obj.keys()
                                .filter(|k| {
                                    k.strip_prefix("net")
                                        .is_some_and(|n| n.parse::<u32>().is_ok())
                                })
                                .min()
                                .cloned()
                        })
                        .unwrap_or_else(|| "net0".to_string())
                }
            });
            let Some(net_val) = g.config.get(&nic_key).and_then(|v| v.as_str()) else {
                return Err(AppError::BadRequest(format!(
                    "NIC '{nic_key}' does not exist on {}/{}",
                    g.guest_type, g.vmid
                )));
            };
            let ps = PropString::parse(net_val);
            let fw_flag = ps.get("firewall").is_some_and(|v| {
                v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes")
            });
            let bridge = ps.get("bridge").map(str::to_string);
            let dip = req
                .dest_ip
                .or_else(|| resolve_guest_target_ip(&g.config, &nic_key));
            (Some(nic_key), Some(fw_flag), bridge, dip)
        } else {
            let dip = req.dest_ip.or(snapshot.target_node_ip);
            (None, None, None, dip)
        };

    let packet_meta = SimPacketMetadata {
        direction: req.direction.as_str(),
        protocol: req.protocol.as_str(),
        source_ip: req.source_ip.to_string(),
        source_port: req.source_port,
        dest_ip: effective_dest_ip.map(|ip| ip.to_string()),
        dest_port: req.dest_port,
        icmp_type: req.icmp_type.clone(),
    };

    let target_meta = SimTargetMetadata {
        scope: if is_guest { "guest" } else { "node" },
        cluster_id: snapshot.cluster_id.clone(),
        node: snapshot.node.clone(),
        guest_type: snapshot.guest.as_ref().map(|g| g.guest_type.clone()),
        vmid: snapshot.guest.as_ref().map(|g| g.vmid),
        guest_name: snapshot.guest.as_ref().map(|g| g.guest_name.clone()),
        nic: resolved_nic.clone(),
        nic_firewall: nic_firewall_opt,
        nic_bridge: nic_bridge_opt,
    };

    let mut hops: Vec<FirewallSimHop> = Vec::new();
    let mut push_hop = |stage: &'static str,
                        scope: &str,
                        title: String,
                        outcome: &'static str,
                        verdict: Option<String>,
                        is_terminal: bool,
                        rule_pos: Option<usize>,
                        action: Option<String>,
                        comment: Option<String>,
                        group: Option<String>,
                        group_rule_pos: Option<usize>,
                        evaluated_rules: Vec<EvaluatedRuleTrace>,
                        explanation: String| {
        let index = hops.len() + 1;
        let hop_id = match rule_pos {
            Some(p) => format!("hop-{index:02}-{stage}-{scope}-{p}"),
            None => format!("hop-{index:02}-{stage}"),
        };
        hops.push(FirewallSimHop {
            hop_id,
            index,
            stage,
            scope: scope.to_string(),
            title,
            outcome,
            verdict,
            is_terminal,
            rule_pos,
            action,
            comment,
            group,
            group_rule_pos,
            evaluated_rules,
            explanation,
        });
    };

    // -------------------------------------------------------------------------
    // Stage 1: Enablement Chain (Datacenter -> Node -> Guest -> NIC firewall=1)
    // -------------------------------------------------------------------------
    let dc_enabled = json_bool_opt(&snapshot.cluster_options, "enable").unwrap_or(false);
    if !dc_enabled && !req.assume_enabled {
        let msg = "Datacenter firewall master switch is disabled (enable=0); all cluster firewall filtering is bypassed.".to_string();
        push_hop(
            "datacenter_enable",
            "datacenter",
            "Datacenter Firewall Master Switch".to_string(),
            "bypass",
            Some("ACCEPT".to_string()),
            true,
            None,
            Some("ACCEPT".to_string()),
            None,
            None,
            None,
            Vec::new(),
            msg.clone(),
        );
        return Ok(FirewallSimResult {
            verdict: "ACCEPT".to_string(),
            reason: "firewall_disabled",
            summary: msg,
            assume_enabled: req.assume_enabled,
            packet: packet_meta,
            target: target_meta,
            winning_rule: None,
            hops,
        });
    }
    push_hop(
        "datacenter_enable",
        "datacenter",
        "Datacenter Firewall Master Switch".to_string(),
        "pass",
        None,
        false,
        None,
        None,
        None,
        None,
        None,
        Vec::new(),
        if dc_enabled {
            "Datacenter firewall is enabled (enable=1).".to_string()
        } else {
            "Datacenter firewall is currently disabled (enable=0), simulated as enabled (dry-run preview).".to_string()
        },
    );

    // Proxmox host firewall defaults to enabled when `enable` key is omitted on real PVE
    let node_enabled = json_bool_opt(&snapshot.node_options, "enable").unwrap_or(true);
    if !node_enabled && !req.assume_enabled {
        let msg = format!(
            "Node '{}' firewall is disabled (enable=0); packet bypasses firewall filtering.",
            snapshot.node
        );
        push_hop(
            "node_enable",
            "node",
            format!("Node {} Firewall Enable", snapshot.node),
            "bypass",
            Some("ACCEPT".to_string()),
            true,
            None,
            Some("ACCEPT".to_string()),
            None,
            None,
            None,
            Vec::new(),
            msg.clone(),
        );
        return Ok(FirewallSimResult {
            verdict: "ACCEPT".to_string(),
            reason: "firewall_disabled",
            summary: msg,
            assume_enabled: req.assume_enabled,
            packet: packet_meta,
            target: target_meta,
            winning_rule: None,
            hops,
        });
    }
    push_hop(
        "node_enable",
        "node",
        format!("Node {} Firewall Enable", snapshot.node),
        "pass",
        None,
        false,
        None,
        None,
        None,
        None,
        None,
        Vec::new(),
        if node_enabled {
            format!("Node '{}' firewall is enabled (enable=1).", snapshot.node)
        } else {
            format!(
                "Node '{}' firewall is currently disabled (enable=0), simulated as enabled (dry-run preview).",
                snapshot.node
            )
        },
    );

    if let Some(ref g) = snapshot.guest {
        let guest_enabled = json_bool_opt(&g.options, "enable").unwrap_or(false);
        if !guest_enabled && !req.assume_enabled {
            let msg = format!(
                "Guest {}/{} ({}) firewall is disabled (enable=0); packet bypasses guest firewall.",
                g.guest_type, g.vmid, g.guest_name
            );
            push_hop(
                "guest_enable",
                "guest",
                format!("{} {} Firewall Enable", g.guest_type.to_uppercase(), g.vmid),
                "bypass",
                Some("ACCEPT".to_string()),
                true,
                None,
                Some("ACCEPT".to_string()),
                None,
                None,
                None,
                Vec::new(),
                msg.clone(),
            );
            return Ok(FirewallSimResult {
                verdict: "ACCEPT".to_string(),
                reason: "firewall_disabled",
                summary: msg,
                assume_enabled: req.assume_enabled,
                packet: packet_meta,
                target: target_meta,
                winning_rule: None,
                hops,
            });
        }
        push_hop(
            "guest_enable",
            "guest",
            format!("{} {} Firewall Enable", g.guest_type.to_uppercase(), g.vmid),
            "pass",
            None,
            false,
            None,
            None,
            None,
            None,
            None,
            Vec::new(),
            if guest_enabled {
                format!(
                    "Guest {}/{} firewall is enabled (enable=1).",
                    g.guest_type, g.vmid
                )
            } else {
                format!(
                    "Guest {}/{} firewall is currently disabled (enable=0), simulated as enabled (dry-run preview).",
                    g.guest_type, g.vmid
                )
            },
        );

        let nic_name = resolved_nic.as_deref().unwrap_or("net0");
        let nic_fw = nic_firewall_opt.unwrap_or(false);
        if !nic_fw {
            let msg = format!(
                "NIC '{nic_name}' on {}/{} does not have firewall=1 enabled (firewall=0 / omitted); traffic on '{nic_name}' bypasses Proxmox guest firewall.",
                g.guest_type, g.vmid
            );
            push_hop(
                "nic_flag",
                "guest",
                format!("Guest NIC {nic_name} Firewall Flag"),
                "bypass",
                Some("ACCEPT".to_string()),
                true,
                None,
                Some("ACCEPT".to_string()),
                None,
                None,
                None,
                Vec::new(),
                msg.clone(),
            );
            return Ok(FirewallSimResult {
                verdict: "ACCEPT".to_string(),
                reason: "nic_firewall_disabled",
                summary: msg,
                assume_enabled: req.assume_enabled,
                packet: packet_meta,
                target: target_meta,
                winning_rule: None,
                hops,
            });
        }
        push_hop(
            "nic_flag",
            "guest",
            format!("Guest NIC {nic_name} Firewall Flag"),
            "pass",
            None,
            false,
            None,
            None,
            None,
            None,
            None,
            Vec::new(),
            format!("NIC '{nic_name}' has firewall=1 enabled; entering guest ruleset."),
        );
    }

    // -------------------------------------------------------------------------
    // Stage 2: Management IPSet / Anti-Lockout Implicit Host Rules (Node IN)
    // -------------------------------------------------------------------------
    if !is_guest && req.direction == SimDirection::In {
        let port_is_mgmt = req.protocol == SimProtocol::Tcp
            && req
                .dest_port
                .is_some_and(|p| is_host_mgmt_port(p, snapshot));

        let (src_is_mgmt, mgmt_desc) = if snapshot.ipsets.contains_key("management") {
            let (ok, detail) = ip_matches_ipset(
                req.source_ip,
                "management",
                &snapshot.aliases,
                &snapshot.ipsets,
            );
            (
                ok,
                detail.unwrap_or_else(|| "cluster IPSet '+management'".to_string()),
            )
        } else {
            let mut matched_desc = None;
            if let Some(local_net) = snapshot.aliases.get("local_network")
                && ip_matches_expr(req.source_ip, local_net)
            {
                matched_desc = Some(format!(
                    "implicit management alias 'local_network' ({local_net})"
                ));
            }
            if matched_desc.is_none()
                && snapshot
                    .cluster_node_ips
                    .iter()
                    .any(|nip| nip.to_canonical() == req.source_ip)
            {
                matched_desc = Some(format!("cluster peer node IP ({})", req.source_ip));
            }
            if let Some(desc) = matched_desc {
                (true, desc)
            } else {
                let net_hint = snapshot
                    .aliases
                    .get("local_network")
                    .map(|c| format!("local_network {c}"))
                    .unwrap_or_else(|| "cluster node IPs".to_string());
                (
                    false,
                    format!(
                        "{} is outside implicit management network ({net_hint})",
                        req.source_ip
                    ),
                )
            }
        };

        if port_is_mgmt && src_is_mgmt {
            let p = req.dest_port.unwrap_or(0);
            let msg = format!(
                "Implicit Management / Anti-Lockout rule ACCEPTs TCP :{p} from {} ({mgmt_desc}) on host '{}'.",
                req.source_ip, snapshot.node
            );
            let ports_slash = format_host_mgmt_ports(snapshot, "/", false);
            push_hop(
                "management_ipset",
                "datacenter",
                "Management IPSet / Anti-Lockout Guard".to_string(),
                "match",
                Some("ACCEPT".to_string()),
                true,
                None,
                Some("ACCEPT".to_string()),
                Some(format!(
                    "Implicit Proxmox host management allow ({ports_slash})"
                )),
                None,
                None,
                Vec::new(),
                msg.clone(),
            );
            return Ok(FirewallSimResult {
                verdict: "ACCEPT".to_string(),
                reason: "management_bypass",
                summary: msg,
                assume_enabled: req.assume_enabled,
                packet: packet_meta,
                target: target_meta,
                winning_rule: None,
                hops,
            });
        } else {
            let expl = if !port_is_mgmt {
                let ports_csv = format_host_mgmt_ports(snapshot, ", ", true);
                format!(
                    "Packet ({}{}) is not a host management port ({ports_csv}); continuing to explicit rules.",
                    req.protocol.as_str(),
                    req.dest_port.map(|p| format!(" :{p}")).unwrap_or_default()
                )
            } else {
                format!("{mgmt_desc}; continuing to explicit firewall rules.")
            };
            push_hop(
                "management_ipset",
                "datacenter",
                "Management IPSet / Anti-Lockout Guard".to_string(),
                "no_match",
                None,
                false,
                None,
                None,
                None,
                None,
                None,
                Vec::new(),
                expl,
            );
        }
    }

    // -------------------------------------------------------------------------
    // Stage 3 & 4: Ordered Rule & Security Group Evaluation
    // -------------------------------------------------------------------------
    let scopes_to_eval: Vec<(&str, &[serde_json::Value], bool)> =
        if let Some(ref g) = snapshot.guest {
            let has_forward = snapshot.cluster_rules.iter().any(|r| {
                is_rule_enabled(r)
                    && opt_str_field(r, "type").is_some_and(|t| t.eq_ignore_ascii_case("forward"))
            });
            let mut list = Vec::new();
            if has_forward {
                list.push(("datacenter", snapshot.cluster_rules.as_slice(), true));
            }
            list.push(("guest", g.rules.as_slice(), false));
            list
        } else {
            vec![
                ("datacenter", snapshot.cluster_rules.as_slice(), false),
                ("node", snapshot.node_rules.as_slice(), false),
            ]
        };

    let want_dir = req.direction.pve_rule_type();

    for (scope, rules, forward_only) in scopes_to_eval {
        let mut evaluated_in_scope = 0usize;

        for (pos, rule) in rules.iter().enumerate() {
            let rdir = opt_str_field(rule, "type")
                .unwrap_or_else(|| "in".to_string())
                .to_ascii_lowercase();

            if forward_only && rdir != "forward" {
                continue;
            }
            if !forward_only && rdir != want_dir && extract_group_name(rule).is_none() {
                continue;
            }

            evaluated_in_scope += 1;

            if !is_rule_enabled(rule) {
                let trace = evaluate_single_rule(
                    pos,
                    rule,
                    req,
                    effective_dest_ip,
                    resolved_nic.as_deref(),
                    &snapshot.aliases,
                    &snapshot.ipsets,
                );
                push_hop(
                    "rules",
                    scope,
                    format!("{} Rule #{pos} (Disabled)", capitalize_scope(scope)),
                    "disabled",
                    None,
                    false,
                    Some(pos),
                    opt_str_field(rule, "action"),
                    opt_str_field(rule, "comment"),
                    None,
                    None,
                    vec![trace],
                    format!("Rule #{pos} is disabled (enable=0) — skipped."),
                );
                continue;
            }

            if let Some(group_name) = extract_group_name(rule) {
                if let Some(rule_iface) = opt_str_field(rule, "iface")
                    && let Some(tnic) = resolved_nic.as_deref()
                    && !rule_iface.eq_ignore_ascii_case(tnic)
                {
                    push_hop(
                        "security_group",
                        scope,
                        format!("Security Group '{group_name}' (Rule #{pos})"),
                        "no_match",
                        None,
                        false,
                        Some(pos),
                        Some(group_name.clone()),
                        opt_str_field(rule, "comment"),
                        Some(group_name),
                        None,
                        Vec::new(),
                        format!(
                            "Security Group rule #{pos} restricted to interface '{rule_iface}' (packet target is '{tnic}')."
                        ),
                    );
                    continue;
                }

                let mut visited = HashSet::new();
                let mut group_traces = Vec::new();
                let group_hit = expand_security_group(
                    &group_name,
                    &snapshot.groups,
                    req,
                    effective_dest_ip,
                    resolved_nic.as_deref(),
                    &snapshot.aliases,
                    &snapshot.ipsets,
                    0,
                    &mut visited,
                    &mut group_traces,
                );

                if let Some((verdict, g_pos, winning_trace)) = group_hit {
                    let msg = format!(
                        "{} Rule #{pos} -> Security Group '{group_name}' Rule #{g_pos} matched: {} ({}).",
                        capitalize_scope(scope),
                        verdict,
                        winning_trace.reason
                    );
                    push_hop(
                        "security_group",
                        scope,
                        format!("Security Group '{group_name}' (Rule #{pos} → #{g_pos})"),
                        "match",
                        Some(verdict.clone()),
                        true,
                        Some(pos),
                        Some(verdict.clone()),
                        winning_trace
                            .comment
                            .clone()
                            .or_else(|| opt_str_field(rule, "comment")),
                        Some(group_name.clone()),
                        Some(g_pos),
                        group_traces,
                        msg.clone(),
                    );
                    let winning_rule = WinningRuleInfo {
                        scope: scope.to_string(),
                        pos,
                        action: verdict.clone(),
                        rule_type: "group".to_string(),
                        source: winning_trace.source,
                        dest: winning_trace.dest,
                        proto: winning_trace.proto,
                        dport: winning_trace.dport,
                        macro_name: winning_trace.macro_name,
                        iface: winning_trace.iface,
                        comment: winning_trace
                            .comment
                            .or_else(|| opt_str_field(rule, "comment")),
                        group: Some(group_name),
                        group_rule_pos: Some(g_pos),
                        row_dom_id: build_row_dom_id(scope, snapshot, pos),
                    };
                    return Ok(FirewallSimResult {
                        verdict,
                        reason: "rule",
                        summary: msg,
                        assume_enabled: req.assume_enabled,
                        packet: packet_meta,
                        target: target_meta,
                        winning_rule: Some(winning_rule),
                        hops,
                    });
                } else {
                    let expl = if group_traces.is_empty() {
                        format!(
                            "Security Group '{group_name}' (Rule #{pos}) had no matching {want_dir} rules."
                        )
                    } else {
                        format!(
                            "Evaluated {} rule(s) in Security Group '{group_name}' (Rule #{pos}); none matched.",
                            group_traces.len()
                        )
                    };
                    push_hop(
                        "security_group",
                        scope,
                        format!("Security Group '{group_name}' (Rule #{pos})"),
                        "no_match",
                        None,
                        false,
                        Some(pos),
                        Some(group_name.clone()),
                        opt_str_field(rule, "comment"),
                        Some(group_name),
                        None,
                        group_traces,
                        expl,
                    );
                }
                continue;
            }

            let trace = evaluate_single_rule(
                pos,
                rule,
                req,
                effective_dest_ip,
                resolved_nic.as_deref(),
                &snapshot.aliases,
                &snapshot.ipsets,
            );
            if trace.matched {
                let verdict = trace.action.clone();
                let msg = format!(
                    "{} Rule #{pos} matched ({}): {}.",
                    capitalize_scope(scope),
                    verdict,
                    trace.reason
                );
                push_hop(
                    "rules",
                    scope,
                    format!("{} Rule #{pos} — {verdict}", capitalize_scope(scope)),
                    "match",
                    Some(verdict.clone()),
                    true,
                    Some(pos),
                    Some(verdict.clone()),
                    trace.comment.clone(),
                    None,
                    None,
                    vec![trace.clone()],
                    msg.clone(),
                );
                let winning_rule = WinningRuleInfo {
                    scope: scope.to_string(),
                    pos,
                    action: verdict.clone(),
                    rule_type: trace.direction,
                    source: trace.source,
                    dest: trace.dest,
                    proto: trace.proto,
                    dport: trace.dport,
                    macro_name: trace.macro_name,
                    iface: trace.iface,
                    comment: trace.comment,
                    group: None,
                    group_rule_pos: None,
                    row_dom_id: build_row_dom_id(scope, snapshot, pos),
                };
                return Ok(FirewallSimResult {
                    verdict,
                    reason: "rule",
                    summary: msg,
                    assume_enabled: req.assume_enabled,
                    packet: packet_meta,
                    target: target_meta,
                    winning_rule: Some(winning_rule),
                    hops,
                });
            } else {
                let expl = format!(
                    "{} Rule #{pos} ({}) did not match: {}",
                    capitalize_scope(scope),
                    trace.action,
                    trace.reason
                );
                push_hop(
                    "rules",
                    scope,
                    format!("{} Rule #{pos}", capitalize_scope(scope)),
                    "no_match",
                    None,
                    false,
                    Some(pos),
                    Some(trace.action.clone()),
                    trace.comment.clone(),
                    None,
                    None,
                    vec![trace],
                    expl,
                );
            }
        }

        if evaluated_in_scope == 0 && !forward_only {
            push_hop(
                "rules",
                scope,
                format!(
                    "{} {} Rules",
                    capitalize_scope(scope),
                    req.direction.as_str()
                ),
                "no_match",
                None,
                false,
                None,
                None,
                None,
                None,
                None,
                Vec::new(),
                format!(
                    "No {} rules configured in {scope} scope.",
                    req.direction.as_str()
                ),
            );
        }
    }

    // -------------------------------------------------------------------------
    // Stage 5: Default Input / Output Policy
    // -------------------------------------------------------------------------
    let (policy_scope, policy_opts) = if let Some(ref g) = snapshot.guest {
        ("guest", &g.options)
    } else {
        ("datacenter", &snapshot.cluster_options)
    };

    let (policy_key, default_pve_policy) = match req.direction {
        SimDirection::In => ("policy_in", "DROP"),
        SimDirection::Out => ("policy_out", "ACCEPT"),
    };
    let verdict = normalize_policy(
        policy_opts.get(policy_key).and_then(|v| v.as_str()),
        default_pve_policy,
    );

    let msg = format!(
        "No explicit {} rule matched; applying {} default {policy_key} ({verdict}). Proxmox VE defaults to DROP for IN and ACCEPT for OUT.",
        req.direction.as_str(),
        capitalize_scope(policy_scope)
    );
    push_hop(
        "default_policy",
        policy_scope,
        format!("Default {} Policy ({verdict})", req.direction.as_str()),
        "match",
        Some(verdict.clone()),
        true,
        None,
        Some(verdict.clone()),
        None,
        None,
        None,
        Vec::new(),
        msg.clone(),
    );

    Ok(FirewallSimResult {
        verdict,
        reason: "default_policy",
        summary: msg,
        assume_enabled: req.assume_enabled,
        packet: packet_meta,
        target: target_meta,
        winning_rule: None,
        hops,
    })
}

fn capitalize_scope(scope: &str) -> &'static str {
    match scope {
        "datacenter" => "Datacenter",
        "node" => "Node",
        "guest" => "Guest",
        _ => "Firewall",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_snapshot(
        dc_enable: u8,
        node_enable: u8,
        guest_enable: u8,
        nic_fw: bool,
    ) -> FirewallConfigSnapshot {
        let mut groups = HashMap::new();
        groups.insert(
            "web-tier".to_string(),
            vec![json!({
                "enable": 1,
                "type": "in",
                "action": "ACCEPT",
                "proto": "tcp",
                "dport": "80,443",
                "macro": "HTTPS",
                "comment": "Allow web ingress"
            })],
        );
        groups.insert(
            "ssh-bastion".to_string(),
            vec![
                json!({
                    "enable": 1,
                    "type": "in",
                    "action": "ACCEPT",
                    "source": "dc/bastion_host",
                    "macro": "SSH",
                    "comment": "Bastion SSH"
                }),
                json!({
                    "enable": 1,
                    "type": "in",
                    "action": "REJECT",
                    "macro": "SSH",
                    "comment": "Reject other SSH"
                }),
            ],
        );
        // Recursive cycle test groups
        groups.insert(
            "cycle-a".to_string(),
            vec![json!({ "enable": 1, "type": "group", "action": "cycle-b" })],
        );
        groups.insert(
            "cycle-b".to_string(),
            vec![json!({ "enable": 1, "type": "group", "action": "cycle-a" })],
        );

        let mut aliases = HashMap::new();
        aliases.insert("local_network".to_string(), "192.168.10.0/24".to_string());
        aliases.insert("bastion_host".to_string(), "10.99.0.10/32".to_string());
        aliases.insert("ipv6_ops".to_string(), "2001:db8:10::/64".to_string());
        aliases.insert("k8s_port".to_string(), "6443".to_string());

        let mut ipsets = HashMap::new();
        ipsets.insert(
            "trusted".to_string(),
            vec![
                ("10.20.0.0/24".to_string(), false),
                ("10.99.0.55/32".to_string(), false),
                ("10.20.0.250/32".to_string(), true), // nomatch exclusion
                ("172.16.0.10-172.16.0.20".to_string(), false), // IP range
            ],
        );
        ipsets.insert(
            "scanners".to_string(),
            vec![
                ("203.0.113.0/24".to_string(), false),
                ("203.0.113.5/32".to_string(), true),
            ],
        );

        let net0 = if nic_fw {
            "virtio=BC:24:11:10:01:00,bridge=vmbr0,firewall=1"
        } else {
            "virtio=BC:24:11:10:01:00,bridge=vmbr0,firewall=0"
        };

        FirewallConfigSnapshot {
            cluster_id: "prod-dc1".to_string(),
            node: "pve-01".to_string(),
            panel_mgmt_port: crate::config::DEFAULT_PORT,
            pve_mgmt_ports: vec![crate::config::DEFAULT_PVE_PORT],
            cluster_node_ips: vec!["192.168.10.11".parse().unwrap()],
            target_node_ip: Some("192.168.10.11".parse().unwrap()),
            cluster_options: json!({
                "enable": dc_enable,
                "policy_in": "DROP",
                "policy_out": "ACCEPT"
            }),
            cluster_rules: vec![
                json!({
                    "enable": 1,
                    "type": "in",
                    "action": "ACCEPT",
                    "source": "10.99.0.0/24",
                    "proto": "tcp",
                    "dport": "8006,8007,22",
                    "comment": "Jump subnet"
                }),
                json!({
                    "enable": 1,
                    "type": "in",
                    "action": "REJECT",
                    "source": "198.51.100.0/24",
                    "proto": "tcp",
                    "dport": "22:24",
                    "comment": "Reject SSH range"
                }),
            ],
            groups,
            aliases,
            ipsets,
            node_options: json!({ "enable": node_enable }),
            node_rules: vec![json!({
                "enable": 1,
                "type": "in",
                "action": "DROP",
                "source": "+scanners",
                "comment": "Drop scanners"
            })],
            guest: Some(GuestFirewallSnapshot {
                guest_type: "qemu".to_string(),
                vmid: 100,
                guest_name: "k8s-cp-01".to_string(),
                options: json!({
                    "enable": guest_enable,
                    "policy_in": "DROP",
                    "policy_out": "ACCEPT"
                }),
                rules: vec![
                    json!({
                        "enable": 1,
                        "type": "in",
                        "action": "ACCEPT",
                        "source": "+trusted",
                        "proto": "tcp",
                        "dport": "k8s_port",
                        "comment": "Allow K8s API via IPSet + port alias"
                    }),
                    json!({
                        "enable": 1,
                        "type": "group",
                        "action": "web-tier",
                        "comment": "Web security group"
                    }),
                    json!({
                        "enable": 1,
                        "type": "group",
                        "action": "ssh-bastion",
                        "comment": "SSH bastion group"
                    }),
                    json!({
                        "enable": 1,
                        "type": "in",
                        "action": "ACCEPT",
                        "source": "-scanners",
                        "proto": "udp",
                        "dport": "53",
                        "comment": "Allow DNS from non-scanners"
                    }),
                    json!({
                        "enable": 1,
                        "type": "in",
                        "action": "ACCEPT",
                        "source": "ipv6_ops",
                        "proto": "icmp",
                        "comment": "IPv6 ICMP ops"
                    }),
                    json!({
                        "enable": 1,
                        "type": "group",
                        "action": "GROUP-cycle-a",
                        "comment": "Cyclic group must terminate safely"
                    }),
                    json!({
                        "enable": 1,
                        "type": "in",
                        "action": "DROP",
                        "source": "+scanners",
                        "comment": "Drop scanners"
                    }),
                    json!({
                        "enable": 1,
                        "type": "in",
                        "action": "REJECT",
                        "proto": "tcp",
                        "dport": "3389",
                        "comment": "Reject RDP"
                    }),
                ],
                config: json!({
                    "net0": net0,
                    "net1": "virtio=BC:24:11:10:11:00,bridge=vmbr1",
                    "ipconfig0": "ip=192.168.10.100/24,gw=192.168.10.1"
                }),
            }),
        }
    }

    fn make_req(
        dir: &str,
        proto: &str,
        src: &str,
        port: Option<u16>,
        vmid: Option<u32>,
        nic: Option<&str>,
    ) -> ValidatedSimRequest {
        parse_and_validate_sim_request(SimulateFirewallRawRequest {
            direction: dir.to_string(),
            protocol: proto.to_string(),
            source_ip: src.to_string(),
            dest_ip: None,
            dest_port: port.map(|p| json!(p)),
            source_port: None,
            icmp_type: None,
            target: SimulateFirewallRawTarget {
                node: "pve-01".to_string(),
                vmid: vmid.map(|v| json!(v)),
                guest_type: vmid.map(|_| "qemu".to_string()),
                nic: nic.map(|n| json!(n)),
            },
            assume_enabled: false,
        })
        .unwrap()
    }

    #[test]
    fn validates_and_rejects_malformed_inputs_with_400() {
        let bad_cases = [
            SimulateFirewallRawRequest {
                direction: "SIDEWAYS".into(),
                protocol: "TCP".into(),
                source_ip: "10.0.0.1".into(),
                dest_ip: None,
                dest_port: Some(json!(22)),
                source_port: None,
                icmp_type: None,
                target: SimulateFirewallRawTarget {
                    node: "pve-01".into(),
                    vmid: None,
                    guest_type: None,
                    nic: None,
                },
                assume_enabled: false,
            },
            SimulateFirewallRawRequest {
                direction: "IN".into(),
                protocol: "SCTP".into(),
                source_ip: "10.0.0.1".into(),
                dest_ip: None,
                dest_port: Some(json!(22)),
                source_port: None,
                icmp_type: None,
                target: SimulateFirewallRawTarget {
                    node: "pve-01".into(),
                    vmid: None,
                    guest_type: None,
                    nic: None,
                },
                assume_enabled: false,
            },
            SimulateFirewallRawRequest {
                direction: "IN".into(),
                protocol: "TCP".into(),
                source_ip: "10.0.0.1/99".into(),
                dest_ip: None,
                dest_port: Some(json!(22)),
                source_port: None,
                icmp_type: None,
                target: SimulateFirewallRawTarget {
                    node: "pve-01".into(),
                    vmid: None,
                    guest_type: None,
                    nic: None,
                },
                assume_enabled: false,
            },
            SimulateFirewallRawRequest {
                direction: "IN".into(),
                protocol: "TCP".into(),
                source_ip: "10.0.0.1".into(),
                dest_ip: None,
                dest_port: None, // required for TCP
                source_port: None,
                icmp_type: None,
                target: SimulateFirewallRawTarget {
                    node: "pve-01".into(),
                    vmid: None,
                    guest_type: None,
                    nic: None,
                },
                assume_enabled: false,
            },
            SimulateFirewallRawRequest {
                direction: "IN".into(),
                protocol: "UDP".into(),
                source_ip: "10.0.0.1".into(),
                dest_ip: None,
                dest_port: Some(json!(70000)),
                source_port: None,
                icmp_type: None,
                target: SimulateFirewallRawTarget {
                    node: "pve-01".into(),
                    vmid: None,
                    guest_type: None,
                    nic: None,
                },
                assume_enabled: false,
            },
            SimulateFirewallRawRequest {
                direction: "IN".into(),
                protocol: "ICMP".into(),
                source_ip: "10.0.0.1".into(),
                dest_ip: None,
                dest_port: None,
                source_port: None,
                icmp_type: None,
                target: SimulateFirewallRawTarget {
                    node: "pve-01".into(),
                    vmid: Some(json!(100)),
                    guest_type: Some("qemu".into()),
                    nic: Some(json!("scsi0")),
                },
                assume_enabled: false,
            },
        ];
        for case in bad_cases {
            let err = parse_and_validate_sim_request(case).unwrap_err();
            assert_eq!(err.error_code(), "BAD_REQUEST");
        }

        // Valid ICMP without dest_port + numeric NIC index 0 -> "net0"
        let ok = parse_and_validate_sim_request(SimulateFirewallRawRequest {
            direction: "in".into(),
            protocol: "icmp".into(),
            source_ip: "192.168.10.25/32".into(),
            dest_ip: None,
            dest_port: None,
            source_port: None,
            icmp_type: Some(json!("echo-request")),
            target: SimulateFirewallRawTarget {
                node: "pve-01".into(),
                vmid: Some(json!(100)),
                guest_type: None,
                nic: Some(json!(0)),
            },
            assume_enabled: false,
        })
        .unwrap();
        assert_eq!(ok.direction, SimDirection::In);
        assert_eq!(ok.protocol, SimProtocol::Icmp);
        assert_eq!(ok.target.nic.as_deref(), Some("net0"));
    }

    #[test]
    fn layer_disabled_and_nic_firewall_zero_bypasses() {
        let req = make_req(
            "IN",
            "TCP",
            "203.0.113.9",
            Some(22),
            Some(100),
            Some("net0"),
        );

        let dc_off = evaluate_firewall_simulation(&sample_snapshot(0, 1, 1, true), &req).unwrap();
        assert_eq!(dc_off.verdict, "ACCEPT");
        assert_eq!(dc_off.reason, "firewall_disabled");
        assert_eq!(dc_off.hops.last().unwrap().stage, "datacenter_enable");

        let node_off = evaluate_firewall_simulation(&sample_snapshot(1, 0, 1, true), &req).unwrap();
        assert_eq!(node_off.verdict, "ACCEPT");
        assert_eq!(node_off.reason, "firewall_disabled");
        assert_eq!(node_off.hops.last().unwrap().stage, "node_enable");

        let guest_off =
            evaluate_firewall_simulation(&sample_snapshot(1, 1, 0, true), &req).unwrap();
        assert_eq!(guest_off.verdict, "ACCEPT");
        assert_eq!(guest_off.reason, "firewall_disabled");
        assert_eq!(guest_off.hops.last().unwrap().stage, "guest_enable");

        let nic_off = evaluate_firewall_simulation(&sample_snapshot(1, 1, 1, false), &req).unwrap();
        assert_eq!(nic_off.verdict, "ACCEPT");
        assert_eq!(nic_off.reason, "nic_firewall_disabled");
        assert_eq!(nic_off.hops.last().unwrap().stage, "nic_flag");
    }

    #[test]
    fn management_bypass_ipset_alias_security_group_cycle_and_default_policy() {
        // 1. Host management bypass on :8007 from local_network
        let mut host_snap = sample_snapshot(1, 1, 1, true);
        host_snap.guest = None;
        let mgmt_req = make_req("IN", "TCP", "192.168.10.25", Some(8007), None, None);
        let mgmt_res = evaluate_firewall_simulation(&host_snap, &mgmt_req).unwrap();
        assert_eq!(mgmt_res.verdict, "ACCEPT");
        assert_eq!(mgmt_res.reason, "management_bypass");
        assert_eq!(mgmt_res.hops.last().unwrap().stage, "management_ipset");

        // Port range 22:24 REJECT on host cluster rule #1
        let range_req = make_req("IN", "TCP", "198.51.100.42", Some(23), None, None);
        let range_res = evaluate_firewall_simulation(&host_snap, &range_req).unwrap();
        assert_eq!(range_res.verdict, "REJECT");
        assert_eq!(range_res.reason, "rule");
        assert_eq!(range_res.winning_rule.as_ref().unwrap().pos, 1);

        // 2. Guest IPSet /24, /32, IP range, nomatch exclusion & port alias
        let snap = sample_snapshot(1, 1, 1, true);
        for allowed_ip in ["10.20.0.44", "10.99.0.55", "172.16.0.15"] {
            let r = evaluate_firewall_simulation(
                &snap,
                &make_req("IN", "TCP", allowed_ip, Some(6443), Some(100), Some("net0")),
            )
            .unwrap();
            assert_eq!(r.verdict, "ACCEPT", "expected ACCEPT for {allowed_ip}");
            assert_eq!(r.winning_rule.as_ref().unwrap().pos, 0);
        }
        // Excluded via nomatch=1 -> falls through to default_policy DROP
        let excluded = evaluate_firewall_simulation(
            &snap,
            &make_req(
                "IN",
                "TCP",
                "10.20.0.250",
                Some(6443),
                Some(100),
                Some("net0"),
            ),
        )
        .unwrap();
        assert_eq!(excluded.verdict, "DROP");
        assert_eq!(excluded.reason, "default_policy");

        // 3. Security Group expansion (web-tier & ssh-bastion with dc/ alias)
        let web = evaluate_firewall_simulation(
            &snap,
            &make_req(
                "IN",
                "TCP",
                "198.51.100.9",
                Some(443),
                Some(100),
                Some("net0"),
            ),
        )
        .unwrap();
        assert_eq!(web.verdict, "ACCEPT");
        assert_eq!(
            web.winning_rule.as_ref().unwrap().group.as_deref(),
            Some("web-tier")
        );

        let ssh_ok = evaluate_firewall_simulation(
            &snap,
            &make_req("IN", "TCP", "10.99.0.10", Some(22), Some(100), Some("net0")),
        )
        .unwrap();
        assert_eq!(ssh_ok.verdict, "ACCEPT");
        assert_eq!(
            ssh_ok.winning_rule.as_ref().unwrap().group.as_deref(),
            Some("ssh-bastion")
        );

        let ssh_rej = evaluate_firewall_simulation(
            &snap,
            &make_req(
                "IN",
                "TCP",
                "198.51.100.9",
                Some(22),
                Some(100),
                Some("net0"),
            ),
        )
        .unwrap();
        assert_eq!(ssh_rej.verdict, "REJECT");
        assert_eq!(ssh_rej.winning_rule.as_ref().unwrap().pos, 2);

        // 4. Negated IPSet `-scanners` on UDP :53
        let dns_ok = evaluate_firewall_simulation(
            &snap,
            &make_req(
                "IN",
                "UDP",
                "192.168.10.25",
                Some(53),
                Some(100),
                Some("net0"),
            ),
        )
        .unwrap();
        assert_eq!(dns_ok.verdict, "ACCEPT");
        assert_eq!(dns_ok.winning_rule.as_ref().unwrap().pos, 3);

        // 5. IPv6 alias + ICMP
        let v6_icmp = evaluate_firewall_simulation(
            &snap,
            &make_req(
                "IN",
                "ICMP",
                "2001:db8:10::42",
                None,
                Some(100),
                Some("net0"),
            ),
        )
        .unwrap();
        assert_eq!(v6_icmp.verdict, "ACCEPT");
        assert_eq!(v6_icmp.winning_rule.as_ref().unwrap().pos, 4);

        // 6. Cyclic group terminates safely, then later DROP (+scanners) & REJECT (RDP) match
        let drop_res = evaluate_firewall_simulation(
            &snap,
            &make_req(
                "IN",
                "TCP",
                "203.0.113.200",
                Some(9999),
                Some(100),
                Some("net0"),
            ),
        )
        .unwrap();
        assert_eq!(drop_res.verdict, "DROP");
        assert_eq!(drop_res.reason, "rule");
        assert_eq!(drop_res.winning_rule.as_ref().unwrap().pos, 6);

        let rej_res = evaluate_firewall_simulation(
            &snap,
            &make_req(
                "IN",
                "TCP",
                "192.168.10.25",
                Some(3389),
                Some(100),
                Some("net0"),
            ),
        )
        .unwrap();
        assert_eq!(rej_res.verdict, "REJECT");
        assert_eq!(rej_res.reason, "rule");
        assert_eq!(rej_res.winning_rule.as_ref().unwrap().pos, 7);

        // 7. OUT default policy ACCEPT
        let out_res = evaluate_firewall_simulation(
            &snap,
            &make_req(
                "OUT",
                "TCP",
                "192.168.10.100",
                Some(443),
                Some(100),
                Some("net0"),
            ),
        )
        .unwrap();
        assert_eq!(out_res.verdict, "ACCEPT");
        assert_eq!(out_res.reason, "default_policy");
    }
}
