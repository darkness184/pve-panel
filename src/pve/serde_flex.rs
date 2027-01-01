//! Flexible Proxmox VE Perl JSON (`PVE::JSONSchema`) deserializers and typed DTOs.
//!
//! Proxmox VE's Perl API frequently serializes boolean and numeric fields as JSON strings
//! (`"1"`, `"0"`, `"100"`, `"0.42"`), integers (`0`/`1`), floats (`100.0`), or `null` depending
//! on PVE version, RRD consolidation backend, and config origin. These helpers normalize mixed
//! scalar representations cleanly while preserving arbitrary dynamic keys via `#[serde(flatten)]`.

use serde::de::{self, Deserializer, Unexpected, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use std::collections::HashMap;
use std::fmt;

/// Exact IEEE-754 value of `2^64` (`u64::MAX as f64` rounds up to this value).
/// Any finite non-negative integer `f64` strictly less than this constant fits in `u64`.
const TWO_POW_64_F64: f64 = 18_446_744_073_709_551_616.0;

fn parse_bool_str(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn parse_u64_str(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    trimmed.parse::<u64>().ok()
}

fn parse_f64_str(raw: &str) -> Option<f64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.parse::<f64>() {
        Ok(v) if v.is_finite() => Some(v),
        _ => None,
    }
}

fn parse_bool_f64(v: f64) -> Option<bool> {
    if !v.is_finite() {
        return None;
    }
    if v == 0.0 {
        Some(false)
    } else if v == 1.0 {
        Some(true)
    } else {
        None
    }
}

fn parse_u64_f64(v: f64) -> Option<u64> {
    if v.is_finite() && v >= 0.0 && v.fract() == 0.0 && v < TWO_POW_64_F64 {
        Some(v as u64)
    } else {
        None
    }
}

// =============================================================================
// Public Serde Deserializers (docs/09 §4.1)
// =============================================================================

struct FlexBoolVisitor;

impl<'de> Visitor<'de> for FlexBoolVisitor {
    type Value = bool;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a boolean, 0/1 integer or float, or 0/1/true/false/yes/no/on/off string")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
        Ok(v)
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        match v {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(E::invalid_value(Unexpected::Unsigned(v), &self)),
        }
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        match v {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(E::invalid_value(Unexpected::Signed(v), &self)),
        }
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        parse_bool_f64(v).ok_or_else(|| E::invalid_value(Unexpected::Float(v), &self))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        parse_bool_str(v).ok_or_else(|| E::invalid_value(Unexpected::Str(v), &self))
    }
}

/// Deserializes a required Proxmox Perl boolean from `bool`, `0`/`1`, `0.0`/`1.0`,
/// or trimmed ASCII case-insensitive `"1"/"true"/"yes"/"on"` vs `"0"/"false"/"no"/"off"`.
pub fn flex_bool<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    deserializer.deserialize_any(FlexBoolVisitor)
}

struct FlexOptBoolVisitor;

impl<'de> Visitor<'de> for FlexOptBoolVisitor {
    type Value = Option<bool>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "null, empty string, boolean, 0/1 integer or float, or 0/1/true/false/yes/no/on/off string",
        )
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        flex_opt_bool(deserializer)
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Some(v))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        FlexBoolVisitor.visit_u64(v).map(Some)
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        FlexBoolVisitor.visit_i64(v).map(Some)
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        FlexBoolVisitor.visit_f64(v).map(Some)
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        if v.trim().is_empty() {
            Ok(None)
        } else {
            FlexBoolVisitor.visit_str(v).map(Some)
        }
    }
}

/// Deserializes an optional Proxmox Perl boolean (pair with `#[serde(default)]`).
/// Maps `null` and empty/whitespace-only strings to `Ok(None)`.
pub fn flex_opt_bool<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: Deserializer<'de>,
{
    deserializer.deserialize_any(FlexOptBoolVisitor)
}

struct FlexU64Visitor;

impl<'de> Visitor<'de> for FlexU64Visitor {
    type Value = u64;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a non-negative u64 integer, whole float, or ASCII unsigned integer string")
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        Ok(v)
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        u64::try_from(v).map_err(|_| E::invalid_value(Unexpected::Signed(v), &self))
    }

    fn visit_u128<E: de::Error>(self, v: u128) -> Result<Self::Value, E> {
        u64::try_from(v).map_err(|_| E::custom(format!("u64 overflow: {v}")))
    }

    fn visit_i128<E: de::Error>(self, v: i128) -> Result<Self::Value, E> {
        u64::try_from(v).map_err(|_| E::custom(format!("invalid u64 value: {v}")))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        parse_u64_f64(v).ok_or_else(|| E::invalid_value(Unexpected::Float(v), &self))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        parse_u64_str(v).ok_or_else(|| E::invalid_value(Unexpected::Str(v), &self))
    }
}

/// Deserializes a required non-negative `u64` from JSON integers, whole non-negative floats
/// within `u64` range, or trimmed ASCII unsigned integer strings.
pub fn flex_u64<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    deserializer.deserialize_any(FlexU64Visitor)
}

struct FlexOptU64Visitor;

impl<'de> Visitor<'de> for FlexOptU64Visitor {
    type Value = Option<u64>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "null, empty string, non-negative u64 integer, whole float, or ASCII unsigned integer string",
        )
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        flex_opt_u64(deserializer)
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        Ok(Some(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        FlexU64Visitor.visit_i64(v).map(Some)
    }

    fn visit_u128<E: de::Error>(self, v: u128) -> Result<Self::Value, E> {
        FlexU64Visitor.visit_u128(v).map(Some)
    }

    fn visit_i128<E: de::Error>(self, v: i128) -> Result<Self::Value, E> {
        FlexU64Visitor.visit_i128(v).map(Some)
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        FlexU64Visitor.visit_f64(v).map(Some)
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        if v.trim().is_empty() {
            Ok(None)
        } else {
            FlexU64Visitor.visit_str(v).map(Some)
        }
    }
}

/// Deserializes an optional non-negative `u64` (pair with `#[serde(default)]`).
/// Maps `null` and empty/whitespace-only strings to `Ok(None)`.
pub fn flex_opt_u64<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    deserializer.deserialize_any(FlexOptU64Visitor)
}

struct FlexF64Visitor;

impl<'de> Visitor<'de> for FlexF64Visitor {
    type Value = f64;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a finite f64 number or finite numeric string")
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        if v.is_finite() {
            Ok(v)
        } else {
            Err(E::invalid_value(Unexpected::Float(v), &self))
        }
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        Ok(v as f64)
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        Ok(v as f64)
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        parse_f64_str(v).ok_or_else(|| E::invalid_value(Unexpected::Str(v), &self))
    }
}

/// Deserializes a required finite `f64` from JSON integers, floats, or trimmed numeric strings.
/// Rejects `NaN`, `Infinity`, `-Infinity`, `"NaN"`, `"inf"`, `"infinity"`, and non-numeric strings.
pub fn flex_f64<'de, D>(deserializer: D) -> Result<f64, D::Error>
where
    D: Deserializer<'de>,
{
    deserializer.deserialize_any(FlexF64Visitor)
}

struct FlexOptF64Visitor;

impl<'de> Visitor<'de> for FlexOptF64Visitor {
    type Value = Option<f64>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("null, empty string, finite f64 number, or finite numeric string")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        flex_opt_f64(deserializer)
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        FlexF64Visitor.visit_f64(v).map(Some)
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        Ok(Some(v as f64))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        Ok(Some(v as f64))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        if v.trim().is_empty() {
            Ok(None)
        } else {
            FlexF64Visitor.visit_str(v).map(Some)
        }
    }
}

/// Deserializes an optional finite `f64` (pair with `#[serde(default)]`).
/// Maps `null` and empty/whitespace-only strings to `Ok(None)`.
pub fn flex_opt_f64<'de, D>(deserializer: D) -> Result<Option<f64>, D::Error>
where
    D: Deserializer<'de>,
{
    deserializer.deserialize_any(FlexOptF64Visitor)
}

struct FlexOptStringVisitor;

impl<'de> Visitor<'de> for FlexOptStringVisitor {
    type Value = Option<String>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("null, string, number, or boolean")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        flex_opt_string(deserializer)
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Some(v.to_string()))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        Ok(Some(v.to_string()))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        Ok(Some(v.to_string()))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        if v.is_finite() {
            Ok(Some(v.to_string()))
        } else {
            Err(E::invalid_value(Unexpected::Float(v), &self))
        }
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Some(if v { "1" } else { "0" }.to_string()))
    }
}

/// Deserializes an optional scalar string field (e.g. `level` or task `status`) tolerating
/// Perl integers/booleans as well as strings and `null`.
pub fn flex_opt_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    deserializer.deserialize_any(FlexOptStringVisitor)
}

fn serialize_opt_bool_as_u8<S>(val: &Option<bool>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match val {
        Some(true) => serializer.serialize_u8(1),
        Some(false) => serializer.serialize_u8(0),
        None => serializer.serialize_none(),
    }
}

fn serialize_opt_f64_compact<S>(val: &Option<f64>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match *val {
        Some(v) => {
            if let Some(u) = parse_u64_f64(v) {
                serializer.serialize_u64(u)
            } else {
                serializer.serialize_f64(v)
            }
        }
        None => serializer.serialize_none(),
    }
}

// =============================================================================
// Helper Readers Over `serde_json::Value` Maps
// =============================================================================

/// Reads a Perl-flexible boolean from an arbitrary `serde_json::Value`.
pub fn value_as_bool(v: &serde_json::Value) -> Option<bool> {
    match v {
        serde_json::Value::Bool(b) => Some(*b),
        serde_json::Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                match u {
                    0 => Some(false),
                    1 => Some(true),
                    _ => None,
                }
            } else if let Some(i) = n.as_i64() {
                match i {
                    0 => Some(false),
                    1 => Some(true),
                    _ => None,
                }
            } else {
                n.as_f64().and_then(parse_bool_f64)
            }
        }
        serde_json::Value::String(s) => parse_bool_str(s),
        _ => None,
    }
}

/// Reads a Perl-flexible non-negative `u64` from an arbitrary `serde_json::Value`.
pub fn value_as_u64(v: &serde_json::Value) -> Option<u64> {
    match v {
        serde_json::Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Some(u)
            } else if let Some(i) = n.as_i64() {
                u64::try_from(i).ok()
            } else {
                n.as_f64().and_then(parse_u64_f64)
            }
        }
        serde_json::Value::String(s) => parse_u64_str(s),
        _ => None,
    }
}

/// Reads a Perl-flexible finite `f64` from an arbitrary `serde_json::Value`.
pub fn value_as_f64(v: &serde_json::Value) -> Option<f64> {
    match v {
        serde_json::Value::Number(n) => n.as_f64().filter(|x| x.is_finite()),
        serde_json::Value::String(s) => parse_f64_str(s),
        _ => None,
    }
}

/// Reads a Perl-flexible boolean property from a JSON object `Value`.
pub fn get_flex_bool(obj: &serde_json::Value, key: &str) -> Option<bool> {
    obj.get(key).and_then(value_as_bool)
}

/// Reads a Perl-flexible non-negative `u64` property from a JSON object `Value`.
pub fn get_flex_u64(obj: &serde_json::Value, key: &str) -> Option<u64> {
    obj.get(key).and_then(value_as_u64)
}

/// Reads a Perl-flexible finite `f64` property from a JSON object `Value`.
pub fn get_flex_f64(obj: &serde_json::Value, key: &str) -> Option<f64> {
    obj.get(key).and_then(value_as_f64)
}

// =============================================================================
// Typed Proxmox VE DTOs (6 Endpoint Categories per docs/09 §4.1)
// =============================================================================

/// 1. `/cluster/resources` entry with flex-typed telemetry & identity fields.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PveClusterResource {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub resource_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
    #[serde(
        default,
        deserialize_with = "flex_opt_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub vmid: Option<u64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub uptime: Option<u64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub maxcpu: Option<u64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_f64",
        skip_serializing_if = "Option::is_none"
    )]
    pub cpu: Option<f64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub mem: Option<u64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub maxmem: Option<u64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub disk: Option<u64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub maxdisk: Option<u64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub diskread: Option<u64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub diskwrite: Option<u64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub netin: Option<u64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub netout: Option<u64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_bool",
        skip_serializing_if = "Option::is_none"
    )]
    pub template: Option<bool>,
    #[serde(
        default,
        deserialize_with = "flex_opt_bool",
        skip_serializing_if = "Option::is_none"
    )]
    pub shared: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensors: Option<crate::pve::sensors::HostSensorsSnapshot>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

impl PveClusterResource {
    pub fn into_value(self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }
}

/// 2. `/cluster/status` entry preserving corosync/ring metadata in `extra`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PveClusterStatusEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub entry_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(
        default,
        deserialize_with = "flex_opt_bool",
        skip_serializing_if = "Option::is_none"
    )]
    pub quorate: Option<bool>,
    #[serde(
        default,
        deserialize_with = "flex_opt_bool",
        skip_serializing_if = "Option::is_none"
    )]
    pub online: Option<bool>,
    #[serde(
        default,
        deserialize_with = "flex_opt_bool",
        skip_serializing_if = "Option::is_none"
    )]
    pub local: Option<bool>,
    #[serde(
        default,
        deserialize_with = "flex_opt_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub nodes: Option<u64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub level: Option<String>,
    #[serde(
        default,
        deserialize_with = "flex_opt_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub nodeid: Option<u64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub version: Option<u64>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

impl PveClusterStatusEntry {
    pub fn into_value(self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }
}

/// Guest Config (`qemu` / `lxc` `/config`) preserving `scsi*`/`virtio*`/`net*`/`mp*` PropStrings.
///
/// Boolean flags serialize back to Proxmox's canonical `0`/`1` integers so Time-Machine
/// `RevisionJournal` diffs and `.conf` raw config editors remain lossless.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PveGuestConfig {
    #[serde(
        default,
        deserialize_with = "flex_opt_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub memory: Option<u64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub cores: Option<u64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub sockets: Option<u64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub balloon: Option<u64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_bool",
        serialize_with = "serialize_opt_bool_as_u8",
        skip_serializing_if = "Option::is_none"
    )]
    pub onboot: Option<bool>,
    #[serde(
        default,
        deserialize_with = "flex_opt_bool",
        serialize_with = "serialize_opt_bool_as_u8",
        skip_serializing_if = "Option::is_none"
    )]
    pub protection: Option<bool>,
    #[serde(
        default,
        deserialize_with = "flex_opt_bool",
        serialize_with = "serialize_opt_bool_as_u8",
        skip_serializing_if = "Option::is_none"
    )]
    pub template: Option<bool>,
    #[serde(
        default,
        deserialize_with = "flex_opt_bool",
        serialize_with = "serialize_opt_bool_as_u8",
        skip_serializing_if = "Option::is_none"
    )]
    pub unprivileged: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

impl PveGuestConfig {
    pub fn into_value(self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }
}

/// 4. Storage Status & Config (`/nodes/{node}/storage`, `/storage`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PveStorageEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<String>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub storage_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(
        default,
        deserialize_with = "flex_opt_bool",
        skip_serializing_if = "Option::is_none"
    )]
    pub shared: Option<bool>,
    #[serde(
        default,
        deserialize_with = "flex_opt_bool",
        skip_serializing_if = "Option::is_none"
    )]
    pub enabled: Option<bool>,
    #[serde(
        default,
        deserialize_with = "flex_opt_bool",
        skip_serializing_if = "Option::is_none"
    )]
    pub active: Option<bool>,
    #[serde(
        default,
        deserialize_with = "flex_opt_bool",
        skip_serializing_if = "Option::is_none"
    )]
    pub disable: Option<bool>,
    #[serde(
        default,
        deserialize_with = "flex_opt_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub total: Option<u64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub used: Option<u64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub avail: Option<u64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub disk: Option<u64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub maxdisk: Option<u64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_f64",
        skip_serializing_if = "Option::is_none"
    )]
    pub used_fraction: Option<f64>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

impl PveStorageEntry {
    pub fn into_value(self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }
}

/// 5. Cluster / Node Tasks (`UPID`) entry.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PveTaskEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub task_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(
        default,
        deserialize_with = "flex_opt_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub pid: Option<u64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub pstart: Option<u64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub starttime: Option<u64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub endtime: Option<u64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub status: Option<String>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

impl PveTaskEntry {
    pub fn into_value(self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }
}

/// RRD Telemetry (`/rrddata`) point.
///
/// Consolidated RRDtool metrics accept both integer and fractional numeric/string representations
/// while missing intervals deserialize as `None`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PveRrdPoint {
    #[serde(deserialize_with = "flex_u64")]
    pub time: u64,
    #[serde(
        default,
        deserialize_with = "flex_opt_f64",
        skip_serializing_if = "Option::is_none"
    )]
    pub cpu: Option<f64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_f64",
        serialize_with = "serialize_opt_f64_compact",
        skip_serializing_if = "Option::is_none"
    )]
    pub maxcpu: Option<f64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_f64",
        serialize_with = "serialize_opt_f64_compact",
        skip_serializing_if = "Option::is_none"
    )]
    pub mem: Option<f64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_f64",
        serialize_with = "serialize_opt_f64_compact",
        skip_serializing_if = "Option::is_none"
    )]
    pub maxmem: Option<f64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_f64",
        serialize_with = "serialize_opt_f64_compact",
        skip_serializing_if = "Option::is_none"
    )]
    pub disk: Option<f64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_f64",
        serialize_with = "serialize_opt_f64_compact",
        skip_serializing_if = "Option::is_none"
    )]
    pub maxdisk: Option<f64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_f64",
        serialize_with = "serialize_opt_f64_compact",
        skip_serializing_if = "Option::is_none"
    )]
    pub netin: Option<f64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_f64",
        serialize_with = "serialize_opt_f64_compact",
        skip_serializing_if = "Option::is_none"
    )]
    pub netout: Option<f64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_f64",
        serialize_with = "serialize_opt_f64_compact",
        skip_serializing_if = "Option::is_none"
    )]
    pub diskread: Option<f64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_f64",
        serialize_with = "serialize_opt_f64_compact",
        skip_serializing_if = "Option::is_none"
    )]
    pub diskwrite: Option<f64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_f64",
        serialize_with = "serialize_opt_f64_compact",
        skip_serializing_if = "Option::is_none"
    )]
    pub total: Option<f64>,
    #[serde(
        default,
        deserialize_with = "flex_opt_f64",
        serialize_with = "serialize_opt_f64_compact",
        skip_serializing_if = "Option::is_none"
    )]
    pub used: Option<f64>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

impl PveRrdPoint {
    pub fn into_value(self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::routes::PveRealm;
    use serde::Deserialize;

    #[derive(Debug, Deserialize, PartialEq)]
    struct ReqBool {
        #[serde(deserialize_with = "flex_bool")]
        v: bool,
    }

    #[derive(Debug, Deserialize, PartialEq)]
    struct OptBool {
        #[serde(default, deserialize_with = "flex_opt_bool")]
        v: Option<bool>,
    }

    #[derive(Debug, Deserialize, PartialEq)]
    struct ReqU64 {
        #[serde(deserialize_with = "flex_u64")]
        v: u64,
    }

    #[derive(Debug, Deserialize, PartialEq)]
    struct OptU64 {
        #[serde(default, deserialize_with = "flex_opt_u64")]
        v: Option<u64>,
    }

    #[derive(Debug, Deserialize, PartialEq)]
    struct ReqF64 {
        #[serde(deserialize_with = "flex_f64")]
        v: f64,
    }

    #[derive(Debug, Deserialize, PartialEq)]
    struct OptF64 {
        #[serde(default, deserialize_with = "flex_opt_f64")]
        v: Option<f64>,
    }

    #[test]
    fn flex_bool_accepts_valid_and_rejects_invalid() {
        for (raw, expected) in [
            (r#"{"v":true}"#, true),
            (r#"{"v":false}"#, false),
            (r#"{"v":1}"#, true),
            (r#"{"v":0}"#, false),
            (r#"{"v":1.0}"#, true),
            (r#"{"v":0.0}"#, false),
            (r#"{"v":-0.0}"#, false),
            (r#"{"v":"1"}"#, true),
            (r#"{"v":"0"}"#, false),
            (r#"{"v":" true "}"#, true),
            (r#"{"v":"FALSE"}"#, false),
            (r#"{"v":"  Yes\t"}"#, true),
            (r#"{"v":"no"}"#, false),
            (r#"{"v":"ON"}"#, true),
            (r#"{"v":" off "}"#, false),
        ] {
            let parsed: ReqBool = serde_json::from_str(raw).unwrap_or_else(|e| {
                panic!("expected flex_bool to accept {raw}: {e}");
            });
            assert_eq!(parsed.v, expected, "input: {raw}");
            let opt: OptBool = serde_json::from_str(raw).unwrap();
            assert_eq!(opt.v, Some(expected), "opt input: {raw}");
        }

        // Optional null, empty/whitespace, and absent -> None
        for raw in [r#"{}"#, r#"{"v":null}"#, r#"{"v":""}"#, r#"{"v":"   \t "}"#] {
            let opt: OptBool = serde_json::from_str(raw).unwrap();
            assert_eq!(opt.v, None, "expected None for {raw}");
            assert!(
                serde_json::from_str::<ReqBool>(raw).is_err(),
                "expected flex_bool to reject {raw}"
            );
        }

        // Invalid values rejected by both required and optional
        for bad in [
            r#"{"v":2}"#,
            r#"{"v":-1}"#,
            r#"{"v":0.5}"#,
            r#"{"v":2.0}"#,
            r#"{"v":-1.0}"#,
            r#"{"v":"2"}"#,
            r#"{"v":"maybe"}"#,
            r#"{"v":"NaN"}"#,
            r#"{"v":"0.0"}"#,
            r#"{"v":[]}"#,
            r#"{"v":{}}"#,
        ] {
            assert!(
                serde_json::from_str::<ReqBool>(bad).is_err(),
                "flex_bool must reject {bad}"
            );
            assert!(
                serde_json::from_str::<OptBool>(bad).is_err(),
                "flex_opt_bool must reject {bad}"
            );
        }
    }

    #[test]
    fn flex_u64_accepts_valid_and_rejects_negative_fractional_and_overflow() {
        for (raw, expected) in [
            (r#"{"v":0}"#, 0u64),
            (r#"{"v":42}"#, 42),
            (r#"{"v":18446744073709551615}"#, u64::MAX),
            (r#"{"v":0.0}"#, 0),
            (r#"{"v":100.0}"#, 100),
            (r#"{"v":"0"}"#, 0),
            (r#"{"v":"100"}"#, 100),
            (r#"{"v":"  42  "}"#, 42),
            (r#"{"v":"18446744073709551615"}"#, u64::MAX),
        ] {
            let parsed: ReqU64 = serde_json::from_str(raw).unwrap_or_else(|e| {
                panic!("expected flex_u64 to accept {raw}: {e}");
            });
            assert_eq!(parsed.v, expected, "input: {raw}");
            let opt: OptU64 = serde_json::from_str(raw).unwrap();
            assert_eq!(opt.v, Some(expected), "opt input: {raw}");
        }

        for raw in [r#"{}"#, r#"{"v":null}"#, r#"{"v":""}"#, r#"{"v":"   "}"#] {
            let opt: OptU64 = serde_json::from_str(raw).unwrap();
            assert_eq!(opt.v, None, "expected None for {raw}");
            assert!(
                serde_json::from_str::<ReqU64>(raw).is_err(),
                "expected flex_u64 to reject {raw}"
            );
        }

        for bad in [
            r#"{"v":-1}"#,
            r#"{"v":-1.0}"#,
            r#"{"v":1.5}"#,
            r#"{"v":0.01}"#,
            r#"{"v":"-1"}"#,
            r#"{"v":"+1"}"#,
            r#"{"v":"1.5"}"#,
            r#"{"v":"100.0"}"#,
            r#"{"v":"18446744073709551616"}"#,
            r#"{"v":18446744073709551616}"#,
            r#"{"v":1e30}"#,
            r#"{"v":"abc"}"#,
            r#"{"v":"NaN"}"#,
            r#"{"v":true}"#,
        ] {
            assert!(
                serde_json::from_str::<ReqU64>(bad).is_err(),
                "flex_u64 must reject {bad}"
            );
            assert!(
                serde_json::from_str::<OptU64>(bad).is_err(),
                "flex_opt_u64 must reject {bad}"
            );
        }

        // Direct NaN / Infinity rejection via f64 deserializer
        assert!(
            flex_u64(serde::de::value::F64Deserializer::<de::value::Error>::new(
                f64::NAN
            ))
            .is_err()
        );
        assert!(
            flex_u64(serde::de::value::F64Deserializer::<de::value::Error>::new(
                f64::INFINITY
            ))
            .is_err()
        );
        assert!(
            flex_u64(serde::de::value::F64Deserializer::<de::value::Error>::new(
                TWO_POW_64_F64
            ))
            .is_err()
        );
    }

    #[test]
    fn flex_f64_accepts_valid_and_rejects_nan_infinity_and_malformed() {
        for (raw, expected) in [
            (r#"{"v":0}"#, 0.0f64),
            (r#"{"v":42}"#, 42.0),
            (r#"{"v":-12}"#, -12.0),
            (r#"{"v":0.42}"#, 0.42),
            (r#"{"v":"0.42"}"#, 0.42),
            (r#"{"v":" 100 "}"#, 100.0),
            (r#"{"v":"1e3"}"#, 1000.0),
            (r#"{"v":"-0.25"}"#, -0.25),
        ] {
            let parsed: ReqF64 = serde_json::from_str(raw).unwrap_or_else(|e| {
                panic!("expected flex_f64 to accept {raw}: {e}");
            });
            assert!((parsed.v - expected).abs() < 1e-12, "input: {raw}");
            let opt: OptF64 = serde_json::from_str(raw).unwrap();
            assert!(
                (opt.v.unwrap() - expected).abs() < 1e-12,
                "opt input: {raw}"
            );
        }

        for raw in [r#"{}"#, r#"{"v":null}"#, r#"{"v":""}"#, r#"{"v":" \t "}"#] {
            let opt: OptF64 = serde_json::from_str(raw).unwrap();
            assert_eq!(opt.v, None, "expected None for {raw}");
            assert!(
                serde_json::from_str::<ReqF64>(raw).is_err(),
                "expected flex_f64 to reject {raw}"
            );
        }

        for bad in [
            r#"{"v":"NaN"}"#,
            r#"{"v":"nan"}"#,
            r#"{"v":"inf"}"#,
            r#"{"v":"-inf"}"#,
            r#"{"v":"Infinity"}"#,
            r#"{"v":"-infinity"}"#,
            r#"{"v":"1e999"}"#,
            r#"{"v":"not-a-number"}"#,
            r#"{"v":true}"#,
        ] {
            assert!(
                serde_json::from_str::<ReqF64>(bad).is_err(),
                "flex_f64 must reject {bad}"
            );
            assert!(
                serde_json::from_str::<OptF64>(bad).is_err(),
                "flex_opt_f64 must reject {bad}"
            );
        }

        assert!(
            flex_f64(serde::de::value::F64Deserializer::<de::value::Error>::new(
                f64::NAN
            ))
            .is_err()
        );
        assert!(
            flex_f64(serde::de::value::F64Deserializer::<de::value::Error>::new(
                f64::INFINITY
            ))
            .is_err()
        );
        assert!(
            flex_f64(serde::de::value::F64Deserializer::<de::value::Error>::new(
                f64::NEG_INFINITY
            ))
            .is_err()
        );
    }

    #[test]
    fn mixed_perl_payloads_across_all_six_endpoint_categories_and_realms() {
        // 1. /cluster/resources
        let res: PveClusterResource = serde_json::from_str(
            r#"{
                "id": "qemu/100",
                "type": "qemu",
                "node": "pve-01",
                "status": "running",
                "name": "perl-vm",
                "vmid": "100",
                "uptime": "86400",
                "maxcpu": "8",
                "cpu": "0.375",
                "mem": "4294967296",
                "maxmem": 8589934592.0,
                "disk": "0",
                "maxdisk": "68719476736",
                "template": "0",
                "shared": "yes",
                "tags": "prod;db",
                "pool": "core"
            }"#,
        )
        .unwrap();
        assert_eq!(res.vmid, Some(100));
        assert_eq!(res.uptime, Some(86400));
        assert_eq!(res.maxcpu, Some(8));
        assert!((res.cpu.unwrap() - 0.375).abs() < 1e-12);
        assert_eq!(res.mem, Some(4_294_967_296));
        assert_eq!(res.maxmem, Some(8_589_934_592));
        assert_eq!(res.template, Some(false));
        assert_eq!(res.shared, Some(true));
        assert_eq!(
            res.extra.get("tags").and_then(|v| v.as_str()),
            Some("prod;db")
        );

        // 2. /cluster/status
        let status_entries: Vec<PveClusterStatusEntry> = serde_json::from_str(
            r#"[
                {"id":"cluster","type":"cluster","name":"dc-perl","quorate":"1","nodes":"3","version":"7","corosync_ring":"10.0.0.0/24"},
                {"id":"node/pve-01","type":"node","name":"pve-01","online":"true","local":1,"level":"c","nodeid":"1","ip":"10.0.0.11"}
            ]"#,
        )
        .unwrap();
        assert_eq!(status_entries[0].quorate, Some(true));
        assert_eq!(status_entries[0].nodes, Some(3));
        assert_eq!(
            status_entries[0]
                .extra
                .get("corosync_ring")
                .and_then(|v| v.as_str()),
            Some("10.0.0.0/24")
        );
        assert_eq!(status_entries[1].online, Some(true));
        assert_eq!(status_entries[1].local, Some(true));
        assert_eq!(status_entries[1].level.as_deref(), Some("c"));

        // 3. Guest Config (QEMU & LXC) preserving PropStrings and canonical 0/1 flags
        let gcfg: PveGuestConfig = serde_json::from_str(
            r#"{
                "memory": "8192",
                "cores": "4",
                "sockets": 2.0,
                "balloon": "2048",
                "onboot": "1",
                "protection": "false",
                "template": "",
                "unprivileged": "yes",
                "digest": "0123456789abcdef0123456789abcdef01234567",
                "scsi0": "local-nvme:vm-100-disk-0,discard=on,iothread=1",
                "net0": "virtio=BC:24:11:10:01:00,bridge=vmbr0,firewall=1",
                "mp0": "local-nvme:subvol-200-disk-1,mp=/data"
            }"#,
        )
        .unwrap();
        assert_eq!(gcfg.memory, Some(8192));
        assert_eq!(gcfg.cores, Some(4));
        assert_eq!(gcfg.sockets, Some(2));
        assert_eq!(gcfg.balloon, Some(2048));
        assert_eq!(gcfg.onboot, Some(true));
        assert_eq!(gcfg.protection, Some(false));
        assert_eq!(gcfg.template, None);
        assert_eq!(gcfg.unprivileged, Some(true));
        assert_eq!(
            gcfg.extra.get("scsi0").and_then(|v| v.as_str()),
            Some("local-nvme:vm-100-disk-0,discard=on,iothread=1")
        );
        assert_eq!(
            gcfg.extra.get("mp0").and_then(|v| v.as_str()),
            Some("local-nvme:subvol-200-disk-1,mp=/data")
        );
        let gcfg_val = gcfg.into_value();
        assert_eq!(gcfg_val["onboot"], 1);
        assert_eq!(gcfg_val["protection"], 0);
        assert_eq!(gcfg_val["memory"], 8192);

        // 4. Storage Status & Config
        let st: PveStorageEntry = serde_json::from_str(
            r#"{
                "storage": "pbs-backup",
                "type": "pbs",
                "shared": "1",
                "enabled": "true",
                "active": 1,
                "total": "1099511627776",
                "used": 219902325555.0,
                "avail": "879609302221",
                "disk": "219902325555",
                "maxdisk": "1099511627776",
                "datastore": "backups-main"
            }"#,
        )
        .unwrap();
        assert_eq!(st.shared, Some(true));
        assert_eq!(st.enabled, Some(true));
        assert_eq!(st.active, Some(true));
        assert_eq!(st.total, Some(1_099_511_627_776));
        assert_eq!(st.used, Some(219_902_325_555));
        assert_eq!(
            st.extra.get("datastore").and_then(|v| v.as_str()),
            Some("backups-main")
        );

        // 5. Tasks / UPIDs
        let task: PveTaskEntry = serde_json::from_str(
            r#"{
                "upid": "UPID:pve-01:00001A2B:00123456:66000000:vzdump:100:root@pam:",
                "node": "pve-01",
                "pid": "6699",
                "starttime": "1735600000",
                "endtime": "",
                "status": "OK",
                "custom_ext": 42
            }"#,
        )
        .unwrap();
        assert_eq!(task.pid, Some(6699));
        assert_eq!(task.starttime, Some(1_735_600_000));
        assert_eq!(task.endtime, None);
        assert_eq!(task.status.as_deref(), Some("OK"));
        assert_eq!(
            task.extra.get("custom_ext").and_then(|v| v.as_u64()),
            Some(42)
        );

        // 6. RRD Telemetry (/rrddata) including missing intervals and consolidated floats
        let rrd: Vec<PveRrdPoint> = serde_json::from_str(
            r#"[
                {"time":"1735600000","cpu":"0.42","maxcpu":"16","mem":"4294967296.5","maxmem":"17179869184","disk":null,"maxdisk":"","netin":"1200.25","netout":3400,"diskread":0,"diskwrite":"512","total":"1000000","used":"250000","memused":4294967296},
                {"time":1735600060}
            ]"#,
        )
        .unwrap();
        assert_eq!(rrd[0].time, 1_735_600_000);
        assert!((rrd[0].cpu.unwrap() - 0.42).abs() < 1e-12);
        assert_eq!(rrd[0].maxcpu, Some(16.0));
        assert!((rrd[0].mem.unwrap() - 4_294_967_296.5).abs() < 1e-6);
        assert_eq!(rrd[0].disk, None);
        assert_eq!(rrd[0].maxdisk, None);
        let rrd_val = rrd[0].clone().into_value();
        assert_eq!(rrd_val["total"].as_u64(), Some(1_000_000));
        assert_eq!(rrd_val["used"].as_u64(), Some(250_000));
        assert_eq!(rrd_val["memused"].as_u64(), Some(4_294_967_296));
        assert_eq!(rrd[1].time, 1_735_600_060);
        assert_eq!(rrd[1].cpu, None);

        // 7. PveRealm::default (flex 0/1/"1"/true + unknown keys ignored)
        let realms: Vec<PveRealm> = serde_json::from_str(
            r#"[
                {"realm":"pam","type":"pam","default":"1","unknown_key":"preserved_without_error"},
                {"realm":"pve","type":"pve","default":0},
                {"realm":"ad","type":"ad","default":true,"comment":"Corp AD"},
                {"realm":"empty","type":"openid","default":""}
            ]"#,
        )
        .unwrap();
        assert_eq!(realms[0].default, Some(true));
        assert_eq!(realms[1].default, Some(false));
        assert_eq!(realms[2].default, Some(true));
        assert_eq!(realms[3].default, None);

        // Value helper readers
        let dyn_val = serde_json::json!({
            "b1": "yes", "b0": "0", "u": " 99 ", "f": "1.25", "bad_f": "NaN"
        });
        assert_eq!(get_flex_bool(&dyn_val, "b1"), Some(true));
        assert_eq!(get_flex_bool(&dyn_val, "b0"), Some(false));
        assert_eq!(get_flex_u64(&dyn_val, "u"), Some(99));
        assert_eq!(get_flex_f64(&dyn_val, "f"), Some(1.25));
        assert_eq!(get_flex_f64(&dyn_val, "bad_f"), None);
    }
}
