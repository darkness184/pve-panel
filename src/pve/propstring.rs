use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// Single entry inside a Proxmox VE comma-separated property string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PropEntry {
    /// Leading positional default-key value (e.g. `local-lvm:vm-100-disk-0`) or bare flag.
    Bare(String),
    /// Explicit `key=value` entry, preserving whether `value` was originally double-quoted.
    KeyValue {
        key: String,
        value: String,
        quoted: bool,
    },
}

/// Lossless codec for Proxmox VE property strings such as:
/// - `local-lvm:vm-100-disk-0,discard=on,iothread=1,size=32G`
/// - `virtio=BC:24:11:AA:BB:CC,bridge=vmbr0,tag=10`
/// - `cputype=x86-64-v2-AES,flags=+md-clear;+pcid;+spec-ctrl`
///
/// Preserves entry ordering, unknown keys, quoted/escaped commas, and positional
/// leading values across parse -> edit -> serialize round-trips.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PropString {
    entries: Vec<PropEntry>,
}

impl PropString {
    pub fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Self {
                entries: Vec::new(),
            };
        }

        let segments = split_prop_segments(trimmed);
        let mut entries = Vec::with_capacity(segments.len());

        for seg in segments {
            if seg.is_empty() {
                continue;
            }
            if let Some((key, raw_val)) = split_key_value(&seg) {
                let (value, quoted) = unquote_value(raw_val);
                entries.push(PropEntry::KeyValue {
                    key: key.to_string(),
                    value,
                    quoted,
                });
            } else {
                entries.push(PropEntry::Bare(seg));
            }
        }

        Self { entries }
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[allow(dead_code)]
    pub fn entries(&self) -> &[PropEntry] {
        &self.entries
    }

    /// Returns the leading positional value (if the first entry has no `key=`).
    #[allow(dead_code)]
    pub fn leading(&self) -> Option<&str> {
        match self.entries.first() {
            Some(PropEntry::Bare(v)) => Some(v.as_str()),
            _ => None,
        }
    }

    /// Sets or replaces the leading positional value (always stored at index 0).
    #[allow(dead_code)]
    pub fn set_leading(&mut self, value: impl Into<String>) {
        let value = value.into();
        if let Some(PropEntry::Bare(existing)) = self.entries.first_mut() {
            *existing = value;
        } else {
            self.entries.insert(0, PropEntry::Bare(value));
        }
    }

    /// Removes the leading positional value if present.
    #[allow(dead_code)]
    pub fn clear_leading(&mut self) -> Option<String> {
        if matches!(self.entries.first(), Some(PropEntry::Bare(_))) {
            match self.entries.remove(0) {
                PropEntry::Bare(v) => Some(v),
                PropEntry::KeyValue { .. } => None,
            }
        } else {
            None
        }
    }

    #[allow(dead_code)]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries.iter().find_map(|entry| match entry {
            PropEntry::KeyValue { key: k, value, .. } if k == key => Some(value.as_str()),
            _ => None,
        })
    }

    /// Looks up `key`, falling back to `leading()` when `key == default_key`.
    #[allow(dead_code)]
    pub fn get_with_default_key(&self, key: &str, default_key: &str) -> Option<&str> {
        if let Some(v) = self.get(key) {
            return Some(v);
        }
        if key == default_key {
            return self.leading();
        }
        None
    }

    #[allow(dead_code)]
    pub fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    /// Updates `key` in-place (preserving exact key ordering and all unknown keys)
    /// or appends a new `key=value` entry at the end.
    #[allow(dead_code)]
    pub fn set(&mut self, key: impl Into<String>, value: impl Into<String>) {
        let key = key.into();
        let value = value.into();
        let needs_quotes = value_needs_quotes(&value);
        for entry in &mut self.entries {
            if let PropEntry::KeyValue {
                key: existing_key,
                value: existing_val,
                quoted,
            } = entry
                && existing_key == &key
            {
                *existing_val = value;
                *quoted = *quoted || needs_quotes;
                return;
            }
        }
        self.entries.push(PropEntry::KeyValue {
            key,
            value,
            quoted: needs_quotes,
        });
    }

    /// Sets `key`, updating the leading positional value when `key == default_key`
    /// and a leading positional value is already in use (or no explicit `key=` exists).
    #[allow(dead_code)]
    pub fn set_with_default_key(&mut self, key: &str, value: impl Into<String>, default_key: &str) {
        if key == default_key && !self.contains_key(key) {
            self.set_leading(value);
        } else {
            self.set(key, value);
        }
    }

    #[allow(dead_code)]
    pub fn remove(&mut self, key: &str) -> Option<String> {
        let pos = self.entries.iter().position(|entry| match entry {
            PropEntry::KeyValue { key: k, .. } => k == key,
            PropEntry::Bare(_) => false,
        })?;
        match self.entries.remove(pos) {
            PropEntry::KeyValue { value, .. } => Some(value),
            PropEntry::Bare(_) => None,
        }
    }

    #[allow(dead_code)]
    pub fn iter_kv(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries.iter().filter_map(|entry| match entry {
            PropEntry::KeyValue { key, value, .. } => Some((key.as_str(), value.as_str())),
            PropEntry::Bare(_) => None,
        })
    }
}

impl fmt::Display for PropString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (idx, entry) in self.entries.iter().enumerate() {
            if idx > 0 {
                f.write_str(",")?;
            }
            match entry {
                PropEntry::Bare(v) => f.write_str(v)?,
                PropEntry::KeyValue { key, value, quoted } => {
                    f.write_str(key)?;
                    f.write_str("=")?;
                    if *quoted || value_needs_quotes(value) {
                        f.write_str("\"")?;
                        for ch in value.chars() {
                            if ch == '"' || ch == '\\' {
                                f.write_str("\\")?;
                            }
                            write!(f, "{ch}")?;
                        }
                        f.write_str("\"")?;
                    } else {
                        f.write_str(value)?;
                    }
                }
            }
        }
        Ok(())
    }
}

impl Serialize for PropString {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for PropString {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Ok(Self::parse(&s))
    }
}

fn split_prop_segments(input: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;

    for ch in input.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' => {
                current.push(ch);
                escaped = true;
            }
            '"' => {
                in_quotes = !in_quotes;
                current.push(ch);
            }
            ',' if !in_quotes => {
                segments.push(std::mem::take(&mut current));
            }
            _ => current.push(ch),
        }
    }
    if !current.is_empty() {
        segments.push(current);
    }
    segments
}

fn split_key_value(segment: &str) -> Option<(&str, &str)> {
    let eq_idx = segment.find('=')?;
    let key = &segment[..eq_idx];
    if key.is_empty() || key.contains('"') || key.contains(' ') {
        return None;
    }
    Some((key, &segment[eq_idx + 1..]))
}

fn unquote_value(raw: &str) -> (String, bool) {
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        let inner = &raw[1..raw.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                } else {
                    out.push('\\');
                }
            } else {
                out.push(ch);
            }
        }
        (out, true)
    } else {
        (raw.to_string(), false)
    }
}

fn value_needs_quotes(value: &str) -> bool {
    let mut escaped = false;
    for ch in value.chars() {
        if ch.is_control() {
            return true;
        }
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == ',' || ch == '"' {
            return true;
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_disk_property_string_preserves_unknown_keys_and_order() {
        let raw = "local-lvm:vm-100-disk-0,discard=on,iothread=1,size=32G,future_pve9_opt=fast";
        let mut ps = PropString::parse(raw);
        assert_eq!(ps.leading(), Some("local-lvm:vm-100-disk-0"));
        assert_eq!(
            ps.get_with_default_key("file", "file"),
            Some("local-lvm:vm-100-disk-0")
        );
        assert_eq!(ps.get("discard"), Some("on"));
        assert_eq!(ps.get("future_pve9_opt"), Some("fast"));
        assert_eq!(ps.to_string(), raw);

        // Edit one known key in place; unknown key and order stay intact.
        ps.set("discard", "ignore");
        assert_eq!(
            ps.to_string(),
            "local-lvm:vm-100-disk-0,discard=ignore,iothread=1,size=32G,future_pve9_opt=fast"
        );
    }

    #[test]
    fn roundtrip_nic_and_cpu_flags_property_strings() {
        let nic = "virtio=BC:24:11:AA:BB:CC,bridge=vmbr0,firewall=1,tag=10";
        let mut ps = PropString::parse(nic);
        assert_eq!(ps.leading(), None);
        assert_eq!(ps.get("virtio"), Some("BC:24:11:AA:BB:CC"));
        assert_eq!(ps.get("tag"), Some("10"));
        assert_eq!(ps.to_string(), nic);

        ps.remove("firewall");
        ps.set("queues", "4");
        assert_eq!(
            ps.to_string(),
            "virtio=BC:24:11:AA:BB:CC,bridge=vmbr0,tag=10,queues=4"
        );

        let cpu = "cputype=x86-64-v2-AES,flags=+md-clear;+pcid;+spec-ctrl";
        let cpu_ps = PropString::parse(cpu);
        assert_eq!(cpu_ps.get("flags"), Some("+md-clear;+pcid;+spec-ctrl"));
        assert_eq!(cpu_ps.to_string(), cpu);
    }

    #[test]
    fn handles_quoted_commas_and_escaped_commas_losslessly() {
        let raw = r#"local:iso/test.iso,media=cdrom,comment="rack A, slot 3",extra=a\,b"#;
        let ps = PropString::parse(raw);
        assert_eq!(ps.leading(), Some("local:iso/test.iso"));
        assert_eq!(ps.get("comment"), Some("rack A, slot 3"));
        assert_eq!(ps.get("extra"), Some(r"a\,b"));
        assert_eq!(ps.to_string(), raw);
    }

    #[test]
    fn default_key_updates_leading_value_without_duplicating() {
        let mut ps = PropString::parse("local-nvme:vm-100-disk-0,size=64G");
        ps.set_with_default_key("file", "ceph-rbd:vm-100-disk-0", "file");
        assert_eq!(ps.to_string(), "ceph-rbd:vm-100-disk-0,size=64G");
    }

    #[test]
    fn serde_roundtrip_as_string() {
        let raw = "local-lvm:vm-101-disk-0,cache=writeback,ssd=1";
        let json = serde_json::json!(raw);
        let parsed: PropString = serde_json::from_value(json).unwrap();
        assert_eq!(parsed.get("cache"), Some("writeback"));
        let serialized = serde_json::to_value(&parsed).unwrap();
        assert_eq!(serialized, serde_json::json!(raw));
    }

    #[test]
    fn entries_iter_kv_empty_and_clear_leading() {
        let empty = PropString::parse("   ");
        assert!(empty.is_empty());
        assert!(empty.entries().is_empty());

        let mut ps = PropString::parse("local:iso/debian.iso,media=cdrom,ro");
        assert!(!ps.is_empty());
        assert_eq!(ps.entries().len(), 3);
        let kvs: Vec<(&str, &str)> = ps.iter_kv().collect();
        assert_eq!(kvs, vec![("media", "cdrom")]);
        assert_eq!(ps.clear_leading().as_deref(), Some("local:iso/debian.iso"));
        assert_eq!(ps.to_string(), "media=cdrom,ro");
    }

    #[test]
    fn stage9_trailing_backslash_and_control_chars_roundtrip_safely() {
        let mut ps = PropString::parse("");
        ps.set("path", r"C:\win\");
        ps.set("next", "ok");
        let serialized = ps.to_string();
        assert!(
            serialized.contains(r#"path="C:\\win\\""#),
            "expected trailing backslash to be quoted, got: {serialized}"
        );
        let reparsed = PropString::parse(&serialized);
        assert_eq!(reparsed.get("path"), Some(r"C:\win\"));
        assert_eq!(reparsed.get("next"), Some("ok"));

        let mut ps_ctrl = PropString::parse("");
        ps_ctrl.set("note", "line1\nline2");
        assert!(ps_ctrl.to_string().contains('"'));
    }
}
