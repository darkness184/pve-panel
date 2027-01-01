pub mod blueprints;
pub mod client;
pub mod collector;
pub mod compat;
pub mod firewall_sim;
pub mod fleet;
pub mod journal;
pub mod mock;
pub mod probe;
pub mod propstring;
pub mod sensors;
pub mod serde_flex;
pub mod ws_proxy;

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes arbitrary bytes into standard RFC 4648 Base64 (used by Proxmox VE PBS file-restore `filepath`).
pub fn encode_base64(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(B64_ALPHABET[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_ALPHABET[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_ALPHABET[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_ALPHABET[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Decodes standard (or URL-safe) RFC 4648 Base64 into bytes.
pub fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    let mut vals = Vec::with_capacity(cleaned.len());
    let mut pad = 0usize;
    for (idx, &b) in cleaned.iter().enumerate() {
        if b == b'=' {
            pad += 1;
            if idx < cleaned.len().saturating_sub(2) {
                return Err("unexpected '=' padding in base64".to_string());
            }
            vals.push(0u8);
        } else if pad > 0 {
            return Err("non-padding character after '=' in base64".to_string());
        } else {
            let v = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' | b'-' => 62,
                b'/' | b'_' => 63,
                _ => return Err("invalid base64 character".to_string()),
            };
            vals.push(v);
        }
    }
    if vals.len() % 4 == 1 {
        return Err("invalid base64 length".to_string());
    }
    while vals.len() % 4 != 0 {
        vals.push(0);
        pad += 1;
    }

    let mut out = Vec::with_capacity((vals.len() / 4) * 3);
    for (i, chunk) in vals.as_chunks::<4>().0.iter().enumerate() {
        let triple = ((chunk[0] as u32) << 18)
            | ((chunk[1] as u32) << 12)
            | ((chunk[2] as u32) << 6)
            | (chunk[3] as u32);
        let is_last = (i + 1) * 4 == vals.len();
        out.push(((triple >> 16) & 0xff) as u8);
        if !is_last || pad < 2 {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if !is_last || pad < 1 {
            out.push((triple & 0xff) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrips_paths_and_utf8() {
        for raw in ["/", "/etc", "/etc/nginx/nginx.conf", "/var/log/syslog", ""] {
            let enc = encode_base64(raw.as_bytes());
            let dec = decode_base64(&enc).unwrap();
            assert_eq!(String::from_utf8(dec).unwrap(), raw);
        }
        assert_eq!(encode_base64(b"/"), "Lw==");
        assert_eq!(encode_base64(b"/etc"), "L2V0Yw==");
        assert!(decode_base64("!!!invalid!!!").is_err());
    }
}
