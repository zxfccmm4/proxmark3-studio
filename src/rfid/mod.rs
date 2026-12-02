//! RFID signal processing, card parsing, key dictionaries, and dump codecs.

pub mod em410x;
pub mod mifare;
pub mod t55xx;

/// Parse a hex string (ignoring spaces, colons, dashes, `0x` prefix) into raw bytes.
pub fn parse_hex_bytes(input: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = input
        .trim()
        .strip_prefix("0x")
        .or_else(|| input.trim().strip_prefix("0X"))
        .unwrap_or(input.trim())
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':' && *c != '-' && *c != '_')
        .collect();

    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    if cleaned.len() % 2 != 0 {
        return Err(format!("十六进制字符串长度必须为偶数 (当前 {} 位)", cleaned.len()));
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for pair in cleaned.as_bytes().chunks_exact(2) {
        let s = std::str::from_utf8(pair).map_err(|_| "无效字符".to_string())?;
        let b = u8::from_str_radix(s, 16)
            .map_err(|_| format!("无效十六进制字节: '{}'", s))?;
        out.push(b);
    }
    Ok(out)
}

pub fn format_hex_spaced(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn format_hex_compact(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02X}", b)).collect()
}
