//! MIFARE Classic / ISO14443A card identification, default keys, access bits, and dump codecs.

use serde::{Deserialize, Serialize};

use crate::rfid::{format_hex_compact, parse_hex_bytes};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MifareCardSize {
    Mini, // 5 sectors, 20 blocks (320 B)
    S50,  // 1K: 16 sectors, 64 blocks (1024 B)
    S70,  // 4K: 40 sectors, 256 blocks (4096 B)
}

impl MifareCardSize {
    pub fn sector_count(&self) -> u8 {
        match self {
            MifareCardSize::Mini => 5,
            MifareCardSize::S50 => 16,
            MifareCardSize::S70 => 40,
        }
    }

    pub fn total_blocks(&self) -> usize {
        match self {
            MifareCardSize::Mini => 20,
            MifareCardSize::S50 => 64,
            MifareCardSize::S70 => 256,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            MifareCardSize::Mini => "MIFARE Mini (0.3K / 5 扇区)",
            MifareCardSize::S50 => "MIFARE Classic 1K (S50 / 16 扇区)",
            MifareCardSize::S70 => "MIFARE Classic 4K (S70 / 40 扇区)",
        }
    }
}

pub fn sector_first_block(sector: u8) -> u8 {
    if sector < 32 {
        sector * 4
    } else {
        128 + (sector - 32) * 16
    }
}

pub fn sector_block_count(sector: u8) -> u8 {
    if sector < 32 {
        4
    } else {
        16
    }
}

pub fn sector_trailer_block(sector: u8) -> u8 {
    sector_first_block(sector) + sector_block_count(sector) - 1
}

/// Identify ISO14443A card family from ATQA (as `[byte0, byte1]` from Proxmark3), SAK, and ATS.
pub fn identify_14a_card_type(atqa: [u8; 2], sak: u8, ats: &[u8]) -> (String, Option<MifareCardSize>) {
    match sak {
        0x09 => ("MIFARE Mini 0.3K".to_string(), Some(MifareCardSize::Mini)),
        0x08 | 0x88 => (
            "MIFARE Classic 1K (S50 / 门禁IC卡)".to_string(),
            Some(MifareCardSize::S50),
        ),
        0x18 => (
            "MIFARE Classic 4K (S70)".to_string(),
            Some(MifareCardSize::S70),
        ),
        0x28 => (
            "JCOP / 模拟 MIFARE Classic 1K (带 CPU)".to_string(),
            Some(MifareCardSize::S50),
        ),
        0x38 => (
            "JCOP / 模拟 MIFARE Classic 4K".to_string(),
            Some(MifareCardSize::S70),
        ),
        0x00 => {
            if atqa[0] == 0x44 && atqa[1] == 0x00 {
                ("MIFARE Ultralight / NTAG21x".to_string(), None)
            } else {
                ("MIFARE Ultralight / ISO14443A-3".to_string(), None)
            }
        }
        0x20 => {
            if !ats.is_empty() {
                ("ISO14443-4 智能卡 / MIFARE DESFire / Plus / 手机 NFC".to_string(), None)
            } else {
                ("MIFARE Plus / DESFire (ISO14443-4)".to_string(), None)
            }
        }
        0x10 | 0x11 => ("MIFARE Plus 2K/4K (SL2)".to_string(), Some(MifareCardSize::S50)),
        _ => (
            format!(
                "ISO14443A 卡片 (ATQA={:02X}{:02X}, SAK={:02X})",
                atqa[1], atqa[0], sak
            ),
            None,
        ),
    }
}

/// Built-in default MIFARE Classic key dictionary (combining `XMTongXie/proxmark3/default_keys.dic`
/// and high-frequency Iceman / Chinese access-control keys).
pub const DEFAULT_MIFARE_KEYS: &[[u8; 6]] = &[
    [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], // Factory default
    [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5], // MAD key
    [0xD3, 0xF7, 0xD3, 0xF7, 0xD3, 0xF7], // NFC Forum NDEF key
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
    [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5],
    [0x4D, 0x3A, 0x99, 0xC3, 0x51, 0xDD],
    [0x1A, 0x98, 0x2C, 0x7E, 0x45, 0x9A],
    [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
    [0x71, 0x4C, 0x5C, 0x88, 0x6E, 0x97],
    [0x58, 0x7E, 0xE5, 0xF9, 0x35, 0x0F],
    [0xA0, 0x47, 0x8C, 0xC3, 0x90, 0x91],
    [0x53, 0x3C, 0xB6, 0xC7, 0x23, 0xF6],
    [0x8F, 0xD0, 0xA4, 0xF2, 0x56, 0xE9],
    [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC],
    [0x12, 0x34, 0x56, 0x78, 0x90, 0xAB],
    [0xAB, 0xCD, 0xEF, 0x12, 0x34, 0x56],
    [0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0],
    [0xA1, 0xB1, 0xC1, 0xD1, 0xE1, 0xF1],
    [0x11, 0x11, 0x11, 0x11, 0x11, 0x11],
    [0x22, 0x22, 0x22, 0x22, 0x22, 0x22],
    [0x33, 0x33, 0x33, 0x33, 0x33, 0x33],
    [0x44, 0x44, 0x44, 0x44, 0x44, 0x44],
    [0x55, 0x55, 0x55, 0x55, 0x55, 0x55],
    [0x66, 0x66, 0x66, 0x66, 0x66, 0x66],
    [0x77, 0x77, 0x77, 0x77, 0x77, 0x77],
    [0x88, 0x88, 0x88, 0x88, 0x88, 0x88],
    [0x99, 0x99, 0x99, 0x99, 0x99, 0x99],
    [0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA],
    [0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB],
    [0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC],
    [0xDD, 0xDD, 0xDD, 0xDD, 0xDD, 0xDD],
    [0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE],
    [0x12, 0x34, 0x56, 0x12, 0x34, 0x56],
    [0x01, 0x02, 0x03, 0x04, 0x05, 0x06],
    [0x10, 0x20, 0x30, 0x40, 0x50, 0x60],
    [0x20, 0x20, 0x08, 0x08, 0x08, 0x08],
    [0x88, 0x88, 0x88, 0x88, 0x88, 0x88],
    [0x5C, 0x8F, 0xF9, 0x99, 0x0D, 0xA2],
    [0xD0, 0x1A, 0xFB, 0xEE, 0x25, 0x4B],
    [0xB5, 0xFF, 0x67, 0xCB, 0xA9, 0x51],
    [0xFC, 0x00, 0x01, 0x87, 0x78, 0xF7],
    [0x02, 0x97, 0x92, 0x7C, 0x0F, 0x77],
    [0xEE, 0x9B, 0xD3, 0x61, 0xB0, 0x1B],
    [0x48, 0x45, 0x58, 0x41, 0x43, 0x54], // "HEXACT"
    [0xA6, 0x45, 0x98, 0xA7, 0x74, 0x78],
    [0x26, 0x97, 0x3E, 0xA7, 0x43, 0x21],
];

/// Parse custom keys text (one 12-hex-char key per line, `#` comments ignored) and merge with defaults.
pub fn build_key_list(custom_text: &str) -> Vec<[u8; 6]> {
    let mut keys: Vec<[u8; 6]> = Vec::new();
    for line in custom_text.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(bytes) = parse_hex_bytes(trimmed) {
            if bytes.len() == 6 {
                let k: [u8; 6] = bytes.try_into().unwrap();
                if !keys.contains(&k) {
                    keys.push(k);
                }
            }
        }
    }
    for &k in DEFAULT_MIFARE_KEYS {
        if !keys.contains(&k) {
            keys.push(k);
        }
    }
    keys
}

/// Build a valid MIFARE Classic Block 0 (manufacturer block) with automatically calculated BCC.
pub fn build_magic_block0(uid4: [u8; 4], sak: u8, atqa: [u8; 2]) -> [u8; 16] {
    let bcc = uid4[0] ^ uid4[1] ^ uid4[2] ^ uid4[3];
    [
        uid4[0], uid4[1], uid4[2], uid4[3], bcc, sak, atqa[0], atqa[1], 0x44, 0x00, 0xC8, 0x08,
        0x00, 0x00, 0x00, 0x00,
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MifareSectorData {
    pub sector: u8,
    pub key_a: Option<[u8; 6]>,
    pub key_b: Option<[u8; 6]>,
    pub blocks: Vec<Option<[u8; 16]>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MifareDump {
    pub uid_hex: String,
    pub size: MifareCardSize,
    pub sectors: Vec<MifareSectorData>,
}

impl MifareDump {
    pub fn empty(size: MifareCardSize, uid_hex: String) -> Self {
        let sectors = (0..size.sector_count())
            .map(|s| MifareSectorData {
                sector: s,
                key_a: None,
                key_b: None,
                blocks: vec![None; sector_block_count(s) as usize],
            })
            .collect();
        Self {
            uid_hex,
            size,
            sectors,
        }
    }

    pub fn populated_block_count(&self) -> usize {
        self.sectors
            .iter()
            .flat_map(|s| s.blocks.iter())
            .filter(|b| b.is_some())
            .count()
    }

    pub fn found_key_count(&self) -> usize {
        self.sectors
            .iter()
            .map(|s| usize::from(s.key_a.is_some()) + usize::from(s.key_b.is_some()))
            .sum()
    }

    /// Flatten all blocks into raw `.bin`/`.mfd` bytes (injecting recovered keys into sector trailers).
    pub fn to_bin_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.size.total_blocks() * 16);
        for sec in &self.sectors {
            let last_idx = sec.blocks.len().saturating_sub(1);
            for (idx, blk_opt) in sec.blocks.iter().enumerate() {
                let mut blk = blk_opt.unwrap_or([0u8; 16]);
                if idx == last_idx {
                    if let Some(ka) = sec.key_a {
                        blk[0..6].copy_from_slice(&ka);
                    }
                    if let Some(kb) = sec.key_b {
                        blk[10..16].copy_from_slice(&kb);
                    }
                }
                out.extend_from_slice(&blk);
            }
        }
        out
    }

    /// Convert to `.eml` text format (16-byte uppercase hex per line, compatible with `hf mf eload`).
    pub fn to_eml_string(&self) -> String {
        let raw = self.to_bin_bytes();
        raw.chunks_exact(16)
            .map(format_hex_compact)
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Load from raw `.bin`/`.mfd` bytes (320B Mini, 1024B 1K, or 4096B 4K).
    pub fn from_bin_bytes(raw: &[u8]) -> Result<Self, String> {
        let size = match raw.len() {
            320 => MifareCardSize::Mini,
            1024 => MifareCardSize::S50,
            4096 => MifareCardSize::S70,
            n => {
                return Err(format!(
                    "不支持的 .bin/.mfd 文件大小: {} 字节 (期望 320 / 1024 / 4096)",
                    n
                ))
            }
        };
        let uid_hex = if raw.len() >= 4 {
            format_hex_compact(&raw[..4])
        } else {
            String::new()
        };
        let mut dump = Self::empty(size, uid_hex);
        let mut offset = 0usize;
        for sec in &mut dump.sectors {
            let last_idx = sec.blocks.len() - 1;
            for idx in 0..sec.blocks.len() {
                let blk: [u8; 16] = raw[offset..offset + 16].try_into().unwrap();
                if idx == last_idx {
                    sec.key_a = Some(blk[0..6].try_into().unwrap());
                    sec.key_b = Some(blk[10..16].try_into().unwrap());
                }
                sec.blocks[idx] = Some(blk);
                offset += 16;
            }
        }
        Ok(dump)
    }

    /// Load from `.eml` hex text lines.
    pub fn from_eml_string(text: &str) -> Result<Self, String> {
        let mut raw = Vec::new();
        for (line_no, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let bytes = parse_hex_bytes(trimmed)
                .map_err(|e| format!("第 {} 行解析失败: {}", line_no + 1, e))?;
            if bytes.len() != 16 {
                return Err(format!(
                    "第 {} 行长度错误: 期望 16 字节，实际 {} 字节",
                    line_no + 1,
                    bytes.len()
                ));
            }
            raw.extend_from_slice(&bytes);
        }
        Self::from_bin_bytes(&raw)
    }
}

/// Format printable ASCII preview for a 16-byte MIFARE block.
#[allow(dead_code)]
pub fn block_ascii_preview(block: &[u8; 16]) -> String {
    block
        .iter()
        .map(|&b| if (0x20..=0x7E).contains(&b) { b as char } else { '.' })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bin_and_eml_roundtrip() {
        let mut raw = vec![0u8; 1024];
        raw[..4].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        raw[4] = 0xDE ^ 0xAD ^ 0xBE ^ 0xEF;
        raw[48..54].copy_from_slice(&[0xFF; 6]);
        raw[58..64].copy_from_slice(&[0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5]);

        let dump = MifareDump::from_bin_bytes(&raw).unwrap();
        assert_eq!(dump.uid_hex, "DEADBEEF");
        assert_eq!(dump.sectors[0].key_a, Some([0xFF; 6]));
        assert_eq!(dump.sectors[0].key_b, Some([0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5]));

        let eml = dump.to_eml_string();
        let dump2 = MifareDump::from_eml_string(&eml).unwrap();
        assert_eq!(dump2.to_bin_bytes(), raw);
    }
}
