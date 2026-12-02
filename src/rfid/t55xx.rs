#![allow(dead_code)]
//! T5577 configuration block (Block 0) decoder and presets.

#[derive(Debug, Clone)]
pub struct T5577ConfigSummary {
    pub raw_hex: String,
    pub bitrate: &'static str,
    pub modulation: &'static str,
    pub max_block: u8,
    pub password_enabled: bool,
    pub sequence_terminator: bool,
    pub inverted: bool,
}

/// Decode T5577 Block 0 configuration word (standard non-extended mode).
pub fn decode_t5577_block0(block0: u32) -> T5577ConfigSummary {
    let dbr = (block0 >> 18) & 0x07;
    let bitrate = match dbr {
        0 => "RF/8",
        1 => "RF/16",
        2 => "RF/32",
        3 => "RF/40",
        4 => "RF/50",
        5 => "RF/64",
        6 => "RF/100",
        7 => "RF/128",
        _ => "Unknown",
    };

    let datamod = (block0 >> 12) & 0x1F;
    let modulation = match datamod {
        0x00 => "Direct / NRZ",
        0x01 => "PSK1",
        0x02 => "PSK2",
        0x03 => "PSK3",
        0x04 => "FSK1",
        0x05 => "FSK2",
        0x06 => "FSK1a",
        0x07 => "FSK2a",
        0x08 => "Manchester (EM410x)",
        0x10 => "Bi-phase",
        0x18 => "Di-phase",
        _ => "Other",
    };

    let max_block = ((block0 >> 5) & 0x07) as u8;
    let password_enabled = ((block0 >> 4) & 0x01) != 0;
    let sequence_terminator = ((block0 >> 3) & 0x01) != 0;
    let inverted = ((block0 >> 1) & 0x01) != 0;

    T5577ConfigSummary {
        raw_hex: format!("{:08X}", block0),
        bitrate,
        modulation,
        max_block,
        password_enabled,
        sequence_terminator,
        inverted,
    }
}

pub const T5577_PRESETS: &[(&str, u32, &str)] = &[
    ("EM410x 标准 (RF/64 Manchester)", 0x0014_8040, "最常见 125kHz 门禁 ID 卡配置"),
    ("EM410x 高速 (RF/32 Manchester)", 0x0010_8040, "RF/32 曼彻斯特编码"),
    ("出厂空白重置 (T5577 Wipe)", 0x0008_80E0, "官方 lf t55xx wipe 默认配置块"),
    ("HID Prox II (FSK2a RF/50)", 0x0010_7060, "常见 HID 26-bit 门禁卡配置"),
];
