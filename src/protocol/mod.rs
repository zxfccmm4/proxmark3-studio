#![allow(dead_code)]
//! Proxmark3 Iceman (RRG) USB CDC wire protocol definitions.
//!
//! Verified against Iceman v4.18341 (`PM3_CMD_DATA_SIZE = 512`, `CAPABILITIES_VERSION = 6`).
//! Supports NG (`PM3a`/`PM3b`), MIX (`PM3a`/`PM3b` with `ng = 0` and 3x `u64` args),
//! and legacy 544-byte `PacketResponseOLD` frames (used by `CMD_DOWNLOADED_BIGBUF`).

pub mod commands;
pub mod transport;

pub const PM3_CMD_DATA_SIZE: usize = 512;
pub const PM3_CMD_DATA_SIZE_MIX: usize = PM3_CMD_DATA_SIZE - 24;
pub const PACKET_RESPONSE_OLD_SIZE: usize = 8 + 24 + PM3_CMD_DATA_SIZE; // 544 bytes

pub const COMMANDNG_PREAMBLE_MAGIC: u32 = 0x6133_4d50; // "PM3a"
pub const COMMANDNG_POSTAMBLE_MAGIC: u16 = 0x3361; // "a3"
pub const RESPONSENG_PREAMBLE_MAGIC: u32 = 0x6233_4d50; // "PM3b"
pub const RESPONSENG_POSTAMBLE_MAGIC: u16 = 0x3362; // "b3"

// Bootloader & core control commands
pub const CMD_DEVICE_INFO: u16 = 0x0000;
pub const CMD_HARDWARE_RESET: u16 = 0x0004;
pub const CMD_NACK: u16 = 0x00FE;
pub const CMD_ACK: u16 = 0x00FF;

// General commands
pub const CMD_DEBUG_PRINT_STRING: u16 = 0x0100;
pub const CMD_DEBUG_PRINT_INTEGERS: u16 = 0x0101;
pub const CMD_DEBUG_PRINT_BYTES: u16 = 0x0102;
pub const CMD_BUFF_CLEAR: u16 = 0x0105;
pub const CMD_VERSION: u16 = 0x0107;
pub const CMD_STATUS: u16 = 0x0108;
pub const CMD_PING: u16 = 0x0109;
pub const CMD_CAPABILITIES: u16 = 0x0112;
pub const CMD_QUIT_SESSION: u16 = 0x0113;
pub const CMD_WTX: u16 = 0x0116;
pub const CMD_BREAK_LOOP: u16 = 0x0118;
pub const CMD_SET_FPGAMODE: u16 = 0x013F;

// LF commands
pub const CMD_LF_ACQ_RAW_ADC: u16 = 0x0205;
pub const CMD_DOWNLOAD_BIGBUF: u16 = 0x0207;
pub const CMD_DOWNLOADED_BIGBUF: u16 = 0x0208;
pub const CMD_LF_UPLOAD_SIM_SAMPLES: u16 = 0x0209;
pub const CMD_LF_SIMULATE: u16 = 0x020A;
pub const CMD_LF_HID_CLONE: u16 = 0x0210;
pub const CMD_LF_EM410X_CLONE: u16 = 0x0211;
pub const CMD_LF_T55XX_READBL: u16 = 0x0214;
pub const CMD_LF_T55XX_WRITEBL: u16 = 0x0215;
pub const CMD_LF_T55XX_WAKEUP: u16 = 0x0224;
pub const CMD_LF_SAMPLING_SET_CONFIG: u16 = 0x021D;
pub const CMD_LF_SAMPLING_GET_CONFIG: u16 = 0x0228;

// HF commands
pub const CMD_HF_ISO14443B_COMMAND: u16 = 0x0305;
pub const CMD_HF_ISO15693_READER: u16 = 0x0310;
pub const CMD_HF_ISO14443A_SIMULATE: u16 = 0x0384;
pub const CMD_HF_ISO14443A_READER: u16 = 0x0385;

// Antenna tuning & field control
pub const CMD_MEASURE_ANTENNA_TUNING: u16 = 0x0400;
pub const CMD_MEASURE_ANTENNA_TUNING_HF: u16 = 0x0401;
pub const CMD_MEASURE_ANTENNA_TUNING_LF: u16 = 0x0402;
pub const CMD_LISTEN_READER_FIELD: u16 = 0x0420;
pub const CMD_HF_DROPFIELD: u16 = 0x0430;
pub const CMD_FPGA_MAJOR_MODE_OFF: u16 = 0x0500;

// MIFARE commands
pub const CMD_HF_MIFARE_CSETBL: u16 = 0x0605;
pub const CMD_HF_MIFARE_CGETBL: u16 = 0x0606;
pub const CMD_HF_MIFARE_CIDENT: u16 = 0x0607;
pub const CMD_HF_MIFARE_SIMULATE: u16 = 0x0610;
pub const CMD_HF_MIFARE_READBL: u16 = 0x0620;
pub const CMD_HF_MIFARE_WRITEBL: u16 = 0x0622;
pub const CMD_HF_MIFARE_CHKKEYS: u16 = 0x0623;
pub const CMD_HF_MIFAREU_READBL: u16 = 0x0720;
pub const CMD_HF_MIFARE_GEN3UID: u16 = 0x0850;

// ISO14443A reader command flags
pub const ISO14A_CONNECT: u64 = 1 << 0;
pub const ISO14A_NO_DISCONNECT: u64 = 1 << 1;
pub const ISO14A_APDU: u64 = 1 << 2;
pub const ISO14A_RAW: u64 = 1 << 3;
pub const ISO14A_APPEND_CRC: u64 = 1 << 5;
pub const ISO14A_SET_TIMEOUT: u64 = 1 << 6;
pub const ISO14A_NO_SELECT: u64 = 1 << 7;
pub const ISO14A_TOPAZMODE: u64 = 1 << 8;
pub const ISO14A_NO_RATS: u64 = 1 << 9;

// Magic card flags & params
pub const MAGIC_WUPC: u8 = 0x02;
pub const MAGIC_HALT: u8 = 0x04;
pub const MAGIC_INIT: u8 = 0x08;
pub const MAGIC_OFF: u8 = 0x10;
pub const MAGIC_WIPE: u8 = 0x40;
pub const MAGIC_SINGLE: u8 = MAGIC_WUPC | MAGIC_HALT | MAGIC_INIT | MAGIC_OFF; // 0x1E

pub const MAGIC_FLAG_GEN_1A: u16 = 0x0001;
pub const MAGIC_FLAG_GEN_1B: u16 = 0x0002;
pub const MAGIC_FLAG_GEN_2: u16 = 0x0004;
pub const MAGIC_FLAG_GEN_UNFUSED: u16 = 0x0008;
pub const MAGIC_FLAG_SUPER_GEN1: u16 = 0x0010;
pub const MAGIC_FLAG_SUPER_GEN2: u16 = 0x0020;
pub const MAGIC_FLAG_NTAG21X: u16 = 0x0040;
pub const MAGIC_FLAG_GEN_3: u16 = 0x0080;
pub const MAGIC_FLAG_GEN_4GTU: u16 = 0x0100;
pub const MAGIC_FLAG_GDM_AUTH: u16 = 0x0200;
pub const MAGIC_FLAG_QL88: u16 = 0x0400;
pub const MAGIC_FLAG_GDM_WUP_20: u16 = 0x0800;
pub const MAGIC_FLAG_GDM_WUP_40: u16 = 0x1000;

// MIFARE key types
pub const MF_KEY_A: u8 = 0;
pub const MF_KEY_B: u8 = 1;

// Status codes
pub const PM3_SUCCESS: i16 = 0;
pub const PM3_ETIMEOUT: i16 = -4;
pub const PM3_EOPABORTED: i16 = -5;
pub const PM3_ERFTRANS: i16 = -7;
pub const PM3_ESOFT: i16 = -10;
pub const PM3_ECARDEXCHANGE: i16 = -18;
pub const PM3_EFAILED: i16 = -21;

pub fn status_description(status: i16) -> &'static str {
    match status {
        0 => "PM3_SUCCESS (成功)",
        1 => "PM3_SNONCES",
        2 => "PM3_SQUIT",
        -1 => "PM3_EUNDEF (未定义错误)",
        -2 => "PM3_EINVARG (参数无效)",
        -3 => "PM3_EDEVNOTSUPP (设备固件不支持)",
        -4 => "PM3_ETIMEOUT (通信超时)",
        -5 => "PM3_EOPABORTED (操作已中止)",
        -6 => "PM3_ENOTIMPL (未实现)",
        -7 => "PM3_ERFTRANS (射频通信错误)",
        -8 => "PM3_EIO (I/O 错误)",
        -9 => "PM3_EOVFLOW (缓冲区溢出)",
        -10 => "PM3_ESOFT (软件解析错误)",
        -11 => "PM3_EFLASH (Flash 读写错误)",
        -15 => "PM3_EINIT (硬件/FPGA 初始化失败)",
        -16 => "PM3_EWRONGANSWER (卡片应答异常)",
        -18 => "PM3_ECARDEXCHANGE (与卡片交互失败/无卡片)",
        -21 => "PM3_EFAILED (命令执行失败)",
        -22 => "PM3_EPARTIAL (部分成功)",
        -24 => "PM3_ECRC (CRC 校验失败)",
        -27 => "PM3_ELENGTH (长度错误)",
        _ => "PM3_ERR (未知错误码)",
    }
}

/// Unified parsed response frame (covers NG, MIX, and legacy 544-byte OLD packets).
#[derive(Debug, Clone)]
pub struct PacketResponse {
    pub cmd: u16,
    pub status: i16,
    pub ng: bool,
    pub oldarg: [u64; 3],
    pub data: Vec<u8>,
}

/// Encode a `PM3a` NG command frame (with `ng = 1`).
pub fn encode_ng_frame(cmd: u16, data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() > PM3_CMD_DATA_SIZE {
        return Err(format!(
            "NG 数据包负载过长: {} > {}",
            data.len(),
            PM3_CMD_DATA_SIZE
        ));
    }
    let len_ng: u16 = (data.len() as u16 & 0x7FFF) | 0x8000;
    let mut frame = Vec::with_capacity(8 + data.len() + 2);
    frame.extend_from_slice(&COMMANDNG_PREAMBLE_MAGIC.to_le_bytes());
    frame.extend_from_slice(&len_ng.to_le_bytes());
    frame.extend_from_slice(&cmd.to_le_bytes());
    frame.extend_from_slice(data);
    frame.extend_from_slice(&COMMANDNG_POSTAMBLE_MAGIC.to_le_bytes());
    Ok(frame)
}

/// Encode a `PM3a` MIX command frame (`ng = 0`, 3x `u64` oldargs prepended to payload).
pub fn encode_mix_frame(cmd: u16, args: [u64; 3], data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() > PM3_CMD_DATA_SIZE_MIX {
        return Err(format!(
            "MIX 数据包负载过长: {} > {}",
            data.len(),
            PM3_CMD_DATA_SIZE_MIX
        ));
    }
    let total_len = 24 + data.len();
    let len_ng: u16 = (total_len as u16) & 0x7FFF; // ng = 0
    let mut frame = Vec::with_capacity(8 + total_len + 2);
    frame.extend_from_slice(&COMMANDNG_PREAMBLE_MAGIC.to_le_bytes());
    frame.extend_from_slice(&len_ng.to_le_bytes());
    frame.extend_from_slice(&cmd.to_le_bytes());
    for a in args {
        frame.extend_from_slice(&a.to_le_bytes());
    }
    frame.extend_from_slice(data);
    frame.extend_from_slice(&COMMANDNG_POSTAMBLE_MAGIC.to_le_bytes());
    Ok(frame)
}

/// Extract clean text from a `CMD_DEBUG_PRINT_STRING` response frame.
pub fn decode_debug_print(resp: &PacketResponse) -> Option<String> {
    if resp.cmd != CMD_DEBUG_PRINT_STRING {
        return None;
    }
    let raw_slice = if resp.ng {
        if resp.data.len() < 2 {
            return None;
        }
        &resp.data[2..]
    } else {
        let len = (resp.oldarg[0] as usize).min(resp.data.len());
        &resp.data[..len]
    };
    let text = String::from_utf8_lossy(raw_slice);
    let cleaned = strip_ansi_codes(text.trim_end_matches('\0'));
    Some(cleaned)
}

/// Strip ANSI CSI escape codes (e.g. `\x1b[32m`) from firmware debug output.
pub fn strip_ansi_codes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if let Some(&'[') = chars.peek() {
                chars.next();
                for ch in chars.by_ref() {
                    if ('@'..='~').contains(&ch) {
                        break;
                    }
                }
                continue;
            }
        }
        out.push(c);
    }
    out
}

pub fn lf_div_to_freq_khz(divisor: u32) -> f64 {
    12000.0 / (divisor as f64 + 1.0)
}

pub fn magic_flags_labels(flags: u16) -> Vec<&'static str> {
    let mut labels = Vec::new();
    if flags & MAGIC_FLAG_GEN_1A != 0 {
        labels.push("Gen 1a (UID后门)");
    }
    if flags & MAGIC_FLAG_GEN_1B != 0 {
        labels.push("Gen 1b");
    }
    if flags & MAGIC_FLAG_GEN_2 != 0 {
        labels.push("Gen 2 / CUID");
    }
    if flags & MAGIC_FLAG_GEN_UNFUSED != 0 {
        labels.push("Gen Unfused");
    }
    if flags & MAGIC_FLAG_SUPER_GEN1 != 0 {
        labels.push("Super Gen1");
    }
    if flags & MAGIC_FLAG_SUPER_GEN2 != 0 {
        labels.push("Super Gen2");
    }
    if flags & MAGIC_FLAG_NTAG21X != 0 {
        labels.push("Magic NTAG21x");
    }
    if flags & MAGIC_FLAG_GEN_3 != 0 {
        labels.push("Gen 3 (APDU UID)");
    }
    if flags & MAGIC_FLAG_GEN_4GTU != 0 {
        labels.push("Gen 4 GTU/USC");
    }
    if flags & MAGIC_FLAG_GDM_AUTH != 0
        || flags & MAGIC_FLAG_GDM_WUP_20 != 0
        || flags & MAGIC_FLAG_GDM_WUP_40 != 0
    {
        labels.push("Gen 4 GDM");
    }
    if flags & MAGIC_FLAG_QL88 != 0 {
        labels.push("QL88 Magic");
    }
    labels
}
