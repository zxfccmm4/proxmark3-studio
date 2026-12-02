//! High-level typed Proxmark3 hardware commands over `Pm3Transport`.

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::protocol::transport::Pm3Transport;
use crate::protocol::{
    lf_div_to_freq_khz, magic_flags_labels, status_description, CMD_ACK, CMD_BREAK_LOOP,
    CMD_CAPABILITIES, CMD_FPGA_MAJOR_MODE_OFF, CMD_HARDWARE_RESET, CMD_HF_DROPFIELD,
    CMD_HF_ISO14443A_READER, CMD_HF_ISO14443A_SIMULATE, CMD_HF_MIFARE_CGETBL,
    CMD_HF_MIFARE_CHKKEYS, CMD_HF_MIFARE_CIDENT, CMD_HF_MIFARE_CSETBL, CMD_HF_MIFARE_GEN3UID,
    CMD_HF_MIFARE_READBL, CMD_HF_MIFARE_WRITEBL, CMD_LF_ACQ_RAW_ADC, CMD_LF_EM410X_CLONE,
    CMD_LF_SAMPLING_GET_CONFIG, CMD_LF_SIMULATE, CMD_LF_T55XX_READBL, CMD_LF_T55XX_WAKEUP,
    CMD_LF_T55XX_WRITEBL, CMD_LF_UPLOAD_SIM_SAMPLES, CMD_MEASURE_ANTENNA_TUNING,
    CMD_MEASURE_ANTENNA_TUNING_HF, CMD_MEASURE_ANTENNA_TUNING_LF, CMD_PING, CMD_STATUS,
    CMD_VERSION, ISO14A_APPEND_CRC, ISO14A_CONNECT, ISO14A_NO_DISCONNECT, ISO14A_NO_SELECT,
    ISO14A_RAW, ISO14A_SET_TIMEOUT, ISO14A_TOPAZMODE, MAGIC_SINGLE, MAGIC_WIPE, PM3_CMD_DATA_SIZE,
    PM3_SUCCESS,
};
use crate::rfid::em410x::build_em410x_sim_samples;
use crate::rfid::mifare::{identify_14a_card_type, MifareCardSize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VersionInfo {
    pub chip_id: u32,
    pub section_size: u32,
    pub full_text: String,
    pub bootrom: String,
    pub os: String,
    pub fpga_images: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CapabilitiesInfo {
    pub version: u8,
    pub baudrate: u32,
    pub bigbuf_size: u32,
    pub via_usb: bool,
    pub compiled_lf: bool,
    pub compiled_hitag: bool,
    pub compiled_em4x50: bool,
    pub compiled_iso14443a: bool,
    pub compiled_iso14443b: bool,
    pub compiled_iso15693: bool,
    pub compiled_felica: bool,
    pub compiled_legic: bool,
    pub compiled_iclass: bool,
    pub compiled_nfcbarcode: bool,
    pub hw_available_flash: bool,
    pub hw_available_smartcard: bool,
    pub is_rdv4: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AntennaTuneResult {
    pub v_lf125_v: f64,
    pub v_lf134_v: f64,
    pub v_lfconf_v: f64,
    pub v_hf_v: f64,
    pub peak_v: f64,
    pub peak_freq_khz: f64,
    pub peak_divisor: u32,
    pub q_factor: Option<f64>,
    /// Pairs of `(freq_khz, voltage_v)` sorted by ascending frequency for plotting.
    pub lf_sweep: Vec<(f64, f64)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LfCloneChip {
    T55x7,
    Q5,
    Em4305,
}

impl LfCloneChip {
    pub fn label(&self) -> &'static str {
        match self {
            LfCloneChip::T55x7 => "T5577 / T55x7 (最常用)",
            LfCloneChip::Q5 => "Q5 / T5555",
            LfCloneChip::Em4305 => "EM4305 / EM4469",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LfSamplingConfig {
    pub decimation: i8,
    pub bits_per_sample: i8,
    pub averaging: i8,
    pub divisor: i16,
    pub trigger_threshold: i16,
    pub samples_to_skip: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Iso14aCardInfo {
    pub uid: Vec<u8>,
    pub atqa: [u8; 2],
    pub sak: u8,
    pub ats: Vec<u8>,
    pub select_status: u64,
    pub card_type: String,
    pub mifare_size: Option<MifareCardSize>,
    pub magic_flags: u16,
    pub magic_labels: Vec<String>,
}

impl Iso14aCardInfo {
    pub fn uid_hex(&self) -> String {
        self.uid
            .iter()
            .map(|b| format!("{:02X}", b))
            .collect::<Vec<_>>()
            .join(" ")
    }

    pub fn uid_compact(&self) -> String {
        self.uid.iter().map(|b| format!("{:02X}", b)).collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Raw14aOptions {
    pub append_crc: bool,
    pub keep_field: bool,
    pub active_select: bool,
    pub no_select: bool,
    pub topaz_mode: bool,
    pub send_7bit: bool,
    pub timeout_ms: u32,
}

impl Default for Raw14aOptions {
    fn default() -> Self {
        Self {
            append_crc: true,
            keep_field: true,
            active_select: true,
            no_select: false,
            topaz_mode: false,
            send_7bit: false,
            timeout_ms: 0,
        }
    }
}

impl Pm3Transport {
    pub fn ping(&mut self) -> Result<f64, String> {
        let payload = b"pm3studio_ping";
        self.drain_input();
        let t0 = Instant::now();
        self.send_ng(CMD_PING, payload)?;
        let resp = self.wait_for_response(CMD_PING, Duration::from_secs(2), |_| {})?;
        if resp.status != PM3_SUCCESS {
            return Err(format!("Ping 失败: {}", status_description(resp.status)));
        }
        Ok(t0.elapsed().as_secs_f64() * 1000.0)
    }

    pub fn version(&mut self) -> Result<VersionInfo, String> {
        self.drain_input();
        self.send_ng(CMD_VERSION, &[])?;
        let resp = self.wait_for_response(CMD_VERSION, Duration::from_secs(3), |_| {})?;
        if resp.status != PM3_SUCCESS || resp.data.len() < 12 {
            return Err(format!(
                "获取固件版本失败: {} (len={})",
                status_description(resp.status),
                resp.data.len()
            ));
        }

        let chip_id = u32::from_le_bytes(resp.data[0..4].try_into().unwrap());
        let section_size = u32::from_le_bytes(resp.data[4..8].try_into().unwrap());
        let ver_len = u32::from_le_bytes(resp.data[8..12].try_into().unwrap()) as usize;
        let end = (12 + ver_len).min(resp.data.len());
        let full_text = String::from_utf8_lossy(&resp.data[12..end])
            .trim_end_matches('\0')
            .to_string();

        let mut bootrom = String::new();
        let mut os = String::new();
        let mut fpga_images = Vec::new();
        for line in full_text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("bootrom:") {
                bootrom = rest.trim().to_string();
            } else if let Some(rest) = trimmed.strip_prefix("os:") {
                os = rest.trim().to_string();
            } else if trimmed.starts_with("fpga_") {
                fpga_images.push(trimmed.to_string());
            }
        }

        Ok(VersionInfo {
            chip_id,
            section_size,
            full_text,
            bootrom,
            os,
            fpga_images,
        })
    }

    pub fn capabilities(&mut self) -> Result<CapabilitiesInfo, String> {
        self.drain_input();
        self.send_ng(CMD_CAPABILITIES, &[])?;
        let resp = self.wait_for_response(CMD_CAPABILITIES, Duration::from_secs(3), |_| {})?;
        if resp.status != PM3_SUCCESS || resp.data.len() < 12 {
            return Err(format!(
                "获取设备能力失败: {}",
                status_description(resp.status)
            ));
        }

        let version = resp.data[0];
        let baudrate = u32::from_le_bytes(resp.data[1..5].try_into().unwrap());
        let bigbuf_size = u32::from_le_bytes(resp.data[5..9].try_into().unwrap());

        let b9 = resp.data[9];
        let b10 = resp.data[10];
        let b11 = resp.data[11];

        Ok(CapabilitiesInfo {
            version,
            baudrate,
            bigbuf_size,
            via_usb: (b9 & (1 << 1)) != 0,
            compiled_lf: (b9 & (1 << 7)) != 0,
            compiled_hitag: (b10 & (1 << 0)) != 0,
            compiled_em4x50: (b10 & (1 << 1)) != 0,
            compiled_iso14443a: (b10 & (1 << 6)) != 0,
            compiled_iso14443b: (b10 & (1 << 7)) != 0,
            compiled_iso15693: (b11 & (1 << 0)) != 0,
            compiled_felica: (b11 & (1 << 1)) != 0,
            compiled_legic: (b11 & (1 << 2)) != 0,
            compiled_iclass: (b11 & (1 << 3)) != 0,
            compiled_nfcbarcode: (b11 & (1 << 4)) != 0,
            hw_available_flash: (b11 & (1 << 6)) != 0,
            hw_available_smartcard: (b11 & (1 << 7)) != 0,
            is_rdv4: resp.data.get(12).map(|b| (b & 1) != 0).unwrap_or(false),
        })
    }

    pub fn hw_status<F>(&mut self, mut on_log: F) -> Result<Vec<String>, String>
    where
        F: FnMut(String),
    {
        self.drain_input();
        self.send_ng(CMD_STATUS, &[])?;
        let mut lines = Vec::new();
        let _resp = self.wait_for_response(CMD_STATUS, Duration::from_secs(4), |line| {
            on_log(line.clone());
            lines.push(line);
        })?;
        self.collect_debug_logs(Duration::from_millis(120), |line| {
            on_log(line.clone());
            lines.push(line);
        });
        Ok(lines)
    }

    pub fn hw_tune<F>(&mut self, mut on_log: F) -> Result<AntennaTuneResult, String>
    where
        F: FnMut(String),
    {
        self.drain_input();
        self.send_ng(CMD_MEASURE_ANTENNA_TUNING, &[])?;
        let resp =
            self.wait_for_response(CMD_MEASURE_ANTENNA_TUNING, Duration::from_secs(12), |l| {
                on_log(l)
            })?;
        if resp.status != PM3_SUCCESS || resp.data.len() < 28 + 256 {
            return Err(format!(
                "天线调谐失败: {} (len={})",
                status_description(resp.status),
                resp.data.len()
            ));
        }

        let v_lf134 = u32::from_le_bytes(resp.data[0..4].try_into().unwrap());
        let v_lf125 = u32::from_le_bytes(resp.data[4..8].try_into().unwrap());
        let v_lfconf = u32::from_le_bytes(resp.data[8..12].try_into().unwrap());
        let v_hf = u32::from_le_bytes(resp.data[12..16].try_into().unwrap());
        let peak_v = u32::from_le_bytes(resp.data[16..20].try_into().unwrap());
        let peak_f = u32::from_le_bytes(resp.data[20..24].try_into().unwrap());
        let results = &resp.data[28..28 + 256];

        // Estimate Q factor (same formula as official `cmdhw.c`)
        let mut q_factor = None;
        if peak_v > 100 && peak_f > 0 {
            let v_3db_scaled = (peak_v as f64 * 0.707) / 512.0;
            let mut s2 = 0usize;
            let mut s4 = 0usize;
            for (i, &val) in results.iter().enumerate().skip(1) {
                if s2 == 0 && (val as f64) > v_3db_scaled {
                    s2 = i;
                }
                if s2 != 0 && (val as f64) < v_3db_scaled {
                    s4 = i;
                    break;
                }
            }
            if s2 > 0 && s4 > s2 {
                let f2 = lf_div_to_freq_khz(s2 as u32);
                let f4 = lf_div_to_freq_khz(s4 as u32);
                let bw = (f2 - f4).abs();
                if bw > 0.1 {
                    q_factor = Some(lf_div_to_freq_khz(peak_f) / bw);
                }
            }
        }

        // Convert divisor sweep array (typically divisor 19..255 -> ~47kHz..600kHz,
        // focus on practical 60..200kHz range with non-zero measurements).
        let mut lf_sweep = Vec::new();
        for div in (19..=255usize).rev() {
            let raw = results[div];
            if raw > 0 {
                let freq = lf_div_to_freq_khz(div as u32);
                if (50.0..=220.0).contains(&freq) {
                    // `results[i]` is stored as `mv >> 9` (~0.512V/LSB)
                    let volt = (raw as f64 * 512.0) / 1000.0;
                    lf_sweep.push((freq, volt));
                }
            }
        }

        Ok(AntennaTuneResult {
            v_lf125_v: v_lf125 as f64 / 1000.0,
            v_lf134_v: v_lf134 as f64 / 1000.0,
            v_lfconf_v: v_lfconf as f64 / 1000.0,
            v_hf_v: v_hf as f64 / 1000.0,
            peak_v: peak_v as f64 / 1000.0,
            peak_freq_khz: if peak_f > 0 {
                lf_div_to_freq_khz(peak_f)
            } else {
                0.0
            },
            peak_divisor: peak_f,
            q_factor,
            lf_sweep,
        })
    }

    pub fn measure_hf_voltage(&mut self) -> Result<f64, String> {
        // Iceman v4.18341 `CMD_MEASURE_ANTENNA_TUNING_HF` takes 1 byte:
        //   [1] -> start HF 13.56 MHz field
        //   [2] -> measure ADC voltage in mV (uint16_t LE)
        //   [3] -> turn off FPGA HF field
        self.drain_input();
        self.send_ng(CMD_MEASURE_ANTENNA_TUNING_HF, &[1u8])?;
        let start_resp = self.wait_for_response(
            CMD_MEASURE_ANTENNA_TUNING_HF,
            Duration::from_secs(3),
            |_| {},
        )?;
        if start_resp.status != PM3_SUCCESS {
            return Err(format!(
                "HF 测压启动失败: {}",
                status_description(start_resp.status)
            ));
        }

        std::thread::sleep(Duration::from_millis(50));

        self.send_ng(CMD_MEASURE_ANTENNA_TUNING_HF, &[2u8])?;
        let meas_res = self.wait_for_response(
            CMD_MEASURE_ANTENNA_TUNING_HF,
            Duration::from_secs(3),
            |_| {},
        );

        let _ = self.send_ng(CMD_MEASURE_ANTENNA_TUNING_HF, &[3u8]);
        let _ = self.wait_for_response(
            CMD_MEASURE_ANTENNA_TUNING_HF,
            Duration::from_secs(2),
            |_| {},
        );

        let resp = meas_res?;
        if resp.status != PM3_SUCCESS || resp.data.len() < 2 {
            return Err(format!("HF 测压失败: {}", status_description(resp.status)));
        }
        let mv = if resp.data.len() >= 4 {
            u32::from_le_bytes(resp.data[0..4].try_into().unwrap())
        } else {
            u16::from_le_bytes(resp.data[0..2].try_into().unwrap()) as u32
        };
        Ok(mv as f64 / 1000.0)
    }

    pub fn measure_lf_voltage(&mut self) -> Result<f64, String> {
        // Iceman v4.18341 `CMD_MEASURE_ANTENNA_TUNING_LF` takes 2 bytes:
        //   [1, divisor] -> start LF field (divisor 95 = 125 kHz)
        //   [2, 0]       -> measure ADC voltage in mV (uint32_t LE)
        //   [3, 0]       -> turn off FPGA LF field
        self.drain_input();
        self.send_ng(CMD_MEASURE_ANTENNA_TUNING_LF, &[1u8, 95u8])?;
        let start_resp = self.wait_for_response(
            CMD_MEASURE_ANTENNA_TUNING_LF,
            Duration::from_secs(3),
            |_| {},
        )?;
        if start_resp.status != PM3_SUCCESS {
            return Err(format!(
                "LF 测压启动失败: {}",
                status_description(start_resp.status)
            ));
        }

        std::thread::sleep(Duration::from_millis(50));

        self.send_ng(CMD_MEASURE_ANTENNA_TUNING_LF, &[2u8, 0u8])?;
        let meas_res = self.wait_for_response(
            CMD_MEASURE_ANTENNA_TUNING_LF,
            Duration::from_secs(3),
            |_| {},
        );

        // Always turn off LF field after sampling
        let _ = self.send_ng(CMD_MEASURE_ANTENNA_TUNING_LF, &[3u8, 0u8]);
        let _ = self.wait_for_response(
            CMD_MEASURE_ANTENNA_TUNING_LF,
            Duration::from_secs(2),
            |_| {},
        );

        let resp = meas_res?;
        if resp.status != PM3_SUCCESS || resp.data.len() < 4 {
            return Err(format!("LF 测压失败: {}", status_description(resp.status)));
        }
        let mv = u32::from_le_bytes(resp.data[0..4].try_into().unwrap());
        Ok(mv as f64 / 1000.0)
    }

    pub fn hf_drop_field(&mut self) -> Result<(), String> {
        self.send_ng(CMD_HF_DROPFIELD, &[])?;
        Ok(())
    }

    pub fn fpga_off(&mut self) -> Result<(), String> {
        self.send_ng(CMD_FPGA_MAJOR_MODE_OFF, &[])?;
        Ok(())
    }

    pub fn break_loop(&mut self) -> Result<(), String> {
        self.send_ng(CMD_BREAK_LOOP, &[])?;
        Ok(())
    }

    pub fn hw_reset(&mut self) -> Result<(), String> {
        self.send_ng(CMD_HARDWARE_RESET, &[])?;
        Ok(())
    }

    pub fn lf_get_config(&mut self) -> Result<LfSamplingConfig, String> {
        self.drain_input();
        self.send_ng(CMD_LF_SAMPLING_GET_CONFIG, &[])?;
        let resp =
            self.wait_for_response(CMD_LF_SAMPLING_GET_CONFIG, Duration::from_secs(2), |_| {})?;
        if resp.status != PM3_SUCCESS || resp.data.len() < 11 {
            return Err("读取 LF 采样配置失败".to_string());
        }
        Ok(LfSamplingConfig {
            decimation: resp.data[0] as i8,
            bits_per_sample: resp.data[1] as i8,
            averaging: resp.data[2] as i8,
            divisor: i16::from_le_bytes([resp.data[3], resp.data[4]]),
            trigger_threshold: i16::from_le_bytes([resp.data[5], resp.data[6]]),
            samples_to_skip: i32::from_le_bytes(resp.data[7..11].try_into().unwrap()),
        })
    }

    /// Acquire raw 8-bit LF 125kHz ADC samples and download from BigBuf.
    /// Returns signed samples centered around 0 (`sample - 128`, matching `GraphBuffer`).
    pub fn lf_read_adc<F>(&mut self, samples: u32, mut on_log: F) -> Result<Vec<i16>, String>
    where
        F: FnMut(String),
    {
        let clamped = samples.clamp(512, 36000);
        // `lf_sample_payload_t`: 30 bits samples | 1 bit realtime (0) | 1 bit verbose (0)
        let payload = (clamped & 0x3FFF_FFFF).to_le_bytes();
        self.drain_input();
        self.send_ng(CMD_LF_ACQ_RAW_ADC, &payload)?;
        let resp =
            self.wait_for_response(CMD_LF_ACQ_RAW_ADC, Duration::from_secs(5), |l| on_log(l))?;
        if resp.status != PM3_SUCCESS || resp.data.len() < 4 {
            return Err(format!("LF 采样失败: {}", status_description(resp.status)));
        }
        let bits = u32::from_le_bytes(resp.data[0..4].try_into().unwrap());
        let num_bytes = (bits / 8).min(clamped).max(512);
        let raw = self.download_bigbuf(0, num_bytes, on_log)?;
        // Proxmark3 8-bit ADC raw samples are 0..255 centered around 128
        Ok(raw.into_iter().map(|b| b as i16 - 128).collect())
    }

    /// One-click clone an EM410x 40-bit ID onto T5577 / Q5 / EM4305 using firmware `CMD_LF_EM410X_CLONE`.
    pub fn lf_em410x_clone<F>(
        &mut self,
        id_40bit: u64,
        clock: u8,
        chip: LfCloneChip,
        mut on_log: F,
    ) -> Result<(), String>
    where
        F: FnMut(String),
    {
        let mut payload = [0u8; 12];
        payload[0] = u8::from(chip == LfCloneChip::Q5);
        payload[1] = u8::from(chip == LfCloneChip::Em4305);
        payload[2] = 0; // add_electra
        payload[3] = clock;
        let high = (id_40bit >> 32) as u32;
        let low = id_40bit as u32;
        payload[4..8].copy_from_slice(&high.to_le_bytes());
        payload[8..12].copy_from_slice(&low.to_le_bytes());

        self.drain_input();
        self.send_ng(CMD_LF_EM410X_CLONE, &payload)?;
        let resp =
            self.wait_for_response(CMD_LF_EM410X_CLONE, Duration::from_secs(6), |l| on_log(l))?;
        self.collect_debug_logs(Duration::from_millis(80), on_log);
        if resp.status != PM3_SUCCESS {
            return Err(format!(
                "写入 EM410x 克隆失败: {}",
                status_description(resp.status)
            ));
        }
        Ok(())
    }

    /// Upload EM410x Manchester waveform into BigBuf and start continuous LF simulation.
    /// Call `break_loop()` or press the physical PM3 button to stop.
    pub fn lf_em410x_sim<F>(&mut self, id_40bit: u64, clock: u8, gap: u8, mut on_log: F) -> Result<(), String>
    where
        F: FnMut(String),
    {
        let samples = build_em410x_sim_samples(id_40bit, clock, gap);
        let chunk_cap = PM3_CMD_DATA_SIZE - 3; // flag(1) + offset(2)
        let mut offset = 0usize;
        let mut first = true;

        while offset < samples.len() {
            let len = (samples.len() - offset).min(chunk_cap);
            let mut pkt = Vec::with_capacity(3 + len);
            pkt.push(if first { 1 } else { 0 }); // flag bit0 = clear bigbuf
            pkt.extend_from_slice(&(offset as u16).to_le_bytes());
            pkt.extend_from_slice(&samples[offset..offset + len]);

            self.send_ng(CMD_LF_UPLOAD_SIM_SAMPLES, &pkt)?;
            let resp = self.wait_for_response(
                CMD_LF_UPLOAD_SIM_SAMPLES,
                Duration::from_secs(3),
                |l| on_log(l),
            )?;
            if resp.status != PM3_SUCCESS {
                return Err(format!(
                    "上传模拟波形失败: {}",
                    status_description(resp.status)
                ));
            }
            first = false;
            offset += len;
        }

        // Start CMD_LF_SIMULATE: struct { uint16_t len; uint16_t gap; }
        let mut sim_payload = [0u8; 4];
        sim_payload[0..2].copy_from_slice(&(samples.len() as u16).to_le_bytes());
        sim_payload[2..4].copy_from_slice(&0u16.to_le_bytes());
        self.send_ng(CMD_LF_SIMULATE, &sim_payload)?;
        Ok(())
    }

    /// Write a single 32-bit block to a T5577 card (`CMD_LF_T55XX_WRITEBL`).
    pub fn lf_t55xx_write_block<F>(
        &mut self,
        blockno: u8,
        data: u32,
        pwd: u32,
        use_pwd: bool,
        page1: bool,
        test_mode: bool,
        mut on_log: F,
    ) -> Result<(), String>
    where
        F: FnMut(String),
    {
        let mut flags = 0u8;
        if use_pwd {
            flags |= 0x01;
        }
        if page1 {
            flags |= 0x02;
        }
        if test_mode {
            flags |= 0x04;
        }

        let mut payload = [0u8; 10];
        payload[0..4].copy_from_slice(&data.to_le_bytes());
        payload[4..8].copy_from_slice(&pwd.to_le_bytes());
        payload[8] = blockno;
        payload[9] = flags;

        self.drain_input();
        self.send_ng(CMD_LF_T55XX_WRITEBL, &payload)?;
        let resp =
            self.wait_for_response(CMD_LF_T55XX_WRITEBL, Duration::from_secs(3), |l| on_log(l))?;
        if resp.status != PM3_SUCCESS {
            return Err(format!(
                "写入 T5577 Block {} 失败: {}",
                blockno,
                status_description(resp.status)
            ));
        }
        Ok(())
    }

    /// Wake up a password-protected T5577 card (`CMD_LF_T55XX_WAKEUP`).
    pub fn lf_t55xx_wakeup(&mut self, pwd: u32) -> Result<(), String> {
        let mut payload = [0u8; 5];
        payload[0..4].copy_from_slice(&pwd.to_le_bytes());
        payload[4] = 0; // default fixed bit length downlink mode
        self.drain_input();
        self.send_ng(CMD_LF_T55XX_WAKEUP, &payload)?;
        let resp = self.wait_for_response(CMD_LF_T55XX_WAKEUP, Duration::from_secs(2), |_| {})?;
        if resp.status != PM3_SUCCESS {
            return Err(format!("唤醒 T5577 失败: {}", status_description(resp.status)));
        }
        Ok(())
    }

    /// Wipe a T5577 card back to clean factory defaults (Block 0 = `0x000880E0`, Blocks 1..7 = 0).
    pub fn lf_t55xx_wipe<F>(
        &mut self,
        pwd: u32,
        use_pwd: bool,
        q5: bool,
        mut on_log: F,
    ) -> Result<(), String>
    where
        F: FnMut(String),
    {
        let cfg_block0: u32 = if q5 { 0x6001_F004 } else { 0x0008_80E0 };
        for blk in 1..=7u8 {
            self.lf_t55xx_write_block(blk, 0x0000_0000, pwd, use_pwd, false, false, |l| {
                on_log(l)
            })?;
        }
        self.lf_t55xx_write_block(0, cfg_block0, pwd, use_pwd, false, false, on_log)?;
        Ok(())
    }

    /// Trigger a T5577 block read into BigBuf and return the captured ADC waveform.
    pub fn lf_t55xx_read_block_wave<F>(
        &mut self,
        blockno: u8,
        page: u8,
        pwd: u32,
        use_pwd: bool,
        mut on_log: F,
    ) -> Result<Vec<i16>, String>
    where
        F: FnMut(String),
    {
        let mut payload = [0u8; 8];
        payload[0..4].copy_from_slice(&pwd.to_le_bytes());
        payload[4] = blockno;
        payload[5] = page & 1;
        payload[6] = u8::from(use_pwd);
        payload[7] = 0; // default downlink mode

        self.drain_input();
        self.send_ng(CMD_LF_T55XX_READBL, &payload)?;
        let resp =
            self.wait_for_response(CMD_LF_T55XX_READBL, Duration::from_secs(3), |l| on_log(l))?;
        if resp.status != PM3_SUCCESS {
            return Err(format!(
                "读取 T5577 Block {} 失败: {}",
                blockno,
                status_description(resp.status)
            ));
        }
        let raw = self.download_bigbuf(0, 12000, on_log)?;
        Ok(raw.into_iter().map(|b| b as i16 - 128).collect())
    }

    /// Select and identify an HF ISO14443A card, plus probe Chinese Magic card capabilities.
    pub fn hf_14a_read<F>(&mut self, probe_magic: bool, mut on_log: F) -> Result<Option<Iso14aCardInfo>, String>
    where
        F: FnMut(String),
    {
        self.drain_input();
        self.send_mix(CMD_HF_ISO14443A_READER, [ISO14A_CONNECT, 0, 0], &[])?;
        let resp = self.wait_for_response(CMD_ACK, Duration::from_secs(3), |l| on_log(l))?;
        let select_status = resp.oldarg[0];
        if select_status == 0 || resp.data.len() < 15 {
            let _ = self.hf_drop_field();
            return Ok(None);
        }

        let uidlen = (resp.data[10] as usize).min(10);
        let uid = resp.data[..uidlen].to_vec();
        let atqa = [resp.data[11], resp.data[12]];
        let sak = resp.data[13];
        let ats_len = (resp.data[14] as usize).min(resp.data.len().saturating_sub(15));
        let ats = resp.data[15..15 + ats_len].to_vec();

        let (card_type, mifare_size) = identify_14a_card_type(atqa, sak, &ats);

        let mut magic_flags = 0u16;
        let mut magic_labels = Vec::new();
        if probe_magic {
            let is_mfc = mifare_size.is_some();
            if let Ok(flags) = self.hf_mf_cident(is_mfc) {
                magic_flags = flags;
                magic_labels = magic_flags_labels(flags)
                    .into_iter()
                    .map(|s| s.to_string())
                    .collect();
            }
        }

        let _ = self.hf_drop_field();
        Ok(Some(Iso14aCardInfo {
            uid,
            atqa,
            sak,
            ats,
            select_status,
            card_type,
            mifare_size,
            magic_flags,
            magic_labels,
        }))
    }

    /// Probe Chinese Magic card capabilities (`CMD_HF_MIFARE_CIDENT`).
    pub fn hf_mf_cident(&mut self, is_mfc: bool) -> Result<u16, String> {
        let mut payload = [0u8; 8];
        payload[0] = u8::from(is_mfc);
        payload[1] = 0; // key A
        payload[2..8].copy_from_slice(&[0xFF; 6]);

        self.drain_input();
        self.send_ng(CMD_HF_MIFARE_CIDENT, &payload)?;
        let resp = self.wait_for_response(CMD_HF_MIFARE_CIDENT, Duration::from_secs(2), |_| {})?;
        if resp.status == PM3_SUCCESS && resp.data.len() >= 2 {
            Ok(u16::from_le_bytes([resp.data[0], resp.data[1]]))
        } else {
            Ok(0)
        }
    }

    /// Send an arbitrary raw ISO14443A command (equivalent to `hf 14a raw`).
    pub fn hf_14a_raw<F>(
        &mut self,
        tx_bytes: &[u8],
        opts: &Raw14aOptions,
        mut on_log: F,
    ) -> Result<Vec<u8>, String>
    where
        F: FnMut(String),
    {
        let mut flags: u64 = ISO14A_RAW;
        if opts.active_select {
            flags |= ISO14A_CONNECT;
        }
        if opts.no_select {
            flags |= ISO14A_NO_SELECT;
        }
        if opts.append_crc {
            flags |= ISO14A_APPEND_CRC;
        }
        if opts.keep_field {
            flags |= ISO14A_NO_DISCONNECT;
        }
        if opts.topaz_mode {
            flags |= ISO14A_TOPAZMODE;
        }
        if opts.timeout_ms > 0 {
            flags |= ISO14A_SET_TIMEOUT;
        }

        let datalen = tx_bytes.len().min(crate::protocol::PM3_CMD_DATA_SIZE_MIX);
        let numbits: u32 = if opts.send_7bit { 7 } else { 0 };
        let arg1 = ((datalen as u64) & 0x1FF) | ((numbits as u64) << 16);
        let arg2 = opts.timeout_ms as u64;

        self.drain_input();
        self.send_mix(
            CMD_HF_ISO14443A_READER,
            [flags, arg1, arg2],
            &tx_bytes[..datalen],
        )?;

        let timeout = Duration::from_millis(opts.timeout_ms as u64 + 2000);
        if opts.active_select {
            let sel_resp = self.wait_for_response(CMD_ACK, timeout, |l| on_log(l))?;
            let uid_len = (sel_resp.oldarg[1] & 0xFFFF) as usize;
            if uid_len == 0 {
                return Err("未能选卡 (请将 HF 卡片放在 Proxmark3 方形天线区域)".to_string());
            }
        }
        if datalen == 0 {
            return Ok(Vec::new());
        }
        let resp = self.wait_for_response(CMD_ACK, timeout, on_log)?;
        let rx_len = ((resp.oldarg[0] & 0xFFFF) as usize).min(resp.data.len());
        Ok(resp.data[..rx_len].to_vec())
    }

    /// Start ISO14443A UID simulation (`CMD_HF_ISO14443A_SIMULATE`).
    pub fn hf_14a_sim(&mut self, tagtype: u8, uid: &[u8]) -> Result<(), String> {
        // struct { uint8_t tagtype; uint16_t flags; uint8_t uid[10]; uint8_t exitAfter; }
        let mut flags: u16 = 0;
        match uid.len() {
            4 => flags |= 0x02,  // FLAG_4B_UID_IN_DATA
            7 => flags |= 0x04,  // FLAG_7B_UID_IN_DATA
            10 => flags |= 0x08, // FLAG_10B_UID_IN_DATA
            _ => return Err("模拟 UID 长度必须为 4、7 或 10 字节".to_string()),
        }
        let mut payload = [0u8; 14];
        payload[0] = tagtype;
        payload[1..3].copy_from_slice(&flags.to_le_bytes());
        payload[3..3 + uid.len()].copy_from_slice(uid);
        payload[13] = 0; // continuous until aborted

        self.drain_input();
        self.send_ng(CMD_HF_ISO14443A_SIMULATE, &payload)?;
        Ok(())
    }

    /// Check a list of 6-byte keys against a MIFARE Classic block (`CMD_HF_MIFARE_CHKKEYS`).
    pub fn hf_mf_check_keys(
        &mut self,
        blockno: u8,
        key_type: u8,
        keys: &[[u8; 6]],
    ) -> Result<Option<[u8; 6]>, String> {
        // Max 80 keys per packet (5 + 6 * 80 = 485 <= 512)
        for chunk in keys.chunks(80) {
            let mut payload = Vec::with_capacity(5 + chunk.len() * 6);
            payload.push(key_type);
            payload.push(blockno);
            payload.push(1); // clear_trace
            payload.push(0); // reserved
            payload.push(chunk.len() as u8);
            for k in chunk {
                payload.extend_from_slice(k);
            }

            self.drain_input();
            self.send_ng(CMD_HF_MIFARE_CHKKEYS, &payload)?;
            let resp =
                self.wait_for_response(CMD_HF_MIFARE_CHKKEYS, Duration::from_secs(4), |_| {})?;
            if resp.status == PM3_SUCCESS && resp.data.len() >= 7 && resp.data[6] != 0 {
                let mut found = [0u8; 6];
                found.copy_from_slice(&resp.data[..6]);
                return Ok(Some(found));
            }
        }
        Ok(None)
    }

    /// Read a 16-byte MIFARE Classic block with key A (`0`) or key B (`1`).
    pub fn hf_mf_read_block(
        &mut self,
        blockno: u8,
        key_type: u8,
        key: [u8; 6],
    ) -> Result<[u8; 16], String> {
        let mut payload = [0u8; 8];
        payload[0] = blockno;
        payload[1] = key_type;
        payload[2..8].copy_from_slice(&key);

        self.drain_input();
        self.send_ng(CMD_HF_MIFARE_READBL, &payload)?;
        let resp =
            self.wait_for_response(CMD_HF_MIFARE_READBL, Duration::from_secs(2), |_| {})?;
        if resp.status != PM3_SUCCESS || resp.data.len() < 16 {
            return Err(format!(
                "读取块 {} 失败: {}",
                blockno,
                status_description(resp.status)
            ));
        }
        let mut out = [0u8; 16];
        out.copy_from_slice(&resp.data[..16]);
        Ok(out)
    }

    /// Write a 16-byte MIFARE Classic block with key A (`0`) or key B (`1`).
    pub fn hf_mf_write_block(
        &mut self,
        blockno: u8,
        key_type: u8,
        key: [u8; 6],
        block_data: [u8; 16],
    ) -> Result<(), String> {
        // Matches `cmdhfmf.c`: 26 bytes = key[6] + 4 zero pad + block[16]
        let mut data = [0u8; 26];
        data[..6].copy_from_slice(&key);
        data[10..26].copy_from_slice(&block_data);

        self.drain_input();
        self.send_mix(
            CMD_HF_MIFARE_WRITEBL,
            [blockno as u64, key_type as u64, 0],
            &data,
        )?;
        let resp = self.wait_for_response(CMD_ACK, Duration::from_secs(2), |_| {})?;
        if (resp.oldarg[0] & 0xFF) != 1 {
            return Err(format!("写入块 {} 失败 (认证或权限拒绝)", blockno));
        }
        Ok(())
    }

    /// Read a 16-byte block via Chinese Magic Gen1a backdoor (no key needed).
    pub fn hf_mf_cget_block(&mut self, blockno: u8) -> Result<[u8; 16], String> {
        self.drain_input();
        self.send_mix(
            CMD_HF_MIFARE_CGETBL,
            [MAGIC_SINGLE as u64, blockno as u64, 0],
            &[],
        )?;
        let resp = self.wait_for_response(CMD_ACK, Duration::from_secs(2), |_| {})?;
        if (resp.oldarg[0] & 0xFF) == 0 || resp.data.len() < 16 {
            return Err(format!(
                "Magic Gen1a 后门读取块 {} 失败 (确认卡片是否为 UID Gen1a 卡)",
                blockno
            ));
        }
        let mut out = [0u8; 16];
        out.copy_from_slice(&resp.data[..16]);
        Ok(out)
    }

    /// Write a 16-byte block via Chinese Magic Gen1a backdoor (can write Block 0 UID!).
    pub fn hf_mf_cset_block(
        &mut self,
        blockno: u8,
        block_data: [u8; 16],
        wipe: bool,
    ) -> Result<(), String> {
        let params = if wipe {
            MAGIC_SINGLE | MAGIC_WIPE
        } else {
            MAGIC_SINGLE
        };
        self.drain_input();
        self.send_mix(
            CMD_HF_MIFARE_CSETBL,
            [params as u64, blockno as u64, 0],
            &block_data,
        )?;
        let resp = self.wait_for_response(CMD_ACK, Duration::from_secs(4), |_| {})?;
        if (resp.oldarg[0] & 0xFF) == 0 {
            return Err(format!(
                "Magic Gen1a 后门写入块 {} 失败 (请确认卡片支持 Gen1a 后门)",
                blockno
            ));
        }
        Ok(())
    }

    /// Set UID on a Gen3 Magic card (`CMD_HF_MIFARE_GEN3UID`).
    pub fn hf_mf_gen3_set_uid(&mut self, uid: &[u8]) -> Result<(), String> {
        if uid.len() != 4 && uid.len() != 7 {
            return Err("Gen3 UID 必须为 4 或 7 字节".to_string());
        }
        self.drain_input();
        self.send_mix(CMD_HF_MIFARE_GEN3UID, [uid.len() as u64, 0, 0], uid)?;
        let resp =
            self.wait_for_response(CMD_HF_MIFARE_GEN3UID, Duration::from_secs(4), |_| {})?;
        if resp.status != PM3_SUCCESS {
            return Err(format!(
                "Gen3 改写 UID 失败: {}",
                status_description(resp.status)
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod hw_tests {
    use crate::protocol::transport::{scan_ports, Pm3Transport};
    use crate::rfid::em410x::demod_em410x;

    #[test]
    #[ignore]
    fn live_hardware_smoke_test() {
        let ports = scan_ports();
        println!("Detected ports: {:?}", ports);
        let pm3 = ports
            .iter()
            .find(|p| p.is_proxmark)
            .expect("No Proxmark3 USB device found");
        println!("Using Proxmark3 port: {}", pm3.label);

        let mut tr = Pm3Transport::open(&pm3.port_name, 115_200).expect("open port");
        let ping_ms = tr.ping().expect("ping");
        println!("Ping: {:.2} ms", ping_ms);

        let ver = tr.version().expect("version");
        println!("OS: {}", ver.os);
        assert!(!ver.os.is_empty());

        let cap = tr.capabilities().expect("capabilities");
        println!("Capabilities: v{} bigbuf={} lf={} 14a={}", cap.version, cap.bigbuf_size, cap.compiled_lf, cap.compiled_iso14443a);
        assert!(cap.bigbuf_size > 0);

        let quick_lf = tr.measure_lf_voltage().expect("measure_lf_voltage");
        let quick_hf = tr.measure_hf_voltage().expect("measure_hf_voltage");
        println!("Quick Voltages: LF125={:.2}V HF={:.2}V", quick_lf, quick_hf);
        assert!(quick_lf > 5.0);
        assert!(quick_hf > 5.0);

        let tune = tr.hw_tune(|l| println!("  [DBG] {}", l)).expect("hw_tune");
        println!(
            "HW TUNE: LF125={:.2}V LF134={:.2}V HF={:.2}V Peak={:.2}V@{:.2}kHz Q={:?} sweep_pts={}",
            tune.v_lf125_v,
            tune.v_lf134_v,
            tune.v_hf_v,
            tune.peak_v,
            tune.peak_freq_khz,
            tune.q_factor,
            tune.lf_sweep.len()
        );
        assert!(tune.v_lf125_v > 5.0);
        assert!(tune.v_hf_v > 5.0);
        assert!(!tune.lf_sweep.is_empty());

        let adc = tr.lf_read_adc(4096, |l| println!("  [LF] {}", l)).expect("lf_read_adc");
        println!("LF ADC downloaded {} samples (min={}, max={})", adc.len(), adc.iter().min().unwrap_or(&0), adc.iter().max().unwrap_or(&0));
        assert_eq!(adc.len(), 4096);
        let em = demod_em410x(&adc);
        println!("LF EM410x demod result: {:?}", em);

        let card = tr.hf_14a_read(true, |l| println!("  [HF] {}", l)).expect("hf_14a_read");
        println!("HF 14A result: {:?}", card);
    }
}
