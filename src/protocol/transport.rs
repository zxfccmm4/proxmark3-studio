//! Serial port discovery & low-level PM3a/PM3b/OLD packet transport.

use std::collections::HashSet;
use std::io::{ErrorKind, Read, Write};
use std::time::{Duration, Instant};

use serde::Serialize;
use serialport::{SerialPort, SerialPortType};

use crate::protocol::{
    decode_debug_print, encode_mix_frame, encode_ng_frame, PacketResponse, CMD_ACK,
    CMD_DEBUG_PRINT_STRING, CMD_DOWNLOADED_BIGBUF, CMD_DOWNLOAD_BIGBUF, CMD_WTX,
    PACKET_RESPONSE_OLD_SIZE, PM3_CMD_DATA_SIZE, RESPONSENG_PREAMBLE_MAGIC,
};

#[derive(Debug, Clone, Serialize)]
pub struct DetectedPort {
    pub port_name: String,
    pub short_name: String,
    pub label: String,
    pub is_proxmark: bool,
    pub vid: Option<u16>,
    pub pid: Option<u16>,
    pub product: Option<String>,
    pub serial: Option<String>,
    pub manufacturer: Option<String>,
}

/// Scan serial ports and prioritize Proxmark3 Easy / RDV4 USB CDC devices.
pub fn scan_ports() -> Vec<DetectedPort> {
    let Ok(ports) = serialport::available_ports() else {
        return Vec::new();
    };

    // On macOS, prefer `/dev/cu.*` and hide redundant `/dev/tty.*` pairs.
    let cu_suffixes: HashSet<String> = ports
        .iter()
        .filter_map(|p| p.port_name.strip_prefix("/dev/cu.").map(|s| s.to_string()))
        .collect();

    let mut result = Vec::new();
    for p in ports {
        if let Some(suffix) = p.port_name.strip_prefix("/dev/tty.") {
            if cu_suffixes.contains(suffix) {
                continue;
            }
        }

        let (vid, pid, product, serial, manufacturer) = match p.port_type {
            SerialPortType::UsbPort(usb) => (
                Some(usb.vid),
                Some(usb.pid),
                usb.product,
                usb.serial_number,
                usb.manufacturer,
            ),
            _ => (None, None, None, None, None),
        };

        let is_proxmark = matches!((vid, pid), (Some(0x9AC4), Some(0x4B8F)) | (Some(0x2D2D), Some(0x504D)))
            || product
                .as_deref()
                .map(|s| s.to_ascii_lowercase().contains("proxmark"))
                .unwrap_or(false)
            || manufacturer
                .as_deref()
                .map(|s| s.to_ascii_lowercase().contains("proxmark"))
                .unwrap_or(false)
            || serial
                .as_deref()
                .map(|s| s.to_ascii_lowercase().contains("iceman"))
                .unwrap_or(false);

        let label = if is_proxmark {
            let ser = serial.as_deref().unwrap_or("");
            if !ser.is_empty() {
                format!("★ Proxmark3 ({}) [{}]", p.port_name, ser)
            } else {
                format!("★ Proxmark3 ({})", p.port_name)
            }
        } else if let Some(ref prod) = product {
            format!("{} ({})", p.port_name, prod)
        } else {
            p.port_name.clone()
        };

        let short_name = p
            .port_name
            .strip_prefix("/dev/cu.")
            .or_else(|| p.port_name.strip_prefix("/dev/tty."))
            .or_else(|| p.port_name.strip_prefix("/dev/"))
            .unwrap_or(&p.port_name)
            .to_string();

        result.push(DetectedPort {
            port_name: p.port_name,
            short_name,
            label,
            is_proxmark,
            vid,
            pid,
            product,
            serial,
            manufacturer,
        });
    }

    result.sort_by(|a, b| {
        b.is_proxmark
            .cmp(&a.is_proxmark)
            .then_with(|| a.port_name.cmp(&b.port_name))
    });
    result
}

/// Active USB CDC connection to a Proxmark3 device.
pub struct Pm3Transport {
    port_name: String,
    port: Box<dyn SerialPort>,
    rx_buf: Vec<u8>,
}

impl Pm3Transport {
    pub fn open(port_name: &str, baud_rate: u32) -> Result<Self, String> {
        let mut port = serialport::new(port_name, baud_rate)
            .timeout(Duration::from_millis(40))
            .open()
            .map_err(|e| format!("无法打开串口 {}: {}", port_name, e))?;

        let _ = port.write_data_terminal_ready(true);
        let _ = port.write_request_to_send(true);
        let _ = port.clear(serialport::ClearBuffer::All);

        let mut transport = Self {
            port_name: port_name.to_string(),
            port,
            rx_buf: Vec::with_capacity(4096),
        };
        transport.drain_input();
        Ok(transport)
    }

    pub fn port_name(&self) -> &str {
        &self.port_name
    }

    /// Discard stale unread bytes from OS and internal buffer.
    pub fn drain_input(&mut self) {
        self.rx_buf.clear();
        let _ = self.port.clear(serialport::ClearBuffer::Input);
        let mut tmp = [0u8; 1024];
        let deadline = Instant::now() + Duration::from_millis(30);
        while Instant::now() < deadline {
            match self.port.read(&mut tmp) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(_) => break,
            }
        }
    }

    pub fn send_ng(&mut self, cmd: u16, data: &[u8]) -> Result<(), String> {
        let frame = encode_ng_frame(cmd, data)?;
        self.port
            .write_all(&frame)
            .map_err(|e| format!("串口发送失败 (NG 0x{:04X}): {}", cmd, e))?;
        let _ = self.port.flush();
        Ok(())
    }

    pub fn send_mix(&mut self, cmd: u16, args: [u64; 3], data: &[u8]) -> Result<(), String> {
        let frame = encode_mix_frame(cmd, args, data)?;
        self.port
            .write_all(&frame)
            .map_err(|e| format!("串口发送失败 (MIX 0x{:04X}): {}", cmd, e))?;
        let _ = self.port.flush();
        Ok(())
    }

    /// Ensure at least `needed` bytes are available in `self.rx_buf` before `deadline`.
    fn fill_until(&mut self, needed: usize, deadline: Instant) -> Result<bool, String> {
        let mut tmp = [0u8; 4096];
        while self.rx_buf.len() < needed {
            if Instant::now() >= deadline {
                return Ok(false);
            }
            match self.port.read(&mut tmp) {
                Ok(n) if n > 0 => {
                    self.rx_buf.extend_from_slice(&tmp[..n]);
                }
                Ok(_) => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(e) if e.kind() == ErrorKind::TimedOut || e.kind() == ErrorKind::WouldBlock => {
                    continue;
                }
                Err(e) => {
                    return Err(format!("串口读取中断: {}", e));
                }
            }
        }
        Ok(true)
    }

    /// Read one complete response packet (handles PM3b NG, PM3b MIX, and 544-byte OLD frames).
    /// Matches official `comms.c` lines 467–585.
    pub fn read_packet(&mut self, deadline: Instant) -> Result<Option<PacketResponse>, String> {
        if !self.fill_until(10, deadline)? {
            return Ok(None);
        }

        let magic = u32::from_le_bytes([
            self.rx_buf[0],
            self.rx_buf[1],
            self.rx_buf[2],
            self.rx_buf[3],
        ]);

        if magic == RESPONSENG_PREAMBLE_MAGIC {
            let len_ng = u16::from_le_bytes([self.rx_buf[4], self.rx_buf[5]]);
            let length = (len_ng & 0x7FFF) as usize;
            let ng = (len_ng & 0x8000) != 0;
            let status = i16::from_le_bytes([self.rx_buf[6], self.rx_buf[7]]);
            let cmd = u16::from_le_bytes([self.rx_buf[8], self.rx_buf[9]]);

            if length > PM3_CMD_DATA_SIZE {
                // Corrupt header; resync by dropping magic byte
                self.rx_buf.drain(..4);
                return Err(format!("收到异常帧长度: {}", length));
            }

            let total_frame = 10 + length + 2;
            if !self.fill_until(total_frame, deadline)? {
                return Ok(None);
            }

            let raw_payload = self.rx_buf[10..10 + length].to_vec();
            let _postamble = u16::from_le_bytes([
                self.rx_buf[10 + length],
                self.rx_buf[10 + length + 1],
            ]);
            self.rx_buf.drain(..total_frame);

            if ng {
                Ok(Some(PacketResponse {
                    cmd,
                    status,
                    ng: true,
                    oldarg: [0, 0, 0],
                    data: raw_payload,
                }))
            } else {
                if raw_payload.len() < 24 {
                    return Err(format!("MIX 帧负载不足 24 字节: {}", raw_payload.len()));
                }
                let a0 = u64::from_le_bytes(raw_payload[0..8].try_into().unwrap());
                let a1 = u64::from_le_bytes(raw_payload[8..16].try_into().unwrap());
                let a2 = u64::from_le_bytes(raw_payload[16..24].try_into().unwrap());
                let data = raw_payload[24..].to_vec();
                Ok(Some(PacketResponse {
                    cmd,
                    status,
                    ng: false,
                    oldarg: [a0, a1, a2],
                    data,
                }))
            }
        } else {
            // Legacy 544-byte PacketResponseOLD frame (e.g. CMD_DOWNLOADED_BIGBUF)
            if !self.fill_until(PACKET_RESPONSE_OLD_SIZE, deadline)? {
                return Ok(None);
            }
            let frame: Vec<u8> = self.rx_buf.drain(..PACKET_RESPONSE_OLD_SIZE).collect();
            let cmd = u64::from_le_bytes(frame[0..8].try_into().unwrap()) as u16;
            let a0 = u64::from_le_bytes(frame[8..16].try_into().unwrap());
            let a1 = u64::from_le_bytes(frame[16..24].try_into().unwrap());
            let a2 = u64::from_le_bytes(frame[24..32].try_into().unwrap());
            let data = frame[32..PACKET_RESPONSE_OLD_SIZE].to_vec();
            Ok(Some(PacketResponse {
                cmd,
                status: 0,
                ng: false,
                oldarg: [a0, a1, a2],
                data,
            }))
        }
    }

    /// Wait for a specific response command, transparently handling `CMD_WTX` timeout
    /// extensions and streaming `CMD_DEBUG_PRINT_STRING` lines to `on_log`.
    pub fn wait_for_response<F>(
        &mut self,
        expected_cmd: u16,
        timeout: Duration,
        mut on_log: F,
    ) -> Result<PacketResponse, String>
    where
        F: FnMut(String),
    {
        let mut deadline = Instant::now() + timeout;
        loop {
            match self.read_packet(deadline)? {
                Some(resp) => {
                    if resp.cmd == CMD_WTX && resp.data.len() >= 2 {
                        let wtx_ms = u16::from_le_bytes([resp.data[0], resp.data[1]]) as u64;
                        deadline += Duration::from_millis(wtx_ms);
                        continue;
                    }
                    if resp.cmd == CMD_DEBUG_PRINT_STRING {
                        if let Some(line) = decode_debug_print(&resp) {
                            on_log(line);
                        }
                        continue;
                    }
                    if resp.cmd == expected_cmd {
                        return Ok(resp);
                    }
                }
                None => {
                    return Err(format!(
                        "等待设备响应 0x{:04X} 超时 ({:.1}s)",
                        expected_cmd,
                        timeout.as_secs_f32()
                    ));
                }
            }
        }
    }

    /// Drain incoming debug print messages for a short window (used after async/status commands).
    pub fn collect_debug_logs<F>(&mut self, wait: Duration, mut on_log: F)
    where
        F: FnMut(String),
    {
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            match self.read_packet(deadline) {
                Ok(Some(resp)) => {
                    if resp.cmd == CMD_DEBUG_PRINT_STRING {
                        if let Some(line) = decode_debug_print(&resp) {
                            on_log(line);
                        }
                    }
                }
                _ => break,
            }
        }
    }

    /// Download `num_bytes` from Proxmark3 BigBuf starting at `start_idx`.
    /// Firmware replies with legacy 544-byte `CMD_DOWNLOADED_BIGBUF` chunks followed by `CMD_ACK`.
    pub fn download_bigbuf<F>(
        &mut self,
        start_idx: u32,
        num_bytes: u32,
        mut on_log: F,
    ) -> Result<Vec<u8>, String>
    where
        F: FnMut(String),
    {
        if num_bytes == 0 {
            return Ok(Vec::new());
        }
        self.drain_input();
        self.send_mix(CMD_DOWNLOAD_BIGBUF, [start_idx as u64, num_bytes as u64, 0], &[])?;

        let mut out = vec![0u8; num_bytes as usize];
        let mut completed = 0usize;
        let mut deadline = Instant::now() + Duration::from_secs(5);

        loop {
            match self.read_packet(deadline)? {
                Some(resp) => {
                    if resp.cmd == CMD_WTX && resp.data.len() >= 2 {
                        let wtx_ms = u16::from_le_bytes([resp.data[0], resp.data[1]]) as u64;
                        deadline += Duration::from_millis(wtx_ms);
                        continue;
                    }
                    if resp.cmd == CMD_DEBUG_PRINT_STRING {
                        if let Some(line) = decode_debug_print(&resp) {
                            on_log(line);
                        }
                        continue;
                    }
                    if resp.cmd == CMD_DOWNLOADED_BIGBUF {
                        let offset = resp.oldarg[0] as usize;
                        let chunk_len = (resp.oldarg[1] as usize)
                            .min(resp.data.len())
                            .min(PM3_CMD_DATA_SIZE);
                        if offset + chunk_len <= out.len() {
                            out[offset..offset + chunk_len]
                                .copy_from_slice(&resp.data[..chunk_len]);
                            completed += chunk_len;
                        }
                        continue;
                    }
                    if resp.cmd == CMD_ACK {
                        out.truncate(completed.max(out.len().min(completed)));
                        return Ok(out);
                    }
                }
                None => {
                    return Err(format!(
                        "下载 BigBuf 超时 (已接收 {}/{} 字节)",
                        completed, num_bytes
                    ));
                }
            }
        }
    }
}
