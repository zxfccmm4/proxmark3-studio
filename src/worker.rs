//! Asynchronous background worker managing exclusive access to the Proxmark3 serial port
//! and optional external `pm3` CLI command execution.

use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use chrono::Local;
use serde::{Deserialize, Serialize};

use crate::protocol::commands::{
    AntennaTuneResult, CapabilitiesInfo, Iso14aCardInfo, LfCloneChip, LfSamplingConfig,
    Raw14aOptions, VersionInfo,
};
use crate::protocol::transport::{scan_ports, DetectedPort, Pm3Transport};
use crate::protocol::{MF_KEY_A, MF_KEY_B};
use crate::rfid::em410x::{demod_em410x, Em410xCard};
use crate::rfid::mifare::{
    build_magic_block0, sector_block_count, sector_first_block, sector_trailer_block,
    MifareCardSize, MifareDump,
};
use crate::rfid::{format_hex_compact, format_hex_spaced};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Info,
    Success,
    Warn,
    Error,
    Device,
    Command,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp: String,
    pub level: LogLevel,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UidWriteMode {
    Auto,
    Cuid,
    Gen1a,
    Gen3,
}

#[derive(Debug, Clone)]
pub enum WorkerCmd {
    ScanPorts,
    Connect {
        port: String,
        baud: u32,
    },
    Disconnect,
    Ping,
    HwVersion,
    HwStatus,
    HwTune,
    QuickVoltages,
    HfDropField,
    FpgaOff,
    BreakLoop,
    HwReset,
    /// Auto-identify card on antenna (tries HF 14A first, then LF 125kHz EM410x).
    AutoSearchCard,
    /// LF operations
    LfReadAdc {
        samples: u32,
        auto_demod: bool,
    },
    LfEm410xClone {
        id_40bit: u64,
        clock: u8,
        chip: LfCloneChip,
        verify: bool,
    },
    LfEm410xSim {
        id_40bit: u64,
        clock: u8,
        gap: u8,
    },
    LfT55xxWriteBlock {
        blockno: u8,
        data: u32,
        pwd: u32,
        use_pwd: bool,
        page1: bool,
        test_mode: bool,
    },
    LfT55xxReadBlockWave {
        blockno: u8,
        page: u8,
        pwd: u32,
        use_pwd: bool,
    },
    LfT55xxWakeup {
        pwd: u32,
    },
    LfT55xxWipe {
        pwd: u32,
        use_pwd: bool,
        q5: bool,
    },
    /// HF operations
    Hf14aRead {
        probe_magic: bool,
    },
    Hf14aRaw {
        tx_bytes: Vec<u8>,
        opts: Raw14aOptions,
    },
    Hf14aSim {
        tagtype: u8,
        uid: Vec<u8>,
    },
    HfMfScanAndDump {
        size: MifareCardSize,
        keys: Vec<[u8; 6]>,
        magic_gen1a_fast: bool,
    },
    HfMfReadBlock {
        blockno: u8,
        key_type: u8,
        key: [u8; 6],
        magic_gen1a: bool,
    },
    HfMfWriteBlock {
        blockno: u8,
        key_type: u8,
        key: [u8; 6],
        data: [u8; 16],
        magic_gen1a: bool,
    },
    HfMfWriteFullDump {
        dump: MifareDump,
        magic_gen1a: bool,
        write_block0: bool,
    },
    HfMfChangeUid {
        uid4: [u8; 4],
        atqa: [u8; 2],
        sak: u8,
        mode: UidWriteMode,
        sector0_key: [u8; 6],
    },
    /// Run a native REPL text command or delegate to external `pm3` CLI binary.
    RunConsoleCommand {
        cmd_line: String,
        use_external_pm3: bool,
        pm3_binary_path: String,
    },
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", content = "payload")]
pub enum WorkerEvent {
    PortsScanned(Vec<DetectedPort>),
    Connected {
        port: String,
        version: VersionInfo,
        capabilities: CapabilitiesInfo,
        lf_config: Option<LfSamplingConfig>,
        ping_ms: f64,
    },
    Disconnected,
    Busy(Option<String>),
    Progress(Option<(f32, String)>),
    Log(LogEntry),
    PingResult(f64),
    VersionResult(VersionInfo),
    TuneResult(AntennaTuneResult),
    QuickVoltageResult {
        lf_v: f64,
        hf_v: f64,
    },
    LfAdcResult {
        samples: Vec<i16>,
        decoded_em410x: Option<Em410xCard>,
    },
    LfCloneVerified {
        expected_id: u64,
        read_back: Option<Em410xCard>,
    },
    Hf14aResult(Option<Iso14aCardInfo>),
    Hf14aRawResult(Vec<u8>),
    HfMfDumpResult(MifareDump),
    HfMfSingleBlockResult {
        blockno: u8,
        data: [u8; 16],
    },
    SimStateChanged(Option<String>),
}

pub type NotifyFn = Arc<dyn Fn() + Send + Sync>;

pub struct WorkerHandle {
    pub tx: Sender<WorkerCmd>,
    pub rx: Receiver<WorkerEvent>,
    pub cancel_flag: Arc<AtomicBool>,
}

impl WorkerHandle {
    pub fn spawn(on_event: impl Fn() + Send + Sync + 'static) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel::<WorkerCmd>();
        let (evt_tx, evt_rx) = mpsc::channel::<WorkerEvent>();
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let cancel_clone = Arc::clone(&cancel_flag);
        let notify: NotifyFn = Arc::new(on_event);

        thread::spawn(move || {
            worker_loop(cmd_rx, evt_tx, cancel_clone, notify);
        });

        Self {
            tx: cmd_tx,
            rx: evt_rx,
            cancel_flag,
        }
    }

    pub fn send(&self, cmd: WorkerCmd) {
        let _ = self.tx.send(cmd);
    }

    pub fn request_cancel(&self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
    }
}

fn emit(tx: &Sender<WorkerEvent>, ctx: &NotifyFn, evt: WorkerEvent) {
    let evt = match evt {
        // Keep IPC waveform payload crisp and fast (<4096 points) while preserving peaks.
        WorkerEvent::LfAdcResult {
            samples,
            decoded_em410x,
        } => {
            let compact = if samples.len() > 4096 {
                let step = (samples.len() / 2048).max(1);
                samples.into_iter().step_by(step).collect()
            } else {
                samples
            };
            WorkerEvent::LfAdcResult {
                samples: compact,
                decoded_em410x,
            }
        }
        other => other,
    };
    let _ = tx.send(evt);
    (ctx)();
}

fn emit_log(tx: &Sender<WorkerEvent>, ctx: &NotifyFn, level: LogLevel, msg: impl Into<String>) {
    let ts = Local::now().format("%H:%M:%S").to_string();
    emit(
        tx,
        ctx,
        WorkerEvent::Log(LogEntry {
            timestamp: ts,
            level,
            message: msg.into(),
        }),
    );
}

fn worker_loop(
    cmd_rx: Receiver<WorkerCmd>,
    evt_tx: Sender<WorkerEvent>,
    cancel_flag: Arc<AtomicBool>,
    ctx: NotifyFn,
) {
    let mut transport: Option<Pm3Transport> = None;
    let mut active_port_baud: Option<(String, u32)> = None;

    // Initial scan on startup
    emit(&evt_tx, &ctx, WorkerEvent::PortsScanned(scan_ports()));

    while let Ok(cmd) = cmd_rx.recv() {
        cancel_flag.store(false, Ordering::SeqCst);

        match cmd {
            WorkerCmd::ScanPorts => {
                let ports = scan_ports();
                let pm3_cnt = ports.iter().filter(|p| p.is_proxmark).count();
                emit_log(
                    &evt_tx,
                    &ctx,
                    LogLevel::Info,
                    format!("扫描串口完成：共 {} 个设备（其中 {} 个 Proxmark3）", ports.len(), pm3_cnt),
                );
                emit(&evt_tx, &ctx, WorkerEvent::PortsScanned(ports));
            }

            WorkerCmd::Connect { port, baud } => {
                emit(&evt_tx, &ctx, WorkerEvent::Busy(Some(format!("正在连接 {}...", port))));
                transport = None;
                match Pm3Transport::open(&port, baud) {
                    Ok(mut tr) => {
                        let ping_res = tr.ping();
                        let ver_res = tr.version();
                        let cap_res = tr.capabilities();
                        let lf_cfg = tr.lf_get_config().ok();

                        match (ping_res, ver_res, cap_res) {
                            (Ok(ping_ms), Ok(version), Ok(capabilities)) => {
                                emit_log(
                                    &evt_tx,
                                    &ctx,
                                    LogLevel::Success,
                                    format!(
                                        "已连接 {} | Ping {:.1} ms | BigBuf {} B | {}",
                                        port, ping_ms, capabilities.bigbuf_size, version.os
                                    ),
                                );
                                active_port_baud = Some((port.clone(), baud));
                                transport = Some(tr);
                                emit(
                                    &evt_tx,
                                    &ctx,
                                    WorkerEvent::Connected {
                                        port,
                                        version,
                                        capabilities,
                                        lf_config: lf_cfg,
                                        ping_ms,
                                    },
                                );
                            }
                            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                                emit_log(
                                    &evt_tx,
                                    &ctx,
                                    LogLevel::Error,
                                    format!("串口已打开但 Proxmark3 握手失败: {}", e),
                                );
                                emit(&evt_tx, &ctx, WorkerEvent::Disconnected);
                            }
                        }
                    }
                    Err(e) => {
                        emit_log(&evt_tx, &ctx, LogLevel::Error, e);
                        emit(&evt_tx, &ctx, WorkerEvent::Disconnected);
                    }
                }
                emit(&evt_tx, &ctx, WorkerEvent::Busy(None));
            }

            WorkerCmd::Disconnect => {
                transport = None;
                active_port_baud = None;
                emit(&evt_tx, &ctx, WorkerEvent::SimStateChanged(None));
                emit(&evt_tx, &ctx, WorkerEvent::Disconnected);
                emit_log(&evt_tx, &ctx, LogLevel::Info, "已断开 Proxmark3 串口连接");
            }

            WorkerCmd::Ping => {
                if let Some(tr) = transport.as_mut() {
                    match tr.ping() {
                        Ok(ms) => {
                            emit(&evt_tx, &ctx, WorkerEvent::PingResult(ms));
                            emit_log(&evt_tx, &ctx, LogLevel::Success, format!("Ping 正常: {:.2} ms", ms));
                        }
                        Err(e) => emit_log(&evt_tx, &ctx, LogLevel::Error, e),
                    }
                } else {
                    emit_log(&evt_tx, &ctx, LogLevel::Warn, "请先连接 Proxmark3 设备");
                }
            }

            WorkerCmd::HwVersion => {
                if let Some(tr) = transport.as_mut() {
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(Some("读取固件版本...".into())));
                    match tr.version() {
                        Ok(v) => {
                            for line in v.full_text.lines() {
                                if !line.trim().is_empty() {
                                    emit_log(&evt_tx, &ctx, LogLevel::Device, line);
                                }
                            }
                            emit(&evt_tx, &ctx, WorkerEvent::VersionResult(v));
                        }
                        Err(e) => emit_log(&evt_tx, &ctx, LogLevel::Error, e),
                    }
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(None));
                }
            }

            WorkerCmd::HwStatus => {
                if let Some(tr) = transport.as_mut() {
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(Some("查询设备状态 (hw status)...".into())));
                    emit_log(&evt_tx, &ctx, LogLevel::Command, "hw status");
                    if let Err(e) = tr.hw_status(|line| {
                        emit_log(&evt_tx, &ctx, LogLevel::Device, line);
                    }) {
                        emit_log(&evt_tx, &ctx, LogLevel::Error, e);
                    }
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(None));
                }
            }

            WorkerCmd::HwTune => {
                if let Some(tr) = transport.as_mut() {
                    emit(
                        &evt_tx,
                        &ctx,
                        WorkerEvent::Busy(Some("正在扫描 LF/HF 天线电压与频响 (约 7 秒)...".into())),
                    );
                    emit_log(&evt_tx, &ctx, LogLevel::Command, "hw tune");
                    match tr.hw_tune(|line| emit_log(&evt_tx, &ctx, LogLevel::Device, line)) {
                        Ok(res) => {
                            emit_log(
                                &evt_tx,
                                &ctx,
                                LogLevel::Success,
                                format!(
                                    "天线调谐完成 | LF 125kHz: {:.2}V | LF 134kHz: {:.2}V | 峰值: {:.2}V @ {:.2}kHz | HF 13.56MHz: {:.2}V",
                                    res.v_lf125_v, res.v_lf134_v, res.peak_v, res.peak_freq_khz, res.v_hf_v
                                ),
                            );
                            emit(&evt_tx, &ctx, WorkerEvent::TuneResult(res));
                        }
                        Err(e) => emit_log(&evt_tx, &ctx, LogLevel::Error, e),
                    }
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(None));
                }
            }

            WorkerCmd::QuickVoltages => {
                if let Some(tr) = transport.as_mut() {
                    let lf = tr.measure_lf_voltage();
                    let hf = tr.measure_hf_voltage();
                    match (lf, hf) {
                        (Ok(lf_v), Ok(hf_v)) => {
                            emit(&evt_tx, &ctx, WorkerEvent::QuickVoltageResult { lf_v, hf_v });
                            emit_log(
                                &evt_tx,
                                &ctx,
                                LogLevel::Info,
                                format!("快速测压 | LF 125kHz: {:.2}V | HF 13.56MHz: {:.2}V", lf_v, hf_v),
                            );
                        }
                        (Err(e), _) | (_, Err(e)) => emit_log(&evt_tx, &ctx, LogLevel::Error, e),
                    }
                }
            }

            WorkerCmd::HfDropField => {
                if let Some(tr) = transport.as_mut() {
                    let _ = tr.hf_drop_field();
                    emit_log(&evt_tx, &ctx, LogLevel::Info, "已关闭射频场 (hf dropfield)");
                }
            }

            WorkerCmd::FpgaOff => {
                if let Some(tr) = transport.as_mut() {
                    let _ = tr.fpga_off();
                    emit(&evt_tx, &ctx, WorkerEvent::SimStateChanged(None));
                    emit_log(&evt_tx, &ctx, LogLevel::Info, "已关闭 FPGA 射频模式 (fpga off)");
                }
            }

            WorkerCmd::BreakLoop => {
                if let Some(tr) = transport.as_mut() {
                    let _ = tr.break_loop();
                    let _ = tr.fpga_off();
                    emit(&evt_tx, &ctx, WorkerEvent::SimStateChanged(None));
                    emit_log(&evt_tx, &ctx, LogLevel::Warn, "已发送停止循环 / 退出模拟指令");
                }
            }

            WorkerCmd::HwReset => {
                if let Some(tr) = transport.as_mut() {
                    let _ = tr.hw_reset();
                    transport = None;
                    active_port_baud = None;
                    emit(&evt_tx, &ctx, WorkerEvent::SimStateChanged(None));
                    emit(&evt_tx, &ctx, WorkerEvent::Disconnected);
                    emit_log(&evt_tx, &ctx, LogLevel::Warn, "已发送硬件重启指令，请稍候重新扫描并连接串口");
                }
            }

            WorkerCmd::AutoSearchCard => {
                if let Some(tr) = transport.as_mut() {
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(Some("自动寻卡中 (检测高频 14A 与低频 125kHz)...".into())));
                    emit_log(&evt_tx, &ctx, LogLevel::Command, "auto search (hf 14a reader + lf em 410x reader)");

                    let mut found_any = false;
                    match tr.hf_14a_read(true, |l| emit_log(&evt_tx, &ctx, LogLevel::Device, l)) {
                        Ok(Some(card)) => {
                            found_any = true;
                            emit_log(
                                &evt_tx,
                                &ctx,
                                LogLevel::Success,
                                format!(
                                    "[高频 HF] 发现 {} | UID: {} | ATQA: {:02X} {:02X} | SAK: {:02X}",
                                    card.card_type, card.uid_hex(), card.atqa[1], card.atqa[0], card.sak
                                ),
                            );
                            emit(&evt_tx, &ctx, WorkerEvent::Hf14aResult(Some(card)));
                        }
                        Ok(None) => {
                            emit(&evt_tx, &ctx, WorkerEvent::Hf14aResult(None));
                        }
                        Err(e) => emit_log(&evt_tx, &ctx, LogLevel::Warn, format!("HF 寻卡异常: {}", e)),
                    }

                    if !found_any {
                        match tr.lf_read_adc(16384, |l| emit_log(&evt_tx, &ctx, LogLevel::Device, l)) {
                            Ok(samples) => {
                                let em = demod_em410x(&samples);
                                if let Some(ref c) = em {
                                    found_any = true;
                                    let (fc, cn) = c.wiegand26();
                                    emit_log(
                                        &evt_tx,
                                        &ctx,
                                        LogLevel::Success,
                                        format!(
                                            "[低频 LF] 发现 EM410x ID卡 | HEX: {} | 10位十进制: {} | WG26: FC={}, CN={} (RF/{})",
                                            c.hex_id(),
                                            c.dec_10digit(),
                                            fc,
                                            cn,
                                            c.clock
                                        ),
                                    );
                                }
                                emit(
                                    &evt_tx,
                                    &ctx,
                                    WorkerEvent::LfAdcResult {
                                        samples,
                                        decoded_em410x: em,
                                    },
                                );
                            }
                            Err(e) => emit_log(&evt_tx, &ctx, LogLevel::Warn, format!("LF 采样异常: {}", e)),
                        }
                    }

                    if !found_any {
                        emit_log(
                            &evt_tx,
                            &ctx,
                            LogLevel::Warn,
                            "未检测到卡片：请将高频 IC 卡放在方形天线区，或低频 ID 卡放在圆形天线区后重试",
                        );
                    }
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(None));
                }
            }

            WorkerCmd::LfReadAdc { samples, auto_demod } => {
                if let Some(tr) = transport.as_mut() {
                    emit(
                        &evt_tx,
                        &ctx,
                        WorkerEvent::Busy(Some(format!("采集低频 125kHz 波形 ({} 点)...", samples))),
                    );
                    emit_log(&evt_tx, &ctx, LogLevel::Command, format!("lf read -s {}", samples));
                    match tr.lf_read_adc(samples, |l| emit_log(&evt_tx, &ctx, LogLevel::Device, l)) {
                        Ok(wave) => {
                            let decoded = if auto_demod { demod_em410x(&wave) } else { None };
                            if let Some(ref c) = decoded {
                                let (fc, cn) = c.wiegand26();
                                emit_log(
                                    &evt_tx,
                                    &ctx,
                                    LogLevel::Success,
                                    format!(
                                        "解调成功 EM410x | HEX: {} | 10位卡号: {} | WG26: ({}, {}) | RF/{}{}",
                                        c.hex_id(),
                                        c.dec_10digit(),
                                        fc,
                                        cn,
                                        c.clock,
                                        if c.inverted { " [反相]" } else { "" }
                                    ),
                                );
                            } else if auto_demod {
                                emit_log(
                                    &evt_tx,
                                    &ctx,
                                    LogLevel::Warn,
                                    format!("已采集 {} 个 ADC 采样点，未解调出 EM410x 信号（可查看下方示波器波形）", wave.len()),
                                );
                            }
                            emit(
                                &evt_tx,
                                &ctx,
                                WorkerEvent::LfAdcResult {
                                    samples: wave,
                                    decoded_em410x: decoded,
                                },
                            );
                        }
                        Err(e) => emit_log(&evt_tx, &ctx, LogLevel::Error, e),
                    }
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(None));
                }
            }

            WorkerCmd::LfEm410xClone {
                id_40bit,
                clock,
                chip,
                verify,
            } => {
                if let Some(tr) = transport.as_mut() {
                    emit(
                        &evt_tx,
                        &ctx,
                        WorkerEvent::Busy(Some(format!("正在写入 EM410x ({:010X}) 到 {}...", id_40bit, chip.label()))),
                    );
                    emit_log(
                        &evt_tx,
                        &ctx,
                        LogLevel::Command,
                        format!("lf em 410x clone --id {:010X} --clk {} ({})", id_40bit, clock, chip.label()),
                    );
                    match tr.lf_em410x_clone(id_40bit, clock, chip, |l| {
                        emit_log(&evt_tx, &ctx, LogLevel::Device, l)
                    }) {
                        Ok(()) => {
                            emit_log(&evt_tx, &ctx, LogLevel::Success, "写入指令已发送完成");
                            if verify {
                                thread::sleep(Duration::from_millis(250));
                                emit_log(&evt_tx, &ctx, LogLevel::Info, "自动回读校验新写入的低频卡...");
                                match tr.lf_read_adc(16384, |_| {}) {
                                    Ok(wave) => {
                                        let read_back = demod_em410x(&wave);
                                        match &read_back {
                                            Some(c) if c.id_40bit == id_40bit => {
                                                emit_log(
                                                    &evt_tx,
                                                    &ctx,
                                                    LogLevel::Success,
                                                    format!("校验通过！克隆卡已成功读出相同卡号: {}", c.hex_id()),
                                                );
                                            }
                                            Some(c) => {
                                                emit_log(
                                                    &evt_tx,
                                                    &ctx,
                                                    LogLevel::Warn,
                                                    format!(
                                                        "回读卡号不一致：期望 {:010X}，实际读出 {}（请确认 T5577 卡贴紧低频天线）",
                                                        id_40bit,
                                                        c.hex_id()
                                                    ),
                                                );
                                            }
                                            None => {
                                                emit_log(
                                                    &evt_tx,
                                                    &ctx,
                                                    LogLevel::Warn,
                                                    "回读未解调出 EM410x（若刚放在方形天线写入，可按指南移到圆形天线区再读卡验证）",
                                                );
                                            }
                                        }
                                        emit(
                                            &evt_tx,
                                            &ctx,
                                            WorkerEvent::LfAdcResult {
                                                samples: wave,
                                                decoded_em410x: read_back.clone(),
                                            },
                                        );
                                        emit(
                                            &evt_tx,
                                            &ctx,
                                            WorkerEvent::LfCloneVerified {
                                                expected_id: id_40bit,
                                                read_back,
                                            },
                                        );
                                    }
                                    Err(e) => emit_log(&evt_tx, &ctx, LogLevel::Warn, format!("回读失败: {}", e)),
                                }
                            }
                        }
                        Err(e) => emit_log(&evt_tx, &ctx, LogLevel::Error, e),
                    }
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(None));
                }
            }

            WorkerCmd::LfEm410xSim { id_40bit, clock, gap } => {
                if let Some(tr) = transport.as_mut() {
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(Some("上传 EM410x 模拟波形...".into())));
                    emit_log(
                        &evt_tx,
                        &ctx,
                        LogLevel::Command,
                        format!("lf em 410x sim --id {:010X} --clk {} --gap {}", id_40bit, clock, gap),
                    );
                    match tr.lf_em410x_sim(id_40bit, clock, gap, |l| {
                        emit_log(&evt_tx, &ctx, LogLevel::Device, l)
                    }) {
                        Ok(()) => {
                            let label = format!("正在模拟 EM410x: {:010X} (RF/{})", id_40bit, clock);
                            emit_log(&evt_tx, &ctx, LogLevel::Success, format!("{} — 点击“停止模拟”或按设备实体按键退出", label));
                            emit(&evt_tx, &ctx, WorkerEvent::SimStateChanged(Some(label)));
                        }
                        Err(e) => emit_log(&evt_tx, &ctx, LogLevel::Error, e),
                    }
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(None));
                }
            }

            WorkerCmd::LfT55xxWriteBlock {
                blockno,
                data,
                pwd,
                use_pwd,
                page1,
                test_mode,
            } => {
                if let Some(tr) = transport.as_mut() {
                    emit(
                        &evt_tx,
                        &ctx,
                        WorkerEvent::Busy(Some(format!("写入 T5577 Page {} Block {}...", u8::from(page1), blockno))),
                    );
                    emit_log(
                        &evt_tx,
                        &ctx,
                        LogLevel::Command,
                        format!("lf t55xx write -b {} -d {:08X}{}", blockno, data, if use_pwd { format!(" -p {:08X}", pwd) } else { String::new() }),
                    );
                    match tr.lf_t55xx_write_block(blockno, data, pwd, use_pwd, page1, test_mode, |l| {
                        emit_log(&evt_tx, &ctx, LogLevel::Device, l)
                    }) {
                        Ok(()) => emit_log(
                            &evt_tx,
                            &ctx,
                            LogLevel::Success,
                            format!("T5577 Page {} Block {} 写入完成 ({:08X})", u8::from(page1), blockno, data),
                        ),
                        Err(e) => emit_log(&evt_tx, &ctx, LogLevel::Error, e),
                    }
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(None));
                }
            }

            WorkerCmd::LfT55xxReadBlockWave {
                blockno,
                page,
                pwd,
                use_pwd,
            } => {
                if let Some(tr) = transport.as_mut() {
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(Some(format!("读取 T5577 Block {} 波形...", blockno))));
                    match tr.lf_t55xx_read_block_wave(blockno, page, pwd, use_pwd, |l| {
                        emit_log(&evt_tx, &ctx, LogLevel::Device, l)
                    }) {
                        Ok(samples) => {
                            emit_log(
                                &evt_tx,
                                &ctx,
                                LogLevel::Success,
                                format!("已获取 T5577 Page {} Block {} 响应波形 ({} 采样点)", page, blockno, samples.len()),
                            );
                            emit(
                                &evt_tx,
                                &ctx,
                                WorkerEvent::LfAdcResult {
                                    samples,
                                    decoded_em410x: None,
                                },
                            );
                        }
                        Err(e) => emit_log(&evt_tx, &ctx, LogLevel::Error, e),
                    }
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(None));
                }
            }

            WorkerCmd::LfT55xxWakeup { pwd } => {
                if let Some(tr) = transport.as_mut() {
                    match tr.lf_t55xx_wakeup(pwd) {
                        Ok(()) => emit_log(
                            &evt_tx,
                            &ctx,
                            LogLevel::Success,
                            format!("已发送 T5577 唤醒密码 ({:08X})", pwd),
                        ),
                        Err(e) => emit_log(&evt_tx, &ctx, LogLevel::Error, e),
                    }
                }
            }

            WorkerCmd::LfT55xxWipe { pwd, use_pwd, q5 } => {
                if let Some(tr) = transport.as_mut() {
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(Some("正在擦除重置 T5577...".into())));
                    emit_log(&evt_tx, &ctx, LogLevel::Command, if q5 { "lf t55xx wipe --q5" } else { "lf t55xx wipe" });
                    match tr.lf_t55xx_wipe(pwd, use_pwd, q5, |l| emit_log(&evt_tx, &ctx, LogLevel::Device, l)) {
                        Ok(()) => emit_log(&evt_tx, &ctx, LogLevel::Success, "T5577 已擦除并恢复出厂默认配置块"),
                        Err(e) => emit_log(&evt_tx, &ctx, LogLevel::Error, e),
                    }
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(None));
                }
            }

            WorkerCmd::Hf14aRead { probe_magic } => {
                if let Some(tr) = transport.as_mut() {
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(Some("正在读取高频 ISO14443A 卡片...".into())));
                    emit_log(&evt_tx, &ctx, LogLevel::Command, "hf 14a reader");
                    match tr.hf_14a_read(probe_magic, |l| emit_log(&evt_tx, &ctx, LogLevel::Device, l)) {
                        Ok(Some(card)) => {
                            let magic_str = if card.magic_labels.is_empty() {
                                "无 Magic 后门".to_string()
                            } else {
                                card.magic_labels.join(", ")
                            };
                            emit_log(
                                &evt_tx,
                                &ctx,
                                LogLevel::Success,
                                format!(
                                    "寻卡成功 | UID: {} | ATQA: {:02X} {:02X} | SAK: {:02X} | {} | {}",
                                    card.uid_hex(),
                                    card.atqa[1],
                                    card.atqa[0],
                                    card.sak,
                                    card.card_type,
                                    magic_str
                                ),
                            );
                            emit(&evt_tx, &ctx, WorkerEvent::Hf14aResult(Some(card)));
                        }
                        Ok(None) => {
                            emit_log(&evt_tx, &ctx, LogLevel::Warn, "未检测到 ISO14443A 卡片（请将 IC 卡放置在方形高频天线区）");
                            emit(&evt_tx, &ctx, WorkerEvent::Hf14aResult(None));
                        }
                        Err(e) => emit_log(&evt_tx, &ctx, LogLevel::Error, e),
                    }
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(None));
                }
            }

            WorkerCmd::Hf14aRaw { tx_bytes, opts } => {
                if let Some(tr) = transport.as_mut() {
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(Some("发送 ISO14443A 原始帧...".into())));
                    emit_log(
                        &evt_tx,
                        &ctx,
                        LogLevel::Command,
                        format!("hf 14a raw {}", format_hex_spaced(&tx_bytes)),
                    );
                    match tr.hf_14a_raw(&tx_bytes, &opts, |l| emit_log(&evt_tx, &ctx, LogLevel::Device, l)) {
                        Ok(rx) => {
                            emit_log(
                                &evt_tx,
                                &ctx,
                                LogLevel::Success,
                                format!("卡片响应 ({} 字节): {}", rx.len(), format_hex_spaced(&rx)),
                            );
                            emit(&evt_tx, &ctx, WorkerEvent::Hf14aRawResult(rx));
                        }
                        Err(e) => emit_log(&evt_tx, &ctx, LogLevel::Error, e),
                    }
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(None));
                }
            }

            WorkerCmd::Hf14aSim { tagtype, uid } => {
                if let Some(tr) = transport.as_mut() {
                    emit_log(
                        &evt_tx,
                        &ctx,
                        LogLevel::Command,
                        format!("hf 14a sim -t {} -u {}", tagtype, format_hex_compact(&uid)),
                    );
                    match tr.hf_14a_sim(tagtype, &uid) {
                        Ok(()) => {
                            let label = format!("正在模拟 HF 14A (Type {}) UID: {}", tagtype, format_hex_spaced(&uid));
                            emit_log(&evt_tx, &ctx, LogLevel::Success, format!("{} — 点击“停止模拟”或按实体键退出", label));
                            emit(&evt_tx, &ctx, WorkerEvent::SimStateChanged(Some(label)));
                        }
                        Err(e) => emit_log(&evt_tx, &ctx, LogLevel::Error, e),
                    }
                }
            }

            WorkerCmd::HfMfScanAndDump {
                size,
                keys,
                magic_gen1a_fast,
            } => {
                if let Some(tr) = transport.as_mut() {
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(Some("正在扫描并读取 MIFARE Classic 全卡数据...".into())));
                    let uid_hex = tr
                        .hf_14a_read(false, |_| {})
                        .ok()
                        .flatten()
                        .map(|c| c.uid_compact())
                        .unwrap_or_default();

                    let mut dump = MifareDump::empty(size, uid_hex);
                    let total_sectors = size.sector_count();

                    if magic_gen1a_fast {
                        emit_log(&evt_tx, &ctx, LogLevel::Command, "hf mf cdump (Magic Gen1a 后门免密全卡读取)");
                        let total_blocks = size.total_blocks();
                        let mut read_ok = 0usize;
                        for s in 0..total_sectors {
                            if cancel_flag.load(Ordering::SeqCst) {
                                emit_log(&evt_tx, &ctx, LogLevel::Warn, "用户中止了读取任务");
                                break;
                            }
                            let first = sector_first_block(s);
                            let cnt = sector_block_count(s);
                            for offset in 0..cnt {
                                let b = first + offset;
                                emit(
                                    &evt_tx,
                                    &ctx,
                                    WorkerEvent::Progress(Some((
                                        (b as f32 + 1.0) / total_blocks as f32,
                                        format!("Gen1a 后门读取 扇区 {} / 块 {}...", s, b),
                                    ))),
                                );
                                match tr.hf_mf_cget_block(b) {
                                    Ok(data) => {
                                        if offset == cnt - 1 {
                                            dump.sectors[s as usize].key_a = Some(data[0..6].try_into().unwrap());
                                            dump.sectors[s as usize].key_b = Some(data[10..16].try_into().unwrap());
                                        }
                                        dump.sectors[s as usize].blocks[offset as usize] = Some(data);
                                        read_ok += 1;
                                    }
                                    Err(e) => {
                                        emit_log(&evt_tx, &ctx, LogLevel::Warn, e);
                                        break;
                                    }
                                }
                            }
                        }
                        emit_log(
                            &evt_tx,
                            &ctx,
                            if read_ok == total_blocks { LogLevel::Success } else { LogLevel::Warn },
                            format!("Magic Gen1a 读取结束：成功 {}/{} 块", read_ok, total_blocks),
                        );
                    } else {
                        emit_log(
                            &evt_tx,
                            &ctx,
                            LogLevel::Command,
                            format!("hf mf chk + dump ({} 扇区, 字典 {} 个密钥)", total_sectors, keys.len()),
                        );
                        for s in 0..total_sectors {
                            if cancel_flag.load(Ordering::SeqCst) {
                                emit_log(&evt_tx, &ctx, LogLevel::Warn, "用户中止了扫描任务");
                                break;
                            }
                            let trailer = sector_trailer_block(s);
                            let first = sector_first_block(s);
                            let cnt = sector_block_count(s);

                            emit(
                                &evt_tx,
                                &ctx,
                                WorkerEvent::Progress(Some((
                                    s as f32 / total_sectors as f32,
                                    format!("扫描扇区 {}/{} 密钥 A/B...", s + 1, total_sectors),
                                ))),
                            );

                            let key_a = tr.hf_mf_check_keys(trailer, MF_KEY_A, &keys).ok().flatten();
                            let key_b = tr.hf_mf_check_keys(trailer, MF_KEY_B, &keys).ok().flatten();
                            dump.sectors[s as usize].key_a = key_a;
                            dump.sectors[s as usize].key_b = key_b;

                            if key_a.is_none() && key_b.is_none() {
                                emit_log(
                                    &evt_tx,
                                    &ctx,
                                    LogLevel::Warn,
                                    format!("扇区 {:02}: 字典未命中密钥（非默认加密扇区）", s),
                                );
                                continue;
                            }

                            for offset in 0..cnt {
                                let b = first + offset;
                                let mut block_data = None;
                                if let Some(ka) = key_a {
                                    if let Ok(d) = tr.hf_mf_read_block(b, MF_KEY_A, ka) {
                                        block_data = Some(d);
                                    }
                                }
                                if block_data.is_none() {
                                    if let Some(kb) = key_b {
                                        if let Ok(d) = tr.hf_mf_read_block(b, MF_KEY_B, kb) {
                                            block_data = Some(d);
                                        }
                                    }
                                }
                                if let Some(mut d) = block_data {
                                    // Fill recovered keys into sector trailer display
                                    if offset == cnt - 1 {
                                        if let Some(ka) = key_a {
                                            d[0..6].copy_from_slice(&ka);
                                        }
                                        if let Some(kb) = key_b {
                                            d[10..16].copy_from_slice(&kb);
                                        }
                                    }
                                    dump.sectors[s as usize].blocks[offset as usize] = Some(d);
                                }
                            }
                        }

                        let _ = tr.hf_drop_field();
                        emit_log(
                            &evt_tx,
                            &ctx,
                            LogLevel::Success,
                            format!(
                                "MIFARE 扫描读取完成：命中 {}/{} 密钥，读取 {}/{} 块",
                                dump.found_key_count(),
                                total_sectors as usize * 2,
                                dump.populated_block_count(),
                                size.total_blocks()
                            ),
                        );
                    }

                    emit(&evt_tx, &ctx, WorkerEvent::Progress(None));
                    emit(&evt_tx, &ctx, WorkerEvent::HfMfDumpResult(dump));
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(None));
                }
            }

            WorkerCmd::HfMfReadBlock {
                blockno,
                key_type,
                key,
                magic_gen1a,
            } => {
                if let Some(tr) = transport.as_mut() {
                    let res = if magic_gen1a {
                        tr.hf_mf_cget_block(blockno)
                    } else {
                        tr.hf_mf_read_block(blockno, key_type, key)
                    };
                    match res {
                        Ok(data) => {
                            emit_log(
                                &evt_tx,
                                &ctx,
                                LogLevel::Success,
                                format!("读取块 {}: {}", blockno, format_hex_spaced(&data)),
                            );
                            emit(&evt_tx, &ctx, WorkerEvent::HfMfSingleBlockResult { blockno, data });
                        }
                        Err(e) => emit_log(&evt_tx, &ctx, LogLevel::Error, e),
                    }
                }
            }

            WorkerCmd::HfMfWriteBlock {
                blockno,
                key_type,
                key,
                data,
                magic_gen1a,
            } => {
                if let Some(tr) = transport.as_mut() {
                    let res = if magic_gen1a {
                        tr.hf_mf_cset_block(blockno, data, false)
                    } else {
                        tr.hf_mf_write_block(blockno, key_type, key, data)
                    };
                    match res {
                        Ok(()) => emit_log(
                            &evt_tx,
                            &ctx,
                            LogLevel::Success,
                            format!("写入块 {} 成功: {}", blockno, format_hex_spaced(&data)),
                        ),
                        Err(e) => emit_log(&evt_tx, &ctx, LogLevel::Error, e),
                    }
                }
            }

            WorkerCmd::HfMfWriteFullDump {
                dump,
                magic_gen1a,
                write_block0,
            } => {
                if let Some(tr) = transport.as_mut() {
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(Some("正在将 Dump 写入目标 MIFARE 卡片...".into())));
                    let total_blocks = dump.size.total_blocks();
                    let mut ok_cnt = 0usize;
                    let mut fail_cnt = 0usize;

                    if write_block0
                        && dump
                            .sectors
                            .first()
                            .and_then(|s| s.blocks.first().copied().flatten())
                            .is_none()
                    {
                        emit_log(
                            &evt_tx,
                            &ctx,
                            LogLevel::Warn,
                            "提示：当前 Dump 不包含块 0（扇区 0 未读取），本次写入不会改写目标卡 UID；请使用上方「写入新 UID」单独修改卡号",
                        );
                    }

                    for sec in &dump.sectors {
                        if cancel_flag.load(Ordering::SeqCst) {
                            emit_log(&evt_tx, &ctx, LogLevel::Warn, "用户中止了写入任务");
                            break;
                        }
                        let first = sector_first_block(sec.sector);
                        for (idx, blk_opt) in sec.blocks.iter().enumerate() {
                            let blockno = first + idx as u8;
                            if blockno == 0 && !write_block0 {
                                continue;
                            }
                            let Some(mut data) = *blk_opt else {
                                continue;
                            };
                            if idx == sec.blocks.len() - 1 {
                                if let Some(ka) = sec.key_a {
                                    data[0..6].copy_from_slice(&ka);
                                }
                                if let Some(kb) = sec.key_b {
                                    data[10..16].copy_from_slice(&kb);
                                }
                            }
                            emit(
                                &evt_tx,
                                &ctx,
                                WorkerEvent::Progress(Some((
                                    (blockno as f32 + 1.0) / total_blocks as f32,
                                    format!("写入 扇区 {} / 块 {}...", sec.sector, blockno),
                                ))),
                            );

                            let res = if magic_gen1a {
                                tr.hf_mf_cset_block(blockno, data, false)
                            } else {
                                // Try default FFFFFFFFFFFF first, then dump's key A / B (supports CUID Block 0!)
                                let default_key = [0xFF; 6];
                                let auth_res = tr
                                    .hf_mf_write_block(blockno, MF_KEY_A, default_key, data)
                                    .or_else(|_| {
                                        tr.hf_mf_write_block(blockno, MF_KEY_B, default_key, data)
                                    })
                                    .or_else(|_| {
                                        if let Some(ka) = sec.key_a {
                                            tr.hf_mf_write_block(blockno, MF_KEY_A, ka, data)
                                        } else {
                                            Err("无 Key A".into())
                                        }
                                    })
                                    .or_else(|_| {
                                        if let Some(kb) = sec.key_b {
                                            tr.hf_mf_write_block(blockno, MF_KEY_B, kb, data)
                                        } else {
                                            Err("无 Key B".into())
                                        }
                                    });
                                if blockno == 0 && auth_res.is_err() {
                                    tr.hf_mf_cset_block(0, data, false)
                                } else {
                                    auth_res
                                }
                            };

                            match res {
                                Ok(()) => ok_cnt += 1,
                                Err(_) => fail_cnt += 1,
                            }
                        }
                    }

                    let _ = tr.hf_drop_field();
                    emit(&evt_tx, &ctx, WorkerEvent::Progress(None));
                    emit_log(
                        &evt_tx,
                        &ctx,
                        if fail_cnt == 0 { LogLevel::Success } else { LogLevel::Warn },
                        format!("全卡写入完成：成功 {} 块，失败 {} 块", ok_cnt, fail_cnt),
                    );
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(None));
                }
            }

            WorkerCmd::HfMfChangeUid {
                uid4,
                atqa,
                sak,
                mode,
                sector0_key,
            } => {
                if let Some(tr) = transport.as_mut() {
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(Some("正在修改卡片 UID...".into())));
                    let block0 = build_magic_block0(uid4, sak, atqa);
                    let default_key = [0xFFu8; 6];

                    let write_cuid = |tr: &mut Pm3Transport| -> Result<(), String> {
                        tr.hf_mf_write_block(0, MF_KEY_A, sector0_key, block0)
                            .or_else(|_| tr.hf_mf_write_block(0, MF_KEY_B, sector0_key, block0))
                            .or_else(|_| {
                                if sector0_key != default_key {
                                    tr.hf_mf_write_block(0, MF_KEY_A, default_key, block0)
                                        .or_else(|_| {
                                            tr.hf_mf_write_block(0, MF_KEY_B, default_key, block0)
                                        })
                                } else {
                                    Err("CUID 认证写入块 0 失败".into())
                                }
                            })
                    };

                    let (write_res, used_label) = match mode {
                        UidWriteMode::Gen3 => {
                            emit_log(
                                &evt_tx,
                                &ctx,
                                LogLevel::Command,
                                format!("hf mf gen3uid -u {}", format_hex_compact(&uid4)),
                            );
                            (tr.hf_mf_gen3_set_uid(&uid4), "Gen3 APDU")
                        }
                        UidWriteMode::Gen1a => {
                            emit_log(
                                &evt_tx,
                                &ctx,
                                LogLevel::Command,
                                format!("hf mf csetblk --blk 0 -d {}", format_hex_compact(&block0)),
                            );
                            (tr.hf_mf_cset_block(0, block0, false), "UID Gen1a 后门")
                        }
                        UidWriteMode::Cuid => {
                            emit_log(
                                &evt_tx,
                                &ctx,
                                LogLevel::Command,
                                format!(
                                    "hf mf wrbl --blk 0 -k {} -d {}",
                                    format_hex_compact(&sector0_key),
                                    format_hex_compact(&block0)
                                ),
                            );
                            (write_cuid(tr), "CUID / Gen2 认证直写")
                        }
                        UidWriteMode::Auto => {
                            emit_log(
                                &evt_tx,
                                &ctx,
                                LogLevel::Command,
                                format!(
                                    "auto uid write (Gen1a -> CUID) --blk 0 -d {}",
                                    format_hex_compact(&block0)
                                ),
                            );
                            match tr.hf_mf_cset_block(0, block0, false) {
                                Ok(()) => (Ok(()), "UID Gen1a 后门"),
                                Err(_) => {
                                    emit_log(
                                        &evt_tx,
                                        &ctx,
                                        LogLevel::Info,
                                        "Gen1a 后门未响应，自动切换为 CUID (Gen2) 普通认证直写块 0...",
                                    );
                                    (write_cuid(tr), "CUID / Gen2 认证直写")
                                }
                            }
                        }
                    };

                    let _ = tr.hf_drop_field();
                    thread::sleep(Duration::from_millis(45));

                    match write_res {
                        Ok(()) => match tr.hf_14a_read(true, |_| {}) {
                            Ok(Some(card)) => {
                                let matched = card.uid.as_slice() == uid4.as_slice();
                                let actual = card.uid_hex();
                                emit(&evt_tx, &ctx, WorkerEvent::Hf14aResult(Some(card)));
                                if matched {
                                    emit_log(
                                        &evt_tx,
                                        &ctx,
                                        LogLevel::Success,
                                        format!(
                                            "UID 改写并校验通过 ({})！当前卡号：{}",
                                            used_label,
                                            format_hex_spaced(&uid4)
                                        ),
                                    );
                                } else {
                                    emit_log(
                                        &evt_tx,
                                        &ctx,
                                        LogLevel::Error,
                                        format!(
                                            "写入指令已发送但 UID 未改变（当前仍为 {}，目标 {}）：该卡可能为不可改号的普通 IC 卡，请换用 UID / CUID / FUID 空白卡",
                                            actual,
                                            format_hex_spaced(&uid4)
                                        ),
                                    );
                                }
                            }
                            _ => {
                                emit_log(
                                    &evt_tx,
                                    &ctx,
                                    LogLevel::Warn,
                                    format!(
                                        "写入完成 ({})，但回读卡片失败，请点「寻卡读取」确认新 UID",
                                        used_label
                                    ),
                                );
                            }
                        },
                        Err(e) => {
                            if let Ok(Some(card)) = tr.hf_14a_read(true, |_| {}) {
                                emit(&evt_tx, &ctx, WorkerEvent::Hf14aResult(Some(card)));
                            }
                            emit_log(
                                &evt_tx,
                                &ctx,
                                LogLevel::Error,
                                format!(
                                    "UID 改写失败 ({}): {}（请确认空白卡为可改号 UID/CUID 卡，且扇区 0 密钥正确）",
                                    used_label, e
                                ),
                            );
                        }
                    }
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(None));
                }
            }

            WorkerCmd::RunConsoleCommand {
                cmd_line,
                use_external_pm3,
                pm3_binary_path,
            } => {
                let trimmed = cmd_line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                emit_log(&evt_tx, &ctx, LogLevel::Command, trimmed);

                if use_external_pm3 {
                    // Temporarily release serial port so external `pm3` CLI can access it cleanly
                    let saved = active_port_baud.clone();
                    let port_arg = saved
                        .as_ref()
                        .map(|(p, _)| p.clone())
                        .unwrap_or_default();
                    if transport.is_some() {
                        transport = None;
                        thread::sleep(Duration::from_millis(80));
                    }

                    emit(
                        &evt_tx,
                        &ctx,
                        WorkerEvent::Busy(Some(format!("外部 pm3 CLI 执行: {}...", trimmed))),
                    );

                    let mut proc = Command::new(&pm3_binary_path);
                    if !port_arg.is_empty() {
                        proc.arg("-p").arg(&port_arg);
                    }
                    proc.arg("-c").arg(trimmed);

                    match proc.output() {
                        Ok(out) => {
                            let stdout = String::from_utf8_lossy(&out.stdout);
                            let stderr = String::from_utf8_lossy(&out.stderr);
                            for line in stdout.lines() {
                                emit_log(
                                    &evt_tx,
                                    &ctx,
                                    LogLevel::Device,
                                    crate::protocol::strip_ansi_codes(line),
                                );
                            }
                            for line in stderr.lines() {
                                if !line.trim().is_empty() {
                                    emit_log(
                                        &evt_tx,
                                        &ctx,
                                        LogLevel::Warn,
                                        crate::protocol::strip_ansi_codes(line),
                                    );
                                }
                            }
                        }
                        Err(e) => {
                            emit_log(
                                &evt_tx,
                                &ctx,
                                LogLevel::Error,
                                format!("无法启动外部 pm3 程序 ({}): {}", pm3_binary_path, e),
                            );
                        }
                    }

                    // Automatically re-open our native transport handle
                    if let Some((p, b)) = saved {
                        thread::sleep(Duration::from_millis(120));
                        if let Ok(tr) = Pm3Transport::open(&p, b) {
                            transport = Some(tr);
                        } else {
                            emit_log(&evt_tx, &ctx, LogLevel::Warn, "外部命令结束后自动重连串口失败，请手动重新连接");
                            emit(&evt_tx, &ctx, WorkerEvent::Disconnected);
                        }
                    }
                    emit(&evt_tx, &ctx, WorkerEvent::Busy(None));
                } else {
                    // Built-in native command interpreter (no external `pm3` needed!)
                    run_native_repl_command(trimmed, transport.as_mut(), &evt_tx, &ctx);
                }
            }
        }
    }
}

fn run_native_repl_command(
    line: &str,
    transport: Option<&mut Pm3Transport>,
    evt_tx: &Sender<WorkerEvent>,
    ctx: &NotifyFn,
) {
    let lower = line.to_ascii_lowercase();
    let tokens: Vec<&str> = lower.split_whitespace().collect();

    if tokens.is_empty() || tokens[0] == "help" {
        emit_log(
            evt_tx,
            ctx,
            LogLevel::Info,
            "内置原生命令 (无需安装 pm3 CLI)：hw ping | hw version | hw status | hw tune | hw reset | lf read [samples] | lf search | lf em 410x reader | lf em 410x clone <10位HEX> | lf t55xx wipe | hf 14a reader | hf 14a raw <HEX> | hf dropfield | fpga off",
        );
        return;
    }

    let Some(tr) = transport else {
        emit_log(evt_tx, ctx, LogLevel::Warn, "设备未连接，请先在顶部选择串口并点击“连接”。");
        return;
    };

    emit(evt_tx, ctx, WorkerEvent::Busy(Some(format!("执行 {}...", line))));
    match tokens.as_slice() {
        ["hw", "ping"] => match tr.ping() {
            Ok(ms) => {
                emit(evt_tx, ctx, WorkerEvent::PingResult(ms));
                emit_log(evt_tx, ctx, LogLevel::Success, format!("Ping 成功: {:.2} ms", ms));
            }
            Err(e) => emit_log(evt_tx, ctx, LogLevel::Error, e),
        },
        ["hw", "version"] => match tr.version() {
            Ok(v) => {
                for l in v.full_text.lines() {
                    emit_log(evt_tx, ctx, LogLevel::Device, l);
                }
                emit(evt_tx, ctx, WorkerEvent::VersionResult(v));
            }
            Err(e) => emit_log(evt_tx, ctx, LogLevel::Error, e),
        },
        ["hw", "status"] => {
            if let Err(e) = tr.hw_status(|l| emit_log(evt_tx, ctx, LogLevel::Device, l)) {
                emit_log(evt_tx, ctx, LogLevel::Error, e);
            }
        }
        ["hw", "tune"] => match tr.hw_tune(|l| emit_log(evt_tx, ctx, LogLevel::Device, l)) {
            Ok(r) => {
                emit_log(
                    evt_tx,
                    ctx,
                    LogLevel::Success,
                    format!(
                        "LF125={:.2}V | LF134={:.2}V | Peak={:.2}V @ {:.2}kHz | HF={:.2}V",
                        r.v_lf125_v, r.v_lf134_v, r.peak_v, r.peak_freq_khz, r.v_hf_v
                    ),
                );
                emit(evt_tx, ctx, WorkerEvent::TuneResult(r));
            }
            Err(e) => emit_log(evt_tx, ctx, LogLevel::Error, e),
        },
        ["hf", "dropfield"] => {
            let _ = tr.hf_drop_field();
            emit_log(evt_tx, ctx, LogLevel::Info, "HF 场已关闭");
        }
        ["fpga", "off"] | ["hw", "fpgaoff"] => {
            let _ = tr.fpga_off();
            emit_log(evt_tx, ctx, LogLevel::Info, "FPGA 已关闭");
        }
        ["hf", "14a", "reader"] | ["hf", "search"] => {
            match tr.hf_14a_read(true, |l| emit_log(evt_tx, ctx, LogLevel::Device, l)) {
                Ok(Some(c)) => {
                    emit_log(
                        evt_tx,
                        ctx,
                        LogLevel::Success,
                        format!("UID: {} | ATQA: {:02X}{:02X} | SAK: {:02X} | {}", c.uid_hex(), c.atqa[1], c.atqa[0], c.sak, c.card_type),
                    );
                    emit(evt_tx, ctx, WorkerEvent::Hf14aResult(Some(c)));
                }
                Ok(None) => emit_log(evt_tx, ctx, LogLevel::Warn, "未检测到 ISO14443A 卡片"),
                Err(e) => emit_log(evt_tx, ctx, LogLevel::Error, e),
            }
        }
        ["hf", "14a", "raw", rest @ ..] => {
            let hex = rest.join("");
            match crate::rfid::parse_hex_bytes(&hex) {
                Ok(bytes) => match tr.hf_14a_raw(&bytes, &Raw14aOptions::default(), |l| {
                    emit_log(evt_tx, ctx, LogLevel::Device, l)
                }) {
                    Ok(rx) => {
                        emit_log(evt_tx, ctx, LogLevel::Success, format!("RX: {}", format_hex_spaced(&rx)));
                        emit(evt_tx, ctx, WorkerEvent::Hf14aRawResult(rx));
                    }
                    Err(e) => emit_log(evt_tx, ctx, LogLevel::Error, e),
                },
                Err(e) => emit_log(evt_tx, ctx, LogLevel::Error, e),
            }
        }
        ["lf", "read"] | ["lf", "search"] | ["lf", "em", "410x", "reader"] => {
            match tr.lf_read_adc(16384, |l| emit_log(evt_tx, ctx, LogLevel::Device, l)) {
                Ok(wave) => {
                    let em = demod_em410x(&wave);
                    if let Some(ref c) = em {
                        emit_log(
                            evt_tx,
                            ctx,
                            LogLevel::Success,
                            format!("EM410x ID: {} (10D: {}, RF/{})", c.hex_id(), c.dec_10digit(), c.clock),
                        );
                    } else {
                        emit_log(evt_tx, ctx, LogLevel::Warn, "未解调出 EM410x 卡号（波形已更新到低频示波器）");
                    }
                    emit(
                        evt_tx,
                        ctx,
                        WorkerEvent::LfAdcResult {
                            samples: wave,
                            decoded_em410x: em,
                        },
                    );
                }
                Err(e) => emit_log(evt_tx, ctx, LogLevel::Error, e),
            }
        }
        ["lf", "read", n] => {
            let samples = n.parse::<u32>().unwrap_or(16384);
            match tr.lf_read_adc(samples, |l| emit_log(evt_tx, ctx, LogLevel::Device, l)) {
                Ok(wave) => {
                    let em = demod_em410x(&wave);
                    emit_log(evt_tx, ctx, LogLevel::Success, format!("采集 {} 点完成", wave.len()));
                    emit(
                        evt_tx,
                        ctx,
                        WorkerEvent::LfAdcResult {
                            samples: wave,
                            decoded_em410x: em,
                        },
                    );
                }
                Err(e) => emit_log(evt_tx, ctx, LogLevel::Error, e),
            }
        }
        ["lf", "em", "410x", "clone", id_str] => {
            match crate::rfid::em410x::parse_em410x_id(id_str) {
                Ok(id) => match tr.lf_em410x_clone(id, 64, LfCloneChip::T55x7, |l| {
                    emit_log(evt_tx, ctx, LogLevel::Device, l)
                }) {
                    Ok(()) => emit_log(evt_tx, ctx, LogLevel::Success, format!("EM410x {:010X} 写入 T5577 完成", id)),
                    Err(e) => emit_log(evt_tx, ctx, LogLevel::Error, e),
                },
                Err(e) => emit_log(evt_tx, ctx, LogLevel::Error, e),
            }
        }
        ["lf", "t55xx", "wipe"] => {
            match tr.lf_t55xx_wipe(0, false, false, |l| emit_log(evt_tx, ctx, LogLevel::Device, l)) {
                Ok(()) => emit_log(evt_tx, ctx, LogLevel::Success, "T5577 擦除重置完成"),
                Err(e) => emit_log(evt_tx, ctx, LogLevel::Error, e),
            }
        }
        _ => {
            emit_log(
                evt_tx,
                ctx,
                LogLevel::Warn,
                format!(
                    "内置原生解释器暂未收录 `{}`。输入 `help` 查看原生命令列表，或勾选“使用外部 pm3 CLI”执行完整 Iceman 命令行。",
                    line
                ),
            );
        }
    }
    emit(evt_tx, ctx, WorkerEvent::Busy(None));
}
