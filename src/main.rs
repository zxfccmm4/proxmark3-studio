#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! Proxmark3 Studio (CoilDesk) — Pure Rust Native Cross-Platform Desktop Studio.
//!
//! Uses `tao` + `wry` (macOS WKWebView / Linux WebKitGTK / Windows WebView2) + `muda` on macOS
//! (native Edit menu for Cmd+C/V/X/A) with zero Node.js or external CDN dependencies.
//! All hardware communication runs through our native Rust PM3a/PM3b/OLD USB CDC protocol engine.

mod protocol;
mod rfid;
mod worker;

use std::path::PathBuf;

use chrono::Local;
#[cfg(target_os = "macos")]
use muda::{Menu, PredefinedMenuItem, Submenu};
use serde::{Deserialize, Serialize};
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
#[cfg(target_os = "linux")]
use tao::platform::unix::WindowExtUnix;
use tao::window::WindowBuilder;
use wry::WebViewBuilder;
#[cfg(target_os = "linux")]
use wry::WebViewBuilderExtUnix;

use crate::protocol::commands::{LfCloneChip, Raw14aOptions};
use crate::rfid::em410x::{parse_em410x_id, Em410xCard};
use crate::rfid::mifare::{build_key_list, MifareCardSize, MifareDump};
use crate::rfid::parse_hex_bytes;
use crate::worker::{LogEntry, LogLevel, UidWriteMode, WorkerCmd, WorkerEvent, WorkerHandle};

const EMBEDDED_UI_HTML: &str = include_str!("../ui/index.html");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedCardEntry {
    pub name: String,
    pub saved_at: String,
    pub kind: SavedCardKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data")]
pub enum SavedCardKind {
    Em410x(Em410xCard),
    Mifare(MifareDump),
}

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", content = "args")]
enum UiRequest {
    Ready,
    ScanPorts,
    Connect { port: String, baud: u32 },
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
    CancelTask,
    AutoSearchCard,
    LfReadAdc { samples: u32, auto_demod: bool },
    LfEm410xClone {
        id_hex: String,
        clock: u8,
        chip: LfCloneChip,
        verify: bool,
    },
    LfEm410xSim {
        id_hex: String,
        clock: u8,
        gap: u8,
    },
    LfT55xxWriteBlock {
        blockno: u8,
        data_hex: String,
        pwd_hex: String,
        use_pwd: bool,
        page1: bool,
        test_mode: bool,
    },
    LfT55xxReadBlockWave {
        blockno: u8,
        page: u8,
        pwd_hex: String,
        use_pwd: bool,
    },
    LfT55xxWakeup { pwd_hex: String },
    LfT55xxWipe {
        pwd_hex: String,
        use_pwd: bool,
        q5: bool,
    },
    Hf14aRead { probe_magic: bool },
    Hf14aRaw { hex: String, opts: Raw14aOptions },
    Hf14aSim { tagtype: u8, uid_hex: String },
    HfMfScanAndDump {
        size: MifareCardSize,
        custom_keys: String,
        magic_gen1a_fast: bool,
    },
    HfMfReadBlock {
        blockno: u8,
        key_type: u8,
        key_hex: String,
        magic_gen1a: bool,
    },
    HfMfWriteBlock {
        blockno: u8,
        key_type: u8,
        key_hex: String,
        data_hex: String,
        magic_gen1a: bool,
    },
    HfMfWriteFullDump {
        dump: MifareDump,
        magic_gen1a: bool,
        write_block0: bool,
    },
    HfMfChangeUid {
        uid_hex: String,
        atqa_hex: String,
        sak_hex: String,
        #[serde(default)]
        mode: String,
        #[serde(default)]
        sector0_key_hex: String,
    },
    VaultSaveEm410x { name: String, card: Em410xCard },
    VaultSaveMifare { name: String, dump: MifareDump },
    VaultRename { index: usize, name: String },
    VaultDelete { index: usize },
    ExportDump { format: String, dump: MifareDump },
    ImportDump,
    RunConsoleCommand {
        cmd_line: String,
        use_external_pm3: bool,
        pm3_binary_path: String,
    },
}

#[derive(Debug, Serialize)]
#[serde(tag = "type", content = "payload")]
enum HostEvent {
    InitState {
        vault_path: String,
        vault_cards: Vec<SavedCardEntry>,
        detected_pm3_cli: Option<String>,
        default_key_count: usize,
    },
    VaultUpdated(Vec<SavedCardEntry>),
    DumpImported(MifareDump),
    LocalLog(LogEntry),
}

#[derive(Debug)]
enum UserEvent {
    WorkerReady,
    IpcMessage(String),
}

fn main() {
    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy_worker = event_loop.create_proxy();
    let proxy_ipc = event_loop.create_proxy();

    // Native macOS menu bar (preserves Cmd+C / Cmd+V / Cmd+X / Cmd+A / Cmd+Z / Cmd+Q inside WKWebView)
    #[cfg(target_os = "macos")]
    let _menu_bar = {
        let menu_bar = build_native_menu();
        menu_bar.init_for_nsapp();
        menu_bar
    };

    let window = WindowBuilder::new()
        .with_title("Proxmark3 Studio — CoilDesk")
        .with_inner_size(LogicalSize::new(1280.0, 840.0))
        .with_min_inner_size(LogicalSize::new(980.0, 680.0))
        .build(&event_loop)
        .expect("Failed to create application window");

    let webview_builder = WebViewBuilder::new()
        .with_html(EMBEDDED_UI_HTML)
        .with_ipc_handler(move |req| {
            let _ = proxy_ipc.send_event(UserEvent::IpcMessage(req.body().to_string()));
        });

    #[cfg(target_os = "linux")]
    let webview = webview_builder
        .build_gtk(
            window
                .default_vbox()
                .expect("Failed to obtain GTK vbox for WebView"),
        )
        .expect("Failed to create WebKitGTK WebView");

    #[cfg(not(target_os = "linux"))]
    let webview = webview_builder
        .build(&window)
        .expect("Failed to create native WebView");

    let worker = WorkerHandle::spawn(move || {
        let _ = proxy_worker.send_event(UserEvent::WorkerReady);
    });

    let vault_path = resolve_vault_path();
    let mut vault_cards = load_vault(&vault_path);
    let mut pending_events: Vec<WorkerEvent> = Vec::new();
    let mut ui_ready = false;
    let mut auto_connect_attempted = false;

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                *control_flow = ControlFlow::Exit;
            }
            Event::UserEvent(UserEvent::WorkerReady) => {
                while let Ok(evt) = worker.rx.try_recv() {
                    if let WorkerEvent::PortsScanned(ref ports) = evt {
                        if !auto_connect_attempted {
                            auto_connect_attempted = true;
                            if let Some(pm3) = ports.iter().find(|p| p.is_proxmark) {
                                worker.send(WorkerCmd::Connect {
                                    port: pm3.port_name.clone(),
                                    baud: 115_200,
                                });
                            }
                        }
                    } else if let WorkerEvent::Connected { .. } = evt {
                        worker.send(WorkerCmd::QuickVoltages);
                    }

                    if ui_ready {
                        push_json_to_webview(&webview, &evt);
                    } else {
                        pending_events.push(evt);
                    }
                }
            }
            Event::UserEvent(UserEvent::IpcMessage(raw)) => {
                let Ok(req) = serde_json::from_str::<UiRequest>(&raw) else {
                    push_local_log(&webview, LogLevel::Error, format!("无效的前端请求: {}", raw));
                    return;
                };

                match req {
                    UiRequest::Ready => {
                        ui_ready = true;
                        push_json_to_webview(
                            &webview,
                            &HostEvent::InitState {
                                vault_path: vault_path.display().to_string(),
                                vault_cards: vault_cards.clone(),
                                detected_pm3_cli: detect_external_pm3_binary(),
                                default_key_count: crate::rfid::mifare::DEFAULT_MIFARE_KEYS.len(),
                            },
                        );
                        for evt in pending_events.drain(..) {
                            push_json_to_webview(&webview, &evt);
                        }
                    }
                    UiRequest::ScanPorts => worker.send(WorkerCmd::ScanPorts),
                    UiRequest::Connect { port, baud } => {
                        worker.send(WorkerCmd::Connect { port, baud })
                    }
                    UiRequest::Disconnect => worker.send(WorkerCmd::Disconnect),
                    UiRequest::Ping => worker.send(WorkerCmd::Ping),
                    UiRequest::HwVersion => worker.send(WorkerCmd::HwVersion),
                    UiRequest::HwStatus => worker.send(WorkerCmd::HwStatus),
                    UiRequest::HwTune => worker.send(WorkerCmd::HwTune),
                    UiRequest::QuickVoltages => worker.send(WorkerCmd::QuickVoltages),
                    UiRequest::HfDropField => worker.send(WorkerCmd::HfDropField),
                    UiRequest::FpgaOff => worker.send(WorkerCmd::FpgaOff),
                    UiRequest::BreakLoop => worker.send(WorkerCmd::BreakLoop),
                    UiRequest::HwReset => worker.send(WorkerCmd::HwReset),
                    UiRequest::CancelTask => worker.request_cancel(),
                    UiRequest::AutoSearchCard => worker.send(WorkerCmd::AutoSearchCard),
                    UiRequest::LfReadAdc {
                        samples,
                        auto_demod,
                    } => worker.send(WorkerCmd::LfReadAdc {
                        samples,
                        auto_demod,
                    }),
                    UiRequest::LfEm410xClone {
                        id_hex,
                        clock,
                        chip,
                        verify,
                    } => match parse_em410x_id(&id_hex) {
                        Ok(id_40bit) => worker.send(WorkerCmd::LfEm410xClone {
                            id_40bit,
                            clock,
                            chip,
                            verify,
                        }),
                        Err(e) => push_local_log(&webview, LogLevel::Error, e),
                    },
                    UiRequest::LfEm410xSim { id_hex, clock, gap } => {
                        match parse_em410x_id(&id_hex) {
                            Ok(id_40bit) => worker.send(WorkerCmd::LfEm410xSim {
                                id_40bit,
                                clock,
                                gap,
                            }),
                            Err(e) => push_local_log(&webview, LogLevel::Error, e),
                        }
                    }
                    UiRequest::LfT55xxWriteBlock {
                        blockno,
                        data_hex,
                        pwd_hex,
                        use_pwd,
                        page1,
                        test_mode,
                    } => match (parse_hex_u32(&data_hex), parse_hex_u32(&pwd_hex)) {
                        (Ok(data), Ok(pwd)) => worker.send(WorkerCmd::LfT55xxWriteBlock {
                            blockno,
                            data,
                            pwd,
                            use_pwd,
                            page1,
                            test_mode,
                        }),
                        _ => push_local_log(
                            &webview,
                            LogLevel::Error,
                            "请填写有效的 8 位十六进制块数据与密码",
                        ),
                    },
                    UiRequest::LfT55xxReadBlockWave {
                        blockno,
                        page,
                        pwd_hex,
                        use_pwd,
                    } => {
                        let pwd = parse_hex_u32(&pwd_hex).unwrap_or(0);
                        worker.send(WorkerCmd::LfT55xxReadBlockWave {
                            blockno,
                            page,
                            pwd,
                            use_pwd,
                        });
                    }
                    UiRequest::LfT55xxWakeup { pwd_hex } => match parse_hex_u32(&pwd_hex) {
                        Ok(pwd) => worker.send(WorkerCmd::LfT55xxWakeup { pwd }),
                        Err(_) => push_local_log(&webview, LogLevel::Error, "无效的 8 位十六进制密码"),
                    },
                    UiRequest::LfT55xxWipe {
                        pwd_hex,
                        use_pwd,
                        q5,
                    } => {
                        let pwd = parse_hex_u32(&pwd_hex).unwrap_or(0);
                        worker.send(WorkerCmd::LfT55xxWipe { pwd, use_pwd, q5 });
                    }
                    UiRequest::Hf14aRead { probe_magic } => {
                        worker.send(WorkerCmd::Hf14aRead { probe_magic })
                    }
                    UiRequest::Hf14aRaw { hex, opts } => match parse_hex_bytes(&hex) {
                        Ok(tx_bytes) => worker.send(WorkerCmd::Hf14aRaw { tx_bytes, opts }),
                        Err(e) => push_local_log(&webview, LogLevel::Error, e),
                    },
                    UiRequest::Hf14aSim { tagtype, uid_hex } => match parse_hex_bytes(&uid_hex) {
                        Ok(uid) if matches!(uid.len(), 4 | 7 | 10) => {
                            worker.send(WorkerCmd::Hf14aSim { tagtype, uid })
                        }
                        _ => push_local_log(
                            &webview,
                            LogLevel::Error,
                            "模拟 UID 必须为 4、7 或 10 字节十六进制",
                        ),
                    },
                    UiRequest::HfMfScanAndDump {
                        size,
                        custom_keys,
                        magic_gen1a_fast,
                    } => {
                        let keys = build_key_list(&custom_keys);
                        worker.send(WorkerCmd::HfMfScanAndDump {
                            size,
                            keys,
                            magic_gen1a_fast,
                        });
                    }
                    UiRequest::HfMfReadBlock {
                        blockno,
                        key_type,
                        key_hex,
                        magic_gen1a,
                    } => {
                        let key = parse_hex_bytes(&key_hex)
                            .ok()
                            .and_then(|v| <[u8; 6]>::try_from(v).ok())
                            .unwrap_or([0xFF; 6]);
                        worker.send(WorkerCmd::HfMfReadBlock {
                            blockno,
                            key_type,
                            key,
                            magic_gen1a,
                        });
                    }
                    UiRequest::HfMfWriteBlock {
                        blockno,
                        key_type,
                        key_hex,
                        data_hex,
                        magic_gen1a,
                    } => {
                        let key = parse_hex_bytes(&key_hex)
                            .ok()
                            .and_then(|v| <[u8; 6]>::try_from(v).ok());
                        let data = parse_hex_bytes(&data_hex)
                            .ok()
                            .and_then(|v| <[u8; 16]>::try_from(v).ok());
                        match (key, data) {
                            (Some(k), Some(d)) => worker.send(WorkerCmd::HfMfWriteBlock {
                                blockno,
                                key_type,
                                key: k,
                                data: d,
                                magic_gen1a,
                            }),
                            _ => push_local_log(
                                &webview,
                                LogLevel::Error,
                                "密钥须为 6 字节 (12位HEX)，块数据须为 16 字节 (32位HEX)",
                            ),
                        }
                    }
                    UiRequest::HfMfWriteFullDump {
                        dump,
                        magic_gen1a,
                        write_block0,
                    } => worker.send(WorkerCmd::HfMfWriteFullDump {
                        dump,
                        magic_gen1a,
                        write_block0,
                    }),
                    UiRequest::HfMfChangeUid {
                        uid_hex,
                        atqa_hex,
                        sak_hex,
                        mode,
                        sector0_key_hex,
                    } => {
                        let uid_mode = match mode.as_str() {
                            "Cuid" => UidWriteMode::Cuid,
                            "Gen1a" => UidWriteMode::Gen1a,
                            "Gen3" => UidWriteMode::Gen3,
                            _ => UidWriteMode::Auto,
                        };
                        let sector0_key: [u8; 6] = parse_hex_bytes(&sector0_key_hex)
                            .ok()
                            .and_then(|v| v.try_into().ok())
                            .unwrap_or([0xFF; 6]);
                        match (
                            parse_hex_bytes(&uid_hex),
                            parse_hex_bytes(&atqa_hex),
                            parse_hex_bytes(&sak_hex),
                        ) {
                            (Ok(u), Ok(a), Ok(s)) if u.len() == 4 && a.len() == 2 && s.len() == 1 => {
                                worker.send(WorkerCmd::HfMfChangeUid {
                                    uid4: u.try_into().unwrap(),
                                    atqa: a.try_into().unwrap(),
                                    sak: s[0],
                                    mode: uid_mode,
                                    sector0_key,
                                })
                            }
                            _ => push_local_log(
                                &webview,
                                LogLevel::Error,
                                "请填写有效的 4 字节 UID、2 字节 ATQA (如 0400) 与 1 字节 SAK (如 08)",
                            ),
                        }
                    }
                    UiRequest::VaultSaveEm410x { name, card } => {
                        let entry_name = if name.trim().is_empty() {
                            format!("EM410x {}", card.hex_id())
                        } else {
                            name.trim().to_string()
                        };
                        vault_cards.insert(
                            0,
                            SavedCardEntry {
                                name: entry_name.clone(),
                                saved_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                                kind: SavedCardKind::Em410x(card),
                            },
                        );
                        save_vault(&vault_path, &vault_cards);
                        push_json_to_webview(&webview, &HostEvent::VaultUpdated(vault_cards.clone()));
                        push_local_log(&webview, LogLevel::Success, format!("已存入卡片库：{}", entry_name));
                    }
                    UiRequest::VaultSaveMifare { name, dump } => {
                        let entry_name = if name.trim().is_empty() {
                            format!("MIFARE {}", dump.uid_hex)
                        } else {
                            name.trim().to_string()
                        };
                        vault_cards.insert(
                            0,
                            SavedCardEntry {
                                name: entry_name.clone(),
                                saved_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                                kind: SavedCardKind::Mifare(dump),
                            },
                        );
                        save_vault(&vault_path, &vault_cards);
                        push_json_to_webview(&webview, &HostEvent::VaultUpdated(vault_cards.clone()));
                        push_local_log(&webview, LogLevel::Success, format!("已存入卡片库：{}", entry_name));
                    }
                    UiRequest::VaultRename { index, name } => {
                        if let Some(entry) = vault_cards.get_mut(index) {
                            let trimmed = name.trim();
                            if !trimmed.is_empty() {
                                entry.name = trimmed.to_string();
                                save_vault(&vault_path, &vault_cards);
                                push_json_to_webview(
                                    &webview,
                                    &HostEvent::VaultUpdated(vault_cards.clone()),
                                );
                                push_local_log(
                                    &webview,
                                    LogLevel::Success,
                                    format!("已重命名卡片：{}", trimmed),
                                );
                            }
                        }
                    }
                    UiRequest::VaultDelete { index } => {
                        if index < vault_cards.len() {
                            let removed = vault_cards.remove(index);
                            save_vault(&vault_path, &vault_cards);
                            push_json_to_webview(
                                &webview,
                                &HostEvent::VaultUpdated(vault_cards.clone()),
                            );
                            push_local_log(
                                &webview,
                                LogLevel::Info,
                                format!("已从卡片库移除：{}", removed.name),
                            );
                        }
                    }
                    UiRequest::ExportDump { format, dump } => {
                        let ext = match format.as_str() {
                            "eml" => "eml",
                            "json" => "json",
                            _ => "bin",
                        };
                        let default_name = format!("mf_{}.{}", dump.uid_hex, ext);
                        if let Some(path) = rfd::FileDialog::new()
                            .set_file_name(&default_name)
                            .add_filter("Proxmark3 Dump", &[ext])
                            .save_file()
                        {
                            let res = match ext {
                                "eml" => std::fs::write(&path, dump.to_eml_string()),
                                "json" => serde_json::to_string_pretty(&dump)
                                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))
                                    .and_then(|s| std::fs::write(&path, s)),
                                _ => std::fs::write(&path, dump.to_bin_bytes()),
                            };
                            match res {
                                Ok(()) => push_local_log(
                                    &webview,
                                    LogLevel::Success,
                                    format!("已导出文件：{}", path.display()),
                                ),
                                Err(e) => push_local_log(
                                    &webview,
                                    LogLevel::Error,
                                    format!("导出失败：{}", e),
                                ),
                            }
                        }
                    }
                    UiRequest::ImportDump => {
                        if let Some(path) = rfd::FileDialog::new()
                            .add_filter("Proxmark3 Dump", &["bin", "mfd", "eml", "json"])
                            .pick_file()
                        {
                            let ext = path
                                .extension()
                                .and_then(|s| s.to_str())
                                .unwrap_or("")
                                .to_ascii_lowercase();
                            let name = path
                                .file_stem()
                                .and_then(|s| s.to_str())
                                .unwrap_or("导入卡片")
                                .to_string();
                            let parsed: Result<MifareDump, String> = match ext.as_str() {
                                "bin" | "mfd" => std::fs::read(&path)
                                    .map_err(|e| format!("读取失败: {}", e))
                                    .and_then(|b| MifareDump::from_bin_bytes(&b)),
                                "eml" => std::fs::read_to_string(&path)
                                    .map_err(|e| format!("读取失败: {}", e))
                                    .and_then(|s| MifareDump::from_eml_string(&s)),
                                "json" => std::fs::read_to_string(&path)
                                    .map_err(|e| format!("读取失败: {}", e))
                                    .and_then(|s| {
                                        serde_json::from_str::<MifareDump>(&s)
                                            .map_err(|e| format!("JSON 解析失败: {}", e))
                                    }),
                                _ => Err("仅支持 .bin / .mfd / .eml / .json".into()),
                            };
                            match parsed {
                                Ok(dump) => {
                                    vault_cards.insert(
                                        0,
                                        SavedCardEntry {
                                            name: name.clone(),
                                            saved_at: Local::now()
                                                .format("%Y-%m-%d %H:%M:%S")
                                                .to_string(),
                                            kind: SavedCardKind::Mifare(dump.clone()),
                                        },
                                    );
                                    save_vault(&vault_path, &vault_cards);
                                    push_json_to_webview(
                                        &webview,
                                        &HostEvent::VaultUpdated(vault_cards.clone()),
                                    );
                                    push_json_to_webview(&webview, &HostEvent::DumpImported(dump));
                                    push_local_log(
                                        &webview,
                                        LogLevel::Success,
                                        format!("已导入 Dump：{}", name),
                                    );
                                }
                                Err(e) => push_local_log(&webview, LogLevel::Error, e),
                            }
                        }
                    }
                    UiRequest::RunConsoleCommand {
                        cmd_line,
                        use_external_pm3,
                        pm3_binary_path,
                    } => worker.send(WorkerCmd::RunConsoleCommand {
                        cmd_line,
                        use_external_pm3,
                        pm3_binary_path,
                    }),
                }
            }
            _ => {}
        }
    });
}

fn push_json_to_webview<T: Serialize>(webview: &wry::WebView, event: &T) {
    if let Ok(json) = serde_json::to_string(event) {
        let js = format!("window.__pm3Event && window.__pm3Event({});", json);
        let _ = webview.evaluate_script(&js);
    }
}

fn push_local_log(webview: &wry::WebView, level: LogLevel, msg: impl Into<String>) {
    push_json_to_webview(
        webview,
        &HostEvent::LocalLog(LogEntry {
            timestamp: Local::now().format("%H:%M:%S").to_string(),
            level,
            message: msg.into(),
        }),
    );
}

fn parse_hex_u32(s: &str) -> Result<u32, std::num::ParseIntError> {
    u32::from_str_radix(
        s.trim()
            .trim_start_matches("0x")
            .trim_start_matches("0X"),
        16,
    )
}

#[cfg(target_os = "macos")]
fn build_native_menu() -> Menu {
    let menu = Menu::new();
    let app_menu = Submenu::new("Proxmark3 Studio", true);
    let _ = app_menu.append(&PredefinedMenuItem::about(None, None));
    let _ = app_menu.append(&PredefinedMenuItem::separator());
    let _ = app_menu.append(&PredefinedMenuItem::hide(None));
    let _ = app_menu.append(&PredefinedMenuItem::hide_others(None));
    let _ = app_menu.append(&PredefinedMenuItem::show_all(None));
    let _ = app_menu.append(&PredefinedMenuItem::separator());
    let _ = app_menu.append(&PredefinedMenuItem::quit(None));

    let edit_menu = Submenu::new("编辑", true);
    let _ = edit_menu.append(&PredefinedMenuItem::undo(None));
    let _ = edit_menu.append(&PredefinedMenuItem::redo(None));
    let _ = edit_menu.append(&PredefinedMenuItem::separator());
    let _ = edit_menu.append(&PredefinedMenuItem::cut(None));
    let _ = edit_menu.append(&PredefinedMenuItem::copy(None));
    let _ = edit_menu.append(&PredefinedMenuItem::paste(None));
    let _ = edit_menu.append(&PredefinedMenuItem::select_all(None));

    let window_menu = Submenu::new("窗口", true);
    let _ = window_menu.append(&PredefinedMenuItem::minimize(None));
    let _ = window_menu.append(&PredefinedMenuItem::close_window(None));

    let _ = menu.append(&app_menu);
    let _ = menu.append(&edit_menu);
    let _ = menu.append(&window_menu);
    menu
}

fn resolve_vault_path() -> PathBuf {
    if let Ok(cwd) = std::env::current_dir() {
        let local = cwd.join("cards_vault.json");
        if local.exists() {
            return local;
        }
    }
    #[cfg(target_os = "windows")]
    if let Ok(appdata) = std::env::var("APPDATA") {
        let dir = PathBuf::from(appdata).join("proxmark3-studio");
        if std::fs::create_dir_all(&dir).is_ok() {
            return dir.join("cards_vault.json");
        }
    }
    #[cfg(target_os = "macos")]
    if let Ok(home) = std::env::var("HOME") {
        let dir = PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join("proxmark3-studio");
        if std::fs::create_dir_all(&dir).is_ok() {
            return dir.join("cards_vault.json");
        }
    }
    #[cfg(target_os = "linux")]
    if let Ok(home) = std::env::var("HOME") {
        let dir = std::env::var("XDG_DATA_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(home).join(".local").join("share"))
            .join("proxmark3-studio");
        if std::fs::create_dir_all(&dir).is_ok() {
            return dir.join("cards_vault.json");
        }
    }
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("cards_vault.json")
}

fn load_vault(path: &PathBuf) -> Vec<SavedCardEntry> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_vault(path: &PathBuf, cards: &[SavedCardEntry]) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(cards) {
        let _ = std::fs::write(path, json);
    }
}

fn detect_external_pm3_binary() -> Option<String> {
    #[cfg(target_os = "windows")]
    let candidates = ["pm3.exe", "proxmark3.exe"];
    #[cfg(not(target_os = "windows"))]
    let candidates = [
        "/opt/homebrew/bin/pm3",
        "/usr/local/bin/pm3",
        "/usr/bin/pm3",
        "/opt/homebrew/bin/proxmark3",
        "/usr/local/bin/proxmark3",
        "/usr/bin/proxmark3",
    ];
    for c in candidates {
        if std::path::Path::new(c).exists() {
            return Some(c.to_string());
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        let names: &[&str] = if cfg!(target_os = "windows") {
            &["pm3.exe", "proxmark3.exe"]
        } else {
            &["pm3", "proxmark3"]
        };
        for dir in std::env::split_paths(&path_var) {
            for name in names {
                let p = dir.join(name);
                if p.is_file() {
                    return Some(p.to_string_lossy().into_owned());
                }
            }
        }
    }
    None
}
