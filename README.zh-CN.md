# Proxmark3 Studio · CoilDesk

[![Build & Release](https://github.com/zxfccmm4/proxmark3-studio/actions/workflows/release.yml/badge.svg)](https://github.com/zxfccmm4/proxmark3-studio/actions/workflows/release.yml)
[![Latest Release](https://img.shields.io/github/v/release/zxfccmm4/proxmark3-studio?include_prereleases&label=Release)](https://github.com/zxfccmm4/proxmark3-studio/releases)

[English](README.md) | **简体中文**

纯 Rust 编写的跨平台 **Proxmark3 Easy** 桌面图形控制工具（支持 **macOS / Linux / Windows**，单文件原生二进制，无需 Node.js / Electron，无需预先安装外部 `pm3` CLI）。

通过原生实现的 `PM3a` / `PM3b` / `OLD` USB CDC 串口协议直接与运行 **Iceman (RRG)** 固件（实测 `v4.18341`）的 Proxmark3 硬件通信，并以「桌面双圈 (CoilDesk)」精密仪器风格重构了日常 RFID / 门禁卡读写、天线调谐、波形示波与本地卡片库工作流。

![CoilDesk 工作台预览](docs/bench.png)

---

## 下载预编译版本

前往 [GitHub Releases](https://github.com/zxfccmm4/proxmark3-studio/releases) 下载对应平台的预编译安装包（每次代码推送至 `main` 或打 `v*` 标签均会通过 GitHub Actions 自动构建并发布）：

| 平台 | 架构 | 安装包 | 运行说明 |
| --- | --- | --- | --- |
| **macOS** | Apple Silicon (M1–M4) | `proxmark3-studio-*-macos-arm64.zip` | 解压双击 `Proxmark3 Studio.app`；如遇未签名拦截，终端执行 `xattr -cr "Proxmark3 Studio.app"` |
| **macOS** | Intel (x86_64) | `proxmark3-studio-*-macos-x86_64.zip` | 同上 |
| **Linux** | x86_64 | `proxmark3-studio-*-linux-x86_64.tar.gz` | 需安装 `libwebkit2gtk-4.1-0`；普通用户访问 `/dev/ttyACM*` 请加入 `dialout` 组 |
| **Windows** | x86_64 | `proxmark3-studio-*-windows-x86_64.zip` | Windows 10/11 自带 WebView2，解压双击 `proxmark3-studio.exe` 即可运行 |

---

## 功能概览

### 1. 桌面双圈工作台与自动设备发现
- **USB 串口自动识别**：自动检测 Proxmark3 设备（VID `0x9AC4` / PID `0x4B8F`），连接后读取 Ping 延迟、Bootrom/OS 固件版本、BigBuf 容量、FPGA 镜像与能力位图。
- **交互式双频 PCB 舞台**：直接点击左侧方形 13.56 MHz 高频线圈或右侧圆形 125 kHz 低频线圈发起定向读卡；捕获后对应线圈高亮，板下停靠卡片铭牌并在右侧展开上下文操作面板。

### 2. 天线调谐与硬件诊断 (`hw tune`)
- **快速测压与全面扫频**：支持 3 步快速测压与 `50–220 kHz` 全面扫频，实时输出 LF 125 kHz、LF 134.2 kHz、HF 13.56 MHz 峰峰值电压与估算品质因数 $Q$。
- **交互式频响曲线**：Retina Canvas 渲染扫频响应，自动标注实测谐振峰以及 125 kHz / 134.2 kHz 基准线，悬停读取精确频点电压。
- **射频与电源控制**：支持 `hw status`、Ping 测试、关闭高频射频场（`hf dropfield`）、关闭 FPGA、中断循环与硬件重启。

### 3. 低频 125 kHz — EM410x / T5577 与示波器
- **原生 Rust 曼彻斯特解调**：支持 `RF/64`、`RF/32`、`RF/40`、`RF/16`（含反相信号），自动换算 40-bit HEX、10 位十进制（8H10D）与 Wiegand-26（FC / CN）。
- **EM410x 克隆与模拟**：一键写入 T5577 / Q5 / EM4305 空白卡，支持写入后自动回读校验（一致时盖章 `MATCH · 100%`）以及低频卡模拟。
- **T5577 块控制**：单块读写、密码唤醒、出厂擦除重置，内置常见 Block 0 配置预设与位字段实时解析。
- **125 kHz 原始 ADC 示波器**：2 的幂工程刻度，支持滚轮缩放与拖拽平移查看原始采样波形。

### 4. 高频 13.56 MHz — ISO 14443-A / MIFARE Classic

![高频 13.56 MHz 视图](docs/hf.png)

- **寻卡与 Magic 后门识别**：自动解析 UID、ATQA、SAK、卡片类型与 Magic 后门标志（Gen 1a / Gen 2 / Gen 3 / Gen 4）。
- **密钥扫描与全卡读写**：内置 46 个常见默认密钥并支持按行输入自定义已知密钥；支持 Gen 1a 后门免密极速读取、16/40 扇区十六进制与 ASCII 编辑器、单块读写及二次确认全卡写入。
- **多模式改写 UID 与回读校验**：支持 `自动探测 (UID Gen1a / CUID Gen2)`、`CUID / Gen2 (普通认证直写块 0)`、`UID / Gen1a (后门 csetblk)`、`Gen3 (APDU 改写)`，自动计算 BCC 校验位，并在写入后关场重读校验 UID 是否真实生效。
- **格式互通与 14A 透传**：支持 `.bin` / `.mfd`、`.eml`、`.json` Dump 文件导入导出；内置 ISO 14443-A 原始帧 / APDU 收发器与 UID 模拟。

### 5. 本地卡片库与控制台
- **卡片库 (`cards_vault.json`)**：本地持久化保存低频/高频卡片档案，支持保存命名、行内重命名、关键词筛选与一键载入同步。
- **内置控制台**：支持原生 Rust 命令解释器、分类快捷指令按钮，并可选切换桥接本机已安装的外部 `pm3` CLI。

---

## 技术架构

| 层级 | 实现 | 说明 |
| --- | --- | --- |
| 桌面宿主 | `tao` + `wry`（macOS 附 `muda`） | 纯 Rust 单文件原生窗口，调用系统原生 WebView（`WKWebView` / `WebKitGTK` / `WebView2`）及 macOS 编辑菜单（`Cmd+C/V/X/A/Z`） |
| 前端界面 | `ui/index.html` | 单文件自包含 HTML/CSS/SVG/Canvas，经 `include_str!` 编译内嵌至二进制，零外部依赖 |
| 串口协议 | `src/protocol/` | 完整实现 Iceman `v4.18341` `PM3a`/`PM3b` NG、MIX 与 544 字节 OLD 帧收发及 `CMD_WTX` 超时续期 |
| RFID 编解码 | `src/rfid/` | EM410x 曼彻斯特解调与模拟波形生成、MIFARE Dump 编解码与 Block 0 BCC 构造、T5577 配置解析 |
| 异步工作线程 | `src/worker.rs` | 独占串口的后台工作线程，通过事件流与前端异步通信并支持中止长耗时操作 |

```text
├── Cargo.toml
├── .github/workflows/release.yml # macOS / Linux / Windows 自动编译发布流水线
├── src/
│   ├── main.rs                   # 原生窗口、WebView IPC、文件对话框与本地卡片库持久化
│   ├── worker.rs                 # 后台硬件工作线程与内置 REPL 命令分发
│   ├── protocol/
│   │   ├── mod.rs                # PM3a/PM3b/OLD 帧编码与命令常量定义
│   │   ├── transport.rs          # USB 串口发现、双协议接收器与调试日志流
│   │   └── commands.rs           # 强类型硬件指令封装与实机冒烟测试
│   └── rfid/
│       ├── mod.rs                # 十六进制编解码工具
│       ├── em410x.rs             # EM410x ASK/Manchester 解调与模拟波形生成
│       ├── mifare.rs             # MIFARE Classic 识别、密钥列表与 .bin/.eml/.json 编解码
│       └── t55xx.rs              # T5577 Block 0 位字段解析与预设
├── ui/
│   └── index.html                # CoilDesk 单文件前端界面
└── docs/
    ├── bench.png                 # 工作台界面预览
    └── hf.png                    # 高频操作界面预览
```

---

## 快速开始

### 环境要求
- **操作系统**：macOS 11+ / Linux (Ubuntu 22.04+ 等，编译需 `libwebkit2gtk-4.1-dev libgtk-3-dev libudev-dev pkg-config`) / Windows 10–11 (MSVC + Edge WebView2)
- **工具链**：Rust Stable（1.80+）
- **硬件**：Proxmark3 Easy（Iceman / RRG `v4.x` 固件，实测 `v4.18341`）

### 编译与运行

```bash
# 克隆仓库
git clone https://github.com/zxfccmm4/proxmark3-studio.git
cd proxmark3-studio

# Release 编译并运行（编译产物约 1–3 MB）
cargo run --release
```

或直接运行编译产物：

```bash
./target/release/proxmark3-studio
```

### 运行测试

```bash
# 运行离线单元测试（EM410x 解调、MIFARE .bin/.eml 编解码）
cargo test

# 连接 Proxmark3 Easy 后运行只读实机硬件冒烟测试（Ping / 测压 / 调谐 / ADC 采样）
cargo test live_hardware_smoke_test -- --ignored --nocapture
```

---

## Proxmark3 Easy 天线放置说明

- **左侧方形主板区（HF 13.56 MHz）**：MIFARE Classic IC 卡、ISO 14443-A 卡片、UID / CUID / FUID / Gen3 空白卡
- **右侧圆形线圈区（LF 125 kHz）**：EM410x ID 卡、T5577 / Q5 / EM4305 低频空白卡

---

## 数据隐私与合规声明

- 本地卡片档案 `cards_vault.json` 以及导出的 `.bin` / `.mfd` / `.eml` / `.dmp` 文件均已加入 `.gitignore`，仅保存在本机（默认存于系统应用数据目录；当前目录存在旧档案时优先沿用），不会上传至任何服务器。
- 本工具仅用于**合法授权的 RFID 硬件学习、设备调试、个人卡片备份与安全研究**，请遵守所在地区法律法规，切勿用于未经授权的门禁或卡片复制。

## 致谢

- [RfidResearchGroup/proxmark3](https://github.com/RfidResearchGroup/proxmark3) — Iceman 固件与通信协议规范
- [XMTongXie/proxmark3](https://github.com/XMTongXie/proxmark3) — 门禁卡操作流程与功能参考
