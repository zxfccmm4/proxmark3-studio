# Proxmark3 Studio · CoilDesk

[![Build & Release](https://github.com/zxfccmm4/proxmark3-studio/actions/workflows/release.yml/badge.svg)](https://github.com/zxfccmm4/proxmark3-studio/actions/workflows/release.yml)
[![Latest Release](https://img.shields.io/github/v/release/zxfccmm4/proxmark3-studio?include_prereleases&label=Release)](https://github.com/zxfccmm4/proxmark3-studio/releases)

**English** | [简体中文](README.zh-CN.md)

A cross-platform, pure-Rust desktop GUI for **Proxmark3 Easy** (**macOS / Linux / Windows**) shipped as a lightweight single native binary — no Node.js, no Electron, and no pre-installed external `pm3` CLI required.

It communicates directly with **Iceman (RRG)** firmware (verified on `v4.18341`) over a native Rust `PM3a` / `PM3b` / `OLD` USB CDC serial protocol engine, pairing hardware-instrument **CoilDesk** aesthetics with everyday RFID card reading/writing, antenna tuning, ADC waveform inspection, and a local card vault.

![CoilDesk Workbench Preview](docs/bench.png)

---

## Prebuilt Downloads

Download prebuilt binaries from [GitHub Releases](https://github.com/zxfccmm4/proxmark3-studio/releases) (automatically built and published via GitHub Actions on every code push to `main` or `v*` tag):

| Platform | Architecture | Package | Notes |
| --- | --- | --- | --- |
| **macOS** | Apple Silicon (M1–M4) | `proxmark3-studio-*-macos-arm64.zip` | Unzip and launch `Proxmark3 Studio.app`; if blocked by Gatekeeper, run `xattr -cr "Proxmark3 Studio.app"` |
| **macOS** | Intel (x86_64) | `proxmark3-studio-*-macos-x86_64.zip` | Same as above |
| **Linux** | x86_64 | `proxmark3-studio-*-linux-x86_64.tar.gz` | Requires `libwebkit2gtk-4.1-0`; add your user to the `dialout` group for `/dev/ttyACM*` serial access |
| **Windows** | x86_64 | `proxmark3-studio-*-windows-x86_64.zip` | Uses built-in Windows 10/11 Edge WebView2; unzip and double-click `proxmark3-studio.exe` |

---

## Features

### 1. Dual-Coil Workbench & Auto-Discovery
- **Automatic USB CDC Detection**: Automatically identifies Proxmark3 devices (VID `0x9AC4` / PID `0x4B8F`) and fetches Ping latency, Bootrom/OS version, BigBuf capacity, FPGA bitstreams, and firmware capability flags on connect.
- **Interactive Dual-Band PCB Stage**: Click the left square **13.56 MHz HF** coil or right circular **125 kHz LF** coil to trigger targeted card reads; the active coil highlights while a docked card nameplate and contextual right-hand inspector surface actions immediately.

### 2. Antenna Tuning & Hardware Diagnostics (`hw tune`)
- **Quick Voltage & Full Sweep**: Supports fast 3-step LF/HF voltage measurement as well as full `50–220 kHz` antenna sweeps, reporting LF 125 kHz, LF 134.2 kHz, and HF 13.56 MHz peak-to-peak voltages along with estimated quality factor $Q$.
- **Interactive Frequency Response Chart**: Retina Canvas plot marking the measured resonance peak alongside 125 kHz and 134.2 kHz reference lines with hover readouts.
- **RF & Power Controls**: One-click `hw status`, Ping check, HF field drop (`hf dropfield`), FPGA off, loop break, and hardware reset.

### 3. LF 125 kHz — EM410x / T5577 & Oscilloscope
- **Native Rust Manchester Demodulator**: Decodes `RF/64`, `RF/32`, `RF/40`, and `RF/16` (including inverted signals), converting directly to 40-bit HEX, 10-digit decimal (`8H10D`), and Wiegand-26 (`FC / CN`).
- **EM410x Cloning & Simulation**: One-click clone onto T5577 / Q5 / EM4305 blanks with automatic post-write read-back verification (`MATCH · 100%` badge on match) plus live EM410x simulation.
- **T5577 Block Control**: Single-block read/write, password wakeup, factory wipe/reset, built-in Block 0 presets, and live bit-field decoding.
- **125 kHz Raw ADC Oscilloscope**: Power-of-two engineering grid ticks with wheel zoom and click-drag panning.

### 4. HF 13.56 MHz — ISO 14443-A / MIFARE Classic

![HF 13.56 MHz View](docs/hf.png)

- **Card Identification & Magic Detection**: Parses UID, ATQA, SAK, chip family, and Magic backdoor flags (`Gen 1a`, `Gen 2`, `Gen 3`, `Gen 4`).
- **Key Scanning & Sector Editor**: Built-in 46-key default dictionary plus multi-line custom known-key input, Gen 1a fast dump, 16/40-sector HEX & ASCII editor, single-block read/write, and two-step confirmed full-card write.
- **Multi-Mode UID Rewrite with Read-Back Verification**: Supports `Auto (UID Gen1a / CUID Gen2)`, `CUID / Gen2 (Direct Block 0 Auth Write)`, `UID / Gen1a (csetblk backdoor)`, and `Gen3 (APDU)`, automatically computing Block 0 BCC and re-reading the card after field drop to verify the UID actually changed.
- **Dump Formats & Raw 14A Transceiver**: Import/export `.bin` / `.mfd`, `.eml`, and `.json` dumps; send raw ISO 14443-A / APDU frames and simulate 14A UIDs.

### 5. Local Card Vault & Console
- **Card Vault (`cards_vault.json`)**: Persistent local archive for LF/HF cards with save naming, inline renaming, search filtering, and one-click load & form sync.
- **Built-in Console**: Native Rust REPL interpreter, categorized quick-command buttons, and an optional external `pm3` CLI bridge mode.

---

## Architecture

| Layer | Implementation | Notes |
| --- | --- | --- |
| Desktop Host | `tao` + `wry` (+ `muda` on macOS) | Pure-Rust native window using system WebView (`WKWebView` / `WebKitGTK` / `WebView2`) and macOS native Edit menu (`Cmd+C/V/X/A/Z`) |
| Frontend UI | `ui/index.html` | Self-contained HTML/CSS/SVG/Canvas embedded via `include_str!` with zero runtime CDN or JS framework dependencies |
| Wire Protocol | `src/protocol/` | Native Iceman `v4.18341` `PM3a`/`PM3b` NG, MIX, and legacy 544-byte OLD framing plus `CMD_WTX` timeout extension |
| RFID Codecs | `src/rfid/` | EM410x Manchester demodulation & sim waveform synthesis, MIFARE dump/BCC codecs, and T5577 Block 0 decoder |
| Async Worker | `src/worker.rs` | Dedicated serial-port worker thread communicating via typed event streams with task cancellation |

```text
├── Cargo.toml
├── .github/workflows/release.yml # Automated macOS / Linux / Windows CI & GitHub Releases
├── src/
│   ├── main.rs                   # Native window, WebView IPC, file dialogs, and card vault persistence
│   ├── worker.rs                 # Background hardware worker thread and native REPL dispatcher
│   ├── protocol/
│   │   ├── mod.rs                # PM3a/PM3b/OLD frame codecs and firmware command constants
│   │   ├── transport.rs          # USB port discovery, dual-frame receiver, and debug print streaming
│   │   └── commands.rs           # Typed hardware APIs and live read-only hardware smoke test
│   └── rfid/
│       ├── mod.rs                # Hex parsing and formatting utilities
│       ├── em410x.rs             # EM410x ASK/Manchester demodulator & simulation waveform builder
│       ├── mifare.rs             # MIFARE Classic identification, key list, and .bin/.eml/.json codecs
│       └── t55xx.rs              # T5577 Block 0 bit-field decoder and presets
├── ui/
│   └── index.html                # Single-file CoilDesk frontend
└── docs/
    ├── bench.png                 # Workbench preview
    └── hf.png                    # HF 13.56 MHz view preview
```

---

## Getting Started

### Prerequisites
- **OS**: macOS 11+ / Linux (Ubuntu 22.04+ or similar; building requires `libwebkit2gtk-4.1-dev libgtk-3-dev libudev-dev pkg-config`) / Windows 10–11 (MSVC + Edge WebView2)
- **Toolchain**: Rust Stable (`1.80+`)
- **Hardware**: Proxmark3 Easy running Iceman / RRG `v4.x` firmware (tested on `v4.18341`)

### Build & Run from Source

```bash
# Clone the repository
git clone https://github.com/zxfccmm4/proxmark3-studio.git
cd proxmark3-studio

# Build and run in Release mode (~1–3 MB native binary)
cargo run --release
```

Or launch the compiled binary directly:

```bash
./target/release/proxmark3-studio
```

### Running Tests

```bash
# Run offline unit tests (EM410x demodulation, MIFARE .bin/.eml round-trip)
cargo test

# With a Proxmark3 Easy connected, run the read-only live hardware smoke test (Ping / Voltages / Tune / ADC)
cargo test live_hardware_smoke_test -- --ignored --nocapture
```

---

## Proxmark3 Easy Antenna Placement

- **Left Square PCB Area (HF 13.56 MHz)**: MIFARE Classic IC cards, ISO 14443-A cards, UID / CUID / FUID / Gen3 blanks
- **Right Circular Coil Area (LF 125 kHz)**: EM410x ID cards, T5577 / Q5 / EM4305 blanks

---

## Privacy & Authorized Use

- Local card vaults (`cards_vault.json`) and exported `.bin` / `.mfd` / `.eml` / `.dmp` files are gitignored and stored strictly on your local machine (in your OS app data directory by default, or in the working directory if an existing vault file is present).
- This software is intended strictly for **authorized RFID hardware learning, device diagnostics, personal card backup, and legitimate security research**. Always comply with applicable laws and never duplicate cards without explicit authorization.

## Acknowledgements

- [RfidResearchGroup/proxmark3](https://github.com/RfidResearchGroup/proxmark3) — Iceman firmware and USB protocol specification
- [XMTongXie/proxmark3](https://github.com/XMTongXie/proxmark3) — Practical door-card workflow and feature reference
