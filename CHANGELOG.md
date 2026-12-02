# Changelog

## 0.2.0 - 2026-12-02

### 新功能
- 全新 **CoilDesk（桌面双圈）** 工业仪器风格界面：采用 `tao` + `wry` 原生跨平台 WebView 单文件二进制架构，零 Node.js / Electron 依赖。
- 交互式 Proxmark3 Easy 双频 PCB 舞台：点击左侧方形 13.56 MHz 线圈或右侧圆形 125 kHz 线圈即可定向读卡，捕获后停靠卡片铭牌并联动右侧检查器。
- 完整原生 `PM3a` / `PM3b` / `OLD` USB CDC 串口协议引擎（实测兼容 Iceman `v4.18341`），无需预先安装外部 `pm3` CLI。
- 支持天线调谐扫频与 Q 值估算、EM410x 解调/克隆/回读校验/模拟、T5577 块读写与擦除、125 kHz 原始 ADC 示波器。
- 支持 ISO 14443-A 寻卡与 Magic 后门探测、MIFARE Classic 密钥扫描/Dump 编辑与 `.bin` / `.eml` / `.json` 互通、多模式改写 UID（自动探测 / CUID Gen2 认证直写 / UID Gen1a 后门 / Gen3 APDU，含回读校验）以及原始帧透传。
- 本地卡片库持久化（`cards_vault.json`）支持保存命名、行内重命名、搜索与一键载入同步。
- 新增 macOS (Apple Silicon / Intel)、Linux (x86_64) 与 Windows (x86_64) 跨平台编译支持及 GitHub Actions 自动构建发布流水线。

### 修复
- 修复 Iceman `v4.18341` 固件快速 LF / HF 测压 3 步协议（解决 `PM3_EINVARG` 参数错误）。
- 修复 Linux Wayland / X11 下 WebKitGTK 挂载容器与 Windows 无控制台窗口启动体验。
- 优化三端双击运行时的 `cards_vault.json` 存储目录回退机制。
