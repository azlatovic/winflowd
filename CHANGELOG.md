# Changelog

## 1.0.0 - first public release

- Flow export: **NetFlow v9**, **IPFIX** (RFC 7011) and **NetFlow v5**, over UDP.
- Packet capture with **WinDivert 2.2** (included, Microsoft-signed driver):
  no Npcap, no per-machine license limits; sniff-only, nothing is modified.
- One or more network interfaces; **`auto`** follows the default route while
  running (laptops switching between cable and Wi-Fi) and waits for the network
  at boot.
- Accurate flow direction and Windows ifIndex per packet; IPv4 by default,
  optional IPv6 (NetFlow v9 / IPFIX).
- **Source ID / Observation Domain ID** in every packet header and every flow
  record (IE 149) for grouping in the collector; source name in local data.
- Local copy of all flows as hourly CSV files with configurable retention
  (default 24 h); daily log files (default 7 days).
- Windows service (Automatic, optional Delayed Start) with automatic restart.
- Installer `winflowd-setup.exe` with GUI and command line (`/silent`,
  Windows-style `/options`), uninstall, Programs and Features entry, and an
  "equivalent command line" preview for mass deployment.
- Configuration in `winflowd.ini`; command-line options override it.
