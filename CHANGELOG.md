# Changelog

## 1.3.0

- Installer: settings are split into three tabs (Collector, Interfaces, Options),
  so the window fits on small screens (e.g. 1366 x 768 with 125 % scaling). The
  action, the buttons and the equivalent command line stay visible. A missing
  collector opens the Collector tab. More than five additional interfaces
  scroll.
- Documented: the built-in Windows capture does not see WireGuard tunnel
  adapters (the Windows capture filter does not bind to IP-only adapters); use
  the WinDivert engine for them.

## 1.2.1

- Fix: interface names containing " #" (e.g. Hyper-V
  `vEthernet (... ) #2 - Virtual Switch`) cut the `interfaces` line in
  winflowd.ini at that point, so additional interfaces after it were lost: the
  service did not capture on them and the installer did not show them as
  selected. Such values are now written in quotes.
- Built-in capture (`ndis`): IP packets without an Ethernet header (adapters
  that carry only IP) are recognised. If a selected interface delivers no
  packets in the first 30 s, the log names it.

## 1.2.0

- **Packet capture built into Windows is now the default** (`[capture] engine = ndis`,
  setup `/engine`, installer *Capture engine*): NdisCap via an ETW session, the
  capture `netsh trace` uses. No extra driver, so security software that blocks
  WinDivert as a "vulnerable driver" (e.g. Bitdefender GravityZone
  Anti-Tampering) is no longer a problem. The installer copies WinDivert only with
  `engine = windivert`; an update to `ndis` removes its files and driver.
- Only packet headers are copied (with the real packet length), into a
  preallocated buffer: no memory allocation per packet. In a benchmark with
  large-send-offload packets the processing cost dropped from ~16 µs to ~0.1 µs
  per packet; a test build that copied whole packets lost ~0.6 % of packets at
  ~70,000 packets/s.
- Local CSV files are written in their own goroutine, so a busy disk cannot hold
  up packet processing; larger packet queue.
- With `ndis`, the `stats:` log line also shows `ndis queue drops`,
  `etw events lost` and `etw buffers lost`.
- **Forward filtering is on by default** for new installations (updates keep the
  current setting; `/no-forward-filter` turns it off).
- Clearer installer message when security software blocks the WinDivert driver.

## 1.1.0

- **Forward filtering** (`[export] forward_filter = yes`, setup `/forward-filter`,
  installer check box): broadcast / multicast received from other computers is
  stored locally but not sent to the collector, so one broadcast is not reported
  by every computer in the network. DHCP is always sent. Off by default; updates
  keep the current setting (`/no-forward-filter` turns it off).
- The `stats:` log line also shows `not forwarded`.
- Service description now mentions IPFIX.
- README: tested environments, known limitations, screenshots, interface selection.

## 1.0.2

- Installer window reorganised: the action (install/update or uninstall) comes
  first with its own options; the required collector and protocol head the settings.
- Service startup type: Automatic, Automatic (delayed start) or Manual
  (`/startup auto|delayed|manual`), separate from "start the service now".
  Updates keep the existing startup type.
- Source ID and source name explained in the window; Source ID comes first.
- Partial installations and leftovers are detected and can be uninstalled
  (GUI and CLI). The WinDivert driver is removed only if it is winflowd's own.
- Quiet uninstall from Programs and Features uses `/silent`.
- Disconnected physical adapters (Ethernet, Wi-Fi) can be selected; capture is
  by ifIndex, so their traffic is seen as soon as they connect. An interface that
  is not present does not block the others; it is added when it appears.

## 1.0.1

- Version information in `winflowd.exe` and `winflowd-setup.exe`
  (Properties → Details: product name, version, description, copyright).
- Code signing policy (`CODE_SIGNING.md`) for the SignPath Foundation program.
- Installer states clearly that it installs a service and the WinDivert driver.
- CI: Windows checks run after the build; `build.sh` is started with `sh`.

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
