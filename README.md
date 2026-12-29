# winflowd

*English | [Hrvatski](README.hr.md)*

**NetFlow v9, IPFIX and NetFlow v5 exporter for Windows**, in the spirit of
[softflowd](https://github.com/irino/softflowd). It captures the traffic of the
Windows computer it runs on, aggregates packets into flows and sends them to a
flow collector such as Graylog, ntopng, nfdump, Elastic or any other NetFlow / IPFIX collector.

- **No Npcap, no extra driver:** by default packets are captured with the packet
  capture built into Windows (NDIS, the one `netsh trace` uses), so security
  software that blocks third-party capture drivers is not a problem. The
  [WinDivert 2.2](https://reqrypt.org/windivert.html) driver can be chosen instead.
- **Built for rollout:** installer with GUI and command line, `/silent` mode,
  Windows service, Programs and Features entry, clean uninstall.
- **Laptops welcome:** `interfaces = auto` follows the default route (cable ↔ Wi-Fi)
  and waits for the network at boot.
- **Collector-friendly:** accurate direction and Windows ifIndex per flow,
  Source ID / Observation Domain ID for grouping, standard IANA fields only.
- **Local copy:** all flows are also stored as hourly CSV files (default 24 h retention).
- **Sniff-only:** packets are never modified, dropped or injected; only their headers are read.

[Download](../../releases) · [Code signing policy](CODE_SIGNING.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)

> Status: 1.2, early release. Tested on Windows 11, Windows 10 and Windows Server 2025 x64 with Graylog (NetFlow v9).
> IPv4 by default, IPv6 optional (NetFlow v9 / IPFIX). See [Tested with](#tested-with)
> and [Known limitations](#known-limitations).

## Quick start

1. Download `winflowd-<version>-setup.exe` from [Releases](../../releases).
2. Run it (it asks for administrator rights), fill in the form and click **Install**:

| Field | Default |
|---|---|
| **Action** | Install / update (service startup type and "start now"), or Uninstall (optionally with data and logs) |
| NetFlow collector (required) | IP address or FQDN |
| Protocol / port (required) | NetFlow v9 / 2055 (IPFIX: 4739) |
| Source ID | 1; sent with every flow, for grouping in the collector |
| Source name | computer name; stored in local data and logs only, not sent via NetFlow / IPFIX |
| Primary interface | the interface of the default route; **Automatic** follows the route while running |
| Additional interfaces | any other interfaces (multi-NIC), including disconnected Ethernet / Wi-Fi |
| Startup type | Automatic; or Automatic (delayed start), or Manual (does not start with Windows) |

The bottom of the window shows the **equivalent command line**, ready to copy
for unattended installation on other computers.

## Screenshots

| Installer: install / update | Installer: uninstall |
|---|---|
| ![Installer, install options](docs/images/setup-gui-install.png) | ![Installer, uninstall with data deletion](docs/images/setup-gui-uninstall.png) |

| Command-line install | Running service |
|---|---|
| ![Command-line installation](docs/images/setup-cli-install.png) | ![winflowd service in Services](docs/images/service-running.png) |

All command-line options (`winflowd-setup.exe /help`):

![Installer help](docs/images/setup-cli-help.png)

## Command-line installation

Run from an administrator prompt. Options can be written Windows-style
(`/server x`, `/port:2055`, `/SILENT`) or Unix-style (`-server x`); names are
case-insensitive.

```bat
winflowd-setup.exe install /server graylog.example.local
winflowd-setup.exe install /server 10.0.0.50 /protocol ipfix /source-id 1001 /interface auto /silent
winflowd-setup.exe install /server 10.0.0.50 /interface Ethernet /extra "Ethernet 2" /startup delayed /silent
winflowd-setup.exe interfaces
winflowd-setup.exe uninstall /purge /silent
winflowd-setup.exe /?
```

- `interfaces` lists the network interfaces and marks the default route.
- `uninstall /purge /silent` also deletes local data and logs.

| Option | Meaning |
|---|---|
| `/server` | collector IP address or FQDN (required for a new install) |
| `/port` | UDP port (default 2055, or 4739 for IPFIX) |
| `/protocol` | `netflow9` (default), `ipfix` or `netflow5` |
| `/source-name` | name of this source (default: computer name) |
| `/source-id` | Source ID / Observation Domain ID, 0–4294967295 (NetFlow v5: 0–255) |
| `/interface` | `auto`, interface name, IP address or number from `interfaces` (default: current default-route interface) |
| `/extra` | additional interfaces, comma-separated |
| `/startup` | service startup type: `auto` (default), `delayed` or `manual` (does not start with Windows) |
| `/no-start` | do not start the service now |
| `/engine ndis\|windivert` | capture engine; default `ndis` (built into Windows). See [Capture engine](#capture-engine) |
| `/forward-filter` | do not send broadcast / multicast received from other computers to the collector (still stored locally). On by default for new installations; `/no-forward-filter` turns it off. See [Many computers in one network](#many-computers-in-one-network) |
| `/quiet` | no pause at the end |
| `/silent` | no output at all; result in the exit code and in `%ProgramData%\winflowd\logs\setup.log` |

Exit codes: `0` success, `1` error, `2` invalid arguments. Running setup again
updates an existing installation and keeps all other settings, including the
service startup type unless `/startup` is given.

Uninstall also cleans up partial installations and leftovers (program files
without a service, a service without files, our WinDivert driver, or data from
an earlier installation). A WinDivert driver installed by another program is
left in place.

## Capture engine

| | `ndis` (default) | `windivert` |
|---|---|---|
| What it is | packet capture built into Windows (NdisCap, used by `netsh trace` and `pktmon`), read via ETW | WinDivert 2.2 driver, installed with winflowd |
| Security software | not affected | some products block it as a "vulnerable driver" (e.g. Bitdefender GravityZone Anti-Tampering) |
| Where packets are seen | at the network adapter, below the Windows Firewall | at the IP layer, before the Windows Firewall decides |
| `filter` setting | not used | WinDivert filter syntax |

Both give the same flows. With `ndis` the installer does not copy any WinDivert
files, and an update from an older version removes them. Only packet headers are
kept, so high packet rates (backups, file copies) are handled. Losses, if any,
are shown at the end of every `stats:` log line (`ndis queue drops`,
`etw events lost`, `etw buffers lost`).

Some VPN and tunnel adapters are not seen by `ndis`: the Windows capture filter
does not attach to adapters that carry only IP packets, such as **WireGuard**
tunnels (check with `Get-NetAdapterBinding -Name <adapter> -AllBindings`:
`ms_ndiscap` is missing). If a selected interface delivers no packets in the
first 30 s, the log says `ndis capture: no packets on "..."`. Use `windivert`
for such adapters: it captures every adapter at the IP layer. The encrypted
tunnel traffic itself is still seen with `ndis` on the physical adapter.

Choose the engine in the installer (*Capture engine*), with `/engine`, or with
`engine =` in `winflowd.ini` (restart the service after changing it).

## Choosing interfaces

- **Fixed interfaces** (`interfaces = Ethernet, Ethernet 2`): traffic on all of
  them is captured, whatever the routing. Each packet passes one interface, so
  there are no duplicates; the interface is in the flow's input/output ifIndex.
- **`auto`**: only the interface of the current default route is captured. It is
  re-checked every `route_check` (30 s) and capture moves when the route moves
  (e.g. cable ↔ Wi-Fi; log: `interface auto: default route moved to ...`).
  Without network at start the service waits for it.
- **`auto` plus fixed interfaces** (`interfaces = auto, Ethernet 2`): both are captured.

**Default route with two active adapters.** If both get a default gateway (e.g. both
via DHCP), Windows sends internet traffic over the route with the **lowest metric**
(interface metric + route metric; automatic metrics favour faster links, so cable
usually wins over Wi-Fi). winflowd asks Windows which local address it would use to
reach the internet (no packet is sent) and takes that adapter, so it always matches
Windows' choice. Check the metrics with `route print -4` or
`Get-NetIPInterface -AddressFamily IPv4`. With equal metrics the choice is not
predictable; set the interface metric manually.

With `auto` alone, traffic over the *other* adapter (e.g. to its local subnet) is
**not captured**. On computers with two active adapters select both (fixed, or
`auto` plus the other one); `auto` alone is meant for laptops that switch between
cable and Wi-Fi.

## Where things are

| What | Where |
|---|---|
| Program, configuration | `C:\Program Files\winflowd\` (`winflowd.exe`, `winflowd.ini`; `WinDivert.dll` and `WinDivert64.sys` only with `engine = windivert`) |
| Local flow data | `C:\ProgramData\winflowd\data\flows-YYYY-MM-DD_HH.csv` |
| Logs | `C:\ProgramData\winflowd\logs\winflowd-YYYY-MM-DD.log` |
| Service | `winflowd` (LocalSystem), depends on Base Filtering Engine (BFE) |

## Configuration (`winflowd.ini`)

Every setting is documented in the file. After editing, restart the service
(`sc stop winflowd` then `sc start winflowd`). Main settings:

```ini
[collector]
server      = graylog.example.local
port        = 2055
protocol    = netflow9        ; netflow9, ipfix or netflow5
source_name = PC-01
source_id   = 1001            ; Source ID / Observation Domain ID

[capture]
interfaces  = auto            ; auto, or e.g.: Ethernet, Ethernet 2
route_check = 30s             ; how often "auto" re-checks the default route
engine      = ndis            ; ndis (built into Windows) or windivert
filter      =                 ; optional WinDivert filter (engine = windivert), e.g. tcp.DstPort != 3389
ipv6        = no

[timeouts]
active   = 1m
inactive = 15s
tcp_fin  = 5s

[export]
forward_filter = yes          ; received broadcast/multicast is stored locally, not sent

[storage]
store_flows   = yes
data_dir      = C:\ProgramData\winflowd\data
retention     = 24h           ; e.g. 12h, 2d, 7d
log_dir       = C:\ProgramData\winflowd\logs
log_retention = 7d
```

## Exported fields

| | NetFlow v9 / IPFIX | NetFlow v5 |
|---|---|---|
| Addresses, ports, protocol, ToS, TCP flags | ✓ | ✓ |
| Bytes, packets (64-bit) | ✓ | 32-bit |
| Start / end time | v9: FIRST/LAST_SWITCHED; IPFIX: flowStart/EndMilliseconds | ✓ |
| Direction (field 61) | ✓ | via input/output interface |
| Input / output interface = Windows ifIndex | ✓ | ✓ |
| Source ID / observationDomainId | header and every record (field 149) | Engine ID (0–255) |
| IPv6 | optional | – |

Bytes are counted at layer 3 (IP header and payload). ICMP type/code is carried
in the destination port (type × 256 + code), as Cisco does. winflowd's own
export packets are not counted.

## Collector notes

- **Graylog:** use a *NetFlow UDP* input for NetFlow v9/v5, or an *IPFIX UDP*
  input for IPFIX. Only standard IANA fields are used, so no extra field
  definitions are needed. Raise the input's *Receive Buffer Size* (1–4 MB), as
  flows arrive in bursts.
- NetFlow has no hostname field. The collector sees the sender's IP address;
  `source_name` appears in the local CSV files and logs. Use `source_id` for grouping.
- Connection attempts blocked by the Windows Firewall are still seen: both engines
  capture before the firewall's decision. They appear as inbound TCP flows with
  only the SYN flag (TCP_FLAGS = 2) and no reply.

### Many computers in one network

Every computer in a network (VLAN) receives the same broadcast and multicast
packets: NetBIOS (UDP 137/138), LLMNR, mDNS, SSDP, WS-Discovery, IGMP and the
discovery traffic of various applications. With winflowd on 20 computers, one
broadcast becomes 20 flow records in the collector. A router exporting NetFlow
records it once, so this noise share grows with the number of computers.

**Forward filtering** (`forward_filter = yes`, setup `/forward-filter`, or the
*Forward filtering* box in the installer) sends such traffic only from the computer
that sent it. Copies received by the other computers are still stored in their
local CSV files but are not sent to the collector. DHCP is always sent (rogue DHCP
detection), and unicast replies to LLMNR / NetBIOS / mDNS queries, for example
from a spoofing tool, are still sent. The number of flows kept back is shown as
`not forwarded` in the `stats:` log line.

On by default for new installations (updates keep the current setting).
Broadcast / multicast from devices without winflowd (printers, IoT, other
computers) is then not sent. In one test network 85 % of a computer's flows were
such traffic (mostly SSDP, mDNS and NetBIOS).

## Tested with

| | Status |
|---|---|
| Windows 11 x64 | Tested: about 10 install / update / uninstall cycles, GUI and command line (`/silent` included), service start at boot. Also tested with 1.0.2 with Avira Antivirus active (no WinDivert block) |
| Windows 10 x64 | Tested with 1.0.2: GUI and command-line install, with Avast Antivirus active (no WinDivert block) |
| Windows Server 2025 Standard x64 | Tested with 1.0.2 |
| Windows Server 2016–2022 x64 | Not tested yet; reports welcome |
| WireGuard tunnel adapter | Captured with `windivert`; not seen by `ndis` (see [Capture engine](#capture-engine)) |
| Built-in capture (`ndis`) | Tested with 1.2.0 test builds on two computers for ~35 h each, among them a domain controller with Bitdefender GravityZone (which blocks WinDivert) and a backup server with traffic peaks of ~70,000 packets/s |
| Windows on ARM64, 32-bit Windows | Not supported (only an x64 build is provided) |
| Graylog, *NetFlow UDP* input, NetFlow v9 | Tested |
| Graylog, NetFlow v5 / IPFIX | Not tested in Graylog yet. Both formats are checked in the automated tests against independent decoders |
| Other collectors (ntopng, nfdump, Elastic, …) | Not tested yet |

If you run winflowd on another Windows version or collector, please share the
result in an [issue](../../issues), including what worked and what did not.

## Known limitations

- **Early release.** Tested on Windows 11, Windows 10 and Windows Server 2025 with Graylog (see above).
- **Not code-signed yet.** Edge may warn when downloading (*… → Keep → Show more →
  Keep anyway*) and SmartScreen may show "Windows protected your PC" on first run
  (*More info → Run anyway*). Check the file against `SHA256SUMS.txt` from the
  release.
- **WinDivert and security software** (only with `engine = windivert`): some
  products flag WinDivert because malware also uses it, e.g. Bitdefender
  GravityZone Anti-Tampering blocks it as a "vulnerable driver". Use the default
  `ndis` engine there; see [SECURITY.md](SECURITY.md). If blocked, the log says
  `WinDivert: driver blocked`.
- **Broadcast / multicast duplicates** if forward filtering is turned off: every
  computer reports the broadcasts it receives; see [Many computers in one network](#many-computers-in-one-network).
- **Own traffic only.** winflowd sees this computer's own traffic. Promiscuous
  capture (other hosts' traffic from a mirror port) is not supported.
- **No buffering while the collector is unreachable.** Flows are sent over UDP;
  if the collector cannot be reached (e.g. a laptop away from the company network),
  the flows are lost for the collector but still kept in the local CSV files.
- **IPv4 by default.** IPv6 must be enabled with `ipv6 = yes` and works with
  NetFlow v9 / IPFIX only.
- **Packet counts with large transfers.** Windows uses *large send offload*:
  winflowd sees fewer, larger packets than go on the wire. Byte counts are exact;
  packet counts can be lower.
- **No hostname in NetFlow.** The collector sees the sender's IP address and the
  Source ID; `source_name` is stored only in local data and logs.
- Loopback (`127.0.0.1`) traffic is not captured.
- Install and data folders are fixed (`C:\Program Files\winflowd`, `C:\ProgramData\winflowd`).
  Data and log folders can be changed in `winflowd.ini`.

## Portable mode and diagnostics

The portable ZIP runs without installation. From an administrator prompt in its folder:

```bat
winflowd.exe /list
winflowd.exe /n 10.0.0.50:2055 /v
winflowd.exe /n 10.0.0.50:4739 /proto ipfix /i "Ethernet,Wi-Fi" /v
winflowd.exe /r capture.pcapng /n 10.0.0.50:2055 /v
```

- `/list` shows the interfaces, ifIndex and the default route.
- `/v` prints every exported flow (Ctrl+C to stop).
- `/r` replays a capture file (e.g. from Wireshark or `pktmon etl2pcap`) instead
  of capturing live.

## Building from source

Requires Go 1.22 or newer and nothing else. WinDivert binaries (for the
optional `windivert` engine) are in `third_party/windivert/`, and the
administrator manifest is embedded by the included `tools/mksyso`.

```
go mod tidy
./build.sh            # Linux/macOS -> dist/
.\build.ps1           # Windows PowerShell
./build.sh release    # also release/ with setup, portable ZIP and SHA256SUMS.txt
go test ./...
```

The version comes from the `VERSION` file. Pushing a tag such as `v1.0.0`
builds and publishes a GitHub release automatically
(`.github/workflows/release.yml`).

| Path | Contents |
|---|---|
| `cmd/winflowd/` | the service: NDIS (ETW) and WinDivert capture, flow table, NetFlow v9/v5 and IPFIX, local store |
| `cmd/winflowd-setup/` | installer: GUI ([lxn/walk](https://github.com/lxn/walk)) and CLI |
| `internal/` | configuration, interface detection, service management, option parsing |
| `tools/mksyso/` | embeds the application manifest without external tools |
| `third_party/windivert/` | WinDivert 2.2.2 x64, unmodified (LGPL-3.0) |

## Code signing policy

See [CODE_SIGNING.md](CODE_SIGNING.md). Free code signing provided by
[SignPath.io](https://about.signpath.io), certificate by
[SignPath Foundation](https://signpath.org) (application pending).

## License

winflowd is released under the [MIT License](LICENSE). Third-party components
and their licenses are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
