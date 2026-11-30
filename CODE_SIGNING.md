# Code signing policy

Windows release binaries of winflowd (`winflowd.exe` and `winflowd-setup.exe`)
are signed.

Free code signing provided by [SignPath.io](https://about.signpath.io),
certificate by [SignPath Foundation](https://signpath.org).

> Status: the application to the SignPath Foundation open-source program is
> pending. Until it is approved, releases are not yet signed.

## Team roles

| Role | Members | Responsibility |
|---|---|---|
| Committers and reviewers | [azlatovic](https://github.com/azlatovic) | Write and review all changes to the source code |
| Approvers | [azlatovic](https://github.com/azlatovic) | Manually approve every signing request |

All team members use multi-factor authentication for GitHub and SignPath.

## What is signed

- Only binaries built from this repository's source code by its GitHub Actions
  release workflow (`.github/workflows/release.yml`) are signed.
- Every release is signed only after manual approval.
- `WinDivert.dll` and `WinDivert64.sys` are the unmodified upstream WinDivert
  2.2.2 binaries, already signed by their authors and Microsoft; they are not
  re-signed. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Privacy policy

This program will not transfer any information to other networked systems
unless specifically requested by the user or the person installing or
operating it.

winflowd sends flow records (IP addresses, ports, protocol, byte and packet
counters, timestamps, interface index and the configured Source ID) only to the
NetFlow/IPFIX collector that the person installing or operating it configures.
Packet payloads are never stored or transmitted. A local copy of the flow
records and the logs is written to `C:\ProgramData\winflowd` and deleted after
the configured retention period. winflowd contains no telemetry and does not
contact any other system, including the project's own servers.

## System changes

The installer clearly states what it installs: the program files in
`C:\Program Files\winflowd`, the Windows service `winflowd`, and the WinDivert
packet capture driver (loaded by the service, sniff-only). Everything is removed
by the uninstaller (Settings → Apps, or `winflowd-setup.exe uninstall`);
locally stored data and logs are removed on request (`/purge`).
