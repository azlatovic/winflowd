# Security policy

## Reporting a vulnerability

Please report security problems **privately** using GitHub's
*Security → Report a vulnerability* (private vulnerability reporting) on this
repository, not as a public issue. You should receive an answer within a few
days. Please include the winflowd version, Windows version and steps to
reproduce.

## Supported versions

Security fixes are made for the latest release only.

## What winflowd does on a computer

- Runs as the Windows service `winflowd` under the LocalSystem account.
- Reads copies of the computer's IP packets, by default with the packet capture
  built into Windows (NdisCap via an ETW session, like `netsh trace`), or with
  the WinDivert driver in **sniff-only, receive-only** mode if `engine = windivert`.
  Packets are never modified, dropped or injected. Only the first bytes of each
  packet (the headers) are read; payload is not stored or sent.
- Sends NetFlow v9 / v5 / IPFIX flow records (addresses, ports, protocol,
  counters, timestamps) over UDP to the configured collector only. NetFlow and
  IPFIX over UDP are not encrypted; use them on trusted networks.
- Writes flow records (CSV) and logs to `C:\ProgramData\winflowd`, deleted
  after the configured retention.

## WinDivert and antivirus / EDR

Only relevant with `engine = windivert`; the default engine uses no extra driver.

WinDivert is a legitimate, Microsoft-signed open-source driver, but because
malware also uses it, some security products flag or block it (for example
Bitdefender GravityZone Anti-Tampering blocks it as a "vulnerable driver").
Use the default `ndis` engine there, or allow the official files by hash:

```
WinDivert64.sys  SHA256 8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2
WinDivert.dll    SHA256 c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2
```

Release files are listed with their SHA256 hashes in `SHA256SUMS.txt` on each
GitHub release, and are built from the tagged source by GitHub Actions.
