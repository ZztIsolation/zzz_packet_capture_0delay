# Third-Party Notices

This repository builds `zzzcli` / `zzz-capture-engine` as a pure-permissive
(MIT / Apache-2.0) headless packet capture engine on Windows using the built-in
Windows Packet Monitor (`PktMonApi.dll` + ETW) backend by default, with zero
bundled WinDivert / LGPL / GPL drivers.

## Upstream Projects & References

### 1. `pingwinekZ/zzz_packet_capture_0delay`
- **Repository**: <https://github.com/pingwinekZ/zzz_packet_capture_0delay>
- **License**: MIT License
- **Copyright**: Copyright (c) 2026 Squizel / pingwinekZ
- **Role**: Direct upstream Rust rewrite (crypto, KCP wire decoder, protobuf
  extraction, ZOD exporter, CLI/GUI workspace).
- **License Text**: [licenses/MIT-pingwinekZ-zzz_packet_capture_0delay.txt](licenses/MIT-pingwinekZ-zzz_packet_capture_0delay.txt)

### 2. `AleXu224/zzz_packet_capture`
- **Repository**: <https://github.com/AleXu224/zzz_packet_capture>
- **License**: MIT License
- **Copyright**: Copyright (c) AleXu224 and contributors
- **Role**: Original C++ packet capture implementation, protocol analysis, and
  ZOD export specification.
- **License Text**: [licenses/MIT-AleXu224-zzz_packet_capture.txt](licenses/MIT-AleXu224-zzz_packet_capture.txt)

### 3. `emmachase/pktmon` (ABI & Layout Reference)
- **Repository**: <https://github.com/emmachase/pktmon>
- **License**: MIT License
- **Copyright**: Copyright (c) 2025 emmachase
- **Role**: Reference for Windows `PktMonApi.dll` C ABI structure definitions
  (`PACKETMONITOR_PROTOCOL_CONSTRAINT`, `CPktMonLegacyFilter`) consulted when
  implementing the isolated, non-preemptive FFI backend in `zzz-capture/src/pktmon.rs`.
- **License Text**: [licenses/MIT-emmachase-pktmon.txt](licenses/MIT-emmachase-pktmon.txt)

## Key Rust Crate Dependencies (`zzz-cli` / `zzz-capture-engine` Default Build)

All direct dependencies in the default Windows `pktmon` build of `zzz-cli` /
`zzz-capture-engine` are licensed under MIT and/or Apache-2.0:

| Crate | License | Repository / Source |
| --- | --- | --- |
| `windows-sys` / `windows-link` | MIT OR Apache-2.0 | <https://github.com/microsoft/windows-rs> |
| `serde` / `serde_json` | MIT OR Apache-2.0 | <https://github.com/serde-rs/serde> |
| `clap` | MIT OR Apache-2.0 | <https://github.com/clap-rs/clap> |
| `num-bigint` / `num-integer` / `num-traits` | MIT OR Apache-2.0 | <https://github.com/rust-num/num-bigint> |
| `ureq` | MIT OR Apache-2.0 | <https://github.com/algesten/ureq> |

See [licenses/MIT-windows-rs.txt](licenses/MIT-windows-rs.txt) and
[licenses/Apache-2.0.txt](licenses/Apache-2.0.txt) for full license texts.

## Optional Non-Default Backends

- **`windivert` feature** (`zzz-capture --no-default-features --features windivert`):
  Disabled by default. WinDivert (`WinDivert.dll` / `WinDivert64.sys`) is dual-licensed
  under LGPLv3 / GPLv2 and is **not** compiled into or shipped with the default
  `pktmon` release build of `zzz-capture-engine.exe` or `zzzcli.exe`.
- **Linux `libpcap` backend**: Only compiled on `target_os = "linux"` via the
  `pcap` crate (MIT / Apache-2.0), dynamically linked against system `libpcap`.
