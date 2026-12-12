//! Windows native capture backend powered by Windows Packet Monitor (`PktMonApi.dll`).
//!
//! Zero third-party drivers and zero WinDivert dependency:
//!
//! * On Windows 11+, uses the official real-time stream API exported by
//!   `PktMonApi.dll` (`PacketMonitorInitialize`, `PacketMonitorCreateLiveSession`,
//!   `PacketMonitorCreateRealtimeStream`, ...).
//! * On Windows 10 (2004 / 19041+), where `PktMonApi.dll` only exports the
//!   `Pktmon*` control functions, uses `Pktmon*` together with an isolated
//!   real-time ETW trace session (`advapi32.dll` + `tdh.dll`) subscribing to the
//!   `Microsoft-Windows-PktMon` provider.
//!
//! Safety guarantees:
//! * Never registers global console control hooks that issue global `pktmon stop`
//!   or unload the `PktMon` kernel driver.
//! * Checks whether a `PktMon` session is already active before starting; if so,
//!   returns [`CaptureError::SessionBusy`] without disturbing the existing session.
//! * On [`Capture::stop`] or [`Drop`], releases only the session/stream created
//!   by this instance.

use std::collections::VecDeque;
use std::ffi::{c_void, CString};
use std::mem::{offset_of, size_of};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    FreeLibrary, GetLastError, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_BUSY,
    ERROR_SERVICE_ALREADY_RUNNING, ERROR_SHARING_VIOLATION, ERROR_SUCCESS,
    ERROR_WMI_INSTANCE_NOT_FOUND, HMODULE, INVALID_HANDLE_VALUE, NO_ERROR,
};
use windows_sys::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    TdhGetProperty, CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_DISABLE_PROVIDER,
    EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD, EVENT_TRACE_CONTROL_FLUSH,
    EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW,
    EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, PROCESSTRACE_HANDLE,
    PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, PROPERTY_DATA_DESCRIPTOR,
    TRACE_LEVEL_INFORMATION, WNODE_FLAG_TRACED_GUID,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

use crate::link::strip_link_layer;
use crate::packet::{parse_udp, Ipv4Reassembler};
use crate::{CaptureError, Direction, Packet, GAME_PORT};

/// `LINKTYPE_ETHERNET`, used when PktMon delivers Ethernet frames.
const LINKTYPE_ETHERNET: i32 = 1;
/// UDP protocol number (IPPROTO_UDP).
const IPPROTO_UDP: u8 = 17;

/// Official `PacketMonitorInitialize` API version 1.0 (`0x0001_0000`).
const PACKETMONITOR_API_VERSION: u32 = 0x0001_0000;
const PACKETMONITOR_MAX_NAME_LENGTH: usize = 64;
/// Microsoft docs specify allowed `BufferSizeMultiplier` range `1..=10`
/// (default buffer is 256 KB; 10 => 2.5 MB ring buffer).
const PACKETMONITOR_BUFFER_SIZE_MULTIPLIER: u16 = 10;
const PACKETMONITOR_TRUNCATION_SIZE: u16 = 9000;
/// `PACKETMONITOR_DATA_SOURCE_KIND` enum values.
const PACKETMONITOR_DATA_SOURCE_KIND_ALL: i32 = 0;
const PACKETMONITOR_DATA_SOURCE_KIND_NETWORK_INTERFACE: i32 = 1;
/// `HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)` (122) and `ERROR_MORE_DATA` (234).
const HRESULT_INSUFFICIENT_BUFFER: u32 = 0x8007_007A;
const HRESULT_MORE_DATA: u32 = 0x8007_00EA;

/// `PACKETMONITOR_STREAM_EVENT_KIND` enum values.
const STREAM_EVENT_STARTED: u32 = 0;
const STREAM_EVENT_STOPPED: u32 = 1;
const STREAM_EVENT_FATAL_ERROR: u32 = 2;
const STREAM_EVENT_PROCESS_INFO: u32 = 3;

/// PktMon packet payload type tags (`PKTMON_PACKET_TYPE`).
const PKTMON_PAYLOAD_UNKNOWN: u16 = 0;
const PKTMON_PAYLOAD_ETHERNET: u16 = 1;
const PKTMON_PAYLOAD_WIFI: u16 = 2;
const PKTMON_PAYLOAD_IP: u16 = 3;

/// PktMon direction tags (`PKTMON_DIRECTION_TAG`).
const PKTMON_DIR_IN: u16 = 1;
const PKTMON_DIR_OUT: u16 = 2;
const PKTMON_DIR_RX: u16 = 3;
const PKTMON_DIR_TX: u16 = 4;
const PKTMON_DIR_INGRESS: u16 = 5;
const PKTMON_DIR_EGRESS: u16 = 6;

/// `Microsoft-Windows-PktMon` ETW provider GUID (`4d4f80d9-c8bd-4d73-bb5b-19c90402c5ac`).
const PKTMON_PROVIDER_GUID: GUID = GUID {
    data1: 0x4d4f_80d9,
    data2: 0xc8bd,
    data3: 0x4d73,
    data4: [0xbb, 0x5b, 0x19, 0xc9, 0x04, 0x02, 0xc5, 0xac],
};

/// ETW keyword for `Microsoft-Windows-PktMon` packet payload events (`Payload = 0x10`).
const PKTMON_KEYWORD_PAYLOAD: u64 = 0x10;
/// Event ID 160 = FramePayload.
const PKTMON_EVENT_FRAME_PAYLOAD: u16 = 160;
/// Maximum payload bytes accepted from a single PktMon event.
const MAX_PKTMON_PAYLOAD_BYTES: usize = 65_536;
/// Ring size for deduplicating multi-component copies of the same packet.
const DEDUP_WINDOW: usize = 512;

/// Unique suffix counter so concurrent/back-to-back runs in one process never
/// collide on the ETW logger session name.
static SESSION_SEQ: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------
// Shared packet parsing and multi-component deduplication (pure Rust, tested)
// ---------------------------------------------------------------------------

/// Bounded FIFO set keyed by `(pkt_group_id, pkt_number)`.
///
/// PktMon observes a packet at every network-stack component it traverses
/// (NIC, NDIS filter, TCPIP, ...), sharing the same `pkt_group_id` and
/// `pkt_number`. Delivering only the first copy that yields a valid UDP
/// datagram prevents packet counters and region-detection windows from being
/// inflated 3x-5x.
#[derive(Debug)]
struct PacketDeduper {
    capacity: usize,
    recent: VecDeque<(u64, u16)>,
}

impl PacketDeduper {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            recent: VecDeque::with_capacity(capacity),
        }
    }

    /// Returns `true` if this packet key has not been seen recently and records
    /// it. A `pkt_group_id` of `0` bypasses deduplication.
    fn accept(&mut self, pkt_group_id: u64, pkt_number: u16) -> bool {
        if pkt_group_id == 0 {
            return true;
        }
        let key = (pkt_group_id, pkt_number);
        if self.recent.contains(&key) {
            return false;
        }
        if self.recent.len() >= self.capacity {
            self.recent.pop_front();
        }
        self.recent.push_back(key);
        true
    }
}

/// Optional direction hint reported by PktMon metadata (`PKTMON_DIRECTION_TAG`).
fn metadata_direction_is_outbound(direction_name: u16) -> Option<bool> {
    match direction_name {
        PKTMON_DIR_OUT | PKTMON_DIR_TX | PKTMON_DIR_EGRESS => Some(true),
        PKTMON_DIR_IN | PKTMON_DIR_RX | PKTMON_DIR_INGRESS => Some(false),
        _ => None,
    }
}

/// Strips an unencrypted IEEE 802.11 Wi-Fi data frame carrying an LLC/SNAP
/// IPv4 or IPv6 payload and returns the inner IP slice.
fn strip_wifi_80211(frame: &[u8]) -> Option<&[u8]> {
    if frame.len() < 24 {
        return None;
    }
    let fc = u16::from_le_bytes([frame[0], frame[1]]);
    // Type bits [3:2] == 2 (Data); Protected bit 14 == 0 (unencrypted).
    if (fc & 0x000C) != 0x0008 || (fc & 0x4000) != 0 {
        return None;
    }
    // 4-address WDS header when both ToDS and FromDS are set.
    let mut header_size = if (fc & 0x0300) == 0x0300 { 30 } else { 24 };
    // QoS Data subtype (bit 7).
    if (fc & 0x0080) != 0 {
        // Reject A-MSDU frames (bit 7 of QoS control).
        if frame.len() < header_size + 2 || (frame[header_size] & 0x80) != 0 {
            return None;
        }
        header_size += 2;
        // +HTC / Order bit 15 adds a 4-byte HT Control field.
        if (fc & 0x8000) != 0 {
            header_size += 4;
        }
    }

    // Some NDIS Native Wi-Fi miniports pad 26/30-byte 802.11 headers to a
    // 4-byte boundary before LLC/SNAP. Check the exact offset first, then the
    // 2-byte aligned offset if applicable.
    let mut candidate_offsets = [header_size, header_size];
    let candidate_count = if header_size % 4 == 2 {
        candidate_offsets[1] = header_size + 2;
        2
    } else {
        1
    };

    for &snap_offset in &candidate_offsets[..candidate_count] {
        if frame.len() < snap_offset + 8 {
            continue;
        }
        let snap = &frame[snap_offset..snap_offset + 8];
        if snap[0..5] == [0xAA, 0xAA, 0x03, 0x00, 0x00] && (snap[5] == 0x00 || snap[5] == 0xF8) {
            let ethertype = u16::from_be_bytes([snap[6], snap[7]]);
            if ethertype == 0x0800 || ethertype == 0x86DD {
                return Some(&frame[snap_offset + 8..]);
            }
        }
    }
    None
}

fn looks_like_ip(slice: &[u8]) -> bool {
    match slice.first().copied().map(|b| (b >> 4, b & 0x0F)) {
        Some((4, ihl)) => {
            let header_len = usize::from(ihl) * 4;
            header_len >= 20 && slice.len() >= header_len
        }
        Some((6, _)) => slice.len() >= 40,
        _ => false,
    }
}

fn is_ipv4_udp_fragment(ip_slice: &[u8]) -> bool {
    if ip_slice.len() < 20 || (ip_slice[0] >> 4) != 4 || ip_slice[9] != IPPROTO_UDP {
        return false;
    }
    let flags_and_offset = u16::from_be_bytes([ip_slice[6], ip_slice[7]]);
    (flags_and_offset & 0x3FFF) != 0
}

fn extract_ip_payload(packet_type: u16, bytes: &[u8]) -> Option<&[u8]> {
    match packet_type {
        PKTMON_PAYLOAD_ETHERNET => strip_link_layer(LINKTYPE_ETHERNET, bytes),
        // On Native Wi-Fi miniports, PktMon delivers either IEEE 802.11 frames
        // or Ethernet-emulated frames. Do not fall through undecodable encrypted
        // 802.11 frames into raw-IP probing.
        PKTMON_PAYLOAD_WIFI => {
            strip_wifi_80211(bytes).or_else(|| strip_link_layer(LINKTYPE_ETHERNET, bytes))
        }
        PKTMON_PAYLOAD_IP => looks_like_ip(bytes).then_some(bytes),
        // Try explicit link-layer framing (Ethernet, 802.11) before raw-IP probing
        // so 802.11 frames whose first nibble happens to be 4 or 6 are stripped first.
        PKTMON_PAYLOAD_UNKNOWN => strip_link_layer(LINKTYPE_ETHERNET, bytes)
            .or_else(|| strip_wifi_80211(bytes))
            .or_else(|| looks_like_ip(bytes).then_some(bytes)),
        _ => None,
    }
}

fn normalize_ports(ports: &[u16]) -> Vec<u16> {
    let mut out = Vec::new();
    for &port in ports {
        if port != 0 && !out.contains(&port) {
            out.push(port);
        }
    }
    if out.is_empty() {
        out.push(GAME_PORT);
    }
    out
}

/// Parses a raw PktMon packet payload into a game [`Packet`] for `ports`,
/// reassembling fragmented IPv4 UDP packets when `reassembler` is provided.
///
/// Supports Ethernet frames (`PKTMON_PAYLOAD_ETHERNET`, including VLAN tags),
/// IEEE 802.11 Wi-Fi frames (`PKTMON_PAYLOAD_WIFI`, with Ethernet fallback
/// for Native Wi-Fi miniports), raw IPv4/IPv6 packets (`PKTMON_PAYLOAD_IP`,
/// e.g. Wintun/VPN adapters), and unknown payloads via fallback probing.
fn decode_pktmon_payload_with_reassembler(
    packet_type: u16,
    bytes: &[u8],
    ports: &[u16],
    direction_name: Option<u16>,
    reassembler: Option<&mut Ipv4Reassembler>,
    now_sec: i64,
) -> Option<(Packet, bool)> {
    let ip_slice = extract_ip_payload(packet_type, bytes)?;
    let ip_packet = match reassembler {
        Some(r) => r.process_ip(ip_slice, now_sec)?,
        None => std::borrow::Cow::Borrowed(ip_slice),
    };
    let udp = parse_udp(&ip_packet)?;

    let matched_dst = ports.contains(&udp.destination_port);
    let matched_src = ports.contains(&udp.source_port);
    if !matched_src && !matched_dst {
        return None;
    }

    // Port-based direction matches WinDivert and libpcap backends: client uses
    // an ephemeral port to send to a game port (e.g. 20501), server sends from it.
    let outgoing = matched_dst;
    let direction_conflict = direction_name
        .and_then(metadata_direction_is_outbound)
        .is_some_and(|hint| hint != outgoing);

    let direction = if outgoing {
        Direction::Outgoing
    } else {
        Direction::Incoming
    };

    Some((
        Packet {
            direction,
            timestamp: now_sec,
            data: udp.payload.to_vec(),
        },
        direction_conflict,
    ))
}

#[cfg(test)]
fn decode_pktmon_payload(
    packet_type: u16,
    bytes: &[u8],
    port: u16,
    direction_name: Option<u16>,
) -> Option<(Packet, bool)> {
    decode_pktmon_payload_with_reassembler(
        packet_type,
        bytes,
        &[port],
        direction_name,
        None,
        unix_seconds(),
    )
}

fn unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn classify_win32_error(operation: &'static str, code: u32) -> CaptureError {
    match code {
        ERROR_ACCESS_DENIED => CaptureError::PermissionDenied {
            device: "pktmon".to_string(),
        },
        ERROR_SHARING_VIOLATION
        | ERROR_BUSY
        | ERROR_ALREADY_EXISTS
        | ERROR_SERVICE_ALREADY_RUNNING => CaptureError::SessionBusy(format!(
            "{operation} reported active session conflict (Win32 error {code})"
        )),
        other => CaptureError::PktMonFailed {
            operation,
            code: other,
        },
    }
}

fn classify_hresult(operation: &'static str, hr: i32) -> CaptureError {
    let raw = hr as u32;
    // HRESULT_FROM_WIN32(x) has facility 0x8007_xxxx.
    if (raw & 0xFFFF_0000) == 0x8007_0000 {
        return classify_win32_error(operation, raw & 0xFFFF);
    }
    // E_ACCESSDENIED (0x80070005) is handled above; handle generic busy/access codes too.
    CaptureError::PktMonFailed {
        operation,
        code: raw,
    }
}

fn should_fallback_from_realtime_error(error: &CaptureError) -> bool {
    !matches!(
        error,
        CaptureError::PermissionDenied { .. }
            | CaptureError::SessionBusy(_)
            | CaptureError::OpenFailed { code: 5, .. }
    )
}

fn wide_null(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn load_symbol<T>(module: HMODULE, name: &'static str) -> Option<T> {
    let c_name = CString::new(name).ok()?;
    let addr = GetProcAddress(module, c_name.as_ptr() as *const u8)?;
    Some(std::mem::transmute_copy(&addr))
}

// ---------------------------------------------------------------------------
// Shared counters and callback sink
// ---------------------------------------------------------------------------

struct SharedCounters {
    ports: Vec<u16>,
    stopped: AtomicBool,
    packets: AtomicU64,
    skipped: AtomicU64,
    dropped_events: AtomicU64,
    missed_packets: AtomicU64,
    direction_conflicts: AtomicU64,
    stream_warnings: AtomicU64,
    stream_error_code: AtomicU32,
    stream_fatal: AtomicBool,
    data_source_count: AtomicUsize,
}

impl SharedCounters {
    fn reset_for_fallback(&self) {
        self.stopped.store(false, Ordering::Release);
        self.packets.store(0, Ordering::Relaxed);
        self.skipped.store(0, Ordering::Relaxed);
        self.dropped_events.store(0, Ordering::Relaxed);
        self.missed_packets.store(0, Ordering::Release);
        self.direction_conflicts.store(0, Ordering::Relaxed);
        self.stream_warnings.store(0, Ordering::Relaxed);
        self.stream_error_code.store(0, Ordering::Release);
        self.stream_fatal.store(false, Ordering::Release);
        self.data_source_count.store(0, Ordering::Release);
    }
}

struct SinkState {
    counters: Arc<SharedCounters>,
    sender: Mutex<Option<mpsc::Sender<Packet>>>,
    deduper: Mutex<PacketDeduper>,
    /// Optional IPv4 fragment reassembler. Live PktMon sessions install kernel
    /// L4 UDP port filters, which under RFC 791 cannot match trailing IPv4
    /// fragments (`frag_offset > 0`, no UDP header); keeping `reassembler` as
    /// `None` on kernel-port-filtered live sessions preserves immediate Fragment 0
    /// delivery instead of swallowing Fragment 0 until TTL eviction.
    reassembler: Option<Mutex<Ipv4Reassembler>>,
}

impl SinkState {
    fn new(counters: Arc<SharedCounters>, sender: mpsc::Sender<Packet>) -> Self {
        Self {
            counters,
            sender: Mutex::new(Some(sender)),
            deduper: Mutex::new(PacketDeduper::new(DEDUP_WINDOW)),
            reassembler: None,
        }
    }

    #[cfg(test)]
    fn with_reassembler(counters: Arc<SharedCounters>, sender: mpsc::Sender<Packet>) -> Self {
        Self {
            counters,
            sender: Mutex::new(Some(sender)),
            deduper: Mutex::new(PacketDeduper::new(DEDUP_WINDOW)),
            reassembler: Some(Mutex::new(Ipv4Reassembler::new())),
        }
    }

    fn close_sender(&self) {
        if let Ok(mut guard) = self.sender.lock() {
            guard.take();
        }
    }

    fn accept_dedup(&self, pkt_group_id: u64, pkt_number: u16) -> bool {
        if let Ok(mut deduper) = self.deduper.lock() {
            deduper.accept(pkt_group_id, pkt_number)
        } else {
            true
        }
    }

    fn deliver(
        &self,
        packet_type: u16,
        bytes: &[u8],
        pkt_group_id: u64,
        pkt_number: u16,
        direction_name: Option<u16>,
    ) {
        if self.counters.stopped.load(Ordering::Acquire) {
            return;
        }
        let now_sec = unix_seconds();

        let (packet, conflict) = if let Some(reassembler_lock) = self.reassembler.as_ref() {
            let Some(ip_slice) = extract_ip_payload(packet_type, bytes) else {
                self.counters.skipped.fetch_add(1, Ordering::Relaxed);
                return;
            };
            if is_ipv4_udp_fragment(ip_slice) {
                // Only deduplicate valid IPv4 UDP fragments so undecodable outer
                // frames never blacklist later decodable copies, while duplicate
                // copies of the same fragment do not churn the reassembly table.
                if !self.accept_dedup(pkt_group_id, pkt_number) {
                    return;
                }
                let assembled = {
                    let mut reassembler = reassembler_lock
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    reassembler.process_ip(ip_slice, now_sec)
                };
                let Some(ip_packet) = assembled else {
                    return;
                };
                let Some(decoded) = decode_pktmon_payload_with_reassembler(
                    PKTMON_PAYLOAD_IP,
                    &ip_packet,
                    &self.counters.ports,
                    direction_name,
                    None,
                    now_sec,
                ) else {
                    self.counters.skipped.fetch_add(1, Ordering::Relaxed);
                    return;
                };
                decoded
            } else {
                let Some(decoded) = decode_pktmon_payload_with_reassembler(
                    PKTMON_PAYLOAD_IP,
                    ip_slice,
                    &self.counters.ports,
                    direction_name,
                    None,
                    now_sec,
                ) else {
                    self.counters.skipped.fetch_add(1, Ordering::Relaxed);
                    return;
                };
                if !self.accept_dedup(pkt_group_id, pkt_number) {
                    return;
                }
                decoded
            }
        } else {
            // Decode BEFORE deduplicating so undecodable multi-component copies
            // (encrypted 802.11, PPPoE 0x8864, outer VPN tunnel packets) never
            // blacklist subsequent decodable plaintext Ethernet/IP copies.
            let Some(decoded) = decode_pktmon_payload_with_reassembler(
                packet_type,
                bytes,
                &self.counters.ports,
                direction_name,
                None,
                now_sec,
            ) else {
                self.counters.skipped.fetch_add(1, Ordering::Relaxed);
                return;
            };
            if !self.accept_dedup(pkt_group_id, pkt_number) {
                return;
            }
            decoded
        };

        if conflict {
            self.counters
                .direction_conflicts
                .fetch_add(1, Ordering::Relaxed);
        }
        if let Ok(guard) = self.sender.lock() {
            if let Some(tx) = guard.as_ref() {
                if tx.send(packet).is_ok() {
                    self.counters.packets.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Windows 11+ PacketMonitor* RealTime Stream API
// ---------------------------------------------------------------------------

type PmHandle = *mut c_void;
type PmSession = *mut c_void;
type PmStream = *mut c_void;

type PmInitializeFn = unsafe extern "system" fn(u32, *mut c_void, *mut PmHandle) -> i32;
type PmUninitializeFn = unsafe extern "system" fn(PmHandle);
type PmEnumDataSourcesFn =
    unsafe extern "system" fn(PmHandle, i32, u8, usize, *mut usize, *mut c_void) -> i32;
type PmCreateLiveSessionFn = unsafe extern "system" fn(PmHandle, *const u16, *mut PmSession) -> i32;
type PmAddSingleDataSourceToSessionFn = unsafe extern "system" fn(PmSession, *const c_void) -> i32;
type PmSetSessionActiveFn = unsafe extern "system" fn(PmSession, u8) -> i32;
type PmCreateRealtimeStreamFn = unsafe extern "system" fn(
    PmHandle,
    *const PacketMonitorRealTimeStreamConfiguration,
    *mut PmStream,
) -> i32;
type PmAttachOutputToSessionFn = unsafe extern "system" fn(PmSession, PmStream) -> i32;
type PmCloseSessionHandleFn = unsafe extern "system" fn(PmSession);
type PmCloseRealtimeStreamFn = unsafe extern "system" fn(PmStream);
type PmAddCaptureConstraintFn =
    unsafe extern "system" fn(PmSession, *const PacketMonitorProtocolConstraint) -> i32;

type PmStreamDataCallback =
    unsafe extern "system" fn(*mut c_void, *const PacketMonitorStreamDataDescriptor);
type PmStreamEventCallback = unsafe extern "system" fn(*mut c_void, *const c_void, u32);

/// Matches `PACKETMONITOR_DATA_SOURCE_LIST`.
#[repr(C)]
struct PacketMonitorDataSourceList {
    num_data_sources: u32,
    data_sources: [*const c_void; 1],
}

/// Matches `PACKETMONITOR_STREAM_STOP_INFO_OUT`.
#[repr(C)]
#[derive(Clone, Copy)]
struct PacketMonitorStreamStopInfoOut {
    is_fatal_error: u8,
    reason: u32,
}

/// Matches `PACKETMONITOR_STREAM_PROCESS_INFO_OUT`.
#[repr(C)]
#[derive(Clone, Copy)]
struct PacketMonitorStreamProcessInfoOut {
    is_warning: u8,
    reason: u32,
    packet_length: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PacketMonitorRealTimeStreamConfiguration {
    user_context: *mut c_void,
    event_callback: PmStreamEventCallback,
    data_callback: PmStreamDataCallback,
    buffer_size_multiplier: u16,
    truncation_size: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PacketMonitorStreamDataDescriptor {
    data: *const c_void,
    data_size: u32,
    metadata_offset: u32,
    packet_offset: u32,
    packet_length: u32,
    missed_packet_write_count: u32,
    missed_packet_read_count: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PacketMonitorStreamMetadata {
    pkt_group_id: u64,
    pkt_count: u16,
    appearance_count: u16,
    direction_name: u16,
    packet_type: u16,
    component_id: u16,
    edge_id: u16,
    reserved: u16,
    drop_reason: u32,
    drop_location: u32,
    processor: u16,
    timestamp: i64,
}

/// Matches `PACKETMONITOR_IP_ADDRESS`, which contains `ULONGLONG IPv6[2]` and
/// therefore has 8-byte alignment in the Windows ABI.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct PacketMonitorIpAddress {
    bytes: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PacketMonitorProtocolConstraint {
    name: [u16; PACKETMONITOR_MAX_NAME_LENGTH],
    is_present: u32,
    mac_1: [u8; 6],
    mac_2: [u8; 6],
    vlan_id: u16,
    ether_type: u16,
    dscp: u16,
    transport_protocol: u8,
    ip_1: PacketMonitorIpAddress,
    ip_2: PacketMonitorIpAddress,
    ip_1_prefix: u8,
    ip_2_prefix: u8,
    port_1: u16,
    port_2: u16,
    tcp_flags: u8,
    encap_type: u32,
    vxlan_port: u16,
    packets: u64,
    bytes: u64,
}

impl PacketMonitorProtocolConstraint {
    fn udp_port(name_str: &str, port: u16, is_source: bool) -> Self {
        let mut name = [0u16; PACKETMONITOR_MAX_NAME_LENGTH];
        for (slot, unit) in name.iter_mut().zip(
            name_str
                .encode_utf16()
                .take(PACKETMONITOR_MAX_NAME_LENGTH - 1),
        ) {
            *slot = unit;
        }
        // Bit 5 = TransportProtocol, Bit 11 = Port1 (source), Bit 12 = Port2 (destination).
        let port_bit = if is_source { 1u32 << 11 } else { 1u32 << 12 };
        let is_present = (1u32 << 5) | port_bit;
        Self {
            name,
            is_present,
            mac_1: [0; 6],
            mac_2: [0; 6],
            vlan_id: 0,
            ether_type: 0,
            dscp: 0,
            transport_protocol: IPPROTO_UDP,
            ip_1: PacketMonitorIpAddress { bytes: [0; 16] },
            ip_2: PacketMonitorIpAddress { bytes: [0; 16] },
            ip_1_prefix: 0,
            ip_2_prefix: 0,
            port_1: if is_source { port } else { 0 },
            port_2: if is_source { 0 } else { port },
            tcp_flags: 0,
            encap_type: 0,
            vxlan_port: 0,
            packets: 0,
            bytes: 0,
        }
    }

    fn udp_source_port(port: u16) -> Self {
        let name = format!("ZZZ UDP src {port}");
        Self::udp_port(&name, port, true)
    }

    fn udp_destination_port(port: u16) -> Self {
        let name = format!("ZZZ UDP dst {port}");
        Self::udp_port(&name, port, false)
    }
}

/// Extracts and bounds-checks the `PACKETMONITOR_DATA_SOURCE_SPECIFICATION`
/// pointer table from a `PacketMonitorEnumDataSources` output buffer.
fn extract_data_source_pointers(
    buffer: &[u64],
    valid_bytes: usize,
) -> Result<Vec<*const c_void>, CaptureError> {
    let available = std::mem::size_of_val(buffer).min(valid_bytes);
    if available < size_of::<PacketMonitorDataSourceList>() {
        return Ok(Vec::new());
    }
    let list = unsafe { &*(buffer.as_ptr() as *const PacketMonitorDataSourceList) };
    let count = list.num_data_sources as usize;
    if count == 0 {
        return Ok(Vec::new());
    }
    let header_offset = offset_of!(PacketMonitorDataSourceList, data_sources);
    let max_entries = available.saturating_sub(header_offset) / size_of::<*const c_void>();
    if count > max_entries {
        return Err(CaptureError::PktMonFailed {
            operation: "PacketMonitorEnumDataSources(bounds)",
            code: list.num_data_sources,
        });
    }
    let first_ptr = ptr::addr_of!(list.data_sources) as *const *const c_void;
    let slice = unsafe { std::slice::from_raw_parts(first_ptr, count) };
    Ok(slice.iter().copied().filter(|p| !p.is_null()).collect())
}

struct RealtimeApi {
    initialize: PmInitializeFn,
    uninitialize: PmUninitializeFn,
    enum_data_sources: PmEnumDataSourcesFn,
    create_live_session: PmCreateLiveSessionFn,
    add_single_data_source_to_session: PmAddSingleDataSourceToSessionFn,
    set_session_active: PmSetSessionActiveFn,
    create_realtime_stream: PmCreateRealtimeStreamFn,
    attach_output_to_session: PmAttachOutputToSessionFn,
    close_session_handle: PmCloseSessionHandleFn,
    close_realtime_stream: PmCloseRealtimeStreamFn,
    add_capture_constraint: PmAddCaptureConstraintFn,
}

impl RealtimeApi {
    unsafe fn try_load(module: HMODULE) -> Option<Self> {
        Some(Self {
            initialize: load_symbol(module, "PacketMonitorInitialize")?,
            uninitialize: load_symbol(module, "PacketMonitorUninitialize")?,
            enum_data_sources: load_symbol(module, "PacketMonitorEnumDataSources")?,
            create_live_session: load_symbol(module, "PacketMonitorCreateLiveSession")?,
            add_single_data_source_to_session: load_symbol(
                module,
                "PacketMonitorAddSingleDataSourceToSession",
            )?,
            set_session_active: load_symbol(module, "PacketMonitorSetSessionActive")?,
            create_realtime_stream: load_symbol(module, "PacketMonitorCreateRealtimeStream")?,
            attach_output_to_session: load_symbol(module, "PacketMonitorAttachOutputToSession")?,
            close_session_handle: load_symbol(module, "PacketMonitorCloseSessionHandle")?,
            close_realtime_stream: load_symbol(module, "PacketMonitorCloseRealtimeStream")?,
            add_capture_constraint: load_symbol(module, "PacketMonitorAddCaptureConstraint")?,
        })
    }

    fn attach_data_sources(
        &self,
        handle: PmHandle,
        session: PmSession,
        kind: i32,
    ) -> Result<usize, CaptureError> {
        let mut capacity: usize = 0;
        let mut buffer: Vec<u64> = Vec::new();
        for _ in 0..8 {
            let mut needed: usize = 0;
            let buf_ptr = if buffer.is_empty() {
                ptr::null_mut()
            } else {
                buffer.as_mut_ptr() as *mut c_void
            };
            let buf_bytes = std::mem::size_of_val(buffer.as_slice());
            // showHidden = 0 (FALSE) suppresses duplicate component registrations
            // per Microsoft PacketMonitorEnumDataSources documentation.
            let hr = unsafe {
                (self.enum_data_sources)(handle, kind, 0, buf_bytes, &mut needed, buf_ptr)
            };
            let raw = hr as u32;
            let needs_resize =
                (hr >= 0 || raw == HRESULT_INSUFFICIENT_BUFFER || raw == HRESULT_MORE_DATA)
                    && needed > buf_bytes;
            if needs_resize {
                capacity = needed;
                buffer.resize(capacity.div_ceil(size_of::<u64>()), 0);
                continue;
            }
            if hr < 0 {
                return Err(classify_hresult("PacketMonitorEnumDataSources", hr));
            }
            let valid_bytes = if needed > 0 {
                needed.min(buf_bytes)
            } else {
                buf_bytes
            };
            let pointers = extract_data_source_pointers(&buffer, valid_bytes)?;
            if pointers.is_empty() {
                return Ok(0);
            }
            let mut attached = 0usize;
            let mut last_error: Option<i32> = None;
            for source_ptr in pointers {
                let add_hr =
                    unsafe { (self.add_single_data_source_to_session)(session, source_ptr) };
                if add_hr >= 0 {
                    attached += 1;
                } else {
                    last_error = Some(add_hr);
                }
            }
            if attached > 0 {
                return Ok(attached);
            }
            if let Some(err_hr) = last_error {
                return Err(classify_hresult(
                    "PacketMonitorAddSingleDataSourceToSession",
                    err_hr,
                ));
            }
            return Ok(0);
        }
        Err(CaptureError::PktMonFailed {
            operation: "PacketMonitorEnumDataSources(retries)",
            code: capacity as u32,
        })
    }
}

unsafe extern "system" fn realtime_event_callback(
    context: *mut c_void,
    event_info: *const c_void,
    event_kind: u32,
) {
    if context.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let sink = &*(context as *const SinkState);
        match event_kind {
            STREAM_EVENT_STARTED => {}
            STREAM_EVENT_STOPPED | STREAM_EVENT_FATAL_ERROR => {
                // Ignore the normal Stopped callback triggered by our own shutdown.
                if sink.counters.stopped.load(Ordering::Acquire) {
                    return;
                }
                let (is_fatal, reason) = if !event_info.is_null() {
                    let info =
                        ptr::read_unaligned(event_info as *const PacketMonitorStreamStopInfoOut);
                    (
                        event_kind == STREAM_EVENT_FATAL_ERROR || info.is_fatal_error != 0,
                        info.reason,
                    )
                } else {
                    (event_kind == STREAM_EVENT_FATAL_ERROR, 0)
                };
                if is_fatal {
                    sink.counters.stream_fatal.store(true, Ordering::Release);
                }
                if reason != 0 {
                    sink.counters
                        .stream_error_code
                        .store(reason, Ordering::Release);
                } else if is_fatal {
                    sink.counters
                        .stream_error_code
                        .compare_exchange(0, u32::MAX, Ordering::AcqRel, Ordering::Acquire)
                        .ok();
                }
            }
            STREAM_EVENT_PROCESS_INFO if !event_info.is_null() => {
                let info =
                    ptr::read_unaligned(event_info as *const PacketMonitorStreamProcessInfoOut);
                let _ = info.packet_length;
                if info.is_warning != 0 {
                    sink.counters
                        .stream_warnings
                        .fetch_add(1, Ordering::Relaxed);
                } else if info.reason != 0 {
                    sink.counters
                        .stream_error_code
                        .compare_exchange(0, info.reason, Ordering::AcqRel, Ordering::Acquire)
                        .ok();
                }
            }
            _ => {}
        }
    }));
}

unsafe extern "system" fn realtime_data_callback(
    context: *mut c_void,
    data: *const PacketMonitorStreamDataDescriptor,
) {
    if context.is_null() || data.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let sink = &*(context as *const SinkState);
        let descriptor = &*data;
        let missed = (descriptor.missed_packet_write_count as u64)
            .saturating_add(descriptor.missed_packet_read_count as u64);
        if missed > 0 {
            sink.counters
                .missed_packets
                .fetch_add(missed, Ordering::Relaxed);
        }
        if descriptor.data.is_null() || descriptor.packet_length == 0 {
            return;
        }
        let data_size = descriptor.data_size as usize;
        let meta_end = (descriptor.metadata_offset as usize)
            .saturating_add(size_of::<PacketMonitorStreamMetadata>());
        let pkt_start = descriptor.packet_offset as usize;
        let pkt_len = (descriptor.packet_length as usize).min(MAX_PKTMON_PAYLOAD_BYTES);
        let pkt_end = pkt_start.saturating_add(pkt_len);
        if meta_end > data_size || pkt_end > data_size {
            return;
        }

        let base = descriptor.data as *const u8;
        let metadata = ptr::read_unaligned(
            base.add(descriptor.metadata_offset as usize) as *const PacketMonitorStreamMetadata
        );
        if metadata.drop_reason != 0 {
            sink.counters.dropped_events.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let payload = std::slice::from_raw_parts(base.add(pkt_start), pkt_len);
        sink.deliver(
            metadata.packet_type,
            payload,
            metadata.pkt_group_id,
            metadata.pkt_count,
            Some(metadata.direction_name),
        );
    }));
}

struct RealtimeSession {
    module: HMODULE,
    api: RealtimeApi,
    handle: PmHandle,
    session: PmSession,
    stream: PmStream,
    sink_ptr: *mut SinkState,
    active: bool,
    closed: bool,
}

unsafe impl Send for RealtimeSession {}

impl RealtimeSession {
    fn open(
        module: HMODULE,
        api: RealtimeApi,
        counters: Arc<SharedCounters>,
        sender: mpsc::Sender<Packet>,
    ) -> Result<Self, CaptureError> {
        let ports = counters.ports.clone();
        let mut handle: PmHandle = ptr::null_mut();
        let hr =
            unsafe { (api.initialize)(PACKETMONITOR_API_VERSION, ptr::null_mut(), &mut handle) };
        if hr < 0 {
            return Err(classify_hresult("PacketMonitorInitialize", hr));
        }

        let session_name = wide_null(&format!(
            "ZZZCaptureEngine-{}",
            SESSION_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let mut session: PmSession = ptr::null_mut();
        let hr = unsafe { (api.create_live_session)(handle, session_name.as_ptr(), &mut session) };
        if hr < 0 {
            unsafe { (api.uninitialize)(handle) };
            return Err(classify_hresult("PacketMonitorCreateLiveSession", hr));
        }

        // Attach network interface data sources before activating the session;
        // on Windows 11 24H2+/26H2 a live session with zero attached sources
        // succeeds on SetSessionActive(1) yet delivers zero packets.
        let mut attached_sources = match api.attach_data_sources(
            handle,
            session,
            PACKETMONITOR_DATA_SOURCE_KIND_NETWORK_INTERFACE,
        ) {
            Ok(count) => count,
            Err(error) => {
                unsafe {
                    (api.close_session_handle)(session);
                    (api.uninitialize)(handle);
                }
                return Err(error);
            }
        };
        if attached_sources == 0 {
            attached_sources = match api.attach_data_sources(
                handle,
                session,
                PACKETMONITOR_DATA_SOURCE_KIND_ALL,
            ) {
                Ok(count) => count,
                Err(error) => {
                    unsafe {
                        (api.close_session_handle)(session);
                        (api.uninitialize)(handle);
                    }
                    return Err(error);
                }
            };
        }
        if attached_sources == 0 {
            unsafe {
                (api.close_session_handle)(session);
                (api.uninitialize)(handle);
            }
            return Err(CaptureError::PktMonFailed {
                operation: "PacketMonitorAddSingleDataSourceToSession(no-sources)",
                code: 0,
            });
        }
        counters
            .data_source_count
            .store(attached_sources, Ordering::Release);

        // Add bidirectional UDP constraints (Port1 = source, Port2 = destination)
        // for every configured game port; PktMon ORs multiple constraints on a session.
        for &port in &ports {
            for constraint in [
                PacketMonitorProtocolConstraint::udp_source_port(port),
                PacketMonitorProtocolConstraint::udp_destination_port(port),
            ] {
                let hr = unsafe { (api.add_capture_constraint)(session, &constraint) };
                if hr < 0 {
                    unsafe {
                        (api.close_session_handle)(session);
                        (api.uninitialize)(handle);
                    }
                    return Err(classify_hresult("PacketMonitorAddCaptureConstraint", hr));
                }
            }
        }

        let sink_ptr = Box::into_raw(Box::new(SinkState::new(counters, sender)));
        let config = PacketMonitorRealTimeStreamConfiguration {
            user_context: sink_ptr as *mut c_void,
            event_callback: realtime_event_callback,
            data_callback: realtime_data_callback,
            buffer_size_multiplier: PACKETMONITOR_BUFFER_SIZE_MULTIPLIER,
            truncation_size: PACKETMONITOR_TRUNCATION_SIZE,
        };

        let mut stream: PmStream = ptr::null_mut();
        let hr = unsafe { (api.create_realtime_stream)(handle, &config, &mut stream) };
        if hr < 0 {
            unsafe {
                (api.close_session_handle)(session);
                (api.uninitialize)(handle);
                drop(Box::from_raw(sink_ptr));
            }
            return Err(classify_hresult("PacketMonitorCreateRealtimeStream", hr));
        }

        let hr = unsafe { (api.attach_output_to_session)(session, stream) };
        if hr < 0 {
            unsafe {
                let sink = &*sink_ptr;
                sink.counters.stopped.store(true, Ordering::Release);
                (api.close_realtime_stream)(stream);
                (api.close_session_handle)(session);
                (api.uninitialize)(handle);
                drop(Box::from_raw(sink_ptr));
            }
            return Err(classify_hresult("PacketMonitorAttachOutputToSession", hr));
        }

        let hr = unsafe { (api.set_session_active)(session, 1) };
        if hr < 0 {
            unsafe {
                let sink = &*sink_ptr;
                sink.counters.stopped.store(true, Ordering::Release);
                (api.close_realtime_stream)(stream);
                (api.close_session_handle)(session);
                (api.uninitialize)(handle);
                drop(Box::from_raw(sink_ptr));
            }
            return Err(classify_hresult("PacketMonitorSetSessionActive", hr));
        }

        Ok(Self {
            module,
            api,
            handle,
            session,
            stream,
            sink_ptr,
            active: true,
            closed: false,
        })
    }

    fn shutdown(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        unsafe {
            if !self.sink_ptr.is_null() {
                let sink = &*self.sink_ptr;
                sink.counters.stopped.store(true, Ordering::Release);
            }
            if self.active && !self.session.is_null() {
                let _ = (self.api.set_session_active)(self.session, 0);
                self.active = false;
            }
            if !self.stream.is_null() {
                (self.api.close_realtime_stream)(self.stream);
                self.stream = ptr::null_mut();
            }
            if !self.session.is_null() {
                (self.api.close_session_handle)(self.session);
                self.session = ptr::null_mut();
            }
            if !self.handle.is_null() {
                (self.api.uninitialize)(self.handle);
                self.handle = ptr::null_mut();
            }
            if !self.sink_ptr.is_null() {
                (*self.sink_ptr).close_sender();
                drop(Box::from_raw(self.sink_ptr));
                self.sink_ptr = ptr::null_mut();
            }
            if !self.module.is_null() {
                FreeLibrary(self.module);
                self.module = ptr::null_mut();
            }
        }
    }
}

impl Drop for RealtimeSession {
    fn drop(&mut self) {
        self.shutdown();
    }
}

// ---------------------------------------------------------------------------
// Windows 10 2004+ Legacy `Pktmon*` API + isolated real-time ETW session
// ---------------------------------------------------------------------------

type LegacyStatusBuf = [u8; 0x103C];
type LegacyAddFilterFn = unsafe extern "system" fn(*const LegacyFilter) -> u32;
type LegacyRemoveAllFiltersFn = unsafe extern "system" fn() -> u32;
type LegacyStartFn = unsafe extern "system" fn(*const LegacyStartParams, *mut c_void) -> u32;
type LegacyStopFn = unsafe extern "system" fn(*mut LegacyStatusBuf) -> u32;
type LegacyGetStatusFn = unsafe extern "system" fn(*mut LegacyStatusBuf) -> u32;

#[repr(C)]
#[derive(Clone, Copy)]
struct LegacyStartParams {
    capture_type: u32, // 1 = All Packets
    _unknown1: u32,
    mode: u32, // 1 = All components (covers physical + virtual/TUN adapters)
    component_count: u16,
    _unknown2: u16,
    component_list_ptr: *mut c_void,
    _unknown3: u16,
}

impl LegacyStartParams {
    fn all_packets() -> Self {
        Self {
            capture_type: 1,
            _unknown1: 0,
            mode: 1,
            component_count: 0,
            _unknown2: 0,
            component_list_ptr: ptr::null_mut(),
            _unknown3: 0,
        }
    }
}

/// 200-byte filter structure expected by `PktmonAddFilter` in Windows 10/11.
#[repr(C)]
#[derive(Clone, Copy)]
struct LegacyFilter {
    size: u16,
    name: [u8; 128],
    mac_src: [u8; 6],
    mac_dst: [u8; 6],
    vlan: u16,
    protocol: u16,
    transport_proto: u8,
    ip_v6: u8,
    _padding1: [u8; 4],
    ip_src: [u8; 16],
    ip_dst: [u8; 16],
    ip_src_prefix: u8,
    ip_dst_prefix: u8,
    port_src: u16,
    port_dst: u16,
    tcp_flags: u8,
    encapsulation: u8,
    vxlan_port: u16,
    heartbeat: u8,
    _padding2: u8,
    dscp: u16,
    _padding3: [u8; 2],
}

impl LegacyFilter {
    fn udp_port(port: u16) -> Self {
        let mut name = [0u8; 128];
        let label = format!("ZZZ UDP {port}");
        let name_bytes: Vec<u8> = label.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let copy_len = name_bytes.len().min(126);
        name[..copy_len].copy_from_slice(&name_bytes[..copy_len]);
        Self {
            size: 200,
            name,
            mac_src: [0; 6],
            mac_dst: [0; 6],
            vlan: 0,
            protocol: 0,
            transport_proto: IPPROTO_UDP,
            ip_v6: 0,
            _padding1: [0; 4],
            ip_src: [0; 16],
            ip_dst: [0; 16],
            ip_src_prefix: 0,
            ip_dst_prefix: 0,
            port_src: port,
            port_dst: 0,
            tcp_flags: 0,
            encapsulation: 0,
            vxlan_port: 0,
            heartbeat: 0,
            _padding2: 0,
            dscp: 0,
            _padding3: [0; 2],
        }
    }
}

struct LegacyApi {
    add_filter: LegacyAddFilterFn,
    remove_all_filters: LegacyRemoveAllFiltersFn,
    start_capture: LegacyStartFn,
    stop_capture: LegacyStopFn,
    get_status: LegacyGetStatusFn,
}

impl LegacyApi {
    unsafe fn load(module: HMODULE) -> Result<Self, CaptureError> {
        Ok(Self {
            add_filter: load_symbol(module, "PktmonAddFilter")
                .ok_or(CaptureError::MissingFunction("PktmonAddFilter"))?,
            remove_all_filters: load_symbol(module, "PktmonRemoveAllFilters")
                .ok_or(CaptureError::MissingFunction("PktmonRemoveAllFilters"))?,
            start_capture: load_symbol(module, "PktmonStart")
                .ok_or(CaptureError::MissingFunction("PktmonStart"))?,
            stop_capture: load_symbol(module, "PktmonStop")
                .ok_or(CaptureError::MissingFunction("PktmonStop"))?,
            get_status: load_symbol(module, "PktmonGetStatus")
                .ok_or(CaptureError::MissingFunction("PktmonGetStatus"))?,
        })
    }

    fn is_running(&self) -> Result<bool, CaptureError> {
        let mut status: LegacyStatusBuf = [0u8; 0x103C];
        let code = unsafe { (self.get_status)(&mut status) };
        if code != NO_ERROR {
            return Err(classify_win32_error("PktmonGetStatus", code));
        }
        Ok(status[0] != 0)
    }
}

const ETW_LOGGER_NAME_CAP: usize = 128;

#[repr(C)]
struct EtwSessionProperties {
    properties: EVENT_TRACE_PROPERTIES,
    logger_name: [u16; ETW_LOGGER_NAME_CAP],
}

impl EtwSessionProperties {
    fn new(logger_name_wide: &[u16], session_guid: GUID) -> Self {
        let mut props = Self {
            properties: unsafe { std::mem::zeroed() },
            logger_name: [0u16; ETW_LOGGER_NAME_CAP],
        };
        let copy_len = logger_name_wide.len().min(ETW_LOGGER_NAME_CAP - 1);
        props.logger_name[..copy_len].copy_from_slice(&logger_name_wide[..copy_len]);

        props.properties.Wnode.BufferSize = size_of::<Self>() as u32;
        props.properties.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props.properties.Wnode.ClientContext = 1; // QPC clock
        props.properties.Wnode.Guid = session_guid;

        props.properties.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        // 64 KB buffers x up to 128 buffers = 8 MB burst headroom while keeping
        // real-time flush latency low during login bursts.
        props.properties.BufferSize = 64;
        props.properties.MinimumBuffers = 32;
        props.properties.MaximumBuffers = 128;
        props.properties.FlushTimer = 1;

        props.properties.LoggerNameOffset = offset_of!(Self, logger_name) as u32;
        props.properties.LogFileNameOffset = 0;
        props
    }
}

struct EtwCallbackContext {
    sink: SinkState,
    running: AtomicBool,
}

const PROP_PACKET_TYPE: &[u16] = &[
    b'P' as u16,
    b'a' as u16,
    b'c' as u16,
    b'k' as u16,
    b'e' as u16,
    b't' as u16,
    b'T' as u16,
    b'y' as u16,
    b'p' as u16,
    b'e' as u16,
    0,
];
const PROP_LOGGED_PAYLOAD_SIZE: &[u16] = &[
    b'L' as u16,
    b'o' as u16,
    b'g' as u16,
    b'g' as u16,
    b'e' as u16,
    b'd' as u16,
    b'P' as u16,
    b'a' as u16,
    b'y' as u16,
    b'l' as u16,
    b'o' as u16,
    b'a' as u16,
    b'd' as u16,
    b'S' as u16,
    b'i' as u16,
    b'z' as u16,
    b'e' as u16,
    0,
];
const PROP_PAYLOAD: &[u16] = &[
    b'P' as u16,
    b'a' as u16,
    b'y' as u16,
    b'l' as u16,
    b'o' as u16,
    b'a' as u16,
    b'd' as u16,
    0,
];
const PROP_PKT_GROUP_ID: &[u16] = &[
    b'P' as u16,
    b'k' as u16,
    b't' as u16,
    b'G' as u16,
    b'r' as u16,
    b'o' as u16,
    b'u' as u16,
    b'p' as u16,
    b'I' as u16,
    b'd' as u16,
    0,
];
const PROP_PKT_NUMBER: &[u16] = &[
    b'P' as u16,
    b'k' as u16,
    b't' as u16,
    b'N' as u16,
    b'u' as u16,
    b'm' as u16,
    b'b' as u16,
    b'e' as u16,
    b'r' as u16,
    0,
];

unsafe fn tdh_read_bytes(
    record: *const EVENT_RECORD,
    prop_name: &'static [u16],
    buf: &mut [u8],
) -> bool {
    let descriptor = PROPERTY_DATA_DESCRIPTOR {
        PropertyName: prop_name.as_ptr() as u64,
        ArrayIndex: u32::MAX,
        Reserved: 0,
    };
    let status = TdhGetProperty(
        record,
        0,
        ptr::null(),
        1,
        &descriptor,
        buf.len() as u32,
        buf.as_mut_ptr(),
    );
    status == ERROR_SUCCESS
}

unsafe fn tdh_read_u32(record: *const EVENT_RECORD, prop_name: &'static [u16]) -> Option<u32> {
    let mut bytes = [0u8; 4];
    tdh_read_bytes(record, prop_name, &mut bytes).then(|| u32::from_ne_bytes(bytes))
}

unsafe fn tdh_read_u64(record: *const EVENT_RECORD, prop_name: &'static [u16]) -> Option<u64> {
    let mut bytes = [0u8; 8];
    tdh_read_bytes(record, prop_name, &mut bytes).then(|| u64::from_ne_bytes(bytes))
}

unsafe fn tdh_read_u16(record: *const EVENT_RECORD, prop_name: &'static [u16]) -> Option<u16> {
    let mut bytes = [0u8; 2];
    tdh_read_bytes(record, prop_name, &mut bytes).then(|| u16::from_ne_bytes(bytes))
}

unsafe extern "system" fn etw_event_record_callback(event_record: *mut EVENT_RECORD) {
    if event_record.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let record = &*event_record;
        if record.EventHeader.EventDescriptor.Id != PKTMON_EVENT_FRAME_PAYLOAD {
            return;
        }
        let ctx_ptr = record.UserContext as *const EtwCallbackContext;
        if ctx_ptr.is_null() {
            return;
        }
        let ctx = &*ctx_ptr;
        if !ctx.running.load(Ordering::Acquire) {
            return;
        }

        let Some(packet_type) = tdh_read_u32(event_record, PROP_PACKET_TYPE) else {
            return;
        };
        let packet_type = packet_type as u16;
        if !matches!(
            packet_type,
            PKTMON_PAYLOAD_ETHERNET
                | PKTMON_PAYLOAD_WIFI
                | PKTMON_PAYLOAD_IP
                | PKTMON_PAYLOAD_UNKNOWN
        ) {
            return;
        }

        let Some(logged_size) = tdh_read_u32(event_record, PROP_LOGGED_PAYLOAD_SIZE) else {
            return;
        };
        let len = logged_size as usize;
        if len == 0 || len > MAX_PKTMON_PAYLOAD_BYTES {
            return;
        }

        let mut payload = vec![0u8; len];
        if !tdh_read_bytes(event_record, PROP_PAYLOAD, &mut payload) {
            return;
        }

        let pkt_group_id = tdh_read_u64(event_record, PROP_PKT_GROUP_ID).unwrap_or(0);
        let pkt_number = tdh_read_u16(event_record, PROP_PKT_NUMBER).unwrap_or(0);
        ctx.sink
            .deliver(packet_type, &payload, pkt_group_id, pkt_number, None);
    }));
}

unsafe extern "system" fn etw_buffer_callback(logfile: *mut EVENT_TRACE_LOGFILEW) -> u32 {
    if logfile.is_null() {
        return 0;
    }
    let ctx_ptr = (*logfile).Context as *const EtwCallbackContext;
    if ctx_ptr.is_null() {
        return 0;
    }
    // Note: in `PROCESS_TRACE_MODE_REAL_TIME`, `LogfileHeader.Anonymous2` holds
    // `LogInstanceGuid` (NOT `.etl` `EventsLost` stats). Always query true loss
    // counts via `ControlTraceW(QUERY / FLUSH / STOP)` `EVENT_TRACE_PROPERTIES`.
    let ctx = &*ctx_ptr;
    if ctx.running.load(Ordering::Acquire) {
        1
    } else {
        0
    }
}

struct LegacyEtwSession {
    module: HMODULE,
    api: LegacyApi,
    logger_name_wide: Vec<u16>,
    session_guid: GUID,
    control_handle: CONTROLTRACE_HANDLE,
    process_handle: PROCESSTRACE_HANDLE,
    consumer_thread: Option<JoinHandle<()>>,
    ctx_ptr: *mut EtwCallbackContext,
    started_by_us: bool,
    filters_added: bool,
    provider_enabled: bool,
    session_started: bool,
    closed: bool,
}

unsafe impl Send for LegacyEtwSession {}

impl LegacyEtwSession {
    fn open(
        module: HMODULE,
        api: LegacyApi,
        counters: Arc<SharedCounters>,
        sender: mpsc::Sender<Packet>,
    ) -> Result<Self, CaptureError> {
        let ports = counters.ports.clone();
        // Refuse to preempt any active PktMon session.
        if api.is_running()? {
            return Err(CaptureError::SessionBusy(
                "another PktMon session is already active".to_string(),
            ));
        }

        let seq = SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let logger_name = format!("ZZZCapturePktMon-{pid}-{seq}");
        let logger_name_wide = wide_null(&logger_name);
        // Derive a per-instance GUID so our ETW session is isolated.
        let session_guid = GUID {
            data1: 0x5b2b_901c ^ pid,
            data2: 0x294b ^ (seq as u16),
            data3: 0x4eab,
            data4: [0x8c, 0xd4, 0x80, 0x39, 0xa6, 0x08, 0x6f, (seq & 0xFF) as u8],
        };

        let ctx_ptr = Box::into_raw(Box::new(EtwCallbackContext {
            sink: SinkState::new(counters, sender),
            running: AtomicBool::new(true),
        }));

        let mut this = Self {
            module,
            api,
            logger_name_wide,
            session_guid,
            control_handle: CONTROLTRACE_HANDLE { Value: 0 },
            process_handle: PROCESSTRACE_HANDLE { Value: 0 },
            consumer_thread: None,
            ctx_ptr,
            started_by_us: false,
            filters_added: false,
            provider_enabled: false,
            session_started: false,
            closed: false,
        };

        // 1. Start isolated ETW real-time trace session.
        let mut props = EtwSessionProperties::new(&this.logger_name_wide, this.session_guid);
        let err = unsafe {
            StartTraceW(
                &mut this.control_handle,
                this.logger_name_wide.as_ptr(),
                &mut props.properties,
            )
        };
        if err != NO_ERROR {
            this.shutdown_keep_module();
            return Err(classify_win32_error("StartTraceW", err));
        }
        this.session_started = true;

        // 2. Enable Microsoft-Windows-PktMon Payload events.
        let err = unsafe {
            EnableTraceEx2(
                this.control_handle,
                &PKTMON_PROVIDER_GUID,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_INFORMATION as u8,
                PKTMON_KEYWORD_PAYLOAD,
                0,
                0,
                ptr::null(),
            )
        };
        if err != NO_ERROR {
            this.shutdown_keep_module();
            return Err(classify_win32_error("EnableTraceEx2", err));
        }
        this.provider_enabled = true;

        // 3. Open ETW consumer and spin up ProcessTrace thread.
        let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { std::mem::zeroed() };
        logfile.LoggerName = this.logger_name_wide.as_ptr() as *mut u16;
        logfile.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.Anonymous2.EventRecordCallback = Some(etw_event_record_callback);
        logfile.BufferCallback = Some(etw_buffer_callback);
        logfile.Context = this.ctx_ptr as *mut c_void;

        let handle = unsafe { OpenTraceW(&mut logfile) };
        if handle.Value == INVALID_HANDLE_VALUE as u64 {
            let code = unsafe { GetLastError() };
            this.shutdown_keep_module();
            return Err(classify_win32_error("OpenTraceW", code));
        }
        this.process_handle = handle;

        let thread_handle = handle;
        let consumer = thread::Builder::new()
            .name("zzz-pktmon-etw".to_string())
            .spawn(move || unsafe {
                ProcessTrace(&thread_handle, 1, ptr::null(), ptr::null());
            })
            .map_err(|_| {
                this.shutdown_keep_module();
                CaptureError::PktMonFailed {
                    operation: "spawn-etw-consumer",
                    code: 0,
                }
            })?;
        this.consumer_thread = Some(consumer);

        // 4. Configure UDP port filter and start PktMon capture.
        // We already verified `is_running() == false` above, so no other active
        // session is disrupted.
        let err = unsafe { (this.api.remove_all_filters)() };
        if err != NO_ERROR {
            this.shutdown_keep_module();
            return Err(classify_win32_error("PktmonRemoveAllFilters", err));
        }
        for &port in &ports {
            let filter = LegacyFilter::udp_port(port);
            let err = unsafe { (this.api.add_filter)(&filter) };
            if err != NO_ERROR {
                this.shutdown_keep_module();
                return Err(classify_win32_error("PktmonAddFilter", err));
            }
            this.filters_added = true;
        }

        let params = LegacyStartParams::all_packets();
        let err = unsafe { (this.api.start_capture)(&params, ptr::null_mut()) };
        if err != NO_ERROR {
            this.shutdown_keep_module();
            return Err(classify_win32_error("PktmonStart", err));
        }
        this.started_by_us = true;

        Ok(this)
    }

    fn record_etw_lost_from_props(&self, props: &EVENT_TRACE_PROPERTIES) {
        if self.ctx_ptr.is_null() {
            return;
        }
        let total_lost = (props.EventsLost as u64)
            .saturating_add(props.LogBuffersLost as u64)
            .saturating_add(props.RealTimeBuffersLost as u64);
        if total_lost > 0 {
            unsafe {
                let ctx = &*self.ctx_ptr;
                ctx.sink
                    .counters
                    .missed_packets
                    .fetch_max(total_lost, Ordering::AcqRel);
            }
        }
    }

    fn query_missed_packets(&self) {
        if !self.session_started || self.closed || self.ctx_ptr.is_null() {
            return;
        }
        let mut props = EtwSessionProperties::new(&self.logger_name_wide, self.session_guid);
        let err = unsafe {
            ControlTraceW(
                self.control_handle,
                self.logger_name_wide.as_ptr(),
                &mut props.properties,
                EVENT_TRACE_CONTROL_QUERY,
            )
        };
        if err == NO_ERROR {
            self.record_etw_lost_from_props(&props.properties);
        }
    }

    fn cleanup_resources(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;

        unsafe {
            // Stop only the PktMon capture that this instance started.
            // Never call PktmonUnload.
            if self.started_by_us {
                let mut status: LegacyStatusBuf = [0u8; 0x103C];
                let _ = (self.api.stop_capture)(&mut status);
                self.started_by_us = false;
            }
            if self.filters_added {
                let _ = (self.api.remove_all_filters)();
                self.filters_added = false;
            }
            if self.provider_enabled {
                let _ = EnableTraceEx2(
                    self.control_handle,
                    &PKTMON_PROVIDER_GUID,
                    EVENT_CONTROL_CODE_DISABLE_PROVIDER,
                    TRACE_LEVEL_INFORMATION as u8,
                    PKTMON_KEYWORD_PAYLOAD,
                    0,
                    0,
                    ptr::null(),
                );
                self.provider_enabled = false;
            }
            if !self.ctx_ptr.is_null() {
                (*self.ctx_ptr).running.store(false, Ordering::Release);
            }
            if self.session_started {
                let mut flush_props =
                    EtwSessionProperties::new(&self.logger_name_wide, self.session_guid);
                let flush_err = ControlTraceW(
                    self.control_handle,
                    self.logger_name_wide.as_ptr(),
                    &mut flush_props.properties,
                    EVENT_TRACE_CONTROL_FLUSH,
                );
                if flush_err == NO_ERROR {
                    self.record_etw_lost_from_props(&flush_props.properties);
                }
                let mut stop_props =
                    EtwSessionProperties::new(&self.logger_name_wide, self.session_guid);
                let stop_err = ControlTraceW(
                    self.control_handle,
                    self.logger_name_wide.as_ptr(),
                    &mut stop_props.properties,
                    EVENT_TRACE_CONTROL_STOP,
                );
                if stop_err == NO_ERROR {
                    self.record_etw_lost_from_props(&stop_props.properties);
                }
                let _ = stop_err == NO_ERROR || stop_err == ERROR_WMI_INSTANCE_NOT_FOUND;
                self.session_started = false;
            }
            if self.process_handle.Value != 0
                && self.process_handle.Value != INVALID_HANDLE_VALUE as u64
            {
                let _ = CloseTrace(self.process_handle);
                self.process_handle = PROCESSTRACE_HANDLE { Value: 0 };
            }
        }

        if let Some(handle) = self.consumer_thread.take() {
            let _ = handle.join();
        }

        unsafe {
            if !self.ctx_ptr.is_null() {
                (*self.ctx_ptr).sink.close_sender();
                drop(Box::from_raw(self.ctx_ptr));
                self.ctx_ptr = ptr::null_mut();
            }
        }
    }

    /// Used by `open()` error paths where the caller still owns `module` and
    /// will call `FreeLibrary(module)`. Clears `self.module` so `Drop` never
    /// double-frees the DLL handle.
    fn shutdown_keep_module(&mut self) {
        self.cleanup_resources();
        self.module = ptr::null_mut();
    }

    fn shutdown(&mut self) {
        self.cleanup_resources();
        unsafe {
            if !self.module.is_null() {
                FreeLibrary(self.module);
                self.module = ptr::null_mut();
            }
        }
    }
}

impl Drop for LegacyEtwSession {
    fn drop(&mut self) {
        self.shutdown();
    }
}

// ---------------------------------------------------------------------------
// Public `Capture` wrapper matching `windivert::Capture` / `linux::Capture`
// ---------------------------------------------------------------------------

enum BackendSession {
    Realtime(RealtimeSession),
    Legacy(LegacyEtwSession),
}

impl BackendSession {
    fn shutdown(&mut self) {
        match self {
            Self::Realtime(s) => s.shutdown(),
            Self::Legacy(s) => s.shutdown(),
        }
    }
}

struct Inner {
    sub_backend: &'static str,
    counters: Arc<SharedCounters>,
    session: Mutex<Option<BackendSession>>,
    receiver: Mutex<mpsc::Receiver<Packet>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.counters.stopped.store(true, Ordering::Release);
        if let Ok(mut guard) = self.session.lock() {
            if let Some(mut session) = guard.take() {
                session.shutdown();
            }
        }
    }
}

/// A live Windows Packet Monitor (`PktMon`) capture.
///
/// Cloning hands out another handle for [`Capture::stop`]; only the receive
/// thread should call [`Capture::recv`] / [`Capture::recv_timeout`].
#[derive(Clone)]
pub struct Capture {
    inner: Arc<Inner>,
}

impl Capture {
    /// Human-readable filter description matching the other capture backends.
    pub fn port_filter(port: u16) -> String {
        format!("pktmon udp port {port}")
    }

    pub fn open(port: u16) -> Result<Self, CaptureError> {
        Self::open_ports(&[port])
    }

    pub fn open_ports(ports: &[u16]) -> Result<Self, CaptureError> {
        let normalized_ports = normalize_ports(ports);
        let dll_name = wide_null("PktMonApi.dll");
        let module = unsafe { LoadLibraryW(dll_name.as_ptr()) };
        if module.is_null() {
            return Err(CaptureError::DllMissing);
        }

        let counters = Arc::new(SharedCounters {
            ports: normalized_ports,
            stopped: AtomicBool::new(false),
            packets: AtomicU64::new(0),
            skipped: AtomicU64::new(0),
            dropped_events: AtomicU64::new(0),
            missed_packets: AtomicU64::new(0),
            direction_conflicts: AtomicU64::new(0),
            stream_warnings: AtomicU64::new(0),
            stream_error_code: AtomicU32::new(0),
            stream_fatal: AtomicBool::new(false),
            data_source_count: AtomicUsize::new(0),
        });
        let (sender, receiver) = mpsc::channel();

        // Try Windows 11+ multisession RealTime API directly without checking
        // legacy `PktmonGetStatus`, because multisession coexists with Defender
        // or other active PktMon sessions. Only the legacy ETW fallback checks
        // `PktmonGetStatus` to avoid preempting an active global session.
        let (sub_backend, backend) = if let Some(rt_api) = unsafe { RealtimeApi::try_load(module) }
        {
            match RealtimeSession::open(module, rt_api, Arc::clone(&counters), sender.clone()) {
                Ok(session) => ("pktmon-realtime", BackendSession::Realtime(session)),
                Err(rt_error) if should_fallback_from_realtime_error(&rt_error) => {
                    counters.reset_for_fallback();
                    match unsafe { LegacyApi::load(module) }.and_then(|legacy_api| {
                        LegacyEtwSession::open(module, legacy_api, Arc::clone(&counters), sender)
                    }) {
                        Ok(session) => ("pktmon-etw", BackendSession::Legacy(session)),
                        Err(
                            legacy_err @ (CaptureError::PermissionDenied { .. }
                            | CaptureError::SessionBusy(_)),
                        ) => {
                            unsafe { FreeLibrary(module) };
                            return Err(legacy_err);
                        }
                        Err(_) => {
                            unsafe { FreeLibrary(module) };
                            return Err(rt_error);
                        }
                    }
                }
                Err(error) => {
                    unsafe { FreeLibrary(module) };
                    return Err(error);
                }
            }
        } else {
            let legacy_api = match unsafe { LegacyApi::load(module) } {
                Ok(api) => api,
                Err(error) => {
                    unsafe { FreeLibrary(module) };
                    return Err(error);
                }
            };
            match LegacyEtwSession::open(module, legacy_api, Arc::clone(&counters), sender) {
                Ok(session) => ("pktmon-etw", BackendSession::Legacy(session)),
                Err(error) => {
                    unsafe { FreeLibrary(module) };
                    return Err(error);
                }
            }
        };

        Ok(Self {
            inner: Arc::new(Inner {
                sub_backend,
                counters,
                session: Mutex::new(Some(backend)),
                receiver: Mutex::new(receiver),
            }),
        })
    }

    /// Receive the next game datagram, blocking until one arrives or
    /// [`Capture::stop`] is called.
    pub fn recv(&self, _buffer: &mut [u8]) -> Result<Option<Packet>, CaptureError> {
        let rx = self
            .inner
            .receiver
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        loop {
            if self.inner.counters.stopped.load(Ordering::Acquire) {
                return Ok(None);
            }
            match rx.recv_timeout(Duration::from_millis(50)) {
                Ok(packet) => return Ok(Some(packet)),
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(None),
            }
        }
    }

    /// Receive the next game datagram, waiting at most `timeout`.
    ///
    /// Returns `Ok(None)` either on timeout or after [`Capture::stop`]; callers
    /// can distinguish the two via [`Capture::is_stopped`].
    pub fn recv_timeout(
        &self,
        _buffer: &mut [u8],
        timeout: Duration,
    ) -> Result<Option<Packet>, CaptureError> {
        if self.inner.counters.stopped.load(Ordering::Acquire) {
            return Ok(None);
        }
        let rx = self
            .inner
            .receiver
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match rx.recv_timeout(timeout) {
            Ok(packet) => Ok(Some(packet)),
            Err(mpsc::RecvTimeoutError::Timeout) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                Ok(None)
            }
        }
    }

    /// Stop capturing and release only the PktMon session started by this
    /// instance. Safe to call multiple times and from any thread.
    pub fn stop(&self) {
        if self.inner.counters.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Ok(mut guard) = self.inner.session.lock() {
            if let Some(mut session) = guard.take() {
                session.shutdown();
            }
        }
    }

    pub fn is_stopped(&self) -> bool {
        self.inner.counters.stopped.load(Ordering::Acquire)
    }

    pub fn packets(&self) -> u64 {
        self.inner.counters.packets.load(Ordering::Relaxed)
    }

    pub fn skipped(&self) -> u64 {
        self.inner.counters.skipped.load(Ordering::Relaxed)
    }

    pub fn direction_conflicts(&self) -> u64 {
        self.inner
            .counters
            .direction_conflicts
            .load(Ordering::Relaxed)
    }

    pub fn missed_packets(&self) -> u64 {
        if let Ok(guard) = self.inner.session.lock() {
            if let Some(BackendSession::Legacy(legacy)) = guard.as_ref() {
                legacy.query_missed_packets();
            }
        }
        self.inner.counters.missed_packets.load(Ordering::Acquire)
    }

    /// Compact runtime diagnostic summary for startup and timeout logs.
    pub fn diagnostics_summary(&self) -> Option<String> {
        let c = &self.inner.counters;
        let sources = c.data_source_count.load(Ordering::Acquire);
        let skipped = c.skipped.load(Ordering::Relaxed);
        let dropped = c.dropped_events.load(Ordering::Relaxed);
        let missed = c.missed_packets.load(Ordering::Relaxed);
        let warnings = c.stream_warnings.load(Ordering::Relaxed);
        let dir_conflicts = c.direction_conflicts.load(Ordering::Relaxed);
        let stream_err = c.stream_error_code.load(Ordering::Acquire);
        let fatal = c.stream_fatal.load(Ordering::Acquire);

        let mut parts = vec![self.inner.sub_backend.to_string()];
        if self.inner.sub_backend == "pktmon-realtime" {
            parts.push(format!("sources={sources}"));
        }
        if skipped > 0 {
            parts.push(format!("skipped={skipped}"));
        }
        if dropped > 0 {
            parts.push(format!("dropped={dropped}"));
        }
        if missed > 0 {
            parts.push(format!("missed={missed}"));
        }
        if dir_conflicts > 0 {
            parts.push(format!("dirConflicts={dir_conflicts}"));
        }
        if warnings > 0 {
            parts.push(format!("warnings={warnings}"));
        }
        if fatal || stream_err != 0 {
            parts.push(format!("streamErr=0x{stream_err:08X} fatal={fatal}"));
        }
        Some(parts.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::GAME_PORT;

    fn ipv4_udp(source: u16, destination: u16, payload: &[u8]) -> Vec<u8> {
        let total = 20 + 8 + payload.len();
        let mut packet = vec![0u8; 20];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet[9] = IPPROTO_UDP;
        packet.extend_from_slice(&source.to_be_bytes());
        packet.extend_from_slice(&destination.to_be_bytes());
        packet.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        packet.extend_from_slice(&[0, 0]);
        packet.extend_from_slice(payload);
        packet
    }

    fn ethernet_frame(ethertype: u16, payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![0u8; 12];
        frame.extend_from_slice(&ethertype.to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    #[test]
    fn legacy_filter_matches_windows_abi_size_and_offsets() {
        assert_eq!(size_of::<LegacyFilter>(), 200);
        assert_eq!(offset_of!(LegacyFilter, size), 0x00);
        assert_eq!(offset_of!(LegacyFilter, name), 0x02);
        assert_eq!(offset_of!(LegacyFilter, mac_src), 0x82);
        assert_eq!(offset_of!(LegacyFilter, mac_dst), 0x88);
        assert_eq!(offset_of!(LegacyFilter, vlan), 0x8E);
        assert_eq!(offset_of!(LegacyFilter, protocol), 0x90);
        assert_eq!(offset_of!(LegacyFilter, transport_proto), 0x92);
        assert_eq!(offset_of!(LegacyFilter, ip_v6), 0x93);
        assert_eq!(offset_of!(LegacyFilter, ip_src), 0x98);
        assert_eq!(offset_of!(LegacyFilter, ip_dst), 0xA8);
        assert_eq!(offset_of!(LegacyFilter, port_src), 0xBA);
        assert_eq!(offset_of!(LegacyFilter, port_dst), 0xBC);
        assert_eq!(offset_of!(LegacyFilter, dscp), 0xC4);
    }

    #[test]
    fn realtime_metadata_matches_windows_abi_layout() {
        assert_eq!(size_of::<PacketMonitorStreamMetadata>(), 48);
        assert_eq!(offset_of!(PacketMonitorStreamMetadata, pkt_group_id), 0);
        assert_eq!(offset_of!(PacketMonitorStreamMetadata, direction_name), 12);
        assert_eq!(offset_of!(PacketMonitorStreamMetadata, packet_type), 14);
        assert_eq!(offset_of!(PacketMonitorStreamMetadata, drop_reason), 24);
        assert_eq!(offset_of!(PacketMonitorStreamMetadata, timestamp), 40);
    }

    #[test]
    fn realtime_constraint_matches_windows_abi_layout() {
        assert_eq!(size_of::<PacketMonitorProtocolConstraint>(), 216);
        assert_eq!(offset_of!(PacketMonitorProtocolConstraint, name), 0);
        assert_eq!(offset_of!(PacketMonitorProtocolConstraint, is_present), 128);
        assert_eq!(
            offset_of!(PacketMonitorProtocolConstraint, transport_protocol),
            150
        );
        assert_eq!(offset_of!(PacketMonitorProtocolConstraint, ip_1), 152);
        assert_eq!(offset_of!(PacketMonitorProtocolConstraint, ip_2), 168);
        assert_eq!(offset_of!(PacketMonitorProtocolConstraint, port_1), 186);
        assert_eq!(offset_of!(PacketMonitorProtocolConstraint, port_2), 188);
        assert_eq!(offset_of!(PacketMonitorProtocolConstraint, encap_type), 192);
        assert_eq!(offset_of!(PacketMonitorProtocolConstraint, packets), 200);
        assert_eq!(offset_of!(PacketMonitorProtocolConstraint, bytes), 208);

        assert_eq!(offset_of!(PacketMonitorDataSourceList, num_data_sources), 0);
        assert_eq!(
            offset_of!(PacketMonitorDataSourceList, data_sources),
            size_of::<*const c_void>()
        );
        assert_eq!(
            size_of::<PacketMonitorDataSourceList>(),
            size_of::<*const c_void>() * 2
        );
        assert_eq!(
            offset_of!(PacketMonitorStreamStopInfoOut, is_fatal_error),
            0
        );
        assert_eq!(offset_of!(PacketMonitorStreamStopInfoOut, reason), 4);
        assert_eq!(offset_of!(PacketMonitorStreamProcessInfoOut, is_warning), 0);
        assert_eq!(offset_of!(PacketMonitorStreamProcessInfoOut, reason), 4);
        assert_eq!(
            offset_of!(PacketMonitorStreamProcessInfoOut, packet_length),
            8
        );
        assert!((1..=10).contains(&PACKETMONITOR_BUFFER_SIZE_MULTIPLIER));
    }

    #[test]
    fn realtime_udp_constraints_cover_both_source_and_destination_ports() {
        let src = PacketMonitorProtocolConstraint::udp_source_port(GAME_PORT);
        assert_eq!(src.is_present, (1u32 << 5) | (1u32 << 11));
        assert_eq!(src.transport_protocol, IPPROTO_UDP);
        assert_eq!(src.port_1, GAME_PORT);
        assert_eq!(src.port_2, 0);

        let dst = PacketMonitorProtocolConstraint::udp_destination_port(GAME_PORT);
        assert_eq!(dst.is_present, (1u32 << 5) | (1u32 << 12));
        assert_eq!(dst.transport_protocol, IPPROTO_UDP);
        assert_eq!(dst.port_1, 0);
        assert_eq!(dst.port_2, GAME_PORT);
    }

    #[test]
    fn data_source_list_extracts_valid_pointers_and_rejects_out_of_bounds_count() {
        let dummy_a = 0x1000usize as *const c_void;
        let dummy_b = 0x2000usize as *const c_void;
        let mut buf = vec![0u64; 4];
        buf[0] = 3; // num_data_sources = 3 (including one null pointer)
        buf[1] = dummy_a as u64;
        buf[2] = 0; // null skipped
        buf[3] = dummy_b as u64;
        let ptrs = extract_data_source_pointers(&buf, std::mem::size_of_val(buf.as_slice()))
            .expect("valid list");
        assert_eq!(ptrs, vec![dummy_a, dummy_b]);

        // Claiming more entries than the buffer can hold must fail safely.
        buf[0] = 10;
        assert!(matches!(
            extract_data_source_pointers(&buf, std::mem::size_of_val(buf.as_slice())),
            Err(CaptureError::PktMonFailed {
                operation: "PacketMonitorEnumDataSources(bounds)",
                code: 10
            })
        ));
    }

    #[test]
    fn decodes_wifi_80211_qos_and_snap_udp_frames() {
        let ip = ipv4_udp(54321, GAME_PORT, b"wifi-client-hello");
        // Plain 24-byte unencrypted 802.11 Data frame + 8-byte LLC/SNAP.
        let mut wifi_plain = vec![0u8; 24];
        wifi_plain[0..2].copy_from_slice(&0x0008u16.to_le_bytes());
        wifi_plain.extend_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00]);
        wifi_plain.extend_from_slice(&ip);
        let (pkt, _) = decode_pktmon_payload(
            PKTMON_PAYLOAD_WIFI,
            &wifi_plain,
            GAME_PORT,
            Some(PKTMON_DIR_TX),
        )
        .expect("plain 802.11 wifi");
        assert_eq!(pkt.direction, Direction::Outgoing);
        assert_eq!(pkt.data, b"wifi-client-hello");

        // 26-byte QoS Data frame with 2-byte NDIS 4-byte alignment padding before LLC/SNAP.
        let mut wifi_qos_padded = vec![0u8; 28];
        wifi_qos_padded[0..2].copy_from_slice(&0x0088u16.to_le_bytes());
        wifi_qos_padded.extend_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00]);
        wifi_qos_padded.extend_from_slice(&ip);
        let (pkt, _) = decode_pktmon_payload(
            PKTMON_PAYLOAD_WIFI,
            &wifi_qos_padded,
            GAME_PORT,
            Some(PKTMON_DIR_TX),
        )
        .expect("padded QoS 802.11 wifi");
        assert_eq!(pkt.data, b"wifi-client-hello");

        // Ethernet-emulated frame tagged as WiFi still decodes via fallback.
        let eth = ethernet_frame(0x0800, &ip);
        let (pkt, _) =
            decode_pktmon_payload(PKTMON_PAYLOAD_WIFI, &eth, GAME_PORT, Some(PKTMON_DIR_TX))
                .expect("ethernet fallback on wifi tag");
        assert_eq!(pkt.data, b"wifi-client-hello");

        // Encrypted 802.11 frame (Protected bit 14) is rejected.
        let mut wifi_encrypted = wifi_plain.clone();
        wifi_encrypted[0..2].copy_from_slice(&0x4008u16.to_le_bytes());
        assert!(
            decode_pktmon_payload(PKTMON_PAYLOAD_WIFI, &wifi_encrypted, GAME_PORT, None).is_none()
        );
    }

    #[test]
    fn decodes_ethernet_and_raw_ip_udp_packets_with_direction() {
        let out_ip = ipv4_udp(54321, GAME_PORT, b"client-hello");
        let out_eth = ethernet_frame(0x0800, &out_ip);
        let (pkt, conflict) = decode_pktmon_payload(
            PKTMON_PAYLOAD_ETHERNET,
            &out_eth,
            GAME_PORT,
            Some(PKTMON_DIR_OUT),
        )
        .expect("ethernet outgoing");
        assert_eq!(pkt.direction, Direction::Outgoing);
        assert_eq!(pkt.data, b"client-hello");
        assert!(!conflict);

        let in_ip = ipv4_udp(GAME_PORT, 54321, b"server-hello");
        let (pkt, conflict) =
            decode_pktmon_payload(PKTMON_PAYLOAD_IP, &in_ip, GAME_PORT, Some(PKTMON_DIR_IN))
                .expect("raw ip incoming");
        assert_eq!(pkt.direction, Direction::Incoming);
        assert_eq!(pkt.data, b"server-hello");
        assert!(!conflict);

        // Direction conflict is reported without flipping the port-derived direction.
        let (pkt, conflict) =
            decode_pktmon_payload(PKTMON_PAYLOAD_IP, &in_ip, GAME_PORT, Some(PKTMON_DIR_OUT))
                .expect("still decodes on conflict");
        assert_eq!(pkt.direction, Direction::Incoming);
        assert!(conflict);

        // Unrelated port is ignored.
        let other = ipv4_udp(54321, 9999, b"noise");
        assert!(decode_pktmon_payload(PKTMON_PAYLOAD_IP, &other, GAME_PORT, None).is_none());
    }

    #[test]
    fn deduper_drops_multi_component_duplicates_and_keeps_distinct_packets() {
        let mut deduper = PacketDeduper::new(4);
        assert!(deduper.accept(100, 1));
        assert!(!deduper.accept(100, 1), "same group + number is duplicate");
        assert!(
            deduper.accept(100, 2),
            "different packet number in same NBL is kept"
        );
        assert!(deduper.accept(101, 1));
        assert!(deduper.accept(0, 0), "zero group id bypasses deduplication");
        assert!(deduper.accept(0, 0));
    }

    #[test]
    fn classifies_access_denied_and_busy_errors() {
        assert!(matches!(
            classify_win32_error("PktmonGetStatus", ERROR_ACCESS_DENIED),
            CaptureError::PermissionDenied { .. }
        ));
        assert!(matches!(
            classify_hresult("PacketMonitorInitialize", 0x8007_0005u32 as i32),
            CaptureError::PermissionDenied { .. }
        ));
        assert!(matches!(
            classify_win32_error("PktmonStart", ERROR_BUSY),
            CaptureError::SessionBusy(_)
        ));
        assert!(matches!(
            classify_hresult("PacketMonitorSetSessionActive", 0x8007_0020u32 as i32),
            CaptureError::SessionBusy(_)
        ));
    }

    #[test]
    fn realtime_fallback_only_triggers_for_non_permission_non_busy_errors() {
        assert!(!should_fallback_from_realtime_error(
            &CaptureError::PermissionDenied {
                device: "pktmon".to_string()
            }
        ));
        assert!(!should_fallback_from_realtime_error(
            &CaptureError::SessionBusy("busy".to_string())
        ));
        assert!(should_fallback_from_realtime_error(
            &CaptureError::PktMonFailed {
                operation: "PacketMonitorCreateRealtimeStream",
                code: 0x8000_4005,
            }
        ));
    }

    #[test]
    fn realtime_callbacks_filter_dropped_packets_and_record_stream_events() {
        let counters = Arc::new(SharedCounters {
            ports: vec![GAME_PORT, 20502],
            stopped: AtomicBool::new(false),
            packets: AtomicU64::new(0),
            skipped: AtomicU64::new(0),
            dropped_events: AtomicU64::new(0),
            missed_packets: AtomicU64::new(0),
            direction_conflicts: AtomicU64::new(0),
            stream_warnings: AtomicU64::new(0),
            stream_error_code: AtomicU32::new(0),
            stream_fatal: AtomicBool::new(false),
            data_source_count: AtomicUsize::new(2),
        });
        let (tx, rx) = mpsc::channel();
        let sink = Box::new(SinkState::new(Arc::clone(&counters), tx));
        let ctx = (&*sink as *const SinkState) as *mut c_void;

        // Build a descriptor buffer: [PacketMonitorStreamMetadata | Ethernet UDP frame].
        let ip = ipv4_udp(GAME_PORT, 54321, b"hello-rt");
        let eth = ethernet_frame(0x0800, &ip);
        let mut raw = vec![0u8; size_of::<PacketMonitorStreamMetadata>() + eth.len()];
        let mut meta = PacketMonitorStreamMetadata {
            pkt_group_id: 42,
            pkt_count: 1,
            appearance_count: 1,
            direction_name: PKTMON_DIR_RX,
            packet_type: PKTMON_PAYLOAD_ETHERNET,
            component_id: 7,
            edge_id: 1,
            reserved: 0,
            drop_reason: 8, // PktMonDrop_Filtered -> must be dropped, not delivered
            drop_location: 0,
            processor: 0,
            timestamp: 0,
        };
        unsafe {
            ptr::write_unaligned(raw.as_mut_ptr() as *mut PacketMonitorStreamMetadata, meta);
        }
        raw[size_of::<PacketMonitorStreamMetadata>()..].copy_from_slice(&eth);

        let desc = PacketMonitorStreamDataDescriptor {
            data: raw.as_ptr() as *const c_void,
            data_size: raw.len() as u32,
            metadata_offset: 0,
            packet_offset: size_of::<PacketMonitorStreamMetadata>() as u32,
            packet_length: eth.len() as u32,
            missed_packet_write_count: 2,
            missed_packet_read_count: 1,
        };
        unsafe { realtime_data_callback(ctx, &desc) };
        assert_eq!(counters.dropped_events.load(Ordering::Relaxed), 1);
        assert_eq!(counters.missed_packets.load(Ordering::Relaxed), 3);
        assert!(rx.try_recv().is_err());

        // Now deliver a non-dropped packet.
        meta.drop_reason = 0;
        unsafe {
            ptr::write_unaligned(raw.as_mut_ptr() as *mut PacketMonitorStreamMetadata, meta);
            realtime_data_callback(ctx, &desc);
        }
        let delivered = rx.try_recv().expect("non-dropped packet delivered");
        assert_eq!(delivered.direction, Direction::Incoming);
        assert_eq!(delivered.data, b"hello-rt");
        assert_eq!(counters.packets.load(Ordering::Relaxed), 1);

        // Warning process info increments warning counter.
        let warn_info = PacketMonitorStreamProcessInfoOut {
            is_warning: 1,
            reason: 122,
            packet_length: 9500,
        };
        unsafe {
            realtime_event_callback(
                ctx,
                (&warn_info as *const PacketMonitorStreamProcessInfoOut) as *const c_void,
                STREAM_EVENT_PROCESS_INFO,
            );
        }
        assert_eq!(counters.stream_warnings.load(Ordering::Relaxed), 1);

        // Fatal stop event while active records error code & fatal flag.
        let stop_info = PacketMonitorStreamStopInfoOut {
            is_fatal_error: 1,
            reason: 13,
        };
        unsafe {
            realtime_event_callback(
                ctx,
                (&stop_info as *const PacketMonitorStreamStopInfoOut) as *const c_void,
                STREAM_EVENT_FATAL_ERROR,
            );
        }
        assert!(counters.stream_fatal.load(Ordering::Acquire));
        assert_eq!(counters.stream_error_code.load(Ordering::Acquire), 13);

        // Once stopped is set, normal Stopped events are ignored.
        counters.stopped.store(true, Ordering::Release);
        let normal_stop = PacketMonitorStreamStopInfoOut {
            is_fatal_error: 0,
            reason: 99,
        };
        unsafe {
            realtime_event_callback(
                ctx,
                (&normal_stop as *const PacketMonitorStreamStopInfoOut) as *const c_void,
                STREAM_EVENT_STOPPED,
            );
        }
        assert_eq!(counters.stream_error_code.load(Ordering::Acquire), 13);
    }

    #[test]
    fn sink_reassembles_fragmented_ipv4_udp_and_matches_multiple_ports() {
        let counters = Arc::new(SharedCounters {
            ports: vec![GAME_PORT, 20502],
            stopped: AtomicBool::new(false),
            packets: AtomicU64::new(0),
            skipped: AtomicU64::new(0),
            dropped_events: AtomicU64::new(0),
            missed_packets: AtomicU64::new(0),
            direction_conflicts: AtomicU64::new(0),
            stream_warnings: AtomicU64::new(0),
            stream_error_code: AtomicU32::new(0),
            stream_fatal: AtomicBool::new(false),
            data_source_count: AtomicUsize::new(1),
        });
        let (tx, rx) = mpsc::channel();
        let sink = SinkState::with_reassembler(Arc::clone(&counters), tx);

        // Secondary port 20502 passes cleanly.
        let alt_ip = ipv4_udp(20502, 51000, b"alt-port-kcp");
        let alt_eth = ethernet_frame(0x0800, &alt_ip);
        sink.deliver(
            PKTMON_PAYLOAD_ETHERNET,
            &alt_eth,
            500,
            1,
            Some(PKTMON_DIR_IN),
        );
        let pkt = rx.try_recv().expect("secondary port delivered");
        assert_eq!(pkt.direction, Direction::Incoming);
        assert_eq!(pkt.data, b"alt-port-kcp");

        // Fragmented IPv4 UDP packet over Ethernet reassembles across two deliveries.
        let payload = b"fragmented-login";
        let mut udp_bytes = Vec::new();
        udp_bytes.extend_from_slice(&GAME_PORT.to_be_bytes());
        udp_bytes.extend_from_slice(&51000u16.to_be_bytes());
        udp_bytes.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        udp_bytes.extend_from_slice(&[0, 0]);
        udp_bytes.extend_from_slice(payload);

        let make_frag = |offset_bytes: usize, mf: bool, slice: &[u8]| {
            let total = 20 + slice.len();
            let mut ip = vec![0u8; 20];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            ip[4..6].copy_from_slice(&0x1337u16.to_be_bytes());
            let mut flags = ((offset_bytes / 8) as u16) & 0x1FFF;
            if mf {
                flags |= 0x2000;
            }
            ip[6..8].copy_from_slice(&flags.to_be_bytes());
            ip[9] = IPPROTO_UDP;
            ip[12..16].copy_from_slice(&[192, 168, 1, 10]);
            ip[16..20].copy_from_slice(&[192, 168, 1, 20]);
            ip.extend_from_slice(slice);
            ethernet_frame(0x0800, &ip)
        };

        let f1 = make_frag(0, true, &udp_bytes[..16]);
        let f2 = make_frag(16, false, &udp_bytes[16..]);
        sink.deliver(PKTMON_PAYLOAD_ETHERNET, &f1, 501, 1, Some(PKTMON_DIR_IN));
        assert!(rx.try_recv().is_err());
        assert_eq!(counters.skipped.load(Ordering::Relaxed), 0);
        sink.deliver(PKTMON_PAYLOAD_ETHERNET, &f2, 502, 1, Some(PKTMON_DIR_IN));
        let assembled = rx.try_recv().expect("reassembled fragmented packet");
        assert_eq!(assembled.direction, Direction::Incoming);
        assert_eq!(assembled.data, payload);

        // Live kernel-port-filtered SinkState::new delivers Fragment 0 immediately
        // (instead of stalling on trailing fragments dropped by L4 port filters).
        let (tx_live, rx_live) = mpsc::channel();
        let live_sink = SinkState::new(Arc::clone(&counters), tx_live);
        live_sink.deliver(PKTMON_PAYLOAD_ETHERNET, &f1, 601, 1, Some(PKTMON_DIR_IN));
        let frag0 = rx_live
            .try_recv()
            .expect("live port-filtered sink delivers Fragment 0");
        assert_eq!(frag0.data, &payload[..8]);
    }

    #[test]
    fn deduper_does_not_blacklist_undecodable_copies_before_plaintext_copy() {
        let counters = Arc::new(SharedCounters {
            ports: vec![GAME_PORT],
            stopped: AtomicBool::new(false),
            packets: AtomicU64::new(0),
            skipped: AtomicU64::new(0),
            dropped_events: AtomicU64::new(0),
            missed_packets: AtomicU64::new(0),
            direction_conflicts: AtomicU64::new(0),
            stream_warnings: AtomicU64::new(0),
            stream_error_code: AtomicU32::new(0),
            stream_fatal: AtomicBool::new(false),
            data_source_count: AtomicUsize::new(1),
        });
        let (tx, rx) = mpsc::channel();
        let sink = SinkState::new(Arc::clone(&counters), tx);

        // First copy: encrypted 802.11 frame (high nibble 4 on byte 0!) with group=77, num=1.
        let mut encrypted_wifi = vec![0u8; 40];
        encrypted_wifi[0..2].copy_from_slice(&0x4048u16.to_le_bytes()); // Data + Protected + subtype 4
        sink.deliver(
            PKTMON_PAYLOAD_WIFI,
            &encrypted_wifi,
            77,
            1,
            Some(PKTMON_DIR_RX),
        );
        assert!(rx.try_recv().is_err());

        // Second copy: PPPoE (0x8864) outer frame with same (77, 1).
        let pppoe = ethernet_frame(0x8864, &[0u8; 32]);
        sink.deliver(PKTMON_PAYLOAD_ETHERNET, &pppoe, 77, 1, Some(PKTMON_DIR_RX));
        assert!(rx.try_recv().is_err());

        // Third copy: outer VPN UDP packet on non-game port with same (77, 1).
        let outer_vpn = ethernet_frame(0x0800, &ipv4_udp(51820, 51820, b"wireguard"));
        sink.deliver(
            PKTMON_PAYLOAD_ETHERNET,
            &outer_vpn,
            77,
            1,
            Some(PKTMON_DIR_RX),
        );
        assert!(rx.try_recv().is_err());

        // Fourth copy: plaintext Ethernet/IP game packet with the SAME (77, 1) must still succeed!
        let plain_eth = ethernet_frame(0x0800, &ipv4_udp(GAME_PORT, 54321, b"plaintext-kcp"));
        sink.deliver(
            PKTMON_PAYLOAD_ETHERNET,
            &plain_eth,
            77,
            1,
            Some(PKTMON_DIR_RX),
        );
        let delivered = rx
            .try_recv()
            .expect("plaintext copy must not be blacklisted");
        assert_eq!(delivered.data, b"plaintext-kcp");

        // Fifth copy: duplicate plaintext copy with same (77, 1) IS deduplicated.
        sink.deliver(
            PKTMON_PAYLOAD_ETHERNET,
            &plain_eth,
            77,
            1,
            Some(PKTMON_DIR_RX),
        );
        assert!(rx.try_recv().is_err());
        assert_eq!(counters.packets.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn unknown_payload_strips_wifi_before_ip_probe_when_first_nibble_is_four() {
        let ip = ipv4_udp(54321, GAME_PORT, b"wifi-nibble-4");
        // Subtype 4 (Null/CF-Ack Data) has byte 0 == 0x48 (high nibble == 4).
        let mut wifi = vec![0u8; 24];
        wifi[0..2].copy_from_slice(&0x0048u16.to_le_bytes());
        wifi.extend_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00]);
        wifi.extend_from_slice(&ip);

        let (pkt, _) = decode_pktmon_payload(PKTMON_PAYLOAD_UNKNOWN, &wifi, GAME_PORT, None)
            .expect("802.11 stripped before raw-IP heuristic");
        assert_eq!(pkt.data, b"wifi-nibble-4");
    }
}
