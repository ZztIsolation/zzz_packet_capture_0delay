//! Managed headless capture bridge (`zzzcli bridge` / `zzz-capture-engine bridge`).
//!
//! Implements Frozen Contract A for `ZZZ-Scanner-Helper` and `zzz_calculator`:
//! * Never opens or listens on any network port.
//! * Coordinates exclusively through `<task-dir>`:
//!   - `<task-dir>/lease` (checked every 500ms; missing or stale > 15s -> `LEASE_EXPIRED`;
//!     mtime up to 2s in the future tolerated for FAT/exFAT rounding).
//!   - `<task-dir>/cancel` (presence -> graceful stop, `phase: "cancelled"`,
//!     `errorCode: "CANCELLED"`, exit 0).
//!   - `<task-dir>/snapshot.json` (atomic `snapshot.tmp` -> `sync_all` -> rename,
//!     strictly written before updating `status.json`).
//!   - `<task-dir>/status.json` (atomic `status.json.tmp` -> `sync_all` -> rename,
//!     and mirrored as a single compact JSON line on stdout).

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use clap::ValueEnum;
use serde::Serialize;
use zzz_capture::{Capture, CaptureError, Dump, Packet};
use zzz_crypto::xorpad::XorPad;
use zzz_export::{utc_now_iso8601, AccountSnapshot, SnapshotAccount};
use zzz_gamedata::GameData;
use zzz_scan::Scanner;
use zzz_wire::kcp::{SegmentHeader, CMD_ACK, CMD_PUSH, CMD_WASK, CMD_WINS, SEGMENT_HEADER_SIZE};

const PROTOCOL_VERSION: u8 = 1;
const SNAPSHOT_FILE_NAME: &str = "snapshot.json";
const STATUS_FILE_NAME: &str = "status.json";
const LEASE_FILE_NAME: &str = "lease";
const CANCEL_FILE_NAME: &str = "cancel";

const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(500);
const DEFAULT_LEASE_TIMEOUT: Duration = Duration::from_secs(15);
const LEASE_FUTURE_TOLERANCE: Duration = Duration::from_secs(2);
const DEFAULT_ONCE_SETTLE_WINDOW: Duration = Duration::from_millis(2500);
const DEFAULT_ONCE_COMPLETE_GRACE: Duration = Duration::from_millis(400);
const DEFAULT_LOGIN_TIMEOUT: Duration = Duration::from_secs(180);
const CAPTURE_PROGRESS_INTERVAL: Duration = Duration::from_secs(1);

const DETECT_CHECKPOINTS: &[usize] = &[3, 8, 20, 60, 150, 300, 600];
const DETECT_RETRY_STEP: usize = 300;
const DETECT_LIMIT: usize = 4000;
const MIN_VIABLE_DECODES: u64 = 8;
const FRESH_SESSION_MAX_START_SN: u32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KcpPacketKind {
    Handshake {
        conv_le: Option<u32>,
        conv_be: Option<u32>,
    },
    Disconnect,
    FreshSegment {
        conv: u32,
    },
    MidSessionSegment {
        conv: u32,
    },
    Other,
}

/// Inspects the unencrypted UDP/KCP header to distinguish a fresh login session
/// (`Handshake` or `sn <= 5 && una <= 1`) from an already-established in-town
/// session (`sn > 5 || una > 1`). Works independent of game patch/XOR keys.
fn classify_kcp_packet(data: &[u8]) -> KcpPacketKind {
    if data.len() == 20 {
        let head = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        return match head {
            0x0000_00ff => KcpPacketKind::Handshake {
                conv_le: None,
                conv_be: None,
            },
            0x0000_0145 => {
                let le = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
                let be = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
                KcpPacketKind::Handshake {
                    conv_le: (le != 0).then_some(le),
                    conv_be: (be != 0 && be != le).then_some(be),
                }
            }
            0x0000_0194 => KcpPacketKind::Disconnect,
            _ => KcpPacketKind::Other,
        };
    }
    if data.len() >= SEGMENT_HEADER_SIZE {
        if let Ok(header) = SegmentHeader::decode(data) {
            let payload_ok = (header.len as usize) <= data.len() - SEGMENT_HEADER_SIZE;
            let cmd_ok = matches!(header.cmd, CMD_PUSH | CMD_ACK | CMD_WASK | CMD_WINS);
            if payload_ok && cmd_ok {
                // Server's initial sn=0 reply (`PlayerGetTokenScRsp`) may carry una=1
                // acknowledging client sn=0, so accept una <= 1 as fresh.
                if header.sn <= FRESH_SESSION_MAX_START_SN && header.una <= 1 {
                    return KcpPacketKind::FreshSegment { conv: header.conv };
                }
                return KcpPacketKind::MidSessionSegment { conv: header.conv };
            }
        }
    }
    KcpPacketKind::Other
}

/// Operating mode of `bridge`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum BridgeMode {
    Once,
    Live,
}

impl BridgeMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Once => "once",
            Self::Live => "live",
        }
    }
}

/// Parameters accepted by `bridge`.
pub struct BridgeOptions {
    pub task_dir: PathBuf,
    pub task_id: String,
    pub region: String,
    pub mode: BridgeMode,
    pub port: u16,
    pub ports: Vec<u16>,
    pub datamine: Option<PathBuf>,
    pub nap: Option<PathBuf>,
    pub input: Option<PathBuf>,
}

/// Tunable timings (strictly defaulting to Frozen Contract A constants).
/// Optional `ZZZ_BRIDGE_*` environment overrides keep integration tests fast
/// without polluting the CLI surface.
#[derive(Debug, Clone, Copy)]
struct BridgeTimings {
    poll_interval: Duration,
    lease_timeout: Duration,
    once_settle_window: Duration,
    once_complete_grace: Duration,
    login_timeout: Duration,
    replay_start_delay: Duration,
    replay_packet_delay: Duration,
}

impl BridgeTimings {
    fn from_env() -> Self {
        Self {
            poll_interval: env_duration_ms("ZZZ_BRIDGE_POLL_MS", DEFAULT_POLL_INTERVAL),
            lease_timeout: env_duration_ms("ZZZ_BRIDGE_LEASE_TIMEOUT_MS", DEFAULT_LEASE_TIMEOUT),
            once_settle_window: env_duration_ms(
                "ZZZ_BRIDGE_ONCE_SETTLE_MS",
                DEFAULT_ONCE_SETTLE_WINDOW,
            ),
            once_complete_grace: env_duration_ms(
                "ZZZ_BRIDGE_ONCE_COMPLETE_GRACE_MS",
                DEFAULT_ONCE_COMPLETE_GRACE,
            ),
            login_timeout: env_duration_ms("ZZZ_BRIDGE_LOGIN_TIMEOUT_MS", DEFAULT_LOGIN_TIMEOUT),
            replay_start_delay: env_duration_ms("ZZZ_BRIDGE_REPLAY_START_DELAY_MS", Duration::ZERO),
            replay_packet_delay: env_duration_ms(
                "ZZZ_BRIDGE_REPLAY_PACKET_DELAY_MS",
                Duration::ZERO,
            ),
        }
    }
}

fn env_duration_ms(var: &str, default: Duration) -> Duration {
    std::env::var(var)
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map(Duration::from_millis)
        .unwrap_or(default)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct SnapshotCounts {
    drive_discs: usize,
    w_engines: usize,
    agents: usize,
}

/// Completeness and packet-loss telemetry attached to published snapshots so
/// downstream consumers can refuse destructive overwrite on truncated captures.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct CaptureIntegrity {
    complete: bool,
    all_three_loaded: bool,
    settled_by_timeout: bool,
    missed_packets: u64,
    kcp_gaps_skipped: u64,
    kcp_backlog_overflows: u64,
    missing_categories: Vec<&'static str>,
}

fn inventory_extract_footprint(extract: &zzz_scan::ExtractSummary) -> [u64; 15] {
    [
        extract.sync_upserts,
        extract.sync_removals,
        extract.dismantle_removals,
        extract.disc_loads,
        extract.weapon_loads,
        extract.avatar_loads,
        extract.discs_added,
        extract.discs_updated,
        extract.discs_removed,
        extract.engines_added,
        extract.engines_updated,
        extract.engines_removed,
        extract.agents_added,
        extract.agents_updated,
        extract.agents_removed,
    ]
}

fn evaluate_capture_integrity(
    scanner: &Scanner<'_>,
    missed_packets: u64,
    settled_by_timeout: bool,
) -> CaptureIntegrity {
    let inv = scanner.inventory();
    let extract = scanner.extract();
    let kcp = scanner.kcp_stats();

    let mut missing_categories = Vec::new();
    if extract.disc_loads == 0 {
        missing_categories.push("driveDiscs");
    }
    if extract.weapon_loads == 0 {
        missing_categories.push("wEngines");
    }
    if extract.avatar_loads == 0 {
        missing_categories.push("agents");
    }

    let all_three_loaded = !inv.discs.is_empty()
        && !inv.engines.is_empty()
        && !inv.agents.is_empty()
        && extract.disc_loads > 0
        && extract.weapon_loads > 0
        && extract.avatar_loads > 0;

    let complete = all_three_loaded
        && !settled_by_timeout
        && missing_categories.is_empty()
        && missed_packets == 0
        && kcp.gaps_skipped == 0
        && kcp.backlog_overflows == 0;

    CaptureIntegrity {
        complete,
        all_three_loaded,
        settled_by_timeout,
        missed_packets,
        kcp_gaps_skipped: kcp.gaps_skipped,
        kcp_backlog_overflows: kcp.backlog_overflows,
        missing_categories,
    }
}

fn resolve_capture_ports(port: u16, ports: &[u16]) -> Vec<u16> {
    let mut resolved = Vec::new();
    if !ports.is_empty() {
        for &p in ports {
            if p != 0 && !resolved.contains(&p) {
                resolved.push(p);
            }
        }
    }
    if resolved.is_empty() {
        resolved.push(if port != 0 {
            port
        } else {
            zzz_capture::GAME_PORT
        });
    }
    resolved
}

fn format_ports_list(ports: &[u16]) -> String {
    ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct BridgeStatus {
    protocol_version: u8,
    task_id: String,
    seq: u64,
    phase: &'static str,
    mode: &'static str,
    backend: &'static str,
    region: Option<String>,
    immediate_traffic: bool,
    packet_count: u64,
    snapshot_seq: u64,
    snapshot_file: Option<&'static str>,
    snapshot_sha256: Option<String>,
    counts: SnapshotCounts,
    #[serde(skip_serializing_if = "Option::is_none")]
    integrity: Option<CaptureIntegrity>,
    error_code: Option<&'static str>,
    detail: String,
    updated_at: String,
}

struct StatusPublisher {
    task_dir: PathBuf,
    status: BridgeStatus,
}

impl StatusPublisher {
    fn new(task_dir: PathBuf, task_id: String, mode: BridgeMode) -> Self {
        Self {
            task_dir,
            status: BridgeStatus {
                protocol_version: PROTOCOL_VERSION,
                task_id,
                seq: 0,
                phase: "preparing",
                mode: mode.as_str(),
                backend: zzz_capture::backend_name(),
                region: None,
                immediate_traffic: false,
                packet_count: 0,
                snapshot_seq: 0,
                snapshot_file: None,
                snapshot_sha256: None,
                counts: SnapshotCounts::default(),
                integrity: None,
                error_code: None,
                detail: String::new(),
                updated_at: String::new(),
            },
        }
    }

    fn emit(
        &mut self,
        phase: &'static str,
        error_code: Option<&'static str>,
        detail: impl Into<String>,
    ) {
        self.status.seq += 1;
        self.status.phase = phase;
        self.status.error_code = error_code;
        self.status.detail = detail.into();
        self.status.updated_at = utc_now_iso8601();

        let Ok(json) = serde_json::to_string(&self.status) else {
            return;
        };

        let status_path = self.task_dir.join(STATUS_FILE_NAME);
        let status_tmp = self.task_dir.join("status.json.tmp");
        let _ = write_atomically_synced(&status_tmp, &status_path, json.as_bytes());

        let mut stdout = io::stdout().lock();
        let _ = writeln!(stdout, "{json}");
        let _ = stdout.flush();
    }

    fn write_snapshot(&mut self, snapshot: &AccountSnapshot) -> Result<(), String> {
        let json = snapshot
            .to_json()
            .map_err(|error| format!("failed to serialize account snapshot: {error}"))?;
        let bytes = json.as_bytes();
        let sha256 = zzz_update::sha256::hex(&zzz_update::sha256::sha256(bytes));

        let snap_tmp = self.task_dir.join("snapshot.tmp");
        let snap_path = self.task_dir.join(SNAPSHOT_FILE_NAME);
        write_atomically_synced(&snap_tmp, &snap_path, bytes)
            .map_err(|error| format!("failed to write {}: {error}", snap_path.display()))?;

        self.status.snapshot_seq += 1;
        self.status.snapshot_file = Some(SNAPSHOT_FILE_NAME);
        self.status.snapshot_sha256 = Some(sha256);
        self.status.counts = SnapshotCounts {
            drive_discs: snapshot.drive_discs.len(),
            w_engines: snapshot.w_engines.len(),
            agents: snapshot.agents.len(),
        };
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeaseState {
    Valid,
    Missing,
    Expired,
}

fn check_lease(lease_path: &Path, now: SystemTime, timeout: Duration) -> LeaseState {
    let Ok(meta) = fs::metadata(lease_path) else {
        return LeaseState::Missing;
    };
    let Ok(mtime) = meta.modified() else {
        return LeaseState::Expired;
    };
    match now.duration_since(mtime) {
        Ok(age) => {
            if age <= timeout {
                LeaseState::Valid
            } else {
                LeaseState::Expired
            }
        }
        Err(future) => {
            // Allow up to 2s ahead for FAT/exFAT timestamp granularity.
            if future.duration() <= LEASE_FUTURE_TOLERANCE {
                LeaseState::Valid
            } else {
                LeaseState::Expired
            }
        }
    }
}

fn is_cancelled(task_dir: &Path) -> bool {
    task_dir.join(CANCEL_FILE_NAME).exists()
}

fn is_retryable_rename_error(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::AlreadyExists
    ) {
        return true;
    }
    #[cfg(windows)]
    {
        // ERROR_ACCESS_DENIED (5), ERROR_SHARING_VIOLATION (32), ERROR_LOCK_VIOLATION (33)
        matches!(error.raw_os_error(), Some(5) | Some(32) | Some(33))
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn write_atomically_synced(tmp: &Path, target: &Path, bytes: &[u8]) -> io::Result<()> {
    {
        let mut file = File::create(tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    let mut last_err = None;
    for attempt in 0..10 {
        match fs::rename(tmp, target) {
            Ok(()) => return Ok(()),
            Err(error) if attempt < 9 && is_retryable_rename_error(&error) => {
                last_err = Some(error);
                thread::sleep(Duration::from_millis(15));
            }
            Err(error) => {
                let _ = fs::remove_file(tmp);
                return Err(error);
            }
        }
    }
    let _ = fs::remove_file(tmp);
    Err(last_err.unwrap_or_else(|| io::Error::other("atomic rename failed")))
}

fn map_capture_error(error: &CaptureError) -> &'static str {
    match error {
        CaptureError::SessionBusy(_) => "PKTMON_BUSY",
        CaptureError::PermissionDenied { .. } | CaptureError::OpenFailed { code: 5, .. } => {
            "PERMISSION_DENIED"
        }
        _ => "INTERNAL_ERROR",
    }
}

type RegionCandidates = (Vec<(String, u64)>, Option<String>);

/// Resolves `--region auto|CN|Asia|America|Europe|TW` (or `TW,HK,MO`) against
/// the loaded `datamine.json` seed table.
fn resolve_bridge_candidates(
    data: &GameData,
    region_arg: &str,
) -> Result<RegionCandidates, String> {
    let trimmed = region_arg.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
        let candidates: Vec<(String, u64)> = data
            .datamine
            .xor_seeds
            .iter()
            .filter_map(|(name, text)| {
                u64::from_str_radix(text.trim(), 16)
                    .ok()
                    .map(|value| (name.clone(), value))
            })
            .collect();
        if candidates.is_empty() {
            return Err("datamine.json has no valid xorSeeds entries".to_string());
        }
        return Ok((candidates, None));
    }

    let normalized = if trimmed.eq_ignore_ascii_case("tw") {
        "TW,HK,MO"
    } else {
        trimmed
    };

    if let Some((key, raw_seed)) = data
        .datamine
        .xor_seeds
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(normalized))
    {
        let value = u64::from_str_radix(raw_seed.trim(), 16)
            .map_err(|_| format!("invalid hex seed for region {key:?}"))?;
        return Ok((vec![(key.clone(), value)], Some(key.clone())));
    }

    let known: Vec<&str> = data.datamine.xor_seeds.keys().map(String::as_str).collect();
    Err(format!(
        "unknown region {region_arg:?}; expected auto or one of: {}",
        known.join(", ")
    ))
}

fn detect_region_seed(
    pending: &Dump,
    data: &GameData,
    candidates: &[(String, u64)],
) -> Option<(String, u64)> {
    if candidates.len() == 1 {
        return Some(candidates[0].clone());
    }
    let mut best: Option<(String, u64, u64, bool)> = None;
    for (label, seed) in candidates {
        let mut scanner = Scanner::new(XorPad::for_region(*seed), &data.datamine, &data.nap);
        for packet in &pending.packets {
            scanner.feed(&packet.data, packet.direction(), packet.timestamp);
        }
        let score = scanner.stats().decoded;
        let complete = scanner.handshake_complete();
        if !complete && score < MIN_VIABLE_DECODES {
            continue;
        }
        let better = match &best {
            None => true,
            Some((_, _, best_score, best_complete)) => {
                (complete && !best_complete) || (complete == *best_complete && score > *best_score)
            }
        };
        if better {
            best = Some((label.clone(), *seed, score, complete));
        }
    }
    best.map(|(label, seed, _, _)| (label, seed))
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct PacketDiagnostics {
    incoming: u64,
    outgoing: u64,
    handshake: u64,
    fresh: u64,
    mid: u64,
    disconnect: u64,
    other: u64,
    max_payload_bytes: usize,
    detect_attempts: u64,
}

impl PacketDiagnostics {
    fn record(&mut self, packet: &Packet, kind: KcpPacketKind) {
        if packet.direction.is_outgoing() {
            self.outgoing += 1;
        } else {
            self.incoming += 1;
        }
        self.max_payload_bytes = self.max_payload_bytes.max(packet.data.len());
        match kind {
            KcpPacketKind::Handshake { .. } => self.handshake += 1,
            KcpPacketKind::FreshSegment { .. } => self.fresh += 1,
            KcpPacketKind::MidSessionSegment { .. } => self.mid += 1,
            KcpPacketKind::Disconnect => self.disconnect += 1,
            KcpPacketKind::Other => self.other += 1,
        }
    }

    fn summary(&self) -> String {
        format!(
            "in={} out={} hs={} fresh={} mid={} disc={} other={} maxB={}",
            self.incoming,
            self.outgoing,
            self.handshake,
            self.fresh,
            self.mid,
            self.disconnect,
            self.other,
            self.max_payload_bytes,
        )
    }
}

struct PendingProbe<'a> {
    label: &'a str,
    messages: u64,
    decoded: u64,
    proto_failures: u64,
    server_key: bool,
    session_key: bool,
    kcp_gaps: u64,
    backlog_overflows: u64,
}

impl PendingProbe<'_> {
    fn rank(&self) -> (bool, bool, u64, u64) {
        (
            self.session_key,
            self.server_key,
            self.decoded,
            self.messages,
        )
    }
}

fn probe_pending_summary(
    pending: &Dump,
    data: &GameData,
    candidates: &[(String, u64)],
) -> Option<String> {
    if pending.is_empty() || candidates.is_empty() {
        return None;
    }
    let mut best: Option<PendingProbe<'_>> = None;
    for (label, seed) in candidates {
        let mut scanner = Scanner::new(XorPad::for_region(*seed), &data.datamine, &data.nap);
        for packet in &pending.packets {
            scanner.feed(&packet.data, packet.direction(), packet.timestamp);
        }
        let stats = scanner.stats();
        let kcp = scanner.kcp_stats();
        let candidate = PendingProbe {
            label: label.as_str(),
            messages: stats.messages,
            decoded: stats.decoded,
            proto_failures: stats.proto_failures,
            server_key: scanner.session().server_rand_key.is_some(),
            session_key: scanner.handshake_complete(),
            kcp_gaps: kcp.gaps_skipped,
            backlog_overflows: kcp.backlog_overflows,
        };
        if best
            .as_ref()
            .map_or(true, |prev| candidate.rank() > prev.rank())
        {
            best = Some(candidate);
        }
    }
    best.map(|probe| {
        format!(
            "probe={}(msgs={} dec={} fail={} srvKey={} sesKey={} gaps={} ovf={})",
            probe.label,
            probe.messages,
            probe.decoded,
            probe.proto_failures,
            u8::from(probe.server_key),
            u8::from(probe.session_key),
            probe.kcp_gaps,
            probe.backlog_overflows,
        )
    })
}

fn format_failure_diagnostics(
    packet_diag: &PacketDiagnostics,
    scanner: Option<&Scanner<'_>>,
    region: Option<&str>,
    pending: &Dump,
    data: &GameData,
    candidates: &[(String, u64)],
    capture_diag: Option<&str>,
) -> String {
    let mut sections = Vec::with_capacity(3);
    sections.push(packet_diag.summary());
    if let Some(active) = scanner {
        let stats = active.stats();
        let kcp = active.kcp_stats();
        let inv = active.inventory();
        sections.push(format!(
            "region={} msgs={} dec={} fail={} srvKey={} sesKey={} gaps={} ovf={} inv={}/{}/{}",
            region.unwrap_or("unknown"),
            stats.messages,
            stats.decoded,
            stats.proto_failures,
            u8::from(active.session().server_rand_key.is_some()),
            u8::from(active.handshake_complete()),
            kcp.gaps_skipped,
            kcp.backlog_overflows,
            inv.discs.len(),
            inv.engines.len(),
            inv.agents.len(),
        ));
    } else {
        let mut undecoded = format!(
            "region=none pending={} tries={}",
            pending.len(),
            packet_diag.detect_attempts,
        );
        if let Some(probe) = probe_pending_summary(pending, data, candidates) {
            undecoded.push(' ');
            undecoded.push_str(&probe);
        }
        sections.push(undecoded);
    }
    if let Some(diag) = capture_diag {
        sections.push(diag.to_string());
    }
    sections.join("; ")
}

fn should_attempt_detection(pending_len: usize) -> bool {
    DETECT_CHECKPOINTS.contains(&pending_len)
        || (pending_len > 600 && pending_len % DETECT_RETRY_STEP == 0)
}

enum PacketSourceMsg {
    Packet(Packet),
    Error(CaptureError),
    EndOfDump,
}

struct LiveSourceGuard {
    capture: Option<Capture>,
    reader: Option<JoinHandle<()>>,
}

impl LiveSourceGuard {
    /// Stops capture, joins the reader thread, and returns the final post-teardown
    /// missed-packet count (including any ETW lost-event counters flushed on stop).
    fn stop_and_join(&mut self) -> u64 {
        let capture = self.capture.take();
        if let Some(ref cap) = capture {
            cap.stop();
        }
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        capture.as_ref().map(Capture::missed_packets).unwrap_or(0)
    }
}

impl Drop for LiveSourceGuard {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

/// Executes the `bridge` subcommand and returns the contract exit code.
pub fn run(options: BridgeOptions) -> ExitCode {
    let timings = BridgeTimings::from_env();

    if let Err(error) = fs::create_dir_all(&options.task_dir) {
        eprintln!(
            "error: cannot create task dir {}: {error}",
            options.task_dir.display()
        );
        return ExitCode::FAILURE;
    }

    let mut publisher = StatusPublisher::new(
        options.task_dir.clone(),
        options.task_id.clone(),
        options.mode,
    );
    publisher.emit("preparing", None, "Initializing capture bridge");

    // Check cancel before lease so intentional cancellation always wins.
    if is_cancelled(&options.task_dir) {
        publisher.emit(
            "cancelled",
            Some("CANCELLED"),
            "Task cancelled before start",
        );
        return ExitCode::SUCCESS;
    }

    let lease_path = options.task_dir.join(LEASE_FILE_NAME);
    match check_lease(&lease_path, SystemTime::now(), timings.lease_timeout) {
        LeaseState::Valid => {}
        LeaseState::Missing => {
            publisher.emit("failed", Some("LEASE_EXPIRED"), "Lease file is missing");
            return ExitCode::FAILURE;
        }
        LeaseState::Expired => {
            publisher.emit("failed", Some("LEASE_EXPIRED"), "Lease file has expired");
            return ExitCode::FAILURE;
        }
    }

    let data =
        match GameData::load_with_overrides(options.datamine.as_deref(), options.nap.as_deref()) {
            Ok(data) => data,
            Err(error) => {
                publisher.emit(
                    "failed",
                    Some("INTERNAL_ERROR"),
                    format!("Failed to load game data: {error}"),
                );
                return ExitCode::FAILURE;
            }
        };

    let (candidates, preset_region) = match resolve_bridge_candidates(&data, &options.region) {
        Ok(result) => result,
        Err(error) => {
            publisher.emit("failed", Some("INTERNAL_ERROR"), error);
            return ExitCode::FAILURE;
        }
    };
    publisher.status.region = preset_region;

    let (tx, rx) = mpsc::channel::<PacketSourceMsg>();
    let mut source_guard = LiveSourceGuard {
        capture: None,
        reader: None,
    };
    let is_replay = options.input.is_some();

    if let Some(dump_path) = options.input.as_deref() {
        let dump = match Dump::load(dump_path) {
            Ok(dump) => dump,
            Err(error) => {
                publisher.emit(
                    "failed",
                    Some("INTERNAL_ERROR"),
                    format!("Failed to load dump {}: {error}", dump_path.display()),
                );
                return ExitCode::FAILURE;
            }
        };
        let start_delay = timings.replay_start_delay;
        let pkt_delay = timings.replay_packet_delay;
        let reader = thread::Builder::new()
            .name("zzz-bridge-replay".to_string())
            .spawn(move || {
                if !start_delay.is_zero() {
                    thread::sleep(start_delay);
                }
                for packet in dump.iter_packets() {
                    if !pkt_delay.is_zero() {
                        thread::sleep(pkt_delay);
                    }
                    if tx.send(PacketSourceMsg::Packet(packet)).is_err() {
                        return;
                    }
                }
                let _ = tx.send(PacketSourceMsg::EndOfDump);
            })
            .ok();
        source_guard.reader = reader;
    } else {
        let capture_ports = resolve_capture_ports(options.port, &options.ports);
        // Optional WinDivert builds still unpack embedded files if needed; the
        // default PktMon build embeds nothing and this is a no-op.
        let _ = zzz_capture::driver::install_driver();
        let capture = match Capture::open_ports(&capture_ports) {
            Ok(capture) => capture,
            Err(error) => {
                let code = map_capture_error(&error);
                publisher.emit("failed", Some(code), error.to_string());
                return ExitCode::FAILURE;
            }
        };
        let reader_capture = capture.clone();
        let reader = thread::Builder::new()
            .name("zzz-bridge-capture".to_string())
            .spawn(move || {
                let mut buffer = vec![0u8; 0xFFFF];
                loop {
                    match reader_capture.recv(&mut buffer) {
                        Ok(Some(packet)) => {
                            if tx.send(PacketSourceMsg::Packet(packet)).is_err() {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(error) => {
                            let _ = tx.send(PacketSourceMsg::Error(error));
                            break;
                        }
                    }
                }
            })
            .ok();
        source_guard.capture = Some(capture);
        source_guard.reader = reader;
    }

    let capture_ports = resolve_capture_ports(options.port, &options.ports);
    let ports_label = format_ports_list(&capture_ports);
    let waiting_login_at = Instant::now();
    let initial_detail = match source_guard
        .capture
        .as_ref()
        .and_then(Capture::diagnostics_summary)
    {
        Some(diag) => format!(
            "Listening for UDP port {} login traffic ({diag})",
            ports_label
        ),
        None => format!("Listening for UDP port {} login traffic", ports_label),
    };
    publisher.emit("waiting_login", None, initial_detail);

    let mut scanner: Option<Scanner<'_>> = None;
    let mut active_seed: Option<u64> = None;
    let mut active_conv: Option<u32> = None;
    let mut pending = Dump::new();
    let mut seen_fresh_convs: HashSet<u32> = HashSet::new();
    let mut stale_convs: HashSet<u32> = HashSet::new();
    let mut saw_fresh_session = false;
    let mut in_town_session = false;
    let mut entered_capturing = false;
    let mut first_disc_at: Option<Instant> = None;
    let mut all_three_loaded_at: Option<Instant> = None;
    let mut last_inventory_change_at: Option<Instant> = None;
    let mut last_published_snapshot: Option<AccountSnapshot> = None;
    let mut dump_finished = false;
    let mut last_lease_check = Instant::now();
    let mut last_progress_emit = Instant::now();
    let mut last_emitted_packet_count = 0u64;
    let mut packet_diag = PacketDiagnostics::default();

    let recv_step = timings.poll_interval.min(Duration::from_millis(50));

    let finalize_once = |publisher: &mut StatusPublisher,
                         scanner: &mut Scanner<'_>,
                         source_guard: &mut LiveSourceGuard,
                         rx: &mpsc::Receiver<PacketSourceMsg>,
                         stale_convs: &HashSet<u32>,
                         settled_by_timeout: bool|
     -> ExitCode {
        let missed_packets = source_guard.stop_and_join();
        // Drain any trailing packets already queued in `rx` before exporting.
        while let Ok(msg) = rx.try_recv() {
            if let PacketSourceMsg::Packet(packet) = msg {
                publisher.status.packet_count += 1;
                if let KcpPacketKind::MidSessionSegment { conv } = classify_kcp_packet(&packet.data)
                {
                    if stale_convs.contains(&conv) {
                        continue;
                    }
                }
                scanner.feed(&packet.data, packet.direction, packet.timestamp);
            }
        }
        let inv = scanner.inventory();
        publisher.status.counts = SnapshotCounts {
            drive_discs: inv.discs.len(),
            w_engines: inv.engines.len(),
            agents: inv.agents.len(),
        };
        let integrity = evaluate_capture_integrity(scanner, missed_packets, settled_by_timeout);
        publisher.status.integrity = Some(integrity.clone());
        let account = publisher
            .status
            .region
            .clone()
            .map(|server| SnapshotAccount {
                uid: None,
                server: Some(server),
            });
        let snapshot = AccountSnapshot::from_inventory_with_account(scanner.inventory(), account);
        if let Err(error) = publisher.write_snapshot(&snapshot) {
            publisher.emit("failed", Some("INTERNAL_ERROR"), error);
            return ExitCode::FAILURE;
        }
        let detail = if integrity.complete {
            format!(
                "Captured {} drive discs, {} w-engines, {} agents",
                snapshot.drive_discs.len(),
                snapshot.w_engines.len(),
                snapshot.agents.len()
            )
        } else {
            format!(
                "Captured {} drive discs, {} w-engines, {} agents (incomplete: timeout={}, missed={}, kcpGaps={}, missing={})",
                snapshot.drive_discs.len(),
                snapshot.w_engines.len(),
                snapshot.agents.len(),
                integrity.settled_by_timeout,
                integrity.missed_packets,
                integrity.kcp_gaps_skipped,
                integrity.missing_categories.join(",")
            )
        };
        publisher.emit("succeeded", None, detail);
        ExitCode::SUCCESS
    };

    loop {
        // 1. Check cancel immediately and lease at poll cadence (500ms).
        if is_cancelled(&options.task_dir) {
            source_guard.stop_and_join();
            publisher.emit("cancelled", Some("CANCELLED"), "Task cancelled by host");
            return ExitCode::SUCCESS;
        }
        if last_lease_check.elapsed() >= timings.poll_interval {
            last_lease_check = Instant::now();
            match check_lease(&lease_path, SystemTime::now(), timings.lease_timeout) {
                LeaseState::Valid => {}
                LeaseState::Missing => {
                    source_guard.stop_and_join();
                    publisher.emit("failed", Some("LEASE_EXPIRED"), "Lease file is missing");
                    return ExitCode::FAILURE;
                }
                LeaseState::Expired => {
                    source_guard.stop_and_join();
                    publisher.emit("failed", Some("LEASE_EXPIRED"), "Lease file has expired");
                    return ExitCode::FAILURE;
                }
            }
        }

        // 2. Receive next packet or wait briefly for control/timer checks.
        match rx.recv_timeout(recv_step) {
            Ok(PacketSourceMsg::Packet(packet)) => {
                publisher.status.packet_count += 1;

                let mut skip_decode = false;
                let packet_kind = classify_kcp_packet(&packet.data);
                packet_diag.record(&packet, packet_kind);
                if scanner.is_none() {
                    match packet_kind {
                        KcpPacketKind::Handshake { conv_le, conv_be } => {
                            if let Some(conv) = conv_le {
                                seen_fresh_convs.insert(conv);
                                stale_convs.remove(&conv);
                            }
                            if let Some(conv) = conv_be {
                                seen_fresh_convs.insert(conv);
                                stale_convs.remove(&conv);
                            }
                            saw_fresh_session = true;
                            if in_town_session {
                                in_town_session = false;
                                publisher.status.immediate_traffic = false;
                                pending = Dump::new();
                                publisher.emit("waiting_login", None, "New login session detected");
                                last_progress_emit = Instant::now();
                                last_emitted_packet_count = publisher.status.packet_count;
                            }
                            skip_decode = true;
                        }
                        KcpPacketKind::Disconnect => {
                            skip_decode = true;
                        }
                        KcpPacketKind::FreshSegment { conv } => {
                            seen_fresh_convs.insert(conv);
                            stale_convs.remove(&conv);
                            active_conv = Some(conv);
                            saw_fresh_session = true;
                            if in_town_session {
                                in_town_session = false;
                                publisher.status.immediate_traffic = false;
                                pending = Dump::new();
                                publisher.emit("waiting_login", None, "New login session detected");
                                last_progress_emit = Instant::now();
                                last_emitted_packet_count = publisher.status.packet_count;
                            }
                        }
                        KcpPacketKind::MidSessionSegment { conv } => {
                            if !seen_fresh_convs.contains(&conv) {
                                stale_convs.insert(conv);
                                skip_decode = true;
                                if !in_town_session {
                                    in_town_session = true;
                                    publisher.status.immediate_traffic = true;
                                    publisher.emit(
                                        "waiting_login",
                                        None,
                                        format!(
                                            "Detected existing in-game session ({} packets); waiting for re-login",
                                            publisher.status.packet_count
                                        ),
                                    );
                                    last_progress_emit = Instant::now();
                                    last_emitted_packet_count = publisher.status.packet_count;
                                }
                            } else if active_conv.is_none() {
                                active_conv = Some(conv);
                            }
                        }
                        KcpPacketKind::Other => {
                            if in_town_session {
                                skip_decode = true;
                            }
                        }
                    }
                } else {
                    match packet_kind {
                        KcpPacketKind::Handshake { conv_le, conv_be } => {
                            if let Some(conv) = conv_le {
                                seen_fresh_convs.insert(conv);
                                stale_convs.remove(&conv);
                            }
                            if let Some(conv) = conv_be {
                                seen_fresh_convs.insert(conv);
                                stale_convs.remove(&conv);
                            }
                            skip_decode = true;
                        }
                        KcpPacketKind::Disconnect => {
                            skip_decode = true;
                        }
                        KcpPacketKind::FreshSegment { conv } => {
                            seen_fresh_convs.insert(conv);
                            stale_convs.remove(&conv);
                            if options.mode == BridgeMode::Live
                                && active_conv.is_some_and(|cur| cur != conv)
                            {
                                if let Some(prev) = active_conv {
                                    stale_convs.insert(prev);
                                }
                                active_conv = Some(conv);
                                if let Some(seed) = active_seed {
                                    scanner = Some(Scanner::new(
                                        XorPad::for_region(seed),
                                        &data.datamine,
                                        &data.nap,
                                    ));
                                }
                            } else if active_conv.is_none() {
                                active_conv = Some(conv);
                            }
                        }
                        KcpPacketKind::MidSessionSegment { conv } => {
                            if stale_convs.contains(&conv) {
                                skip_decode = true;
                            } else if options.mode == BridgeMode::Live
                                && seen_fresh_convs.contains(&conv)
                                && active_conv.is_some_and(|cur| cur != conv)
                            {
                                // Live reconnect where conv_2's initial FreshSegment (una <= 1) was lost
                                // after Handshake(0x0145) registered conv_2: rotate scanner immediately.
                                if let Some(prev) = active_conv {
                                    stale_convs.insert(prev);
                                }
                                active_conv = Some(conv);
                                if let Some(seed) = active_seed {
                                    scanner = Some(Scanner::new(
                                        XorPad::for_region(seed),
                                        &data.datamine,
                                        &data.nap,
                                    ));
                                }
                            } else if active_conv.is_none() {
                                active_conv = Some(conv);
                            }
                        }
                        KcpPacketKind::Other => {}
                    }
                }

                let mut inventory_updated = false;

                if skip_decode {
                    // Mid-session in-town or control packets must not pollute `pending`
                    // or prematurely trigger region detection / `SEED_NOT_FOUND`.
                } else if scanner.is_none() {
                    if candidates.len() == 1 {
                        let (label, seed) = &candidates[0];
                        let mut active =
                            Scanner::new(XorPad::for_region(*seed), &data.datamine, &data.nap);
                        active.feed(&packet.data, packet.direction, packet.timestamp);
                        publisher.status.region = Some(label.clone());
                        active_seed = Some(*seed);
                        inventory_updated = !active.inventory().is_empty();
                        scanner = Some(active);
                    } else {
                        pending.push(&packet);
                        if should_attempt_detection(pending.len()) {
                            packet_diag.detect_attempts += 1;
                            if let Some((label, seed)) =
                                detect_region_seed(&pending, &data, &candidates)
                            {
                                let mut active = Scanner::new(
                                    XorPad::for_region(seed),
                                    &data.datamine,
                                    &data.nap,
                                );
                                for held in &pending.packets {
                                    active.feed(&held.data, held.direction(), held.timestamp);
                                }
                                pending = Dump::new();
                                publisher.status.region = Some(label);
                                active_seed = Some(seed);
                                inventory_updated = !active.inventory().is_empty();
                                scanner = Some(active);
                            } else if pending.len() >= DETECT_LIMIT {
                                let capture_diag = source_guard
                                    .capture
                                    .as_ref()
                                    .and_then(Capture::diagnostics_summary);
                                source_guard.stop_and_join();
                                let diag = format_failure_diagnostics(
                                    &packet_diag,
                                    None,
                                    publisher.status.region.as_deref(),
                                    &pending,
                                    &data,
                                    &candidates,
                                    capture_diag.as_deref(),
                                );
                                publisher.emit(
                                    "failed",
                                    Some("SEED_NOT_FOUND"),
                                    format!(
                                        "No region seed decrypted the first {} packets ({diag})",
                                        pending.len()
                                    ),
                                );
                                return ExitCode::FAILURE;
                            }
                        }
                    }
                } else if let Some(active) = scanner.as_mut() {
                    let before_discs = active.inventory().discs.len();
                    let before_engines = active.inventory().engines.len();
                    let before_agents = active.inventory().agents.len();
                    let before_footprint = inventory_extract_footprint(active.extract());
                    active.feed(&packet.data, packet.direction, packet.timestamp);
                    if inventory_extract_footprint(active.extract()) != before_footprint
                        || active.inventory().discs.len() != before_discs
                        || active.inventory().engines.len() != before_engines
                        || active.inventory().agents.len() != before_agents
                    {
                        inventory_updated = true;
                    }
                }

                if let Some(active) = scanner.as_ref() {
                    let inv = active.inventory();
                    publisher.status.counts = SnapshotCounts {
                        drive_discs: inv.discs.len(),
                        w_engines: inv.engines.len(),
                        agents: inv.agents.len(),
                    };

                    if !entered_capturing {
                        entered_capturing = true;
                        if options.mode == BridgeMode::Once || inv.is_empty() {
                            publisher.emit(
                                "capturing",
                                None,
                                format!(
                                    "Decoding traffic for region {}",
                                    publisher.status.region.as_deref().unwrap_or("unknown")
                                ),
                            );
                            last_progress_emit = Instant::now();
                        }
                    }

                    if !inv.discs.is_empty() && first_disc_at.is_none() {
                        first_disc_at = Some(Instant::now());
                    }

                    if inventory_updated {
                        last_inventory_change_at = Some(Instant::now());

                        if options.mode == BridgeMode::Live && !inv.is_empty() {
                            let account =
                                publisher
                                    .status
                                    .region
                                    .clone()
                                    .map(|server| SnapshotAccount {
                                        uid: None,
                                        server: Some(server),
                                    });
                            let snapshot =
                                AccountSnapshot::from_inventory_with_account(inv, account);
                            let changed = last_published_snapshot
                                .as_ref()
                                .map_or(true, |prev| !prev.data_eq(&snapshot));
                            if changed {
                                let missed_packets = source_guard
                                    .capture
                                    .as_ref()
                                    .map(Capture::missed_packets)
                                    .unwrap_or(0);
                                publisher.status.integrity =
                                    Some(evaluate_capture_integrity(active, missed_packets, false));
                                if let Err(error) = publisher.write_snapshot(&snapshot) {
                                    source_guard.stop_and_join();
                                    publisher.emit("failed", Some("INTERNAL_ERROR"), error);
                                    return ExitCode::FAILURE;
                                }
                                last_published_snapshot = Some(snapshot);
                                publisher.emit(
                                    "live",
                                    None,
                                    format!(
                                        "Live snapshot #{}: {} drive discs, {} w-engines, {} agents",
                                        publisher.status.snapshot_seq,
                                        publisher.status.counts.drive_discs,
                                        publisher.status.counts.w_engines,
                                        publisher.status.counts.agents
                                    ),
                                );
                                last_progress_emit = Instant::now();
                            }
                        }
                    }
                }
            }
            Ok(PacketSourceMsg::Error(error)) => {
                source_guard.stop_and_join();
                let code = map_capture_error(&error);
                publisher.emit("failed", Some(code), error.to_string());
                return ExitCode::FAILURE;
            }
            Ok(PacketSourceMsg::EndOfDump) => {
                dump_finished = true;
                if scanner.is_none() && !pending.is_empty() {
                    if let Some((label, seed)) = detect_region_seed(&pending, &data, &candidates) {
                        let mut active =
                            Scanner::new(XorPad::for_region(seed), &data.datamine, &data.nap);
                        for held in &pending.packets {
                            active.feed(&held.data, held.direction(), held.timestamp);
                        }
                        pending = Dump::new();
                        publisher.status.region = Some(label);
                        active_seed = Some(seed);
                        let inv = active.inventory();
                        publisher.status.counts = SnapshotCounts {
                            drive_discs: inv.discs.len(),
                            w_engines: inv.engines.len(),
                            agents: inv.agents.len(),
                        };
                        if !inv.discs.is_empty() {
                            first_disc_at = Some(Instant::now());
                            last_inventory_change_at = Some(Instant::now());
                        }
                        if options.mode == BridgeMode::Live && !inv.is_empty() {
                            let account =
                                publisher
                                    .status
                                    .region
                                    .clone()
                                    .map(|server| SnapshotAccount {
                                        uid: None,
                                        server: Some(server),
                                    });
                            let snapshot =
                                AccountSnapshot::from_inventory_with_account(inv, account);
                            publisher.status.integrity =
                                Some(evaluate_capture_integrity(&active, 0, false));
                            if let Err(error) = publisher.write_snapshot(&snapshot) {
                                publisher.emit("failed", Some("INTERNAL_ERROR"), error);
                                return ExitCode::FAILURE;
                            }
                            last_published_snapshot = Some(snapshot);
                            publisher.emit(
                                "live",
                                None,
                                format!(
                                    "Live snapshot #{}: {} drive discs, {} w-engines, {} agents",
                                    publisher.status.snapshot_seq,
                                    publisher.status.counts.drive_discs,
                                    publisher.status.counts.w_engines,
                                    publisher.status.counts.agents
                                ),
                            );
                        }
                        scanner = Some(active);
                    } else {
                        let diag = format_failure_diagnostics(
                            &packet_diag,
                            None,
                            publisher.status.region.as_deref(),
                            &pending,
                            &data,
                            &candidates,
                            None,
                        );
                        publisher.emit(
                            "failed",
                            Some("SEED_NOT_FOUND"),
                            format!(
                                "No region seed decrypted the {} packets in dump ({diag})",
                                pending.len()
                            ),
                        );
                        return ExitCode::FAILURE;
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                if !is_replay {
                    source_guard.stop_and_join();
                    publisher.emit(
                        "failed",
                        Some("INTERNAL_ERROR"),
                        "Packet capture stream disconnected unexpectedly",
                    );
                    return ExitCode::FAILURE;
                }
                dump_finished = true;
            }
        }

        // 3. Evaluate `once` completion and login timeout conditions.
        if options.mode == BridgeMode::Once {
            if let Some(active) = scanner.as_mut() {
                let (has_discs, all_three_loaded) = {
                    let inv = active.inventory();
                    let extract = active.extract();
                    let has_discs = !inv.discs.is_empty();
                    let all_three_loaded = has_discs
                        && !inv.engines.is_empty()
                        && !inv.agents.is_empty()
                        && extract.disc_loads > 0
                        && extract.weapon_loads > 0
                        && extract.avatar_loads > 0;
                    (has_discs, all_three_loaded)
                };

                if is_replay {
                    if dump_finished && has_discs {
                        return finalize_once(
                            &mut publisher,
                            active,
                            &mut source_guard,
                            &rx,
                            &stale_convs,
                            false,
                        );
                    }
                } else if all_three_loaded {
                    let loaded_since = *all_three_loaded_at.get_or_insert_with(Instant::now);
                    let quiet_since = last_inventory_change_at.unwrap_or(loaded_since);
                    // Allow a brief trailing grace window even after all three categories
                    // load so split responses or trailing login syncs are not cut off.
                    // If updates are still arriving when the hard settle window expires,
                    // flag `settled_by_timeout = true` so destructive overwrite is blocked.
                    if quiet_since.elapsed() >= timings.once_complete_grace {
                        return finalize_once(
                            &mut publisher,
                            active,
                            &mut source_guard,
                            &rx,
                            &stale_convs,
                            false,
                        );
                    }
                    if loaded_since.elapsed() >= timings.once_settle_window {
                        return finalize_once(
                            &mut publisher,
                            active,
                            &mut source_guard,
                            &rx,
                            &stale_convs,
                            true,
                        );
                    }
                } else if let Some(first_disc) = first_disc_at {
                    let quiet_since = last_inventory_change_at.unwrap_or(first_disc);
                    if quiet_since.elapsed() >= timings.once_settle_window
                        || first_disc.elapsed() >= timings.once_settle_window * 2
                    {
                        return finalize_once(
                            &mut publisher,
                            active,
                            &mut source_guard,
                            &rx,
                            &stale_convs,
                            true,
                        );
                    }
                }
            }

            if first_disc_at.is_none() && waiting_login_at.elapsed() >= timings.login_timeout {
                let capture_diag = source_guard
                    .capture
                    .as_ref()
                    .and_then(Capture::diagnostics_summary);
                source_guard.stop_and_join();
                let (error_code, detail) = if publisher.status.packet_count == 0 {
                    let detail = match capture_diag {
                        Some(diag) => format!(
                            "Timed out after {}s with no game traffic detected ({diag})",
                            timings.login_timeout.as_secs()
                        ),
                        None => format!(
                            "Timed out after {}s with no game traffic detected",
                            timings.login_timeout.as_secs()
                        ),
                    };
                    ("CAPTURE_TIMEOUT", detail)
                } else if !saw_fresh_session && in_town_session {
                    let diag = format_failure_diagnostics(
                        &packet_diag,
                        scanner.as_ref(),
                        publisher.status.region.as_deref(),
                        &pending,
                        &data,
                        &candidates,
                        capture_diag.as_deref(),
                    );
                    (
                        "IN_TOWN_TIMEOUT",
                        format!(
                            "Timed out after {}s while player remained in existing in-game session ({} packets; {diag})",
                            timings.login_timeout.as_secs(),
                            publisher.status.packet_count
                        ),
                    )
                } else {
                    let diag = format_failure_diagnostics(
                        &packet_diag,
                        scanner.as_ref(),
                        publisher.status.region.as_deref(),
                        &pending,
                        &data,
                        &candidates,
                        capture_diag.as_deref(),
                    );
                    (
                        "UNSUPPORTED_VERSION",
                        format!(
                            "Timed out after {}s without receiving drive disc inventory ({} packets; {diag})",
                            timings.login_timeout.as_secs(),
                            publisher.status.packet_count
                        ),
                    )
                };
                publisher.emit("timed_out", Some(error_code), detail);
                return ExitCode::FAILURE;
            }
        }

        // 4. Periodic progress heartbeat so host UI sees live packet counts both while
        //    waiting for login (e.g. in-town heartbeat traffic) and while capturing.
        if !entered_capturing
            && publisher.status.packet_count > last_emitted_packet_count
            && last_progress_emit.elapsed() >= CAPTURE_PROGRESS_INTERVAL
        {
            last_progress_emit = Instant::now();
            last_emitted_packet_count = publisher.status.packet_count;
            let detail = if in_town_session {
                format!(
                    "Detected existing in-game session ({} packets); waiting for re-login",
                    publisher.status.packet_count
                )
            } else {
                format!(
                    "Listening for login traffic ({} packets)",
                    publisher.status.packet_count
                )
            };
            publisher.emit("waiting_login", None, detail);
        } else if entered_capturing
            && options.mode == BridgeMode::Once
            && last_progress_emit.elapsed() >= CAPTURE_PROGRESS_INTERVAL
        {
            last_progress_emit = Instant::now();
            last_emitted_packet_count = publisher.status.packet_count;
            publisher.emit(
                "capturing",
                None,
                format!(
                    "Capturing ({} packets: {} drive discs, {} w-engines, {} agents)",
                    publisher.status.packet_count,
                    publisher.status.counts.drive_discs,
                    publisher.status.counts.w_engines,
                    publisher.status.counts.agents
                ),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;

    #[test]
    fn classify_kcp_packet_distinguishes_handshake_fresh_and_mid_session() {
        let mut syn = [0u8; 20];
        syn[0..4].copy_from_slice(&0x0000_00ffu32.to_be_bytes());
        assert_eq!(
            classify_kcp_packet(&syn),
            KcpPacketKind::Handshake {
                conv_le: None,
                conv_be: None
            }
        );

        let mut syn_ack = [0u8; 20];
        syn_ack[0..4].copy_from_slice(&0x0000_0145u32.to_be_bytes());
        syn_ack[4..8].copy_from_slice(&0x1122_3344u32.to_le_bytes());
        assert_eq!(
            classify_kcp_packet(&syn_ack),
            KcpPacketKind::Handshake {
                conv_le: Some(0x1122_3344),
                conv_be: Some(0x4433_2211),
            }
        );

        let mut fin = [0u8; 20];
        fin[0..4].copy_from_slice(&0x0000_0194u32.to_be_bytes());
        assert_eq!(classify_kcp_packet(&fin), KcpPacketKind::Disconnect);

        let fresh = SegmentHeader {
            conv: 0x1122_3344,
            token: 1,
            cmd: CMD_PUSH,
            frg: 0,
            wnd: 256,
            ts: 100,
            sn: 0,
            una: 0,
            len: 4,
        };
        let mut fresh_bytes = fresh.encode().to_vec();
        fresh_bytes.extend_from_slice(&[1, 2, 3, 4]);
        assert_eq!(
            classify_kcp_packet(&fresh_bytes),
            KcpPacketKind::FreshSegment { conv: 0x1122_3344 }
        );

        // Server sn=0 response acknowledging client sn=0 carries una=1.
        let mut server_reply = fresh;
        server_reply.una = 1;
        let mut server_reply_bytes = server_reply.encode().to_vec();
        server_reply_bytes.extend_from_slice(&[1, 2, 3, 4]);
        assert_eq!(
            classify_kcp_packet(&server_reply_bytes),
            KcpPacketKind::FreshSegment { conv: 0x1122_3344 }
        );

        let mid = SegmentHeader {
            conv: 0x5566_7788,
            token: 1,
            cmd: CMD_ACK,
            frg: 0,
            wnd: 256,
            ts: 900,
            sn: 420,
            una: 418,
            len: 0,
        };
        assert_eq!(
            classify_kcp_packet(&mid.encode()),
            KcpPacketKind::MidSessionSegment { conv: 0x5566_7788 }
        );

        assert_eq!(classify_kcp_packet(&[1, 2, 3, 4]), KcpPacketKind::Other);
    }

    #[test]
    fn inventory_extract_footprint_ignores_noop_player_syncs() {
        let mut a = zzz_scan::ExtractSummary::default();
        let b = a.clone();
        a.player_syncs += 5;
        a.dismantles += 1;
        assert_eq!(
            inventory_extract_footprint(&a),
            inventory_extract_footprint(&b)
        );
        a.sync_upserts += 1;
        assert_ne!(
            inventory_extract_footprint(&a),
            inventory_extract_footprint(&b)
        );
    }

    #[test]
    fn lease_check_enforces_expiry_missing_and_fat_future_tolerance() {
        let dir =
            std::env::temp_dir().join(format!("zzz-bridge-lease-unit-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let lease = dir.join(LEASE_FILE_NAME);
        let _ = fs::remove_file(&lease);

        let now = SystemTime::now();
        assert_eq!(
            check_lease(&lease, now, Duration::from_secs(15)),
            LeaseState::Missing
        );

        fs::write(&lease, b"ok").unwrap();
        assert_eq!(
            check_lease(&lease, SystemTime::now(), Duration::from_secs(15)),
            LeaseState::Valid
        );

        // mtime 1s ahead (FAT/exFAT 2s rounding) -> valid.
        let file = OpenOptions::new().write(true).open(&lease).unwrap();
        file.set_modified(now + Duration::from_secs(1)).unwrap();
        assert_eq!(
            check_lease(&lease, now, Duration::from_secs(15)),
            LeaseState::Valid
        );

        // mtime 5s ahead (>2s) -> expired.
        file.set_modified(now + Duration::from_secs(5)).unwrap();
        assert_eq!(
            check_lease(&lease, now, Duration::from_secs(15)),
            LeaseState::Expired
        );

        // mtime 20s in the past (>15s) -> expired.
        file.set_modified(now - Duration::from_secs(20)).unwrap();
        assert_eq!(
            check_lease(&lease, now, Duration::from_secs(15)),
            LeaseState::Expired
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn region_resolution_supports_auto_and_tw_alias() {
        let data = GameData::load().unwrap();
        let (all, preset) = resolve_bridge_candidates(&data, "auto").unwrap();
        assert_eq!(all.len(), data.datamine.xor_seeds.len());
        assert_eq!(preset, None);

        let (tw, preset) = resolve_bridge_candidates(&data, "TW").unwrap();
        assert_eq!(tw.len(), 1);
        assert_eq!(tw[0].0, "TW,HK,MO");
        assert_eq!(preset.as_deref(), Some("TW,HK,MO"));

        let (cn, preset) = resolve_bridge_candidates(&data, "cn").unwrap();
        assert_eq!(cn.len(), 1);
        assert_eq!(cn[0].0, "CN");
        assert_eq!(preset.as_deref(), Some("CN"));

        assert!(resolve_bridge_candidates(&data, "Mars").is_err());
    }

    #[test]
    fn resolve_capture_ports_deduplicates_and_falls_back_to_default() {
        assert_eq!(resolve_capture_ports(20501, &[]), vec![20501]);
        assert_eq!(resolve_capture_ports(0, &[]), vec![zzz_capture::GAME_PORT]);
        assert_eq!(
            resolve_capture_ports(20501, &[20501, 20502, 20501, 0]),
            vec![20501, 20502]
        );
        assert_eq!(format_ports_list(&[20501, 20502]), "20501,20502");
    }

    #[test]
    fn evaluate_capture_integrity_flags_timeout_missing_categories_and_missed_packets() {
        let data = GameData::load().unwrap();
        let seed = data.seed_for_region("Europe").unwrap();
        let scanner = Scanner::new(XorPad::for_region(seed), &data.datamine, &data.nap);

        let empty_integrity = evaluate_capture_integrity(&scanner, 0, true);
        assert!(!empty_integrity.complete);
        assert!(!empty_integrity.all_three_loaded);
        assert!(empty_integrity.settled_by_timeout);
        assert_eq!(
            empty_integrity.missing_categories,
            vec!["driveDiscs", "wEngines", "agents"]
        );

        // Replay golden session to verify clean complete capture vs missed packets.
        let dump_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/golden/3.4-session.json");
        let dump = Dump::load(&dump_path).expect("golden 3.4 dump");
        let mut full_scanner = Scanner::new(XorPad::for_region(seed), &data.datamine, &data.nap);
        for pkt in &dump.packets {
            full_scanner.feed(&pkt.data, pkt.direction(), pkt.timestamp);
        }

        let clean = evaluate_capture_integrity(&full_scanner, 0, false);
        assert!(clean.complete);
        assert!(clean.all_three_loaded);
        assert!(!clean.settled_by_timeout);
        assert!(clean.missing_categories.is_empty());

        let with_missed = evaluate_capture_integrity(&full_scanner, 3, false);
        assert!(!with_missed.complete);
        assert_eq!(with_missed.missed_packets, 3);

        let with_timeout = evaluate_capture_integrity(&full_scanner, 0, true);
        assert!(!with_timeout.complete);
        assert!(with_timeout.settled_by_timeout);
    }

    #[test]
    fn retryable_rename_error_detects_permission_and_windows_sharing_violations() {
        assert!(is_retryable_rename_error(&std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "denied"
        )));
        #[cfg(windows)]
        {
            assert!(is_retryable_rename_error(
                &std::io::Error::from_raw_os_error(5)
            ));
            assert!(is_retryable_rename_error(
                &std::io::Error::from_raw_os_error(32)
            ));
            assert!(is_retryable_rename_error(
                &std::io::Error::from_raw_os_error(33)
            ));
            assert!(!is_retryable_rename_error(
                &std::io::Error::from_raw_os_error(2)
            ));
        }
    }
}
