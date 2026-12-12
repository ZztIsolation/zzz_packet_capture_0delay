//! Integration tests for `zzzcli bridge` (Frozen Contract A) and
//! `zzzcli export --format account-snapshot`.

use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

/// Relative to `rust/crates/zzz-cli`.
const GOLDEN_DUMP: &str = "../../testdata/golden/3.4-session.json";
const EMBEDDED_DATAMINE: &str = "../../../assets/datamine.json";

fn repo_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "zzz-bridge-test-{}-{}-{}",
            label,
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).expect("create scratch dir");
        Self(dir)
    }

    fn touch_lease(&self) -> PathBuf {
        let path = self.0.join("lease");
        fs::write(&path, b"lease").expect("write lease");
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    zzz_update::sha256::hex(&zzz_update::sha256::sha256(bytes))
}

fn read_json(path: &Path) -> serde_json::Value {
    let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

fn parse_stdout_lines(stdout: &[u8]) -> Vec<serde_json::Value> {
    let text = String::from_utf8_lossy(stdout);
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("stdout line is not valid JSON ({e}): {line}"))
        })
        .collect()
}

#[test]
fn bridge_once_mode_produces_atomic_snapshot_and_verified_status() {
    let scratch = Scratch::new("once");
    scratch.touch_lease();
    let task_id = "11111111-2222-4333-8444-555555555555";

    let output = Command::new(env!("CARGO_BIN_EXE_zzzcli"))
        .args([
            "bridge",
            "--task-dir",
            scratch.0.to_str().unwrap(),
            "--task-id",
            task_id,
            "--region",
            "auto",
            "--mode",
            "once",
            "--in",
            repo_path(GOLDEN_DUMP).to_str().unwrap(),
        ])
        .output()
        .expect("run zzzcli bridge");

    assert!(
        output.status.success(),
        "bridge once failed: {:?}\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    // Every stdout line is a single JSON status event with strictly monotonic seq >= 1.
    let events = parse_stdout_lines(&output.stdout);
    assert!(
        events.len() >= 3,
        "expected preparing/waiting_login/succeeded events: {events:?}"
    );
    let mut prev_seq = 0u64;
    for event in &events {
        let seq = event["seq"].as_u64().expect("seq u64");
        assert!(seq > prev_seq, "seq must strictly increase: {events:?}");
        prev_seq = seq;
        assert_eq!(event["protocolVersion"], 1);
        assert_eq!(event["taskId"], task_id);
        assert_eq!(event["mode"], "once");
    }
    assert_eq!(events[0]["phase"], "preparing");
    assert_eq!(events[1]["phase"], "waiting_login");

    // status.json matches the final stdout event.
    let status = read_json(&scratch.0.join("status.json"));
    assert_eq!(&status, events.last().unwrap());
    assert_eq!(status["phase"], "succeeded");
    assert_eq!(status["errorCode"], serde_json::Value::Null);
    assert_eq!(status["region"], "Europe");
    assert_eq!(status["immediateTraffic"], false);
    assert_eq!(status["packetCount"], 7);
    assert_eq!(status["snapshotSeq"], 1);
    assert_eq!(status["snapshotFile"], "snapshot.json");
    assert_eq!(status["counts"]["driveDiscs"], 2);
    assert_eq!(status["counts"]["wEngines"], 2);
    assert_eq!(status["counts"]["agents"], 2);
    assert!(status["updatedAt"].as_str().unwrap().ends_with('Z'));

    assert_eq!(status["backend"], zzz_capture::backend_name());
    #[cfg(windows)]
    assert_eq!(status["backend"], "pktmon");

    // Verify snapshot.json exists, matches SHA-256, and leaves no temp files behind.
    let snap_bytes = fs::read(scratch.0.join("snapshot.json")).expect("snapshot.json written");
    let expected_sha = sha256_hex(&snap_bytes);
    assert_eq!(expected_sha.len(), 64);
    assert_eq!(status["snapshotSha256"], expected_sha);
    assert!(!scratch.0.join("snapshot.tmp").exists());
    assert!(!scratch.0.join("status.json.tmp").exists());

    // Validate account-snapshot v1 payload semantics.
    let snapshot: serde_json::Value = serde_json::from_slice(&snap_bytes).expect("snapshot JSON");
    assert_eq!(snapshot["format"], "zzz-calculator-account-snapshot");
    assert_eq!(snapshot["version"], 1);
    assert_eq!(snapshot["source"]["name"], "zzz-capture-engine");
    assert_eq!(snapshot["source"]["kind"], "packet-capture");
    assert_eq!(snapshot["skillLevelMode"], "base");
    assert_eq!(snapshot["driveDiscs"].as_array().unwrap().len(), 2);
    assert_eq!(snapshot["wEngines"].as_array().unwrap().len(), 2);
    assert_eq!(snapshot["agents"].as_array().unwrap().len(), 2);

    // Disc 2373: S-rank slot 4, lv15, HP flat 550 * (1 + 15*0.2) = 2200.
    let disc2373 = snapshot["driveDiscs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == "disc_2373")
        .expect("disc_2373 present");
    assert_eq!(disc2373["equipmentId"], 31244);
    assert_eq!(disc2373["mainStat"]["propertyId"], 11103);
    assert_eq!(disc2373["mainStat"]["value"], 2200);
    assert_eq!(disc2373["locked"], true);

    // W-Engine 15032 had raw phase 0 -> clamped to 1.
    let we15032 = snapshot["wEngines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["id"] == "we_15032")
        .expect("we_15032 present");
    assert_eq!(we15032["phase"], 1);
    assert_eq!(we15032["level"], 10);

    // Agent 1011 (Anby): promotion 6 -> 5, core 6 -> 5, equipped disc_2373 & we_15031.
    let agent1011 = snapshot["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["agentId"] == 1011)
        .expect("agent 1011 present");
    assert_eq!(agent1011["promotion"], 5);
    assert_eq!(agent1011["coreSkill"], 5);
    assert_eq!(agent1011["equipped"]["wEngineRef"], "we_15031");
    assert_eq!(agent1011["equipped"]["driveDiscRefs"]["4"], "disc_2373");
}

#[test]
fn bridge_live_mode_updates_snapshots_and_stops_cleanly_on_cancel() {
    let scratch = Scratch::new("live-cancel");
    scratch.touch_lease();
    let task_id = "22222222-3333-4444-8555-666666666666";

    let child = Command::new(env!("CARGO_BIN_EXE_zzzcli"))
        .args([
            "bridge",
            "--task-dir",
            scratch.0.to_str().unwrap(),
            "--task-id",
            task_id,
            "--region",
            "Europe",
            "--mode",
            "live",
            "--in",
            repo_path(GOLDEN_DUMP).to_str().unwrap(),
        ])
        .env("ZZZ_BRIDGE_REPLAY_PACKET_DELAY_MS", "25")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bridge live");

    let status_path = scratch.0.join("status.json");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut observed_live = None;
    while Instant::now() < deadline {
        if status_path.exists() {
            if let Ok(text) = fs::read_to_string(&status_path) {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                    if val["phase"] == "live" && val["packetCount"].as_u64().unwrap_or(0) >= 7 {
                        observed_live = Some(val);
                        break;
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(30));
    }

    let live_status = observed_live.expect("bridge live reached steady live phase");
    assert!(
        live_status["snapshotSeq"].as_u64().unwrap() >= 2,
        "live mode must increment snapshotSeq across multiple syncs: {live_status}"
    );
    let snap_bytes = fs::read(scratch.0.join("snapshot.json")).expect("snapshot exists");
    assert_eq!(live_status["snapshotSha256"], sha256_hex(&snap_bytes));

    // Request graceful cancellation.
    fs::write(scratch.0.join("cancel"), b"stop").expect("write cancel file");

    let output = child.wait_with_output().expect("wait for bridge live");
    assert!(
        output.status.success(),
        "cancel must exit 0, got {:?}",
        output.status
    );

    let final_status = read_json(&status_path);
    assert_eq!(final_status["phase"], "cancelled");
    assert_eq!(final_status["errorCode"], "CANCELLED");
    assert!(
        final_status["seq"].as_u64().unwrap() > live_status["seq"].as_u64().unwrap(),
        "seq must advance on cancel"
    );
}

#[test]
fn bridge_stops_with_lease_expired_when_lease_is_stale_or_missing() {
    // 1. Stale lease before start (20s old > 15s default).
    let scratch = Scratch::new("lease-stale");
    let lease_path = scratch.touch_lease();
    let file = OpenOptions::new().write(true).open(&lease_path).unwrap();
    file.set_modified(SystemTime::now() - Duration::from_secs(20))
        .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_zzzcli"))
        .args([
            "bridge",
            "--task-dir",
            scratch.0.to_str().unwrap(),
            "--task-id",
            "33333333-4444-4555-8666-777777777777",
            "--mode",
            "once",
            "--in",
            repo_path(GOLDEN_DUMP).to_str().unwrap(),
        ])
        .output()
        .expect("run bridge with stale lease");

    assert!(!output.status.success());
    let status = read_json(&scratch.0.join("status.json"));
    assert_eq!(status["phase"], "failed");
    assert_eq!(status["errorCode"], "LEASE_EXPIRED");

    // 2. Lease expires mid-run in live mode.
    let scratch_live = Scratch::new("lease-midrun");
    let live_lease = scratch_live.touch_lease();
    let child = Command::new(env!("CARGO_BIN_EXE_zzzcli"))
        .args([
            "bridge",
            "--task-dir",
            scratch_live.0.to_str().unwrap(),
            "--task-id",
            "44444444-5555-4666-8777-888888888888",
            "--mode",
            "live",
            "--in",
            repo_path(GOLDEN_DUMP).to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bridge live");

    let status_path = scratch_live.0.join("status.json");
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(text) = fs::read_to_string(&status_path) {
            if text.contains("\"phase\":\"live\"") {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(30));
    }

    // Expire lease by setting mtime to 20 seconds ago (uses real 15s default threshold).
    let file = OpenOptions::new().write(true).open(&live_lease).unwrap();
    file.set_modified(SystemTime::now() - Duration::from_secs(20))
        .unwrap();

    let output = child
        .wait_with_output()
        .expect("wait for lease expiry exit");
    assert!(!output.status.success());
    let final_status = read_json(&status_path);
    assert_eq!(final_status["phase"], "failed");
    assert_eq!(final_status["errorCode"], "LEASE_EXPIRED");
}

fn build_kcp_segment_bytes(conv: u32, cmd: u8, sn: u32, una: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(28 + payload.len());
    out.extend_from_slice(&conv.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.push(cmd);
    out.push(0);
    out.extend_from_slice(&256u16.to_le_bytes());
    out.extend_from_slice(&1000u32.to_le_bytes());
    out.extend_from_slice(&sn.to_le_bytes());
    out.extend_from_slice(&una.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

#[test]
fn bridge_detects_in_town_session_and_recovers_when_fresh_login_arrives() {
    let scratch = Scratch::new("in-town-recover");
    scratch.touch_lease();

    let golden: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(repo_path(GOLDEN_DUMP)).unwrap()).unwrap();
    let mut packets = Vec::new();
    // 5 mid-session in-town heartbeat packets from an old conv (sn=420..424, una=418).
    for offset in 0..5u32 {
        let bytes = build_kcp_segment_bytes(0xDEAD_BEEF, 81, 420 + offset, 418, &[0xAA; 16]);
        packets.push(serde_json::json!({
            "direction": 0,
            "timestamp": 1760000000,
            "data": bytes,
        }));
    }
    // Followed by a fresh login session (golden dump starts at sn=0, una=0, conv=0x0142c90b).
    for packet in golden["packets"].as_array().unwrap() {
        packets.push(packet.clone());
    }

    let combined_dump = scratch.0.join("in-town-then-login.json");
    fs::write(
        &combined_dump,
        serde_json::to_string(&serde_json::json!({ "packets": packets })).unwrap(),
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_zzzcli"))
        .args([
            "bridge",
            "--task-dir",
            scratch.0.to_str().unwrap(),
            "--task-id",
            "55555555-6666-4777-8888-999999999999",
            "--mode",
            "once",
            "--in",
            combined_dump.to_str().unwrap(),
        ])
        .output()
        .expect("run in-town then login bridge");

    assert!(
        output.status.success(),
        "expected recovery after re-login: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let events = parse_stdout_lines(&output.stdout);
    assert!(
        events
            .iter()
            .any(|e| e["phase"] == "waiting_login" && e["immediateTraffic"] == true),
        "must emit immediateTraffic=true immediately when mid-session packets arrive: {events:?}"
    );
    assert!(
        events.iter().any(|e| e["phase"] == "waiting_login"
            && e["immediateTraffic"] == false
            && e["packetCount"].as_u64().unwrap_or(0) >= 6),
        "must reset immediateTraffic=false once fresh login session starts: {events:?}"
    );

    let status = read_json(&scratch.0.join("status.json"));
    assert_eq!(status["phase"], "succeeded");
    assert_eq!(status["immediateTraffic"], false);
    assert_eq!(status["counts"]["driveDiscs"], 2);
}

#[test]
fn bridge_once_mode_attributes_timeout_by_traffic_kind() {
    // 1. Zero traffic -> CAPTURE_TIMEOUT (never opened / entered game).
    let scratch_empty = Scratch::new("timeout-empty");
    scratch_empty.touch_lease();
    let empty_dump = scratch_empty.0.join("empty.json");
    fs::write(&empty_dump, r#"{"packets":[]}"#).unwrap();

    let empty_output = Command::new(env!("CARGO_BIN_EXE_zzzcli"))
        .args([
            "bridge",
            "--task-dir",
            scratch_empty.0.to_str().unwrap(),
            "--task-id",
            "66666666-7777-4888-8999-aaaaaaaaaaaa",
            "--mode",
            "once",
            "--in",
            empty_dump.to_str().unwrap(),
        ])
        .env("ZZZ_BRIDGE_LOGIN_TIMEOUT_MS", "200")
        .output()
        .expect("run empty timeout");

    assert!(!empty_output.status.success());
    let empty_status = read_json(&scratch_empty.0.join("status.json"));
    assert_eq!(empty_status["phase"], "timed_out");
    assert_eq!(empty_status["errorCode"], "CAPTURE_TIMEOUT");

    // 2. Only mid-session in-town packets -> IN_TOWN_TIMEOUT.
    let scratch_town = Scratch::new("timeout-intown");
    scratch_town.touch_lease();
    let town_dump = scratch_town.0.join("town.json");
    let town_pkt = build_kcp_segment_bytes(0xCAFE_BABE, 81, 300, 295, &[0x55; 20]);
    fs::write(
        &town_dump,
        serde_json::to_string(&serde_json::json!({
            "packets": [{ "direction": 0, "timestamp": 1760000000, "data": town_pkt }]
        }))
        .unwrap(),
    )
    .unwrap();

    let town_output = Command::new(env!("CARGO_BIN_EXE_zzzcli"))
        .args([
            "bridge",
            "--task-dir",
            scratch_town.0.to_str().unwrap(),
            "--task-id",
            "66666666-7777-4888-8999-bbbbbbbbbbbb",
            "--mode",
            "once",
            "--in",
            town_dump.to_str().unwrap(),
        ])
        .env("ZZZ_BRIDGE_LOGIN_TIMEOUT_MS", "200")
        .output()
        .expect("run in-town timeout");

    assert!(!town_output.status.success());
    let town_status = read_json(&scratch_town.0.join("status.json"));
    assert_eq!(town_status["phase"], "timed_out");
    assert_eq!(town_status["errorCode"], "IN_TOWN_TIMEOUT");
    assert_eq!(town_status["immediateTraffic"], true);
    let town_detail = town_status["detail"].as_str().unwrap_or("");
    assert!(
        town_detail.contains("in=1 out=0") && town_detail.contains("mid=1"),
        "expected packet breakdown in IN_TOWN_TIMEOUT detail, got: {town_detail}"
    );

    // 3. Fresh login session (sn=0) that never decoded discs -> UNSUPPORTED_VERSION.
    let scratch_fresh = Scratch::new("timeout-unsupported");
    scratch_fresh.touch_lease();
    let fresh_dump = scratch_fresh.0.join("fresh-unknown.json");
    let fresh_pkt = build_kcp_segment_bytes(0x1234_5678, 81, 0, 0, &[0x99; 48]);
    fs::write(
        &fresh_dump,
        serde_json::to_string(&serde_json::json!({
            "packets": [
                { "direction": 0, "timestamp": 1760000000, "data": fresh_pkt },
                { "direction": 0, "timestamp": 1760000001, "data": fresh_pkt }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let fresh_output = Command::new(env!("CARGO_BIN_EXE_zzzcli"))
        .args([
            "bridge",
            "--task-dir",
            scratch_fresh.0.to_str().unwrap(),
            "--task-id",
            "66666666-7777-4888-8999-cccccccccccc",
            "--region",
            "Europe",
            "--mode",
            "once",
            "--in",
            fresh_dump.to_str().unwrap(),
        ])
        .env("ZZZ_BRIDGE_LOGIN_TIMEOUT_MS", "200")
        .output()
        .expect("run unsupported timeout");

    assert!(!fresh_output.status.success());
    let fresh_status = read_json(&scratch_fresh.0.join("status.json"));
    assert_eq!(fresh_status["phase"], "timed_out");
    assert_eq!(fresh_status["errorCode"], "UNSUPPORTED_VERSION");
    let fresh_detail = fresh_status["detail"].as_str().unwrap_or("");
    assert!(
        fresh_detail.contains("in=2 out=0")
            && fresh_detail.contains("fresh=2")
            && fresh_detail.contains("region=Europe")
            && fresh_detail.contains("srvKey=0 sesKey=0"),
        "expected decoder diagnostics in UNSUPPORTED_VERSION detail, got: {fresh_detail}"
    );

    // 4. Fresh login session in `auto` mode that never matched a seed before timeout
    //    -> UNSUPPORTED_VERSION with pending probe summary.
    let scratch_auto = Scratch::new("timeout-unsupported-auto");
    scratch_auto.touch_lease();
    let auto_output = Command::new(env!("CARGO_BIN_EXE_zzzcli"))
        .args([
            "bridge",
            "--task-dir",
            scratch_auto.0.to_str().unwrap(),
            "--task-id",
            "66666666-7777-4888-8999-dddddddddddd",
            "--region",
            "auto",
            "--mode",
            "once",
            "--in",
            fresh_dump.to_str().unwrap(),
        ])
        .env("ZZZ_BRIDGE_LOGIN_TIMEOUT_MS", "200")
        .env("ZZZ_BRIDGE_REPLAY_PACKET_DELAY_MS", "150")
        .output()
        .expect("run auto unsupported timeout");

    assert!(!auto_output.status.success());
    let auto_status = read_json(&scratch_auto.0.join("status.json"));
    assert_eq!(auto_status["phase"], "timed_out");
    assert_eq!(auto_status["errorCode"], "UNSUPPORTED_VERSION");
    let auto_detail = auto_status["detail"].as_str().unwrap_or("");
    assert!(
        auto_detail.contains("region=none pending=1")
            && auto_detail.contains("probe=")
            && auto_detail.contains("srvKey=0 sesKey=0"),
        "expected auto probe diagnostics in UNSUPPORTED_VERSION detail, got: {auto_detail}"
    );
}

#[test]
fn bridge_reports_seed_not_found_for_undecodable_dump() {
    let scratch = Scratch::new("seed-not-found");
    scratch.touch_lease();
    let noise_dump = scratch.0.join("noise.json");
    fs::write(
        &noise_dump,
        r#"{"packets":[{"direction":0,"timestamp":1760000000,"data":[1,2,3,4,5,6,7,8]}]}"#,
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_zzzcli"))
        .args([
            "bridge",
            "--task-dir",
            scratch.0.to_str().unwrap(),
            "--task-id",
            "77777777-8888-4999-8aaa-bbbbbbbbbbbb",
            "--mode",
            "once",
            "--in",
            noise_dump.to_str().unwrap(),
        ])
        .output()
        .expect("run bridge seed failure");

    assert!(!output.status.success());
    let status = read_json(&scratch.0.join("status.json"));
    assert_eq!(status["phase"], "failed");
    assert_eq!(status["errorCode"], "SEED_NOT_FOUND");
}

#[test]
fn datamine_override_and_export_formats_work_end_to_end() {
    let scratch = Scratch::new("datamine-export");
    scratch.touch_lease();

    // Valid external datamine copy.
    let valid_dm = scratch.0.join("datamine.json");
    fs::copy(repo_path(EMBEDDED_DATAMINE), &valid_dm).unwrap();

    // `export --format account-snapshot --datamine <PATH>`
    let snap_out = scratch.0.join("exported.snapshot.json");
    let out = Command::new(env!("CARGO_BIN_EXE_zzzcli"))
        .args([
            "export",
            "--in",
            repo_path(GOLDEN_DUMP).to_str().unwrap(),
            "--format",
            "account-snapshot",
            "--datamine",
            valid_dm.to_str().unwrap(),
            "--out",
            snap_out.to_str().unwrap(),
        ])
        .output()
        .expect("run export account-snapshot");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let snap = read_json(&snap_out);
    assert_eq!(snap["format"], "zzz-calculator-account-snapshot");
    assert_eq!(snap["version"], 1);
    assert_eq!(snap["driveDiscs"].as_array().unwrap().len(), 2);

    // Default `export` remains ZOD v1.
    let zod_out = scratch.0.join("exported.zod.json");
    let out = Command::new(env!("CARGO_BIN_EXE_zzzcli"))
        .args([
            "export",
            "--in",
            repo_path(GOLDEN_DUMP).to_str().unwrap(),
            "--out",
            zod_out.to_str().unwrap(),
        ])
        .output()
        .expect("run default export zod");
    assert!(out.status.success());
    let zod = read_json(&zod_out);
    assert_eq!(zod["format"], "ZOD");
    assert_eq!(zod["version"], 1);

    // Invalid datamine file fails clearly in both `export` and `bridge`.
    let bad_dm = scratch.0.join("bad-datamine.json");
    fs::write(&bad_dm, r#"{"xorSeeds":{}}"#).unwrap();

    let bad_export = Command::new(env!("CARGO_BIN_EXE_zzzcli"))
        .args([
            "export",
            "--in",
            repo_path(GOLDEN_DUMP).to_str().unwrap(),
            "--format",
            "account-snapshot",
            "--datamine",
            bad_dm.to_str().unwrap(),
            "--out",
            "-",
        ])
        .output()
        .expect("run export with invalid datamine");
    assert!(!bad_export.status.success());

    let bad_bridge = Command::new(env!("CARGO_BIN_EXE_zzzcli"))
        .args([
            "bridge",
            "--task-dir",
            scratch.0.to_str().unwrap(),
            "--task-id",
            "88888888-9999-4aaa-8bbb-cccccccccccc",
            "--datamine",
            bad_dm.to_str().unwrap(),
            "--in",
            repo_path(GOLDEN_DUMP).to_str().unwrap(),
        ])
        .output()
        .expect("run bridge with invalid datamine");
    assert!(!bad_bridge.status.success());
    let status = read_json(&scratch.0.join("status.json"));
    assert_eq!(status["phase"], "failed");
    assert_eq!(status["errorCode"], "INTERNAL_ERROR");
}

#[test]
fn bridge_supports_external_nap_override_and_emits_integrity_and_server() {
    let scratch = Scratch::new("nap-and-integrity");
    scratch.touch_lease();
    let task_id = "99999999-aaaa-4bbb-8ccc-dddddddddddd";
    let embedded_nap = repo_path("../../../assets/nap.json");

    let output = Command::new(env!("CARGO_BIN_EXE_zzzcli"))
        .args([
            "bridge",
            "--task-dir",
            scratch.0.to_str().unwrap(),
            "--task-id",
            task_id,
            "--region",
            "auto",
            "--mode",
            "once",
            "--datamine",
            repo_path(EMBEDDED_DATAMINE).to_str().unwrap(),
            "--nap",
            embedded_nap.to_str().unwrap(),
            "--ports",
            "20501,20502",
            "--in",
            repo_path(GOLDEN_DUMP).to_str().unwrap(),
        ])
        .output()
        .expect("run bridge with --nap and --ports");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let status = read_json(&scratch.0.join("status.json"));
    assert_eq!(status["phase"], "succeeded");
    assert_eq!(status["integrity"]["complete"], true);
    assert_eq!(status["integrity"]["allThreeLoaded"], true);
    assert_eq!(status["integrity"]["settledByTimeout"], false);
    assert_eq!(status["integrity"]["missedPackets"], 0);
    assert_eq!(status["integrity"]["kcpGapsSkipped"], 0);
    assert_eq!(
        status["integrity"]["missingCategories"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    let snapshot = read_json(&scratch.0.join("snapshot.json"));
    assert_eq!(snapshot["account"]["server"], "Europe");

    // Empty nap override fails clearly with INTERNAL_ERROR.
    let bad_nap = scratch.0.join("bad-nap.json");
    fs::write(&bad_nap, "[]").unwrap();
    let bad_out = Command::new(env!("CARGO_BIN_EXE_zzzcli"))
        .args([
            "bridge",
            "--task-dir",
            scratch.0.to_str().unwrap(),
            "--task-id",
            "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            "--nap",
            bad_nap.to_str().unwrap(),
            "--in",
            repo_path(GOLDEN_DUMP).to_str().unwrap(),
        ])
        .output()
        .expect("run bridge with bad nap");
    assert!(!bad_out.status.success());
    let bad_status = read_json(&scratch.0.join("status.json"));
    assert_eq!(bad_status["phase"], "failed");
    assert_eq!(bad_status["errorCode"], "INTERNAL_ERROR");
}
