//! `zzz-calculator-account-snapshot` v1 exporter.
//!
//! Converts a captured [`zzz_scan::Inventory`] directly into the open numeric
//! game-ID JSON format accepted by `zzz_calculator` (`core/account-import/schema.js`)
//! without needing external name tables.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Serialize, Serializer};
use zzz_scan::{AgentInfo, DiscInfo, DiscStat, Inventory, WeaponInfo};

/// Fixed format identifier required by `zzz_calculator`.
pub const ACCOUNT_SNAPSHOT_FORMAT: &str = "zzz-calculator-account-snapshot";
/// Fixed schema version required by `zzz_calculator`.
pub const ACCOUNT_SNAPSHOT_VERSION: u8 = 1;
/// Engine identifier recorded in `source.name`.
pub const ACCOUNT_SNAPSHOT_SOURCE_NAME: &str = "zzz-capture-engine";
/// Capture source kind recorded in `source.kind`.
pub const ACCOUNT_SNAPSHOT_SOURCE_KIND: &str = "packet-capture";
/// Game packets carry raw base skill levels without Mindscape 3/5 bonuses.
pub const ACCOUNT_SNAPSHOT_SKILL_LEVEL_MODE: &str = "base";

const MAX_SUBSTATS: usize = 4;

/// Top-level `zzz-calculator-account-snapshot` v1 payload.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountSnapshot {
    pub format: &'static str,
    pub version: u8,
    pub exported_at: String,
    pub source: SnapshotSource,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<SnapshotAccount>,
    pub skill_level_mode: &'static str,
    pub drive_discs: Vec<SnapshotDriveDisc>,
    pub w_engines: Vec<SnapshotWEngine>,
    pub agents: Vec<SnapshotAgent>,
}

/// Optional account identity metadata (`docs/import-format.md` `account`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotAccount {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
}

impl SnapshotAccount {
    pub fn is_empty(&self) -> bool {
        self.uid.as_deref().map_or(true, |s| s.trim().is_empty())
            && self
                .server
                .as_deref()
                .map_or(true, |s| s.trim().is_empty())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotSource {
    pub name: &'static str,
    pub version: &'static str,
    pub kind: &'static str,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotDriveDisc {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
    pub equipment_id: u32,
    pub level: u32,
    pub locked: bool,
    pub trash: bool,
    pub main_stat: SnapshotStat,
    pub sub_stats: Vec<SnapshotStat>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotStat {
    pub property_id: u32,
    #[serde(serialize_with = "serialize_clean_number")]
    pub value: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rolls: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotWEngine {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
    pub w_engine_id: u32,
    pub level: u32,
    pub modification: u32,
    pub phase: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotAgent {
    pub agent_id: u32,
    pub level: u32,
    pub promotion: u32,
    pub mindscape: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub core_skill: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skills: Option<SnapshotSkills>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub equipped: Option<SnapshotEquipped>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotSkills {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub basic: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dodge: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assist: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub special: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain: Option<u32>,
}

impl SnapshotSkills {
    fn is_empty(&self) -> bool {
        self.basic.is_none()
            && self.dodge.is_none()
            && self.assist.is_none()
            && self.special.is_none()
            && self.chain.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotEquipped {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub w_engine_ref: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub drive_disc_refs: BTreeMap<String, String>,
}

impl SnapshotEquipped {
    fn is_empty(&self) -> bool {
        self.w_engine_ref.is_none() && self.drive_disc_refs.is_empty()
    }
}

impl AccountSnapshot {
    /// Builds a snapshot stamped with the current UTC time.
    pub fn from_inventory(inventory: &Inventory) -> Self {
        Self::from_inventory_at_with_account(inventory, utc_now_iso8601(), None)
    }

    /// Builds a snapshot stamped with the current UTC time and optional account metadata.
    pub fn from_inventory_with_account(
        inventory: &Inventory,
        account: Option<SnapshotAccount>,
    ) -> Self {
        Self::from_inventory_at_with_account(inventory, utc_now_iso8601(), account)
    }

    /// Builds a snapshot with an explicit RFC3339 / ISO-8601 UTC timestamp.
    pub fn from_inventory_at(inventory: &Inventory, exported_at: impl Into<String>) -> Self {
        Self::from_inventory_at_with_account(inventory, exported_at, None)
    }

    /// Builds a snapshot with an explicit RFC3339 / ISO-8601 UTC timestamp and optional account metadata.
    pub fn from_inventory_at_with_account(
        inventory: &Inventory,
        exported_at: impl Into<String>,
        account: Option<SnapshotAccount>,
    ) -> Self {
        let mut drive_discs = Vec::with_capacity(inventory.discs.len());
        let mut disc_by_uid: HashMap<u32, (String, u32)> = HashMap::new();
        let mut seen_disc_ids: HashSet<String> = HashSet::new();
        let mut seen_disc_uids: HashSet<u32> = HashSet::new();

        for (index, disc) in inventory.discs.iter().enumerate() {
            let Some((slot, max_level, level_scale)) = parse_equipment_id(disc.id) else {
                continue;
            };
            if disc.main_stat.key == 0 {
                continue;
            }
            if disc.uid > 0 && !seen_disc_uids.insert(disc.uid) {
                continue;
            }
            let id = make_unique_id("disc", disc.uid, index, &mut seen_disc_ids);
            let uid = (disc.uid > 0).then(|| disc.uid.to_string());
            if disc.uid > 0 {
                disc_by_uid.insert(disc.uid, (id.clone(), slot));
            }
            drive_discs.push(convert_disc(disc, id, uid, max_level, level_scale));
        }

        let mut w_engines = Vec::with_capacity(inventory.engines.len());
        let mut engine_by_uid: HashMap<u32, String> = HashMap::new();
        let mut seen_engine_ids: HashSet<String> = HashSet::new();
        let mut seen_engine_uids: HashSet<u32> = HashSet::new();

        for (index, engine) in inventory.engines.iter().enumerate() {
            if engine.id == 0 {
                continue;
            }
            if engine.uid > 0 && !seen_engine_uids.insert(engine.uid) {
                continue;
            }
            let id = make_unique_id("we", engine.uid, index, &mut seen_engine_ids);
            let uid = (engine.uid > 0).then(|| engine.uid.to_string());
            if engine.uid > 0 {
                engine_by_uid.insert(engine.uid, id.clone());
            }
            w_engines.push(convert_w_engine(engine, id, uid));
        }

        let mut agents = Vec::with_capacity(inventory.agents.len());
        let mut seen_agent_ids: HashSet<u32> = HashSet::new();
        let mut claimed_disc_ids: HashSet<String> = HashSet::new();

        for agent in &inventory.agents {
            if agent.id == 0 || !seen_agent_ids.insert(agent.id) {
                continue;
            }
            agents.push(convert_agent(
                agent,
                &engine_by_uid,
                &disc_by_uid,
                &mut claimed_disc_ids,
            ));
        }

        let account = account.and_then(|raw| {
            let uid = raw
                .uid
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty());
            let server = raw
                .server
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty());
            let cleaned = SnapshotAccount { uid, server };
            (!cleaned.is_empty()).then_some(cleaned)
        });

        Self {
            format: ACCOUNT_SNAPSHOT_FORMAT,
            version: ACCOUNT_SNAPSHOT_VERSION,
            exported_at: exported_at.into(),
            source: SnapshotSource {
                name: ACCOUNT_SNAPSHOT_SOURCE_NAME,
                version: env!("CARGO_PKG_VERSION"),
                kind: ACCOUNT_SNAPSHOT_SOURCE_KIND,
            },
            account,
            skill_level_mode: ACCOUNT_SNAPSHOT_SKILL_LEVEL_MODE,
            drive_discs,
            w_engines,
            agents,
        }
    }

    /// Returns true if the exported inventory payload matches `other` ignoring `exported_at`.
    pub fn data_eq(&self, other: &Self) -> bool {
        self.drive_discs == other.drive_discs
            && self.w_engines == other.w_engines
            && self.agents == other.agents
    }

    /// Serializes to compact UTF-8 JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Serializes to pretty-printed UTF-8 JSON.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

/// Validates a 5-digit official drive disc `equipmentId` and returns `(slot, max_level, level_scale)`.
///
/// Mirrors `parseDriveDiscEquipmentId` in `zzz_calculator/core/game-id-mapping.js`:
/// - `slot = equipmentId % 10` (`1..=6`)
/// - `rarityDigit = (equipmentId / 10) % 10`: `4 => S (max 15, scale 0.2)`,
///   `3 => A (max 12, scale 0.25)`, `2 => B (max 9, scale 0.3)`
fn parse_equipment_id(equipment_id: u32) -> Option<(u32, u32, f64)> {
    if equipment_id < 10_000 {
        return None;
    }
    let slot = equipment_id % 10;
    if !(1..=6).contains(&slot) {
        return None;
    }
    let rarity_digit = (equipment_id / 10) % 10;
    let (max_level, level_scale) = match rarity_digit {
        4 => (15, 0.2),
        3 => (12, 0.25),
        2 => (9, 0.3),
        _ => return None,
    };
    Some((slot, max_level, level_scale))
}

fn make_unique_id(prefix: &str, uid: u32, index: usize, seen: &mut HashSet<String>) -> String {
    let candidate = if uid > 0 {
        format!("{prefix}_{uid}")
    } else {
        format!("{prefix}_idx_{index}")
    };
    if seen.insert(candidate.clone()) {
        return candidate;
    }
    let mut suffix = 1usize;
    loop {
        let fallback = format!("{candidate}_{suffix}");
        if seen.insert(fallback.clone()) {
            return fallback;
        }
        suffix += 1;
    }
}

fn round5(value: f64) -> f64 {
    let rounded = (value * 100_000.0).round() / 100_000.0;
    if rounded == 0.0 {
        0.0
    } else {
        rounded
    }
}

fn stat_unit_value(stat: &DiscStat) -> f64 {
    if stat.is_percentage() {
        f64::from(stat.base_value) / 100.0
    } else {
        f64::from(stat.base_value)
    }
}

fn convert_disc(
    disc: &DiscInfo,
    id: String,
    uid: Option<String>,
    max_level: u32,
    level_scale: f64,
) -> SnapshotDriveDisc {
    let level = disc.level.min(max_level);
    let main_multiplier = 1.0 + f64::from(level) * level_scale;
    let main_value = round5(stat_unit_value(&disc.main_stat) * main_multiplier);

    let sub_stats = disc
        .sub_stats
        .iter()
        .filter(|stat| stat.key != 0)
        .take(MAX_SUBSTATS)
        .map(|stat| {
            // In real ZZZ protocol packets, `add_value` is 1-based total rolls
            // (initial roll + upgrades, 1..=6). Clamp 0 -> 1 so synthetic fixtures
            // or proto3-omitted zero values remain valid.
            let rolls_count = stat.add_value.max(1);
            let value = round5(stat_unit_value(stat) * f64::from(rolls_count));
            let rolls = (1..=6).contains(&rolls_count).then_some(rolls_count);
            SnapshotStat {
                property_id: stat.key,
                value,
                rolls,
            }
        })
        .collect();

    SnapshotDriveDisc {
        id,
        uid,
        equipment_id: disc.id,
        level,
        locked: disc.lock,
        trash: disc.trash,
        main_stat: SnapshotStat {
            property_id: disc.main_stat.key,
            value: main_value,
            rolls: None,
        },
        sub_stats,
    }
}

fn convert_w_engine(engine: &WeaponInfo, id: String, uid: Option<String>) -> SnapshotWEngine {
    SnapshotWEngine {
        id,
        uid,
        w_engine_id: engine.id,
        // Unlevelled Lv.1 W-Engines arrive as 0 in the wire protocol.
        level: engine.level.clamp(1, 60),
        modification: engine.modification.min(5),
        phase: engine.phase.clamp(1, 5),
    }
}

fn convert_agent(
    agent: &AgentInfo,
    engine_by_uid: &HashMap<u32, String>,
    disc_by_uid: &HashMap<u32, (String, u32)>,
    claimed_disc_ids: &mut HashSet<String>,
) -> SnapshotAgent {
    let skill_level = |pos: usize| -> Option<u32> {
        agent
            .skill_level(pos)
            .filter(|&level| level > 0)
            .map(|level| level.clamp(1, 12))
    };

    // Matches `zod.rs::SKILL_POSITIONS`:
    // 0 basic, 1 special, 2 dodge, 3 chain, 4 core, 5 assist.
    let skills = SnapshotSkills {
        basic: skill_level(0),
        dodge: skill_level(2),
        assist: skill_level(5),
        special: skill_level(1),
        chain: skill_level(3),
    };

    let core_skill = agent.skill_level(4).map(|raw| raw.saturating_sub(1).min(6));

    let w_engine_ref = (agent.weapon_uid > 0)
        .then(|| engine_by_uid.get(&agent.weapon_uid).cloned())
        .flatten();

    let mut drive_disc_refs = BTreeMap::new();
    for equip in &agent.dressed_equips {
        if equip.uid == 0 {
            continue;
        }
        let Some((disc_id, actual_slot)) = disc_by_uid.get(&equip.uid) else {
            continue;
        };
        let slot = if equip.slot == 0 {
            *actual_slot
        } else {
            equip.slot
        };
        if !(1..=6).contains(&slot) || slot != *actual_slot {
            continue;
        }
        let slot_key = slot.to_string();
        if drive_disc_refs.contains_key(&slot_key) {
            continue;
        }
        if !claimed_disc_ids.insert(disc_id.clone()) {
            continue;
        }
        drive_disc_refs.insert(slot_key, disc_id.clone());
    }

    let equipped = SnapshotEquipped {
        w_engine_ref,
        drive_disc_refs,
    };

    SnapshotAgent {
        agent_id: agent.id,
        level: agent.level.clamp(1, 60),
        promotion: agent.promotion.saturating_sub(1).min(5),
        mindscape: agent.mindscape.min(6),
        core_skill,
        skills: (!skills.is_empty()).then_some(skills),
        equipped: (!equipped.is_empty()).then_some(equipped),
    }
}

/// Serializes whole numbers without a trailing `.0` (`2200` instead of `2200.0`)
/// while preserving fractional values (`4.8`, `14.4`).
fn serialize_clean_number<S: Serializer>(value: &f64, serializer: S) -> Result<S::Ok, S::Error> {
    let rounded = round5(*value);
    if rounded.is_finite() && rounded.fract() == 0.0 && rounded >= 0.0 && rounded <= u64::MAX as f64
    {
        serializer.serialize_u64(rounded as u64)
    } else {
        serializer.serialize_f64(rounded)
    }
}

/// Formats the current system clock as an RFC3339 / ISO-8601 UTC timestamp
/// with millisecond precision (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
pub fn utc_now_iso8601() -> String {
    format_unix_millis_iso8601(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0),
    )
}

/// Formats milliseconds since Unix epoch as `YYYY-MM-DDTHH:MM:SS.mmmZ`.
pub fn format_unix_millis_iso8601(millis: u64) -> String {
    let total_secs = millis / 1_000;
    let ms = millis % 1_000;
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil-from-days algorithm (Gregorian proleptic calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let day = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{ms:03}Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use zzz_scan::{AvatarSkillLevel, DressedEquip};

    #[test]
    fn formats_iso8601_utc_timestamps_accurately() {
        assert_eq!(format_unix_millis_iso8601(0), "1970-01-01T00:00:00.000Z");
        // 2024-02-29T23:59:59.123Z (leap day)
        assert_eq!(
            format_unix_millis_iso8601(1_709_251_199_123),
            "2024-02-29T23:59:59.123Z"
        );
        // 2026-12-06T12:00:00.000Z
        assert_eq!(
            format_unix_millis_iso8601(1_796_558_400_000),
            "2026-12-06T12:00:00.000Z"
        );
    }

    #[test]
    fn converts_main_stats_substats_wengines_and_agents() {
        let inventory = Inventory {
            discs: vec![
                DiscInfo {
                    uid: 1001,
                    id: 34241, // S-rank slot 1
                    level: 15,
                    main_stat: DiscStat {
                        key: 11103, // HP flat: 550 * (1 + 15*0.2) = 2200
                        base_value: 550,
                        add_value: 1,
                    },
                    sub_stats: vec![
                        DiscStat {
                            key: 20103, // critRate: 2.4 * 2 = 4.8
                            base_value: 240,
                            add_value: 2,
                        },
                        DiscStat {
                            key: 21103, // critDmg: 4.8 * 3 = 14.4
                            base_value: 480,
                            add_value: 3,
                        },
                        DiscStat {
                            key: 0, // empty slot must be filtered out
                            base_value: 0,
                            add_value: 0,
                        },
                        DiscStat {
                            key: 12103, // atkFlat: 19 * 1 = 19 (0 -> 1 fallback)
                            base_value: 19,
                            add_value: 0,
                        },
                    ],
                    lock: true,
                    trash: false,
                },
                DiscInfo {
                    uid: 0,    // uid 0 falls back to deterministic id without uid field
                    id: 31234, // A-rank slot 4, max 12, scale 0.25
                    level: 12,
                    main_stat: DiscStat {
                        key: 20103, // 4% * (1 + 12*0.25) = 16%
                        base_value: 400,
                        add_value: 1,
                    },
                    sub_stats: vec![],
                    lock: false,
                    trash: true,
                },
            ],
            engines: vec![
                WeaponInfo {
                    id: 14143,
                    uid: 2001,
                    level: 0, // protocol default 0 -> 1
                    phase: 0, // fallback 0 -> 1
                    modification: 5,
                },
                WeaponInfo {
                    id: 13101,
                    uid: 2002,
                    level: 60,
                    phase: 5,
                    modification: 5,
                },
            ],
            agents: vec![
                AgentInfo {
                    id: 1041,
                    level: 60,
                    promotion: 6, // 1-based -> 5
                    weapon_uid: 2001,
                    mindscape: 3,
                    skills: vec![
                        AvatarSkillLevel {
                            skill_type: 0,
                            level: 11,
                        }, // basic
                        AvatarSkillLevel {
                            skill_type: 1,
                            level: 12,
                        }, // special
                        AvatarSkillLevel {
                            skill_type: 2,
                            level: 10,
                        }, // dodge
                        AvatarSkillLevel {
                            skill_type: 3,
                            level: 12,
                        }, // chain
                        AvatarSkillLevel {
                            skill_type: 5,
                            level: 7,
                        }, // core -> 6 (F)
                        AvatarSkillLevel {
                            skill_type: 6,
                            level: 9,
                        }, // assist
                    ],
                    dressed_equips: vec![
                        DressedEquip { uid: 1001, slot: 1 },
                        DressedEquip {
                            uid: 999999,
                            slot: 2,
                        }, // missing disc must be omitted
                    ],
                },
                AgentInfo {
                    id: 1091,
                    level: 50,
                    promotion: 1,       // 1-based -> 0
                    weapon_uid: 888888, // missing engine must be omitted
                    mindscape: 0,
                    skills: vec![],
                    dressed_equips: vec![
                        // Same disc already claimed by agent 1041 -> must not be duplicated
                        DressedEquip { uid: 1001, slot: 1 },
                    ],
                },
            ],
        };

        let snapshot = AccountSnapshot::from_inventory_at(&inventory, "2026-12-09T12:00:00.000Z");
        let value: serde_json::Value =
            serde_json::from_str(&snapshot.to_json().unwrap()).expect("valid JSON");

        assert_eq!(value["format"], ACCOUNT_SNAPSHOT_FORMAT);
        assert_eq!(value["version"], 1);
        assert_eq!(value["exportedAt"], "2026-12-09T12:00:00.000Z");
        assert_eq!(value["source"]["name"], "zzz-capture-engine");
        assert_eq!(value["source"]["kind"], "packet-capture");
        assert_eq!(value["skillLevelMode"], "base");

        // Disc 1
        let d0 = &value["driveDiscs"][0];
        assert_eq!(d0["id"], "disc_1001");
        assert_eq!(d0["uid"], "1001");
        assert_eq!(d0["equipmentId"], 34241);
        assert_eq!(d0["level"], 15);
        assert_eq!(d0["locked"], true);
        assert_eq!(d0["trash"], false);
        assert_eq!(d0["mainStat"]["propertyId"], 11103);
        assert_eq!(d0["mainStat"]["value"], 2200);
        let subs = d0["subStats"].as_array().unwrap();
        assert_eq!(subs.len(), 3);
        assert_eq!(
            subs[0],
            serde_json::json!({"propertyId": 20103, "value": 4.8, "rolls": 2})
        );
        assert_eq!(
            subs[1],
            serde_json::json!({"propertyId": 21103, "value": 14.4, "rolls": 3})
        );
        assert_eq!(
            subs[2],
            serde_json::json!({"propertyId": 12103, "value": 19, "rolls": 1})
        );

        // Disc 2 (uid == 0, A-rank)
        let d1 = &value["driveDiscs"][1];
        assert_eq!(d1["id"], "disc_idx_1");
        assert!(d1.get("uid").is_none());
        assert_eq!(d1["mainStat"]["value"], 16);

        // W-Engine level/phase clamping
        let we0 = &value["wEngines"][0];
        assert_eq!(we0["id"], "we_2001");
        assert_eq!(we0["uid"], "2001");
        assert_eq!(we0["level"], 1);
        assert_eq!(we0["phase"], 1);
        assert_eq!(we0["modification"], 5);

        // Agent 1041
        let a0 = &value["agents"][0];
        assert_eq!(a0["agentId"], 1041);
        assert_eq!(a0["promotion"], 5);
        assert_eq!(a0["coreSkill"], 6);
        assert_eq!(
            a0["skills"],
            serde_json::json!({"basic": 11, "dodge": 10, "assist": 9, "special": 12, "chain": 12})
        );
        assert_eq!(a0["equipped"]["wEngineRef"], "we_2001");
        assert_eq!(
            a0["equipped"]["driveDiscRefs"],
            serde_json::json!({"1": "disc_1001"})
        );

        // Agent 1091: missing weapon and duplicate disc excluded -> no equipped object
        let a1 = &value["agents"][1];
        assert_eq!(a1["agentId"], 1091);
        assert_eq!(a1["promotion"], 0);
        assert!(a1.get("equipped").is_none());
        assert!(value.get("account").is_none());

        // Account metadata serializes non-empty fields only.
        let with_account = AccountSnapshot::from_inventory_at_with_account(
            &inventory,
            "2026-12-09T12:00:00.000Z",
            Some(SnapshotAccount {
                uid: Some("1302309616".to_string()),
                server: Some("CN".to_string()),
            }),
        );
        let account_json: serde_json::Value =
            serde_json::from_str(&with_account.to_json().unwrap()).expect("valid JSON");
        assert_eq!(account_json["account"]["uid"], "1302309616");
        assert_eq!(account_json["account"]["server"], "CN");
    }
}
