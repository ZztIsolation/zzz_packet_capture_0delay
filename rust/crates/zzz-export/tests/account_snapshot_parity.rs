//! Verifies `AccountSnapshot` conversion against the committed real-capture
//! 3.4 parity fixtures (`zod_inventory.json` with 1393 discs / 342 w-engines /
//! 48 agents and `zod_edge_inventory.json`).

use std::collections::{HashMap, HashSet};
use std::path::Path;

use zzz_export::{AccountSnapshot, ACCOUNT_SNAPSHOT_FORMAT, ACCOUNT_SNAPSHOT_VERSION};
use zzz_scan::{
    AgentInfo, AvatarSkillLevel, DiscInfo, DiscStat, DressedEquip, Inventory, WeaponInfo,
};

fn load_parity_inventory(filename: &str) -> Inventory {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/parity")
        .join(filename);
    let text = std::fs::read_to_string(&path).expect("read parity inventory fixture");
    let raw: serde_json::Value = serde_json::from_str(&text).expect("parse parity JSON");

    let parse_stat = |v: &serde_json::Value| DiscStat {
        key: v["key"].as_u64().unwrap_or(0) as u32,
        base_value: v["base_value"].as_u64().unwrap_or(0) as u32,
        add_value: v["add_value"].as_u64().unwrap_or(0) as u32,
    };

    let discs = raw["discs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| DiscInfo {
            uid: d["uid"].as_u64().unwrap_or(0) as u32,
            id: d["id"].as_u64().unwrap_or(0) as u32,
            level: d["level"].as_u64().unwrap_or(0) as u32,
            main_stat: parse_stat(&d["mainStat"]),
            sub_stats: d["subStats"]
                .as_array()
                .unwrap()
                .iter()
                .map(parse_stat)
                .collect(),
            lock: d["lock"].as_bool().unwrap_or(false),
            trash: d["trash"].as_bool().unwrap_or(false),
        })
        .collect();

    let engines = raw["engines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| WeaponInfo {
            id: e["id"].as_u64().unwrap_or(0) as u32,
            uid: e["uid"].as_u64().unwrap_or(0) as u32,
            level: e["level"].as_u64().unwrap_or(0) as u32,
            phase: e["phase"].as_u64().unwrap_or(0) as u32,
            modification: e["modification"].as_u64().unwrap_or(0) as u32,
        })
        .collect();

    let agents = raw["agents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| AgentInfo {
            id: a["id"].as_u64().unwrap_or(0) as u32,
            level: a["level"].as_u64().unwrap_or(0) as u32,
            promotion: a["promotion"].as_u64().unwrap_or(0) as u32,
            weapon_uid: a["weaponUid"].as_u64().unwrap_or(0) as u32,
            mindscape: a["mindscape"].as_u64().unwrap_or(0) as u32,
            skills: a["skills"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| AvatarSkillLevel {
                    skill_type: s["skill_type"].as_u64().unwrap_or(0) as u32,
                    level: s["level"].as_u64().unwrap_or(0) as u32,
                })
                .collect(),
            dressed_equips: a["dressed_equips"]
                .as_array()
                .unwrap()
                .iter()
                .map(|eq| DressedEquip {
                    uid: eq["uid"].as_u64().unwrap_or(0) as u32,
                    slot: eq["slot"].as_u64().unwrap_or(0) as u32,
                })
                .collect(),
        })
        .collect();

    Inventory {
        discs,
        engines,
        agents,
    }
}

#[test]
fn real_3_4_capture_inventory_converts_cleanly_to_account_snapshot() {
    let inventory = load_parity_inventory("zod_inventory.json");
    assert_eq!(inventory.discs.len(), 1393);
    assert_eq!(inventory.engines.len(), 342);
    assert_eq!(inventory.agents.len(), 48);

    let snapshot = AccountSnapshot::from_inventory_at(&inventory, "2026-12-09T12:00:00.000Z");
    assert_eq!(snapshot.format, ACCOUNT_SNAPSHOT_FORMAT);
    assert_eq!(snapshot.version, ACCOUNT_SNAPSHOT_VERSION);
    assert_eq!(snapshot.drive_discs.len(), 1393);
    assert_eq!(snapshot.w_engines.len(), 342);
    assert_eq!(snapshot.agents.len(), 48);

    // Spot-check real S-rank +15 critRate disc uid 497:
    // mainStat: 20103 base 600 -> 6% * (1 + 15*0.2) = 24%
    // subStats[1]: 21103 base 480 add 3 -> 4.8% * 3 = 14.4%, rolls 3
    let disc497 = snapshot
        .drive_discs
        .iter()
        .find(|d| d.id == "disc_497")
        .expect("disc_497");
    assert_eq!(disc497.equipment_id, 31044);
    assert_eq!(disc497.main_stat.property_id, 20103);
    assert_eq!(disc497.main_stat.value, 24.0);
    assert_eq!(disc497.sub_stats[1].property_id, 21103);
    assert_eq!(disc497.sub_stats[1].value, 14.4);
    assert_eq!(disc497.sub_stats[1].rolls, Some(3));

    // Spot-check real unlevelled W-Engine uid 25 (wire level 0 -> 1).
    let we25 = snapshot
        .w_engines
        .iter()
        .find(|w| w.id == "we_25")
        .expect("we_25");
    assert_eq!(we25.level, 1);
    assert_eq!(we25.phase, 5);

    // Verify all schema invariants across all 1393 discs / 342 w-engines / 48 agents.
    let mut disc_slots: HashMap<&str, u32> = HashMap::new();
    for disc in &snapshot.drive_discs {
        assert!(disc.sub_stats.len() <= 4);
        for sub in &disc.sub_stats {
            assert!(sub.property_id > 0);
            assert!(matches!(sub.rolls, Some(1..=6)));
        }
        assert!(disc_slots
            .insert(disc.id.as_str(), disc.equipment_id % 10)
            .is_none());
    }
    let we_ids: HashSet<&str> = snapshot.w_engines.iter().map(|w| w.id.as_str()).collect();
    let mut claimed_discs: HashSet<&str> = HashSet::new();
    for agent in &snapshot.agents {
        assert!((1..=60).contains(&agent.level));
        assert!(agent.promotion <= 5);
        assert!(agent.mindscape <= 6);
        assert_eq!(agent.core_skill, Some(6));
        if let Some(eq) = &agent.equipped {
            if let Some(we_ref) = &eq.w_engine_ref {
                assert!(we_ids.contains(we_ref.as_str()));
            }
            for (slot, disc_ref) in &eq.drive_disc_refs {
                let expected_slot = disc_slots
                    .get(disc_ref.as_str())
                    .expect("referenced disc exists");
                assert_eq!(slot.parse::<u32>().unwrap(), *expected_slot);
                assert!(
                    claimed_discs.insert(disc_ref.as_str()),
                    "disc {disc_ref} assigned to multiple agents"
                );
            }
        }
    }
}

#[test]
fn edge_capture_inventory_drops_dangling_refs_and_extra_substats() {
    let inventory = load_parity_inventory("zod_edge_inventory.json");
    let snapshot = AccountSnapshot::from_inventory_at(&inventory, "2026-12-09T12:00:00.000Z");

    // Disc 902 had 5 raw substats (with add_value 0) -> capped at 4, rolls >= 1.
    let disc902 = snapshot
        .drive_discs
        .iter()
        .find(|d| d.id == "disc_902")
        .expect("disc_902");
    assert_eq!(disc902.sub_stats.len(), 4);
    assert!(disc902.sub_stats.iter().all(|s| s.rolls == Some(1)));

    // Agent 1021 wore missing weapon 999999 and missing disc 901 -> no dangling refs.
    let agent1021 = snapshot
        .agents
        .iter()
        .find(|a| a.agent_id == 1021)
        .expect("agent 1021");
    assert!(agent1021.equipped.is_none());
}
