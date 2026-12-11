//! The data files the parser depends on, embedded in the binary.
//!
//! `assets/` at the repository root is the single source of truth, and
//! `include_str!` puts `datamine.json`, `nap.json` and `nanokaData.json` into the
//! executable. An install therefore has no data directory and no first-run
//! download: the data a build uses is exactly the data it was built from. A game
//! update is a new `assets/` plus a new build, which is in any case the only way
//! new field numbers or names can reach the parser.
//!
//! The C++ build scattered the same files over three function-local `static`s
//! (`Datamine::get`, `Proto::get`, `NanokaData::get`) that each did their own
//! hidden network fetch and threw on failure. Here the three files are parsed
//! once into one [`GameData`] value, and nothing in this crate touches the
//! network or the filesystem.

pub mod datamine;
pub mod nanoka;

use std::fmt;
use std::path::Path;

pub use datamine::{Datamine, DatamineFileError};
pub use nanoka::NanokaData;
pub use zzz_wire::{ProtoEntry, Protonap};

/// The committed files, as this build was compiled with them. The path is
/// relative to `src/`: crate -> crates -> rust -> repository root.
const DATAMINE_JSON: &str = include_str!("../../../../assets/datamine.json");
const NAP_JSON: &str = include_str!("../../../../assets/nap.json");
const NANOKA_JSON: &str = include_str!("../../../../assets/nanokaData.json");

#[derive(Debug)]
pub enum NapFileError {
    Io {
        path: String,
        source: std::io::Error,
    },
    Json {
        path: String,
        source: serde_json::Error,
    },
    Empty {
        path: String,
    },
}

impl fmt::Display for NapFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "failed to read nap file {path}: {source}"),
            Self::Json { path, source } => write!(f, "invalid nap JSON in {path}: {source}"),
            Self::Empty { path } => write!(f, "nap file {path} contains no proto entries"),
        }
    }
}

impl std::error::Error for NapFileError {}

#[derive(Debug)]
pub enum DataError {
    Json {
        file: &'static str,
        source: serde_json::Error,
    },
    ExternalDatamine(DatamineFileError),
    ExternalNap(NapFileError),
}

impl fmt::Display for DataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json { file, source } => write!(f, "embedded {file}: {source}"),
            Self::ExternalDatamine(source) => write!(f, "{source}"),
            Self::ExternalNap(source) => write!(f, "{source}"),
        }
    }
}

impl std::error::Error for DataError {}

/// Everything the parser needs, as compiled into this build.
#[derive(Debug)]
pub struct GameData {
    pub datamine: Datamine,
    pub proto_entries: Vec<ProtoEntry>,
    pub nap: Protonap,
    pub nanoka: NanokaData,
}

impl GameData {
    /// The data this build carries. No filesystem, no network, no fallback.
    ///
    /// The `Result` is for a build whose committed files do not parse. This
    /// crate's tests parse them, so that is a broken build rather than a broken
    /// install — but it is reported here instead of panicking wherever the data
    /// is first used.
    pub fn load() -> Result<Self, DataError> {
        Self::load_with_overrides(None, None)
    }

    /// Loads embedded `nap.json` and `nanokaData.json`, while optionally
    /// overriding `datamine.json` from an external file on disk.
    pub fn load_with_datamine(datamine_override: Option<&Path>) -> Result<Self, DataError> {
        Self::load_with_overrides(datamine_override, None)
    }

    /// Loads embedded `nanokaData.json`, while optionally overriding
    /// `datamine.json` and/or `nap.json` from external files on disk.
    ///
    /// Allowing both `datamine.json` and `nap.json` to be overridden together
    /// keeps game-patch hot-updates consistent when protobuf field XOR masks
    /// rotate alongside command IDs and field numbers.
    pub fn load_with_overrides(
        datamine_override: Option<&Path>,
        nap_override: Option<&Path>,
    ) -> Result<Self, DataError> {
        let datamine = match datamine_override {
            Some(path) => Datamine::from_file(path).map_err(DataError::ExternalDatamine)?,
            None => Datamine::parse(DATAMINE_JSON).map_err(|source| DataError::Json {
                file: "datamine.json",
                source,
            })?,
        };
        let entries: Vec<ProtoEntry> = match nap_override {
            Some(path) => {
                let raw = std::fs::read_to_string(path).map_err(|source| {
                    DataError::ExternalNap(NapFileError::Io {
                        path: path.display().to_string(),
                        source,
                    })
                })?;
                let parsed: Vec<ProtoEntry> = serde_json::from_str(&raw).map_err(|source| {
                    DataError::ExternalNap(NapFileError::Json {
                        path: path.display().to_string(),
                        source,
                    })
                })?;
                if parsed.is_empty() {
                    return Err(DataError::ExternalNap(NapFileError::Empty {
                        path: path.display().to_string(),
                    }));
                }
                parsed
            }
            None => serde_json::from_str(NAP_JSON).map_err(|source| DataError::Json {
                file: "nap.json",
                source,
            })?,
        };
        let nanoka: NanokaData =
            serde_json::from_str(NANOKA_JSON).map_err(|source| DataError::Json {
                file: "nanokaData.json",
                source,
            })?;

        Ok(Self {
            datamine,
            nap: Protonap::new(entries.clone()),
            proto_entries: entries,
            nanoka,
        })
    }

    pub fn seed_for_region(&self, region: &str) -> Option<u64> {
        self.datamine.seed_for_region(region)
    }

    pub fn region_for_seed(&self, seed: u64) -> Option<&str> {
        self.datamine.region_for_seed(seed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_embedded_data_parses_and_is_consistent() {
        let data = GameData::load().expect("the data embedded in this build loads");

        assert_eq!(data.datamine.cmd_player_sync_sc_notify, 3283);
        assert!(!data.proto_entries.is_empty());
        assert_eq!(data.nap.entries().len(), data.proto_entries.len());
        assert_eq!(data.seed_for_region("Asia"), Some(0x1A7E_69FE_2F49_590A));
        // The name cache ships with the build, so the export's keys can be
        // derived on a machine that has never been online.
        assert!(!data.nanoka.characters.is_empty());
        assert!(!data.nanoka.weapons.is_empty());
        assert!(!data.nanoka.equipment.is_empty());
    }

    #[test]
    fn external_nap_override_replaces_embedded_table_and_rejects_empty() {
        let dir = std::env::temp_dir().join(format!("zzz-gamedata-nap-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);

        let valid_nap = dir.join("nap.json");
        std::fs::write(
            &valid_nap,
            r#"[{"name":"TEST_CMD","cmd_id":9999,"fields":[{"number":1,"name":"f1","type":"uint32","repeated":false,"is_native_type":true,"is_enum":false,"xor_value":42}]}]"#,
        )
        .unwrap();
        let loaded =
            GameData::load_with_overrides(None, Some(&valid_nap)).expect("valid nap override");
        assert_eq!(loaded.proto_entries.len(), 1);
        assert!(loaded.nap.entry_by_cmd(9999).is_some());

        let empty_nap = dir.join("empty-nap.json");
        std::fs::write(&empty_nap, "[]").unwrap();
        assert!(matches!(
            GameData::load_with_overrides(None, Some(&empty_nap)),
            Err(DataError::ExternalNap(NapFileError::Empty { .. }))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
