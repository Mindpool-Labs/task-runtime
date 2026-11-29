//! The role map, read from a TOML file on each call.

use crate::capabilities::{Capabilities, Capability};
use crate::traits::{IdentitySource, RoleMap, RoleMapEntry};
use async_trait::async_trait;
use serde::Deserialize;
use std::collections::HashSet;
use std::path::PathBuf;
use task_runtime_core::ids::Id;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::roles::Role;

/// The role map of a TOML file. Each call reads the file again.
pub struct FileIdentitySource {
    /// The path of the role map file.
    pub path: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleMapFile {
    #[serde(default)]
    entries: Vec<EntryFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EntryFile {
    uid: u32,
    roles: Vec<Role>,
    person_subject: Option<String>,
    #[serde(default)]
    org_ids: Vec<Id>,
}

/// Returns whether a person subject is `<source>:<subject>` with both parts non-empty.
fn valid_person_subject(text: &str) -> bool {
    text.split_once(':')
        .is_some_and(|(source, subject)| !source.is_empty() && !subject.is_empty())
}

fn parse(text: &str) -> Result<RoleMap, ReasonCode> {
    let file: RoleMapFile = toml::from_str(text).map_err(|_| ReasonCode::InputAmbiguous)?;
    let mut seen = HashSet::new();
    let mut entries = Vec::with_capacity(file.entries.len());
    for entry in file.entries {
        if !seen.insert(entry.uid) || entry.roles.is_empty() {
            return Err(ReasonCode::InputAmbiguous);
        }
        if let Some(subject) = &entry.person_subject {
            if !valid_person_subject(subject) {
                return Err(ReasonCode::InputAmbiguous);
            }
        }
        entries.push(RoleMapEntry {
            uid: entry.uid,
            roles: entry.roles,
            person_subject: entry.person_subject,
            org_ids: entry.org_ids,
        });
    }
    Ok(RoleMap { entries })
}

#[async_trait]
impl IdentitySource for FileIdentitySource {
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::RoleMap])
    }

    async fn role_map(&self) -> Result<RoleMap, ReasonCode> {
        let text =
            std::fs::read_to_string(&self.path).map_err(|_| ReasonCode::DependencyUnavailable)?;
        parse(&text)
    }
}
