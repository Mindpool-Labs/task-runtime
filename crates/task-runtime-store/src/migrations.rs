//! Ordered schema migrations, tracked by `PRAGMA user_version`.

use crate::StoreError;
use rusqlite::Connection;
use task_runtime_core::reason::ReasonCode;

/// Every migration, in the order it applies. The number is the `user_version` it leaves.
const MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../migrations/0001_initial.sql")),
    (
        2,
        include_str!("../migrations/0002_evidence_object_index.sql"),
    ),
    (3, include_str!("../migrations/0003_coordinator_state.sql")),
    (4, include_str!("../migrations/0004_governance.sql")),
    (5, include_str!("../migrations/0005_delegation.sql")),
    (6, include_str!("../migrations/0006_revocation_work.sql")),
    (7, include_str!("../migrations/0007_mcp.sql")),
    (8, include_str!("../migrations/0008_projection_names.sql")),
    (9, include_str!("../migrations/0009_org_budget.sql")),
    (10, include_str!("../migrations/0010_strict_authority.sql")),
    (11, include_str!("../migrations/0011_authority_proofs.sql")),
    (12, include_str!("../migrations/0012_motion_envelope.sql")),
    (
        13,
        include_str!("../migrations/0013_session_containment.sql"),
    ),
    (
        14,
        include_str!("../migrations/0014_causal_taint_and_policy.sql"),
    ),
    (
        15,
        include_str!("../migrations/0015_friction_and_inspection.sql"),
    ),
    (16, include_str!("../migrations/0016_session_sinkholes.sql")),
    (
        17,
        include_str!("../migrations/0017_revocation_directives.sql"),
    ),
    (
        18,
        include_str!("../migrations/0018_coordinator_reconnect_sync.sql"),
    ),
];

/// Applies every migration newer than the database's `user_version`.
///
/// The caller runs this inside one transaction, so a failed migration leaves the schema as it
/// was. A database whose version is newer than the newest known migration is refused with
/// `SCHEMA_UNSUPPORTED`.
pub(crate) fn apply(connection: &Connection) -> Result<(), StoreError> {
    let current: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    let latest = MIGRATIONS.last().map_or(0, |(version, _)| *version);
    if current > latest || current < 0 {
        return Err(StoreError::Reason(ReasonCode::SchemaUnsupported));
    }
    for (version, sql) in MIGRATIONS {
        if *version > current {
            connection.execute_batch(sql)?;
            connection.pragma_update(None, "user_version", version)?;
        }
    }
    // Read only the timestamp. An unreadable record must remain inside every cutoff.
    #[derive(serde::Deserialize)]
    struct Creation {
        created_at: String,
    }
    let mut rows = connection
        .prepare("SELECT seq, record FROM tasks WHERE created_at_ms IS NULL ORDER BY seq")?;
    let mut update = connection.prepare("UPDATE tasks SET created_at_ms=? WHERE seq=?")?;
    let mut rows = rows.query([])?;
    while let Some(row) = rows.next()? {
        let bytes = row
            .get_ref(1)?
            .as_blob()
            .map_err(|_| ReasonCode::InputAmbiguous)?;
        if let Ok(record) = task_runtime_core::strict_json::from_slice::<Creation>(
            bytes,
            task_runtime_core::strict_json::StrictMode::FloatsAllowed,
        ) {
            if let Ok(at) = time::OffsetDateTime::parse(
                &record.created_at,
                &time::format_description::well_known::Rfc3339,
            ) {
                let ms = i64::try_from(at.unix_timestamp_nanos().div_euclid(1_000_000))
                    .map_err(|_| ReasonCode::InputAmbiguous)?;
                update.execute((ms, row.get::<_, i64>(0)?))?;
            }
        }
    }
    Ok(())
}

/// The `user_version` that the newest migration leaves.
pub(crate) fn latest() -> i64 {
    MIGRATIONS.last().map_or(0, |(version, _)| *version)
}
