//! Budget ledgers and reservations, stored as typed columns.
//!
//! Each `BudgetValues` field is stored as its canonical JSON array, which keeps entry order, and
//! is read back through the strict JSON reader. An amount above 2^53 - 1 cannot be written in the
//! canonical form, so a write that holds one fails with `INPUT_AMBIGUOUS`.
//!
//! The store changes budget rows only through the core budget arithmetic:
//!
//! - A ledger is created from a stored grant, with that grant's `budget_limits`, and reissued only
//!   from a greater stored version of the same grant, which keeps the reserved and settled amounts.
//! - [`Tx::reserve`] applies the core reservation to the owner's ledger and stores the
//!   reservation in one step.
//! - [`Tx::settle`] applies the core settlement to the part of a reservation still held. A unit
//!   the settlement names is released from the hold; a unit it omits stays held. An unknown
//!   settlement changes nothing.
//!
//! For every ledger and unit, the reserved amount equals the sum of what its reservations still
//! hold. The store checks this before every commit that wrote the ledger or a reservation.

mod delegation;
use crate::inference;
use crate::records::{self, budget_entries};
use crate::writer::Tx;
use crate::StoreError;
pub use delegation::RevocationWork;
use rusqlite::{params, Connection, OptionalExtension, Row};
use std::collections::BTreeMap;
use task_runtime_core::budget::{
    self as core, BudgetMode, Ledger, Reservation, ReservationDisposition, ReservationRequest,
    Settlement,
};
use task_runtime_core::canonical;
use task_runtime_core::ids::Id;
use task_runtime_core::instant::Instant;
use task_runtime_core::reason::ReasonCode;
use task_runtime_core::records::action_intent::{ActionIntent, ActionState};
use task_runtime_core::records::action_receipt::{ActionReceipt, OutcomeState};
use task_runtime_core::records::grant::{AuthorityGrant, BudgetValue, BudgetValues};
use task_runtime_core::strict_json::{self, StrictMode};

/// The label of a hard-cap reservation.
const MAXIMUM: &str = "maximum";
/// The label of an estimate reservation.
const PROVISIONAL: &str = "provisional";

/// What holds a reservation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReservationOwner {
    /// One attempt of an action, which names the reservation as its budget reservation.
    Attempt {
        /// The action.
        action_id: Id,
        /// The attempt of that action.
        attempt_id: Id,
    },
    /// A transfer to a child, settled only through bottom-up reclamation.
    ChildGrant {
        /// The child ledger credited by the transfer.
        child_grant_id: Id,
    },
    /// One inference request.
    Inference {
        /// The inference request.
        inference_id: Id,
    },
}

/// A stored budget ledger with the grant version of its limits and its concurrency token.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredLedger {
    /// The limits, reserved amounts, and settled amounts.
    pub ledger: Ledger,
    /// The grant version whose limits the ledger holds.
    pub grant_version: u64,
    /// The store-owned token, 0 after insert and one more after each update.
    pub row_version: u64,
}

/// A stored reservation with its owner, the part still held, and its concurrency token.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredReservation {
    /// The reservation as reserved. Its `id` is the storage identifier and its `values` never
    /// change.
    pub reservation: Reservation,
    /// The organization of the ledger the reservation is charged to.
    pub org_id: Id,
    /// The grant of that ledger.
    pub grant_id: Id,
    /// The attempt or inference request that holds the reservation.
    pub owner: ReservationOwner,
    /// The part of `reservation.values` still reserved. Units leave it as they settle.
    pub held: BudgetValues,
    /// The usage settled against the reservation, one entry per unit. A unit enters it once.
    pub settled: BudgetValues,
    /// The store-owned token, 0 after insert and one more after each update.
    pub row_version: u64,
}

fn ambiguous() -> StoreError {
    StoreError::Reason(ReasonCode::InputAmbiguous)
}

fn integer(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| ambiguous())
}

fn canonical_text(values: &BudgetValues) -> Result<String, StoreError> {
    String::from_utf8(canonical::bytes(values)?).map_err(|_| ambiguous())
}

/// Produces the text to store, after checking that the strict reader reads it back unchanged.
///
/// Values the reader refuses, such as an empty or overlong unit, fail the write here instead of
/// failing every later read.
fn encode_values(values: &BudgetValues) -> Result<String, StoreError> {
    let text = canonical_text(values)?;
    if &decode_values(&text)? != values {
        return Err(ambiguous());
    }
    Ok(text)
}

fn decode_values(text: &str) -> Result<BudgetValues, StoreError> {
    let values: BudgetValues =
        strict_json::from_slice(text.as_bytes(), StrictMode::NoFloats).map_err(|_| ambiguous())?;
    if canonical_text(&values)? != text {
        return Err(ambiguous());
    }
    Ok(values)
}

fn mode_text(mode: BudgetMode) -> &'static str {
    match mode {
        BudgetMode::HardCap => "hard_cap",
        BudgetMode::Estimate => "estimate",
    }
}

fn parse_mode(text: &str) -> Result<BudgetMode, StoreError> {
    match text {
        "hard_cap" => Ok(BudgetMode::HardCap),
        "estimate" => Ok(BudgetMode::Estimate),
        _ => Err(ambiguous()),
    }
}

/// Returns the label the core produces for `mode`.
fn label_for(mode: BudgetMode) -> &'static str {
    match mode {
        BudgetMode::HardCap => MAXIMUM,
        BudgetMode::Estimate => PROVISIONAL,
    }
}

/// Maps a label to the constant the core produces for `mode`, and refuses every other label.
fn known_label(mode: BudgetMode, text: &str) -> Result<&'static str, StoreError> {
    let label = label_for(mode);
    if text == label {
        Ok(label)
    } else {
        Err(ambiguous())
    }
}

/// Returns the amount of each unit, leaving out zero amounts.
fn totals(values: &BudgetValues) -> Result<BTreeMap<String, u64>, StoreError> {
    Ok(budget_entries(values)?
        .into_iter()
        .filter(|(_, amount)| *amount > 0)
        .collect())
}

fn parse_id(text: &str) -> Result<Id, StoreError> {
    Id::parse(text).map_err(|_| ambiguous())
}

fn empty() -> Result<BudgetValues, StoreError> {
    Ok(BudgetValues::new(Vec::new())?)
}

/// Returns the stored grant that equals `grant`, or refuses.
fn stored_grant(connection: &Connection, grant: &AuthorityGrant) -> Result<(), StoreError> {
    let stored: Option<AuthorityGrant> = records::select_one(
        connection,
        &[
            ("grant_id", records::text(&grant.grant_id)),
            ("grant_version", records::integer(grant.grant_version)?),
        ],
        "seq DESC",
    )?;
    if stored.as_ref() != Some(grant) {
        return Err(ambiguous());
    }
    Ok(())
}

pub(crate) fn load_ledger(
    connection: &Connection,
    org_id: &str,
    grant_id: &str,
) -> Result<Option<StoredLedger>, StoreError> {
    type LedgerRow = (i64, String, String, String, i64);
    let row: Option<LedgerRow> = connection
        .query_row(
            "SELECT grant_version, limits, reserved, settled, row_version FROM ledgers \
             WHERE org_id = ?1 AND grant_id = ?2",
            [org_id, grant_id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .optional()?;
    row.map(|(grant_version, limits, reserved, settled, token)| {
        Ok(StoredLedger {
            ledger: Ledger {
                limits: decode_values(&limits)?,
                reserved: decode_values(&reserved)?,
                settled: decode_values(&settled)?,
            },
            grant_version: u64::try_from(grant_version).map_err(|_| ambiguous())?,
            row_version: u64::try_from(token).map_err(|_| ambiguous())?,
        })
    })
    .transpose()
}

/// Replaces a ledger row whose token is `stored.row_version`. The settled amount of each unit
/// never goes down.
fn write_ledger(
    connection: &Connection,
    org_id: &str,
    grant_id: &str,
    stored: &StoredLedger,
    grant_version: u64,
    next: &Ledger,
) -> Result<(), StoreError> {
    let settled = totals(&next.settled)?;
    for (unit, amount) in totals(&stored.ledger.settled)? {
        if settled.get(&unit).copied().unwrap_or(0) < amount {
            return Err(ambiguous());
        }
    }
    let changed = connection.execute(
        "UPDATE ledgers SET grant_version = ?1, limits = ?2, reserved = ?3, settled = ?4, \
         row_version = ?5 WHERE org_id = ?6 AND grant_id = ?7 AND row_version = ?8",
        params![
            integer(grant_version)?,
            encode_values(&next.limits)?,
            encode_values(&next.reserved)?,
            encode_values(&next.settled)?,
            integer(stored.row_version.checked_add(1).ok_or_else(ambiguous)?)?,
            org_id,
            grant_id,
            integer(stored.row_version)?,
        ],
    )?;
    if changed != 1 {
        return Err(StoreError::Reason(ReasonCode::StaleStateVersion));
    }
    Ok(())
}

/// The columns of one reservation row, before they are checked.
struct ReservationRow {
    reservation_id: String,
    org_id: String,
    grant_id: String,
    action_id: Option<String>,
    attempt_id: Option<String>,
    inference_id: Option<String>,
    child_grant_id: Option<String>,
    mode: String,
    label: String,
    amounts: String,
    held: String,
    settled: String,
    row_version: i64,
}

const RESERVATION_COLUMNS: &str = "reservation_id, org_id, grant_id, action_id, attempt_id, \
     inference_id, mode, label, amounts, held, settled, row_version, child_grant_id";

impl ReservationRow {
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            reservation_id: row.get(0)?,
            org_id: row.get(1)?,
            grant_id: row.get(2)?,
            action_id: row.get(3)?,
            attempt_id: row.get(4)?,
            inference_id: row.get(5)?,
            mode: row.get(6)?,
            label: row.get(7)?,
            amounts: row.get(8)?,
            held: row.get(9)?,
            settled: row.get(10)?,
            row_version: row.get(11)?,
            child_grant_id: row.get(12)?,
        })
    }

    fn into_stored(self) -> Result<StoredReservation, StoreError> {
        let mode = parse_mode(&self.mode)?;
        let owner = match (self.action_id, self.attempt_id, self.inference_id) {
            (Some(action_id), Some(attempt_id), None) => ReservationOwner::Attempt {
                action_id: parse_id(&action_id)?,
                attempt_id: parse_id(&attempt_id)?,
            },
            (None, None, Some(inference_id)) => ReservationOwner::Inference {
                inference_id: parse_id(&inference_id)?,
            },
            (None, None, None) => ReservationOwner::ChildGrant {
                child_grant_id: parse_id(&self.child_grant_id.ok_or_else(ambiguous)?)?,
            },
            _ => return Err(ambiguous()),
        };
        Ok(StoredReservation {
            reservation: Reservation {
                id: Some(parse_id(&self.reservation_id)?),
                mode,
                values: decode_values(&self.amounts)?,
                label: known_label(mode, &self.label)?,
            },
            org_id: parse_id(&self.org_id)?,
            grant_id: parse_id(&self.grant_id)?,
            owner,
            held: decode_values(&self.held)?,
            settled: decode_values(&self.settled)?,
            row_version: u64::try_from(self.row_version).map_err(|_| ambiguous())?,
        })
    }
}

fn reservation_where(
    connection: &Connection,
    condition: &str,
    values: &[&str],
) -> Result<Option<StoredReservation>, StoreError> {
    connection
        .query_row(
            &format!("SELECT {RESERVATION_COLUMNS} FROM reservations WHERE {condition}"),
            rusqlite::params_from_iter(values),
            ReservationRow::read,
        )
        .optional()?
        .map(ReservationRow::into_stored)
        .transpose()
}

/// Returns the reservation with this identifier, if one is stored.
pub(crate) fn reservation(
    connection: &Connection,
    reservation_id: &Id,
) -> Result<Option<StoredReservation>, StoreError> {
    reservation_where(
        connection,
        "reservation_id = ?1",
        &[reservation_id.as_str()],
    )
}

/// Returns the reservation the attempt holds, if one is stored.
pub(crate) fn reservation_of_attempt(
    connection: &Connection,
    attempt: &ActionIntent,
) -> Result<Option<StoredReservation>, StoreError> {
    reservation_where(
        connection,
        "action_id = ?1 AND attempt_id = ?2",
        &[attempt.action_id.as_str(), attempt.attempt_id.as_str()],
    )
}

/// Refuses a ledger whose reserved amount of some unit differs from the sum of what its
/// reservations still hold.
pub(crate) fn check_ledger_balance(
    connection: &Connection,
    org_id: &str,
    grant_id: &str,
) -> Result<(), StoreError> {
    let Some(ledger) = load_ledger(connection, org_id, grant_id)? else {
        return Ok(());
    };
    let mut statement =
        connection.prepare("WITH RECURSIVE prior(id) AS (
            SELECT previous_id FROM root_rotations WHERE replacement_id=?2
            UNION SELECT previous_id FROM root_rotations JOIN prior ON replacement_id=prior.id
        ) SELECT held FROM reservations WHERE child_grant_id IS NULL AND org_id=?1 AND
          (grant_id=?2 OR grant_id IN (SELECT grant_id FROM grants WHERE org_id=?1 AND root_grant_id IN prior))")?;
    let rows = statement.query_map([org_id, grant_id], |row| row.get::<_, String>(0))?;
    let mut held: BTreeMap<String, u64> = BTreeMap::new();
    for text in rows {
        for (unit, amount) in totals(&decode_values(&text?)?)? {
            let total = held.entry(unit).or_insert(0);
            *total = total.checked_add(amount).ok_or_else(ambiguous)?;
        }
    }
    if totals(&ledger.ledger.reserved)? != held {
        return Err(ambiguous());
    }
    Ok(())
}

/// The ledger key and grant version an owner is charged to.
struct Charge {
    org_id: Id,
    grant_id: Id,
    grant_version: u64,
}

fn charge_of(
    connection: &Connection,
    owner: &ReservationOwner,
    reservation_id: &Id,
    mode: BudgetMode,
) -> Result<Charge, StoreError> {
    match owner {
        ReservationOwner::Attempt {
            action_id,
            attempt_id,
        } => {
            let attempt: ActionIntent = records::select_one(
                connection,
                &[
                    ("action_id", records::text(action_id)),
                    ("attempt_id", records::text(attempt_id)),
                ],
                "seq DESC",
            )?
            .ok_or_else(ambiguous)?;
            if attempt.state != ActionState::Ready
                || attempt.budget_reservation_id != *reservation_id
                || attempt.budget_mode != mode
            {
                return Err(ambiguous());
            }
            Ok(Charge {
                org_id: attempt.org_id,
                grant_id: attempt.grant_ref.id,
                grant_version: attempt.grant_ref.version,
            })
        }
        ReservationOwner::ChildGrant { .. } => Err(ambiguous()),
        ReservationOwner::Inference { inference_id } => {
            let (request, _) = inference::load(connection, inference_id)?.ok_or_else(ambiguous)?;
            if request.state != inference::InferenceState::Reserved
                || request.reservation_id != *reservation_id
            {
                return Err(ambiguous());
            }
            Ok(Charge {
                org_id: request.org_id,
                grant_id: request.grant_id,
                grant_version: request.grant_version,
            })
        }
    }
}

impl Tx<'_> {
    /// Creates the budget ledger of a stored grant, with the grant's `budget_limits` and nothing
    /// reserved or settled. The ledger is keyed by the grant's organization and identifier and
    /// records the grant version.
    ///
    /// A grant that is not stored exactly as given fails with `INPUT_AMBIGUOUS`. A second ledger
    /// for the same organization and grant fails with `IDEMPOTENCY_CONFLICT`.
    pub fn insert_ledger_for(&mut self, grant: &AuthorityGrant) -> Result<(), StoreError> {
        let connection = self.writable()?;
        stored_grant(connection, grant)?;
        let none = empty()?;
        connection
            .execute(
                "INSERT INTO ledgers (org_id, grant_id, grant_version, limits, reserved, settled, \
                 row_version) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)",
                params![
                    grant.org_id.as_str(),
                    grant.grant_id.as_str(),
                    integer(grant.grant_version)?,
                    encode_values(&grant.budget_limits)?,
                    encode_values(&none)?,
                    encode_values(&none)?,
                ],
            )
            .map_err(|error| records::unique_as(error, ReasonCode::IdempotencyConflict))?;
        self.touched.ledgers.insert((
            grant.org_id.as_str().to_owned(),
            grant.grant_id.as_str().to_owned(),
        ));
        Ok(())
    }

    /// Moves a ledger to a reissued grant: a stored version of the same grant, in the same
    /// organization, greater than the ledger's. The limits become the reissued grant's
    /// `budget_limits`; the reserved and settled amounts carry over.
    ///
    /// A grant that is not stored exactly as given, a version that is not greater, or a missing
    /// ledger fails with `INPUT_AMBIGUOUS`. A ledger whose `row_version` differs from
    /// `expected_version` fails with `STALE_STATE_VERSION`.
    pub fn reissue_ledger(
        &mut self,
        grant: &AuthorityGrant,
        expected_version: u64,
    ) -> Result<(), StoreError> {
        let connection = self.writable()?;
        stored_grant(connection, grant)?;
        let (org_id, grant_id) = (grant.org_id.as_str(), grant.grant_id.as_str());
        let stored = load_ledger(connection, org_id, grant_id)?.ok_or_else(ambiguous)?;
        if stored.row_version != expected_version {
            return Err(StoreError::Reason(ReasonCode::StaleStateVersion));
        }
        if grant.grant_version <= stored.grant_version {
            return Err(ambiguous());
        }
        let next = Ledger {
            limits: grant.budget_limits.clone(),
            reserved: stored.ledger.reserved.clone(),
            settled: stored.ledger.settled.clone(),
        };
        write_ledger(
            connection,
            org_id,
            grant_id,
            &stored,
            grant.grant_version,
            &next,
        )?;
        self.touched
            .ledgers
            .insert((org_id.to_owned(), grant_id.to_owned()));
        Ok(())
    }

    /// Returns the budget ledger of `(org_id, grant_id)` with its grant version and
    /// `row_version`, if one is stored.
    pub fn get_ledger_versioned(
        &self,
        org_id: &Id,
        grant_id: &Id,
    ) -> Result<Option<StoredLedger>, StoreError> {
        load_ledger(self.connection, org_id.as_str(), grant_id.as_str())
    }

    /// Reserves budget for an owner and stores the reservation under `reservation_id`.
    ///
    /// The owner is an attempt in `Ready` that names `reservation_id` as its budget reservation
    /// and `request.mode` as its budget mode, or an inference request in `reserved` that names
    /// `reservation_id`. An attempt's reservation commits only in the transaction that moves the
    /// attempt from `Ready` to `IntentRecorded`, and an inference request's only in the
    /// transaction that inserts the request; otherwise the commit fails with `INPUT_AMBIGUOUS`.
    /// The reservation is charged to the ledger of the owner's organization and
    /// grant, which must hold the owner's grant version. The core reservation decides the result:
    /// its refusals, such as `BUDGET_UNAVAILABLE` or `USAGE_BOUND_UNENFORCEABLE`, pass through
    /// and write nothing. Any other mismatch fails with `INPUT_AMBIGUOUS`, and a second
    /// reservation under one identifier with `IDEMPOTENCY_CONFLICT`.
    pub fn reserve(
        &mut self,
        owner: &ReservationOwner,
        reservation_id: &Id,
        request: &ReservationRequest,
    ) -> Result<StoredReservation, StoreError> {
        self.reserve_at(owner, reservation_id, request, None)
            .map(|v| v.0)
    }
    /// Reserves against the trusted runtime time and returns policy evidence.
    pub fn reserve_at(
        &mut self,
        owner: &ReservationOwner,
        reservation_id: &Id,
        request: &ReservationRequest,
        now: Option<Instant>,
    ) -> Result<
        (
            StoredReservation,
            Option<task_runtime_core::records::BoundedValue>,
        ),
        StoreError,
    > {
        let connection = self.writable()?;
        if reservation(connection, reservation_id)?.is_some() {
            return Err(StoreError::Reason(ReasonCode::IdempotencyConflict));
        }
        let charge = charge_of(connection, owner, reservation_id, request.mode)?;
        let grant = self
            .current_grant(&charge.grant_id)?
            .ok_or_else(ambiguous)?;
        self.check_lineage(&grant)?;
        if grant.bounded_tree() && request.mode != BudgetMode::HardCap {
            return Err(ReasonCode::UsageBoundUnenforceable.into());
        }
        let (org_id, grant_id) = (charge.org_id.as_str(), charge.grant_id.as_str());
        let stored = load_ledger(connection, org_id, grant_id)?.ok_or_else(ambiguous)?;
        if stored.grant_version != charge.grant_version {
            return Err(ambiguous());
        }
        let (next, mut reservation) = core::reserve(&stored.ledger, request)?;
        reservation.id = Some(reservation_id.clone());
        // The ledger is checked at commit even when a later write here fails.
        self.touched
            .ledgers
            .insert((org_id.to_owned(), grant_id.to_owned()));
        if let ReservationOwner::Attempt {
            action_id,
            attempt_id,
        } = owner
        {
            self.touched.reserved.insert((
                action_id.as_str().to_owned(),
                attempt_id.as_str().to_owned(),
            ));
        }
        let values = encode_values(&reservation.values)?;
        let (action_id, attempt_id, inference_id) = match owner {
            ReservationOwner::Attempt {
                action_id,
                attempt_id,
            } => (Some(action_id.as_str()), Some(attempt_id.as_str()), None),
            ReservationOwner::ChildGrant { .. } => return Err(ambiguous()),
            ReservationOwner::Inference { inference_id } => {
                (None, None, Some(inference_id.as_str()))
            }
        };
        connection
            .execute(
                "INSERT INTO reservations (reservation_id, org_id, grant_id, action_id, \
                 attempt_id, inference_id, mode, label, amounts, held, settled, row_version) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9, '[]', 0)",
                params![
                    reservation_id.as_str(),
                    org_id,
                    grant_id,
                    action_id,
                    attempt_id,
                    inference_id,
                    mode_text(reservation.mode),
                    known_label(reservation.mode, reservation.label)?,
                    values,
                ],
            )
            .map_err(|error| records::unique_as(error, ReasonCode::IdempotencyConflict))?;
        write_ledger(
            connection,
            org_id,
            grant_id,
            &stored,
            stored.grant_version,
            &next,
        )?;
        let details = self.reserve_org(
            &grant,
            owner,
            reservation_id,
            reservation.values.get("operations"),
            now,
        )?;
        Ok((
            StoredReservation {
                held: reservation.values.clone(),
                settled: empty()?,
                reservation,
                org_id: charge.org_id,
                grant_id: charge.grant_id,
                owner: owner.clone(),
                row_version: 0,
            },
            details,
        ))
    }

    /// Returns the reservation with this identifier, if one is stored.
    pub fn get_reservation(
        &self,
        reservation_id: &Id,
    ) -> Result<Option<StoredReservation>, StoreError> {
        reservation(self.connection, reservation_id)
    }

    /// Settles the part of a reservation still held and returns the core disposition.
    ///
    /// An unknown settlement changes nothing and returns `unknown`: the reservation stays held.
    /// A known settlement applies the core settlement to the held part. Each unit the settlement
    /// names leaves the hold and its reserved amount is released from the ledger; a known charge
    /// is added to the settled amount in full. A unit the settlement omits stays held, and a
    /// later settlement can release it.
    ///
    /// A known settlement names each unit once over the life of the reservation, whether the unit
    /// was reserved or not, so no charge is counted twice and usage that arrives later is still
    /// recorded. The units it names are added to `settled`, except a unit never reserved with a
    /// zero amount, which charges nothing. A settlement that names no unit, or a
    /// unit already settled, fails with `INPUT_AMBIGUOUS`.
    ///
    /// For a reservation an attempt holds, a known settlement needs the attempt's receipt,
    /// inserted or updated earlier in this transaction, to have a known outcome, to record every
    /// unit of the settlement with the same amount in `usage_settlement`, and to record the
    /// returned disposition in `reservation_disposition`.
    /// For an inference request, the request becomes `settled` at `now` once nothing is held.
    ///
    /// A missing reservation or a receipt that does not match fails with `INPUT_AMBIGUOUS`.
    pub fn settle(
        &mut self,
        reservation_id: &Id,
        settlement: &Settlement,
        now: Instant,
    ) -> Result<ReservationDisposition, StoreError> {
        let connection = self.writable()?;
        let stored = reservation(connection, reservation_id)?.ok_or_else(ambiguous)?;
        let Settlement::Known(known) = settlement else {
            return Ok(ReservationDisposition::Unknown);
        };
        let held_entries = budget_entries(&stored.held)?;
        let (org_id, grant_id) = (stored.org_id.as_str(), stored.grant_id.as_str());
        let ledger = load_ledger(connection, org_id, grant_id)?.ok_or_else(ambiguous)?;
        // Each unit is settled once against a reservation, whether it was reserved or not, so no
        // charge is counted twice and a later unit is still recorded.
        let named = budget_entries(known)?;
        if self
            .current_grant(&stored.grant_id)?
            .ok_or_else(ambiguous)?
            .bounded_tree()
            && named.iter().any(|(unit, n)| *n > stored.held.get(unit))
        {
            return Err(ReasonCode::BudgetUnavailable.into());
        }
        let mut settled_entries = budget_entries(&stored.settled)?;
        if named.is_empty()
            || named
                .iter()
                .any(|(unit, _)| settled_entries.iter().any(|(other, _)| other == unit))
        {
            return Err(ambiguous());
        }
        // A reserved unit is recorded whatever its amount, because its hold is released. A unit
        // never reserved is recorded only when it charges something, so a zero is not a charge
        // and does not block a later one.
        let reserved = budget_entries(&stored.reservation.values)?;
        settled_entries.extend(
            named
                .iter()
                .filter(|(unit, amount)| {
                    *amount > 0 || reserved.iter().any(|(other, _)| other == unit)
                })
                .cloned(),
        );
        let settled_units = BudgetValues::new(
            settled_entries
                .into_iter()
                .map(|(unit, amount)| BudgetValue { unit, amount })
                .collect(),
        )?;
        self.touched
            .ledgers
            .insert((org_id.to_owned(), grant_id.to_owned()));
        let held = Reservation {
            id: stored.reservation.id.clone(),
            mode: stored.reservation.mode,
            values: stored.held.clone(),
            label: stored.reservation.label,
        };
        let (next, disposition) = core::settle(&ledger.ledger, &held, settlement)?;
        let held_entries_empty = held_entries.is_empty();
        let still_held = BudgetValues::new(
            held_entries
                .into_iter()
                .filter(|(unit, _)| named.iter().all(|(other, _)| other != unit))
                .map(|(unit, amount)| BudgetValue { unit, amount })
                .collect(),
        )?;
        match &stored.owner {
            ReservationOwner::Attempt {
                action_id,
                attempt_id,
            } => {
                let receipt: ActionReceipt = records::select_one(
                    connection,
                    &[
                        ("action_id", records::text(action_id)),
                        ("attempt_id", records::text(attempt_id)),
                    ],
                    "seq DESC",
                )?
                .ok_or_else(ambiguous)?;
                let recorded = budget_entries(&receipt.usage_settlement)?;
                let written = self.touched.receipts.contains(&(
                    action_id.as_str().to_owned(),
                    attempt_id.as_str().to_owned(),
                ));
                if !written
                    || receipt.outcome_state == OutcomeState::Unknown
                    || receipt.reservation_disposition != disposition
                    || named.iter().any(|entry| !recorded.contains(entry))
                {
                    return Err(ambiguous());
                }
            }
            ReservationOwner::ChildGrant { .. } => return Err(ambiguous()),
            ReservationOwner::Inference { inference_id } => {
                if !held_entries_empty && budget_entries(&still_held)?.is_empty() {
                    inference::mark_settled(connection, inference_id, now)?;
                }
            }
        }
        if let Some((_, actual)) = named.iter().find(|(unit, _)| unit == "operations") {
            self.settle_org(
                &stored.org_id,
                reservation_id,
                stored.held.get("operations"),
                *actual,
            )?;
        }
        let changed = connection.execute(
            "UPDATE reservations SET held = ?1, settled = ?4, row_version = row_version + 1 \
             WHERE reservation_id = ?2 AND row_version = ?3",
            params![
                encode_values(&still_held)?,
                reservation_id.as_str(),
                integer(stored.row_version)?,
                encode_values(&settled_units)?,
            ],
        )?;
        if changed != 1 {
            return Err(StoreError::Reason(ReasonCode::StaleStateVersion));
        }
        write_ledger(
            connection,
            org_id,
            grant_id,
            &ledger,
            ledger.grant_version,
            &next,
        )?;
        self.settle_rotations(&stored.grant_id, &held, settlement, now)?;
        Ok(disposition)
    }
}
