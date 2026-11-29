//! Pure integer budget reservation and settlement arithmetic.
//!
//! Run `cargo test -p task-runtime-core budget` to verify reservation and settlement behavior.

use crate::ids::Id;
use crate::reason::ReasonCode;
pub use crate::records::action_receipt::ReservationDisposition;
use crate::records::grant::BudgetValues;
pub use crate::records::policy::BudgetMode;

/// A local ledger of budget limits, reservations, and settled usage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ledger {
    /// The maximum amount available for each unit.
    pub limits: BudgetValues,
    /// The amount reserved for in-flight work.
    pub reserved: BudgetValues,
    /// The amount settled as used.
    pub settled: BudgetValues,
}

impl Ledger {
    /// Returns the remaining amount for a unit, never below zero.
    pub fn available(&self, unit: &str) -> u64 {
        self.limits
            .get(unit)
            .saturating_sub(self.reserved.get(unit))
            .saturating_sub(self.settled.get(unit))
    }
}

/// The inputs required to reserve a budget amount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReservationRequest {
    /// The selected budget mode.
    pub mode: BudgetMode,
    /// The amount to reserve for each unit.
    pub values: BudgetValues,
    /// Whether the provider enforces the requested hard bound.
    pub enforceable_bound: bool,
    /// Whether estimate mode was explicitly enabled.
    pub estimate_opted_in: bool,
}

/// A committed reservation returned by [`reserve`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reservation {
    /// The storage identifier, when one has been assigned.
    pub id: Option<Id>,
    /// The selected budget mode.
    pub mode: BudgetMode,
    /// The reserved amount for each unit.
    pub values: BudgetValues,
    /// The operator-visible reservation label.
    pub label: &'static str,
}

/// A settled amount, or an outcome whose cost is not yet known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Settlement {
    /// Authoritative usage for each unit.
    Known(BudgetValues),
    /// No authoritative usage is available yet.
    Unknown,
}

/// Reserves a budget amount without changing the caller's ledger.
pub fn reserve(
    ledger: &Ledger,
    request: &ReservationRequest,
) -> Result<(Ledger, Reservation), ReasonCode> {
    if request.mode == BudgetMode::HardCap && !request.enforceable_bound {
        return Err(ReasonCode::UsageBoundUnenforceable);
    }
    if request.mode == BudgetMode::Estimate && !request.estimate_opted_in {
        return Err(ReasonCode::BudgetUnavailable);
    }
    if ledger.limits.entries().iter().any(|limit| {
        !request
            .values
            .entries()
            .iter()
            .any(|value| value.unit == limit.unit)
    }) {
        return Err(ReasonCode::PriceUnknown);
    }
    if request
        .values
        .entries()
        .iter()
        .any(|value| value.amount > ledger.available(&value.unit))
    {
        return Err(ReasonCode::BudgetUnavailable);
    }

    let next = Ledger {
        limits: ledger.limits.clone(),
        reserved: add_values(&ledger.reserved, &request.values)?,
        settled: ledger.settled.clone(),
    };
    let label = match request.mode {
        BudgetMode::HardCap => "maximum",
        BudgetMode::Estimate => "provisional",
    };
    Ok((
        next,
        Reservation {
            id: None,
            mode: request.mode,
            values: request.values.clone(),
            label,
        },
    ))
}

/// Settles a reservation without reducing a known amount to fit its reservation.
pub fn settle(
    ledger: &Ledger,
    reservation: &Reservation,
    settlement: &Settlement,
) -> Result<(Ledger, ReservationDisposition), ReasonCode> {
    let Settlement::Known(known) = settlement else {
        return Ok((ledger.clone(), ReservationDisposition::Unknown));
    };

    // `resolved` is what the reservation covers and the settlement names, `extra` what the
    // settlement names that the reservation never covered, and `held_over` the reserved units the
    // settlement omits. The disposition rows are tried in order and the first match wins.
    let covers = |unit: &str| {
        reservation
            .values
            .entries()
            .iter()
            .any(|reserved| reserved.unit == unit)
    };
    let resolved_known = BudgetValues::from_preserved_entries(
        known
            .entries()
            .iter()
            .filter(|value| covers(&value.unit))
            .cloned()
            .collect(),
    );
    let extra_known = BudgetValues::from_preserved_entries(
        known
            .entries()
            .iter()
            .filter(|value| !covers(&value.unit))
            .cloned()
            .collect(),
    );

    // Row 2: usage beyond the reservation, either over a covered unit or on a unit never reserved.
    let overage = resolved_known
        .entries()
        .iter()
        .any(|value| value.amount > reservation.values.get(&value.unit))
        || extra_known.entries().iter().any(|value| value.amount > 0);

    // Row 3: no covered unit named and nothing charged elsewhere confirms neither a charge nor its
    // absence, so the reservation stands and the ledger does not move.
    if resolved_known.entries().is_empty()
        && extra_known.entries().iter().all(|value| value.amount == 0)
    {
        return Ok((ledger.clone(), ReservationDisposition::Held));
    }

    // Only units the settlement resolves release their reservation; omitted units stay held.
    let covered_reservation = BudgetValues::from_preserved_entries(
        reservation
            .values
            .entries()
            .iter()
            .filter(|reserved| {
                resolved_known
                    .entries()
                    .iter()
                    .any(|value| value.unit == reserved.unit)
            })
            .cloned()
            .collect(),
    );
    // Every named unit is recorded, whether or not the reservation covered it. A zero amount adds
    // nothing, and leaving it out keeps confirmed-zero units from consuming the entry bound, which
    // is what `subtract_values` does on the release side.
    let charged = BudgetValues::from_preserved_entries(
        known
            .entries()
            .iter()
            .filter(|value| value.amount > 0)
            .cloned()
            .collect(),
    );
    let next = Ledger {
        limits: ledger.limits.clone(),
        reserved: subtract_values(&ledger.reserved, &covered_reservation),
        settled: add_values(&ledger.settled, &charged)?,
    };

    let held_over_is_empty =
        covered_reservation.entries().len() == reservation.values.entries().len();
    let disposition = if overage {
        ReservationDisposition::Overage
    } else if held_over_is_empty && known.entries().iter().all(|value| value.amount == 0) {
        // Row 4: every reserved unit confirmed, nothing charged.
        ReservationDisposition::Released
    } else {
        // Row 5: partly resolved, either a charge below the reservation or an omitted unit.
        ReservationDisposition::Partial
    };
    Ok((next, disposition))
}

fn add_values(left: &BudgetValues, right: &BudgetValues) -> Result<BudgetValues, ReasonCode> {
    let mut values = left.entries().to_vec();
    for value in right.entries() {
        if let Some(existing) = values.iter_mut().find(|entry| entry.unit == value.unit) {
            existing.amount = existing
                .amount
                .checked_add(value.amount)
                .ok_or(ReasonCode::InputAmbiguous)?;
        } else {
            values.push(value.clone());
        }
    }
    BudgetValues::new(values)
}

fn subtract_values(left: &BudgetValues, right: &BudgetValues) -> BudgetValues {
    let mut values = left.entries().to_vec();
    for value in right.entries() {
        if let Some(existing) = values.iter_mut().find(|entry| entry.unit == value.unit) {
            existing.amount = existing.amount.saturating_sub(value.amount);
        }
    }
    values.retain(|value| value.amount != 0);
    BudgetValues::from_preserved_entries(values)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::grant::BudgetValue;
    use proptest::prop_assert_eq;

    #[test]
    fn constructor_sorts_and_get_scans_budget_units() {
        let values = BudgetValues::new(vec![
            BudgetValue {
                unit: "tokens".into(),
                amount: 9,
            },
            BudgetValue {
                unit: "operations".into(),
                amount: 4,
            },
        ])
        .unwrap();

        assert_eq!(values.get("operations"), 4);
        assert_eq!(values.get("missing"), 0);
        assert_eq!(
            serde_json::to_string(&values).unwrap(),
            r#"[{"unit":"operations","amount":4},{"unit":"tokens","amount":9}]"#
        );
    }

    #[test]
    fn deserialization_preserves_unsorted_wire_order() {
        let wire = r#"[{"unit":"tokens","amount":9},{"unit":"operations","amount":4}]"#;
        let values: BudgetValues = serde_json::from_str(wire).unwrap();

        assert_eq!(serde_json::to_string(&values).unwrap(), wire);
    }

    #[test]
    fn duplicate_units_are_rejected() {
        let wire = r#"[{"unit":"tokens","amount":9},{"unit":"tokens","amount":4}]"#;

        assert!(serde_json::from_str::<BudgetValues>(wire)
            .unwrap_err()
            .to_string()
            .contains("INPUT_AMBIGUOUS"));
    }

    #[test]
    fn settling_a_new_unit_over_the_bound_returns_input_ambiguous() {
        let settled = BudgetValues::new(
            (0..64)
                .map(|index| BudgetValue {
                    unit: format!("unit-{index:02}"),
                    amount: 1,
                })
                .collect(),
        )
        .unwrap();
        let ledger = Ledger {
            limits: BudgetValues::new(Vec::new()).unwrap(),
            reserved: one_value("extra", 1),
            settled,
        };
        let reservation = Reservation {
            id: None,
            mode: BudgetMode::HardCap,
            values: one_value("extra", 1),
            label: "maximum",
        };

        assert_eq!(
            settle(
                &ledger,
                &reservation,
                &Settlement::Known(one_value("extra", 1)),
            ),
            Err(ReasonCode::InputAmbiguous)
        );
    }

    #[test]
    fn hard_cap_requires_enforceable_bounds_and_known_prices() {
        let ledger = Ledger {
            limits: one_value("operations", 4),
            ..empty_ledger()
        };

        let request = ReservationRequest {
            mode: BudgetMode::HardCap,
            values: BudgetValues::new(Vec::new()).unwrap(),
            enforceable_bound: false,
            estimate_opted_in: false,
        };
        assert_eq!(
            reserve(&ledger, &request),
            Err(ReasonCode::UsageBoundUnenforceable)
        );

        let request = ReservationRequest {
            enforceable_bound: true,
            ..request
        };
        assert_eq!(reserve(&ledger, &request), Err(ReasonCode::PriceUnknown));
    }

    #[test]
    fn estimate_requires_opt_in_and_is_provisional() {
        let ledger = ledger_with_limit();
        let request = ReservationRequest {
            mode: BudgetMode::Estimate,
            values: one_value("operations", 2),
            enforceable_bound: false,
            estimate_opted_in: false,
        };
        assert_eq!(
            reserve(&ledger, &request),
            Err(ReasonCode::BudgetUnavailable)
        );

        let request = ReservationRequest {
            estimate_opted_in: true,
            ..request
        };
        let (_, reservation) = reserve(&ledger, &request).unwrap();
        assert_eq!(reservation.label, "provisional");
    }

    #[test]
    fn sequential_reservations_cannot_oversubscribe() {
        let start_ledger = Ledger {
            limits: one_value("operations", 4),
            ..empty_ledger()
        };
        let request = ReservationRequest {
            mode: BudgetMode::HardCap,
            values: one_value("operations", 3),
            enforceable_bound: true,
            estimate_opted_in: false,
        };

        let (chained_ledger, _) = reserve(&start_ledger, &request).unwrap();
        let (same_start_ledger, _) = reserve(&start_ledger, &request).unwrap();
        assert_eq!(same_start_ledger.reserved.get("operations"), 3);
        assert_eq!(
            reserve(&chained_ledger, &request),
            Err(ReasonCode::BudgetUnavailable)
        );
    }

    #[test]
    fn row_2_covered_unit_over_its_reservation_is_overage() {
        let ledger = Ledger {
            limits: one_value("operations", 4),
            ..empty_ledger()
        };
        let request = ReservationRequest {
            mode: BudgetMode::HardCap,
            values: one_value("operations", 2),
            enforceable_bound: true,
            estimate_opted_in: false,
        };
        let (ledger, reservation) = reserve(&ledger, &request).unwrap();
        let (ledger, disposition) = settle(
            &ledger,
            &reservation,
            &Settlement::Known(one_value("operations", 5)),
        )
        .unwrap();

        assert_eq!(disposition, ReservationDisposition::Overage);
        assert_eq!(ledger.reserved.get("operations"), 0);
        assert_eq!(ledger.settled.get("operations"), 5);
        assert_eq!(ledger.available("operations"), 0);
    }

    #[test]
    fn row_4_and_5_zero_is_released_and_any_charge_is_partial() {
        let start_ledger = ledger_with_limit();
        let request = ReservationRequest {
            mode: BudgetMode::HardCap,
            values: one_value("operations", 4),
            enforceable_bound: true,
            estimate_opted_in: false,
        };
        let (ledger, reservation) = reserve(&start_ledger, &request).unwrap();

        let (_, partial) = settle(
            &ledger,
            &reservation,
            &Settlement::Known(one_value("operations", 2)),
        )
        .unwrap();
        assert_eq!(partial, ReservationDisposition::Partial);

        let (_, full) = settle(
            &ledger,
            &reservation,
            &Settlement::Known(one_value("operations", 4)),
        )
        .unwrap();
        assert_eq!(full, ReservationDisposition::Partial);

        let (_, zero) = settle(
            &ledger,
            &reservation,
            &Settlement::Known(one_value("operations", 0)),
        )
        .unwrap();
        assert_eq!(zero, ReservationDisposition::Released);
    }

    #[test]
    fn row_1_unknown_settlement_leaves_the_ledger_untouched() {
        let ledger = Ledger {
            limits: one_value("operations", 4),
            ..empty_ledger()
        };
        let request = ReservationRequest {
            mode: BudgetMode::HardCap,
            values: one_value("operations", 2),
            enforceable_bound: true,
            estimate_opted_in: false,
        };
        let (ledger, reservation) = reserve(&ledger, &request).unwrap();
        let (ledger_after, disposition) =
            settle(&ledger, &reservation, &Settlement::Unknown).unwrap();

        assert_eq!(disposition, ReservationDisposition::Unknown);
        assert_eq!(ledger_after, ledger);
    }

    #[test]
    fn row_5_omitted_reserved_unit_stays_held_and_reports_partial() {
        let ledger = Ledger {
            limits: BudgetValues::new(vec![
                BudgetValue {
                    unit: "operations".into(),
                    amount: 4,
                },
                BudgetValue {
                    unit: "tokens".into(),
                    amount: 100,
                },
            ])
            .unwrap(),
            ..empty_ledger()
        };
        let request = ReservationRequest {
            mode: BudgetMode::HardCap,
            values: ledger.limits.clone(),
            enforceable_bound: true,
            estimate_opted_in: false,
        };
        let (ledger, reservation) = reserve(&ledger, &request).unwrap();

        let (after_partial, partial) = settle(
            &ledger,
            &reservation,
            &Settlement::Known(one_value("operations", 4)),
        )
        .unwrap();
        assert_eq!(partial, ReservationDisposition::Partial);
        assert_eq!(after_partial.reserved.get("operations"), 0);
        assert_eq!(after_partial.reserved.get("tokens"), 100);
        assert_eq!(after_partial.settled.get("operations"), 4);
        assert_eq!(after_partial.settled.get("tokens"), 0);
    }

    /// Row 2, second trigger: a unit the reservation never covered, charged above zero.
    #[test]
    fn row_2_unreserved_charge_is_recorded_as_overage() {
        let ledger = ledger_with_limit();
        let request = ReservationRequest {
            mode: BudgetMode::HardCap,
            values: one_value("operations", 4),
            enforceable_bound: true,
            estimate_opted_in: false,
        };
        let (ledger, reservation) = reserve(&ledger, &request).unwrap();

        let (after, disposition) = settle(
            &ledger,
            &reservation,
            &Settlement::Known(
                BudgetValues::new(vec![
                    BudgetValue {
                        unit: "operations".into(),
                        amount: 4,
                    },
                    BudgetValue {
                        unit: "requests".into(),
                        amount: 9,
                    },
                ])
                .unwrap(),
            ),
        )
        .unwrap();

        assert_eq!(disposition, ReservationDisposition::Overage);
        assert_eq!(after.settled.get("operations"), 4);
        // The unreserved charge is kept in full: a known cost is never discarded.
        assert_eq!(after.settled.get("requests"), 9);
        // A unit with no limit has no budget left once it is charged, which blocks later admission.
        assert_eq!(after.available("requests"), 0);
    }

    /// Row 3: only unreserved units, all at zero, confirms neither a charge nor its absence.
    #[test]
    fn row_3_unreserved_zero_settlement_changes_nothing() {
        let ledger = ledger_with_limit();
        let request = ReservationRequest {
            mode: BudgetMode::HardCap,
            values: one_value("operations", 4),
            enforceable_bound: true,
            estimate_opted_in: false,
        };
        let (ledger, reservation) = reserve(&ledger, &request).unwrap();

        let (after, disposition) = settle(
            &ledger,
            &reservation,
            &Settlement::Known(one_value("requests", 0)),
        )
        .unwrap();

        assert_eq!(disposition, ReservationDisposition::Held);
        assert_eq!(after, ledger);
    }

    /// Invariant: a unit outside the reservation still reaches `settled` with its full amount,
    /// and a reserved unit the settlement omits keeps its reservation.
    #[test]
    fn settlement_records_every_named_unit_and_holds_every_omitted_one() {
        let ledger = Ledger {
            limits: BudgetValues::new(vec![
                BudgetValue {
                    unit: "operations".into(),
                    amount: 4,
                },
                BudgetValue {
                    unit: "tokens".into(),
                    amount: 100,
                },
            ])
            .unwrap(),
            ..empty_ledger()
        };
        let request = ReservationRequest {
            mode: BudgetMode::HardCap,
            values: ledger.limits.clone(),
            enforceable_bound: true,
            estimate_opted_in: false,
        };
        let (ledger, reservation) = reserve(&ledger, &request).unwrap();

        let (after, _) = settle(
            &ledger,
            &reservation,
            &Settlement::Known(
                BudgetValues::new(vec![
                    BudgetValue {
                        unit: "operations".into(),
                        amount: 1,
                    },
                    BudgetValue {
                        unit: "requests".into(),
                        amount: 7,
                    },
                ])
                .unwrap(),
            ),
        )
        .unwrap();

        // Named, reserved.
        assert_eq!(after.settled.get("operations"), 1);
        assert_eq!(after.reserved.get("operations"), 0);
        // Named, never reserved.
        assert_eq!(after.settled.get("requests"), 7);
        // Omitted: its reservation is untouched and nothing is settled against it.
        assert_eq!(after.reserved.get("tokens"), 100);
        assert_eq!(after.settled.get("tokens"), 0);
    }

    #[test]
    fn released_zero_units_do_not_consume_the_entry_bound() {
        let held = BudgetValues::new(
            (0..64)
                .map(|index| BudgetValue {
                    unit: format!("unit-{index:02}"),
                    amount: 1,
                })
                .collect(),
        )
        .unwrap();
        let zero = BudgetValues::new(
            (0..64)
                .map(|index| BudgetValue {
                    unit: format!("unit-{index:02}"),
                    amount: 0,
                })
                .collect(),
        )
        .unwrap();
        let ledger = Ledger {
            limits: one_value("next", 1),
            reserved: held.clone(),
            settled: BudgetValues::new(Vec::new()).unwrap(),
        };
        let reservation = Reservation {
            id: None,
            mode: BudgetMode::HardCap,
            values: held,
            label: "maximum",
        };

        let (released, disposition) =
            settle(&ledger, &reservation, &Settlement::Known(zero)).unwrap();
        assert_eq!(disposition, ReservationDisposition::Released);
        assert!(released.reserved.entries().is_empty());

        let request = ReservationRequest {
            mode: BudgetMode::HardCap,
            values: one_value("next", 1),
            enforceable_bound: true,
            estimate_opted_in: false,
        };
        assert!(reserve(&released, &request).is_ok());
    }

    #[test]
    fn budget_arithmetic_sweeps_boundary_values() {
        const AMOUNTS: [u64; 6] = [0, 1, 2, 8, u64::MAX - 1, u64::MAX];

        proptest::proptest!(|(limit_index in 0usize..AMOUNTS.len(),
                              reserved_index in 0usize..AMOUNTS.len(),
                              settled_index in 0usize..AMOUNTS.len(),
                              known_index in 0usize..AMOUNTS.len(),
                              request_index in 0usize..AMOUNTS.len())| {
            let limit = AMOUNTS[limit_index];
            let reserved = AMOUNTS[reserved_index];
            let settled = AMOUNTS[settled_index];
            let known = AMOUNTS[known_index];
            let request_amount = AMOUNTS[request_index];
            let ledger = Ledger {
                limits: one_value("operations", limit),
                reserved: one_value("operations", reserved),
                settled: one_value("operations", settled),
            };
            let reservation = Reservation {
                id: None,
                mode: BudgetMode::HardCap,
                values: one_value("operations", known),
                label: "maximum",
            };
            let result = settle(
                &ledger,
                &reservation,
                &Settlement::Known(one_value("operations", known)),
            );
            if let Some(expected_settled) = settled.checked_add(known) {
                let (after, disposition) = result.unwrap();
                prop_assert_eq!(after.settled.get("operations"), expected_settled);
                prop_assert_eq!(
                    after.reserved.get("operations"),
                    reserved.saturating_sub(known)
                );
                prop_assert_eq!(
                    disposition,
                    if known > 0 {
                        ReservationDisposition::Partial
                    } else {
                        ReservationDisposition::Released
                    }
                );
            } else {
                prop_assert_eq!(result, Err(ReasonCode::InputAmbiguous));
            }

            let request = ReservationRequest {
                mode: BudgetMode::HardCap,
                values: one_value("operations", request_amount),
                enforceable_bound: true,
                estimate_opted_in: false,
            };
            if let Ok((reserved_ledger, reserved_request)) = reserve(&ledger, &request) {
                prop_assert_eq!(
                    reserved_ledger.reserved.get("operations"),
                    reserved.checked_add(request_amount).unwrap()
                );
                let first = settle(
                    &reserved_ledger,
                    &reserved_request,
                    &Settlement::Known(one_value("operations", known)),
                );
                if let Some(first_total) = settled.checked_add(known) {
                    let (settled_ledger, _) = first.unwrap();
                    prop_assert_eq!(settled_ledger.settled.get("operations"), first_total);
                    let second = settle(
                        &settled_ledger,
                        &reserved_request,
                        &Settlement::Known(one_value("operations", known)),
                    );
                    if let Some(second_total) = first_total.checked_add(known) {
                        prop_assert_eq!(
                            second.unwrap().0.settled.get("operations"),
                            second_total
                        );
                    } else {
                        prop_assert_eq!(second, Err(ReasonCode::InputAmbiguous));
                    }
                } else {
                    prop_assert_eq!(first, Err(ReasonCode::InputAmbiguous));
                }
            }

            // The arithmetic oracle is a temporary checked-add to `+` or `max`, or
            // `saturating_sub` to `-`, substitution. Each change must fail this test.
            let saturated_ledger = Ledger {
                limits: one_value("operations", u64::MAX),
                reserved: one_value("operations", 0),
                settled: one_value("operations", u64::MAX),
            };
            let saturated_reservation = Reservation {
                id: None,
                mode: BudgetMode::HardCap,
                values: one_value("operations", u64::MAX),
                label: "maximum",
            };
            prop_assert_eq!(
                settle(
                    &saturated_ledger,
                    &saturated_reservation,
                    &Settlement::Known(one_value("operations", 1)),
                ),
                Err(ReasonCode::InputAmbiguous)
            );
        });
    }

    fn empty_ledger() -> Ledger {
        Ledger {
            limits: BudgetValues::new(Vec::new()).unwrap(),
            reserved: BudgetValues::new(Vec::new()).unwrap(),
            settled: BudgetValues::new(Vec::new()).unwrap(),
        }
    }

    fn ledger_with_limit() -> Ledger {
        Ledger {
            limits: one_value("operations", 4),
            ..empty_ledger()
        }
    }

    fn one_value(unit: &str, amount: u64) -> BudgetValues {
        BudgetValues::new(vec![BudgetValue {
            unit: unit.into(),
            amount,
        }])
        .unwrap()
    }
}
