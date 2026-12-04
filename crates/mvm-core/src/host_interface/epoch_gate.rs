//! The one decision on whether an execution epoch may act for its unit.
//!
//! The gate is keyed by unit. Each unit's current epoch is read from the
//! durable record, the workload ledger the policy coordinator alone writes, so
//! replacing one unit fences its old epoch for every service that asks and
//! leaves every other unit as it was. What an epoch may do depends on the
//! operation it asks for, and anything not listed is refused. Only the current
//! epoch of a unit may act, and not once it is fenced. A standby is numbered
//! above its unit's current epoch and never acts until the record names it
//! current; before that it may read cells, signal its own liveness and, if it
//! promotes itself, receive the supervision report and, once the current epoch
//! is fenced, order its own promotion. A quarantined unit is refused everything.

use std::{collections::BTreeMap, path::Path};

use super::{
    ExecutionEpoch,
    error::{Denial, HostInterfaceError},
    workload::{Standby, WorkloadEntry, WorkloadLedger},
};

/// What an epoch asks to do for its unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpochOperation {
    /// Anything only the unit's running copy may do.
    Act,
    /// Read the unit's state cells, as its running copy or its standby.
    ReadCell,
    /// A standby reporting that it is alive.
    SignalStandbyLiveness,
    /// A self-promoting standby being told how the current copy is supervised.
    ReceiveSupervisionReport,
    /// A self-promoting standby ordering itself current after a fence.
    OrderOwnPromotion,
}

/// Per-unit epoch gate over the durable record, plus a per-unit command
/// sequence that must rise strictly, so a replayed or reordered command from
/// either side of a partition is refused.
#[derive(Debug, Clone, Default)]
pub struct CommandGate {
    record: WorkloadLedger,
    last_seq: BTreeMap<String, u64>,
}

impl CommandGate {
    pub fn new(record: WorkloadLedger) -> Self {
        Self {
            record,
            last_seq: BTreeMap::new(),
        }
    }

    /// The gate over the record as committed on `home`. A malformed record,
    /// a zero epoch in it or an unresolved commit fails closed.
    pub fn load_at(home: &Path) -> Result<Self, HostInterfaceError> {
        WorkloadLedger::load_at(home).map(Self::new)
    }

    /// The unit's current epoch according to the durable record.
    pub fn current(&self, unit: &str) -> ExecutionEpoch {
        self.record.entry(unit).epoch
    }

    /// May `epoch` act for `unit`? Returns the current epoch when it may.
    pub fn admit(&self, unit: &str, epoch: ExecutionEpoch) -> Result<ExecutionEpoch, Denial> {
        self.admit_for(unit, epoch, EpochOperation::Act)
    }

    /// May `epoch` do `op` for `unit`? The number returned is the unit's
    /// current epoch, which is not the caller's when a standby is allowed: never
    /// use it to bind the caller.
    pub fn admit_for(
        &self,
        unit: &str,
        epoch: ExecutionEpoch,
        op: EpochOperation,
    ) -> Result<ExecutionEpoch, Denial> {
        decide(unit, self.record.entry(unit), epoch, op)
    }

    /// Admit a command: the epoch must pass [`Self::admit`] and `seq` must be
    /// greater than every sequence number accepted before for this unit.
    pub fn accept(&mut self, unit: &str, epoch: ExecutionEpoch, seq: u64) -> Result<(), Denial> {
        self.admit(unit, epoch)?;
        let last = self.last_seq.get(unit).copied().unwrap_or(0);
        if seq <= last {
            return Err(Denial::ReplayedCommand { got: seq, last });
        }
        self.last_seq.insert(unit.to_owned(), seq);
        Ok(())
    }
}

/// The gate's rule for one unit's record entry.
pub(super) fn decide(
    unit: &str,
    entry: WorkloadEntry,
    epoch: ExecutionEpoch,
    op: EpochOperation,
) -> Result<ExecutionEpoch, Denial> {
    use EpochOperation::{
        Act, OrderOwnPromotion, ReadCell, ReceiveSupervisionReport, SignalStandbyLiveness,
    };
    if entry.quarantined {
        return Err(Denial::WorkloadQuarantined(unit.to_owned()));
    }
    let (got, current) = (epoch.get(), entry.epoch.get());
    let standby = admitted_standby(entry).filter(|s| s.epoch == epoch);
    match (admit_at(entry.epoch, epoch), standby, op) {
        (Ok(_), _, _) if entry.fenced => Err(Denial::EpochFenced(got)),
        (Ok(now), _, Act | ReadCell) => Ok(now),
        (Ok(_), _, SignalStandbyLiveness | ReceiveSupervisionReport | OrderOwnPromotion) => {
            Err(Denial::NotStandby(got))
        }
        (Err(_), Some(_), ReadCell | SignalStandbyLiveness) => Ok(entry.epoch),
        (Err(_), Some(s), ReceiveSupervisionReport) if s.self_promotes => Ok(entry.epoch),
        (Err(_), Some(s), OrderOwnPromotion) if s.self_promotes && entry.fenced => Ok(entry.epoch),
        (Err(_), Some(s), OrderOwnPromotion) if s.self_promotes => Err(Denial::NotFenced(current)),
        (Err(refusal), _, _) => Err(refusal),
    }
}

/// The recorded standby, if it is numbered above the current epoch. Any other
/// record names no standby.
pub(super) fn admitted_standby(entry: WorkloadEntry) -> Option<Standby> {
    entry.standby.filter(|s| s.epoch > entry.epoch)
}

/// The epoch half of the gate's rule, for a verifier that is handed its
/// unit's current epoch rather than the record: only `current` passes, an
/// older epoch is stale and a newer one is not yet promoted. Whoever supplies
/// `current` is responsible for having read it from the gate.
pub fn admit_at(current: ExecutionEpoch, epoch: ExecutionEpoch) -> Result<ExecutionEpoch, Denial> {
    let (got, now) = (epoch.get(), current.get());
    if epoch < current {
        return Err(Denial::StaleEpoch { got, current: now });
    }
    if epoch > current {
        return Err(Denial::EpochNotPromoted { got, current: now });
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn epoch(n: u64) -> ExecutionEpoch {
        ExecutionEpoch::new(n).unwrap()
    }

    fn replaced(units: &[&str]) -> WorkloadLedger {
        let mut ledger = WorkloadLedger::default();
        for unit in units {
            ledger.replace(unit).unwrap();
        }
        ledger
    }

    #[test]
    fn replacing_one_unit_fences_only_that_unit() {
        let gate = CommandGate::new(replaced(&["a"]));
        assert_eq!(gate.current("a"), epoch(2));
        assert_eq!(
            gate.admit("a", epoch(1)),
            Err(Denial::StaleEpoch { got: 1, current: 2 })
        );
        assert_eq!(gate.admit("a", epoch(2)), Ok(epoch(2)));
        assert_eq!(
            gate.admit("b", epoch(1)),
            Ok(epoch(1)),
            "bystander unaffected"
        );
    }

    #[test]
    fn an_epoch_numbered_above_the_current_one_is_refused_until_promoted() {
        let gate = CommandGate::new(WorkloadLedger::default());
        assert_eq!(
            gate.admit("a", epoch(2)),
            Err(Denial::EpochNotPromoted { got: 2, current: 1 })
        );
        let promoted = CommandGate::new(replaced(&["a"]));
        assert_eq!(promoted.admit("a", epoch(2)), Ok(epoch(2)));
    }

    #[test]
    fn admit_at_passes_only_the_current_epoch() {
        assert_eq!(admit_at(epoch(2), epoch(2)), Ok(epoch(2)));
        assert_eq!(
            admit_at(epoch(2), epoch(1)),
            Err(Denial::StaleEpoch { got: 1, current: 2 })
        );
        assert_eq!(
            admit_at(epoch(2), epoch(3)),
            Err(Denial::EpochNotPromoted { got: 3, current: 2 })
        );
    }

    #[test]
    fn a_quarantined_unit_is_refused_even_at_its_current_epoch() {
        let mut ledger = WorkloadLedger::default();
        ledger.quarantine("a");
        let gate = CommandGate::new(ledger);
        assert_eq!(
            gate.admit("a", epoch(1)),
            Err(Denial::WorkloadQuarantined("a".into()))
        );
    }

    #[test]
    fn commands_are_sequenced_per_unit_and_refuse_replay_reorder_and_stale_epochs() {
        let mut g = CommandGate::new(replaced(&["a"]));
        assert!(g.accept("a", epoch(2), 1).is_ok());
        assert!(g.accept("a", epoch(2), 3).is_ok());
        assert_eq!(
            g.accept("a", epoch(2), 3),
            Err(Denial::ReplayedCommand { got: 3, last: 3 })
        );
        assert_eq!(
            g.accept("a", epoch(2), 2),
            Err(Denial::ReplayedCommand { got: 2, last: 3 })
        );
        assert_eq!(
            g.accept("a", epoch(1), 9),
            Err(Denial::StaleEpoch { got: 1, current: 2 })
        );
        assert!(g.accept("b", epoch(1), 1).is_ok(), "sequences are per unit");
    }

    #[test]
    fn every_epoch_and_operation_has_one_answer() {
        use EpochOperation::*;
        const OPS: [EpochOperation; 5] = [
            Act,
            ReadCell,
            SignalStandbyLiveness,
            ReceiveSupervisionReport,
            OrderOwnPromotion,
        ];
        let ledger = |standby: Option<bool>, fenced: bool, quarantined: bool| {
            let mut l = WorkloadLedger::default();
            if let Some(self_promotes) = standby {
                l.admit_standby("a", self_promotes).unwrap();
            }
            if fenced {
                l.fence("a", epoch(1)).unwrap();
            }
            if quarantined {
                l.quarantine("a");
            }
            l
        };
        let ok = || Ok(epoch(1));
        let not_standby = || Err(Denial::NotStandby(1));
        let unpromoted = |got| Err(Denial::EpochNotPromoted { got, current: 1 });
        let current = || [ok(), ok(), not_standby(), not_standby(), not_standby()];
        let other = |n| std::array::from_fn(|_| unpromoted(n));
        let fenced = || std::array::from_fn(|_| Err(Denial::EpochFenced(1)));
        let plain_standby = || [unpromoted(2), ok(), ok(), unpromoted(2), unpromoted(2)];
        let quarantined = || std::array::from_fn(|_| Err(Denial::WorkloadQuarantined("a".into())));
        type Row = [Result<ExecutionEpoch, Denial>; 5];
        let cases: [(&str, WorkloadLedger, [Row; 3]); 6] = [
            (
                "plain",
                ledger(None, false, false),
                [current(), other(2), other(3)],
            ),
            (
                "standby",
                ledger(Some(false), false, false),
                [current(), plain_standby(), other(3)],
            ),
            (
                "self-promoting standby",
                ledger(Some(true), false, false),
                [
                    current(),
                    [unpromoted(2), ok(), ok(), ok(), Err(Denial::NotFenced(1))],
                    other(3),
                ],
            ),
            (
                "fenced, standby",
                ledger(Some(false), true, false),
                [fenced(), plain_standby(), other(3)],
            ),
            (
                "fenced, self-promoting standby",
                ledger(Some(true), true, false),
                [fenced(), [unpromoted(2), ok(), ok(), ok(), ok()], other(3)],
            ),
            (
                "quarantined",
                ledger(Some(true), true, true),
                [quarantined(), quarantined(), quarantined()],
            ),
        ];
        for (name, record, rows) in cases {
            let gate = CommandGate::new(record);
            for (n, row) in (1..).zip(rows) {
                for (op, want) in OPS.into_iter().zip(row) {
                    assert_eq!(
                        gate.admit_for("a", epoch(n), op),
                        want,
                        "{name}: epoch {n} {op:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn after_a_replacement_the_old_epoch_is_stale_for_every_operation() {
        use EpochOperation::*;
        let mut ledger = replaced(&["a"]);
        ledger.admit_standby("a", true).unwrap();
        for fenced in [false, true] {
            if fenced {
                ledger.fence("a", epoch(2)).unwrap();
            }
            let gate = CommandGate::new(ledger.clone());
            for op in [
                Act,
                ReadCell,
                SignalStandbyLiveness,
                ReceiveSupervisionReport,
                OrderOwnPromotion,
            ] {
                assert_eq!(
                    gate.admit_for("a", epoch(1), op),
                    Err(Denial::StaleEpoch { got: 1, current: 2 }),
                    "fenced {fenced} {op:?}"
                );
            }
            let current = gate.admit_for("a", epoch(2), Act);
            let standby = gate.admit_for("a", epoch(3), ReadCell);
            assert_eq!(standby, Ok(epoch(2)), "fenced {fenced}");
            assert_eq!(
                current,
                if fenced {
                    Err(Denial::EpochFenced(2))
                } else {
                    Ok(epoch(2))
                }
            );
        }
    }

    #[test]
    fn a_standby_never_acts() {
        let mut ledger = WorkloadLedger::default();
        ledger.admit_standby("a", true).unwrap();
        let refused = Err(Denial::EpochNotPromoted { got: 2, current: 1 });
        assert_eq!(
            CommandGate::new(ledger.clone()).admit("a", epoch(2)),
            refused
        );
        ledger.fence("a", epoch(1)).unwrap();
        assert_eq!(CommandGate::new(ledger).admit("a", epoch(2)), refused);
    }

    #[test]
    fn a_fenced_current_epoch_is_refused_by_every_way_in() {
        let mut ledger = WorkloadLedger::default();
        ledger.fence("a", epoch(1)).unwrap();
        let refused = Denial::EpochFenced(1);
        assert_eq!(ledger.authorize("a", epoch(1)), Err(refused.clone()));
        assert_eq!(ledger.authorize_local_start("a"), Err(refused.clone()));
        let mut gate = CommandGate::new(ledger);
        assert_eq!(gate.admit("a", epoch(1)), Err(refused.clone()));
        assert_eq!(gate.accept("a", epoch(1), 1), Err(refused));
    }

    #[test]
    fn a_recorded_standby_not_above_the_current_epoch_is_no_standby() {
        for standby in [2, 3] {
            let mut ledger: WorkloadLedger = serde_json::from_str(&format!(
                r#"{{"a":{{"epoch":3,"quarantined":false,"fenced":true,"standby":{{"epoch":{standby},"self_promotes":true}}}}}}"#
            ))
            .unwrap();
            assert_eq!(
                ledger.promote("a", epoch(3), epoch(standby)),
                Err(Denial::NoStandby {
                    unit: "a".into(),
                    got: standby
                })
            );
            let gate = CommandGate::new(ledger);
            let want = if standby == 3 {
                Denial::EpochFenced(3)
            } else {
                Denial::StaleEpoch { got: 2, current: 3 }
            };
            assert_eq!(
                gate.admit_for("a", epoch(standby), EpochOperation::ReadCell),
                Err(want)
            );
        }
    }

    #[test]
    fn a_zero_or_malformed_record_fails_closed_on_load() {
        let d = tempfile::tempdir().unwrap();
        let path = super::super::workload::canonical_dir_at(d.path())
            .join(super::super::workload::LEDGER_FILE);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        for bytes in [
            r#"{"sequence":1,"workloads":{"a":{"epoch":0,"quarantined":false}}}"#,
            r#"{"sequence":1,"workloads":{"a":{"epoch":-1,"quarantined":false}}}"#,
            r#"{"sequence":1,"workloads":{"a":{"epoch":2,"quarantined":false,"x":1}}}"#,
        ] {
            std::fs::write(&path, bytes).unwrap();
            assert!(CommandGate::load_at(d.path()).is_err(), "{bytes}");
        }
        std::fs::write(
            &path,
            r#"{"sequence":1,"workloads":{"a":{"epoch":2,"quarantined":false}}}"#,
        )
        .unwrap();
        assert_eq!(
            CommandGate::load_at(d.path()).unwrap().current("a"),
            epoch(2)
        );
    }
}
