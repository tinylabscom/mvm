//! Host-held liveness deadlines.
//!
//! A unit whose admitted topology declares a liveness period has one deadline
//! on the host. An explicit liveness signal from the unit's current epoch, as
//! the epoch gate decides it, resets the deadline to one period from now. A
//! pass the host runs on a timer, [`LivenessDeadlines::expire`], fences every
//! unit whose deadline has passed, and [`LivenessDeadlines::expire_unit`] does
//! the same for one unit, for the host process that owns it. It commits to the
//! workload ledger, the record the gate reads, so every service that asks the
//! gate refuses the watched epoch from then on: a fence for a unit holding a
//! standby, which keeps the standby and makes no other epoch current, and a
//! replacement of the epoch otherwise, or when the ledger will not take the
//! fence. It then writes `liveness.epoch_replaced` to the tenant's chain.
//! Expiry fences and reports; it starts, promotes and selects nothing.
//!
//! The deadlines live in one file per tenant under `<mvm_home>/liveness`,
//! as absolute times, so a restarted host process keeps every deadline that
//! was running rather than starting it again: a host process that keeps
//! restarting can never postpone an expiry. The supervisor arms a deadline
//! before the guest runs, without waiting for a signal. The file holds a
//! deadline only for a unit the tenant's admitted topology declares a period
//! for, at most [`MAX_LIVENESS_UNITS`] of them.
//!
//! The deadline is compared with the injected wall clock, so it can be kept
//! across a restart. A forward step or a suspend expires early, which fences
//! in the safe direction; an owner that saw the host suspended records it in
//! the expiry entry. A clock found behind the last signal or arming time
//! counts as expired, so a backward step delays an expiry by less than one
//! period.
//!
//! Every signal and every pass holds the tenant's lock from before it asks the
//! gate until its write is durable, so a signal and an expiry of the same
//! tenant never interleave and two passes never both commit. The commit is
//! conditional on the watched epoch, so it cannot happen twice even so. An
//! expiry is recorded as in progress before the commit and the deadline is
//! removed after the chain entry, so a pass interrupted in between finishes
//! the report on the next pass; the entry is written at least once.
//!
//! Refused signals are written to the tenant's chain. Accepted ones are not.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use mvm_contract::plan::topology::Topology;
use mvm_contract::plan::topology::requirements::MAX_LIVENESS_UNITS;
use mvm_contract::protocol::mailbox::ExecutionEpoch;
use mvm_contract::timestamp::UtcTimestamp;
use mvm_core::atomic_io::{self, FileLock};
use mvm_core::host_interface::Denial;
use mvm_core::host_interface::epoch_gate::{CommandGate, admitted_standby};
use mvm_core::host_interface::workload::{WorkloadChange, WorkloadEntry, WorkloadLedger};
use mvm_core::plan::{TenantId, WorkloadId};
use mvm_core::protocol::lifecycle_audit::{LifecycleEvent, LifecycleLabel, LifecycleLabels};
use mvm_core::time::Clock;
use serde::{Deserialize, Serialize};

use crate::audit::emitter::AuditEmitter;
use crate::audit::refusal::RefusalAudit;
use crate::containment::WorkloadAuthority;

/// Chain event for a deadline that passed and fenced its epoch.
pub const LIVENESS_EPOCH_REPLACED_EVENT: &str = "liveness.epoch_replaced";
/// Label on a `liveness.epoch_replaced` entry whose owner saw the wall clock
/// run ahead of the monotonic clock while it waited: how far, in
/// milliseconds. A host suspend, or a forward step of the wall clock.
pub const HOST_SUSPENDED_MS_LABEL: &str = "host_suspended_ms";
/// Chain event for a refused liveness signal.
pub const LIVENESS_SIGNAL_REFUSED_EVENT: &str = LifecycleEvent::LivenessSignalRefused.as_str();

/// The largest deadline file this host reads: [`MAX_LIVENESS_UNITS`] records
/// with room for long unit names.
const MAX_FILE_BYTES: u64 = 256 * 1024;

/// A liveness signal the host refused. The returned error's root cause, so a
/// caller can `downcast_ref` it even when the refusal's audit write failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LivenessRefusal {
    #[error("no admitted topology of this tenant declares a liveness period for unit {}", .unit.0)]
    NoPeriod { unit: WorkloadId },
    #[error("unit {} may not signal: {denial}", .unit.0)]
    Epoch { unit: WorkloadId, denial: Denial },
    #[error("the liveness deadline of unit {} has passed", .unit.0)]
    DeadlinePassed { unit: WorkloadId },
}

/// Who is signalling. The unit and epoch are the ones the caller's channel
/// was admitted under.
#[derive(Debug, Clone, Copy)]
pub struct LivenessCaller<'a> {
    pub tenant: &'a TenantId,
    pub unit: &'a WorkloadId,
    pub epoch: ExecutionEpoch,
}

/// A deadline that passed and the epoch it fenced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expiry {
    pub tenant: TenantId,
    pub unit: WorkloadId,
    /// The epoch the deadline watched, refused by the gate from now on.
    pub fenced: ExecutionEpoch,
    /// The unit's current epoch in the ledger after the commit. It equals
    /// [`Self::fenced`] where the unit holds a standby: no other epoch became
    /// current.
    pub current: ExecutionEpoch,
}

/// What a pass over one unit did, and when to look at it again.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct UnitPass {
    /// The fence this pass committed, if the unit's deadline had passed.
    pub expired: Option<Expiry>,
    /// When the next pass is due: the unit's stored deadline, or one period
    /// from now while no deadline is armed. `None` once the caller's epoch can
    /// never act again (fenced, replaced or quarantined) or the admitted topology
    /// declares no period for the unit, so there is nothing left to watch.
    pub next: Option<UtcTimestamp>,
}

/// What one expiry pass did.
#[derive(Debug, Default)]
pub struct ExpiryPass {
    pub expired: Vec<Expiry>,
    /// Tenants the pass could not finish, each retried by the next pass.
    pub failures: Vec<(TenantId, anyhow::Error)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Watching,
    /// The deadline passed and the fence may have been committed.
    Fencing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Deadline {
    epoch: ExecutionEpoch,
    /// Time of the last signal, or of arming if no signal has arrived.
    last_signal: UtcTimestamp,
    deadline: UtcTimestamp,
    state: State,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    awaiting_first_signal: bool,
}

impl Deadline {
    fn names_epoch(&self, epoch: ExecutionEpoch) -> bool {
        self.epoch == epoch
    }

    fn has_passed(&self, now: UtcTimestamp) -> bool {
        self.state == State::Fencing || now >= self.deadline || now < self.last_signal
    }
}

/// One tenant's deadlines, keyed by unit.
type Deadlines = BTreeMap<String, Deadline>;

/// The host's liveness deadlines.
pub struct LivenessDeadlines<'a> {
    /// Where the host signer lives; `None` for the default keys directory.
    pub host_signer_keys_dir: Option<&'a Path>,
    pub emitter: &'a AuditEmitter,
    pub clock: &'a dyn Clock,
}

impl LivenessDeadlines<'_> {
    /// Persist a watch before starting guest code. Re-arming an epoch never
    /// extends its deadline, and a pending expiry report is not overwritten.
    pub(crate) fn arm(
        &self,
        caller: &LivenessCaller<'_>,
        topology: &Topology,
        authority: &dyn WorkloadAuthority,
    ) -> Result<()> {
        let home = mvm_core::config::mvm_home_strict().context("resolving the mvm home")?;
        let period = liveness_period(topology, caller.unit)
            .context("arming a unit with no declared liveness period")?;
        let path = tenant_path(&home, caller.tenant);
        let arm_once = || -> Result<Option<Deadline>> {
            let _lock = lock(&path)?;
            let admission = CommandGate::load_at(&home)?.admit(&caller.unit.0, caller.epoch);
            let mut deadlines = load(&path)?;
            let watched = deadlines.get(&caller.unit.0);
            // The ledger may already contain the fence. Recover its report
            // before refusing the original epoch or arming its replacement.
            if let Some(watched) = watched
                && watched.state == State::Fencing
                && (watched.names_epoch(caller.epoch) || admission.is_ok())
            {
                return Ok(Some(watched.clone()));
            }
            admission?;
            let now = self.clock.now();
            if let Some(watched) = watched.filter(|watched| watched.names_epoch(caller.epoch)) {
                return Ok(watched.has_passed(now).then(|| watched.clone()));
            }
            let deadline = now
                .checked_add(std::time::Duration::from_millis(u64::from(period.get())))
                .context("the liveness deadline overflows the clock")?;
            retain_declared(&mut deadlines, topology);
            deadlines.insert(
                caller.unit.0.clone(),
                Deadline {
                    epoch: caller.epoch,
                    last_signal: now,
                    deadline,
                    state: State::Watching,
                    awaiting_first_signal: true,
                },
            );
            store(&path, &deadlines)?;
            Ok(None)
        };
        if let Some(pending) = arm_once()? {
            self.expire_unit_at(
                &home,
                &LivenessCaller {
                    epoch: pending.epoch,
                    ..*caller
                },
                authority,
                None,
            )?;
            anyhow::ensure!(
                !pending.names_epoch(caller.epoch),
                "the liveness deadline passed before the unit could start"
            );
            anyhow::ensure!(
                arm_once()?.is_none(),
                "a pending liveness expiry prevented arming the unit"
            );
        }
        Ok(())
    }

    /// Reset the caller's deadline to one period from now.
    ///
    /// # Errors
    ///
    /// A [`LivenessRefusal`] for a unit that declares no period, an epoch the
    /// gate refuses, or a deadline that has already passed; otherwise any
    /// failure to read the topology, the gate's record or the deadlines.
    pub fn signal(&self, caller: &LivenessCaller<'_>) -> Result<()> {
        self.signals().signal(caller)
    }

    /// Reset the caller's deadline after the host accepted a cell write from
    /// it. The same as [`Self::signal`], except that a unit declaring no
    /// period has no deadline to reset and is not refused.
    ///
    /// # Errors
    ///
    /// As [`Self::signal`], without [`LivenessRefusal::NoPeriod`].
    pub fn reset_after_write(&self, caller: &LivenessCaller<'_>) -> Result<()> {
        self.signals().reset_after_write(caller)
    }

    fn signals(&self) -> LivenessSignals<'_> {
        LivenessSignals {
            host_signer_keys_dir: self.host_signer_keys_dir,
            audit: self.emitter,
            clock: self.clock,
        }
    }

    /// Fence every unit whose deadline has passed, in every tenant.
    ///
    /// # Errors
    ///
    /// Only a liveness directory that cannot be listed; a tenant that fails
    /// is reported in [`ExpiryPass::failures`] and the pass goes on.
    pub fn expire(&self, authority: &dyn WorkloadAuthority) -> Result<ExpiryPass> {
        let home = mvm_core::config::mvm_home_strict().context("resolving the mvm home")?;
        let dir = mvm_core::config::liveness_dir_at(&home);
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(ExpiryPass::default());
            }
            Err(e) => return Err(e).with_context(|| format!("reading {}", dir.display())),
        };
        let mut pass = ExpiryPass::default();
        for entry in entries {
            let path = entry
                .with_context(|| format!("reading {}", dir.display()))?
                .path();
            if path.extension().is_none_or(|e| e != "json") {
                continue;
            }
            let Some(tenant) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let tenant = TenantId(tenant.to_string());
            if let Err(e) =
                self.expire_tenant(&home, &tenant, None, authority, &mut pass.expired, None)
            {
                pass.failures.push((tenant, e));
            }
        }
        Ok(pass)
    }

    /// Fence the caller's unit if its deadline has passed, under the same lock
    /// and with the same exactly-once commit as [`Self::expire`], and say when
    /// to pass again.
    ///
    /// # Errors
    ///
    /// Any failure to read the topology, the deadlines or the gate's record,
    /// to commit the fence or to audit it; the next pass retries.
    pub fn expire_unit(
        &self,
        caller: &LivenessCaller<'_>,
        authority: &dyn WorkloadAuthority,
    ) -> Result<UnitPass> {
        let home = mvm_core::config::mvm_home_strict().context("resolving the mvm home")?;
        self.expire_unit_at(&home, caller, authority, None)
    }

    /// As [`Self::expire_unit`], for an owner that saw the host suspended for
    /// `suspended` since its last pass. An expiry this pass commits records
    /// it, so an operator can tell a deadline that passed while the host
    /// slept from a unit that hung. The deadline itself is not moved: it
    /// fences in the safe direction either way.
    ///
    /// # Errors
    ///
    /// As [`Self::expire_unit`].
    pub(crate) fn expire_unit_at(
        &self,
        home: &Path,
        caller: &LivenessCaller<'_>,
        authority: &dyn WorkloadAuthority,
        suspended: Option<std::time::Duration>,
    ) -> Result<UnitPass> {
        let mut expired = Vec::new();
        let (topology, deadlines) = self.expire_tenant(
            home,
            caller.tenant,
            Some(caller),
            authority,
            &mut expired,
            suspended,
        )?;
        let expired = expired.pop();
        let Some(period) = topology
            .as_ref()
            .and_then(|t| liveness_period(t, caller.unit))
        else {
            return Ok(UnitPass {
                expired,
                next: None,
            });
        };
        let gate = CommandGate::load_at(home).context("loading the epoch gate's record")?;
        // A standby epoch not yet promoted may still become current; any other
        // refusal is final for the caller's epoch.
        let ended = matches!(
            gate.admit(&caller.unit.0, caller.epoch),
            Err(denial) if !matches!(denial, Denial::EpochNotPromoted { .. })
        );
        let next = if ended {
            None
        } else {
            match deadlines
                .get(&caller.unit.0)
                .filter(|deadline| deadline.names_epoch(caller.epoch))
            {
                Some(d) => Some(d.deadline),
                None => self
                    .clock
                    .now()
                    .checked_add(std::time::Duration::from_millis(u64::from(period.get()))),
            }
        };
        Ok(UnitPass { expired, next })
    }

    /// Expire `only` the named unit, or every unit, of `tenant`. Returns the
    /// topology it read and the deadlines left after the pass.
    fn expire_tenant(
        &self,
        home: &Path,
        tenant: &TenantId,
        only: Option<&LivenessCaller<'_>>,
        authority: &dyn WorkloadAuthority,
        expired: &mut Vec<Expiry>,
        suspended: Option<std::time::Duration>,
    ) -> Result<(Option<Topology>, Deadlines)> {
        let topology = crate::topology_admission::last_admitted_topology(
            home,
            tenant,
            self.host_signer_keys_dir,
        )?;
        let path = tenant_path(home, tenant);
        let _lock = lock(&path)?;
        let mut deadlines = load(&path)?;
        let before = deadlines.len();
        match &topology {
            Some(topology) => retain_declared(&mut deadlines, topology),
            None => deadlines.clear(),
        }
        if deadlines.len() != before {
            store(&path, &deadlines)?;
        }
        let now = self.clock.now();
        let record = WorkloadLedger::load_at(home).context("loading the epoch gate's record")?;
        let gate = CommandGate::new(record.clone());
        let overdue: Vec<String> = deadlines
            .iter()
            .filter(|(unit, d)| {
                only.is_none_or(|caller| *unit == &caller.unit.0 && d.names_epoch(caller.epoch))
                    && d.has_passed(now)
            })
            .map(|(unit, _)| unit.clone())
            .collect();
        for unit in overdue {
            let watched = deadlines[&unit].clone();
            let current = match gate.admit(&unit, watched.epoch) {
                Ok(_) => {
                    deadlines.insert(
                        unit.clone(),
                        Deadline {
                            state: State::Fencing,
                            ..watched.clone()
                        },
                    );
                    store(&path, &deadlines)?;
                    commit_expiry(authority, &unit, record.entry(&unit))?
                }
                // Fenced by an earlier pass that stopped before its report.
                Err(Denial::StaleEpoch { .. } | Denial::EpochFenced(_))
                    if watched.state == State::Fencing =>
                {
                    gate.current(&unit)
                }
                // Replaced by someone else; the new epoch arms its own deadline.
                Err(Denial::StaleEpoch { .. }) => {
                    deadlines.remove(&unit);
                    store(&path, &deadlines)?;
                    continue;
                }
                // Quarantined or fenced, so already refused: a replacement would
                // lift either. Kept until the record changes.
                Err(_) => continue,
            };
            let expiry = Expiry {
                tenant: tenant.clone(),
                unit: WorkloadId(unit.clone()),
                fenced: watched.epoch,
                current,
            };
            self.audit_expiry(&expiry, &watched, suspended)?;
            deadlines.remove(&unit);
            store(&path, &deadlines)?;
            expired.push(expiry);
        }
        Ok((topology, deadlines))
    }

    fn audit_expiry(
        &self,
        expiry: &Expiry,
        watched: &Deadline,
        suspended: Option<std::time::Duration>,
    ) -> Result<()> {
        let mut labels = vec![
            ("unit".to_string(), expiry.unit.0.clone()),
            ("fenced_epoch".to_string(), expiry.fenced.get().to_string()),
            ("epoch".to_string(), expiry.current.get().to_string()),
            (
                if watched.awaiting_first_signal {
                    "armed_at"
                } else {
                    "last_signal"
                }
                .to_string(),
                watched.last_signal.to_rfc3339_offset(),
            ),
            ("deadline".to_string(), watched.deadline.to_rfc3339_offset()),
        ];
        if let Some(suspended) = suspended {
            labels.push((
                HOST_SUSPENDED_MS_LABEL.to_string(),
                suspended.as_millis().to_string(),
            ));
        }
        self.emitter
            .emit_topology_decision(&expiry.tenant, LIVENESS_EPOCH_REPLACED_EVENT, labels)
    }
}

/// The signal side of the deadlines, for a process that resets them but never
/// expires them, such as a keyless broker. It records refusals through any
/// [`RefusalAudit`].
pub struct LivenessSignals<'a> {
    /// Where the host signer lives; `None` for the default keys directory.
    pub host_signer_keys_dir: Option<&'a Path>,
    pub audit: &'a dyn RefusalAudit,
    pub clock: &'a dyn Clock,
}

impl LivenessSignals<'_> {
    /// As [`LivenessDeadlines::signal`].
    ///
    /// # Errors
    ///
    /// As [`LivenessDeadlines::signal`].
    pub fn signal(&self, caller: &LivenessCaller<'_>) -> Result<()> {
        self.reset(caller, true)
    }

    /// As [`LivenessDeadlines::reset_after_write`].
    ///
    /// # Errors
    ///
    /// As [`LivenessDeadlines::reset_after_write`].
    pub fn reset_after_write(&self, caller: &LivenessCaller<'_>) -> Result<()> {
        self.reset(caller, false)
    }

    fn reset(&self, caller: &LivenessCaller<'_>, explicit: bool) -> Result<()> {
        let home = mvm_core::config::mvm_home_strict().context("resolving the mvm home")?;
        let topology = crate::topology_admission::last_admitted_topology(
            &home,
            caller.tenant,
            self.host_signer_keys_dir,
        )?;
        let Some(period) = topology
            .as_ref()
            .and_then(|t| liveness_period(t, caller.unit))
        else {
            if !explicit {
                return Ok(());
            }
            return Err(self.refuse(
                caller,
                LivenessRefusal::NoPeriod {
                    unit: caller.unit.clone(),
                },
            ));
        };
        let path = tenant_path(&home, caller.tenant);
        let _lock = lock(&path)?;
        let gate = CommandGate::load_at(&home).context("loading the epoch gate's record")?;
        if let Err(denial) = gate.admit(&caller.unit.0, caller.epoch) {
            return Err(self.refuse(
                caller,
                LivenessRefusal::Epoch {
                    unit: caller.unit.clone(),
                    denial,
                },
            ));
        }
        let now = self.clock.now();
        let mut deadlines = load(&path)?;
        // A deadline the gate still admits watches the caller's own epoch; one
        // it refuses belongs to an epoch already replaced.
        let passed = deadlines.get(&caller.unit.0).is_some_and(|d| {
            // The keyless signal path cannot finish a pending audit report.
            d.state == State::Fencing
                || (gate.admit(&caller.unit.0, d.epoch).is_ok() && d.has_passed(now))
        });
        if passed {
            return Err(self.refuse(
                caller,
                LivenessRefusal::DeadlinePassed {
                    unit: caller.unit.clone(),
                },
            ));
        }
        let deadline = now
            .checked_add(std::time::Duration::from_millis(u64::from(period.get())))
            .context("the liveness deadline overflows the clock")?;
        if let Some(topology) = &topology {
            retain_declared(&mut deadlines, topology);
        }
        deadlines.insert(
            caller.unit.0.clone(),
            Deadline {
                epoch: caller.epoch,
                last_signal: now,
                deadline,
                state: State::Watching,
                awaiting_first_signal: false,
            },
        );
        store(&path, &deadlines)
    }

    fn refuse(&self, caller: &LivenessCaller<'_>, refusal: LivenessRefusal) -> anyhow::Error {
        let kind = match refusal {
            LivenessRefusal::NoPeriod { .. } => "no_period",
            LivenessRefusal::Epoch { .. } => "epoch",
            LivenessRefusal::DeadlinePassed { .. } => "deadline_passed",
        };
        let audit = self.audit.record_refusal(
            caller.tenant,
            LifecycleEvent::LivenessSignalRefused,
            kind,
            LifecycleLabels::from([
                (LifecycleLabel::Unit, caller.unit.0.clone()),
                (LifecycleLabel::Epoch, caller.epoch.get().to_string()),
                (LifecycleLabel::Reason, refusal.to_string()),
            ]),
        );
        match audit {
            Ok(()) => refusal.into(),
            Err(e) => anyhow::Error::new(refusal).context(format!(
                "the refusal could not be written to the audit chain: {e:#}"
            )),
        }
    }
}

/// Commit what makes the gate refuse `epoch`, and return the unit's current
/// epoch afterwards. A unit holding a standby is fenced, which promotes nobody.
/// A fence that fails but is found in the ledger is done. Otherwise the unit is
/// replaced like any other, dropping the standby: a silent unit must not stay
/// current.
fn commit_expiry(
    authority: &dyn WorkloadAuthority,
    unit: &str,
    expected: WorkloadEntry,
) -> Result<ExecutionEpoch> {
    let epoch = expected.epoch;
    if admitted_standby(expected).is_some() {
        match authority.commit(&WorkloadChange::Fence {
            workload: unit.to_string(),
            from_epoch: epoch,
        }) {
            Ok(commit) => return Ok(commit.entry.epoch),
            Err(e) => {
                // The fence may have committed and only its reply been lost.
                let fenced = authority.ledger().is_ok_and(|ledger| {
                    matches!(
                        CommandGate::new(ledger).admit(unit, epoch),
                        Err(Denial::EpochFenced(_))
                    )
                });
                if fenced {
                    return Ok(epoch);
                }
                tracing::warn!(
                    unit,
                    error = %format!("{e:#}"),
                    "the fence was not confirmed; attempting to replace the unit, which would drop its standby"
                );
            }
        }
    }
    let commit = authority
        // Keep the pre-expiry observation: a quarantine committed since then
        // must win even when the active epoch number has not changed.
        .commit(&WorkloadChange::ReplaceObserved {
            workload: unit.to_string(),
            expected,
        })
        .with_context(|| format!("fencing unit {unit}"))?;
    Ok(commit.entry.epoch)
}

/// The liveness period `topology` declares for `unit`, if any.
#[must_use]
pub fn liveness_period(topology: &Topology, unit: &WorkloadId) -> Option<std::num::NonZeroU32> {
    topology
        .units
        .iter()
        .find(|u| u.workload == *unit)
        .and_then(|u| u.liveness_period_ms)
}

/// Refuse to bring `unit` back under its own identity while the tenant's
/// admitted topology declares a liveness period for it.
///
/// A machine restored from a checkpoint under its own name starts a
/// supervisor that is handed no plan, so no process would hold the unit's
/// deadline: its epoch would stay current however long the unit is silent.
///
/// # Errors
///
/// The unit declares a period, or the admitted topology cannot be read.
pub fn refuse_unwatched_resume(
    tenant: &TenantId,
    unit: &WorkloadId,
    host_signer_keys_dir: Option<&Path>,
) -> Result<()> {
    let home = mvm_core::config::mvm_home_strict().context("resolving the mvm home")?;
    let topology =
        crate::topology_admission::last_admitted_topology(&home, tenant, host_signer_keys_dir)?;
    if let Some(period_ms) = topology.as_ref().and_then(|t| liveness_period(t, unit)) {
        anyhow::bail!(
            "unit {} declares a {period_ms} ms liveness period, and a machine restored under              its own identity has no process holding that deadline; launch the unit from its              plan instead",
            unit.0
        );
    }
    Ok(())
}

/// Keep only deadlines of units `topology` still declares a period for, so
/// the file never holds more than the admitted topology allows.
fn retain_declared(deadlines: &mut Deadlines, topology: &Topology) {
    deadlines.retain(|unit, _| {
        topology
            .units
            .iter()
            .any(|u| u.workload.0 == *unit && u.liveness_period_ms.is_some())
    });
}

fn tenant_path(home: &Path, tenant: &TenantId) -> PathBuf {
    mvm_core::config::liveness_dir_at(home).join(format!("{}.json", tenant.0))
}

fn load(path: &Path) -> Result<Deadlines> {
    let len = match std::fs::metadata(path) {
        Ok(meta) => meta.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Deadlines::new()),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    anyhow::ensure!(
        len <= MAX_FILE_BYTES,
        "{} holds {len} bytes, more than the {MAX_FILE_BYTES} a deadline file may",
        path.display()
    );
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let deadlines: Deadlines =
        serde_json::from_slice(&bytes).with_context(|| format!("decoding {}", path.display()))?;
    anyhow::ensure!(
        deadlines.len() <= MAX_LIVENESS_UNITS,
        "{} holds {} deadlines, more than the {MAX_LIVENESS_UNITS} a topology may declare",
        path.display(),
        deadlines.len()
    );
    Ok(deadlines)
}

/// The tenant's lock, beside its file in a directory created private first.
fn lock(path: &Path) -> Result<FileLock> {
    let dir = path.parent().context("a deadline file has a parent")?;
    mvm_core::config::create_private_dir(dir)
        .with_context(|| format!("creating {} privately", dir.display()))?;
    FileLock::acquire(path)
}

fn store(path: &Path, deadlines: &Deadlines) -> Result<()> {
    let bytes = serde_json::to_vec(deadlines).context("encoding the deadlines")?;
    atomic_io::atomic_write_durable(path, &bytes)
        .with_context(|| format!("writing {}", path.display()))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod lateness_tests;
