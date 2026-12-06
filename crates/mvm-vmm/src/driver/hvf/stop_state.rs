//! What a stop that attached by name can prove about the supervisor of
//! exactly its instance.

use anyhow::Result;

use super::HvfRunningVm;
use crate::host::hvf_stop::{ConnectedInstance, FinalizedInstance};

/// The only two things a detached stop may act on. A pid file, a refused or
/// missing control socket and an unsigned marker are none of them: they are
/// not bound to a boot, so they cannot say this instance ended.
pub(super) enum Supervisor {
    /// It just answered a fresh challenge as this instance.
    Serving(Box<ConnectedInstance>),
    /// It published its signed finalization: the guest stopped for good.
    Finalized(FinalizedInstance),
}

impl HvfRunningVm {
    /// Prove what became of this exact instance's supervisor, or refuse.
    /// The flush and the termination both decide from this one answer.
    pub(super) fn supervisor(&self) -> Result<Supervisor> {
        if let Ok(finalized) = FinalizedInstance::verify(&self.instance) {
            return Ok(Supervisor::Finalized(finalized));
        }
        match ConnectedInstance::connect_instance(self.instance.clone()) {
            Ok(connected) => Ok(Supervisor::Serving(Box::new(connected))),
            Err(error) => Err(error.context(format!(
                "this instance's supervisor neither answers instance control nor left its \
                 signed finalization, so there is no proof it stopped; refusing to treat it \
                 as stopped, and nothing it owns was released. If the supervisor was killed, \
                 `mvmctl machine quarantine {}` keeps the workload from launching again",
                self.id.0
            ))),
        }
    }
}
