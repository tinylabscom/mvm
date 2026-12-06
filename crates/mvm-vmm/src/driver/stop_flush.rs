//! The guest's answer to the stop-time filesystem flush, shared by every
//! driver that asks for one.

use anyhow::{Result, bail};
use mvm_agentd::vsock::GuestResponse;

/// Accept only an answer that proves nothing a workload wrote is left unflushed.
pub fn require_guest_filesystem_flush(response: GuestResponse) -> Result<()> {
    match response {
        // The agent says `NotActivated` to a flush only while it still awaits
        // activation, so it has mounted nothing a workload could have written
        // to. One that is applying an activation, or cannot read its own
        // state, refuses the flush instead.
        GuestResponse::SleepPrepAck { success: true, .. } | GuestResponse::NotActivated => Ok(()),
        GuestResponse::SleepPrepAck {
            success: false,
            detail,
        } => bail!(
            "guest refused the stop-time filesystem flush: {}",
            detail.unwrap_or_else(|| "no detail supplied".to_string())
        ),
        other => bail!("guest returned an unexpected stop-time flush response: {other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_filesystem_flush_requires_a_positive_sleep_prep_ack() {
        assert!(
            require_guest_filesystem_flush(GuestResponse::SleepPrepAck {
                success: true,
                detail: Some("synced".into()),
            })
            .is_ok()
        );

        let refused = require_guest_filesystem_flush(GuestResponse::SleepPrepAck {
            success: false,
            detail: Some("sync failed".into()),
        })
        .unwrap_err()
        .to_string();
        assert!(refused.contains("sync failed"), "got: {refused}");

        let unexpected = require_guest_filesystem_flush(GuestResponse::Pong)
            .unwrap_err()
            .to_string();
        assert!(unexpected.contains("unexpected"), "got: {unexpected}");
    }

    /// An agent the activation request never reached refuses every verb with
    /// `NotActivated`; requiring a flush of it made the VM unstoppable. A failed
    /// activation answers differently and is still refused.
    #[test]
    fn a_guest_that_was_never_activated_has_nothing_to_flush() {
        require_guest_filesystem_flush(GuestResponse::NotActivated).unwrap();
        assert!(
            require_guest_filesystem_flush(GuestResponse::SleepPrepAck {
                success: false,
                detail: None,
            })
            .is_err()
        );
    }
}
