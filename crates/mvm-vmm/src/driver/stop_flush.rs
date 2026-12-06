//! The guest's answer to the stop-time filesystem flush, shared by every
//! driver that asks for one.

use anyhow::{Result, bail};
use mvm_agentd::vsock::GuestResponse;

/// Accept only the guest's positive, authenticated acknowledgement that its
/// filesystems are flushed. Every other answer refuses the stop, and says
/// which of the reasons it was.
pub fn require_guest_filesystem_flush(response: GuestResponse) -> Result<()> {
    match response {
        GuestResponse::SleepPrepAck { success: true, .. } => Ok(()),
        // Also how an agent that is applying its activation, or cannot read
        // its own state, answers; the detail says which.
        GuestResponse::SleepPrepAck {
            success: false,
            detail,
        } => bail!(
            "guest refused the stop-time filesystem flush: {}",
            detail.unwrap_or_else(|| "no detail supplied".to_string())
        ),
        // A current agent acknowledges a flush before activation. One that
        // says `NotActivated` instead predates that, and said the same while
        // it was mounting, so the answer proves nothing about its filesystems.
        GuestResponse::NotActivated => bail!(
            "guest answered the stop-time filesystem flush with NotActivated; an older guest \
             runtime says that both before activation and while it is mounting, so it does not \
             prove nothing is left unflushed. Refusing to stop it; `mvmctl machine quarantine` \
             stops it without asking the guest"
        ),
        GuestResponse::ActivateEnvironmentError { message } => {
            bail!("guest cannot flush for the stop because its activation failed: {message}")
        }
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

    fn refusal(response: GuestResponse) -> String {
        format!(
            "{:#}",
            require_guest_filesystem_flush(response).unwrap_err()
        )
    }

    /// A guest runtime older than this check answered `NotActivated` both
    /// before activation and while it was mounting. The answer alone cannot
    /// say which, so it never lets a stop go ahead.
    #[test]
    fn a_bare_not_activated_does_not_prove_there_is_nothing_to_flush() {
        let refused = refusal(GuestResponse::NotActivated);
        assert!(refused.contains("older guest runtime"), "{refused}");
        assert!(refused.contains("machine quarantine"), "{refused}");
    }

    /// Each reason a guest cannot vouch for its filesystems reads differently:
    /// activation in progress, an unreadable state, a failed activation, and
    /// an answer that is not about the flush at all.
    #[test]
    fn activating_unknown_and_failed_guests_are_refused_distinctly() {
        let refused_with = |detail: &str| {
            refusal(GuestResponse::SleepPrepAck {
                success: false,
                detail: Some(detail.into()),
            })
        };
        let activating = refused_with("activation is in progress");
        let unknown = refused_with("the activation state is unreadable");
        let failed = refusal(GuestResponse::ActivateEnvironmentError {
            message: "mount /data: no such device".into(),
        });
        let unexpected = refusal(GuestResponse::Pong);
        let not_activated = refusal(GuestResponse::NotActivated);

        assert!(
            activating.contains("activation is in progress"),
            "{activating}"
        );
        assert!(
            unknown.contains("activation state is unreadable"),
            "{unknown}"
        );
        assert!(failed.contains("activation failed"), "{failed}");
        assert!(failed.contains("mount /data: no such device"), "{failed}");
        assert!(unexpected.contains("unexpected"), "{unexpected}");
        for other in [&activating, &unknown, &unexpected, &not_activated] {
            assert!(!other.contains("activation failed"), "{other}");
        }
        for other in [&activating, &unknown, &failed, &not_activated] {
            assert!(!other.contains("unexpected"), "{other}");
        }
    }
}
