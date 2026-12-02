//! The supervisor standby pool beneath an mvm home.

use std::path::{Path, PathBuf};

/// `<mvm_home>/pool`.
pub(super) fn pool_dir_at(home: impl AsRef<Path>) -> PathBuf {
    home.as_ref().join("pool")
}

/// `<mvm_home>/pool/<id>/` for a single standby, under an explicit home.
pub fn pool_standby_dir_at(home: impl AsRef<Path>, id: &str) -> PathBuf {
    pool_dir_at(home).join(id)
}

/// `<mvm_home>/pool/` — the supervisor standby pool root.
/// Each idle standby gets a `pool/<id>/` subdir holding its control UDS +
/// `standby.json`. Uses the strict resolver so a missing `$HOME`/`MVM_HOME`
/// surfaces as an error rather than silently writing entitled processes' state to
/// `/tmp`.
pub fn mvm_pool_dir() -> std::io::Result<PathBuf> {
    Ok(pool_dir_at(super::mvm_home_strict()?))
}

/// `<mvm_home>/pool/<id>/` for a single standby.
pub fn pool_standby_dir(id: &str) -> std::io::Result<PathBuf> {
    Ok(pool_standby_dir_at(super::mvm_home_strict()?, id))
}
