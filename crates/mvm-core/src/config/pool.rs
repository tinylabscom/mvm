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
