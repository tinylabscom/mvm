//! A stand-in Firecracker for tests: a shell copied under the name
//! `firecracker`, so `/proc/<pid>/comm` reads `firecracker`.

use std::path::Path;
use std::time::Duration;

/// Spawn `bin_dir/firecracker` (a copy of `/bin/sh`) running `script`, with
/// `args` as `$0` onward. Takes the env lock, and retries while exec answers
/// ETXTBSY: a fork elsewhere in the test process can still hold the copy's
/// write descriptor for a moment.
#[cfg(test)]
pub(crate) fn spawn(
    bin_dir: &Path,
    script: &str,
    args: &[&std::ffi::OsStr],
) -> std::process::Child {
    let _env = mvm_core::util::test_env::TestEnv::new();
    let binary = bin_dir.join("firecracker");
    if !binary.exists() {
        std::fs::copy("/bin/sh", &binary).expect("copy a shell");
    }
    for _ in 0..100 {
        match std::process::Command::new(&binary)
            .args([std::ffi::OsStr::new("-c"), std::ffi::OsStr::new(script)])
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            Ok(child) => return child,
            Err(error) if error.raw_os_error() == Some(libc::ETXTBSY) => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("spawn a stand-in Firecracker: {error}"),
        }
    }
    panic!("spawn a stand-in Firecracker: the copied shell stayed busy")
}
