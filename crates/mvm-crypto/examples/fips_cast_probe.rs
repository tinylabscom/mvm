//! Measure what the selected crypto backend costs a process at startup.
//!
//! The validated module's power-on self-tests (integrity check and CASTs)
//! run in a static constructor, before `main` — no code inside the process
//! can time them. So this probe times itself from the outside: the parent
//! mode spawns `--child` repeatedly and records each spawn-to-exit wall
//! time. A child does exactly one thing, `Selected::ready()`, so the
//! difference between a `fips` build and a default build of this same
//! example is the module's load-time cost on this host.
//!
//! Output is raw samples, not statistics: evidence stays unaggregated, and
//! every percentile a budget proposal cites can be recomputed from it.
//!
//! Usage:
//!   fips_cast_probe [--samples N]   spawn N children (default 100), print JSON
//!   fips_cast_probe --child         one readiness check, exit 0 or 1, no output

use std::process::{Command, ExitCode, Stdio};
use std::time::Instant;

use mvm_crypto::backend::{Backend as _, Selected};

fn main() -> ExitCode {
    let mut child = false;
    let mut samples: usize = 100;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--child" => child = true,
            "--samples" => {
                let Some(value) = args.next() else {
                    eprintln!("error: --samples needs a value");
                    return ExitCode::from(64);
                };
                match value.parse() {
                    Ok(n) if n > 0 => samples = n,
                    _ => {
                        eprintln!("error: --samples needs a positive integer, got {value:?}");
                        return ExitCode::from(64);
                    }
                }
            }
            other => {
                eprintln!("error: unknown argument {other:?}");
                return ExitCode::from(64);
            }
        }
    }

    if child {
        return match Selected::ready() {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("backend refused: {err}");
                ExitCode::FAILURE
            }
        };
    }

    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(err) => {
            eprintln!("error: cannot resolve own executable path: {err}");
            return ExitCode::FAILURE;
        }
    };
    let backend = if cfg!(all(feature = "fips", target_os = "linux")) {
        "fips"
    } else {
        "software"
    };

    let mut durations_ms = Vec::with_capacity(samples);
    for index in 0..samples {
        let start = Instant::now();
        let status = Command::new(&exe)
            .arg("--child")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        match status {
            Ok(status) if status.success() => durations_ms.push(elapsed_ms),
            Ok(status) => {
                eprintln!("error: child {index} exited with {status}");
                return ExitCode::FAILURE;
            }
            Err(err) => {
                eprintln!("error: spawning child {index}: {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    let samples_json = durations_ms
        .iter()
        .map(|ms| format!("{ms:.3}"))
        .collect::<Vec<_>>()
        .join(",");
    println!(
        "{{\"backend\":\"{backend}\",\"probe\":\"spawn-to-ready-exit\",\"samples_ms\":[{samples_json}]}}"
    );
    ExitCode::SUCCESS
}
