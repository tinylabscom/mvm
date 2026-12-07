//! A launch that ends without a machine gives its host hold back, whichever
//! tail dispatched it; one whose machine may still run keeps it.

use super::test_support::*;
use super::*;
use mvm_core::vm_backend::VmId;
use mvm_runtime::mock::MockBackend;

const NAME: &str = "settled";
const BUDGET_MIB: u64 = 256;

struct Launch {
    _env: TestEnv,
    _home: tempfile::TempDir,
    keys: tempfile::TempDir,
    backend: mvm_runtime::AnyBackend,
}

impl Launch {
    /// A host whose whole memory budget one launch of the fixture plan takes.
    fn on(mock: MockBackend) -> Self {
        let (env, home) = host_with_ceiling(Default::default());
        configure_host_budget(BUDGET_MIB);
        Self {
            _env: env,
            _home: home,
            keys: tempfile::tempdir().expect("keys"),
            backend: mvm_runtime::AnyBackend::Mock(mock),
        }
    }

    fn admit(&self, name: &str) -> Result<AdmittedPlan> {
        admit_for_run(
            &fixture_input(name),
            &SystemClock,
            &InMemoryNonceLedger::new(),
            Some(self.keys.path()),
            None,
            RunPosture::on_backend(Variant::Dev, self.backend.kind()),
        )
    }

    fn config() -> VmStartConfig {
        VmStartConfig {
            name: NAME.into(),
            rootfs_path: "/store/rootfs.ext4".into(),
            ..Default::default()
        }
    }

    fn params(&self) -> StartAdmittedParams<'_> {
        StartAdmittedParams {
            backend: &self.backend,
            admitted: self.admit(NAME).expect("the first launch fits"),
            config: Self::config(),
            emitter: None,
            assurance: None,
        }
    }

    fn budget_is_free(&self) -> Result<()> {
        self.admit("next").map(drop)
    }
}

type Tail = fn(&Launch) -> Result<()>;

/// Every tail that starts a machine through the backend.
const TAILS: [(&str, Tail); 6] = [
    ("immediate", |launch| {
        start_admitted(launch.params()).map(drop)
    }),
    ("entrypoint", |launch| {
        start_entrypoint(launch.params(), None).map(drop)
    }),
    ("persistent", |launch| {
        start_persistent(launch.params(), None, Vec::new()).map(drop)
    }),
    ("operator trial", |launch| {
        start_operator_trial_with_verified_release(launch.params(), None).map(drop)
    }),
    ("cli transient", |launch| {
        start_cli_transient(launch.params(), None, Vec::new()).map(drop)
    }),
    ("filesystem fork", |launch| {
        start_fs_quick_fork(launch.params(), None).map(drop)
    }),
];

#[test]
fn a_backend_start_that_fails_holds_no_host_budget_on_any_tail() {
    let mut held = Vec::new();
    for (tail, start) in TAILS {
        let launch = Launch::on(MockBackend::new());
        // A machine already under this name makes the backend refuse the start.
        launch
            .backend
            .start(&Launch::config())
            .expect("occupy the name");
        start(&launch).expect_err("the backend refuses a second start");
        if let Err(error) = launch.budget_is_free() {
            held.push(format!("{tail}: {error:#}"));
        }
    }
    assert!(held.is_empty(), "{held:#?}");
}

#[test]
fn a_confirmed_rollback_holds_no_host_budget() {
    let mut held = Vec::new();
    for (tail, start) in &TAILS[..2] {
        let launch = Launch::on(MockBackend::new().with_failing_apply_grants());
        start(&launch).expect_err("grants cannot be applied");
        if let Err(error) = launch.budget_is_free() {
            held.push(format!("{tail}: {error:#}"));
        }
    }
    assert!(held.is_empty(), "{held:#?}");
}

#[test]
fn an_unconfirmed_rollback_keeps_its_hold() {
    for (tail, start) in &TAILS[..2] {
        let launch = Launch::on(
            MockBackend::new()
                .with_failing_apply_grants()
                .with_failing_stop(),
        );
        start(&launch).expect_err("grants and rollback both fail");
        assert!(
            matches!(
                launch.backend.status(&VmId(NAME.into())),
                Ok(mvm_core::vm_backend::VmStatus::Running)
            ),
            "{tail}"
        );
        assert!(
            launch.budget_is_free().is_err(),
            "{tail}: a running machine stays counted"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_failed_start_that_may_still_hold_a_vmm_keeps_its_hold() {
    for (tail, start) in &TAILS[..2] {
        let launch = Launch::on(MockBackend::new().with_uncertain_native_start());
        let error = start(&launch).expect_err("the native start is unconfirmed");
        let admitted = launch.budget_is_free();
        mvm_runtime::backend::reap_uncertain_native_start_failure_for_test(error);
        assert!(
            admitted.is_err(),
            "{tail}: a possibly live child stays counted"
        );
    }
}

#[test]
fn a_refused_persistent_start_with_a_live_machine_marker_is_an_uncertain_stop() {
    let launch = Launch::on(MockBackend::new());
    launch
        .backend
        .start(&Launch::config())
        .expect("occupy the name");
    let dir = mvm_core::config::vm_state_dir(NAME);
    mvm_core::config::create_private_dir(&dir).unwrap();
    mvm_core::atomic_io::write_private(
        &dir.join("hvf.pid"),
        std::process::id().to_string().as_bytes(),
    )
    .unwrap();

    let error = start_persistent(launch.params(), None, Vec::new())
        .map(drop)
        .expect_err("the backend refuses a second start");

    assert!(
        matches!(
            error.downcast_ref::<CliStartFailure>(),
            Some(CliStartFailure::UncertainStop(_))
        ),
        "{error:#}"
    );
    assert!(launch.budget_is_free().is_err());
}
