//! The host library: the machine surface the language SDKs call in-process.
//!
//! The SDKs used to build an argv and run `mvmctl` once per call. That made a
//! second entrypoint to every verb, cost a process per call, and could not
//! stream. This library replaces it: the SDK loads `libmvm_hostlib` and calls
//! the same [`MvmClient`](mvm_core::client::MvmClient) the CLI drives.
//!
//! It sits at the top of the dependency graph, beside `mvm-cli`, and nothing
//! depends on it, so linking the local client cannot form a cycle.
//!
//! ## C ABI
//!
//! ```c
//! typedef struct { uint8_t *data; size_t len; } MvmHostlibBuf;
//!
//! // (major << 16) | minor of the ABI this library implements.
//! uint32_t mvm_hostlib_abi_version(void);
//!
//! // 1 when a binding built for (major, minor) can use this library, else 0.
//! // A binding must call this, and get 1, before its first call.
//! int32_t mvm_hostlib_abi_is_compatible(uint16_t major, uint16_t minor);
//!
//! // Process-wide callback for runtime `ask` decisions. The callback receives
//! // one ApprovalPrompt JSON document and returns 0 (deny), 1 (approve once),
//! // or 2 (approve for this session). NULL clears it. The binding must keep
//! // the pointer alive until a later setter call returns. A callback must not
//! // invoke this setter recursively.
//! typedef int32_t (*MvmHostlibApprovalCallback)(const uint8_t *prompt,
//!                                               size_t prompt_len);
//! int32_t mvm_hostlib_set_approval_callback(MvmHostlibApprovalCallback cb);
//!
//! // 0 on success, with `out` holding the method's reply JSON. Otherwise one
//! // of the MVM_HOSTLIB_* statuses, with `out` holding
//! // {"code": "...", "message": "...", "retryable": bool}.
//! int32_t mvm_hostlib_call(const uint8_t *method, size_t method_len,
//!                          const uint8_t *request, size_t request_len,
//!                          MvmHostlibBuf *out);
//!
//! // Release a buffer from mvm_hostlib_call. Safe on a zeroed buffer.
//! void mvm_hostlib_free(MvmHostlibBuf buf);
//! ```
//!
//! Methods are dotted names: the client methods in [`dispatch::METHODS`], the
//! launch methods in [`launch::METHODS`], the entrypoint and session methods
//! in [`entrypoint::METHODS`], the guest methods in
//! [`guest::METHODS`], and the stream methods in [`stream::METHODS`] and
//! [`stream::LOG_METHODS`], plus local registry inspection in [`manifest::METHODS`]
//! and host-local checkpoint operations in [`checkpoint::METHODS`], plus
//! metadata-only secret lookup in [`secret::METHODS`].
//! Each call builds a single-threaded runtime and drops it before returning.
//! The one thing that outlives a call is a process stream's reader, which
//! lives until the process ends or its wait times out; see [`stream`].
//!
//! The version check is enforced, not advisory: a call made before a
//! successful `mvm_hostlib_abi_is_compatible` is refused. A binding and library
//! that disagree about the layout of the buffer they exchange would otherwise
//! read and free memory neither of them described.
//!
//! ## Boundary contract
//!
//! Three rules keep this ABI stable for every binding built against it:
//!
//! 1. Error codes are append-only and stable across releases. A status value
//!    ([`status`]) or an error-code string ([`mvm_core::error_codes`]) is
//!    never renumbered, renamed, removed, or reused; new failures get new
//!    entries. The tests in [`status`] and in `mvm_core::error_codes` pin the
//!    current set so a renumber fails the build's test run.
//! 2. Every surface takes and returns plain data records — JSON in byte
//!    buffers. Builder types and other Rust-only shapes never cross the ABI,
//!    so a binding in any language sees the same contract.
//! 3. A streaming surface is a bounded queue behind a handle with a blocking
//!    `next` and close, where dropping or closing the handle cancels the
//!    stream (see [`stream`]). No new callbacks are added to the ABI; the
//!    approval callback above predates this rule and stays the only one.

// This crate exists to hold `extern "C"` functions, so it is the one place the
// workspace's unsafe_code lint is lifted. Each unsafe block states what it
// relies on.
#![allow(unsafe_code)]
#![deny(unreachable_pub)]

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::slice;
use std::sync::atomic::{AtomicBool, Ordering};

mod approval;
pub mod attestation;
pub mod checkpoint;
pub mod dispatch;
mod embedder;
pub mod entrypoint;
pub mod guest;
mod host_local;
pub mod image_admin;
pub mod launch;
pub mod manifest;
pub mod owned_context;
#[cfg(feature = "schema")]
pub mod registry;
pub mod secret;
pub mod status;
pub mod stream;

use status::{MVM_HOSTLIB_ABI_NOT_NEGOTIATED, MVM_HOSTLIB_EMBEDDER, MVM_HOSTLIB_INTERNAL, Outcome};

/// The ABI major version. A binding built for another major cannot use this
/// library.
pub const MVM_HOSTLIB_ABI_MAJOR: u16 = 1;
/// The ABI minor version. A minor bump only adds methods, so a binding built
/// for an older minor keeps working. 1 added `machine.stop`, `machine.rm`,
/// `machine.exec`, and `guest.cp`. 2 added `machine.run`, `machine.create`,
/// `machine.start`, `machine.inventory`, and `guest.proc.stream.*`. 3 added
/// `machine.logs.stream.*`, the `template` and `manifest` launch sources, and
/// a launch `command` with its `env` and `cwd`, whose process the reply names.
/// 4 added the process-wide runtime-approval callback and retained brokers for
/// machines launched or started through the host library. 5 added
/// `machine.pause`, `machine.resume`, `machine.reconfigure`, and
/// `machine.set_ttl`. 6 added `telemetry.status` and `telemetry.records`, the
/// per-machine collector read seam. 7 added built-manifest inspection through
/// `manifest.list`, `manifest.info`, and `manifest.verify`.
/// 8 added host-local attestation/revocation data and nonretryable recovery details.
/// 9 added caller-owned invocation contexts with independent negotiation.
/// 10 added complete read-only checkpoint catalog metadata.
/// 11 added guarded host-local checkpoint removal.
/// 12 added host-local signed-chain checkpoint lineage verification.
/// 13 added opt-in prompt-step checkpointing.
/// 14 added `manifest.remove` and `manifest.prune`.
/// 15 added metadata-only `secret.get`.
/// Within 15, the always-placeholder `attestation.status` `providers` and
/// `attestation.verify` `boot_measurement`/`hw_measurement` reply fields were
/// removed; an older binding reading them sees absent keys.
pub const MVM_HOSTLIB_ABI_MINOR: u16 = 15;

pub use approval::mvm_hostlib_set_approval_callback;

/// Set once a binding has confirmed it was built for this ABI.
static NEGOTIATED: AtomicBool = AtomicBool::new(false);

/// An owned byte buffer handed across the ABI. Produced by
/// [`mvm_hostlib_call`], released by [`mvm_hostlib_free`].
#[repr(C)]
pub struct MvmHostlibBuf {
    /// `len` bytes of UTF-8 JSON, or null when `len == 0`.
    pub data: *mut u8,
    /// Length in bytes.
    pub len: usize,
}

// Every binding declares this struct again and reads its fields by offset. A
// reordered, resized or added field is an out-of-bounds read in the host
// language with no diagnostic here, so any change is a major ABI bump that
// lands with the bindings. Pointer-width gated rather than written as
// `2 * size_of::<usize>()`, which would hold for two pointer-sized fields in
// either order and so assert nothing.
#[cfg(target_pointer_width = "64")]
const _: () = {
    use core::mem::{align_of, offset_of, size_of};

    assert!(size_of::<MvmHostlibBuf>() == 16);
    assert!(align_of::<MvmHostlibBuf>() == 8);
    assert!(offset_of!(MvmHostlibBuf, data) == 0);
    assert!(offset_of!(MvmHostlibBuf, len) == 8);
};

impl MvmHostlibBuf {
    /// The empty buffer, which is always safe to free.
    const fn empty() -> Self {
        Self {
            data: ptr::null_mut(),
            len: 0,
        }
    }
}

/// Whether a binding built for `major.minor` can use a library implementing
/// `ours_major.ours_minor`: the majors agree and the library is at least as
/// new within it.
fn compatible(major: u16, minor: u16, ours_major: u16, ours_minor: u16) -> bool {
    major == ours_major && minor <= ours_minor
}

/// The ABI this library implements, as `(major << 16) | minor`.
#[unsafe(no_mangle)]
pub extern "C" fn mvm_hostlib_abi_version() -> u32 {
    (u32::from(MVM_HOSTLIB_ABI_MAJOR) << 16) | u32::from(MVM_HOSTLIB_ABI_MINOR)
}

/// Returns 1 when a binding built for `major.minor` can use this library, and
/// 0 otherwise. A 1 enables [`mvm_hostlib_call`] for the rest of the process.
#[unsafe(no_mangle)]
pub extern "C" fn mvm_hostlib_abi_is_compatible(major: u16, minor: u16) -> i32 {
    if compatible(major, minor, MVM_HOSTLIB_ABI_MAJOR, MVM_HOSTLIB_ABI_MINOR) {
        NEGOTIATED.store(true, Ordering::SeqCst);
        1
    } else {
        0
    }
}

/// Answer one method, writing the reply or the error body into `out`.
///
/// Never unwinds across the boundary: a panic is reported as
/// `MVM_HOSTLIB_INTERNAL`.
///
/// # Safety
/// `method` and `request` must point to `method_len` and `request_len`
/// readable bytes, or be null when the length is 0. `out` must be a valid,
/// writable `*mut MvmHostlibBuf`; on return the caller owns `*out` and must
/// release it with [`mvm_hostlib_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mvm_hostlib_call(
    method: *const u8,
    method_len: usize,
    request: *const u8,
    request_len: usize,
    out: *mut MvmHostlibBuf,
) -> i32 {
    if out.is_null() {
        return status::MVM_HOSTLIB_INVALID_INPUT;
    }
    // SAFETY: `out` is non-null and the caller guarantees it is writable.
    // Writing the empty buffer first makes `*out` freeable on every path.
    unsafe { *out = MvmHostlibBuf::empty() };
    // SAFETY: the caller guarantees each pointer covers its length.
    let (method, request) = unsafe { (borrow(method, method_len), borrow(request, request_len)) };
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        handle(NEGOTIATED.load(Ordering::SeqCst), method, request, &Local)
    }))
    .unwrap_or_else(|_| {
        Outcome::failure(
            MVM_HOSTLIB_INTERNAL,
            mvm_core::error_codes::INTERNAL,
            "the library panicked",
            false,
        )
    });
    // SAFETY: `out` is non-null and writable, as above.
    unsafe { *out = into_c_buf(outcome.body) };
    outcome.status
}

/// Release a buffer produced by [`mvm_hostlib_call`]. A zeroed buffer is a
/// no-op.
///
/// # Safety
/// `buf` must be a buffer returned by [`mvm_hostlib_call`] that has not been
/// freed already.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mvm_hostlib_free(buf: MvmHostlibBuf) {
    if buf.data.is_null() {
        return;
    }
    let slice = ptr::slice_from_raw_parts_mut(buf.data, buf.len);
    // SAFETY: a non-null buffer came from `into_c_buf`, which leaked exactly
    // this boxed slice, and the caller guarantees it is freed once.
    drop(unsafe { Box::from_raw(slice) });
}

/// Where a call's answers come from. Each is built only once the call is
/// known to be valid, so a refused call touches no backend.
trait Services {
    /// The client that answers the `MvmClient` methods.
    fn client(&self) -> Result<Box<dyn mvm_core::client::MvmClient>, Outcome>;
    /// The local client that answers `machine.run` and `machine.create`,
    /// which only an in-process backend can: they admit and boot on this host.
    fn launcher(&self) -> Result<mvm_client::LocalBackend, Outcome>;
    /// The operations that answer `guest.*`.
    fn guest(&self) -> Result<std::sync::Arc<dyn guest::GuestOps>, Outcome>;
    /// Where `machine.logs.stream.*` reads captured output from.
    fn logs(&self) -> Result<std::sync::Arc<dyn stream::LogSource>, Outcome>;
    /// The operations that answer `entrypoint.call` and `session.*`.
    fn entrypoint(&self) -> Result<std::sync::Arc<dyn entrypoint::EntrypointOps>, Outcome>;
}

/// This host's machines, in a process that has been told it is a library
/// embedder.
struct Local;

fn declared() -> Result<(), Outcome> {
    embedder::ensure_declared().map_err(|e| {
        Outcome::failure(
            MVM_HOSTLIB_EMBEDDER,
            mvm_core::error_codes::EMBEDDER,
            &e.to_string(),
            false,
        )
    })
}

impl Services for Local {
    fn client(&self) -> Result<Box<dyn mvm_core::client::MvmClient>, Outcome> {
        declared()?;
        Ok(Box::new(
            mvm_client::LocalBackend::new()
                .with_command_starter(std::sync::Arc::new(approval::ApprovalCommandStarter)),
        ))
    }

    fn launcher(&self) -> Result<mvm_client::LocalBackend, Outcome> {
        declared()?;
        Ok(mvm_client::LocalBackend::new()
            .with_command_starter(std::sync::Arc::new(approval::ApprovalCommandStarter)))
    }

    fn guest(&self) -> Result<std::sync::Arc<dyn guest::GuestOps>, Outcome> {
        declared()?;
        Ok(std::sync::Arc::new(guest::LocalGuest))
    }

    fn logs(&self) -> Result<std::sync::Arc<dyn stream::LogSource>, Outcome> {
        declared()?;
        Ok(std::sync::Arc::new(stream::LocalLogs))
    }

    fn entrypoint(&self) -> Result<std::sync::Arc<dyn entrypoint::EntrypointOps>, Outcome> {
        declared()?;
        Ok(std::sync::Arc::new(entrypoint::LocalEntrypoint))
    }
}

/// Everything [`mvm_hostlib_call`] does once its pointers are slices.
fn handle(negotiated: bool, method: &[u8], request: &[u8], services: &dyn Services) -> Outcome {
    if !negotiated {
        return Outcome::failure(
            MVM_HOSTLIB_ABI_NOT_NEGOTIATED,
            mvm_core::error_codes::ABI_NOT_NEGOTIATED,
            "call mvm_hostlib_abi_is_compatible with the binding's ABI version first",
            false,
        );
    }
    let Ok(method) = std::str::from_utf8(method) else {
        return Outcome::invalid_input("method is not valid UTF-8");
    };
    if attestation::is_known(method) {
        return attestation::dispatch(method, request);
    }
    if checkpoint::is_known(method) {
        return checkpoint::dispatch(method, request);
    }
    if image_admin::is_known(method) {
        return image_admin::dispatch(method, request);
    }
    if manifest::is_known(method) {
        return manifest::dispatch(method, request);
    }
    if secret::is_known(method) {
        return secret::dispatch(method, request);
    }
    if guest::is_known(method) {
        return match services.guest() {
            Ok(ops) => guest::dispatch(ops.as_ref(), method, request),
            Err(outcome) => outcome,
        };
    }
    if stream::is_known(method) {
        return match services.guest() {
            Ok(ops) => stream::dispatch(stream::streams(), ops, method, request),
            Err(outcome) => outcome,
        };
    }
    if stream::is_log_method(method) {
        return match services.logs() {
            Ok(source) => stream::dispatch_logs(stream::streams(), source, method, request),
            Err(outcome) => outcome,
        };
    }
    if entrypoint::is_known(method) {
        return match services.entrypoint() {
            Ok(ops) => entrypoint::dispatch(ops.as_ref(), method, request),
            Err(outcome) => outcome,
        };
    }
    if launch::is_known(method) {
        let backend = match services.launcher() {
            Ok(backend) => backend,
            Err(outcome) => return outcome,
        };
        return match current_thread_runtime() {
            Ok(runtime) => runtime.block_on(launch::dispatch(&backend, method, request)),
            Err(outcome) => outcome,
        };
    }
    if !dispatch::is_known(method) {
        return Outcome::invalid_input(&format!("unknown method `{method}`"));
    }
    let client = match services.client() {
        Ok(client) => client,
        Err(outcome) => return outcome,
    };
    match current_thread_runtime() {
        Ok(runtime) => runtime.block_on(dispatch::dispatch(client.as_ref(), method, request)),
        Err(outcome) => outcome,
    }
}

/// A runtime for one call, dropped before the call returns.
fn current_thread_runtime() -> Result<tokio::runtime::Runtime, Outcome> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| {
            Outcome::failure(
                MVM_HOSTLIB_INTERNAL,
                mvm_core::error_codes::INTERNAL,
                &format!("the runtime would not start: {e}"),
                false,
            )
        })
}

/// Move `bytes` into a buffer the caller owns until [`mvm_hostlib_free`].
fn into_c_buf(bytes: Vec<u8>) -> MvmHostlibBuf {
    if bytes.is_empty() {
        return MvmHostlibBuf::empty();
    }
    let boxed: Box<[u8]> = bytes.into_boxed_slice();
    let len = boxed.len();
    MvmHostlibBuf {
        data: Box::into_raw(boxed).cast::<u8>(),
        len,
    }
}

/// Borrow `len` bytes at `ptr`, reading a null pointer or zero length as empty.
///
/// # Safety
/// When `len > 0` and `ptr` is non-null, `ptr` must point to `len` readable
/// bytes that outlive the borrow.
unsafe fn borrow<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if ptr.is_null() || len == 0 {
        &[]
    } else {
        // SAFETY: guaranteed by the caller, per this function's contract.
        unsafe { slice::from_raw_parts(ptr, len) }
    }
}

#[cfg(test)]
mod spawn_free;

#[cfg(test)]
mod tests {
    use super::*;
    use mvm_core::client::mock::MockBackend;
    use status::{MVM_HOSTLIB_INVALID_INPUT, MVM_HOSTLIB_OK};

    /// Answers with the mock client, and refuses to build guest operations.
    struct Mock;

    impl Services for Mock {
        fn client(&self) -> Result<Box<dyn mvm_core::client::MvmClient>, Outcome> {
            Ok(Box::new(MockBackend::default()))
        }
        fn launcher(&self) -> Result<mvm_client::LocalBackend, Outcome> {
            Ok(mvm_client::LocalBackend::with_hypervisor("mock"))
        }
        fn guest(&self) -> Result<std::sync::Arc<dyn guest::GuestOps>, Outcome> {
            Err(Outcome::failure(
                MVM_HOSTLIB_EMBEDDER,
                mvm_core::error_codes::EMBEDDER,
                "no guest here",
                false,
            ))
        }
        fn logs(&self) -> Result<std::sync::Arc<dyn stream::LogSource>, Outcome> {
            Err(Outcome::failure(
                MVM_HOSTLIB_EMBEDDER,
                mvm_core::error_codes::EMBEDDER,
                "no logs here",
                false,
            ))
        }
        fn entrypoint(&self) -> Result<std::sync::Arc<dyn entrypoint::EntrypointOps>, Outcome> {
            Err(Outcome::failure(
                MVM_HOSTLIB_EMBEDDER,
                mvm_core::error_codes::EMBEDDER,
                "no entrypoint operations here",
                false,
            ))
        }
    }

    /// Panics if asked for anything: a refused call must build nothing.
    struct Untouched;

    impl Services for Untouched {
        fn client(&self) -> Result<Box<dyn mvm_core::client::MvmClient>, Outcome> {
            panic!("a refused call must not build a client")
        }
        fn launcher(&self) -> Result<mvm_client::LocalBackend, Outcome> {
            panic!("a refused call must not build a launcher")
        }
        fn guest(&self) -> Result<std::sync::Arc<dyn guest::GuestOps>, Outcome> {
            panic!("a refused call must not build guest operations")
        }
        fn logs(&self) -> Result<std::sync::Arc<dyn stream::LogSource>, Outcome> {
            panic!("a refused call must not open a log source")
        }
        fn entrypoint(&self) -> Result<std::sync::Arc<dyn entrypoint::EntrypointOps>, Outcome> {
            panic!("a refused call must not build entrypoint operations")
        }
    }

    /// Fails to build either, as a process that cannot declare itself would.
    struct Undeclared;

    impl Services for Undeclared {
        fn client(&self) -> Result<Box<dyn mvm_core::client::MvmClient>, Outcome> {
            Err(Outcome::failure(
                MVM_HOSTLIB_EMBEDDER,
                mvm_core::error_codes::EMBEDDER,
                "no",
                false,
            ))
        }
        fn launcher(&self) -> Result<mvm_client::LocalBackend, Outcome> {
            Err(Outcome::failure(
                MVM_HOSTLIB_EMBEDDER,
                mvm_core::error_codes::EMBEDDER,
                "no",
                false,
            ))
        }
        fn guest(&self) -> Result<std::sync::Arc<dyn guest::GuestOps>, Outcome> {
            Err(Outcome::failure(
                MVM_HOSTLIB_EMBEDDER,
                mvm_core::error_codes::EMBEDDER,
                "no",
                false,
            ))
        }
        fn logs(&self) -> Result<std::sync::Arc<dyn stream::LogSource>, Outcome> {
            Err(Outcome::failure(
                MVM_HOSTLIB_EMBEDDER,
                mvm_core::error_codes::EMBEDDER,
                "no",
                false,
            ))
        }
        fn entrypoint(&self) -> Result<std::sync::Arc<dyn entrypoint::EntrypointOps>, Outcome> {
            Err(Outcome::failure(
                MVM_HOSTLIB_EMBEDDER,
                mvm_core::error_codes::EMBEDDER,
                "no",
                false,
            ))
        }
    }

    #[test]
    fn the_version_packs_major_over_minor() {
        assert_eq!(
            mvm_hostlib_abi_version(),
            (u32::from(MVM_HOSTLIB_ABI_MAJOR) << 16) | u32::from(MVM_HOSTLIB_ABI_MINOR)
        );
    }

    /// Same major, and a minor no newer than ours.
    #[test]
    fn compatibility_needs_the_same_major_and_no_newer_minor() {
        assert!(compatible(1, 0, 1, 0));
        assert!(compatible(1, 0, 1, 3), "an older minor binding still works");
        assert!(
            !compatible(1, 4, 1, 3),
            "a newer minor may call a missing method"
        );
        assert!(!compatible(2, 0, 1, 3), "a different major");
        assert!(!compatible(0, 9, 1, 3), "a different major");
    }

    #[test]
    fn a_call_before_negotiation_is_refused_without_building_a_client() {
        let outcome = handle(false, b"machine.list", b"", &Untouched);
        assert_eq!(outcome.status, MVM_HOSTLIB_ABI_NOT_NEGOTIATED);
    }

    #[test]
    fn manifest_inspection_requires_negotiation_but_not_machine_services() {
        for method in manifest::METHODS {
            let outcome = handle(false, method.as_bytes(), b"{}", &Untouched);
            assert_eq!(outcome.status, MVM_HOSTLIB_ABI_NOT_NEGOTIATED);
            let outcome = handle(true, method.as_bytes(), b"invalid json", &Untouched);
            assert_eq!(outcome.status, MVM_HOSTLIB_INVALID_INPUT);
        }
        let outcome = handle(
            true,
            manifest::VERIFY.as_bytes(),
            br#"{"check_signature":true}"#,
            &Untouched,
        );
        assert_eq!(outcome.status, status::MVM_HOSTLIB_BACKEND);
        let body: serde_json::Value = serde_json::from_slice(&outcome.body).unwrap();
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .contains("--check-signature")
        );
    }

    #[test]
    fn manifest_listing_reads_the_local_registry_without_machine_services() {
        let home = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(home.path());
        let outcome = handle(true, manifest::LIST.as_bytes(), b"{}", &Untouched);
        assert_eq!(outcome.status, status::MVM_HOSTLIB_OK);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&outcome.body).unwrap(),
            serde_json::json!([])
        );
    }

    #[test]
    fn checkpoint_listing_is_negotiated_and_needs_no_machine_services() {
        assert_eq!(
            handle(false, checkpoint::LIST.as_bytes(), b"{}", &Untouched).status,
            MVM_HOSTLIB_ABI_NOT_NEGOTIATED
        );
        assert_eq!(
            handle(true, checkpoint::LIST.as_bytes(), b"[]", &Untouched).status,
            MVM_HOSTLIB_INVALID_INPUT
        );
        let home = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(home.path());
        let outcome = handle(true, checkpoint::LIST.as_bytes(), b"{}", &Untouched);
        assert_eq!(outcome.status, MVM_HOSTLIB_OK);
        assert_eq!(outcome.body, b"[]");
    }

    #[test]
    fn checkpoint_removal_is_host_local_and_requires_negotiation() {
        let home = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(home.path());
        let request = br#"{"id":"absent"}"#;
        assert_eq!(
            handle(false, b"checkpoint.remove", request, &Untouched).status,
            MVM_HOSTLIB_ABI_NOT_NEGOTIATED
        );
        let outcome = handle(true, b"checkpoint.remove", request, &Untouched);
        assert_eq!(outcome.status, MVM_HOSTLIB_OK);
        assert_eq!(outcome.body, b"{}");
        assert!(!mvm_core::config::checkpoints_dir().exists());
    }

    #[test]
    fn checkpoint_lineage_is_negotiated_without_constructing_machine_services() {
        let home = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(home.path());
        let method = checkpoint::VERIFY_LINEAGE.as_bytes();
        let request = br#"{"id":"absent"}"#;
        assert_eq!(
            handle(false, method, request, &Untouched).status,
            MVM_HOSTLIB_ABI_NOT_NEGOTIATED
        );
        assert_eq!(
            handle(true, method, request, &Untouched).status,
            status::MVM_HOSTLIB_BACKEND
        );
        assert!(!mvm_core::config::checkpoints_dir().exists());
        assert!(!home.path().join("keys").exists());
    }

    #[test]
    fn host_local_routes_require_negotiation_without_constructing_services() {
        let home = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(home.path());
        for method in attestation::METHODS.iter().chain(image_admin::METHODS) {
            assert_eq!(
                handle(false, method.as_bytes(), b"{}", &Untouched).status,
                9
            );
            assert_eq!(
                handle(true, method.as_bytes(), b"null", &Untouched).status,
                8
            );
        }
        assert_eq!(
            handle(true, attestation::EXPORT.as_bytes(), b"{}", &Untouched).status,
            0
        );
        assert_eq!(
            handle(true, attestation::STATUS.as_bytes(), b"{}", &Untouched).status,
            0
        );
        assert_eq!(
            handle(true, image_admin::STATUS.as_bytes(), b"{}", &Untouched).status,
            3
        );
        assert_eq!(
            handle(
                true,
                attestation::VERIFY.as_bytes(),
                br#"{"report_path":"absent","trust":{"kind":"self_identity"}}"#,
                &Untouched
            )
            .status,
            3
        );
        assert_eq!(
            handle(
                true,
                image_admin::UPDATE.as_bytes(),
                br#"{"document_path":"absent","bundle_path":"absent"}"#,
                &Untouched
            )
            .status,
            3
        );
    }

    #[test]
    fn recovery_status_and_c_buffer_do_not_depend_on_last_negotiated_minor() {
        assert_eq!((MVM_HOSTLIB_ABI_MAJOR, MVM_HOSTLIB_ABI_MINOR), (1, 15));
        assert_eq!(mvm_hostlib_abi_is_compatible(1, 7), 1);
        assert_eq!(mvm_hostlib_abi_is_compatible(1, 8), 1);
        assert_eq!(mvm_hostlib_abi_is_compatible(1, 9), 1);
        assert_eq!(mvm_hostlib_abi_is_compatible(1, 10), 1);
        assert_eq!(mvm_hostlib_abi_is_compatible(1, 11), 1);
        assert_eq!(mvm_hostlib_abi_is_compatible(1, 12), 1);
        assert_eq!(mvm_hostlib_abi_is_compatible(1, 13), 1);
        assert_eq!(mvm_hostlib_abi_is_compatible(1, 14), 1);
        assert_eq!(mvm_hostlib_abi_is_compatible(1, 15), 1);
        assert_eq!(mvm_hostlib_abi_is_compatible(1, 16), 0);
        for minor in [7, 8, 9, 7] {
            assert_eq!(mvm_hostlib_abi_is_compatible(1, minor), 1);
            let outcome = Outcome::from(mvm_core::client::MvmError::RecoveryRequired {
                machine_id: "machine".into(),
                plan_id: "plan".into(),
                reason: "recover".into(),
            });
            assert_eq!(outcome.status, 12);
            let buffer = into_c_buf(outcome.body);
            // SAFETY: the live buffer is owned here and read before its one paired free.
            let value: serde_json::Value =
                serde_json::from_slice(unsafe { slice::from_raw_parts(buffer.data, buffer.len) })
                    .unwrap();
            assert_eq!(value["details"]["machine_id"], "machine");
            assert_eq!(value["retryable"], false);
            // SAFETY: this is the exact unfreed buffer returned by into_c_buf.
            unsafe { mvm_hostlib_free(buffer) };
        }
    }

    #[test]
    fn an_unknown_method_is_refused_without_building_a_client() {
        let outcome = handle(true, b"machine.shell", b"", &Untouched);
        assert_eq!(outcome.status, MVM_HOSTLIB_INVALID_INPUT);
    }

    #[test]
    fn a_method_that_is_not_utf8_is_refused() {
        let outcome = handle(true, &[0xff, 0xfe], b"", &Untouched);
        assert_eq!(outcome.status, MVM_HOSTLIB_INVALID_INPUT);
    }

    /// A guest method goes to the guest operations, not the client, and a
    /// process that cannot declare itself refuses it.
    #[test]
    fn a_guest_method_is_routed_to_the_guest_operations() {
        let outcome = handle(true, b"guest.proc.list", br#"{"id":"web"}"#, &Undeclared);
        assert_eq!(outcome.status, MVM_HOSTLIB_EMBEDDER);
        let outcome = handle(false, b"guest.proc.list", br#"{"id":"web"}"#, &Untouched);
        assert_eq!(outcome.status, MVM_HOSTLIB_ABI_NOT_NEGOTIATED);
    }

    /// Launch and stream methods need the process declared like every other,
    /// and are refused before negotiation without building anything.
    #[test]
    fn launch_and_stream_methods_are_routed_and_gated() {
        for method in [
            &b"machine.run"[..],
            b"machine.create",
            b"guest.proc.stream.open",
            b"guest.proc.stream.next",
            b"guest.proc.stream.close",
            b"machine.logs.stream.open",
            b"machine.logs.stream.next",
            b"machine.logs.stream.close",
        ] {
            let outcome = handle(false, method, b"{}", &Untouched);
            assert_eq!(outcome.status, MVM_HOSTLIB_ABI_NOT_NEGOTIATED);
            let outcome = handle(true, method, b"{}", &Undeclared);
            assert_eq!(outcome.status, MVM_HOSTLIB_EMBEDDER);
        }
    }

    /// Entrypoint and session methods need the process declared like every
    /// other, and are refused before negotiation without building anything.
    #[test]
    fn entrypoint_and_session_methods_are_routed_and_gated() {
        for method in entrypoint::METHODS {
            let outcome = handle(false, method.as_bytes(), b"{}", &Untouched);
            assert_eq!(outcome.status, MVM_HOSTLIB_ABI_NOT_NEGOTIATED, "{method}");
            let outcome = handle(true, method.as_bytes(), b"{}", &Undeclared);
            assert_eq!(outcome.status, MVM_HOSTLIB_EMBEDDER, "{method}");
        }
    }

    /// A launch reaches the local launcher, whose validation answers first.
    #[test]
    fn a_launch_reaches_the_launcher() {
        let outcome = handle(true, b"machine.run", br#"{"image":"   "}"#, &Mock);
        assert_eq!(outcome.status, status::MVM_HOSTLIB_INVALID_SPEC);
    }

    /// The ABI version a binding negotiates covers every method family.
    #[test]
    fn the_minor_version_covers_the_launch_and_stream_methods() {
        const { assert!(MVM_HOSTLIB_ABI_MINOR >= 2) };
        assert!(compatible(
            1,
            1,
            MVM_HOSTLIB_ABI_MAJOR,
            MVM_HOSTLIB_ABI_MINOR
        ));
        assert!(!compatible(
            1,
            MVM_HOSTLIB_ABI_MINOR + 1,
            MVM_HOSTLIB_ABI_MAJOR,
            MVM_HOSTLIB_ABI_MINOR
        ));
    }

    #[test]
    fn a_negotiated_call_is_answered() {
        let outcome = handle(true, b"machine.list", b"", &Mock);
        assert_eq!(outcome.status, MVM_HOSTLIB_OK);
        assert_eq!(outcome.body, b"[]");
    }

    /// The lifecycle methods are answered by the client like every other
    /// client method: refused before negotiation without building one, and
    /// refused when the process cannot declare itself.
    #[test]
    fn lifecycle_methods_are_routed_to_the_client_and_gated() {
        for method in [
            dispatch::MACHINE_PAUSE,
            dispatch::MACHINE_RESUME,
            dispatch::MACHINE_RECONFIGURE,
            dispatch::MACHINE_SET_TTL,
        ] {
            let request = br#"{"id":"ghost"}"#;
            let outcome = handle(false, method.as_bytes(), request, &Untouched);
            assert_eq!(outcome.status, MVM_HOSTLIB_ABI_NOT_NEGOTIATED, "{method}");
            let outcome = handle(true, method.as_bytes(), request, &Undeclared);
            assert_eq!(outcome.status, MVM_HOSTLIB_EMBEDDER, "{method}");
            let outcome = handle(true, method.as_bytes(), request, &Mock);
            assert_eq!(outcome.status, status::MVM_HOSTLIB_NOT_FOUND, "{method}");
        }
    }

    /// A client that cannot be built reports its own failure.
    #[test]
    fn a_client_failure_is_reported() {
        let outcome = handle(true, b"machine.list", b"", &Undeclared);
        assert_eq!(outcome.status, MVM_HOSTLIB_EMBEDDER);
    }

    /// Through the real entry points: a refusal still leaves a freeable buffer
    /// carrying the error body.
    #[test]
    fn the_entry_point_writes_a_freeable_error_body() {
        let method = b"machine.shell";
        let mut out = MvmHostlibBuf {
            data: ptr::dangling_mut::<u8>(),
            len: 99,
        };
        // SAFETY: the pointers cover their lengths and `out` is writable.
        let status =
            unsafe { mvm_hostlib_call(method.as_ptr(), method.len(), ptr::null(), 0, &mut out) };
        assert!(
            status == MVM_HOSTLIB_ABI_NOT_NEGOTIATED || status == MVM_HOSTLIB_INVALID_INPUT,
            "{status}"
        );
        assert!(!out.data.is_null());
        // SAFETY: `out` came from `mvm_hostlib_call` and is freed once.
        let body = unsafe { slice::from_raw_parts(out.data, out.len) }.to_vec();
        // SAFETY: `out` came from `mvm_hostlib_call` and is freed once; `body` already copied its
        //         bytes.
        unsafe { mvm_hostlib_free(out) };
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(body["code"].is_string());
    }

    #[test]
    fn a_null_out_pointer_is_refused() {
        // SAFETY: a null `out` is the case under test and is never written.
        let status = unsafe { mvm_hostlib_call(ptr::null(), 0, ptr::null(), 0, ptr::null_mut()) };
        assert_eq!(status, MVM_HOSTLIB_INVALID_INPUT);
    }

    #[test]
    fn freeing_a_zeroed_buffer_is_a_no_op() {
        // SAFETY: the empty buffer is always safe to free.
        unsafe { mvm_hostlib_free(MvmHostlibBuf::empty()) };
    }
}
