//! Signed audit segment rotation and authenticated crash recovery.

#[cfg(test)]
use super::write_faults;
use super::{
    AuditError, CURSOR_TAIL_WINDOW, FileAuditSigner, OpenOptions, Path, PathBuf, PlanAuditEntry,
    SignedEnvelope, SyncPolicy, TailScan, before_append, hash_line, last_line, read_tail,
    sync_segment,
};

impl FileAuditSigner {
    /// A handoff record, which belongs to the chain's structure rather than to
    /// any plan. Uses the same unbound sentinels every other non-plan-bound
    /// event uses, so `plan_id == UNBOUND_PLAN_ID` keeps meaning exactly one
    /// thing across the whole stream.
    pub(super) fn handoff_entry(
        &self,
        tenant: &mvm_core::plan::TenantId,
        event: &str,
        labels: std::collections::BTreeMap<String, String>,
    ) -> PlanAuditEntry {
        PlanAuditEntry {
            timestamp: mvm_core::util::time::utc_timestamp_now(),
            tenant: tenant.clone(),
            plan_id: mvm_core::plan::PlanId(
                crate::audit::audit_recorder::UNBOUND_PLAN_ID.to_string(),
            ),
            plan_version: 0,
            bundle_id: None,
            bundle_version: None,
            image_name: crate::audit::audit_recorder::UNBOUND_IMAGE_NAME.to_string(),
            image_sha256: crate::audit::audit_recorder::UNBOUND_IMAGE_SHA256.to_string(),
            event: event.to_string(),
            caller_commitment: None,
            labels,
        }
    }

    /// The sequence number of the segment currently in `active`.
    ///
    /// A file whose first line is a continuation says so itself; anything else
    /// is the genesis segment. Read back off disk rather than cached so a
    /// second writer's rotation is visible to this one.
    fn active_segment_seq(active: &Path) -> Result<u64, AuditError> {
        let content = std::fs::read_to_string(active).map_err(|e| AuditError::Io(e.to_string()))?;
        let Some(first) = content.lines().find(|l| !l.is_empty()) else {
            return Ok(1);
        };
        Ok(serde_json::from_str::<SignedEnvelope>(first)
            .ok()
            .and_then(|e| mvm_core::audit_verify::segment::continuation_from_entry(&e.entry))
            .map_or(1, |c| c.segment))
    }

    /// Seal the active segment and open its successor. Assumes the chain lock
    /// is held.
    ///
    /// Ordering is seal (fsynced) → rename → continue. A missing or zero-byte
    /// successor can be recovered after authenticating its predecessor. A torn
    /// nonempty continuation fails closed rather than guessing its contents.
    pub(super) fn rotate(
        &self,
        active: &Path,
        tenant: &mvm_core::plan::TenantId,
    ) -> Result<(), AuditError> {
        let seq = Self::active_segment_seq(active).map_err(before_append)?;
        let content =
            std::fs::read_to_string(active).map_err(|e| AuditError::BeforeAppend(e.to_string()))?;
        // Counting this segment's own sealing record, which is about to be
        // appended, so the number a successor cross-checks needs no adjustment
        // at the reading end.
        let entries = content.lines().filter(|l| !l.is_empty()).count() as u64 + 1;

        let sealed = mvm_core::audit_verify::segment::Sealed {
            segment: seq,
            next_segment: seq + 1,
            entries,
        };
        let seal_entry = self.handoff_entry(
            tenant,
            mvm_core::audit_verify::segment::CHAIN_SEALED,
            mvm_core::audit_verify::segment::sealed_labels(seq, entries),
        );
        let tip = self.append_locked(active, &seal_entry)?;
        self.finish_rotation(active, tenant, &sealed, tip)
    }

    /// Complete a handoff after the seal is written or authenticated under the lock.
    fn finish_rotation(
        &self,
        active: &Path,
        tenant: &mvm_core::plan::TenantId,
        sealed: &mvm_core::audit_verify::segment::Sealed,
        tip: [u8; 32],
    ) -> Result<(), AuditError> {
        // Another process can hold a batch against this active pathname. Sync
        // its actual inode before renaming it: that process might otherwise
        // reopen the successor and mistake its sync for this segment's.
        #[cfg(test)]
        if write_faults::take(write_faults::Boundary::RotationSegmentSync) {
            return Err(AuditError::Io(
                "injected rotated segment sync failure".into(),
            ));
        }
        OpenOptions::new()
            .append(true)
            .open(active)
            .and_then(|file| sync_segment(&file))
            .map_err(|e| AuditError::Io(e.to_string()))?;
        self.pending_sync
            .lock()
            .expect("pending_sync poisoned")
            .remove(active);

        let sealed_path = active.with_file_name(mvm_core::config::audit_segment_file_name(
            &Self::segment_base(active),
            sealed.segment,
        ));
        match std::fs::symlink_metadata(&sealed_path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => {
                return Err(AuditError::BeforeAppend(format!(
                    "refusing to overwrite existing audit segment {}",
                    sealed_path.display()
                )));
            }
            Err(error) => return Err(AuditError::BeforeAppend(error.to_string())),
        }
        std::fs::rename(active, &sealed_path).map_err(|e| AuditError::Io(e.to_string()))?;
        self.write_continuation(active, tenant, sealed, tip)?;
        OpenOptions::new()
            .append(true)
            .open(active)
            .and_then(|file| sync_segment(&file))
            .map_err(|e| AuditError::Io(e.to_string()))?;
        self.pending_sync
            .lock()
            .expect("pending_sync poisoned")
            .remove(active);
        #[cfg(test)]
        if write_faults::take(write_faults::Boundary::RotationDirectorySync) {
            return Err(AuditError::Io(
                "injected rotation directory sync failure".into(),
            ));
        }
        std::fs::File::open(
            active
                .parent()
                .ok_or_else(|| AuditError::Io("audit segment has no parent".into()))?,
        )
        .and_then(|dir| dir.sync_all())
        .map_err(|e| AuditError::Io(e.to_string()))
    }

    /// Open a fresh active segment continuing `sealed`.
    fn write_continuation(
        &self,
        active: &Path,
        tenant: &mvm_core::plan::TenantId,
        sealed: &mvm_core::audit_verify::segment::Sealed,
        tip: [u8; 32],
    ) -> Result<(), AuditError> {
        let entry = self.handoff_entry(
            tenant,
            mvm_core::audit_verify::segment::CHAIN_CONTINUED,
            mvm_core::audit_verify::segment::continuation_labels(sealed, tip),
        );
        // The one append in this file that signs against a hash it did not read
        // off the file being written: the seed is the *previous* segment's tip.
        // Always a barrier, because everything appended after this depends on
        // it being the file's first line, so it must not be able to arrive
        // second.
        self.write_signed(active, &entry, tip, SyncPolicy::Barrier, false)
            .map(|_| ())
    }

    /// Finish an interrupted rotation.
    ///
    /// A failure before the rename leaves a sealed active file; one after it
    /// can leave a sealed predecessor without an active successor. Authenticate
    /// the surviving history before completing either handoff. In particular,
    /// an absent active file must never seed a new genesis chain and orphan the
    /// sealed segments behind it.
    pub(super) fn recover_active(
        &self,
        active: &Path,
        tenant: &mvm_core::plan::TenantId,
    ) -> Result<(), AuditError> {
        let live = match std::fs::metadata(active) {
            Ok(metadata) => metadata.len(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
            Err(error) => return Err(AuditError::BeforeAppend(error.to_string())),
        };
        if live > 0 {
            let mut file = OpenOptions::new()
                .read(true)
                .open(active)
                .map_err(|e| AuditError::BeforeAppend(e.to_string()))?;
            let mut window = CURSOR_TAIL_WINDOW.min(live);
            loop {
                let tail = read_tail(&mut file, live, window).map_err(before_append)?;
                match last_line(&tail, window >= live) {
                    TailScan::Line(line) => {
                        let envelope: SignedEnvelope = serde_json::from_slice(line)
                            .map_err(|e| AuditError::BeforeAppend(e.to_string()))?;
                        if mvm_core::audit_verify::segment::sealed_from_entry(&envelope.entry)
                            .is_some()
                        {
                            let (sealed, tip) =
                                self.authenticated_predecessor(active, active, tenant)?;
                            self.finish_rotation(active, tenant, &sealed, tip)?;
                        }
                        break;
                    }
                    TailScan::Empty => {
                        return Err(AuditError::BeforeAppend(
                            "nonempty active audit segment has no signed records".into(),
                        ));
                    }
                    TailScan::Truncated => {
                        return Err(AuditError::TruncatedTail {
                            path: active.display().to_string(),
                        });
                    }
                    TailScan::NeedMore => window = (window * 4).min(live),
                }
            }
            return Ok(());
        }
        let base = Self::segment_base(active);
        let dir = active.parent().unwrap_or(Path::new("."));
        let Some((seq, sealed_path)) = highest_sealed_segment(dir, &base).map_err(before_append)?
        else {
            // No sealed segments: this really is a fresh genesis chain.
            return Ok(());
        };
        let (sealed, tip) = self.authenticated_predecessor(active, &sealed_path, tenant)?;
        if sealed.segment != seq {
            return Err(AuditError::BeforeAppend(format!(
                "audit segment {} seals segment {} but is filed as {seq}",
                sealed_path.display(),
                sealed.segment
            )));
        }
        self.write_continuation(active, tenant, &sealed, tip)
    }

    /// Authenticate a predecessor from the verified stream, not just its last
    /// signature: a signed seal from a different history must not authorize it.
    fn authenticated_predecessor(
        &self,
        active: &Path,
        predecessor_path: &Path,
        tenant: &mvm_core::plan::TenantId,
    ) -> Result<(mvm_core::audit_verify::segment::Sealed, [u8; 32]), AuditError> {
        let dir = active.parent().unwrap_or(Path::new("."));
        let base = Self::segment_base(active);
        let history = mvm_core::audit_verify::set::read_verified_history(
            dir,
            &base,
            &self.signing_key.verifying_key(),
        )
        .map_err(|e| AuditError::BeforeAppend(format!("verifying predecessor history: {e}")))?;
        let last = history.segments.last();
        let predecessor = match last {
            Some(segment) if segment.path == predecessor_path => Some(segment),
            Some(segment)
                if segment.path == active && segment.active && segment.content.is_empty() =>
            {
                history
                    .segments
                    .len()
                    .checked_sub(2)
                    .and_then(|index| history.segments.get(index))
                    .filter(|previous| previous.path == predecessor_path)
            }
            _ => None,
        }
        .ok_or_else(|| {
            AuditError::BeforeAppend("verified predecessor segment disappeared".into())
        })?;
        let Some(last) = predecessor.content.lines().rfind(|l| !l.is_empty()) else {
            return Err(AuditError::BeforeAppend(format!(
                "newest audit segment {} is empty; refusing to continue",
                predecessor_path.display()
            )));
        };
        let envelope: SignedEnvelope =
            serde_json::from_str(last).map_err(|e| AuditError::BeforeAppend(e.to_string()))?;
        let Some(sealed) = mvm_core::audit_verify::segment::sealed_from_entry(&envelope.entry)
        else {
            // The newest segment on disk does not end with a sealing record, so
            // it was never retired. Refuse rather than guess: appending a
            // continuation onto an unsealed predecessor would fabricate a
            // handoff the writer never made.
            return Err(AuditError::BeforeAppend(format!(
                "audit segment {} is the newest on disk but carries no sealing record; \
                 refusing to continue a chain that was never sealed",
                predecessor_path.display()
            )));
        };
        if sealed.segment != predecessor.seq
            || predecessor
                .content
                .lines()
                .filter(|line| !line.is_empty())
                .count() as u64
                != sealed.entries
        {
            return Err(AuditError::BeforeAppend(format!(
                "audit segment {} seal does not match its verified contents",
                predecessor_path.display()
            )));
        }
        if self.fixed_file.is_none() && envelope.entry.tenant != *tenant {
            return Err(AuditError::BeforeAppend(format!(
                "audit segment {} belongs to a different tenant",
                predecessor_path.display()
            )));
        }
        Ok((sealed, hash_line(last.as_bytes())))
    }
}

/// The highest-numbered sealed segment for `base` in `dir`, if any.
fn highest_sealed_segment(dir: &Path, base: &str) -> Result<Option<(u64, PathBuf)>, AuditError> {
    let mut best: Option<(u64, PathBuf)> = None;
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(AuditError::Io(e.to_string())),
    };
    for entry in entries {
        let entry = entry.map_err(|e| AuditError::Io(e.to_string()))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(seq) = mvm_core::config::audit_segment_seq(name, base) else {
            continue;
        };
        if best.as_ref().is_none_or(|(b, _)| seq > *b) {
            best = Some((seq, entry.path()));
        }
    }
    Ok(best)
}

#[cfg(test)]
mod tests {
    use super::super::RotationPolicy;
    use super::super::tests::{fresh_key, make_entry};
    use super::*;
    use crate::audit::signer::AuditSigner;
    mod highest_sealed_segment_tests {
        use super::super::highest_sealed_segment;
        use mvm_core::config::audit_segment_file_name;

        /// Write the named segments and return the directory holding them.
        fn dir_with(base: &str, seqs: &[u64]) -> tempfile::TempDir {
            let dir = tempfile::tempdir().expect("tempdir");
            for seq in seqs {
                std::fs::write(
                    dir.path().join(audit_segment_file_name(base, *seq)),
                    b"{}\n",
                )
                .expect("write segment");
            }
            dir
        }

        /// The point of the function: the *highest* sequence wins.
        ///
        /// This kills a sign flip (`>` becoming `<`) but deliberately does not
        /// claim to kill `>` becoming `==`. Under `==` the function keeps
        /// whatever `read_dir` yields first, and `read_dir` order is
        /// unspecified — a test asserting otherwise would pass or fail on the
        /// filesystem's whim, which is worse than not asserting it. That
        /// mutant is declared an accepted miss with the reason spelled out.
        #[test]
        fn the_highest_sequence_wins_not_the_lowest() {
            let dir = dir_with("local", &[3, 1, 7, 2]);
            let (seq, path) = highest_sealed_segment(dir.path(), "local")
                .expect("scan")
                .expect("a segment exists");
            assert_eq!(seq, 7);
            assert!(path.ends_with(audit_segment_file_name("local", 7)));
        }

        /// One segment is the degenerate case the comparison never runs on.
        #[test]
        fn a_lone_segment_is_the_highest() {
            let dir = dir_with("local", &[4]);
            let (seq, _) = highest_sealed_segment(dir.path(), "local")
                .expect("scan")
                .expect("a segment exists");
            assert_eq!(seq, 4);
        }

        /// A tenant whose name prefixes another must not adopt its segments —
        /// `local` and `local-two` share a prefix but not a chain.
        #[test]
        fn segments_of_a_similarly_named_tenant_are_not_adopted() {
            let dir = dir_with("local", &[2]);
            std::fs::write(
                dir.path().join(audit_segment_file_name("local-two", 9)),
                b"{}\n",
            )
            .expect("write other tenant");

            let (seq, _) = highest_sealed_segment(dir.path(), "local")
                .expect("scan")
                .expect("a segment exists");
            assert_eq!(seq, 2, "9 belongs to local-two");
        }

        #[test]
        fn an_empty_directory_has_no_sealed_segment() {
            let dir = tempfile::tempdir().expect("tempdir");
            assert!(
                highest_sealed_segment(dir.path(), "local")
                    .expect("scan")
                    .is_none()
            );
        }

        /// A missing directory is not an error — a chain that never rotated
        /// has no segment directory to read.
        #[test]
        fn a_missing_directory_reports_no_segment_rather_than_failing() {
            let dir = tempfile::tempdir().expect("tempdir");
            let gone = dir.path().join("never-created");
            assert!(
                highest_sealed_segment(&gone, "local")
                    .expect("scan")
                    .is_none()
            );
        }

        /// Files that are not segments of this chain are skipped, including
        /// the active chain file itself.
        #[test]
        fn non_segment_files_are_ignored() {
            let dir = dir_with("local", &[1]);
            for junk in ["local.jsonl", "local.seg-notanumber.jsonl", "README.md"] {
                std::fs::write(dir.path().join(junk), b"x").expect("write junk");
            }
            let (seq, _) = highest_sealed_segment(dir.path(), "local")
                .expect("scan")
                .expect("a segment exists");
            assert_eq!(seq, 1);
        }
    }
    #[tokio::test]
    async fn rotation_syncs_the_sealed_predecessor_before_batch_flush() {
        let (_env, _home) = crate::test_fixtures::isolated_mvm_home();
        let dir = tempfile::tempdir().unwrap();
        let signer = FileAuditSigner::open(fresh_key(), dir.path())
            .unwrap()
            .with_rotation(RotationPolicy::at_bytes(1));
        let active = dir.path().join("local.jsonl");
        let sealed = dir
            .path()
            .join(mvm_core::config::audit_segment_file_name("local", 1));

        signer.begin_batch();
        signer
            .sign_and_emit(&make_entry("local", "plan.admitted"))
            .await
            .unwrap();
        signer
            .sign_and_emit(&make_entry("local", "audit.journal.ready"))
            .await
            .unwrap();
        assert!(sealed.exists(), "the fixture must have rotated");
        assert!(active.exists(), "rotation must open a successor");
        let owed = signer.pending_sync.lock().unwrap().clone();
        assert!(
            !owed.contains(&sealed),
            "the predecessor must be synced before the chain lock is released"
        );
        assert!(owed.contains(&active), "successor was not synced");
        signer.end_batch().unwrap();
    }

    #[tokio::test]
    async fn power_loss_after_a_rotation_inside_a_batch_keeps_the_chain() {
        let (_env, _home) = crate::test_fixtures::isolated_mvm_home();
        let dir = tempfile::tempdir().unwrap();
        let signer = FileAuditSigner::open(fresh_key(), dir.path())
            .unwrap()
            .with_rotation(RotationPolicy::at_bytes(1));
        signer.begin_batch();
        for event in ["plan.admitted", "audit.journal.ready"] {
            signer
                .sign_and_emit(&make_entry("local", event))
                .await
                .unwrap();
        }
        write_faults::lose_unsynced(dir.path());

        mvm_core::audit_verify::set::verify_segment_set(
            dir.path(),
            "local",
            &signer.verifying_key(),
        )
        .expect("the chain must survive losing every unsynced byte");
        let sealed = std::fs::read_to_string(
            dir.path()
                .join(mvm_core::config::audit_segment_file_name("local", 1)),
        )
        .unwrap();
        assert!(sealed.contains("plan.admitted"), "{sealed}");
    }

    #[tokio::test]
    async fn a_new_segment_takes_no_record_until_its_name_is_synced() {
        let (_env, _home) = crate::test_fixtures::isolated_mvm_home();
        let dir = tempfile::tempdir().unwrap();
        let signer = FileAuditSigner::open(fresh_key(), dir.path()).unwrap();
        let active = dir.path().join("local.jsonl");
        signer.begin_batch();
        // Twice: the retry finds the file present but still empty.
        for _ in 0..2 {
            let fault =
                write_faults::Guard::arm(write_faults::Boundary::SegmentCreateDirectorySync);
            signer
                .sign_and_emit(&make_entry("local", "plan.admitted"))
                .await
                .expect_err("an unsynced segment name must refuse the append");
            assert!(fault.consumed());
            assert_eq!(std::fs::read(&active).unwrap(), b"");
        }
        assert!(!write_faults::was_synced(dir.path()));
        signer
            .sign_and_emit(&make_entry("local", "plan.admitted"))
            .await
            .unwrap();
        assert!(write_faults::was_synced(dir.path()));
        signer.end_batch().unwrap();
    }

    #[tokio::test]
    async fn a_failed_predecessor_sync_refuses_rotation_before_rename() {
        let (_env, _home) = crate::test_fixtures::isolated_mvm_home();
        let dir = tempfile::tempdir().unwrap();
        let signer = FileAuditSigner::open(fresh_key(), dir.path())
            .unwrap()
            .with_rotation(RotationPolicy::at_bytes(1));
        signer.begin_batch();
        signer
            .sign_and_emit(&make_entry("local", "plan.admitted"))
            .await
            .unwrap();
        let fault = write_faults::Guard::arm(write_faults::Boundary::RotationSegmentSync);
        let error = signer
            .sign_and_emit(&make_entry("local", "audit.journal.ready"))
            .await
            .expect_err("failed predecessor sync must refuse the handoff");
        assert!(fault.consumed());
        assert!(
            error.to_string().contains("rotated segment sync"),
            "{error}"
        );
        assert!(
            !dir.path()
                .join(mvm_core::config::audit_segment_file_name("local", 1))
                .exists()
        );
        signer.end_batch().unwrap();
    }

    #[tokio::test]
    async fn a_sealed_active_file_after_failed_sync_completes_handoff_on_retry() {
        let (_env, _home) = crate::test_fixtures::isolated_mvm_home();
        let dir = tempfile::tempdir().unwrap();
        let key = fresh_key();
        let signer = FileAuditSigner::open(key.clone(), dir.path())
            .unwrap()
            .with_rotation(RotationPolicy::at_bytes(1));
        signer
            .sign_and_emit(&make_entry("local", "plan.admitted"))
            .await
            .unwrap();
        let fault = write_faults::Guard::arm(write_faults::Boundary::RotationSegmentSync);
        signer
            .sign_and_emit(&make_entry("local", "audit.journal.ready"))
            .await
            .expect_err("rotation did not durably seal the predecessor");
        assert!(fault.consumed());
        drop(fault);

        let retry = FileAuditSigner::open(key, dir.path())
            .unwrap()
            .with_rotation(RotationPolicy::never());
        retry
            .sign_and_emit(&make_entry("local", "audit.journal.ready"))
            .await
            .expect("an authenticated active seal permits the handoff after the fault clears");
        let sealed = dir
            .path()
            .join(mvm_core::config::audit_segment_file_name("local", 1));
        assert!(sealed.exists());
        mvm_core::audit_verify::set::verify_segment_set(
            dir.path(),
            "local",
            &retry.verifying_key(),
        )
        .expect("the recovered chain must verify from genesis");
    }

    #[tokio::test]
    async fn fixed_file_recovers_a_different_tenants_authenticated_seal() {
        let (_env, _home) = crate::test_fixtures::isolated_mvm_home();
        let dir = tempfile::tempdir().unwrap();
        let active = dir.path().join("shared.jsonl");
        let key = fresh_key();
        let signer = FileAuditSigner::open_file(key.clone(), &active)
            .unwrap()
            .with_rotation(RotationPolicy::at_bytes(1));
        signer
            .sign_and_emit(&make_entry("tenant-a", "plan.admitted"))
            .await
            .unwrap();
        let fault = write_faults::Guard::arm(write_faults::Boundary::RotationSegmentSync);
        signer
            .sign_and_emit(&make_entry("tenant-a", "audit.journal.ready"))
            .await
            .expect_err("the interrupted handoff must fail");
        assert!(fault.consumed());
        drop(fault);
        let retry = FileAuditSigner::open_file(key, &active)
            .unwrap()
            .with_rotation(RotationPolicy::never());
        retry
            .sign_and_emit(&make_entry("tenant-b", "plan.admitted"))
            .await
            .expect("a fixed-file stream may hand off between tenants");
        mvm_core::audit_verify::set::verify_segment_set(
            dir.path(),
            "shared",
            &retry.verifying_key(),
        )
        .expect("the full shared stream must verify");
    }

    #[tokio::test]
    async fn fixed_file_recovers_after_rename_for_a_different_tenant() {
        let (_env, _home) = crate::test_fixtures::isolated_mvm_home();
        let dir = tempfile::tempdir().unwrap();
        let active = dir.path().join("shared.jsonl");
        let key = fresh_key();
        let signer = FileAuditSigner::open_file(key.clone(), &active)
            .unwrap()
            .with_rotation(RotationPolicy::at_bytes(1));
        signer
            .sign_and_emit(&make_entry("tenant-a", "plan.admitted"))
            .await
            .unwrap();
        let fault = write_faults::Guard::arm(write_faults::Boundary::RotationDirectorySync);
        signer
            .sign_and_emit(&make_entry("tenant-a", "audit.journal.ready"))
            .await
            .expect_err("the interrupted handoff must fail");
        assert!(fault.consumed());
        drop(fault);
        std::fs::remove_file(&active).unwrap();
        let retry = FileAuditSigner::open_file(key, &active)
            .unwrap()
            .with_rotation(RotationPolicy::never());
        retry
            .sign_and_emit(&make_entry("tenant-b", "plan.admitted"))
            .await
            .expect("a verified predecessor is independent of the next writer");
        mvm_core::audit_verify::set::verify_segment_set(
            dir.path(),
            "shared",
            &retry.verifying_key(),
        )
        .expect("the full shared stream must verify");
    }

    #[tokio::test]
    async fn a_zero_byte_successor_recovers_the_authenticated_predecessor() {
        let (_env, _home) = crate::test_fixtures::isolated_mvm_home();
        let dir = tempfile::tempdir().unwrap();
        let active = dir.path().join("shared.jsonl");
        let key = fresh_key();
        let signer = FileAuditSigner::open_file(key.clone(), &active)
            .unwrap()
            .with_rotation(RotationPolicy::at_bytes(1));
        signer
            .sign_and_emit(&make_entry("tenant-a", "plan.admitted"))
            .await
            .unwrap();
        let fault = write_faults::Guard::arm(write_faults::Boundary::RotationDirectorySync);
        signer
            .sign_and_emit(&make_entry("tenant-a", "audit.journal.ready"))
            .await
            .expect_err("the interrupted handoff must fail");
        assert!(fault.consumed());
        drop(fault);
        // A crash can leave the newly opened successor with no continuation.
        std::fs::write(&active, b"").unwrap();
        let retry = FileAuditSigner::open_file(key, &active)
            .unwrap()
            .with_rotation(RotationPolicy::never());
        retry
            .sign_and_emit(&make_entry("tenant-b", "plan.admitted"))
            .await
            .expect("an empty successor cannot obscure its verified predecessor");
        mvm_core::audit_verify::set::verify_segment_set(
            dir.path(),
            "shared",
            &retry.verifying_key(),
        )
        .expect("the recovered shared stream must verify");
    }

    #[tokio::test]
    async fn interrupted_seal_with_tampered_history_refuses_recovery() {
        let (_env, _home) = crate::test_fixtures::isolated_mvm_home();
        let dir = tempfile::tempdir().unwrap();
        let key = fresh_key();
        let active = dir.path().join("local.jsonl");
        let signer = FileAuditSigner::open(key.clone(), dir.path())
            .unwrap()
            .with_rotation(RotationPolicy::at_bytes(1));
        signer
            .sign_and_emit(&make_entry("local", "plan.admitted"))
            .await
            .unwrap();
        let fault = write_faults::Guard::arm(write_faults::Boundary::RotationSegmentSync);
        signer
            .sign_and_emit(&make_entry("local", "audit.journal.ready"))
            .await
            .expect_err("the interrupted handoff must fail");
        assert!(fault.consumed());
        drop(fault);
        let content = std::fs::read_to_string(&active).unwrap();
        let mut lines: Vec<&str> = content.lines().collect();
        lines.remove(0);
        std::fs::write(&active, format!("{}\n", lines.join("\n"))).unwrap();

        let retry = FileAuditSigner::open(key, dir.path())
            .unwrap()
            .with_rotation(RotationPolicy::never());
        retry
            .sign_and_emit(&make_entry("local", "audit.journal.ready"))
            .await
            .expect_err("a signed seal without authenticated history must be refused");
        assert!(
            !dir.path()
                .join(mvm_core::config::audit_segment_file_name("local", 1))
                .exists()
        );
    }

    #[tokio::test]
    async fn an_empty_sealed_predecessor_cannot_seed_a_new_active_chain() {
        let (_env, _home) = crate::test_fixtures::isolated_mvm_home();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path()
                .join(mvm_core::config::audit_segment_file_name("local", 1)),
            b"",
        )
        .unwrap();
        let signer = FileAuditSigner::open(fresh_key(), dir.path()).unwrap();
        let error = signer
            .sign_and_emit(&make_entry("local", "audit.journal.ready"))
            .await
            .expect_err("an empty predecessor cannot authorize a continuation");
        assert!(
            error
                .to_string()
                .contains("retired but carries no sealing record"),
            "{error}"
        );
        assert!(!dir.path().join("local.jsonl").exists());
    }

    #[tokio::test]
    async fn a_failed_directory_sync_refuses_rotation() {
        let (_env, _home) = crate::test_fixtures::isolated_mvm_home();
        let dir = tempfile::tempdir().unwrap();
        let signer = FileAuditSigner::open(fresh_key(), dir.path())
            .unwrap()
            .with_rotation(RotationPolicy::at_bytes(1));
        signer
            .sign_and_emit(&make_entry("local", "plan.admitted"))
            .await
            .unwrap();
        let fault = write_faults::Guard::arm(write_faults::Boundary::RotationDirectorySync);
        let error = signer
            .sign_and_emit(&make_entry("local", "audit.journal.ready"))
            .await
            .expect_err("failed directory sync must refuse the handoff");
        assert!(fault.consumed());
        assert!(
            error.to_string().contains("rotation directory sync"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn interrupted_rotation_recovers_an_authenticated_seal() {
        let (_env, _home) = crate::test_fixtures::isolated_mvm_home();
        let dir = tempfile::tempdir().unwrap();
        let key = fresh_key();
        let signer = FileAuditSigner::open(key.clone(), dir.path())
            .unwrap()
            .with_rotation(RotationPolicy::at_bytes(1));
        signer
            .sign_and_emit(&make_entry("local", "plan.admitted"))
            .await
            .unwrap();
        let fault = write_faults::Guard::arm(write_faults::Boundary::RotationDirectorySync);
        signer
            .sign_and_emit(&make_entry("local", "audit.journal.ready"))
            .await
            .expect_err("rotation did not finish");
        assert!(fault.consumed());
        drop(fault);
        std::fs::remove_file(dir.path().join("local.jsonl")).unwrap();

        let retry = FileAuditSigner::open(key, dir.path())
            .unwrap()
            .with_rotation(RotationPolicy::never());
        retry
            .sign_and_emit(&make_entry("local", "audit.journal.ready"))
            .await
            .expect("the intact predecessor permits recovery");
        assert!(dir.path().join("local.jsonl").exists());
    }

    #[tokio::test]
    async fn blank_active_segment_cannot_restart_a_sealed_chain_at_genesis() {
        let (_env, _home) = crate::test_fixtures::isolated_mvm_home();
        let dir = tempfile::tempdir().unwrap();
        let key = fresh_key();
        let signer = FileAuditSigner::open(key.clone(), dir.path())
            .unwrap()
            .with_rotation(RotationPolicy::at_bytes(1));
        signer
            .sign_and_emit(&make_entry("local", "plan.admitted"))
            .await
            .unwrap();
        let fault = write_faults::Guard::arm(write_faults::Boundary::RotationDirectorySync);
        signer
            .sign_and_emit(&make_entry("local", "audit.journal.ready"))
            .await
            .expect_err("rotation did not finish");
        assert!(fault.consumed());
        drop(fault);
        let active = dir.path().join("local.jsonl");
        std::fs::write(&active, b"\n").unwrap();

        let retry = FileAuditSigner::open(key, dir.path())
            .unwrap()
            .with_rotation(RotationPolicy::never());
        retry
            .sign_and_emit_required(&make_entry("local", "audit.journal.ready"))
            .await
            .expect_err("blank active file must not restart the chain");
        assert_eq!(std::fs::read(&active).unwrap(), b"\n");
    }

    #[tokio::test]
    async fn interrupted_rotation_refuses_a_tampered_predecessor_seal() {
        let (_env, _home) = crate::test_fixtures::isolated_mvm_home();
        let dir = tempfile::tempdir().unwrap();
        let key = fresh_key();
        let signer = FileAuditSigner::open(key.clone(), dir.path())
            .unwrap()
            .with_rotation(RotationPolicy::at_bytes(1));
        signer
            .sign_and_emit(&make_entry("local", "plan.admitted"))
            .await
            .unwrap();
        let fault = write_faults::Guard::arm(write_faults::Boundary::RotationDirectorySync);
        signer
            .sign_and_emit(&make_entry("local", "audit.journal.ready"))
            .await
            .expect_err("rotation did not finish");
        assert!(fault.consumed());
        drop(fault);
        std::fs::remove_file(dir.path().join("local.jsonl")).unwrap();

        let sealed = dir
            .path()
            .join(mvm_core::config::audit_segment_file_name("local", 1));
        let content = std::fs::read_to_string(&sealed).unwrap();
        let mut lines: Vec<String> = content.lines().map(str::to_string).collect();
        let mut last: serde_json::Value = serde_json::from_str(lines.last().unwrap()).unwrap();
        let signature = last["signature"].as_str().unwrap();
        let replacement = if signature.starts_with('A') { "B" } else { "A" };
        last["signature"] = format!("{replacement}{}", &signature[1..]).into();
        *lines.last_mut().unwrap() = last.to_string();
        std::fs::write(&sealed, format!("{}\n", lines.join("\n"))).unwrap();

        let retry = FileAuditSigner::open(key, dir.path())
            .unwrap()
            .with_rotation(RotationPolicy::never());
        retry
            .sign_and_emit(&make_entry("local", "audit.journal.ready"))
            .await
            .expect_err("a forged seal cannot seed a signed continuation");
        assert!(!dir.path().join("local.jsonl").exists());
    }

    #[tokio::test]
    async fn interrupted_rotation_refuses_a_valid_seal_from_another_history() {
        let (_env, _home) = crate::test_fixtures::isolated_mvm_home();
        let left = tempfile::tempdir().unwrap();
        let right = tempfile::tempdir().unwrap();
        let key = fresh_key();
        for (dir, event) in [(&left, "plan.admitted"), (&right, "plan.verified")] {
            let signer = FileAuditSigner::open(key.clone(), dir.path())
                .unwrap()
                .with_rotation(RotationPolicy::at_bytes(1));
            signer
                .sign_and_emit(&make_entry("local", event))
                .await
                .unwrap();
            let fault = write_faults::Guard::arm(write_faults::Boundary::RotationDirectorySync);
            signer
                .sign_and_emit(&make_entry("local", "audit.journal.ready"))
                .await
                .expect_err("rotation did not finish");
            assert!(fault.consumed());
            drop(fault);
            std::fs::remove_file(dir.path().join("local.jsonl")).unwrap();
        }
        let sealed_name = mvm_core::config::audit_segment_file_name("local", 1);
        let left_path = left.path().join(&sealed_name);
        let left_content = std::fs::read_to_string(&left_path).unwrap();
        let right_content = std::fs::read_to_string(right.path().join(sealed_name)).unwrap();
        let mut lines: Vec<&str> = left_content.lines().collect();
        *lines.last_mut().unwrap() = right_content.lines().last().unwrap();
        std::fs::write(&left_path, format!("{}\n", lines.join("\n"))).unwrap();

        let retry = FileAuditSigner::open(key, left.path())
            .unwrap()
            .with_rotation(RotationPolicy::never());
        retry
            .sign_and_emit(&make_entry("local", "audit.journal.ready"))
            .await
            .expect_err("a seal from a different segment cannot authorize recovery");
        assert!(!left.path().join("local.jsonl").exists());
    }

    #[tokio::test]
    async fn interrupted_rotation_refuses_another_tenants_valid_segment() {
        let (_env, _home) = crate::test_fixtures::isolated_mvm_home();
        let dir = tempfile::tempdir().unwrap();
        let key = fresh_key();
        let signer = FileAuditSigner::open(key.clone(), dir.path())
            .unwrap()
            .with_rotation(RotationPolicy::at_bytes(1));
        signer
            .sign_and_emit(&make_entry("other", "plan.admitted"))
            .await
            .unwrap();
        let fault = write_faults::Guard::arm(write_faults::Boundary::RotationDirectorySync);
        signer
            .sign_and_emit(&make_entry("other", "audit.journal.ready"))
            .await
            .expect_err("rotation did not finish");
        assert!(fault.consumed());
        drop(fault);
        std::fs::rename(
            dir.path()
                .join(mvm_core::config::audit_segment_file_name("other", 1)),
            dir.path()
                .join(mvm_core::config::audit_segment_file_name("local", 1)),
        )
        .unwrap();

        let retry = FileAuditSigner::open(key, dir.path())
            .unwrap()
            .with_rotation(RotationPolicy::never());
        retry
            .sign_and_emit(&make_entry("local", "audit.journal.ready"))
            .await
            .expect_err("another tenant's seal cannot seed this chain");
        assert!(!dir.path().join("local.jsonl").exists());
    }
}
