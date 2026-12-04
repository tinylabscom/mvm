//! `mvmctl trust audit` subcommand handlers.

mod consistency;
mod inspect;
mod merkle;
mod prune;
mod sessions;
mod usage;
pub(in crate::commands) use consistency::{
    ConsistencyRoots, VerifyConsistencyArgs, prove_consistency, verify_consistency,
};
#[cfg(test)]
pub(in crate::commands) use sessions::{SessionsArgs, ShowArgs, VerifyArgs};

use anyhow::{Context, Result};
use clap::{Args as ClapArgs, Subcommand};
use std::io::Write;

use crate::ui;

use std::path::PathBuf;

use ed25519_dalek::VerifyingKey;
use mvm_client::audit::chain::supervisor::SignedEnvelope;
use mvm_client::audit::{AuditSourceId, AuditSourceKind, LocalAuditReader};
use mvm_contract::merkle::{InclusionProof, SignedAuditRoot, verify_membership};
use mvm_core::user_config::MvmConfig;

use super::Cli;
use mvm_client::audit::chain::decisions::DecisionStore;
use mvm_client::audit::chain::emitter::{AuditEmitter, audit_path_for_tenant, default_audit_dir};
use mvm_client::host_keypair;
use mvm_contract::provenance::DecisionId;

use inspect::audit_tail;
pub(in crate::commands) use merkle::load_verifying_key;
use merkle::{audit_prove, audit_publish_root, audit_verify_inclusion};
use prune::audit_prune;

#[derive(ClapArgs, Debug, Clone)]
pub(in crate::commands) struct Args {
    #[command(subcommand)]
    pub action: AuditAction,
}

#[derive(Subcommand, Debug, Clone)]
pub(in crate::commands) enum AssetAction {
    /// Print the canonical content identity of a file or directory tree —
    /// the same digest admission records for a bound asset. Compare it
    /// against `plan.asset_identities` labels in the chain-signed log.
    Id {
        /// File or directory to hash. Directories hash as the deterministic
        /// manifest of their complete tree (sorted relative paths; symlinks
        /// hashed by target; the same walk the mount materializer copies).
        path: PathBuf,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub(in crate::commands) enum AuditAction {
    /// Show the last N audit events (default: 20). Reads the legacy
    /// `~/.mvm/log/audit.jsonl` LocalAudit stream; pass `--chain` to
    /// follow the chain-signed log at `~/.mvm/audit/<tenant>.jsonl`.
    Tail {
        /// Number of lines to show
        #[arg(long, short = 'n', default_value = "20")]
        lines: usize,
        /// Follow log output (poll every 500 ms until Ctrl-C)
        #[arg(long, short = 'f')]
        follow: bool,
        /// Read the chain-signed log (`~/.mvm/audit/<tenant>.jsonl`)
        /// instead of the legacy LocalAudit log.
        #[arg(long)]
        chain: bool,
        /// Tenant whose chain to tail when `--chain` is set.
        /// Defaults to `"local"` (one-host = one-tenant).
        #[arg(long, default_value = "local")]
        tenant: String,
    },
    /// Verify the chain-signed audit log, or one session in it.
    ///
    /// Without SESSION, walks every segment from genesis and exits nonzero on
    /// any signature or chain-link failure. With SESSION, also holds the
    /// session to its `session.sealed` record and prints VERIFIED, MISMATCH
    /// with the reason, UNSEALED, or NOT_FOUND (exit 0, 1, 2, 3).
    Verify(sessions::VerifyArgs),
    /// List the sessions in the chain-signed log: one row per admitted run.
    Sessions(sessions::SessionsArgs),
    /// Asset content identities: recompute the canonical digest of a file
    /// or directory tree so it can be compared against the identities
    /// recorded in a run's signed plan or audit chain — `mvmctl trust audit
    /// tail --chain` shows them; comparing digests is the whole check.
    Asset {
        #[command(subcommand)]
        action: AssetAction,
    },
    /// Delete retired audit segments, recording the removal in the chain.
    ///
    /// Only a prefix can be pruned — segments 1 through `--through` — because
    /// that leaves exactly one boundary between what went and what stayed, and
    /// it is the one boundary the surviving chain can still corroborate.
    ///
    /// Refuses on a chain that does not verify: pruning a broken chain would
    /// delete the evidence of whatever broke it.
    Prune {
        /// Highest segment sequence number to remove. The range is always
        /// 1..=THROUGH.
        #[arg(long)]
        through: u64,
        /// Tenant whose chain to prune. Defaults to `"local"`.
        #[arg(long, default_value = "local")]
        tenant: String,
        /// Required. Pruning destroys evidence that cannot be reconstructed;
        /// without this the command reports what it would remove and stops.
        #[arg(long)]
        ack: bool,
    },
    /// Show a session's audit entries, across every segment, from a chain
    /// that verifies.
    Show(sessions::ShowArgs),
    /// Show one workload's evidence across replacements: its launches,
    /// refusals, quarantine and replacement, in chain order, from a chain that
    /// verifies.
    Timeline(sessions::TimelineArgs),
    /// Run a read-only security-posture self-test. Reports the live
    /// state of the host's mitigations (host
    /// signer present, audit chain verifiable, allowlists populated,
    /// overlay root 0700, TLS minimum pinned, …) so an operator
    /// can confirm their config without reading source.
    ///
    /// Read-only: makes no network calls, writes no files, mutates
    /// no state.
    Posture {
        /// Emit a machine-readable JSON object to stdout instead of
        /// the human-readable summary. Useful for monitoring +
        /// configuration-drift detection.
        #[arg(long)]
        json: bool,
    },
    /// Verify a destruction certificate (or array of certificates)
    /// produced by overlay erasure tooling. Designed for use by an
    /// off-host auditor — the verifier needs only the certificate
    /// file + (optionally) the operator's host identity pubkey
    /// + (optionally) the operator's audit chain file.
    ///
    /// Each certificate carries an
    /// Ed25519 signature over the destruction receipt fields; this
    /// command checks the signature and refuses tampered fields.
    /// When `--chain` is also supplied, cross-references each cert
    /// against the chain's `lifecycle.tenant.destroyed` entries by
    /// SHA-256 fingerprint — the third axis of the three-axis
    /// verification matrix (signature + pubkey + chain anchor).
    VerifyCert {
        /// Path to the certificate file. Pass `-` to read from
        /// stdin. Accepts either a single `SignedDestructionReceipt`
        /// object or a JSON array of them.
        cert: String,
        /// Optional path to the operator's host identity pubkey.
        /// When supplied, each certificate's embedded signer_pubkey
        /// must match byte-for-byte. The file is the URL-safe-no-pad
        /// base64 form of the 32-byte Ed25519 public key (the same
        /// shape `~/.mvm/keys/host-signer.pub` encodes; pass it
        /// through `cat host-signer.pub | base64`).
        #[arg(long)]
        pubkey: Option<std::path::PathBuf>,
        /// Optional path to the operator's audit chain file (the
        /// `~/.mvm/audit/<tenant>.jsonl` file). When supplied, each
        /// cert's `cert_fingerprint` (SHA-256 of canonical compact
        /// JSON) is matched against the
        /// `lifecycle.tenant.destroyed` entries in the chain. The
        /// auditor sees per-cert match / missing / mismatch
        /// alongside the signature verdict.
        #[arg(long)]
        chain: Option<std::path::PathBuf>,
        /// Emit verified receipts as a JSON array on stdout (for
        /// downstream tooling). Human summary still goes to stderr.
        #[arg(long)]
        json: bool,
    },
    /// Build, sign, and publish a Merkle transparency-log root over the
    /// tenant's chain-signed audit log (host-side). The signed root at
    /// `~/.mvm/audit/<tenant>.root.json` lets an external auditor pin the
    /// log's state without replaying the whole chain. The root is only
    /// built over a chain that verifies clean.
    PublishRoot {
        /// Tenant whose chain to publish a root for. Defaults to `"local"`.
        #[arg(long, default_value = "local")]
        tenant: String,
    },
    /// Emit an inclusion proof that one audit line is a leaf of the log,
    /// paired with the current signed root, as JSON. The selector picks the
    /// line: a numeric 0-based index, a `plan_id`, or `sha256:<hex>` of the
    /// exact line. A selector matching more than one line is refused as
    /// ambiguous (fail closed).
    Prove {
        /// Line selector: numeric index, a plan_id, or `sha256:<hex>` of the
        /// exact audit line.
        selector: String,
        /// Tenant whose chain to prove against. Defaults to `"local"`.
        #[arg(long, default_value = "local")]
        tenant: String,
        /// Emit the proof + current signed root as a JSON object to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Verify an inclusion proof against a host-signed root — the full
    /// membership check. Verifies the signed root under the trusted host
    /// key, checks it is for `--tenant`, verifies the proof, and binds the
    /// two (root_hash + tree_size must match). Nonzero exit naming the
    /// failed check on any failure; a genuinely-signed root for a different
    /// tenant, or a self-consistent proof over an unsigned root, is rejected.
    VerifyInclusion {
        /// Path to the inclusion-proof JSON, or `-` to read from stdin.
        #[arg(long)]
        proof: String,
        /// Path to the signed-root JSON. Defaults to
        /// `~/.mvm/audit/<tenant>.root.json`.
        #[arg(long)]
        root: Option<std::path::PathBuf>,
        /// Path to the trusted host public key. Defaults to
        /// `~/.mvm/keys/host-signer.pub`. Accepts the raw 32-byte key, hex,
        /// or base64.
        #[arg(long)]
        pubkey: Option<std::path::PathBuf>,
        /// Tenant the signed root must be bound to (and whose default root
        /// path is used when `--root` is omitted).
        #[arg(long, default_value = "local")]
        tenant: String,
    },
    /// Emit consistency-proof JSON for two explicitly supplied signed roots.
    ProveConsistency(ConsistencyRoots),
    /// Verify signed-root extension offline without reading the live audit chain.
    VerifyConsistency(VerifyConsistencyArgs),
    /// Export audit events as W3C PROV-O Turtle for compliance reporting.
    /// Read-only: does not emit new audit events.
    Provenance {
        #[command(subcommand)]
        action: ProvenanceAction,
    },
    /// Export chain-signed audit entries as offline-verifiable
    /// ExecutionReceipts. Read-only: does not emit new audit events.
    Receipts {
        #[command(subcommand)]
        action: ReceiptsAction,
    },
    /// Query and export content-addressed decision records cached from the
    /// chain-signed audit log. Read-only: does not emit new audit events.
    Decisions {
        #[command(subcommand)]
        action: DecisionsAction,
    },
    /// Aggregate AI egress usage from the tenant's chain-signed log.
    ///
    /// Reads the verified chain and rolls the `host.ai.usage` entries up
    /// to one row per destination (provider, host, path, model): request
    /// count, summed provider-reported token counts, and the number of
    /// requests that carried no counts. A token column shows `-` (null in
    /// JSON) when none of a destination's entries reported that count —
    /// unknown is never shown as zero.
    Usage {
        /// Tenant whose chain to read. Defaults to `"local"`.
        #[arg(long, default_value = "local")]
        tenant: String,
        /// Only aggregate entries attributed to this VM (the `vm_name`
        /// label). Entries recorded without VM attribution are excluded
        /// when this is set.
        #[arg(long)]
        vm: Option<String>,
        /// Emit the aggregate as JSON to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Opt-in forensic network transcript capture: arm / disarm / list /
    /// export. Off by default; separate from the metadata-only flow audit.
    Transcript {
        #[command(subcommand)]
        action: super::transcript::TranscriptAction,
    },
}

/// Subcommands under `mvmctl trust audit provenance`.
#[derive(Subcommand, Debug, Clone)]
pub(in crate::commands) enum ProvenanceAction {
    /// Export audit events as W3C PROV-O Turtle for compliance reporting.
    Export {
        /// Tenant whose chain-signed log to read. Defaults to `"local"`.
        #[arg(long, default_value = "local")]
        tenant: String,
        /// Output file. Defaults to stdout.
        #[arg(long, short = 'o')]
        output: Option<std::path::PathBuf>,
        /// Export the local `mvmctl` audit log instead of the chain-signed tenant log.
        #[arg(long)]
        local: bool,
    },
}

/// Subcommands under `mvmctl trust audit receipts`.
#[derive(Subcommand, Debug, Clone)]
pub(in crate::commands) enum ReceiptsAction {
    /// Export signed ExecutionReceipts from the chain-signed audit log.
    Export {
        /// Tenant whose chain to read. Defaults to `"local"`.
        #[arg(long, default_value = "local")]
        tenant: String,
        /// Optional plan_id (`sha256:<hex>`) filter; only entries for this
        /// plan are exported.
        #[arg(long)]
        plan_id: Option<String>,
        /// Emit receipts as a JSON array to stdout.
        #[arg(long, conflicts_with = "archive")]
        json: bool,
        /// Write a signed `.mvmev` evidence archive to this path instead of
        /// printing. The archive carries the receipts, an inclusion proof per
        /// receipt, the raw chain lines, and a citation for every in-scope
        /// entry with no receipt mapping.
        #[arg(long, value_name = "PATH")]
        archive: Option<PathBuf>,
        /// Cover the whole tenant chain rather than one plan, so a verifier
        /// can derive coverage by comparing the leaf count against the signed
        /// root's tree size. Without it a plan-scoped archive's completeness
        /// is host-attested and cannot be checked.
        #[arg(long)]
        full_chain: bool,
    },
    /// Verify a `.mvmev` evidence archive offline.
    ///
    /// Reports integrity, inclusion, and scope completeness separately.
    /// Exit code is a bitmask: 1 integrity, 2 inclusion, 4 completeness.
    Verify {
        /// Path to the archive.
        archive: PathBuf,
        /// Emit the report as JSON on stdout.
        #[arg(long)]
        json: bool,
    },
}

/// Output format for `mvmctl trust audit decisions export`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(in crate::commands) enum DecisionExportFormat {
    /// Native JSON array of `DecisionRecord`s.
    Json,
    /// TIBET-compatible JSON tokens.
    Tibet,
}

/// Subcommands under `mvmctl trust audit decisions`.
#[derive(Subcommand, Debug, Clone)]
pub(in crate::commands) enum DecisionsAction {
    /// List cached decision records for a tenant.
    List {
        /// Tenant whose decision cache to read. Defaults to `"local"`.
        #[arg(long, default_value = "local")]
        tenant: String,
        /// Emit records as a JSON array to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Show a single decision record by its content-address.
    Show {
        /// Content-address (`sha256:<hex>`) of the decision record.
        decision_id: String,
        /// Tenant whose decision cache to read. Defaults to `"local"`.
        #[arg(long, default_value = "local")]
        tenant: String,
        /// Emit the record as JSON to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Export all cached decision records for a tenant.
    Export {
        /// Tenant whose decision cache to read. Defaults to `"local"`.
        #[arg(long, default_value = "local")]
        tenant: String,
        /// Output file. Defaults to stdout.
        #[arg(long, short = 'o')]
        output: Option<std::path::PathBuf>,
        /// Output format. Defaults to JSON.
        #[arg(long, value_enum, default_value_t = DecisionExportFormat::Json)]
        format: DecisionExportFormat,
    },
    /// Trace the causal chain that led to a decision (backward traversal).
    Trace {
        /// Content-address (`sha256:<hex>`) of the decision to trace from.
        decision_id: String,
        /// Tenant whose decision cache to read. Defaults to `"local"`.
        #[arg(long, default_value = "local")]
        tenant: String,
        /// Emit the chain as a JSON array to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Show decisions that depend on or were caused by a decision (forward traversal).
    Impact {
        /// Content-address (`sha256:<hex>`) of the decision to analyze.
        decision_id: String,
        /// Tenant whose decision cache to read. Defaults to `"local"`.
        #[arg(long, default_value = "local")]
        tenant: String,
        /// Emit the impacted decisions as a JSON array to stdout.
        #[arg(long)]
        json: bool,
    },
    /// Find cached decisions similar to a given one.
    ///
    /// Similarity requires the same category and at least one overlapping
    /// scenario field or artifact digest.
    Similar {
        /// Content-address (`sha256:<hex>`) of the seed decision.
        decision_id: String,
        /// Tenant whose decision cache to read. Defaults to `"local"`.
        #[arg(long, default_value = "local")]
        tenant: String,
        /// Emit matches as a JSON array to stdout.
        #[arg(long)]
        json: bool,
    },
}

pub(in crate::commands) fn run(_cli: &Cli, args: Args, _cfg: &MvmConfig) -> Result<()> {
    match args.action {
        AuditAction::Tail {
            lines,
            follow,
            chain,
            tenant,
        } => {
            if chain {
                audit_tail_chain(&tenant, lines, follow)
            } else {
                audit_tail(lines, follow)
            }
        }
        AuditAction::Verify(args) => match args.session {
            Some(session) => sessions::audit_verify_session(&args.tenant, &session, args.json),
            None => audit_verify(&args.tenant),
        },
        AuditAction::Sessions(args) => sessions::audit_sessions(&args),
        AuditAction::Asset { action } => match action {
            AssetAction::Id { path } => asset_id(&path),
        },
        AuditAction::Prune {
            through,
            tenant,
            ack,
        } => audit_prune(&tenant, through, ack),
        AuditAction::Show(args) => sessions::audit_show(&args),
        AuditAction::Timeline(args) => sessions::audit_timeline(&args),
        AuditAction::Posture { json } => super::audit_posture::run(json),
        AuditAction::Provenance { action } => match action {
            ProvenanceAction::Export {
                tenant,
                output,
                local,
            } => audit_provenance_export(&tenant, output.as_deref(), local),
        },
        AuditAction::Receipts { action } => match action {
            ReceiptsAction::Export {
                tenant,
                plan_id,
                json,
                archive,
                full_chain,
            } => audit_receipts_export(&ExportArgs {
                tenant,
                plan_id,
                json,
                archive,
                full_chain,
            }),
            ReceiptsAction::Verify { archive, json } => audit_receipts_verify(&archive, json),
        },
        AuditAction::Transcript { action } => super::transcript::run(action),
        AuditAction::Usage { tenant, vm, json } => usage::audit_usage(&tenant, vm.as_deref(), json),
        AuditAction::Decisions { action } => match action {
            DecisionsAction::List { tenant, json } => decisions_list(&tenant, json),
            DecisionsAction::Show {
                decision_id,
                tenant,
                json,
            } => decisions_show(&tenant, &decision_id, json),
            DecisionsAction::Export {
                tenant,
                output,
                format,
            } => decisions_export(&tenant, output.as_deref(), format),
            DecisionsAction::Trace {
                decision_id,
                tenant,
                json,
            } => decisions_trace(&tenant, &decision_id, json),
            DecisionsAction::Impact {
                decision_id,
                tenant,
                json,
            } => decisions_impact(&tenant, &decision_id, json),
            DecisionsAction::Similar {
                decision_id,
                tenant,
                json,
            } => decisions_similar(&tenant, &decision_id, json),
        },
        AuditAction::VerifyCert {
            cert,
            pubkey,
            chain,
            json,
        } => verify_cert(&cert, pubkey.as_deref(), chain.as_deref(), json),
        AuditAction::PublishRoot { tenant } => audit_publish_root(&tenant),
        AuditAction::Prove {
            selector,
            tenant,
            json,
        } => audit_prove(&tenant, &selector, json),
        AuditAction::VerifyInclusion {
            proof,
            root,
            pubkey,
            tenant,
        } => audit_verify_inclusion(&proof, root.as_deref(), pubkey.as_deref(), &tenant),
        AuditAction::ProveConsistency(roots) => prove_consistency(&roots),
        AuditAction::VerifyConsistency(args) => verify_consistency(&args),
    }
}

// ─────────────────────────────────────────────────────────────────
// ─────────────────────────────────────────────────────────────────

/// Export audit events as W3C PROV-O Turtle.
///
/// Reads either the chain-signed tenant log or the local mvmctl audit log,
/// maps each entry to PROV-O activities/agents/entities, and writes Turtle
/// to stdout or the requested output file.
fn audit_provenance_export(
    tenant: &str,
    output: Option<&std::path::Path>,
    local: bool,
) -> Result<()> {
    use std::io::BufReader;

    let (reader, source_name): (Box<dyn std::io::BufRead>, &str) = if local {
        let path = mvm_core::policy::audit::default_audit_log();
        let file = std::fs::File::open(&path)
            .with_context(|| format!("opening local audit log: {path}"))?;
        (Box::new(BufReader::new(file)), "local audit log")
    } else {
        let dir = default_audit_dir().context("resolving audit directory")?;
        let path = audit_path_for_tenant(&dir, tenant);
        let file = std::fs::File::open(&path)
            .with_context(|| format!("opening chain-signed audit log: {}", path.display()))?;
        (Box::new(BufReader::new(file)), "tenant audit chain")
    };

    let mut output_writer: Box<dyn Write> = match output {
        Some(path) => {
            let file = std::fs::File::create(path)
                .with_context(|| format!("creating output file: {}", path.display()))?;
            Box::new(file)
        }
        None => Box::new(std::io::stdout()),
    };

    if local {
        mvm_core::provenance::export_local_audit_log(reader, &mut output_writer)
            .context("exporting local audit log to PROV-O")?;
    } else {
        mvm_core::provenance::export_tenant_audit_log(reader, &mut output_writer)
            .context("exporting tenant audit log to PROV-O")?;
    }

    if output.is_none() {
        // Ensure stdout ends with a newline when writing to a terminal.
        writeln!(output_writer).ok();
    }

    ui::success(&format!("exported {source_name} to PROV-O Turtle"));
    Ok(())
}

/// Export signed [`ExecutionReceipt`]s from the tenant's chain-signed
/// audit log and render them.
///
/// This is a read-only operation: it verifies the existing chain under
/// the host signer's public key, converts each mappable `PlanAuditEntry`
/// into a receipt payload, signs it with the same host key, and prints
/// the result. No new audit entries are written.
/// Arguments for `mvmctl trust audit receipts export`.
///
/// A struct rather than five positional parameters — two of the five are
/// bools, which is exactly the shape that transposes without the compiler
/// noticing.
pub(in crate::commands) struct ExportArgs {
    /// Tenant whose chain to read.
    pub tenant: String,
    /// Optional plan filter.
    pub plan_id: Option<String>,
    /// Print receipts as a JSON array.
    pub json: bool,
    /// Write an archive here instead of printing.
    pub archive: Option<PathBuf>,
    /// Cover the whole tenant chain.
    pub full_chain: bool,
}

impl ExportArgs {
    /// Scope the archive covers.
    ///
    /// `--full-chain` wins over `--plan-id`: asking for the whole chain and a
    /// single plan at once is contradictory, and the wider scope is the one a
    /// verifier can actually check.
    fn scope(&self) -> mvm_core::receipt_archive::ArchiveScope {
        match (&self.plan_id, self.full_chain) {
            (Some(plan_id), false) => mvm_core::receipt_archive::ArchiveScope::Plan {
                plan_id: plan_id.clone(),
            },
            _ => mvm_core::receipt_archive::ArchiveScope::Tenant,
        }
    }
}

fn audit_receipts_export(args: &ExportArgs) -> Result<()> {
    let signer = host_keypair::load_or_init().context("loading host signer to export receipts")?;
    let dir = default_audit_dir().context("resolving audit directory")?;

    if let Some(path) = &args.archive {
        if args.plan_id.is_some() && args.full_chain {
            ui::warn(
                "--full-chain covers the whole tenant chain; the --plan-id filter is ignored.",
            );
        }
        let req = mvm_client::audit::chain::receipt_archive::ArchiveRequest::builder()
            .audit_dir(&dir)
            .tenant(args.tenant.clone())
            .scope(args.scope())
            .build()?;
        let bytes = mvm_client::audit::chain::receipt_archive::write_archive(&req, &signer.signing)
            .with_context(|| format!("building the evidence archive for '{}'", args.tenant))?;
        std::fs::write(path, &bytes)
            .with_context(|| format!("writing archive to {}", path.display()))?;
        ui::success(&format!(
            "wrote {n} byte(s) to {p}",
            n = bytes.len(),
            p = path.display()
        ));
        // Keyed off the resolved scope, not the flag: with no --plan-id the
        // scope is already the whole tenant, and warning about attestation
        // there would describe an archive the caller did not ask for.
        if matches!(
            args.scope(),
            mvm_core::receipt_archive::ArchiveScope::Plan { .. }
        ) {
            // notice, not info: info is verbosity-gated chatter and this is a
            // caveat about what the archive does not attest. A limit nobody
            // sees is not a limit that was stated.
            ui::notice(
                "Scope completeness in this archive is host-attested, not checked. \
                 Re-run with --full-chain for an archive whose coverage a verifier can derive.",
            );
        }
        return Ok(());
    }

    let evidence = mvm_client::audit::chain::receipt_export::export_evidence(
        &dir,
        &args.tenant,
        args.plan_id.as_deref(),
        &signer.signing,
    )
    .with_context(|| format!("exporting receipts for tenant '{}'", args.tenant))?;

    if args.json {
        crate::json_out::emit_json(&evidence.receipts)?;
        return Ok(());
    }

    if evidence.receipts.is_empty() && evidence.cited.is_empty() {
        ui::info(&format!(
            "No exportable evidence found for tenant '{}'.",
            args.tenant
        ));
        return Ok(());
    }
    ui::success(&format!(
        "exported {r} receipt(s) and {c} citation(s) for tenant '{t}'",
        r = evidence.receipts.len(),
        c = evidence.cited.len(),
        t = args.tenant,
    ));
    for signed in &evidence.receipts {
        eprintln!(
            "  {type} {outcome} {id}",
            type = signed.payload.receipt_type,
            outcome = serde_json::to_string(&signed.payload.outcome)
                .unwrap_or_default()
                .trim_matches('"'),
            id = signed.payload.receipt_id,
        );
    }
    // Citations are the entries that would otherwise vanish. Showing them is the
    // difference between "there was no egress" and "egress was not exported".
    for cited in &evidence.cited {
        eprintln!(
            "  cited leaf {i} {e}",
            i = cited.leaf_index,
            e = cited.event
        );
    }
    Ok(())
}

/// Verify a `.mvmev` archive and report the three results separately.
fn audit_receipts_verify(archive: &std::path::Path, json: bool) -> Result<()> {
    use mvm_client::audit::chain::receipt_archive_verify::{CheckResult, CompletenessResult};

    let bytes =
        std::fs::read(archive).with_context(|| format!("reading archive {}", archive.display()))?;
    let report = mvm_client::audit::chain::receipt_archive_verify::verify_archive(&bytes)
        .with_context(|| format!("verifying archive {}", archive.display()))?;

    let word = |r: &CheckResult| match r {
        CheckResult::Passed => ("ok".to_string(), None),
        CheckResult::Failed(why) => ("FAILED".to_string(), Some(why.clone())),
    };
    let (integrity, integrity_why) = word(&report.integrity);
    let (inclusion, inclusion_why) = word(&report.inclusion);
    let (completeness, completeness_why) = match &report.completeness {
        CompletenessResult::Derived => ("derived".to_string(), None),
        CompletenessResult::Attested => ("attested".to_string(), None),
        CompletenessResult::Failed(why) => ("FAILED".to_string(), Some(why.clone())),
    };

    if json {
        crate::json_out::emit_json(&serde_json::json!({
            "integrity": { "result": integrity, "detail": integrity_why },
            "inclusion": { "result": inclusion, "detail": inclusion_why },
            "completeness": { "result": completeness, "detail": completeness_why },
            "exit_code": report.exit_code(),
        }))?;
    } else {
        eprintln!("  integrity     {integrity}");
        if let Some(w) = &integrity_why {
            eprintln!("                {w}");
        }
        eprintln!("  inclusion     {inclusion}");
        if let Some(w) = &inclusion_why {
            eprintln!("                {w}");
        }
        eprintln!("  completeness  {completeness}");
        if let Some(w) = &completeness_why {
            eprintln!("                {w}");
        }
        if matches!(report.completeness, CompletenessResult::Attested) {
            // Saying "ok" here would report an assertion as a check, and info
            // would let the caveat vanish at the default verbosity.
            ui::notice(
                "Completeness was asserted by the host, not checked. A plan-scoped archive \
                 is a subsequence of the log and cannot show its own coverage; export with \
                 --full-chain for an archive a verifier can derive it from.",
            );
        }
    }

    let code = report.exit_code();
    if code != 0 {
        crate::observability::exit(code);
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────
// auditor-side verify-cert
// ─────────────────────────────────────────────────────────────────

/// Axis-3 chain-cross-reference outcome per certificate.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
enum ChainMatch {
    /// Certificate's fingerprint found in the chain. Cross-
    /// referenced; auditor's strongest outcome.
    Matched,
    /// No matching chain entry. The operator emitted a cert
    /// without an audit-chain anchor — suspicious.
    Missing,
    /// Chain has an entry for this tenant/workload but the
    /// `cert_fingerprint` label differs — the operator swapped a
    /// cert post-emission.
    Mismatched,
    /// `--chain` wasn't supplied; this axis was skipped.
    Skipped,
}

fn verify_cert(
    cert: &str,
    pubkey_path: Option<&std::path::Path>,
    chain_path: Option<&std::path::Path>,
    json: bool,
) -> Result<()> {
    use base64::Engine;
    use mvm_client::audit::chain::overlay::{
        SignedDestructionReceipt, cert_fingerprint, verify_destruction_receipt,
    };

    // 1. Slurp the cert. `-` reads from stdin so an auditor can
    //    `cat certs.json | mvmctl trust audit verify-cert -`.
    let raw = if cert == "-" {
        let mut buf = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf)
            .context("reading certificate from stdin")?;
        buf
    } else {
        std::fs::read_to_string(cert).with_context(|| format!("reading {cert}"))?
    };

    // 2. Parse — accept both shapes (batch tools emit an array; the
    //    Rust API + runbook snippet show single objects).
    let certs: Vec<SignedDestructionReceipt> = if raw.trim_start().starts_with('[') {
        serde_json::from_str(&raw).context("decoding certificate array")?
    } else {
        let one: SignedDestructionReceipt =
            serde_json::from_str(&raw).context("decoding certificate")?;
        vec![one]
    };

    // 3. Optional expected pubkey. The file is the base64 form
    //    `~/.mvm/keys/host-signer.pub | base64` produces.
    let expected_pubkey = match pubkey_path {
        Some(p) => {
            let raw = std::fs::read_to_string(p)
                .with_context(|| format!("reading pubkey file {}", p.display()))?;
            let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(raw.trim().as_bytes())
                .or_else(|_| {
                    base64::engine::general_purpose::STANDARD.decode(raw.trim().as_bytes())
                })
                .with_context(|| format!("decoding base64 pubkey from {}", p.display()))?;
            if bytes.len() != 32 {
                anyhow::bail!(
                    "pubkey file {} contains {} bytes; expected 32",
                    p.display(),
                    bytes.len()
                );
            }
            let array: [u8; 32] = bytes.as_slice().try_into().unwrap();
            Some(ed25519_dalek::VerifyingKey::from_bytes(&array).context("parsing pubkey")?)
        }
        None => None,
    };

    // 4. Verify each. Fail fast on the first refusal so the
    //    operator sees a clear error per cert.
    let mut verified: Vec<&mvm_client::audit::chain::overlay::DestructionReceipt> =
        Vec::with_capacity(certs.len());
    for (i, signed) in certs.iter().enumerate() {
        let receipt =
            verify_destruction_receipt(signed, expected_pubkey.as_ref()).with_context(|| {
                format!(
                    "verifying certificate {} ({}/{})",
                    i + 1,
                    signed.receipt.tenant,
                    signed.receipt.workload,
                )
            })?;
        verified.push(receipt);
    }

    // 5. Chain cross-reference (the third verification axis).
    //    When `--chain` is supplied, build a fingerprint → entry
    //    map from `lifecycle.tenant.destroyed` events and check
    //    each cert.
    let chain_index = match chain_path {
        Some(p) => Some(load_chain_fingerprint_index(p)?),
        None => None,
    };
    let chain_matches: Vec<ChainMatch> = certs
        .iter()
        .zip(verified.iter())
        .map(|(signed, receipt)| match chain_index.as_ref() {
            None => ChainMatch::Skipped,
            Some(index) => {
                let fp = cert_fingerprint(signed);
                let key = (receipt.tenant.clone(), receipt.workload.clone());
                match index.get(&key) {
                    Some(chain_fp) if *chain_fp == fp => ChainMatch::Matched,
                    Some(_) => ChainMatch::Mismatched,
                    None => ChainMatch::Missing,
                }
            }
        })
        .collect();

    // Fail if any chain check is Missing or Mismatched. Skipped
    // is informational only — auditor opted not to check the
    // chain axis.
    let chain_failure = chain_matches
        .iter()
        .any(|m| matches!(m, ChainMatch::Missing | ChainMatch::Mismatched));

    // 6. Render. Human summary to stderr always; receipts JSON to
    //    stdout when --json.
    eprintln!(
        "mvmctl trust audit verify-cert: {} certificate(s) verified",
        verified.len()
    );
    for (r, chain_match) in verified.iter().zip(chain_matches.iter()) {
        let chain_sigil = match chain_match {
            ChainMatch::Matched => " [chain ✓]",
            ChainMatch::Missing => " [chain ✗ MISSING ENTRY]",
            ChainMatch::Mismatched => " [chain ✗ FINGERPRINT MISMATCH]",
            ChainMatch::Skipped => "",
        };
        eprintln!(
            "  ✓ {}/{}: {} file(s), {} byte(s) wiped at {}{}",
            r.tenant, r.workload, r.files_wiped, r.bytes_wiped, r.destroyed_at, chain_sigil
        );
    }
    if json {
        // Emit { receipts, chain_matches } so downstream tooling
        // can introspect both verdicts.
        let output = serde_json::json!({
            "receipts": verified,
            "chain_matches": chain_matches,
        });
        println!("{}", serde_json::to_string_pretty(&output)?);
    }
    if chain_failure {
        anyhow::bail!(
            "chain cross-reference failed for one or more certificate(s); \
             see the per-cert ✗ markers above. The cert's signature is \
             valid but the audit chain does not corroborate it."
        );
    }
    Ok(())
}

/// Read a chain file and return a map from
/// `(tenant, workload)` to `cert_fingerprint` for every
/// `lifecycle.tenant.destroyed` entry. Lines we can't parse
/// are skipped silently — the chain may contain entries from
/// other event categories.
fn load_chain_fingerprint_index(
    chain_path: &std::path::Path,
) -> Result<std::collections::HashMap<(String, String), String>> {
    use std::io::BufRead;
    let file = std::fs::File::open(chain_path)
        .with_context(|| format!("opening chain file {}", chain_path.display()))?;
    let reader = std::io::BufReader::new(file);
    let mut index = std::collections::HashMap::new();
    for line in reader.lines() {
        let line = line.with_context(|| format!("reading {}", chain_path.display()))?;
        if line.trim().is_empty() {
            continue;
        }
        // Each line is a `SignedEnvelope { entry, prev_hash,
        // signature }`. We only need `entry.event` + `entry.labels`.
        let Ok(envelope) =
            serde_json::from_str::<mvm_client::audit::chain::supervisor::SignedEnvelope>(&line)
        else {
            continue;
        };
        if envelope.entry.event != "lifecycle.tenant.destroyed" {
            continue;
        }
        let labels = &envelope.entry.labels;
        let (Some(tenant), Some(workload), Some(fingerprint)) = (
            labels.get("tenant"),
            labels.get("workload"),
            labels.get("cert_fingerprint"),
        ) else {
            continue;
        };
        index.insert((tenant.clone(), workload.clone()), fingerprint.clone());
    }
    Ok(index)
}

fn audit_tail_chain(tenant: &str, lines: usize, follow: bool) -> Result<()> {
    let dir = default_audit_dir()?;
    let path = audit_path_for_tenant(&dir, tenant);
    if !path.exists() {
        ui::info(&format!(
            "No audit chain found for tenant '{tenant}'. \
             Events appear at {} after the next `mvmctl run` or `mvmctl machine run`.",
            path.display()
        ));
        return Ok(());
    }
    // Opened before the backlog is printed so nothing appended while it
    // prints falls between the two.
    let mut follower = mvm_client::audit::follow::ChainFollower::from_end(path.clone());
    print_last_n_chain_lines(&path, lines)?;
    if !follow {
        return Ok(());
    }
    loop {
        std::thread::sleep(std::time::Duration::from_millis(500));
        for line in follower.poll() {
            print_chain_line(&line);
        }
    }
}

fn print_last_n_chain_lines(path: &std::path::Path, n: usize) -> Result<()> {
    use std::io::BufRead;
    let file = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let reader = std::io::BufReader::new(file);
    let lines: Vec<String> = reader.lines().map_while(Result::ok).collect();
    let start = lines.len().saturating_sub(n);
    for line in &lines[start..] {
        print_chain_line(line);
    }
    Ok(())
}

fn print_chain_line(line: &str) {
    use mvm_client::audit::follow::{ChainLine, parse_chain_line};
    match parse_chain_line(line) {
        ChainLine::Entry(entry) => {
            // Render the inner PlanAuditEntry as a single human-readable
            // line. Operators who want the full envelope still have
            // the raw file at `~/.mvm/audit/<tenant>.jsonl`.
            let labels = if entry.labels.is_empty() {
                String::new()
            } else {
                let pairs: Vec<String> = entry
                    .labels
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect();
                format!("  [{}]", pairs.join(" "))
            };
            println!(
                "{ts}  {event}  plan={plan}  workload={workload}{labels}",
                ts = entry.timestamp,
                event = entry.event,
                plan = entry.plan_id.0,
                workload = entry.image_name,
            );
        }
        ChainLine::Foreign(text) => println!("{text}"),
    }
}

/// Report the two append-only properties beyond "each entry is signed".
///
/// Both are reported, never merged into the chain's own verdict, because they
/// attest different things: the chain verifying says every entry is signed and
/// linked; these say the log was only ever appended to. A host can pass the
/// first and fail the second.
///
/// Neither is fatal here. `verify` already exits nonzero on a chain refusal,
/// and a missing witness is a configuration state rather than a finding -- but
/// a *divergence* is a finding, and it is printed as an error so an operator
/// reading the output cannot miss it.
fn report_append_only(dir: &std::path::Path, tenant: &str, vk: &ed25519_dalek::VerifyingKey) {
    match mvm_client::audit::chain::merkle::verify_root_history(dir, tenant, vk) {
        Ok(r) if r.roots == 0 => ui::info(
            "No published audit roots, so nothing attests the log was only appended to. \
             Roots are published at admission and exit.",
        ),
        Ok(r) => ui::success(&format!(
            "append-only: {} published root(s), {} transition(s) proven a prefix extension",
            r.roots, r.transitions_checked
        )),
        Err(e) => ui::error(&format!("append-only check failed: {e:#}")),
    }

    let source = mvm_client::audit::chain::witness::configured_source();
    if let Err(bad) = &source {
        ui::error(&format!("MVM_AUDIT_WITNESS is {bad}"));
    }
    let Some(source) = source.ok().flatten() else {
        // Said out loud: without an off-host witness every root above is
        // this host's word about its own log.
        ui::info(
            "No readable off-host witness configured (MVM_AUDIT_WITNESS), so a rewrite by \
             this host is undetectable from here.",
        );
        return;
    };
    match mvm_client::audit::chain::witness::detect_divergence(dir, tenant, source.as_ref(), vk) {
        Ok(r) if !r.is_clean() => {
            ui::error(&format!(
                "WITNESS DIVERGENCE: {} witnessed root(s) disagree with this host",
                r.diverged.len()
            ));
            for d in &r.diverged {
                ui::error(&format!(
                    "  tree_size {}: witness has {}, host has {}",
                    d.tree_size,
                    d.witnessed_root,
                    d.host_root.as_deref().unwrap_or("nothing")
                ));
            }
        }
        Ok(r) if r.agreed == 0 => ui::info(
            "The configured witness holds no roots for this tenant yet; nothing was compared.",
        ),
        Ok(r) => ui::success(&format!(
            "witness agrees on {} root(s); {} not yet witnessed",
            r.agreed, r.unwitnessed
        )),
        Err(e) => ui::error(&format!("witness comparison failed: {e:#}")),
    }
}

/// Recompute the canonical content identity of a file or directory and
/// print it. This is the offline half of the asset-identity claim: the
/// digest admission records comes from the same `mvm_fs::hash::hash_source`
/// implementation, so `audit asset id <path>` output must equal the
/// `asset_N_digest` label for that asset in the chain-signed log.
fn asset_id(path: &std::path::Path) -> Result<()> {
    // Canonicalize so a symlink alias (macOS `/tmp`) yields the same digest
    // admission recorded for the resolved tree.
    let resolved = std::fs::canonicalize(path)
        .with_context(|| format!("resolving {} for its content identity", path.display()))?;
    let digest = mvm_fs::hash::hash_source(&resolved)
        .with_context(|| format!("hashing {} for its content identity", path.display()))?;
    println!("{digest}");
    Ok(())
}

fn audit_verify(tenant: &str) -> Result<()> {
    let dir = default_audit_dir()?;

    // Nothing to verify ⇒ return before touching the host signer, so a
    // read-only verify on a pristine host never mints a signing keypair.
    let discovered = mvm_client::audit::discover_source_ids(&dir, Some(tenant))
        .context("enumerating audit sources")?;
    if discovered.is_empty() {
        ui::info(&format!(
            "No audit chain found for tenant '{tenant}' under {}. Nothing to verify.",
            dir.display()
        ));
        return Ok(());
    }

    // Both chain kinds are signed under the host key; load it once.
    let signer =
        host_keypair::load_or_init().context("loading host signer to verify audit chain")?;

    // The canonical verification seam: the same source discovery +
    // verification the verified-audit UI reader uses, so the CLI and UI
    // consumers can never disagree on what verifies.
    let reader = LocalAuditReader::new(&dir, signer.verifying);
    let outcome = reader
        .verify_sources(Some(tenant))
        .context("verifying audit sources")?;

    for summary in &outcome.sources {
        ui::success(&format!(
            "{} '{}' verifies clean: {} entries",
            source_kind_label(summary.source.kind),
            source_path(&dir, &summary.source).display(),
            summary.entries
        ));
    }

    report_append_only(&dir, tenant, &signer.verifying);

    // Print a clear error AND propagate so the process exits nonzero.
    // `mvmctl trust audit verify` is meant for scripting.
    if let Some(refusal) = outcome.refusals.first() {
        anyhow::bail!(
            "{} verify failed ({}): {}",
            source_kind_label(refusal.source.kind),
            source_path(&dir, &refusal.source).display(),
            refusal.detail
        );
    }
    println!(
        "{}",
        chain_summary(&dir, tenant, &signer.verifying, &outcome)
    );
    Ok(())
}

/// The one-line stdout confirmation of a chain that verified. Sessions and
/// seals come from the same walk `trust audit sessions` reads; when that walk
/// cannot be repeated the entry count still stands on its own.
fn chain_summary(
    dir: &std::path::Path,
    tenant: &str,
    vk: &VerifyingKey,
    outcome: &mvm_client::audit::SourceVerification,
) -> String {
    let entries: u64 = outcome.sources.iter().map(|s| s.entries).sum();
    let extra = mvm_client::audit::chain::session::read_lines_from_genesis(dir, tenant, vk)
        .ok()
        .and_then(|lines| {
            mvm_client::audit::chain::session::list_sessions(&lines, Default::default()).ok()
        })
        .map(|(sessions, ledger)| {
            let (n, k) = (sessions.len() as u64, ledger.seals);
            let plural = |n: u64| if n == 1 { "" } else { "s" };
            format!(", {n} session{}, {k} seal{}", plural(n), plural(k))
        });
    format!(
        "VERIFIED chain: {entries} entries{}",
        extra.unwrap_or_default()
    )
}

/// Human label for a chain kind in `audit verify` output.
fn source_kind_label(kind: AuditSourceKind) -> &'static str {
    match kind {
        AuditSourceKind::Lifecycle => "audit chain",
        AuditSourceKind::Workload => "workload audit chain",
    }
}

/// On-disk path of a source, for operator-facing display.
fn source_path(dir: &std::path::Path, source: &AuditSourceId) -> std::path::PathBuf {
    match (&source.kind, &source.machine) {
        (AuditSourceKind::Workload, Some(vm)) => dir.join(format!(
            "{}.{vm}{}",
            source.tenant,
            mvm_core::config::WORKLOAD_AUDIT_SUFFIX
        )),
        _ => audit_path_for_tenant(dir, &source.tenant),
    }
}

#[cfg(test)]
mod verify_cert_tests {
    use super::*;
    use base64::Engine;
    use ed25519_dalek::SigningKey;
    use mvm_client::audit::chain::overlay::{
        DestructionReceipt, SignedDestructionReceipt, sign_destruction_receipt,
    };
    use rand::Rng;
    use tempfile::tempdir;

    fn sample_receipt() -> DestructionReceipt {
        DestructionReceipt {
            tenant: "acme".to_string(),
            workload: "build".to_string(),
            destroyed_at: mvm_contract::timestamp::UtcTimestamp::from_unix(1_700_000_000, 0)
                .unwrap(),
            files_wiped: 5,
            bytes_wiped: 1024,
        }
    }

    fn sign(receipt: &DestructionReceipt) -> (SignedDestructionReceipt, SigningKey) {
        let key = {
            let mut __ed_seed = [0u8; 32];
            rand::rng().fill_bytes(&mut __ed_seed);
            SigningKey::from_bytes(&__ed_seed)
        };
        let signed = sign_destruction_receipt(receipt, &key);
        (signed, key)
    }

    fn write_cert_file(signed: &SignedDestructionReceipt) -> tempfile::TempDir {
        let dir = tempdir().unwrap();
        let path = dir.path().join("cert.json");
        std::fs::write(&path, serde_json::to_string_pretty(signed).unwrap()).unwrap();
        dir
    }

    fn write_pubkey_file(key: &SigningKey, dir: &std::path::Path) -> std::path::PathBuf {
        let pubkey = key.verifying_key();
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pubkey.to_bytes());
        let path = dir.join("pubkey.b64");
        std::fs::write(&path, b64).unwrap();
        path
    }

    #[test]
    fn verify_cert_accepts_valid_single_cert() {
        let (signed, _key) = sign(&sample_receipt());
        let dir = write_cert_file(&signed);
        verify_cert(
            dir.path().join("cert.json").to_str().unwrap(),
            None,
            None,
            false,
        )
        .unwrap();
    }

    #[test]
    fn verify_cert_accepts_array_form() {
        let (signed1, _k1) = sign(&sample_receipt());
        let (signed2, _k2) = sign(&DestructionReceipt {
            workload: "test".to_string(),
            ..sample_receipt()
        });
        let dir = tempdir().unwrap();
        let path = dir.path().join("certs.json");
        let arr = vec![signed1, signed2];
        std::fs::write(&path, serde_json::to_string_pretty(&arr).unwrap()).unwrap();
        verify_cert(path.to_str().unwrap(), None, None, false).unwrap();
    }

    #[test]
    fn verify_cert_rejects_tampered_field() {
        let (mut signed, _key) = sign(&sample_receipt());
        signed.receipt.tenant = "evil".to_string();
        let dir = write_cert_file(&signed);
        let err = verify_cert(
            dir.path().join("cert.json").to_str().unwrap(),
            None,
            None,
            false,
        )
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("SignatureInvalid") || msg.contains("verifying certificate"),
            "{msg}"
        );
    }

    #[test]
    fn verify_cert_with_matching_pubkey_succeeds() {
        let (signed, key) = sign(&sample_receipt());
        let dir = write_cert_file(&signed);
        let pubkey_path = write_pubkey_file(&key, dir.path());
        verify_cert(
            dir.path().join("cert.json").to_str().unwrap(),
            Some(&pubkey_path),
            None,
            false,
        )
        .unwrap();
    }

    #[test]
    fn verify_cert_with_mismatched_pubkey_rejects() {
        let (signed, _signer_key) = sign(&sample_receipt());
        let dir = write_cert_file(&signed);
        // Plant a DIFFERENT pubkey on disk.
        let other = {
            let mut __ed_seed = [0u8; 32];
            rand::rng().fill_bytes(&mut __ed_seed);
            SigningKey::from_bytes(&__ed_seed)
        };
        let pubkey_path = write_pubkey_file(&other, dir.path());
        let err = verify_cert(
            dir.path().join("cert.json").to_str().unwrap(),
            Some(&pubkey_path),
            None,
            false,
        )
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("PubkeyMismatch") || msg.contains("verifying certificate"),
            "{msg}"
        );
    }

    #[test]
    fn verify_cert_rejects_malformed_pubkey_file_size() {
        let (signed, _key) = sign(&sample_receipt());
        let dir = write_cert_file(&signed);
        // Plant a short pubkey file — base64-decodes to wrong
        // length.
        let path = dir.path().join("bad-pubkey.b64");
        std::fs::write(&path, "AAAA").unwrap(); // 3 bytes decoded
        let err = verify_cert(
            dir.path().join("cert.json").to_str().unwrap(),
            Some(&path),
            None,
            false,
        )
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("32"), "{msg}");
    }

    #[test]
    fn verify_cert_rejects_unparseable_json() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nope.json");
        std::fs::write(&path, "this is not json").unwrap();
        let err = verify_cert(path.to_str().unwrap(), None, None, false).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("decoding") || msg.contains("EOF"), "{msg}");
    }

    // ──────────────────────────────────────────────────────────────
    // Chain cross-reference (the third verification axis)
    //
    // Build a synthetic chain file containing one
    // `lifecycle.tenant.destroyed` SignedEnvelope per planted
    // cert, then exercise the chain-axis logic. The SignedEnvelope
    // chain-signing happens via FileAuditSigner so the file's
    // shape matches the overlay erasure chain-anchor format.
    // ──────────────────────────────────────────────────────────────

    use mvm_client::audit::chain::overlay::cert_fingerprint;
    use mvm_client::audit::chain::supervisor::{AuditSigner, FileAuditSigner, PlanAuditEntry};
    use mvm_core::plan::{PlanId, TenantId};
    use std::collections::BTreeMap;

    fn write_chain_with_entries(
        dir: &std::path::Path,
        tenant: &str,
        entries: &[(&str, &str, &str)],
    ) -> std::path::PathBuf {
        // entries are (workload, fingerprint, tenant_label). The
        // tenant_label is what we plant in the labels (operator-
        // visible tenant id) — usually the same as the chain's
        // own tenant.
        let _env = mvm_core::util::test_env::TestEnv::new();
        let chain_dir = dir.join("audit");
        std::fs::create_dir_all(&chain_dir).unwrap();
        let signing_key = {
            let mut __ed_seed = [0u8; 32];
            rand::rng().fill_bytes(&mut __ed_seed);
            ed25519_dalek::SigningKey::from_bytes(&__ed_seed)
        };
        let signer = FileAuditSigner::open(signing_key, &chain_dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for (workload, fingerprint, tenant_label) in entries {
            let mut labels = BTreeMap::new();
            labels.insert("tenant".to_string(), tenant_label.to_string());
            labels.insert("workload".to_string(), workload.to_string());
            labels.insert("cert_fingerprint".to_string(), fingerprint.to_string());
            let entry = PlanAuditEntry {
                timestamp: mvm_core::util::time::utc_timestamp_now(),
                tenant: TenantId(tenant.to_string()),
                plan_id: PlanId(mvm_client::audit::chain::supervisor::UNBOUND_PLAN_ID.to_string()),
                plan_version: 0,
                bundle_id: None,
                bundle_version: None,
                image_name: mvm_client::audit::chain::supervisor::UNBOUND_IMAGE_NAME.to_string(),
                image_sha256: mvm_client::audit::chain::supervisor::UNBOUND_IMAGE_SHA256
                    .to_string(),
                event: "lifecycle.tenant.destroyed".to_string(),
                caller_commitment: None,
                labels,
            };
            rt.block_on(signer.sign_and_emit(&entry)).unwrap();
        }
        chain_dir.join(format!("{tenant}.jsonl"))
    }

    #[test]
    fn chain_match_finds_matching_fingerprint() {
        let (signed, _key) = sign(&sample_receipt());
        let fp = cert_fingerprint(&signed);
        let cert_dir = write_cert_file(&signed);

        // Plant a chain entry with the matching fingerprint.
        let chain_path =
            write_chain_with_entries(cert_dir.path(), "local", &[("build", &fp, "acme")]);

        // Must succeed AND the chain check (per stderr) is matched.
        verify_cert(
            cert_dir.path().join("cert.json").to_str().unwrap(),
            None,
            Some(&chain_path),
            false,
        )
        .unwrap();
    }

    #[test]
    fn chain_match_fails_when_no_chain_entry_for_cert() {
        // Cert has a fingerprint, but the chain has NO matching
        // `lifecycle.tenant.destroyed` entry. Auditor sees Missing.
        // We plant the chain with a DIFFERENT tenant's entry so the
        // chain file exists but lookup misses on the cert's
        // (tenant, workload) key.
        let (signed, _key) = sign(&sample_receipt());
        let cert_dir = write_cert_file(&signed);
        let chain_path = write_chain_with_entries(
            cert_dir.path(),
            "local",
            &[("other-workload", "other-fingerprint", "other-tenant")],
        );

        let err = verify_cert(
            cert_dir.path().join("cert.json").to_str().unwrap(),
            None,
            Some(&chain_path),
            false,
        )
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("chain cross-reference failed"), "{msg}");
    }

    #[test]
    fn chain_match_fails_when_fingerprint_mismatches() {
        // The chain HAS an entry for the cert's tenant/workload,
        // but the fingerprint label is different — operator
        // swapped a cert post-emission.
        let (signed, _key) = sign(&sample_receipt());
        let cert_dir = write_cert_file(&signed);
        let chain_path = write_chain_with_entries(
            cert_dir.path(),
            "local",
            &[("build", "deadbeef-wrong-fingerprint", "acme")],
        );

        let err = verify_cert(
            cert_dir.path().join("cert.json").to_str().unwrap(),
            None,
            Some(&chain_path),
            false,
        )
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("chain cross-reference failed"), "{msg}");
    }

    #[test]
    fn chain_axis_skipped_when_no_chain_arg() {
        // Sanity: with no --chain, the chain check is skipped.
        // The existing tests cover this implicitly; this test
        // pins it explicitly so a future refactor that defaults
        // --chain to a real path breaks loudly.
        let (signed, _key) = sign(&sample_receipt());
        let cert_dir = write_cert_file(&signed);
        verify_cert(
            cert_dir.path().join("cert.json").to_str().unwrap(),
            None,
            None,
            false,
        )
        .unwrap();
    }

    #[test]
    fn load_chain_index_extracts_lifecycle_destroyed_entries_only() {
        // The helper must skip non-destruction events so the
        // index isn't polluted by other categories on the same
        // chain file.
        let _env = mvm_core::util::test_env::TestEnv::new();
        let dir = tempdir().unwrap();
        let chain_dir = dir.path().join("audit");
        std::fs::create_dir_all(&chain_dir).unwrap();
        let signing_key = {
            let mut __ed_seed = [0u8; 32];
            rand::rng().fill_bytes(&mut __ed_seed);
            ed25519_dalek::SigningKey::from_bytes(&__ed_seed)
        };
        let signer = FileAuditSigner::open(signing_key, &chain_dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        // One destruction event.
        let mut labels = BTreeMap::new();
        labels.insert("tenant".to_string(), "acme".to_string());
        labels.insert("workload".to_string(), "build".to_string());
        labels.insert("cert_fingerprint".to_string(), "fp1".to_string());
        let destroy_entry = PlanAuditEntry {
            timestamp: mvm_core::util::time::utc_timestamp_now(),
            tenant: TenantId("local".to_string()),
            plan_id: PlanId(mvm_client::audit::chain::supervisor::UNBOUND_PLAN_ID.to_string()),
            plan_version: 0,
            bundle_id: None,
            bundle_version: None,
            image_name: mvm_client::audit::chain::supervisor::UNBOUND_IMAGE_NAME.to_string(),
            image_sha256: mvm_client::audit::chain::supervisor::UNBOUND_IMAGE_SHA256.to_string(),
            event: "lifecycle.tenant.destroyed".to_string(),
            caller_commitment: None,
            labels,
        };
        rt.block_on(signer.sign_and_emit(&destroy_entry)).unwrap();

        // One unrelated event.
        let mut other_labels = BTreeMap::new();
        other_labels.insert("verb".to_string(), "up".to_string());
        let other_entry = PlanAuditEntry {
            timestamp: mvm_core::util::time::utc_timestamp_now(),
            tenant: TenantId("local".to_string()),
            plan_id: PlanId(mvm_client::audit::chain::supervisor::UNBOUND_PLAN_ID.to_string()),
            plan_version: 0,
            bundle_id: None,
            bundle_version: None,
            image_name: mvm_client::audit::chain::supervisor::UNBOUND_IMAGE_NAME.to_string(),
            image_sha256: mvm_client::audit::chain::supervisor::UNBOUND_IMAGE_SHA256.to_string(),
            event: "cmd.up.completed".to_string(),
            caller_commitment: None,
            labels: other_labels,
        };
        rt.block_on(signer.sign_and_emit(&other_entry)).unwrap();

        let path = chain_dir.join("local.jsonl");
        let index = load_chain_fingerprint_index(&path).unwrap();
        assert_eq!(index.len(), 1);
        assert_eq!(
            index
                .get(&("acme".to_string(), "build".to_string()))
                .map(String::as_str),
            Some("fp1")
        );
    }
}

// ─────────────────────────────────────────────────────────────────
// Decision-record cache queries
// ─────────────────────────────────────────────────────────────────

fn open_decision_store(tenant: &str) -> Result<DecisionStore> {
    let dir = DecisionStore::default_dir().context("resolving decision store directory")?;
    DecisionStore::open(&dir, tenant)
        .with_context(|| format!("opening decision store for tenant '{tenant}'"))
}

fn decisions_list(tenant: &str, json: bool) -> Result<()> {
    let store = open_decision_store(tenant)?;
    let records = store
        .list()
        .with_context(|| format!("listing decisions for tenant '{tenant}'"))?;

    if json {
        crate::json_out::emit_json(&records)?;
        return Ok(());
    }

    if records.is_empty() {
        ui::info(&format!(
            "No decision records cached for tenant '{tenant}'."
        ));
        return Ok(());
    }

    ui::success(&format!(
        "{n} decision record(s) for tenant '{tenant}'",
        n = records.len()
    ));
    println!(
        "{:<64} {:<12} {:<10} PLAN_ID",
        "DECISION_ID", "CATEGORY", "OUTCOME"
    );
    for r in &records {
        let plan_id = r.scenario.plan_id.as_deref().unwrap_or("-");
        println!(
            "{:<64} {:<12?} {:<10?} {}",
            r.decision_id.0, r.category, r.outcome, plan_id
        );
    }
    Ok(())
}

fn decisions_show(tenant: &str, decision_id: &str, json: bool) -> Result<()> {
    let store = open_decision_store(tenant)?;
    let id = DecisionId(decision_id.to_string());
    let record = store
        .get(&id)
        .with_context(|| format!("reading decision '{decision_id}' for tenant '{tenant}'"))?;
    let record = record
        .with_context(|| format!("decision '{decision_id}' not found for tenant '{tenant}'"))?;

    if json {
        crate::json_out::emit_json(&record)?;
    } else {
        println!(
            "{}",
            serde_json::to_string_pretty(&record).context("formatting decision record")?
        );
    }
    Ok(())
}

fn decisions_export(
    tenant: &str,
    output: Option<&std::path::Path>,
    format: DecisionExportFormat,
) -> Result<()> {
    let store = open_decision_store(tenant)?;
    let records = store
        .list()
        .with_context(|| format!("listing decisions for tenant '{tenant}'"))?;

    let mut writer: Box<dyn Write> = match output {
        Some(path) => {
            let file = std::fs::File::create(path)
                .with_context(|| format!("creating output file: {}", path.display()))?;
            Box::new(file)
        }
        None => Box::new(std::io::stdout()),
    };

    match format {
        DecisionExportFormat::Json => {
            serde_json::to_writer_pretty(&mut writer, &records)
                .context("serializing decision records")?;
        }
        DecisionExportFormat::Tibet => {
            let json = mvm_core::provenance::tibet::decision_records_to_tibet_json(&records);
            writer
                .write_all(json.as_bytes())
                .context("writing TIBET decision export")?;
        }
    }
    writeln!(writer).context("finalizing decision export")?;

    if output.is_none() {
        ui::success(&format!(
            "exported {n} decision record(s) for tenant '{tenant}'",
            n = records.len()
        ));
    }
    Ok(())
}

fn decisions_trace(tenant: &str, decision_id: &str, json: bool) -> Result<()> {
    let store = open_decision_store(tenant)?;
    let id = DecisionId(decision_id.to_string());
    let chain = store.trace_decision_chain(&id).with_context(|| {
        format!("tracing decision chain for '{decision_id}' in tenant '{tenant}'")
    })?;
    emit_decision_records(&chain, json, "chain trace", tenant)
}

fn decisions_impact(tenant: &str, decision_id: &str, json: bool) -> Result<()> {
    let store = open_decision_store(tenant)?;
    let id = DecisionId(decision_id.to_string());
    let impact = store.analyze_decision_impact(&id).with_context(|| {
        format!("analyzing impact of decision '{decision_id}' in tenant '{tenant}'")
    })?;
    emit_decision_records(&impact, json, "impact analysis", tenant)
}

fn decisions_similar(tenant: &str, decision_id: &str, json: bool) -> Result<()> {
    let store = open_decision_store(tenant)?;
    let id = DecisionId(decision_id.to_string());
    let seed = store
        .get(&id)
        .with_context(|| format!("reading seed decision '{decision_id}' in tenant '{tenant}'"))?
        .with_context(|| {
            format!("seed decision '{decision_id}' not found for tenant '{tenant}'")
        })?;
    let similar = store.find_similar_decisions(&seed).with_context(|| {
        format!("finding similar decisions for '{decision_id}' in tenant '{tenant}'")
    })?;
    emit_decision_records(&similar, json, "similar-decision query", tenant)
}

fn emit_decision_records(
    records: &[mvm_contract::provenance::DecisionRecord],
    json: bool,
    label: &str,
    tenant: &str,
) -> Result<()> {
    if json {
        crate::json_out::emit_json(records)?;
        return Ok(());
    }

    if records.is_empty() {
        ui::info(&format!(
            "No decision records found for {label} in tenant '{tenant}'."
        ));
        return Ok(());
    }

    ui::success(&format!(
        "{n} decision record(s) for {label} in tenant '{tenant}'",
        n = records.len()
    ));
    println!(
        "{:<64} {:<12} {:<10} PLAN_ID",
        "DECISION_ID", "CATEGORY", "OUTCOME"
    );
    for r in records {
        let plan_id = r.scenario.plan_id.as_deref().unwrap_or("-");
        println!(
            "{:<64} {:<12?} {:<10?} {}",
            r.decision_id.0, r.category, r.outcome, plan_id
        );
    }
    Ok(())
}

#[cfg(test)]
mod chain_summary_tests {
    use super::*;
    use mvm_core::plan::test_support::PlanFixture;
    use mvm_hostd::audit::session::SealReason;

    #[test]
    fn a_verified_chain_is_summarised_with_entries_sessions_and_seals() {
        let mut env = mvm_core::util::test_env::TestEnv::new();
        let tmp = tempfile::tempdir().unwrap();
        env.set("MVM_HOME", tmp.path());
        let signer = host_keypair::load_or_init().unwrap();
        let dir = default_audit_dir().unwrap();
        let emitter = mvm_hostd::audit::emitter::AuditEmitter::new(signer.signing.clone()).unwrap();
        let plan = PlanFixture::new().tenant("local").plan_id("plan-a").build();
        emitter.emit_launched(&plan, "mock").unwrap();
        emitter.emit_exited(&plan, 0, "mock").unwrap();
        emitter.seal_session(&plan, SealReason::Exited).unwrap();

        let outcome = LocalAuditReader::new(&dir, signer.verifying)
            .verify_sources(Some("local"))
            .unwrap();
        assert_eq!(
            chain_summary(&dir, "local", &signer.verifying, &outcome),
            "VERIFIED chain: 3 entries, 1 session, 1 seal"
        );
    }
}
