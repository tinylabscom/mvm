//! `xtask check-fips-claims`
//!
//! Two rules, one gate.
//!
//! **No overclaim.** Only cryptographic modules are FIPS-validated, never an
//! application: the honest claim is that mvm *uses* an embedded validated
//! module operated in approved mode. Phrasings that grant mvm a validation,
//! certification, or compliance of its own ("mvm is FIPS validated",
//! "FIPS-certified", "FIPS compliant") are false under CMVP phrasing rules
//! no matter how the code changes, so this gate bans them from prose
//! outright.
//!
//! **The claim tracks the deployment surface.** The security posture
//! document carries the sentence "No qualified FIPS deployment is claimed."
//! while the operational profile (measured budgets, operator procedures,
//! the deployment page) does not exist. The day the deployment page lands,
//! the disclaimer becomes false and the approved claim must replace it —
//! in the posture document and verbatim in the page itself. Both directions
//! fail closed: a disclaimer with no deployment surface left standing after
//! the page lands, or a page making the claim the posture document does not,
//! is exactly the drift a reader would be misled by.
//!
//! A page's existence is the signal because the claim is operational: it is
//! earned by the documented profile, not by the code alone. It is not a
//! proof that the profile is sound — that is what the measurement evidence
//! and the module's own certificate are for.

use anyhow::{Context, Result, bail};
use std::path::Path;

/// The document whose FIPS sentence this holds to the deployment surface.
const STATEMENT: &str = "specs/adrs/001-microvm-security-posture.md";

/// The sentence that disclaims a qualified FIPS deployment. True while the
/// deployment page does not exist; must be replaced when it lands.
const NO_DEPLOYMENT_CLAIM: &str = "No qualified FIPS deployment is claimed.";

/// The user-facing deployment page that earns the claim.
const DEPLOYMENT_DOC: &str = "public/src/content/docs/security/fips-profile.md";

/// The one approved claim wording, pinned verbatim. CMVP phrasing: the
/// module is validated, the application uses it in approved mode. Cert
/// numbers appear bare — a `#` before a number reads as a PR citation to
/// the comment lint, and the numbers are certificate identifiers, not
/// issue links.
const APPROVED_CLAIM: &str = "uses an embedded FIPS 140-3 validated cryptographic module \
                              (AWS-LC-FIPS 3.1.0, CMVP certs 5298/5314) operated in approved mode";

/// Word sequences that grant mvm a validation of its own. Matched as
/// consecutive words after lowercasing and splitting on non-alphanumerics,
/// so "uncertified" never matches "certified" and hyphenation is
/// irrelevant. "FIPS-validated module" stays allowed: the module really is.
const BANNED: &[&[&str]] = &[
    &["mvm", "is", "fips"],
    &["fips", "certified"],
    &["fips", "certification"],
    &["fips", "compliant"],
    &["fips", "compliance"],
    &["fips", "validated", "mvm"],
];

/// Lowercased alphanumeric words of `text`.
fn words(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect()
}

/// Every banned word sequence `text` contains, rendered for the error.
fn banned_phrases(text: &str) -> Vec<String> {
    let words = words(text);
    let mut found = Vec::new();
    for phrase in BANNED {
        let hit = words
            .windows(phrase.len())
            .any(|window| window.iter().map(String::as_str).eq(phrase.iter().copied()));
        if hit {
            found.push(phrase.join(" "));
        }
    }
    found
}

/// The markdown prose the overclaim ban covers: the user-facing site, the
/// specs, and the two front doors. Code comments are out of scope here —
/// the no-spec-refs lint already owns comment text, and the claim wording
/// lives in prose a reader sees.
fn prose_files(workspace: &Path) -> Result<Vec<std::path::PathBuf>> {
    let mut files = Vec::new();
    for root in ["public/src/content/docs", "specs"] {
        let mut stack = vec![workspace.join(root)];
        while let Some(dir) = stack.pop() {
            for entry in
                std::fs::read_dir(&dir).with_context(|| format!("reading {}", dir.display()))?
            {
                let path = entry?.path();
                if path.is_dir() {
                    stack.push(path);
                } else if matches!(
                    path.extension().and_then(|e| e.to_str()),
                    Some("md") | Some("mdx")
                ) {
                    files.push(path);
                }
            }
        }
    }
    for name in ["README.md", "AGENTS.md"] {
        let path = workspace.join(name);
        if path.exists() {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

/// What the posture document and the deployment page together say.
fn evaluate(statement: &str, deployment_doc: Option<&str>) -> Result<String> {
    let disclaims = statement.contains(NO_DEPLOYMENT_CLAIM);
    match (deployment_doc, disclaims) {
        (None, true) => Ok(format!(
            "no deployment page, and {STATEMENT} disclaims a qualified FIPS deployment"
        )),
        (None, false) => bail!(
            "{STATEMENT} no longer says \"{NO_DEPLOYMENT_CLAIM}\" but {DEPLOYMENT_DOC} does not \
             exist. Restore the sentence, or land the deployment profile it defers to."
        ),
        (Some(_), true) => bail!(
            "{DEPLOYMENT_DOC} exists but {STATEMENT} still says \"{NO_DEPLOYMENT_CLAIM}\". \
             Rewrite the FIPS paragraph to the approved claim: \"{APPROVED_CLAIM}\"."
        ),
        (Some(doc), false) => {
            if !statement.contains(APPROVED_CLAIM) {
                bail!(
                    "{DEPLOYMENT_DOC} exists but {STATEMENT} does not carry the approved claim \
                     \"{APPROVED_CLAIM}\""
                );
            }
            if !doc.contains(APPROVED_CLAIM) {
                bail!(
                    "{DEPLOYMENT_DOC} does not carry the approved claim \"{APPROVED_CLAIM}\" \
                     verbatim"
                );
            }
            Ok(format!(
                "{DEPLOYMENT_DOC} exists and both it and {STATEMENT} carry the approved claim"
            ))
        }
    }
}

pub(crate) fn run(workspace: &Path) -> Result<()> {
    let mut offenders = Vec::new();
    for path in prose_files(workspace)? {
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        for phrase in banned_phrases(&text) {
            let rel = path.strip_prefix(workspace).unwrap_or(&path);
            offenders.push(format!("{}: \"{phrase}\"", rel.display()));
        }
    }
    if !offenders.is_empty() {
        bail!(
            "phrasing that grants mvm a FIPS validation of its own (only modules are \
             validated):\n  {}",
            offenders.join("\n  ")
        );
    }

    let statement = std::fs::read_to_string(workspace.join(STATEMENT))
        .with_context(|| format!("reading {STATEMENT}"))?;
    let deployment_doc = workspace.join(DEPLOYMENT_DOC);
    let doc_text = if deployment_doc.exists() {
        Some(
            std::fs::read_to_string(&deployment_doc)
                .with_context(|| format!("reading {}", deployment_doc.display()))?,
        )
    } else {
        None
    };
    let verdict = evaluate(&statement, doc_text.as_deref())?;
    println!("check-fips-claims: no overclaim phrasing; {verdict}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_disclaimer_without_a_deployment_page_passes() {
        let statement = format!("roadmap. {NO_DEPLOYMENT_CLAIM}");
        assert!(evaluate(&statement, None).is_ok());
    }

    #[test]
    fn dropping_the_disclaimer_before_the_page_lands_fails() {
        let error = evaluate("the section was rewritten", None)
            .unwrap_err()
            .to_string();
        assert!(error.contains(NO_DEPLOYMENT_CLAIM), "{error}");
    }

    #[test]
    fn a_page_that_lands_while_the_disclaimer_stands_fails() {
        let statement = format!("roadmap. {NO_DEPLOYMENT_CLAIM}");
        assert!(evaluate(&statement, Some("the profile")).is_err());
    }

    #[test]
    fn a_landed_page_needs_the_approved_claim_on_both_sides() {
        let claimed = format!("mvm {APPROVED_CLAIM} on this profile.");
        assert!(evaluate(&claimed, Some(&claimed)).is_ok());
        // Claim in the posture document only.
        assert!(evaluate(&claimed, Some("no claim here")).is_err());
        // Claim in the page only.
        assert!(evaluate("no claim here", Some(&claimed)).is_err());
    }

    #[test]
    fn overclaim_phrasings_are_caught_and_hyphenation_is_irrelevant() {
        for text in [
            "mvm is FIPS validated",
            "mvm is FIPS-compliant",
            "the FIPS certified build",
            "FIPS certification of mvm",
            "a FIPS-validated mvm deployment",
            "our FIPS compliance story",
        ] {
            assert!(!banned_phrases(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn honest_module_wordings_pass() {
        for text in [
            "uses an embedded FIPS 140-3 validated cryptographic module operated in approved mode",
            "the FIPS-validated module",
            "the uncertified 4.x module line",
            "a FIPS-qualified deployment stays reachable",
            "no qualified FIPS deployment is claimed",
        ] {
            assert!(banned_phrases(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn the_real_workspace_carries_no_overclaim_and_a_consistent_statement() {
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        run(workspace).unwrap();
    }
}
