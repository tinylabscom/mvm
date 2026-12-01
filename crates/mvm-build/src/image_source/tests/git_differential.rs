//! Differential run: the in-tree reader and identity against gix and the
//! stage-1 identity, over checkouts named in `MVM_GIX_DIFFERENTIAL`.
use super::*;

fn gix_view(root: &Path) -> Result<(Id, BTreeMap<Vec<u8>, (u32, Id)>), String> {
    let repo = gix::open_opts(root, gix::open::Options::isolated()).map_err(message)?;
    let head = repo
        .head()
        .map_err(message)?
        .into_peeled_id()
        .map_err(message)?;
    let tree = repo
        .find_commit(head)
        .map_err(message)?
        .tree_id()
        .map_err(message)?;
    let mut out = BTreeMap::new();
    let mut pending = vec![(Vec::new(), tree.detach())];
    while let Some((prefix, id)) = pending.pop() {
        for entry in repo.find_tree(id).map_err(message)?.iter() {
            let entry = entry.map_err(message)?;
            let path = [prefix.as_slice(), entry.filename()].concat();
            let mode = entry.mode().value() as u32;
            if mode == 0o40000 {
                pending.push(([path.as_slice(), b"/"].concat(), entry.oid().to_owned()));
            } else {
                out.insert(
                    path,
                    (mode, entry.oid().as_bytes().try_into().map_err(message)?),
                );
            }
        }
    }
    Ok((head.as_bytes().try_into().map_err(message)?, out))
}

fn ours(root: &Path) -> Result<(Id, BTreeMap<Vec<u8>, (u32, Id)>), String> {
    let repo = Repository::open(&repository(root)?)?;
    let head = repo.head()?;
    Ok((head, repo.entries(repo.commit_tree(head)?)?))
}

fn state(identity: Result<RepoIdentity, String>) -> String {
    match identity {
        Ok(RepoIdentity { worktree, .. }) if worktree.is_dirty() => "dirty".to_owned(),
        Ok(_) => "clean".to_owned(),
        Err(e) => format!("refused ({})", e.chars().take(48).collect::<String>()),
    }
}

#[test]
fn differential_against_gix_and_stage1() {
    let Ok(roots) = std::env::var("MVM_GIX_DIFFERENTIAL") else {
        return;
    };
    println!("| case | HEAD (ours) | entries | ours vs gix | stage-1 | v3 |");
    for root in roots.split(':') {
        let root = Path::new(root);
        let name = root.file_name().unwrap().to_string_lossy();
        let gix = gix_view(root);
        let mine = ours(root);
        let verdict = match (&gix, &mine) {
            (Ok(a), Ok(b)) if a == b => "equal".to_owned(),
            (Ok(_), Ok(_)) => "DIFFERENT".to_owned(),
            (Ok(_), Err(e)) => format!("ours refuses: {e}"),
            (Err(e), _) => format!("gix fails: {e}"),
        };
        let (head, count) = match &mine {
            Ok((head, entries)) => (hex::encode(head)[..10].to_owned(), entries.len()),
            Err(_) => ("-".to_owned(), 0),
        };
        let started = std::time::Instant::now();
        let new = state(probe_identity(root));
        let new_time = started.elapsed();
        let started = std::time::Instant::now();
        let old = state(stage1::probe_identity(root));
        let old_time = started.elapsed();
        if let (Ok(new), Ok(old)) = (probe_identity(root), stage1::probe_identity(root)) {
            assert_eq!(new.commit, old.commit, "{name}");
        }
        println!(
            "| {name} | {head} | {count} | {verdict} | {old} ({old_time:.1?}) | {new} ({new_time:.1?}) |"
        );
        assert!(!verdict.starts_with("DIFFERENT"), "{name}");
    }
}
