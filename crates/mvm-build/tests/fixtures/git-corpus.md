# Git object reader corpus

`git-corpus/<case>.git/` holds the repository data (HEAD, refs, packed-refs,
shallow, objects) of small repositories built with real Git 2.56.1 under a
deterministic actor, date and empty config. `git-corpus.json` records, for
every case, what real Git reports: `git rev-parse HEAD^{commit}` and
`git ls-tree -r -z --full-tree` (path bytes as hex, decimal mode, object ID).
The reader test asserts the in-tree reader returns exactly those values and
that every blob it lists reads and passes its SHA-1 check.

The source history has three commits over a 300-line text file, a 3 MiB
compressible file, an executable, a symlink, a symlink to a parent directory,
an empty file, and names with Unicode, spaces, a tab and a leading dash, plus
an annotated tag `v1` on the last commit.

| Case | Shape |
| --- | --- |
| `loose` | every object loose, HEAD symbolic to a loose branch |
| `packed` | `git gc --aggressive` + `git pack-refs --all`: OFS deltas, refs only in `packed-refs` |
| `ref-delta` | `repack -adf` with `repack.useDeltaBaseOffset=false`: REF deltas |
| `shallow` | `git clone --depth 1`: a `shallow` file and one pack |
| `detached` | `packed` with HEAD naming `main~1` directly |
| `tag-head` | `packed` with HEAD symbolic to the annotated tag `refs/tags/v1` |
| `alternates` | objects only through `objects/info/alternates`: the reader refuses |
| `submodule` | a tree with a gitlink (mode 160000) |

`detached` and `tag-head` are written by the test from `packed`.

`sha-mbles-1.bin` (640 bytes, SHA-1 `8ac60ba76f1999a1ab70223f225aefdc78d4ddc0`)
is one message of the chosen-prefix collision from "SHA-1 is a Shambles"
(Leurent and Peyrin, 2020), copied unchanged from the `sha1-checked` 0.10.0
crate's test data (MIT OR Apache-2.0). It witnesses that the reader's SHA-1
refuses a collision attack.

## Regenerating

The generators are tooling only; no test or CI job runs them. With Git 2.56.1
(the version recorded in `git-corpus.json`), from this directory:

```sh
./make-git-corpus.sh /tmp/git-corpus /tmp/git-corpus-work
./git-corpus-expected.py /tmp/git-corpus > git-corpus.json
for case in loose packed ref-delta shallow alternates submodule; do
  rm -rf "git-corpus/$case.git" && cp -R "/tmp/git-corpus/$case.git" git-corpus/
done
find git-corpus -name '*.rev' -delete
```

The script is deterministic: a second run reproduces the committed repository
data byte for byte, and the expected-values script reproduces
`git-corpus.json` exactly.

Before gix was removed, the same corpus, real-Git checkouts of every case
(plus edited, untracked, ignored-but-staged, pruned, mode, staged-only,
deleted and re-linked variants), three mvm commits and three mvm-images
commits were read by both gix 0.87.1 and this reader: HEAD and every tree
entry were equal in every case where both read the repository.
