# Checkout identity, version 3

This is the normative contract for the checkout identity that local image sets
and the guest-bins manifest record (`probe_identity`). It is independent of the
image-set schema: new Linux-only sets use schema 3 and base-image contract 1.

## What it describes

The identity is HEAD's commit and the state of exactly the files a build reads:

- every non-directory entry the builder's staging copy takes, decided by the one
  shared filter `source_copy::is_staged` that `copy_dir_filtered` uses; and
- every path in HEAD's tree, including tracked files under names staging prunes
  (for example `.cargo/config.toml`, which cargo reads).

The checkout is **clean** when that set of paths equals HEAD's tree and every
path has HEAD's Git mode and HEAD's raw bytes. Otherwise it is dirty. Git's
index, ignore rules, attributes and configuration play no part: an untracked
file is dirty exactly when staging copies it, a staged-but-uncommitted change
whose working bytes equal HEAD is clean, and no normalization can hide an edit.

Modes are Git modes: regular 100644, executable 100755, symlink 120000. On
Unix the execute mode is the owner's execute permission bit; on platforms
without Unix execute bits every regular file is 100644, so a checkout with a
tracked executable is never clean there. A link's bytes are its raw target.

## Wire compatibility

Clean is exactly `{"state":"clean"}`. It has no fingerprint or version.

Dirty is `{"state":"dirty","fingerprint_version":3,"fingerprint":"<sha256>"}`.
Any other version, version 2 included, is refused with "rebuild the local image
set": a dirty identity is never compared across versions. The local image cache
key domain is `mvm local-dev image cache key v3`, so an entry keyed under an
older rule is never reused.

## Fingerprint

Integers are unsigned little-endian. The fingerprint is the lowercase hex
SHA-256 of:

1. the 16 bytes `mvm-checkout-v3\0`;
2. HEAD's raw 20-byte commit ID;
3. `u64(path count)`, then for each path of the set above in unsigned bytewise
   order: `u64(path length)`, the path bytes, `u32(mode)`, and the 32-byte
   SHA-256 of its raw bytes.

Paths are repository-relative and slash-separated; on Unix they are filesystem
bytes, never decoded or normalized. A missing path, or one behind a link or
file ancestor, has mode 0 and 32 zero bytes. A directory where HEAD has a file
has mode 040000 and 32 zero bytes; its contents are paths of their own.

Vectors, computed from literal byte streams with Python's `hashlib`/`struct`
independently of the encoder (`hand_encoded_v3_vectors_exercise_the_encoder`):

| Input | SHA-256 |
| --- | --- |
| HEAD = 20 zero bytes, no paths | `01ac587d6fe2531cb6154d1f9bea6bf5ec1b0a60377b7273790b14bd0a4e1472` |
| HEAD = `11`×20; `d` 040000; `l` 120000 body `ff0a`; `m` absent; `x` 100755 empty; `ff` 100644 body `00ff0a` | `268c9e9960c1c2d56f85d0de7821ed976c69e4f2fb50ba1b9605011c0a538e72` |
| The fixture repository with `a.txt` = `tracked\n` committed (commit `d40e7ed3d340d03c7ad6910387c60943c0ff3d0d`), then `a.txt` = `tracked\nchanged\n`, `u.txt` = `untracked\n` and `link` → `a.txt` (`the_dirty_fingerprint_matches_the_emitters_for_a_fixed_tree`) | `0483a46a509bf28bc6db480e20ae20209ca7478c73672e2476e1946efb155c91` |

## Repository observation

Observation is in-process and read-only: no Git executable, hook, filter,
helper or subprocess. The repository is the nearest ancestor holding `.git`,
which must be a directory or a `gitdir:` file (a linked worktree, which reads
its own HEAD and the common directory's refs and objects); a symlinked `.git`
refuses. Git environment variables and configuration are not read.

HEAD resolves through symbolic refs (at most five), loose refs and
`packed-refs`, and is peeled through annotated tags to a commit. Objects are
read from loose files and pack index v2 / pack v2-v3 files with OFS and REF
deltas; every object read is checked against its SHA-1 ID, computed with
collision detection (`sha1-checked`, Git's sha1dc algorithm): an object or pack
index whose hash carries a SHA-1 collision attack is refused. Shallow clones read
normally, because parents are never read. Refused: alternate object stores,
replace refs, reftable, SHA-256 object IDs, pack index v1, a delta chain over
4095, an object over 256 MiB, more than 4 GiB of delta output for one object, any tree mode other than exactly `40000`,
`100644`, `100755`, `120000` or `160000`, a name repeated within one tree, a
tree path over 4096 bytes (which bounds the depth to 2048) or more than 256 MiB
of tree paths in one walk, malformed trees and objects, any repository file
whose final path component is a symlink (on Unix; a linked directory such as
`objects/` is followed, and every object is still SHA-1-checked), a FIFO or
another non-regular file, or over its size bound (64 MiB
for HEAD, refs and `packed-refs`, 1 GiB for a pack index),
submodules (gitlinks), and tree paths that are empty, `.`, `..`, `.git` in any
case, or (on Windows) contain `\` or `:`. A file that is not a regular file,
link or directory, or that changes length while it is read, refuses.
