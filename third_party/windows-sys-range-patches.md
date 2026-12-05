# Windows API dependency range patch

This temporary Cargo patch admits the already-locked `windows-sys 0.61.2`
without replacing `notify 8.2.0`, migrating sysinfo, changing runtime
behavior, or weakening dependency policy.

## Immutable published source

| Package | Archive SHA-256 | Upstream revision |
| --- | --- | --- |
| `notify 8.2.0` | `4d3d07927151ff8575b7087f245456e549fea62edf0ec4e565a5ee50c8402bc3` | `a1d7c2d8f80786679d58ec6d5986a1d4278bc8cf` |

- `notify`: https://github.com/notify-rs/notify.git, package path `notify`;
  https://static.crates.io/crates/notify/notify-8.2.0.crate.
  CC0-1.0, original `LICENSE-CC0` retained; Rust 1.77 MSRV.

The import verified the cached archive SHA-256 against the original registry
entry in `Cargo.lock`, rejected archive links and escaping paths, and copied
only the exact published package: 15 files, 162,241 uncompressed bytes. No
dependency tree or upstream workspace checkout is imported.

## Complete delta

Only two imported files differ from the published archive:

- `notify-8.2.0/Cargo.toml`: Windows dependency `windows-sys` changes
  from `0.60.1` to `>=0.60.1, <0.62`.
- `notify-8.2.0/Cargo.toml.orig`: the corresponding Windows dependency
  replaces `workspace = true` with `version = ">=0.60.1, <0.62"`.
  This records the effective standalone patch; an upstream submission
  should widen the source workspace dependency instead.

Existing lower bounds, features, other dependencies, and all Rust source
remain unchanged. Every other imported file, including the license, is
byte-identical to its published archive.

## Source-level Windows compatibility evidence

All 35 Windows API imports in `notify/src/windows.rs` were compared against
cached `windows-sys 0.60.2` and `0.61.2`. Every imported function signature,
constant declaration, and type declaration matches byte-for-byte after
normalizing only the generated linker macro name from
`windows_targets::link!` to `windows_link::link!`. The complete struct bodies of
`FILE_NOTIFY_INFORMATION` and `OVERLAPPED` also match.

This is source compatibility evidence, not a Windows compilation or runtime
test.

## Why this range

`notify 8.2.0` publishes `windows-sys = "0.60.1"`, which alone would keep
`windows-sys 0.60.2` and its extra `windows-targets 0.53` family in the lock.
The legacy `windows-sys 0.52`/`0.59` users keep their single
`windows-targets 0.52` family.

## Lock reconciliation and validation

```sh
cargo update --offline -p notify@8.2.0
cargo metadata --offline --locked --format-version 1
cargo deny --locked check
```

Review the lock diff to confirm only intended package-source changes. Remove
this patch when a published upstream version provides a compatible range.
