# Local producer reference data (PS-21)

These JSON files are inert data, never executable configuration, importable
Python, bytecode, or a command description. Rust tests do not discover or
execute an interpreter, Git, utilities, mvmctl, a builder or a VMM.

- `local-producer-manifests.json`: eight complete output documents captured
  from the mvm-images Python producer (`scripts/emit-local-manifest.py` at
  revision `f5ed15188114f2e3b7e27717640f0cbd37f53914`), clean/dirty ×
  x86_64/aarch64 × default/rootless. The input is the canonical
  `images_checkout(boot_abi="2\n")` metadata fixture; dirty changes
  `flake.nix` to `changed\n`. Contract 1, cache protocol fixture 1,
  `SOURCE_DATE_EPOCH=1`, no mvm checkout. The four dirty documents carry a
  checkout identity version 2 fingerprint, which version 3 never accepts:
  the test replaces exactly that field with the in-process version 3 value
  and compares every other byte unchanged.
- `local-producer-rootfs.json`: one inert zlib/hex artifact generated once by
  the `supported_rootfs()` fixture through real `mvm_fs::ext4::build_image`.
  The compressed input is exactly 285 bytes; decompression is bounded to
  36,865 bytes and must yield exactly 36,864. Packet, compressed and original
  SHA-256 values are pinned; no declared size can raise the bound.

Both files are pinned by SHA-256 in `local_producer_pair.rs`, and tampering
with any interpreted field refuses before the data is used.

Checkout identity version 3 vectors and repository observations live with the
identity code (`src/image_source/tests/git_identity.rs`). The Git object
reader's corpus is `git-corpus.json` and `git-corpus/`, described in
`git-corpus.md`.
