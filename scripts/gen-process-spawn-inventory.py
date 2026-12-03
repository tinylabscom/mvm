#!/usr/bin/env python3
"""Regenerate the table in specs/contracts/process-spawn-inventory.md.

    python3 scripts/gen-process-spawn-inventory.py            # rewrite the doc
    python3 scripts/gen-process-spawn-inventory.py --check    # fail on drift

Scans production Rust (not #[cfg(test)], tests/, examples/, benches/, build.rs,
xtask, third_party) for every process-creation form, groups sites by file, and
adds the hand-written class/purpose in ANNOTATIONS. A file with sites and no
annotation fails the run, so a new spawn cannot land unclassified. The static
reachability columns need `cargo tree --offline` and a name-based call graph;
see the doc for what they do and do not prove.
"""
import collections, json, os, re, subprocess, sys, tomllib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOC = os.path.join(ROOT, "specs/contracts/process-spawn-inventory.md")
BEGIN, END = "<!-- inventory:begin -->", "<!-- inventory:end -->"

SPAWN = re.compile(
    r'\b(?:std::process::|tokio::process::|process::)?Command::new\s*\(\s*(?P<arg>[^)]*)'
    r'|\b(?P<fac>helper_command_with|helper_command|scrub_command|wrap_checked)\s*\(\s*(?P<farg>[^,)\n]{0,50})'
    r'|\blibc::(?P<libc>fork|vfork|execv\w*|execl\w*|posix_spawn\w*|system|popen)\b'
    r'|(?<![.\w])(?:nix::unistd::|libc::)?(?P<raw>fork\s*\(\s*\)|vfork\s*\(\s*\)|execve\s*\(\s*[&*\w]'
    r'|execv\s*\(\s*[&*\w]|execvp\s*\(\s*[&*\w]|execvpe\s*\(\s*[&*\w]|execveat_raw\s*\()'
    r'|\blibc::syscall\s*\(\s*libc::(?P<sys>SYS_(?:execve|execveat|clone|clone3|fork|vfork))'
    r'|\b(?:libc::)?(?P<pty>openpty|forkpty|posix_openpt)\s*\(')
# Commands built elsewhere and spawned here: found by hand, kept in the doc.
SKIP_DIRS = {"target", ".git", "node_modules", "tests", "examples", "benches", "fuzz",
             "xtask", ".agent-memory", "sdks", "third_party"}


def strip(src):
    """Blank comments (keeping newlines and string contents)."""
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            while i < n and src[i] != "\n":
                i += 1
        elif src.startswith("/*", i):
            d, i = 1, i + 2
            while i < n and d:
                if src.startswith("/*", i):
                    d, i = d + 1, i + 2
                elif src.startswith("*/", i):
                    d, i = d - 1, i + 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
        elif c == '"':
            out.append(c)
            i += 1
            while i < n and src[i] != '"':
                if src[i] == "\\":
                    out.append(src[i])
                    i += 1
                out.append(src[i])
                i += 1
            out.append('"')
            i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def block_end(s, j):
    d, p = 0, j
    while p < len(s):
        if s[p] == "{":
            d += 1
        elif s[p] == "}":
            d -= 1
            if d == 0:
                return p
        p += 1
    return len(s)


def cfg_value(pred):
    """Evaluate a cfg predicate with `test` and the `test-support` feature off.

    False means the item exists only in a test or test-support build; True or
    None (depends on some other cfg) means it can be in a shipped build.
    """
    toks = re.findall(r'"[^"]*"|\w+|[(),=]', pred)
    pos = 0

    def parse():
        nonlocal pos
        name = toks[pos]
        pos += 1
        if pos < len(toks) and toks[pos] == "=":
            value = toks[pos + 1]
            pos += 2
            return False if (name, value) == ("feature", '"test-support"') else None
        if pos < len(toks) and toks[pos] == "(":
            pos += 1
            args = []
            while toks[pos] != ")":
                args.append(parse())
                if toks[pos] == ",":
                    pos += 1
            pos += 1
            if name == "not":
                return None if args[0] is None else not args[0]
            if name == "all":
                return False if False in args else (True if all(args) else None)
            return True if True in args else (False if all(a is False for a in args) else None)
        return False if name == "test" else None

    return parse()


# Crates no shipped crate depends on; they may enable `test-support` freely.
DEV_ONLY_CRATES = {"mvm-conformance"}


def test_support_leaks(name, manifest):
    """Where a shipped manifest turns on `test-support` outside dev-dependencies.

    The cfg evaluation above counts `test-support` items as test code, which is
    true only while no shipped build enables the feature.
    """
    tables = [("workspace.dependencies", manifest.get("workspace", {}).get("dependencies", {}))]
    tables += [(k, manifest.get(k, {})) for k in ("dependencies", "build-dependencies")]
    tables += [("target.%s.%s" % (t, k), v.get(k, {}))
               for t, v in manifest.get("target", {}).items() for k in ("dependencies", "build-dependencies")]
    out = ["%s [%s] %s" % (name, where, dep) for where, deps in tables for dep, spec in deps.items()
           if isinstance(spec, dict) and "test-support" in spec.get("features", [])]
    feats, seen, todo = manifest.get("features", {}), set(), list(manifest.get("features", {}).get("default", []))
    while todo:
        f = todo.pop()
        if f not in seen:
            seen.add(f)
            todo += feats.get(f, [])
    out += ["%s [features] default reaches %s" % (name, f) for f in sorted(seen)
            if f == "test-support" or f.endswith("/test-support")]
    return out


def shipped_test_support_leaks():
    dirs = [ROOT]
    for dp, dn, fn in os.walk(os.path.join(ROOT, "crates")):
        dn[:] = [d for d in dn if d not in SKIP_DIRS]
        if "Cargo.toml" in fn:
            dirs.append(dp)
    out = []
    for d in dirs:
        manifest = tomllib.load(open(os.path.join(d, "Cargo.toml"), "rb"))
        name = manifest.get("package", {}).get("name", os.path.relpath(d, ROOT))
        if name not in DEV_ONLY_CRATES:
            out += test_support_leaks(name, manifest)
    return out


def test_only_attrs(s):
    """(start, end) of every `#[cfg(..)]` that holds only in test builds."""
    for m in re.finditer(r"#\[cfg\(", s):
        d, p = 1, m.end()
        while d:
            d += {"(": 1, ")": -1}.get(s[p], 0)
            p += 1
        if cfg_value(s[m.end():p - 1]) is False:
            yield m.start(), p


def test_ranges(s):
    starts = [a for a, _ in test_only_attrs(s)]
    starts += [m.start() for m in re.finditer(r"#\[test\]|#\[tokio::test[^\]]*\]", s)]
    spans = []
    for a in starts:
        j, k = s.find("{", a), s.find(";", a)
        if j == -1 or (k != -1 and k < j):
            continue
        spans.append((a, block_end(s, j)))
    return spans


def source_files():
    files = []
    for top in ("crates", "src"):
        for dp, dn, fn in os.walk(os.path.join(ROOT, top)):
            dn[:] = [d for d in dn if d not in SKIP_DIRS]
            files += [os.path.join(dp, f) for f in fn if f.endswith(".rs")]
    return sorted(files)


def test_only_files(files, raw):
    t = set()
    for p in files:
        s = raw[p]
        if re.search(r"^\s*#!\[cfg\(test\)\]", s, re.M):
            t.add(p)
        b = os.path.splitext(os.path.basename(p))[0]
        d = os.path.dirname(p)
        for _, e in test_only_attrs(s):
            m = re.match(r"\]\s*((?:#\[[^\]]*\]\s*)*)(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*;", s[e:])
            if not m:
                continue
            n, path = m.group(2), re.search(r'#\[path\s*=\s*"([^"]+)"\]', m.group(1))
            t.update([os.path.join(d, path.group(1))] if path else
                     [os.path.join(d, n + ".rs"), os.path.join(d, n, "mod.rs"),
                      os.path.join(d, b, n + ".rs"), os.path.join(d, b, n, "mod.rs")])
        base = os.path.basename(p)
        if base in ("tests.rs", "test_support.rs") or base.endswith(("_tests.rs", "_test.rs")) or base.startswith("test_"):
            t.add(p)
    stems = [os.path.splitext(x)[0] + os.sep for x in t]
    return t | {p for p in files if any(p.startswith(x) for x in stems)}


def scan():
    files = source_files()
    raw = {p: strip(open(p, errors="replace").read()) for p in files}
    tests = test_only_files(files, raw)
    sites, defs = [], []
    for p in files:
        if p in tests:
            continue
        rel = os.path.relpath(p, ROOT)
        s, tr = raw[p], test_ranges(raw[p])
        lines = s.splitlines()
        fdefs = []
        for m in re.finditer(r"\bfn\s+(\w+)", s):
            if any(a <= m.start() <= b for a, b in tr):
                continue
            j, k = s.find("{", m.end()), s.find(";", m.end())
            if j == -1 or (k != -1 and k < j):
                continue
            fdefs.append((m.group(1), s.count("\n", 0, m.start()) + 1, s.count("\n", 0, block_end(s, j)) + 1))
        defs.append((rel, fdefs, s, tr))
        if os.path.basename(rel) == "build.rs":
            continue
        for m in SPAWN.finditer(s):
            if any(a <= m.start() <= b for a, b in tr):
                continue
            ln = s.count("\n", 0, m.start()) + 1
            text = lines[ln - 1]
            if "write!" in text or "format!" in text:
                continue
            if re.search(r"\bfn\s+\w+", text) and not m.group("arg") and not m.group("libc"):
                continue
            kind = ("Command::new" if m.group("arg") is not None else m.group("fac")
                    or ("libc::" + m.group("libc") if m.group("libc")
                        else ("raw:" + re.match(r"\w+", m.group("raw")).group(0) if m.group("raw")
                              else (m.group("sys") or m.group("pty")))))
            inner = [f for f in fdefs if f[1] <= ln <= f[2]]
            fn = min(inner, key=lambda f: f[2] - f[1])[0] if inner else None
            sites.append(dict(file=rel, line=ln, kind=kind, fn=fn))
    return sites, defs


def crate_of(rel):
    p = rel.split("/")
    if p[0] == "crates":
        return p[2] if p[1] == "deps" else p[1]
    return "mvmctl"


def closures():
    out = {}
    for c in ("mvm-client", "mvm-hostlib", "mvm-sdk"):
        r = subprocess.run(["cargo", "tree", "--offline", "-p", c, "-e", "normal", "--prefix", "none"],
                           cwd=ROOT, capture_output=True, text=True)
        out[c] = {l.split()[0] for l in r.stdout.splitlines() if l.startswith(("mvm", "libkrun", "runmvm"))}
    return out


def traced(sites, defs):
    """Name-based forward call graph from every fn in the three entry crates.

    Names defined in more than two files are not followed (too ambiguous), and
    trait-object dispatch is invisible, so this is a lower bound.
    """
    nodes, namefiles = [], collections.defaultdict(set)
    for rel, fdefs, s, tr in defs:
        for n, a, b in fdefs:
            namefiles[n].add(rel)
    lines_of = {}
    for rel, fdefs, s, tr in defs:
        lines = s.splitlines()
        for n, a, b in fdefs:
            body = "\n".join(lines[a - 1:b])
            nodes.append((n, rel, a, b, {c for c in re.findall(r"\b(\w+)\s*(?:::<[^>]*>)?\s*\(", body) if c != n and len(namefiles.get(c, ())) <= 2}))
    byname = collections.defaultdict(list)
    for i, (n, *_r) in enumerate(nodes):
        byname[n].append(i)
    res = {}
    for key, pref in (("mvm-client", "crates/mvm-client/src/"), ("mvm-hostlib", "crates/mvm-hostlib/src/"), ("mvm-sdk", "crates/mvm-sdk/src/")):
        seen = {i for i, nd in enumerate(nodes) if nd[1].startswith(pref)}
        todo = list(seen)
        while todo:
            for c in nodes[todo.pop()][4]:
                for t in byname.get(c, ()):
                    if t not in seen:
                        seen.add(t)
                        todo.append(t)
        res[key] = {(nodes[i][1], nodes[i][0]) for i in seen}
    return res


# file (under crates/) -> (class, purpose). Authority comes from the crate and
# the overrides below.
A = {
    # guest: runs inside a workload microVM
    "mvm-agentd/src/bin/mvm-guest-agent/health.rs": ("guest workload", "workload health check via /bin/sh"),
    "mvm-agentd/src/bin/mvm-guest-agent/interactive.rs": ("guest workload", "detached workload process and its exit reporter"),
    "mvm-agentd/src/bin/mvm-oci-entrypoint.rs": ("guest workload", "exec the OCI image entrypoint"),
    "mvm-agentd/src/bin/mvm-runner.rs": ("guest workload", "start the language runtime for a workload"),
    "mvm-agentd/src/bin/mvm-seccomp-apply.rs": ("guest workload", "exec the workload under its seccomp filter"),
    "mvm-agentd/src/console.rs": ("guest workload", "dev-image PTY console: openpty, fork, execve of the shell"),
    "mvm-agentd/src/crng_reseed/helper.rs": ("guest helper", "re-exec self as the entropy-reseed helper"),
    "mvm-agentd/src/entrypoint.rs": ("guest workload", "run the declared entrypoint"),
    "mvm-agentd/src/exec_stream.rs": ("guest workload", "exec / streamed exec of a requested command (dev verbs)"),
    "mvm-agentd/src/guest_bootstrap.rs": ("guest init", "busybox setup at boot, egress client, PTY device provisioning"),
    "mvm-agentd/src/guest_net.rs": ("guest init", "loopback/DHCP bring-up through busybox and udhcpc"),
    "mvm-agentd/src/late_volumes.rs": ("guest helper", "re-exec self as the late-volume mount helper"),
    "mvm-agentd/src/lifecycle_hooks.rs": ("guest workload", "before_/after_ lifecycle hook scripts"),
    "mvm-agentd/src/process_rpc.rs": ("guest workload", "process-control RPC start of a requested program"),
    "mvm-agentd/src/worker_pool.rs": ("guest workload", "warm worker-pool process"),
    "mvm-setpriv/src/lib.rs": ("guest helper", "privilege-drop-and-exec of the target command"),
    # builder VM
    "mvm-agentd/src/bin/mvm-builder-agent.rs": ("builder job", "run a builder job's command"),
    "mvm-agentd/src/builder_agent.rs": ("builder job", "run a builder job's command"),
    "mvm-builder-guest/src/bin/mvm-host-vm-init.rs": ("builder init", "builder VM PID 1: busybox/mount/network setup, nix-store, mkfs, workload netns, agent fork"),
    "mvm-builder-guest/src/bin/mvm-host-vm-init/boot_stage.rs": ("builder init", "exec the next boot stage"),
    "mvm-builder-guest/src/bin/mvm-host-vm-init/builder_hooks.rs": ("builder init", "fsck and loop-device hooks"),
    "mvm-builder-guest/src/bin/mvm-host-vm-init/install.rs": ("builder job", "dependency install job (uv/pnpm)"),
    "mvm-builder-guest/src/bin/mvm-host-vm-init/workload.rs": ("builder init", "start Firecracker for a nested workload"),
    "mvm-builder-guest/src/bin/stage0-init.rs": ("builder init", "Stage 0 bootstrap: network, mkfs, nix"),
    "mvm-builder-guest/src/bin/stage0-init/kernel_emit.rs": ("builder job", "nix build of the emitted kernel"),
    "mvm-builder-guest/src/bin/stage0-init/store_gc.rs": ("builder job", "nix store garbage collection"),
    "mvm-builder-guest/src/builderd.rs": ("builder job", "builderd runs job argv and the rootfs runner"),
    # host libraries
    "mvm-vmm/src/driver/hvf.rs": ("hypervisor supervisor", "spawn mvm-hvf-supervisor for an HVF VM (cold and restore)"),
    "mvm-vmm/src/driver/hvf_restore.rs": ("hypervisor supervisor", "spawn mvm-hvf-supervisor for a snapshot restore"),
    "mvm-vmm/src/driver/libkrun.rs": ("hypervisor supervisor", "spawn mvm-libkrun-supervisor"),
    "mvm-vmm/src/driver/qemu.rs": ("hypervisor", "launch QEMU"),
    "mvm-vmm/src/driver/qemu_process.rs": ("mvmctl self re-exec", "start `mvmctl __qemu-vsock-bridge`"),
    "mvm-vmm/src/fc/fetch.rs": ("network fetch", "curl of the pinned Firecracker release, then tar of the digest-checked archive"),
    "mvm-vmm/src/fc/idle_pool.rs": ("process control", "setsid-detached idle standby holder"),
    "mvm-build/src/builder_egress_process.rs": ("mvmctl self re-exec", "start `mvmctl __builder-egress-supervisor`"),
    "mvm-build/src/builder_vm_bootstrap.rs": ("mvmctl self re-exec", "run the bootstrap helper to prepare the builder image"),
    "mvm-build/src/builder_vm_image.rs": ("storage tool", "host mkfs of the builder store image"),
    "mvm-build/src/builder_vm_runtime.rs": ("storage tool", "debugfs read of a builder image"),
    "mvm-build/src/builder_vm_transport.rs": ("toolchain", "cargo build of the network endpoint binary"),
    "mvm-build/src/embed_toolchain.rs": ("toolchain", "probe rustup/cargo/rustc/zig/python3 for the pinned embed toolchain"),
    "mvm-build/src/guest_agent_build.rs": ("toolchain", "cargo / rustup build of guest binaries from this tree"),
    "mvm-build/src/libkrun_builder.rs": ("hypervisor supervisor", "cargo build of helpers, libkrun builder supervisor (explicit libkrun only)"),
    "mvm-build/src/qemu_builder.rs": ("hypervisor", "QEMU builder: boot bounded in-process, zstd, mkfs.ext4, debugfs"),
    "mvm-build/src/runtime_overlay.rs": ("network fetch", "curl download of a release artifact"),
    "mvm-core/src/crypto/key_rotation.rs": ("storage tool", "cryptsetup luksChangeKey"),
    "mvm-core/src/env_hygiene.rs": ("factory", "the sanctioned Command constructor: scrubs denied env, then everything above calls it"),
    "mvm-core/src/host_storage_encryption.rs": ("host probe", "diskutil / findmnt / tune2fs / lsblk encryption-at-rest probes"),
    "mvm-core/src/platform/platform.rs": ("host probe", "sw_vers and nix presence probe"),
    "mvm-core/src/spawn_scope/cpuset.rs": ("systemd-run", "probe whether a scope is confined to the CPU it asks for"),
    "mvm-core/src/spawn_scope.rs": ("systemd-run", "wrap a VMM spawn in a systemd transient scope; systemctl show"),
    "mvm-fs/src/oci_to_rootfs/ext4.rs": ("storage tool", "mke2fs to materialize an OCI rootfs (Linux)"),
    "mvm-fs/src/oci_to_rootfs/verity.rs": ("storage tool", "veritysetup format of a rootfs (Linux)"),
    "mvm-runtime/src/host_shell.rs": ("shell script", "bash -c for ShellEnvironment host commands"),
    "mvm-runtime/src/storage/backend.rs": ("storage tool", "dmsetup thin-pool operations"),
    "mvm-runtime/src/storage/volume/encrypted_linux.rs": ("storage tool", "cryptsetup, mount, umount, mkfs.ext4 for an encrypted volume"),
    "mvm-vmm/src/host/aux_bin.rs": ("helper bin", "`--contract-version` probe of a helper; cargo build of helpers from source"),
    "mvm-vmm/src/host/broker_services_spawn.rs": ("helper bin", "spawn the per-VM host-services broker"),
    "mvm-vmm/src/host/gpu_endpoint_spawn.rs": ("helper bin", "spawn the per-VM GPU endpoint"),
    "mvm-vmm/src/host/linux_env.rs": ("shell script", "bash -c in the Linux environment (run / run_visible)"),
    "mvm-vmm/src/host/network_endpoint_spawn.rs": ("helper bin", "spawn the per-VM network endpoint (the egress gate)"),
    "mvm-vmm/src/host/network_endpoint_spawn/collector.rs": ("helper bin", "spawn the egress telemetry collector"),
    "mvm-vmm/src/host/network_endpoint_spawn/owned.rs": ("helper bin", "spawn an owned network endpoint"),
    "mvm-vmm/src/host/shell/exec.rs": ("shell script", "run_in_vm / run_host: bash -c and direct program exec for every ShellEnvironment caller"),
    "mvm-client/src/image_cache/trust.rs": ("toolchain", "cosign verify for production OCI policy"),
    "mvm-client/src/secret/source.rs": ("password manager", "run the user's configured secret-source CLI (op, etc.) to read a credential"),
    # host daemons
    "mvm-hostd/src/bin/mvm-host-agent.rs": ("helper bin", "re-exec self as a worker process"),
    "mvm-hostd/src/bin/mvm-hvf-supervisor.rs": ("codesign / self re-exec", "ad-hoc codesign of the binary, then re-exec self signed"),
    "mvm-hostd/src/bin/mvm-network-endpoint.rs": ("helper bin", "keeper re-execs the endpoint binary for a long-lived VM"),
    "mvm-hostd/src/actor_holder.rs": ("helper bin", "spawn the per-VM actor holder with its controller socket on fd 3"),
    "mvm-hostd/src/actor_process.rs": ("helper bin", "spawn the per-VM actor controller through the verified host-helper resolver"),
    "mvm-hostd/src/mailbox_process.rs": ("helper bin", "launch path starts the per-VM mailbox process with derived keys on stdin"),
    "mvm-hostd/src/health_probe.rs": ("mvmctl self re-exec", "`mvmctl machine restart` after a failed healthcheck (embedder-refused)"),
    "mvm-hostd/src/supervisor/services/spawn.rs": ("helper bin", "ProcessSpawner: start a signed, integrity-checked host service binary"),
    # CLI
    "mvm-cli/src/bench/cold_launch_runner.rs": ("mvmctl self re-exec", "`mvmctl pool status` / launch for the bench harness"),
    "mvm-cli/src/bootstrap.rs": ("host probe", "wsl.exe on Windows hosts"),
    "mvm-cli/src/capture/collect/package.rs": ("capture probe", "dpkg / dpkg-query / nix-locate package ownership"),
    "mvm-cli/src/capture/collect/trace.rs": ("capture probe", "strace, under a run_bounded deadline, to trace a project command"),
    "mvm-cli/src/capture/verify.rs": ("mvmctl self re-exec", "run `mvmctl __builder-shell-job` to verify a capture"),
    "mvm-cli/src/commands/bootstrap.rs": ("helper bin", "builder egress supervisor runs the endpoint binary"),
    "mvm-cli/src/commands/build/kernel.rs": ("mvmctl self re-exec", "`mvmctl` subcommands for kernel build steps (run_self)"),
    "mvm-cli/src/commands/build/sandbox_record.rs": ("user script", "interpreter for user workload record mode (user_script_command)"),
    "mvm-cli/src/commands/deps/audit.rs": ("toolchain", "pip-audit / pnpm audit of app deps"),
    "mvm-cli/src/commands/env/artifact_verify.rs": ("network fetch", "curl of the pinned image-set manifest"),
    "mvm-cli/src/commands/env/builder_vm/vm_helpers.rs": ("host probe", "ps to find builder processes"),
    "mvm-cli/src/commands/env/uninstall.rs": ("shell script", "sh -c uninstall step"),
    "mvm-cli/src/commands/ops/config.rs": ("user editor", "$EDITOR for `mvmctl config edit`"),
    "mvm-cli/src/commands/ops/secret.rs": ("user opener", "xdg-open / open of an OAuth URL"),
    "mvm-cli/src/commands/pool/refill.rs": ("mvmctl self re-exec", "detached `mvmctl` pool refill helper"),
    "mvm-cli/src/commands/seccomp_audit.rs": ("fork + execvpe", "audit a program under a seccomp filter (filtered env)"),
    "mvm-cli/src/commands/vm/sdk_no_vm.rs": ("user script", "run an SDK wrapper script without a VM"),
    "mvm-cli/src/doctor/mod.rs": ("host probe", "probe the explicit Firecracker override with --version"),
    "mvm-cli/src/doctor/toolchain.rs": ("host probe", "`<tool> --version` probes in doctor"),
    "mvm-cli/src/host_binaries/payload_build.rs": ("toolchain", "cargo zigbuild of the embedded host binaries (refusal is in host_binaries/source.rs)"),
    "mvm-cli/src/update.rs": ("mvmctl self re-exec", "`--version` smoke test and `bootstrap` of the freshly installed mvmctl"),
    # dev only
    "mvm-conformance/src/lib.rs": ("test harness", "prepare the mvmctl CLI command and sibling-helper search path for conformance runs"),
    "mvm-conformance/src/vmm_reaper.rs": ("test harness", "ps / kill / sudo to reap leaked VMMs in conformance runs"),
}
# Authority by crate when a row says nothing more specific.
AUTH = {
    "mvm-agentd": "guest", "mvm-setpriv": "guest", "mvm-builder-guest": "builder VM",
    "mvm-cli": "CLI (`mvmctl`)", "mvm-hostd": "host daemon role",
    "mvm-conformance": "dev harness, not shipped",
}
AUTH_OVERRIDE = {f: "builder VM" for f in (
    "mvm-agentd/src/bin/mvm-builder-agent.rs", "mvm-agentd/src/builder_agent.rs")}
AUTH_OVERRIDE["mvm-hostd/src/bin/mvm-hvf-supervisor.rs"] = "per-VM supervisor bin"
AUTH_OVERRIDE["mvm-hostd/src/bin/mvm-network-endpoint.rs"] = "per-VM endpoint bin"
AUTH_OVERRIDE["mvm-hostd/src/bin/mvm-host-agent.rs"] = "host daemon bin"
AUTH_OVERRIDE["mvm-cli/src/commands/bootstrap.rs"] = "CLI hidden verb"
LIB_AUTH = "library: caller's process (CLI, daemon, embedder)"


def gate_places():
    t = open(os.path.join(ROOT, "xtask/src/check_helper_env_hygiene.rs")).read()
    body = t[t.index("const RAW_SITES"):t.index("const HELPER_SPAWNS")]
    return {(f, fn): w for w, f, fn, _ in re.findall(r'(guest|builder|on_host)\(\s*"([^"]+)",\s*"([^"]+)",\s*"((?:[^"\\]|\\.)*)"', body)}


def guard(rel, kinds, places, fns):
    g = []
    if any(k in ("helper_command", "helper_command_with") for k in kinds):
        g.append("`helper_command` env scrub and fd hygiene")
    if any(k == "Command::new" or k.startswith(("raw:", "libc::")) for k in kinds):
        pl = {places.get((rel, f)) or next((w for (gf, _), w in places.items() if gf == rel and None in fns), None) for f in fns}
        g.append("RAW_SITES (" + "/".join(sorted(p for p in pl if p)) + ")" if pl - {None} else "UNCLASSIFIED raw spawn")
    src = open(os.path.join(ROOT, rel)).read()
    if "refuse_cli_spawn" in src or "CliSpawn::" in src or "refuse_toolchain_spawn" in src:
        g.append("embedder refusal")
    if "keep_fds(" in src:
        g.append("fd keep-list (`keep_fds`)")
    if "network_endpoint" in rel or "gpu_endpoint" in rel:
        g.append("check-single-network-path")
    if crate_of(rel) in ("mvm-client", "mvm-hostlib", "mvm-sdk"):
        g.append("check-no-cli-shellout")
    return "; ".join(g)


# Ratchet: sites a library-reachable process may start that are not yet shown
# to be required, refused or CLI-only. It may only go down; raising it needs a
# written reason in the contract doc.
OPEN_REVIEW_CEILING = 12
# Library-reachable spawn files that were read and judged. Each entry is
# (disposition, reason); the reason names the functions a reviewer can open.
# A file listed here that is no longer open-review by derivation is an error.
REVIEWED = {
    "mvm-client/src/image_cache/trust.rs": ("fixed-argv-utility", "`CosignCommandVerifier::verify`: resolves `cosign` through PATH and runs fixed `verify` flags, configured certificate identity/issuer and the digest-qualified reference as separate argv under `helper_command`; no shell. Production OCI policy requires a successful status, and failures are mapped to signature/tool refusals. The shared CLI compatibility facade can reach this in an embedder; it is not CLI-only or embedder-refused. Development prepared selection returns before signature verification. This relocation adds no timeout, trusted executable-path restriction or capture bound; stdout/stderr remain unbounded."),
    "mvm-vmm/src/fc/fetch.rs": ("fixed-argv-utility", "`curl` accepts only the lock-derived HTTPS URL and writes to a private temporary file; `tar` extracts only the lock-named member after verifying the archive digest. Both use separate argv under `helper_command`, and the binary's size and digest are checked before installation. Neither spawn has a wall-clock bound."),
    "mvm-build/src/builder_vm_image.rs": ("fixed-argv-utility", "`prepopulate_with_mkfs`: program is the e2fsprogs `mkfs.ext4` path from `find_host_mkfs_ext4` (fixed candidate list), argv is a fixed flag list plus typed paths and a block count, no shell, status checked and mapped to `BuilderVmError`. Formats the builder's own store image from a digest-verified seed; no caller-supplied text reaches argv. Stdio is inherited and there is no wall-clock bound (not changed: the output is the operator's progress display, not captured)."),
    "mvm-build/src/builder_vm_runtime.rs": ("bounded-fixed-argv-utility", "`debugfs_cat`: read-only `debugfs -R` on the builder store image. The request comes from `debugfs_cat_request` (refuses a relative path or whitespace and control characters). It runs under `mvm_core::bounded_run::run_bounded` with a 60 s timeout (typed error) and a 1 MiB stdout cap, and its error text is `excerpt`-capped; tests drive a fake tool for the hang, the 10 MB output and the normal and not-found paths."),
    "mvm-core/src/crypto/key_rotation.rs": ("bounded-fixed-argv-utility", "`rotate_luks_slot` via `run_change_key`: fixed `cryptsetup luksChangeKey`; both passphrases go through 0600 tempfiles named in argv, never argv text or env. Runs under `run_bounded` (5 min timeout, 64 KiB capture, stdin null); the error carries a capped, control-stripped stderr excerpt only. Requires a live LUKS device by contract."),
    "mvm-fs/src/oci_to_rootfs/ext4.rs": ("bounded-fixed-argv-utility", "`build_mke2fs_command`/`run_mke2fs_bounded`: program is `mke2fs` or an explicit `Mke2fsOptions` path, argv is fixed flags plus typed label, uuid, hash seed, block size and paths as separate args (no shell), deterministic-time env set. Runs under `run_bounded` (15 min timeout, 64 KiB capture per stream); the error quotes at most 2000 characters of each stream. Linux only."),
    "mvm-fs/src/oci_to_rootfs/verity.rs": ("bounded-fixed-argv-utility", "`run_veritysetup_format_bounded`: `veritysetup format` with typed options as `--flag=value` args and two paths, no shell. Runs under `run_bounded` (15 min timeout, 64 KiB capture); the error quotes at most 2000 characters of each stream; the `Root hash:` line is parsed from the captured stdout or an error is returned. Linux only."),
    "mvm-runtime/src/storage/backend.rs": ("bounded-fixed-argv-utility", "`dmsetup_linux::probe`: `dmsetup --version` availability probe, fixed argv, under `run_bounded` (30 s timeout, 4 KiB capture); a hang or non-zero exit maps to `StorageError::BackendUnavailable`."),
    "mvm-runtime/src/storage/volume/encrypted_linux.rs": ("bounded-fixed-argv-utility", "`attach`/`detach`/`format_image`/`close_mapper` through one `check_bounded` helper: fixed programs (`cryptsetup`, `mount`, `umount`, `mkfs.ext4`), argv is fixed subcommands plus typed volume paths and a mapper name derived from a validated `VolumeName` (lowercase alphanumerics, `-`, `_`); the data key goes only through a 0600 tempfile. Each step runs under `run_bounded` (10 min timeout, stdin null, 64 KiB capture) and a failure quotes at most 1000 characters of stderr. Linux only."),
    "mvm-core/src/host_storage_encryption.rs": ("fixed-argv-utility", "`detect_macos`/`detect_linux`: read-only `diskutil info`, `findmnt --json`, `tune2fs -l` and `lsblk --inverse` probes with fixed argv; the only variable argument is a path or a `/dev/` device that `detect_linux` checks with `starts_with(\"/dev/\")` before `tune2fs` and `lsblk` (after `--`). The runner is injected, and tests pin fail-closed behaviour (`missing_tools_fail_closed`, `failed_findmnt_never_inspects_a_device`, `failed_diskutil_refuses_even_with_encrypted_stdout`). A failed or absent probe means not-encrypted. No wall-clock bound."),
    "mvm-core/src/platform/platform.rs": ("fixed-argv-utility", "`macos_major_version` runs `sw_vers -productVersion` (fixed argv, parsed to a number, `None` on failure, probed once per process). The `nix --version` presence probe that used to sit beside it had no callers anywhere in the tree and was deleted."),
    "mvm-client/src/secret/source.rs": ("bounded-user-adapter", "`SecretSourceResolver::run_cli`: the program is one of two fixed names (`Cli::OnePassword`, `Cli::Bitwarden`) found only in trusted directories (`find_trusted`: absolute, canonical, not under an untrusted root, owner and mode checked); argv is a fixed subcommand plus typed references; environment is scrubbed with only that CLI's own session variables re-admitted by exact name (`helper_command_with`); stdin null; run through the shared `mvm_core::bounded_run::run_bounded` with stdout capped at `MAX_SOURCE_BYTES` and stderr at 4 KiB, and a wall-clock timeout that kills the child (`CliTimedOut`); errors carry at most 200 characters of the first stderr line and never the value. It cannot run `mvmctl` (`check-no-cli-shellout`)."),
    "mvm-build/src/embed_toolchain.rs": ("embedder-refused-by-caller", "The module is shared with `build.rs` and the CLI payload build, which are not library paths. The only non-CLI caller is `rustc_has_target`, reached from `guest_agent_build::ensure_rust_targets` after `zigbuild_tools`, whose first statement is `refuse_toolchain_spawn` (`CliSpawn::GuestRuntimeToolchain`); a library embedder is refused before any `rustup`, `cargo`, `rustc`, `zig` or `python3` probe runs. The module cannot call that function itself because `build.rs` includes it without `mvm-vmm`."),
}

# What is missing for each file that stays open-review. Every open-review file
# must have an entry, so a new open site cannot appear without naming its gap.
OPEN_NOTES = {
    "mvm-vmm/src/host/shell/exec.rs": "`run_in_vm*`/`run_on_vm*` hand a caller-built script to `bash -c` (host bash on native Linux and for custom VM names); `run_host` runs a caller-named program but has CLI callers only. Every library caller was read (see the shell-wrapper caller audit) and the unquoted ones fixed, but the seam itself still accepts any string, so nothing stops a new caller interpolating raw. Missing: a gate or typed command form that makes unquoted interpolation into these scripts unrepresentable, and a wall-clock bound (builds are long-running, so the bound has to be per caller).",
    "mvm-vmm/src/host/linux_env.rs": "`NativeEnv::{run, run_visible, run_capture}` run `bash -c <script>` for every `LinuxEnv` caller. Same gap as `shell/exec.rs`: callers are audited and tested, the wrapper is not constrained.",
    "mvm-runtime/src/host_shell.rs": "`HostShellEnvironment` implements `ShellEnvironment` by running `bash -c <script>` on the host (the Linux nix-build fallback). Its library callers (`mvm-build` `shell_scripts`, `backend/host.rs`, `lifecycle/build.rs`) are audited and tested; the Mvmfile recipe in `image.rs` is author-trusted by design. Missing: the same constraint on the seam and a per-caller timeout.",
}

REQUIRED_CLASSES = ("hypervisor", "helper bin", "systemd-run", "net (nft)", "codesign", "factory", "process control")


def disposition(key, cls, auth, linked, guard_text):
    """required-host-primitive | embedder-refused | cli-only | guest-side | test-only | open-review.

    open-review is the honest remainder: a program the client closure can
    start that is neither the product's own VMM/role process nor refused for
    a library embedder. The process-boundary decision permits a fixed-argv
    utility only when nothing in the tree replaces it, so each is listed
    until it is replaced or its path is shown to be typed, admitted and
    bounded; none is claimed to be a violation here.
    """
    if auth.startswith("dev harness"):
        return "test-only"
    if auth in ("guest", "builder VM"):
        return "guest-side"
    if linked == "-" or auth.startswith("CLI"):
        return "cli-only"
    if "embedder refusal" in guard_text:
        return "embedder-refused"
    if cls.startswith(REQUIRED_CLASSES) or cls == "hypervisor supervisor":
        return "required-host-primitive"
    if key in REVIEWED:
        return REVIEWED[key][0]
    return "open-review"


def render():
    leaks = shipped_test_support_leaks()
    if leaks:
        sys.exit("a shipped crate enables test-support, so its fenced spawns would ship uncounted:\n  "
                 + "\n  ".join(leaks))
    sites, defs = scan()
    clos, tr = closures(), traced(sites, defs)
    places = gate_places()
    by = collections.OrderedDict()
    for s in sites:
        by.setdefault(s["file"], []).append(s)
    missing = [f for f in by if f.replace("crates/", "", 1) not in A]
    if missing:
        sys.exit("unannotated spawn files (add to ANNOTATIONS in this script):\n  " + "\n  ".join(missing))
    stale = [f for f in A if "crates/" + f not in by]
    if stale:
        sys.exit("annotations with no spawn site left:\n  " + "\n  ".join(stale))
    rows = []
    for f, v in by.items():
        k = f.replace("crates/", "", 1)
        c = crate_of(f)
        cls, why = A[k]
        auth = AUTH_OVERRIDE.get(k) or AUTH.get(c, LIB_AUTH)
        linked = "".join(l for l, n in (("C", "mvm-client"), ("H", "mvm-hostlib"), ("S", "mvm-sdk")) if c in clos[n]) or "-"
        t = "".join(l for l, n in (("C", "mvm-client"), ("H", "mvm-hostlib"), ("S", "mvm-sdk"))
                    if any((f, x["fn"]) in tr[n] for x in v)) or "-"
        kinds = [x["kind"] for x in v]
        t = "".join(ch for ch in t if ch in linked)
        t = t or "-"
        g = guard(f, kinds, places, {x["fn"] for x in v})
        rows.append((c, k.split("/", 1)[1], len(v), cls, why, auth, linked, t, g, disposition(k, cls, auth, linked, g)))
    rows.sort(key=lambda r: (r[0], r[1]))
    cc = collections.Counter()
    for r in rows:
        cc[r[0]] += r[2]
    out = ["| Crate | Module (under `src/` unless a crate root file) | Sites | Class | Purpose | Authority | Linked | Traced | Guard | Disposition |",
           "|---|---|--:|---|---|---|:-:|:-:|---|---|"]
    for r in rows:
        out.append("| %s | `%s` | %d | %s | %s | %s | %s | %s | %s | %s |" % r)
    out += ["", "Totals: %d production sites in %d files." % (sum(cc.values()), len(rows)), "",
            "| Crate | Sites |", "|---|--:|"] + ["| %s | %d |" % kv for kv in sorted(cc.items())]
    dc, df = collections.Counter(), collections.Counter()
    for r in rows:
        dc[r[9]] += r[2]
        df[r[9]] += 1
    out += ["", "| Disposition | Sites | Files |", "|---|--:|--:|"] + ["| %s | %d | %d |" % (d, dc[d], df[d]) for d in sorted(dc)]
    unused = [k for k in REVIEWED if k.replace("mvm-", "mvm-", 1) not in {r[0] + "/" + r[1] for r in rows}]
    if unused:
        sys.exit("REVIEWED entries without a spawn row:\n  " + "\n  ".join(unused))
    if REVIEWED:
        out += ["", "Reviewed library-reachable sites (disposition, then why):", "",
                "| File | Disposition | Reason |", "|---|---|---|"]
        out += ["| `%s` | %s | %s |" % (k, v[0], v[1]) for k, v in sorted(REVIEWED.items())]
    gaps = sorted({r[0] + "/" + r[1] for r in rows if r[9] == "open-review"})
    if set(gaps) != set(OPEN_NOTES):
        sys.exit("OPEN_NOTES must name exactly the open-review files; have %s, need %s" % (sorted(OPEN_NOTES), gaps))
    out += ["", "Still open-review, and the concrete missing piece:", "", "| File | Missing |", "|---|---|"]
    out += ["| `%s` | %s |" % (k, OPEN_NOTES[k]) for k in gaps]
    if dc["open-review"] > OPEN_REVIEW_CEILING:
        sys.exit("open-review spawn sites rose to %d (ceiling %d): classify the new site as required, "
                 "refused for an embedder or CLI-only, or justify raising OPEN_REVIEW_CEILING"
                 % (dc["open-review"], OPEN_REVIEW_CEILING))
    kinds = collections.Counter(s["kind"] for s in sites)
    out += ["", "By construct: " + ", ".join("`%s` %d" % kv for kv in sorted(kinds.items())) + "."]
    return "\n".join(out)


def self_test():
    for pred, want in (("test", False), ('all(unix, any(test, feature = "test-support"))', False),
                       ('feature = "test-support"', False), ("not(test)", True), ("unix", None),
                       ('any(feature = "test-support", feature = "wasm-backend")', None)):
        assert cfg_value(pred) is want, (pred, cfg_value(pred))
    leak = {"dependencies": {"mvm-core": {"features": ["test-support"]}},
            "features": {"default": ["extra"], "extra": ["mvm-vmm/test-support"]}}
    assert len(test_support_leaks("x", leak)) == 2, test_support_leaks("x", leak)
    assert not test_support_leaks("x", {"dev-dependencies": {"mvm-core": {"features": ["test-support"]}},
                                        "features": {"test-support": ["mvm-core/test-support"]}})


def main():
    self_test()
    table = render()
    doc = open(DOC).read()
    a, b = doc.index(BEGIN) + len(BEGIN), doc.index(END)
    new = doc[:a] + "\n" + table + "\n" + doc[b:]
    if "--check" in sys.argv:
        if new != doc:
            sys.exit("process-spawn-inventory.md is stale; run scripts/gen-process-spawn-inventory.py")
        return
    open(DOC, "w").write(new)


if __name__ == "__main__":
    main()
