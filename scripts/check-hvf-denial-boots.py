#!/usr/bin/env python3
"""Native HVF denied-egress witness. Never substitutes a guest or endpoint."""

import argparse
import json
import os
from pathlib import Path
import platform
import signal
import socket
import subprocess
import sys
import tempfile
import time
import uuid
import secrets

ROOT = Path(__file__).resolve().parent.parent
PROBE = """import sys, urllib.error, urllib.request
name, denied = sys.argv[1:]
print("HVF_BOOT:" + name, flush=True)
try:
    urllib.request.urlopen("https://" + denied, timeout=60)
except urllib.error.URLError as error:
    if "Tunnel connection failed: 403 Forbidden" not in str(error.reason):
        raise SystemExit(f"not a proxy flow refusal: {error.reason}") from error
    print("HVF_DENIED:" + name, flush=True)
else:
    raise SystemExit("denied destination was reachable")
"""


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def cli(bin_path, home, *args, deadline=None):
    timeout = 10 if deadline is None else deadline - time.monotonic()
    require(timeout > 0, "live audit observer deadline expired")
    return subprocess.check_output(
        [str(bin_path), *args],
        env={**os.environ, "MVM_HOME": str(home)},
        text=True,
        timeout=timeout,
    )


def signed(events, kind):
    found = [event for event in events if event["envelope"]["entry"]["event"] == kind]
    require(len(found) == 1, f"expected exactly one {kind}, got {len(found)}")
    event = found[0]
    require(bool(event["envelope"].get("signature")), f"unsigned {kind}")
    return event


def chain_events(bin_path, home, name, deadline=None):
    verified = cli(bin_path, home, "trust", "audit", "verify", deadline=deadline)
    require("VERIFIED chain:" in verified, "chain did not verify")
    events = json.loads(cli(bin_path, home, "trust", "audit", "timeline", name, "--json",
                            deadline=deadline))
    return verified, events


def check_evidence(bin_path, home, name, target, stdout):
    """Check the signed admission and denial before releasing the real endpoint."""
    verified, events = chain_events(bin_path, home, name, time.monotonic() + 18)
    admission = signed(events, "plan.admitted")
    denial = signed(events, "host.flow.denied")
    admitted, denied = admission["envelope"]["entry"], denial["envelope"]["entry"]
    plan = admitted["plan_id"]
    epoch = admitted["labels"].get("execution_epoch")
    require(plan.startswith("sha256:"), "missing admitted plan id")
    require(epoch is not None and epoch.isdigit(), "missing signed admission epoch")
    require(denied["labels"].get("execution_epoch") == epoch, "bound epoch mismatch")
    require(denied["plan_id"] == plan, "plan mismatch")
    require(admitted["labels"].get("workload") == name and
            denied["labels"].get("workload") == name, "boot identity mismatch")
    require(denied["labels"].get("target") == target, "wrong denied destination")
    require(denied["labels"].get("class") == "tcp", "not a TCP flow denial")
    require(denied["labels"].get("reason") == "policy_denied", "not a policy denial")
    require(admission["seq"] < denial["seq"], "admission/denial ordering mismatch")
    require(f"HVF_BOOT:{name}" in stdout.read_text(), "guest boot identity not observed")
    require(f"HVF_DENIED:{name}" not in stdout.read_text(), "guest answered before barrier")
    return {"name": name, "plan_id": plan, "execution_epoch": epoch,
            "admission": admission, "denial": denial,
            "live_chain_verify": verified.strip()}


def check_terminal(bin_path, home, name, live):
    verified, events = chain_events(bin_path, home, name)
    admission, denial = signed(events, "plan.admitted"), signed(events, "host.flow.denied")
    require(admission == live["admission"] and denial == live["denial"],
            "live evidence changed after guest response")
    launched, exited, seal = (signed(events, kind) for kind in
                              ("plan.launched", "plan.exited", "session.sealed"))
    plan = live["plan_id"]
    require(all(event["envelope"]["entry"]["plan_id"] == plan for event in
                (launched, exited, seal)), "terminal plan mismatch")
    require(denial["seq"] < launched["seq"] < exited["seq"] < seal["seq"],
            "denial/launch/exit/seal ordering mismatch")
    require(launched["envelope"]["entry"]["labels"].get("workload") == name and
            launched["envelope"]["entry"]["labels"].get("backend") == "hvf",
            "not the named HVF boot")
    require(exited["envelope"]["entry"]["labels"].get("backend") == "hvf" and
            exited["envelope"]["entry"]["labels"].get("exit_code") == "0",
            "no successful HVF exit")
    verdict = json.loads(cli(bin_path, home, "trust", "audit", "verify", plan, "--json"))
    require(verdict["verdict"] == "VERIFIED" and verdict["plan_id"] == plan,
            "session is not VERIFIED")
    require(not (home / "vms" / name).exists(), "transient VM state remains; owner uncertain")
    require(not list((home / "vms").glob("*")), "another VM remains in this isolated home")
    return {"boot": launched, "exit": exited, "seal": seal,
            "terminal_chain_verify": verified.strip(), "session_verify": verdict,
            "owner_state": "named transient exited, sealed and state removed"}


def release_denial(connection, nonce, target, verify):
    connection.settimeout(25)
    observed = b""
    while not observed.endswith(b"\n") and len(observed) < 256:
        chunk = connection.recv(256)
        require(chunk, "barrier closed before challenge")
        observed += chunk
    require(observed == (nonce + " " + target + "\n").encode(),
            "barrier challenge/target mismatch")
    evidence = verify()
    connection.sendall(b"1")
    require(connection.recv(1) == b"K", "endpoint did not ACK release")
    return evidence


def run_one(bin_path, supervisor, endpoint, image, allowed, denied, directory, name):
    directory.mkdir()
    home = directory / "home"
    home.mkdir()
    stdout, stderr = directory / "machine-run.stdout", directory / "machine-run.stderr"
    target = f"{denied}:443"
    # The socket path must fit macOS's short sockaddr_un. It is private and
    # unique per boot; the output and MVM_HOME remain under the evidence root.
    with tempfile.TemporaryDirectory(prefix="mvm-hvf-w-", dir="/tmp") as barrier_dir:
        path = str(Path(barrier_dir) / "gate.sock")
        nonce = secrets.token_hex(16)
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(path)
        os.chmod(path, 0o600)
        listener.listen(1)
        listener.settimeout(600)  # boot/preparation deadline, not the live barrier
        env = {**os.environ, "MVM_HOME": str(home),
               "MVM_HVF_SUPERVISOR_PATH": str(supervisor),
               "MVM_SUBSTITUTION_ENDPOINT_PATH": str(endpoint),
               "MVM_HVF_DENIAL_WITNESS_SOCKET": path,
               "MVM_HVF_DENIAL_WITNESS_TARGET": target,
               "MVM_HVF_DENIAL_WITNESS_NONCE": nonce}
        cmd = [str(bin_path), "machine", "run", "--name", name,
               "--hypervisor", "hvf", "--image", image, "--allow-host",
               f"{allowed}:443", "--", "python3", "-c", PROBE, name, denied]
        (directory / "command.json").write_text(json.dumps(cmd, indent=2) + "\n")
        with stdout.open("w") as out, stderr.open("w") as err:
            child = subprocess.Popen(cmd, cwd=ROOT, env=env, stdout=out, stderr=err)
            try:
                with listener.accept()[0] as connection:
                    def verify():
                        live = check_evidence(bin_path, home, name, target, stdout)
                        (directory / "live-observation.json").write_text(
                            json.dumps(live, indent=2) + "\n"
                        )
                        return live
                    evidence = release_denial(connection, nonce, target, verify)
                require(child.wait(timeout=90) == 0, "machine run failed")
                require(f"HVF_DENIED:{name}" in stdout.read_text(), "guest refusal missing")
                evidence.update(check_terminal(bin_path, home, name, evidence))
                return evidence
            finally:
                listener.close()
                if child.poll() is None:
                    child.send_signal(signal.SIGINT)  # only the VM launched here
                    try:
                        child.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        raise RuntimeError(f"own machine run did not clean up: pid {child.pid}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="new, nonexistent evidence root")
    parser.add_argument("--image", default="python:3.12-alpine")
    parser.add_argument("--allow-host", default="example.com")
    parser.add_argument("--deny-host", default="example.org")
    parser.add_argument("--target-dir", type=Path, default=ROOT / "target")
    args = parser.parse_args()
    args.out = args.out.resolve()
    require(platform.system() == "Darwin" and platform.machine() == "arm64",
            "native Apple Silicon HVF host required")
    require(args.allow_host != args.deny_host, "allow and deny hosts must differ")
    require(not any(key in os.environ for key in ("MVM_SKIP_COSIGN_VERIFY",
             "MVM_SKIP_HASH_VERIFY")), "verification bypass is forbidden")
    require("MVM_PRESERVE_TRANSIENT_STATE" not in os.environ,
            "preserved transient state prevents exact-owner cleanup proof")
    require(not args.out.exists(), "evidence root must be new")
    args.out.mkdir(parents=True)
    target = args.target_dir.resolve() / "debug"
    bin_path, supervisor, endpoint = (target / n for n in
                                      ("mvmctl", "mvm-hvf-supervisor", "mvm-network-endpoint"))
    require(all(p.is_file() and os.access(p, os.X_OK) for p in
                (bin_path, supervisor, endpoint)), "build all three debug binaries first")
    batch = uuid.uuid4().hex[:12]
    results = []
    for index in range(1, 21):
        name = f"hvf-denial-{batch}-{index:02}"
        try:
            result = run_one(bin_path, supervisor, endpoint, args.image,
                             args.allow_host, args.deny_host, args.out / name, name)
            require(result["plan_id"] not in {r["plan_id"] for r in results},
                    "plan identity reused across independent boots")
        except (Exception, KeyboardInterrupt) as error:
            (args.out / "QUARANTINED").write_text(
                f"{name}: owner or evidence uncertain; do not start another boot: {error}\n"
            )
            raise
        results.append(result)
        (args.out / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    print(f"PASS: {len(results)} independent HVF boots; evidence: {args.out}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f"FAIL: {error}")
