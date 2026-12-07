#!/usr/bin/env python3
"""Hermetic orchestration checks; not a substitute for the native HVF witness."""

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import socket
import sys
import tempfile
import unittest
import urllib.error
from unittest.mock import patch

SCRIPT = Path(__file__).with_name("check-hvf-denial-boots.py")
spec = importlib.util.spec_from_file_location("hvf_witness", SCRIPT)
witness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(witness)


class GuestProbeTests(unittest.TestCase):
    def run_probe(self, reason):
        output = io.StringIO()
        with patch.object(sys, "argv", ["python3", "boot-01", "denied.example"]), \
             patch("urllib.request.urlopen",
                   side_effect=urllib.error.URLError(reason)), \
             contextlib.redirect_stdout(output):
            exec(witness.PROBE, {"__name__": "__main__"})
        return output.getvalue()

    def test_accepts_only_the_flowmux_policy_refusal(self):
        output = self.run_probe("Tunnel connection failed: 403 Forbidden")
        self.assertIn("HVF_DENIED:boot-01", output)

    def test_rejects_an_upstream_or_transport_failure(self):
        for reason in ("Tunnel connection failed: 502 Bad Gateway", "timed out"):
            with self.subTest(reason=reason), self.assertRaisesRegex(
                SystemExit, "not a proxy flow refusal"
            ):
                self.run_probe(reason)


def event(kind, seq, plan="sha256:abc", **labels):
    return {"seq": seq, "envelope": {
        "entry": {"event": kind, "plan_id": plan, "labels": labels},
        "signature": "signed",
    }}


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.stdout = Path(self.tmp.name) / "stdout"
        self.stdout.write_text("HVF_BOOT:boot-01\n")
        self.events = [
            event("plan.admitted", 0, workload="boot-01", execution_epoch="1"),
            event("host.flow.denied", 1, target="denied.example:443", workload="boot-01",
                  reason="policy_denied", **{"class": "tcp", "execution_epoch": "1"}),
        ]

    def check(self):
        with patch.object(witness, "cli", side_effect=[
                "VERIFIED chain: 3 entries", json.dumps(self.events)]):
            return witness.check_evidence("mvmctl", self.tmp.name, "boot-01",
                                          "denied.example:443", self.stdout)

    def test_bound_live_denial(self):
        self.assertEqual(self.check()["execution_epoch"], "1")

    def test_live_audit_commands_share_one_deadline(self):
        calls = []

        def checked(*args, **kwargs):
            calls.append(kwargs["deadline"])
            return "VERIFIED chain: 2 entries" if len(calls) == 1 else json.dumps(self.events)

        with patch.object(witness, "cli", side_effect=checked):
            witness.check_evidence("mvmctl", self.tmp.name, "boot-01",
                                   "denied.example:443", self.stdout)
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0], calls[1])

    def test_refuses_wrong_workload(self):
        self.events[1]["envelope"]["entry"]["labels"]["workload"] = "other"
        with self.assertRaisesRegex(RuntimeError, "boot identity mismatch"):
            self.check()

    def test_refuses_different_plan(self):
        self.events[1]["envelope"]["entry"]["plan_id"] = "sha256:other"
        with self.assertRaisesRegex(RuntimeError, "plan mismatch"):
            self.check()

    def test_refuses_unbound_epoch(self):
        del self.events[0]["envelope"]["entry"]["labels"]["execution_epoch"]
        with self.assertRaisesRegex(RuntimeError, "signed admission epoch"):
            self.check()

    def test_refuses_mismatched_epoch(self):
        self.events[1]["envelope"]["entry"]["labels"]["execution_epoch"] = "2"
        with self.assertRaisesRegex(RuntimeError, "bound epoch mismatch"):
            self.check()

    def test_refuses_non_policy_denial(self):
        self.events[1]["envelope"]["entry"]["labels"]["reason"] = "rate_limited"
        with self.assertRaisesRegex(RuntimeError, "not a policy denial"):
            self.check()

    def test_refuses_out_of_order_denial(self):
        self.events[1]["seq"] = 0
        with self.assertRaisesRegex(RuntimeError, "ordering mismatch"):
            self.check()

    def test_refuses_post_response_observation(self):
        self.stdout.write_text("HVF_BOOT:boot-01\nHVF_DENIED:boot-01\n")
        with self.assertRaisesRegex(RuntimeError, "before barrier"):
            self.check()

    def test_refuses_missing_denial(self):
        self.events.pop()
        with self.assertRaisesRegex(RuntimeError, "exactly one host.flow.denied"):
            self.check()

    def test_refuses_unsigned_denial(self):
        del self.events[1]["envelope"]["signature"]
        with self.assertRaisesRegex(RuntimeError, "unsigned host.flow.denied"):
            self.check()

    def test_refuses_unverified_chain(self):
        with patch.object(witness, "cli", return_value="Nothing to verify"):
            with self.assertRaisesRegex(RuntimeError, "chain did not verify"):
                witness.check_evidence("mvmctl", self.tmp.name, "boot-01",
                                       "denied.example:443", self.stdout)

    def terminal(self, mutate=None):
        live = self.check()
        self.events.extend([
            event("plan.launched", 2, workload="boot-01", backend="hvf"),
            event("plan.exited", 3, backend="hvf", exit_code="0"),
            event("session.sealed", 4),
        ])
        if mutate is not None:
            mutate(self.events)
        self.stdout.write_text("HVF_BOOT:boot-01\nHVF_DENIED:boot-01\n")
        with patch.object(witness, "cli", side_effect=[
                "VERIFIED chain: 5 entries", json.dumps(self.events),
                json.dumps({"verdict": "VERIFIED", "plan_id": "sha256:abc"})]):
            return witness.check_terminal("mvmctl", Path(self.tmp.name), "boot-01", live)

    def test_terminal_requires_verified_exit_and_seal(self):
        self.assertEqual(self.terminal()["owner_state"],
                         "named transient exited, sealed and state removed")

    def test_terminal_refuses_missing_boot(self):
        live = self.check()
        with patch.object(witness, "cli", side_effect=[
                "VERIFIED chain: 2 entries", json.dumps(self.events)]):
            with self.assertRaisesRegex(RuntimeError, "exactly one plan.launched"):
                witness.check_terminal("mvmctl", Path(self.tmp.name), "boot-01", live)

    def test_terminal_refuses_retained_vm_state(self):
        (Path(self.tmp.name) / "vms" / "boot-01").mkdir(parents=True)
        with self.assertRaisesRegex(RuntimeError, "VM state remains"):
            self.terminal()

    def test_terminal_refuses_wrong_backend(self):
        with self.assertRaisesRegex(RuntimeError, "named HVF boot"):
            self.terminal(lambda events:
                          events[2]["envelope"]["entry"]["labels"].update(backend="mock"))

    def test_terminal_refuses_missing_seal(self):
        with self.assertRaisesRegex(RuntimeError, "exactly one session.sealed"):
            self.terminal(lambda events: events.pop())

    def test_barrier_consumes_challenge_and_acks_after_verification(self):
        observer, endpoint = socket.socketpair()
        self.addCleanup(observer.close)
        self.addCleanup(endpoint.close)
        endpoint.sendall(b"nonce denied.example:443\n")
        # A verification callback need only prove it runs before release.
        observed = []
        def checked():
            observed.append("verified")
            return {"plan_id": "sha256:abc"}
        import threading
        def answer():
            self.assertEqual(endpoint.recv(1), b"1")
            self.assertEqual(observed, ["verified"])
            endpoint.sendall(b"K")
        thread = threading.Thread(target=answer)
        thread.start()
        self.assertEqual(witness.release_denial(
            observer, "nonce", "denied.example:443", checked
        )["plan_id"], "sha256:abc")
        thread.join(timeout=2)
        self.assertFalse(thread.is_alive())

    def test_barrier_rejects_wrong_challenge_without_release(self):
        observer, endpoint = socket.socketpair()
        self.addCleanup(observer.close)
        self.addCleanup(endpoint.close)
        endpoint.sendall(b"wrong denied.example:443\n")
        with self.assertRaisesRegex(RuntimeError, "challenge/target mismatch"):
            witness.release_denial(observer, "nonce", "denied.example:443",
                                   lambda: self.fail("unverified release"))

    def test_barrier_rejects_absent_ack(self):
        observer, endpoint = socket.socketpair()
        self.addCleanup(observer.close)
        endpoint.sendall(b"nonce denied.example:443\n")
        endpoint.shutdown(socket.SHUT_WR)
        with self.assertRaisesRegex(RuntimeError, "did not ACK"):
            witness.release_denial(observer, "nonce", "denied.example:443",
                                   lambda: {"plan_id": "sha256:abc"})
        endpoint.close()

    def test_batch_dispatches_twenty_distinct_named_boots(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "evidence"
            seen = []

            def boot(*args):
                name = args[-1]
                seen.append((args[-2], name))
                return {"plan_id": "sha256:" + name}

            with patch.object(witness.platform, "system", return_value="Darwin"), \
                 patch.object(witness.platform, "machine", return_value="arm64"), \
                 patch.object(witness.Path, "is_file", return_value=True), \
                 patch.object(witness.os, "access", return_value=True), \
                 patch.object(witness, "run_one", side_effect=boot), \
                 patch.object(sys, "argv", [str(SCRIPT), "--out", str(out)]), \
                 contextlib.redirect_stdout(io.StringIO()):
                witness.main()
            self.assertEqual(len(seen), 20)
            self.assertEqual(len(set(seen)), 20)
            self.assertTrue(all(directory.name == name for directory, name in seen))
            self.assertEqual(len(json.loads((out / "results.json").read_text())), 20)

    def test_uncertain_owner_quarantines_home_and_stops_batch(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "evidence"
            with patch.object(witness.platform, "system", return_value="Darwin"), \
                 patch.object(witness.platform, "machine", return_value="arm64"), \
                 patch.object(witness.Path, "is_file", return_value=True), \
                 patch.object(witness.os, "access", return_value=True), \
                 patch.object(witness, "run_one", side_effect=RuntimeError("stop uncertain")) \
                     as run, \
                 patch.object(sys, "argv", [str(SCRIPT), "--out", str(out)]):
                with self.assertRaisesRegex(RuntimeError, "stop uncertain"):
                    witness.main()
            self.assertEqual(run.call_count, 1)
            self.assertIn("stop uncertain", (out / "QUARANTINED").read_text())

    def test_reused_plan_quarantines_second_boot_before_starting_third(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "evidence"
            with patch.object(witness.platform, "system", return_value="Darwin"), \
                 patch.object(witness.platform, "machine", return_value="arm64"), \
                 patch.object(witness.Path, "is_file", return_value=True), \
                 patch.object(witness.os, "access", return_value=True), \
                 patch.object(witness, "run_one", return_value={"plan_id": "sha256:same"}) \
                     as run, \
                 patch.object(sys, "argv", [str(SCRIPT), "--out", str(out)]):
                with self.assertRaisesRegex(RuntimeError, "plan identity reused"):
                    witness.main()
            self.assertEqual(run.call_count, 2)
            first = json.loads((out / "results.json").read_text())
            self.assertEqual(len(first), 1)
            self.assertEqual(first[0]["plan_id"], "sha256:same")
            self.assertIn("plan identity reused", (out / "QUARANTINED").read_text())


if __name__ == "__main__":
    unittest.main()
