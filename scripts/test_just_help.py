"""The recipe entry points: bare groups show usage, and `release` resumes."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
JUST = shutil.which("just")
# Recipes that are only variants: bare, they print usage and run nothing.
GROUPS = ["docs", "e2e", "setup", "mem"]
# A stand-in for git, gh and everything a release would run. It records its
# argv and answers the state questions from the environment, so no test can
# reach origin, GitHub or the checkout.
STUB = r"""#!/usr/bin/env python3
import os, sys
from pathlib import Path
name, args = Path(sys.argv[0]).name, sys.argv[1:]
env = os.environ.get
with open(env("CALLS"), "a") as log:
    log.write(" ".join([name, *args]) + "\n")
def answer(text, ok=True):
    if text:
        print(text)
    sys.exit(0 if ok else 1)
if name == "git":
    verb = args[0]
    if verb == "ls-remote" and "--tags" in args:
        sys.exit(0 if env("TAGGED") else 2)
    if verb == "ls-remote" and "--exit-code" in args:
        sys.exit(0 if env("BRANCH_ON_ORIGIN") else 2)
    if verb == "ls-remote":
        answer(env("BRANCH_TIP", "head1") + "\t" + args[-1])
    if verb == "rev-parse" and "--abbrev-ref" in args:
        answer(env("HEAD_BRANCH", "main"))
    if verb == "rev-parse" and any(a.startswith("refs/tags/") for a in args):
        answer(env("LOCAL_TAG"), bool(env("LOCAL_TAG")))
    if verb == "rev-parse":
        answer("", bool(env("LOCAL_BRANCH")))
    if verb == "log":
        answer(env("LOCAL_BRANCH"))
    if verb == "status":
        answer(env("DIRTY"))
    if verb == "show":
        answer('version = "%s"' % env("MAIN_VERSION", "0.1.0"))
    if verb == "merge-base":
        answer("", not env("NOT_ON_MAIN"))
    if verb == "rev-list":
        answer("0")
if name == "gh":
    verb = args[:2]
    if verb == ["repo", "view"]:
        answer("o/r")
    if verb == ["pr", "list"]:
        answer(env("PRS"))
    # GitHub refuses a merge pinned to a head the PR no longer has.
    if verb == ["pr", "merge"] and "--match-head-commit" in args:
        pinned = args[args.index("--match-head-commit") + 1]
        sys.exit(0 if pinned == env("PR_HEAD", "head1") else 1)
    if verb == ["pr", "view"] and "headRefOid" in args:
        answer(env("PR_HEAD", "head1"))
    if verb == ["pr", "view"]:
        answer(env("PR_VIEW", "MERGED abc123"))
    if verb == ["pr", "create"]:
        answer("https://github.com/o/r/pull/42")
    if verb == ["run", "list"]:
        answer(env("RUN"))
"""
# Calls that only read state; everything else is a write (or a sleep).
READS = ("git ls-remote", "git rev-parse", "git log", "git status", "git show",
         "git merge-base", "git rev-list", "gh repo view", "gh pr list", "gh pr view",
         "gh run list", "sleep")
# The rest of a `gh pr list` line after STATE NUMBER MERGE-COMMIT: head commit,
# cross-repository, head repository, base, head owner.
SAME = "head1 false o/r main o"
FORK = "head1 true evil/r main evil"
SUCCEEDED = "7 https://github.com/o/r/actions/runs/7 completed success"


def just(*args, **kwargs):
    return subprocess.run(
        [JUST, "--color", "never", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
        **kwargs,
    )


class JustHelpTests(unittest.TestCase):
    def test_bare_groups_print_usage_and_run_nothing(self):
        for group in GROUPS:
            with self.subTest(group=group):
                result = just(group)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(len(result.stdout.splitlines()), 1, result.stdout)
                self.assertTrue(result.stdout.startswith(f"usage: just {group} <"))

    def test_an_unknown_variant_is_refused(self):
        for recipe in ["build", "check", "lint", "clean", *GROUPS]:
            with self.subTest(recipe=recipe):
                result = just(recipe, "no-such-variant")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("no-such-variant", result.stderr)


class MemTests(unittest.TestCase):
    def test_remember_writes_only_a_plain_slug_into_the_notes_folder(self):
        with tempfile.TemporaryDirectory(prefix="mvm-mem-", dir="/tmp") as directory:
            home = Path(directory) / "a" / "b"
            notes = home / ".agent-memory" / "notes"
            notes.mkdir(parents=True)

            def remember(slug):
                return just("--justfile", str(ROOT / "Justfile"),
                            "--working-directory", str(home), "mem", "remember", slug)

            for slug in ["../../escaped", "sub/note", "Upper", "a.b"]:
                with self.subTest(slug=slug):
                    self.assertNotEqual(remember(slug).returncode, 0)
                    written = [p for p in Path(directory).rglob("*") if p.is_file()]
                    self.assertEqual(written, [])
            result = remember("a-note-2")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((notes / "a-note-2.md").is_file())


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="mvm-release-", dir="/tmp")
        self.addCleanup(directory.cleanup)
        self.bin = Path(directory.name)
        for name in ["git", "gh", "cargo", "git-cliff", "sed", "rm", "sleep"]:
            stub = self.bin / name
            stub.write_text(STUB)
            stub.chmod(0o755)
        self.calls = self.bin / "calls"

    def release(self, *args, **state):
        self.calls.write_text("")
        env = {**os.environ, "PATH": f"{self.bin}:{os.environ['PATH']}",
               "CALLS": str(self.calls), **state}
        result = just("release", *args, env=env)
        return result, self.calls.read_text().splitlines()

    def writes(self, calls):
        return [call for call in calls if not call.startswith(READS)]

    def test_a_version_that_is_not_a_release_is_refused_before_anything_runs(self):
        for args in [[], ["v0.99.0"], ["0.99"], ["0.99.0-beta"], ["--dry-run"],
                     ["0.99.0", "0.98.0"], ["--dry-run", "0.99.0", "0.99.0"]]:
            with self.subTest(args=args):
                result, calls = self.release(*args)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(calls, [])

    def test_a_pushed_tag_reports_its_release_run_and_the_follow_ups(self):
        result, calls = self.release("0.99.0", TAGGED="1", RUN=SUCCEEDED)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.writes(calls), [])
        self.assertIn("release.yml for v0.99.0 succeeded: https://github.com/o/r/actions/runs/7",
                      result.stdout)
        self.assertIn("publish-crates.yml -f tag=v0.99.0", result.stdout)

    def test_a_failed_or_cancelled_release_run_exits_non_zero_with_its_url(self):
        for conclusion in ["failure", "cancelled"]:
            with self.subTest(conclusion=conclusion):
                run = f"7 https://github.com/o/r/actions/runs/7 completed {conclusion}"
                result, _ = self.release("0.99.0", TAGGED="1", RUN=run)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"ended {conclusion}: https://github.com/o/r/actions/runs/7",
                              result.stderr)
                self.assertIn("gh run rerun 7 --failed", result.stderr)

    def test_a_release_run_in_progress_says_how_to_resume(self):
        run = "7 https://github.com/o/r/actions/runs/7 in_progress"
        result, _ = self.release("0.99.0", TAGGED="1", RUN=run)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("release.yml for v0.99.0 is in_progress: https://github.com/o/r/actions/runs/7",
                      result.stdout)
        self.assertIn("re-run `just release 0.99.0` to resume", result.stdout)

    def test_a_tag_push_with_no_release_run_exits_non_zero(self):
        result, _ = self.release("0.99.0", TAGGED="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no release.yml run", result.stderr)

    def test_a_merged_release_pr_is_tagged_at_its_merge_commit(self):
        result, calls = self.release("0.99.0-rc.1", PRS=f"MERGED 41 abc123 {SAME}",
                                     MAIN_VERSION="0.99.0-rc.1", RUN=SUCCEEDED)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.writes(calls), [
            "git fetch origin main",
            "git tag v0.99.0-rc.1 abc123",
            "git push origin v0.99.0-rc.1",
        ])
        self.assertIn("git show abc123:Cargo.toml", calls)
        self.assertIn("release.yml for v0.99.0-rc.1 succeeded", result.stdout)
        self.assertNotIn("publish-crates", result.stdout)

    def test_a_merge_commit_that_is_not_on_main_is_not_tagged(self):
        result, calls = self.release("0.99.0", PRS=f"MERGED 41 abc123 {SAME}",
                                     MAIN_VERSION="0.99.0", NOT_ON_MAIN="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.writes(calls), ["git fetch origin main"])
        self.assertIn("abc123", result.stderr)

    def test_a_local_tag_on_another_commit_is_refused(self):
        result, calls = self.release("0.99.0", PRS=f"MERGED 41 abc123 {SAME}",
                                     MAIN_VERSION="0.99.0", LOCAL_TAG="def456", RUN=SUCCEEDED)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.writes(calls), ["git fetch origin main"])
        self.assertIn("git tag -d v0.99.0", result.stderr)

    def test_a_local_tag_on_the_merge_commit_is_pushed(self):
        result, calls = self.release("0.99.0", PRS=f"MERGED 41 abc123 {SAME}",
                                     MAIN_VERSION="0.99.0", LOCAL_TAG="abc123", RUN=SUCCEEDED)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.writes(calls), ["git fetch origin main", "git push origin v0.99.0"])

    def test_an_open_release_pr_is_merged_through_the_queue_then_tagged(self):
        result, calls = self.release("0.99.0", PRS=f"CLOSED 40 - {SAME}\nOPEN 41 - {SAME}",
                                     MAIN_VERSION="0.99.0", RUN=SUCCEEDED)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.writes(calls), [
            "gh pr merge 41 --auto --squash --match-head-commit head1",
            "gh pr checks 41 --watch --fail-fast",
            "git fetch origin main",
            "git tag v0.99.0 abc123",
            "git push origin v0.99.0",
        ])

    def test_a_pr_from_another_repository_or_base_is_ignored_in_every_state(self):
        others = {"fork": (FORK, "not from this repository"),
                  "other repository": ("head1 false evil/r main evil", "not from this repository"),
                  "other base": ("head1 false o/r develop o", "not into main"),
                  "fork into another base": ("head1 true evil/r develop evil",
                                             "not from this repository")}
        for state in ["OPEN", "MERGED", "CLOSED"]:
            for kind, (rest, why) in others.items():
                with self.subTest(state=state, kind=kind):
                    result, _ = self.release("--dry-run", "0.99.0",
                                             PRS=f"{state} 41 abc123 {rest}")
                    self.assertEqual(result.returncode, 0, result.stderr)
                    owner = rest.split()[-1]
                    self.assertIn(f"ignoring PR #41 from {owner}:release/v0.99.0: {why}",
                                  result.stdout)
                    self.assertNotIn("release PR #41", result.stdout)
                    self.assertNotIn("abc123", result.stdout)
                    self.assertIn("[dry-run] git switch -c release/v0.99.0", result.stdout)

    def test_the_release_pr_from_this_repository_is_used_beside_a_fork_pr(self):
        result, calls = self.release("0.99.0", PRS=f"MERGED 40 bad999 {FORK}\nOPEN 41 - {SAME}",
                                     MAIN_VERSION="0.99.0", RUN=SUCCEEDED)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ignoring PR #40 from evil:release/v0.99.0", result.stdout)
        self.assertEqual(self.writes(calls)[0],
                         "gh pr merge 41 --auto --squash --match-head-commit head1")
        self.assertNotIn("bad999", "\n".join(calls))

    def test_an_open_release_pr_whose_head_is_not_the_branch_tip_is_refused(self):
        result, calls = self.release("0.99.0", PRS=f"OPEN 41 - {SAME}", BRANCH_TIP="head2",
                                     MAIN_VERSION="0.99.0")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.writes(calls), [])
        self.assertIn("#41", result.stderr)
        self.assertIn("head2", result.stderr)

    def test_a_push_to_the_branch_after_its_head_was_checked_is_not_merged(self):
        result, calls = self.release("0.99.0", PRS=f"OPEN 41 - {SAME}", PR_HEAD="head2",
                                     MAIN_VERSION="0.99.0", RUN=SUCCEEDED)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.writes(calls),
                         ["gh pr merge 41 --auto --squash --match-head-commit head1"])
        self.assertIn("moved from head1 to head2", result.stderr)

    def test_a_re_run_on_a_pr_already_auto_merging_waits_for_it(self):
        self.bin.joinpath("gh").write_text(STUB.replace(
            'if verb == ["pr", "merge"] and', 'if verb == ["pr", "merge"]: sys.exit(1)\n    if'))
        result, calls = self.release("0.99.0", PRS=f"OPEN 41 - {SAME}",
                                     MAIN_VERSION="0.99.0", RUN=SUCCEEDED)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("auto-merge was not newly enabled on #41", result.stdout)
        self.assertIn("git tag v0.99.0 abc123", calls)

    def test_a_closed_release_pr_is_left_closed_and_a_new_one_opened_from_the_branch(self):
        result, calls = self.release("0.99.0", PRS=f"CLOSED 40 - {SAME}", BRANCH_ON_ORIGIN="1",
                                     MAIN_VERSION="0.99.0", RUN=SUCCEEDED)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("#40", result.stdout)
        writes = self.writes(calls)
        self.assertTrue(writes[0].startswith("gh pr create --base main --head release/v0.99.0"))
        self.assertEqual(writes[1], "gh pr merge 42 --auto --squash")

    def test_a_closed_release_pr_without_its_branch_prepares_a_new_one(self):
        result, _ = self.release("--dry-run", "0.99.0", PRS=f"CLOSED 40 - {SAME}")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("[dry-run] git switch -c release/v0.99.0", result.stdout)

    def test_an_interrupted_prepare_prints_the_one_line_cleanup_and_changes_nothing(self):
        result, calls = self.release("0.99.0", LOCAL_BRANCH="docs: an earlier commit",
                                     HEAD_BRANCH="release/v0.99.0", DIRTY=" M Cargo.toml")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.writes(calls), [])
        self.assertIn("git switch --discard-changes main && git branch -D release/v0.99.0"
                      " && rm -f Cargo.toml.bak", result.stderr)

    def test_a_prepared_release_commit_that_was_never_pushed_is_pushed(self):
        result, calls = self.release("0.99.0", LOCAL_BRANCH="release: v0.99.0",
                                     HEAD_BRANCH="release/v0.99.0", MAIN_VERSION="0.99.0",
                                     RUN=SUCCEEDED)
        self.assertEqual(result.returncode, 0, result.stderr)
        writes = self.writes(calls)
        self.assertEqual(writes[:2], ["git push -u origin release/v0.99.0", "git switch main"])
        self.assertTrue(writes[2].startswith("gh pr create"))

    def test_a_dirty_checkout_is_still_refused_before_a_prepare(self):
        result, calls = self.release("0.99.0", DIRTY=" M README.md")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.writes(calls), [])
        self.assertIn("start from a clean checkout of main", result.stderr)

    def test_a_dry_run_changes_nothing_in_any_state(self):
        for state in [{}, {"PRS": f"OPEN 41 - {SAME}"}, {"PRS": f"MERGED 41 abc123 {SAME}"},
                      {"TAGGED": "1", "RUN": SUCCEEDED}]:
            with self.subTest(state=state):
                result, calls = self.release("--dry-run", "0.99.0", **state)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.writes(calls), [])
                if not state.get("TAGGED"):
                    self.assertIn("[dry-run] git push origin v0.99.0", result.stdout)


if __name__ == "__main__":
    unittest.main()
