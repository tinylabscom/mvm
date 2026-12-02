#!/usr/bin/env python3
"""Write git-corpus.json: each corpus case's HEAD and recursive tree, as real git reports them.

Usage: git-corpus-expected.py <corpus dir written by make-git-corpus.sh> > git-corpus.json
"""
import json
import os
import subprocess
import sys

corpus = sys.argv[1]
env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")
# Cases the test derives from `packed` by rewriting HEAD, and cases it must refuse.
DERIVED = {"detached": None, "tag-head": "ref: refs/tags/v1\n"}
REFUSED = {"alternates": "alternate object stores"}


def git(case, *args):
    return subprocess.run(
        ["git", f"--git-dir={os.path.join(corpus, case)}", *args],
        check=True, capture_output=True, env=env,
    ).stdout


out = ["{", f' "git": {json.dumps(subprocess.run(["git", "--version"], capture_output=True, text=True).stdout.strip())},', ' "cases": {']
cases = sorted(c.removesuffix(".git") for c in os.listdir(corpus) if c.endswith(".git"))
for n, case in enumerate(cases):
    head = git(case + ".git", "rev-parse", "HEAD^{commit}").decode().strip()
    entries = []
    for record in git(case + ".git", "ls-tree", "-r", "-z", "--full-tree", head).split(b"\0"):
        if record:
            meta, path = record.split(b"\t", 1)
            mode, _kind, oid = meta.split(b" ")
            entries.append([path.hex(), int(mode, 8), oid.decode()])
    fields = []
    if case in DERIVED:
        fields.append('   "from": "packed"')
        fields.append(f'   "HEAD": {json.dumps(DERIVED[case] or head + chr(10))}')
    if case in REFUSED:
        fields.append(f'   "refused": {json.dumps(REFUSED[case])}')
    fields.append(f'   "head": {json.dumps(head)}')
    fields.append('   "entries": [\n' + ",\n".join("    " + json.dumps(e) for e in entries) + "\n   ]")
    out += [f"  {json.dumps(case)}: {{", ",\n".join(fields), "  }" + ("," if n < len(cases) - 1 else "")]
out += [" }", "}"]
print("\n".join(out))
