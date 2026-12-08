---
title: "The git_status that ran a program — GHSA-6663-fm5v-gqm5 in mcp-server-git"
description: "How a repository's own .git/config got the reference Git MCP server to start a program during a read-only git_status call, how the 2026.11.27 fix closes the Git LFS route, and what running the server inside MVM does and does not change."
date: 2026-11-30
shareHook: "A read-only git_status call. A trusted Git LFS filter. A program the repository chose, run as you. How mcp-server-git's hardening was bypassed, and what a microVM boundary changes about it."
tags:
  - security
  - cve-teardown
  - containment
  - mcp
  - git
heroImage: /blog/mcp-server-git-lfs-git-status.svg
heroAlt: "A diagram of the attack chain: an attacker-controlled .git/config, a read-only git_status call, the trusted Git LFS clean filter, and a program running as the server's user."
---

## A promise with one trusted exception

The reference Git MCP server, `mcp-server-git`, makes a clear promise in its README: a repository's configuration and hooks travel with it, so the server never runs a program they name. That promise matters because of who calls the server. A coding agent asks for `git_status` on whatever directory it has been pointed at, and nobody reads `.git/config` first.

Keeping the promise is hard, because Git has many settings that name a program. The server's `harden_repo` function, in `src/git/src/mcp_server_git/server.py`, handles them by listing the dangerous keys a repository's own configuration sets and overriding each with an empty value. In 2026.11.18 the list looked like this:

```python
_LISTED_KEYS = (
    r"^(core\.hookspath|filter\..*\.(clean|smudge|process)|merge\..*\.driver"
    r"|branch\..+\.mergeoptions)$"
)

# Scopes whose configuration the user wrote rather than the repository.
_TRUSTED_SCOPES = frozenset({"system", "global", "command"})
```

The second constant is the exception. Filter drivers from your own global or system configuration are trusted and keep working, and the most common one is Git LFS: `git lfs install` writes `filter.lfs.*` into your global config.

That is a reasonable line to draw. You installed Git LFS; the repository did not. The trouble is what the trusted program does next. Git LFS reads settings of its own from the repository's configuration, and several of those settings name programs. The server emptied the keys Git would run and then started a trusted helper that read the untrusted file again.

[GHSA-6663-fm5v-gqm5](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-6663-fm5v-gqm5), published on November 27, 2026, describes the result. A repository's `.git/config` can name a program through Git LFS keys, and the server runs it during `git_status`. The advisory describes the outcome as code execution as the user running the server, and rates it High, CVSS 7.8. No CVE ID has been assigned.

## Who controls the .git directory

Not whoever you cloned from. `.git/config` is not part of a clone, and the advisory notes that Git LFS ignores these keys in a tracked `.lfsconfig`. The attacker has to control the `.git` directory itself. The README names the cases: an unpacked archive, a shared folder, a vendored tree.

Those are ordinary inputs for an agent. "Unzip this and tell me what changed" is a normal request, and it ends in a status call.

Three conditions have to hold, per the advisory:

- The attacker controls the repository's `.git` directory.
- The Git LFS driver is in the user's system or global configuration. The server's own Dockerfile runs `git lfs install --system`.
- An MCP client calls an affected tool. `--repository` does not help, because the hostile repository is the allowed one.

The affected tools include the ones people think of as safe. An LFS extension's clean command runs for `git_status`, `git_diff_unstaged`, `git_diff` and `git_add`; the smudge, transfer-agent and credential routes run for `git_checkout` and `git_merge`. The status route needs no network and no LFS object, and the advisory notes that the tool's result looks clean, with no sign that a program ran.

Two limits on what is known. The reporter tested on macOS with mcp-server-git 2026.11.18, git 2.54.0 and git-lfs 3.7.1, and says the Docker image, Windows and Linux were not tested. And neither the advisory nor the release notes mention exploitation in the wild.

This was also a second pass. [Release v2.5.0](https://github.com/modelcontextprotocol/servers/releases/tag/v2.5.0), on November 18, fixed six advisories in the Git server, several of them other routes from repository configuration to a program. The LFS route went through the one driver that release deliberately left trusted.

## The fix

[The fix commit](https://github.com/modelcontextprotocol/servers/commit/cadcf656aaa296a4883e700fdda66eed48c9da0a) does two things. It extends the list:

```python
_LISTED_KEYS = (
    r"^(core\.hookspath|filter\..*\.(clean|smudge|process)|merge\..*\.driver"
    r"|branch\..+\.mergeoptions|lfs\.extension\..*\.(clean|smudge)"
    r"|lfs\.customtransfer\..*\.(path|args)|lfs\.standalonetransferagent)$"
)
```

And because an LFS download can run programs that no key in that list names (the SSH command, credential helper and askpass program for an endpoint the repository picks), it turns downloads off instead of chasing each key:

```python
_LFS_ENV = {"GIT_LFS_SKIP_SMUDGE": "1"}
```

The variable is read from the environment only, so the repository's configuration cannot switch it back on. There is a cost, and the README states it: `git_checkout` and `git_merge` now write each LFS file as its pointer, and you run `git lfs pull` yourself afterwards.

**Upgrade to `mcp-server-git` 2026.11.27**, shipped in [release v2.6.0](https://github.com/modelcontextprotocol/servers/releases/tag/v2.6.0). If you run the server from a container image, rebuild it from current source and check the version inside it; an old image keeps the old server.

## The same payload, inside MVM

The advisory makes one more observation: the documented Docker configuration bind-mounts the user's home directory read-write, so a program started in the container could write to the host home. The reporter did not test that. It is still the right question to ask of any boundary: when the program runs, what is within reach?

Suppose the agent and its Git server run inside an MVM guest, as in the [agent sandbox guide](/guides/agent-sandbox/), with the unpacked repository shared in. The hostile configuration is still there. `git_status` still starts Git LFS, and Git LFS still starts the program. MVM does not parse Git configuration and does not stop this. What changes is the list of things that program can reach.

- **The host filesystem.** A guest has no access to the host filesystem beyond explicit shares (claim 1 in the [CI-enforced claims](/security/ci-claims/)). This depends on your configuration: if the share is your whole home directory, the program has your whole home directory.
- **The network.** All workload backends boot the guest with no network device, and egress leaves only over vsock to a host-side policy endpoint that admits nothing by default ([capability status](/security/capability-status/), claim 10). The dev/test QEMU backend is outside that egress enforcement and is not a production isolation tier.
- **Credentials.** The managed substitution path hands the guest placeholders, never raw secret values (claim 13). That covers managed references only. The [threat model](/security/threat-model/) makes no such claim for secret files you place in the guest by hand, and a token sitting in the shared repository is simply a file the program can read.
- **Persistence.** On the block+ext4 backends, a tampered root filesystem fails to boot (claim 3). The shared repository is another matter: it is writable, it outlives the guest, and the hostile `.git/config` is still in it for the next tool that opens it.

Now the parts that stay broken. The program can read and change everything in the share, including your source. It can use every destination and host service the signed plan admits. And it runs beside the server, so nothing vouches for what the agent hears back: the clean-looking status is itself the attacker's output, and an agent that acts on tool results can be steered by them.

**We have not run this exploit inside MVM.** No hostile repository was built and no containment trace was captured. This section describes the architecture the program would land in, at the status the [claim ledger](/security/claim-ledger/) gives each property. It is not a test result.

## Could you have seen it coming?

The pattern is visible from a distance, even if this instance was not. A denylist of configuration keys has to cover every program that will read the configuration. Trusting a helper because the user installed it settles who chose the helper. It says nothing about whose input the helper reads. The second half is where this bug lived.

There is a quick local check for the precondition:

```sh
git config --show-scope --get-regexp '^filter\.lfs\.'
```

Output at `global` or `system` scope means the LFS driver is installed for every repository you open. That is normal and not a fault in itself. It is the reason the upgrade applies to you.

We did not run mvm-scout or any other scanner against this code, so there is no detection result to report. The earlier teardowns on this blog had a differential scan to show; this one does not.

## The evidence behind this post

| | |
|---|---|
| Advisory | [GHSA-6663-fm5v-gqm5](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-6663-fm5v-gqm5) · no CVE assigned |
| Package | `mcp-server-git` (PyPI) |
| Affected | before 2026.11.27 |
| Fixed in | 2026.11.27 ([release v2.6.0](https://github.com/modelcontextprotocol/servers/releases/tag/v2.6.0), November 27, 2026) |
| Severity | High · CVSS 3.1 7.8 (`AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H`), as rated in the maintainers' GitHub advisory |
| Weakness | CWE-829 |
| Root cause | `harden_repo` and `_LISTED_KEYS` in `src/git/src/mcp_server_git/server.py` |
| Fix | commit [`cadcf656`](https://github.com/modelcontextprotocol/servers/commit/cadcf656aaa296a4883e700fdda66eed48c9da0a), read in full from a clone of the upstream repository |
| Exploitation | none reported in the advisory or release notes |
| Reporter's test platform | macOS, git 2.54.0, git-lfs 3.7.1; Docker image, Windows and Linux not tested by the reporter |
| Exploit reproduced by us | not run |
| Static scan | not run |
| Containment demo | not run |

The code excerpts are from the fix commit's diff. The conditions, the affected tools and the severity come from the advisory, and the versions from the release notes. Nothing here certifies mcp-server-git or MVM, and the bug remains live wherever a version before 2026.11.27 opens a repository whose `.git` directory someone else controls.
