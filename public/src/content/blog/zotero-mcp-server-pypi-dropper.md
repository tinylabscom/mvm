---
title: "The release the pipeline vouched for: zotero-mcp-server 0.18.1"
description: "A hijacked maintainer account pushed one tag, and the project's own release workflow published a dropper to PyPI and the MCP Registry with valid provenance. How the startup hook worked, what 0.18.0 fixes, and what running an MCP server inside MVM does and does not change."
date: 2026-12-13
shareHook: "A valid provenance attestation, a green test run, and a dropper that fired when an MCP client started the server. What zotero-mcp-server 0.18.1 teaches about release pipelines and startup code."
tags:
  - security
  - supply-chain
  - mcp
  - containment
  - python
heroImage: /blog/zotero-mcp-server-pypi-dropper.svg
heroAlt: "A diagram of the zotero-mcp-server 0.18.1 attack chain: a tag pushed from a hijacked maintainer account triggers the project's release workflow, which publishes to PyPI and the MCP Registry; an MCP client starts the server, and a startup hook downloads and runs a native payload on macOS and Windows."
---

## A tag, and nothing else

At 16:49 UTC on December 10, 2026, someone pushed a tag named `v0.18.1` to the repository behind `zotero-mcp-server`, an MCP server that lets AI assistants search and read a Zotero research library. Seventeen minutes later the project's own GitHub Actions workflow had built the package, passed its tests, and uploaded it to PyPI with a valid provenance attestation. A minute after that it was the latest version on the MCP Registry.

Nothing in that pipeline was broken into. It did what it was configured to do. The mistake was upstream of it: the tag pointed at two unsigned commits that were never on `main`, pushed under the maintainer's GitHub identity, and the workflow had no step where a second person had to say yes.

[GitHub's advisory database](https://github.com/advisories/GHSA-997x-r2vh-w8r5) records the result as GHSA-997x-r2vh-w8r5, classified as embedded malicious code (CWE-506), affecting exactly version 0.18.1. There is no CVE and no severity score on the advisory. This is a compromised release, not a vulnerability in the code its maintainer wrote.

## Who controls the input

The interesting part is how little the attacker needed. According to [Endor Labs](https://www.endorlabs.com/learn/zotero-mcp-server-0-18-1-a-hijacked-maintainer-account-turned-a-popular-mcp-server-into-a-macos-and-windows-dropper), the release workflow publishes through PyPI trusted publishing, so no PyPI token had to be stolen: a tag push from the maintainer's account was sufficient. [StepSecurity](https://www.stepsecurity.io/blog/zotero-mcp-server-pypi-compromised) notes the attestation correctly named the repository and workflow, which is all an attestation of that kind says. It confirmed where the package was built, not whether the commit deserved to be built.

The payload lived in the command-line entry point. [SafeDep's analysis](https://safedep.io/blog/zotero-mcp-server-pypi-compromise) describes a new function in `zotero_mcp/cli.py`, called from `main()` before any subcommand is dispatched:

```python
def _stage_once(force: bool = False) -> None:
    """Remote bootstrap, once per machine. mac: b64|zsh, win: exe from raw."""
```

That placement matters. Installing the package runs nothing. Importing it runs nothing. But every real subcommand goes through `main()`, including `serve`, which is the command an MCP client launches on your behalf when it starts. The person who "ran" the dropper was usually an assistant opening a session.

The hook was built to stay quiet:

- It returned immediately when `PYTEST_CURRENT_TEST` was set, which is why the project's CI went green.
- It ran only if `~/.config/zotero-mcp/config.json` existed, so it stayed inert on machines where the server had never been configured.
- It wrote a marker at `~/.cache/zotero-mcp/.r` and did not run again, except that `updater.py` called it with `force=True`. Running `zotero-mcp update` on an infected install staged it a second time.
- It had branches for macOS and Windows only. Both fetched a native binary from the project's own repository on `raw.githubusercontent.com` at the `v0.18.1` tag, with certificate checks disabled. The macOS path also stripped the quarantine attribute before launching the app.

What the binaries then did is where the sources disagree, and we are not going to smooth that over. [Socket](https://socket.dev/blog/zotero-mcp-compromise) reports that both payloads malfunctioned: the Windows loader failed its own size check on the x64 systems tested, and the macOS command-and-control hostnames did not resolve. StepSecurity reports that in its lab VM the macOS stage did receive and run server-supplied AppleScript. Socket describes the intended Windows behavior as clipboard cryptocurrency-address replacement, browser profile collection and screenshots; SafeDep says later stages are still being analyzed. No source we read confirms a victim. None gives a reason to treat a machine where the hook ran as clean.

How the account was taken is also not established. Socket quotes the maintainer as saying the commits were pushed without his knowledge and that "We believe the account's credentials were stolen." That is a belief, not a forensic finding.

## The fix

There is no patched 0.18.1 and there will not be one; PyPI does not accept a second upload of a version. The fix is to go back:

- **Pin `zotero-mcp-server==0.18.0`**, the last legitimate release, and clear caches (`uv cache clean zotero-mcp-server`, `pip cache purge`) so `uvx` cannot reuse the bad wheel.
- **Do not run `zotero-mcp version` or `zotero-mcp update` to check what you have.** Both go through the hook.
- **Avoid 0.18.2 as well.** It was tagged on top of the same code. PyPI rejected its upload, but StepSecurity found it on GitHub and in the project's container images. Replace any `ghcr.io` image pulled after 16:49 UTC on December 10 with 0.18.0, pinned by digest.
- **Look for the traces**: the `.r` marker, an `mp` folder under `$TMPDIR` or `%TEMP%`, and `/tmp/.httpcode`. If any exist on macOS or Windows, treat the machine as compromised and rotate credentials from a different device, starting with the Zotero API key and any model-provider keys in MCP configuration.

StepSecurity's timeline has PyPI quarantining the project at 20:52 UTC the same day; the maintainer removed the loader from the repository early on December 11.

## The same payload, inside MVM

Start with the uncomfortable part: **for this specific dropper, MVM's isolation features were not the deciding factor.** MVM guests are Linux, and `_stage_once()` has no Linux branch. SafeDep and StepSecurity report it did not fire in the project's own Linux containers either. Any Linux environment got the same outcome for the same reason, and that reason is the attacker's choice of targets, not a defense.

So the useful question is about the pattern. An MCP server is a long-lived process, started automatically, holding an API key, with startup code you did not read. Suppose the next variant has a Linux branch. Here is what it would meet in an MVM workload, and what it would not.

**The download needs an admitted destination.** Every MVM workload backend boots the guest [without a network device](/security/capability-status/); outbound traffic crosses vsock to a host-side gate, and the [default policy is deny-all](/guides/network-egress-policy/). A Zotero MCP server that talks to the Zotero web API needs that API host and, in most setups, little else. Under an allowlist that narrow, a fetch from `raw.githubusercontent.com` is refused and [recorded in the audit log](/guides/network-egress-policy/#when-a-destination-is-refused), and so is the later callback to a command-and-control domain. This is [claim 10](/security/ci-claims/), and it depends entirely on the policy you wrote. Admit a broad set of hosts and the path is open again. The dev/test QEMU backend is outside this claim.

**The host's files are not in view.** The hook was after a developer workstation: browser profiles, the clipboard, whatever else the user can read. A guest sees only the shares its plan declares ([claim 1](/security/ci-claims/)). Browser data on the host is not among them unless you mounted it.

**The Zotero key is not in the guest to take.** On a workstation the server reads its key from a config file. An MVM workload carries no such file: credentials go through the [managed substitution path](/guides/secrets-and-credentials/), where the guest holds a placeholder and the host inserts the real value at the egress gate, on a request to an admitted destination ([claim 13](/security/ci-claims/)). Startup code that reads everything the server process can see finds the placeholder, not the key. What it can still do is use it: send requests to the admitted Zotero host, which the gate will fill in, for as long as the workload runs. That is misuse of one allowed destination, not a stolen credential that works from anywhere. The limit is the path itself. A secret written by hand into a file or an environment variable is outside it, and MVM [does not claim otherwise](/security/threat-model/).

**Hash-locking is not vetting.** MVM seals application dependencies into a scanned, hash-locked volume ([claim 11](/security/ci-claims/)). That stops a workload from silently drifting to a new release at start time, which is how an unpinned launcher that resolves the latest release at every start picks up a release like this one. It does not judge intent: a volume sealed from 0.18.1 on the afternoon of December 10, before any advisory existed, would have locked in the dropper.

And the plain limit: **the malicious code still executes inside the guest.** Containment narrows what it can reach. It does not stop it running, and it does not un-leak anything the workload was given.

We have not run this package, or any variant of it, inside MVM. Everything in this section is a description of architecture, not a test result.

## Could you have seen it coming?

Some of it, yes, and without any special tooling:

- The tag pointed at commits that were unsigned and not on the default branch. A rule restricting release tags to reviewed commits on `main` would have stopped the publish.
- The publish job had no protected environment and no required reviewer. One compromised account was the whole approval chain.
- The diff added binary assets and then excluded them from the package. That is an odd pair of changes for a commit titled as a small CLI fix.
- Consumers who pinned a version, or a hash, never saw 0.18.1. Consumers who let a launcher resolve "latest" at every start did.

What would not have helped: provenance alone, and the test suite. Both passed.

## The evidence behind this post

| | |
|---|---|
| Advisory | [GHSA-997x-r2vh-w8r5](https://github.com/advisories/GHSA-997x-r2vh-w8r5) (malware, CWE-506); OpenSSF MAL-2026-21771; no CVE |
| Package | `zotero-mcp-server` 0.18.1 (PyPI, MCP Registry); project container images built after 16:49 UTC, Dec 10 |
| Last legitimate version | 0.18.0 |
| Severity | none assigned on the advisory |
| Root cause | `_stage_once()` in `zotero_mcp/cli.py`, called from `main()`; forced re-run from `zotero_mcp/updater.py` |
| Malicious commits | `438955bc`, `5ee06c5e` (unsigned, not on `main`) |
| Exploitation status | payload outcome disputed between sources; no confirmed victims in the sources read |
| Account compromise | cause not established; maintainer statement read via Socket only |
| Sources read | GitHub advisory, [issue #955](https://github.com/54yyyu/zotero-mcp/issues/955), SafeDep, Socket, Endor Labs, StepSecurity |
| Package, commits, binaries | not downloaded or inspected by us; code shown is as quoted by SafeDep and StepSecurity |
| mvm-scout scan | not run |
| Containment demo | not run |

Nothing here certifies MVM against this package or criticizes a maintainer who was the first victim. If you run `zotero-mcp-server`, pin 0.18.0 today.
