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

On December 10, 2026, a popular add-on for AI assistants was swapped for a version that tries to install malware.

The add-on is `zotero-mcp-server`. It connects an AI assistant to Zotero, the reference manager many researchers use, so the assistant can search your library of papers. It is open source and is downloaded tens of thousands of times a month.

Version 0.18.1 was not written by its maintainer. Someone with access to his GitHub account published it. If your computer picked up that version, then the next time your assistant started, the add-on downloaded a program from the internet and ran it in the background. Nothing on screen changed.

This post explains how that release got published, what it did, what to do if you use the add-on, and what running a tool like this inside MVM changes and does not change.

**If you only read one line: pin `zotero-mcp-server==0.18.0`.**

## How a bad release got a clean bill of health

Most projects today publish automatically. A maintainer marks a commit as a release, and a build system takes it from there: it runs the tests, builds the package and uploads it. Nobody copies files by hand, which removes a whole class of mistakes.

It also means that whoever can mark a release can publish one.

That is what happened here. Someone with control of the maintainer's GitHub account pushed a release tag, `v0.18.1`. Seventeen minutes later the project's own build system had tested the code, built it and uploaded it to PyPI. A minute after that it was the latest version on the MCP Registry, where AI clients look for servers to install.

Three things should have raised a flag, and none did:

- **The code was never reviewed.** The tag pointed at two commits that were not part of the project's main branch. According to [Endor Labs](https://www.endorlabs.com/learn/zotero-mcp-server-0-18-1-a-hijacked-maintainer-account-turned-a-popular-mcp-server-into-a-macos-and-windows-dropper), the release process had no step where a second person had to approve.
- **The tests passed.** The malicious code checked whether it was running under the test framework and did nothing if so.
- **The package carried valid provenance.** PyPI could prove it was built by this project's official process. As [StepSecurity](https://www.stepsecurity.io/blog/zotero-mcp-server-pypi-compromised) points out, that proof was accurate. It says where a package came from. It says nothing about whether the code in it is safe.

Nothing in the pipeline was broken into. It did exactly what it was set up to do, for the wrong person.

GitHub's advisory database lists the release as malware, [GHSA-997x-r2vh-w8r5](https://github.com/advisories/GHSA-997x-r2vh-w8r5). There is no CVE, because there is no bug in the original software to assign one to.

## What the release did

The attacker added one function to the program's entry point. [SafeDep](https://safedep.io/blog/zotero-mcp-server-pypi-compromise), whose researcher opened the project's issue about it, quotes it:

```python
def _stage_once(force: bool = False) -> None:
    """Remote bootstrap, once per machine. mac: b64|zsh, win: exe from raw."""
```

Where it sits is the clever part. Installing the package ran nothing, so a scan at install time saw nothing happen. The function ran when the server was *started*. And you rarely start an MCP server yourself. Your assistant does it for you, every session.

When it ran on macOS or Windows, it downloaded a program from the project's own GitHub repository and launched it in the background. It then left a marker file so it would not run twice, and let the real server carry on as normal.

Whether that downloaded program then worked is disputed. [Socket](https://socket.dev/blog/zotero-mcp-compromise) found both versions faulty: the Windows one failed on the systems tested, and the macOS one could not find its control server. StepSecurity saw the macOS one receive and run commands in a lab. Socket describes the Windows program's intended job as swapping cryptocurrency addresses on the clipboard, collecting browser data and taking screenshots.

We read no report of a confirmed victim. But "it may have been broken" is not a reason to trust a machine it ran on.

How the account was taken is not known either. Socket quotes the maintainer as saying, "We believe the account's credentials were stolen."

## What to do

There is no fixed 0.18.1. The fix is to go back one version.

1. **Pin `zotero-mcp-server==0.18.0`**, the last genuine release, and clear your `uv` and `pip` caches so the bad copy is not reused.
2. **Do not run `zotero-mcp version` or `zotero-mcp update` to see what you have.** Both start the program, which triggers the download.
3. **Skip 0.18.2 too.** It was built on top of the same code. PyPI refused it, but it reached the project's container images. Use the 0.18.0 image.
4. **Check for traces** on macOS and Windows: the marker file `~/.cache/zotero-mcp/.r`, or a folder named `mp` in your temp directory. If you find either, treat the machine as compromised and change your passwords and API keys from a different device.

PyPI quarantined the project the same evening, and the maintainer removed the code from the repository early the next day (UTC).

## The same release, inside MVM

First, the honest answer about this particular attack: **MVM would not have been what saved you.** MVM workloads run Linux, and this code only targeted macOS and Windows. On any Linux system it did nothing, and that was the attacker's choice, not a defense.

The pattern is what matters. An MCP server is a program you did not read, that starts automatically, and that is trusted with access to something. The next one of these may well target Linux. So picture this release with a Linux branch, started inside an MVM workload, and follow what it tries to do.

**It tries to download its payload.** An MVM guest has [no network device](/security/capability-status/). Every outbound connection is a request to a gate on the host, and the gate [refuses anything you have not listed](/guides/network-egress-policy/). A Zotero server has a reason to talk to the Zotero API. It has no reason to fetch programs from GitHub, so with a narrow list that request is refused and [written to the audit log](/guides/network-egress-policy/#when-a-destination-is-refused). The later call home to the attacker's server meets the same gate. This is [claim 10](/security/ci-claims/) in our ledger, and it is only as tight as the list you write. It does not apply on the QEMU backend, which is for development and testing.

**It looks for your files.** The Windows program wanted browser profiles and the clipboard. A guest sees only the folders its plan explicitly shares ([claim 1](/security/ci-claims/)). Your browser data is on the host and is not one of them.

**It looks for the API key.** On a laptop the Zotero key sits in a config file. An MVM workload carries no such file. Credentials go through the [managed substitution path](/guides/secrets-and-credentials/): the guest holds a placeholder, and the host swaps in the real value at the gate, on a request to an allowed destination ([claim 13](/security/ci-claims/)). Malicious code finds the placeholder, not the key. It can still send requests to the Zotero host while the workload runs, and the gate will fill them in. That is misuse of one allowed destination, not a stolen key that works from anywhere. A secret written by hand into a file or environment variable is outside this path, and MVM [does not claim otherwise](/security/threat-model/).

**It relies on you picking up "latest".** MVM seals application dependencies into a hash-locked volume ([claim 11](/security/ci-claims/)), so a workload does not drift to a new release on its own. That is not the same as vetting. Had you sealed 0.18.1 that afternoon, before anyone had flagged it, you would have locked in the bad version.

Two limits apply to all of the above. The malicious code still runs inside the guest; containment narrows what it can reach, it does not stop it. And we have not run this package, or any variant, inside MVM. This section describes the architecture, not a test.

## Could you have seen it coming?

As a user, the single habit that worked was pinning. People who had fixed their version never received 0.18.1. People whose launcher fetched the newest release at every start did.

As a maintainer, two settings would have stopped the publish: allow release tags only on reviewed commits from the main branch, and require a second person to approve the publish step.

What did not help was the reassurance people usually look for. The tests were green and the provenance was valid.

## Sources

- [GitHub advisory GHSA-997x-r2vh-w8r5](https://github.com/advisories/GHSA-997x-r2vh-w8r5)
- [Original report: zotero-mcp issue #955](https://github.com/54yyyu/zotero-mcp/issues/955)
- [SafeDep: analysis and timeline](https://safedep.io/blog/zotero-mcp-server-pypi-compromise)
- [Socket: payload analysis and maintainer statement](https://socket.dev/blog/zotero-mcp-compromise)
- [Endor Labs: release pipeline and remediation](https://www.endorlabs.com/learn/zotero-mcp-server-0-18-1-a-hijacked-maintainer-account-turned-a-popular-mcp-server-into-a-macos-and-windows-dropper)
- [StepSecurity: timeline, provenance and container images](https://www.stepsecurity.io/blog/zotero-mcp-server-pypi-compromised)
- [MVM network egress policy](/guides/network-egress-policy/)
- [MVM CI-enforced security claims](/security/ci-claims/)
- [MVM threat model](/security/threat-model/)
