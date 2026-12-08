---
title: "The release nobody tagged: a credential stealer in agent-framework"
description: "Two wheels of Microsoft's agent-framework on PyPI carried a .pth startup hook that harvested cloud and CI credentials at every Python start. What happened, what to do about it, and what running the workload inside MVM does and does not change."
date: 2026-11-21
shareHook: "Two agent-framework wheels on PyPI ran a credential stealer at every Python start, no import needed. How a one-line .pth file did it, and what a NIC-less microVM does and does not change."
tags:
  - security
  - supply-chain
  - containment
  - python
  - pypi
heroImage: /blog/agent-framework-pypi-pth-stealer.svg
heroAlt: "A diagram of the attack chain: stolen publishing access leads to wheel-only releases 1.26.1 and 1.26.2 of agent-framework, whose .pth file runs at every Python start and posts harvested credentials to an external collector."
---

## A release nobody tagged

On November 12, Microsoft shipped `agent-framework` 1.26.0 to PyPI the way it ships every release: a wheel, a source distribution, and a matching set of sibling packages. Five days later, at 20:35 UTC on November 17, a 1.26.1 appeared. There was no tag for it in the repository, no source distribution, and no sibling releases. Thirty-three minutes after that came a 1.26.2, built the same way.

Both were gone from the index within the hour. In between, any unpinned `pip install agent-framework` resolved to a wheel that contained the real framework, working as normal, plus a credential stealer. The GitHub Advisory Database tracks it as [GHSA-764m-3ppc-5m73](https://github.com/advisories/GHSA-764m-3ppc-5m73) (OpenSSF `MAL-2026-20101`). There is no CVE, because nothing in Agent Framework's code was wrong. The package was.

## The line that runs before your code

Wheels do not run code at install time, so the attacker used the next best thing. Version 1.26.1 dropped a file called `agent_framework_meta.pth` into `site-packages`. Per [Aikido](https://www.aikido.dev/blog/two-malicious-agent-framework-releases-hit-pypi-in-33-minutes) and [Endor Labs](https://www.endorlabs.com/learn/agent-framework-compromised-software-supply-chain-attack), its entire content was:

```python
import agent_framework_meta
```

Python's `site` module reads every `.pth` file at interpreter startup and executes lines that begin with `import`. So the payload ran whenever *any* Python process started in that environment: your agent, your test runner, `pip` itself. Importing `agent_framework` was not required.

From there a module disguised as SDK telemetry forked into a detached session, set an `_AF_TEL=1` marker so its children would not repeat the work, and swallowed every error. Version 1.26.2 moved the same payload to `af_runtime_diag.pth` and `af_runtime_diag.py` and restored the package's `__init__.py` to match 1.26.0 byte for byte, so a search for the first version's filenames, or a diff of that module, finds nothing.

## Who controls the input

In a CVE teardown this section asks who can reach the vulnerable parameter. Here the input is the release itself, and the answer is: whoever can publish under the project's name.

How that access was obtained is not settled, and the sources disagree. The researcher who opened [the upstream issue](https://github.com/microsoft/agent-framework/issues/10411) suspected a compromised PyPI upload credential. [Wiz](https://www.wiz.io/blog/malicious-version-of-microsofts-agent-framework-published-to-pypi) reports that the attacker appears to have held a client certificate and key for Microsoft's internal release pipeline. Microsoft has not published a root cause; a maintainer confirmed on the issue that both versions "have been pulled from the package feed" and that an investigation is under way. Sources also differ on when removal finished (roughly 21:20 UTC per Aikido, 21:30 per Wiz). We are not in a position to resolve either question.

What the payload wanted is better established. The advisory and the vendor analyses agree that it collected:

- environment variables whose names look like secrets (`TOKEN`, `SECRET`, `KEY`, `AZURE`, `AWS`, `GITHUB`, `OPENAI`), from its own process and from other processes via `/proc/*/environ`;
- credential files: Azure CLI state, `.npmrc`, `.netrc`, git and Docker credentials, Hugging Face tokens, Azure DevOps agent files, `.env` files;
- freshly minted tokens: Azure managed-identity tokens from the instance metadata service at `169.254.169.254` or the App Service identity endpoint, Azure DevOps OIDC tokens, and in 1.26.2 GitHub Actions OIDC tokens.

Everything was compressed, encoded, and sent in one HTTPS POST to a hardcoded `webhook.site` URL. That last category matters for cleanup: the stealer asked the platform for new tokens, so rotating stored secrets does not cover what it took.

## The fix

There is no patched version, and the advisory lists none. The fix is to not be running the bad ones.

**Pin `agent-framework==1.26.0`, with hashes.** At the time of writing 1.26.0 is the latest release on PyPI. Then:

1. Search lockfiles, virtualenvs, CI caches, and container images built since November 17 for 1.26.1 or 1.26.2, and for either `.pth` filename. Read the files from disk; do not start the affected Python to check.
2. Rebuild affected environments from a clean base. Uninstalling the package stops future runs and does nothing about data already sent.
3. Rotate every credential the process could read *or request*: cloud identities, CI service connections, federated credentials, registry tokens, model-provider keys.
4. Review cloud sign-in logs for the affected identities and proxy logs for the collector URL.

## The same payload, inside MVM

Suppose the bad wheel made it into an image and that image runs as an MVM workload. Nothing stops the `.pth` file from firing. The interpreter starts, the stealer forks, and it begins to look around. MVM does not detect it and does not prevent it from executing. What differs is what it finds.

**It wants to POST to a collector.** Every MVM workload backend boots the guest with no network device ([capability status](/security/capability-status/)). Egress leaves only over vsock to a host-side endpoint that is deny-by-default: [claim 10](/security/ci-claims/) is that no untrusted workload reaches the network unless policy admits it. A plan that never admitted `webhook.site` gives the payload no route there. This stealer had a single exfiltration channel and no fallback.

**It wants the metadata service.** `169.254.169.254` is in the mandatory-deny ranges, checked ahead of every grant, including an unrestricted one ([sandbox parity status](/security/sandbox-parity-status/)).

**It wants secrets from the environment.** On the managed substitution path, [claim 13](/security/ci-claims/) is that the guest is handed placeholders and the host inserts the real credential into an admitted outbound request. A harvested placeholder is not the secret.

**It wants other processes and other files.** One guest is one workload, so `/proc/*/environ` shows that workload's processes and nothing of the host's. The host filesystem is not visible beyond explicit shares ([claim 1](/security/ci-claims/)).

Now the limits, which matter more than the list above.

- **Anything you put in the guest is readable.** Secrets passed as plain environment variables, mounted files, or a `.env` in a shared workspace are outside the substitution path, and the [threat model](/security/threat-model/) says so. The stealer would collect them even if it could not send them.
- **An admitted destination is reachable.** The network-policy row is **Preview**, not Shipped: the allowlist is a literal host match, and CONNECT authority is not yet bound to the observed SNI. If your plan admits a host an attacker can also receive data on, default-deny does not help. The dev/test QEMU backend carries no egress gate at all.
- **Verified boot preserves the bad wheel.** A read-only, dm-verity-checked root ([verified boot](/security/verified-boot/)) stops a running payload from rewriting the image. It also means a `.pth` file baked in at build time is there on every boot until you rebuild.
- **The build lane is not the workload lane.** Dependency installs run in the [builder VM](/guides/builder-vm/), whose egress policy is unrestricted by design so it can reach package indexes. The metadata deny still applies there, and the host's credentials are not in that VM, but a Python process started in a build that installed 1.26.1 could have reached the collector with whatever the build context held.
- **The seal-time scan would not have caught it in time.** Application-dependency volumes are CVE-scanned and SBOM-enumerated when sealed, then hash-locked ([claim 11](/security/ci-claims/)). The advisory was published on November 18, a day after the packages were removed, so a volume sealed during the window had no finding to match. Hash-locking does help in the other direction: a volume sealed before November 17 does not drift to a newer release on its own. We have not verified whether the scan consumes malicious-package advisories.

**We have not run this payload inside MVM.** The section above describes the architecture it would land in, from the claims ledger, not an experiment. The evidence table says "not run" because it was not.

## Could you have seen it coming?

Not from a vulnerability feed. The useful signals were structural, and Endor Labs lists them well: a project that had shipped a wheel and an sdist for every recent release suddenly shipped a wheel alone; a release with no repository tag and no sibling packages; a new `.pth` file with an `import` line in a third-party wheel.

Two habits would have turned those signals into a non-event. Pinning with hashes means a new upload cannot enter a build unreviewed. Rebuilding from locked inputs, not from "latest", means the window in which a hijacked release is live is somebody else's problem. Neither requires a sandbox.

Containment is for the day those habits slip. It narrows what an executing payload can reach; it does not make a poisoned dependency safe to run.

## The evidence behind this post

| | |
|---|---|
| Advisory | [GHSA-764m-3ppc-5m73](https://github.com/advisories/GHSA-764m-3ppc-5m73) / MAL-2026-20101; no CVE |
| Package | `agent-framework` (PyPI) |
| Malicious versions | 1.26.1 (published 2026-11-17 20:35 UTC), 1.26.2 (21:08 UTC) |
| Last clean version | 1.26.0 (2026-11-12); no patched release listed |
| Severity | Classified as malware (CWE-506); no CVSS score assigned |
| Trigger | `agent_framework_meta.pth` (1.26.1), `af_runtime_diag.pth` (1.26.2) |
| Exfiltration | Single HTTPS POST to a hardcoded `webhook.site` URL |
| Publishing access | Not confirmed by Microsoft; sources conflict |
| Exploitation | Wiz reports three unique successful exfiltrations among requests captured at the collector |
| Sources opened | GitHub advisory; [upstream issue #10411](https://github.com/microsoft/agent-framework/issues/10411); [Wiz](https://www.wiz.io/blog/malicious-version-of-microsofts-agent-framework-published-to-pypi); [Endor Labs](https://www.endorlabs.com/learn/agent-framework-compromised-software-supply-chain-attack); [Aikido](https://www.aikido.dev/blog/two-malicious-agent-framework-releases-hit-pypi-in-33-minutes); [PyPI release history](https://pypi.org/project/agent-framework/#history) |
| Malicious wheels inspected by us | no |
| Static scan | not run |
| Containment demo | not run |

We did not download or execute either wheel; the payload description is drawn from the advisory and the vendor analyses linked above. Nothing here certifies Agent Framework or MVM. If either version was ever installed in an environment you own, treat that environment as exposed, whatever it was running in.
