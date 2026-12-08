---
title: "The agent framework that phoned home before it was imported"
description: "Two malicious releases of Microsoft's agent-framework package sat on PyPI for under an hour and stole credentials from every Python process that started near them. What the payload did, what is still unknown, and what running the agent inside MVM does and does not change."
date: 2026-11-23
shareHook: "Two poisoned agent-framework releases stole credentials at Python startup, no import needed. What a .pth hook can reach on a laptop, and what it finds inside a microVM with no network card."
tags:
  - security
  - supply-chain
  - containment
  - python
  - agent-frameworks
heroImage: /blog/agent-framework-pypi-pth-stealer.svg
heroAlt: "A diagram of the attack chain: a malicious agent-framework wheel is uploaded to PyPI, installed by pip, runs from a .pth hook at Python startup, harvests environment variables, credential files and cloud identity tokens, and posts them to a webhook.site URL."
---

## An upgrade nobody reviewed

On November 17, 2026, a team building on Microsoft's Agent Framework could have done everything right by their own lights. Their requirements said `agent-framework>=1.26`. Their CI resolved the newest release. The publisher was Microsoft, the project was the real one, and the version number was one patch above the release from five days earlier.

The package they got was not built by Microsoft. `agent-framework` 1.26.1 appeared on PyPI at 20:35 UTC and was quarantined about half an hour later. A second malicious release, 1.26.2, went up roughly two and a half minutes after that quarantine and lasted about eight minutes, according to [StepSecurity's timeline](https://www.stepsecurity.io/blog/microsoft-agent-framework-pypi-package-compromised). Both carried a credential stealer. The GitHub Advisory Database tracks them as [GHSA-764m-3ppc-5m73](https://github.com/advisories/GHSA-764m-3ppc-5m73) (OpenSSF ID MAL-2026-20101); there is no CVE, because there is no bug in the framework to assign one to.

The mistake here is not a line of code. It is a habit: letting a dependency update itself into a process that holds every credential the agent will ever need.

## The hook that does not wait for an import

Both wheels kept the framework working and added one small file. In 1.26.1 it was `agent_framework_meta.pth`, which [Wiz reports](https://www.wiz.io/blog/malicious-version-of-microsofts-agent-framework-published-to-pypi) contained a single line:

```python
import agent_framework_meta
```

Python reads every `.pth` file in `site-packages` at interpreter startup and executes lines that begin with `import`. That is a documented feature, used by legitimate packaging tools. It also means the stealer ran in *every* Python process started in that environment, whether or not the process ever imported the framework. A linter, a test runner, a one-line script: each one started the collector.

Version 1.26.2 moved the same idea to `af_runtime_diag.pth` and restored the framework's own `__init__.py` to its clean state. The file names and docstrings were written to pass as SDK telemetry.

The analyses by Wiz, [JFrog](https://research.jfrog.com/post/agent-framework-hijack/) and StepSecurity agree on what the collector took:

- environment variables whose names look like secrets (cloud, CI, registry and LLM API keys among them);
- the environments of other processes, read from `/proc/*/environ` on Linux;
- credential files: Azure CLI state, `.npmrc`, `.netrc`, `.git-credentials`, Docker config, `.env` files;
- freshly minted identity tokens, requested from Azure managed-identity and instance-metadata endpoints and from Azure DevOps OIDC, plus GitHub Actions OIDC in 1.26.2.

It then compressed everything and sent it in one HTTPS POST to a hardcoded webhook.site URL. Wiz notes there was no fallback channel and no retry, and JFrog found no worm behaviour or second-stage loader. It was a smash-and-grab, and for the minutes it was live it worked: Wiz, which examined the collection endpoint, counts three distinct successful exfiltrations of victim data.

## Who controlled the input

Someone with the ability to publish under Microsoft's project name. How they got it is **not settled**, and the public sources disagree:

- The researcher who [first reported it on the project's issue tracker](https://github.com/microsoft/agent-framework/issues/10411) guessed at a PyPI upload credential outside Microsoft's control, and noted the wheel matched no tag, release or source distribution in the repository.
- Wiz's later update says the attacker appears to have used a stolen client certificate and key for Microsoft's internal release service, and that it does not know how those were obtained.
- [The Hacker News](https://thehackernews.com/2026/11/attackers-compromise-microsofts-agent.html) reports the access path as unclear.

Microsoft has not published a root cause. A maintainer confirmed on the issue that both versions were pulled from the feed and that the team was investigating, and Microsoft told The Hacker News it had made some repositories private during that investigation. Until Microsoft says more, treat every root-cause claim, including the ones above, as provisional.

## The fix is a pin and a rotation

There is no patched version to move forward to. The last release built by Microsoft's pipeline is **1.26.0**, and every analysis recommends pinning to it. If either bad version was ever installed:

1. Pin `agent-framework==1.26.0` and remove the malicious `.pth` and module files from `site-packages`; rebuild images and purge caches and mirrors that captured the bad wheels.
2. Rotate every static secret the environment could read, not only the ones the agent used.
3. Review cloud sign-in logs for the identities reachable from that machine. JFrog points out that managed-identity tokens cannot be rotated and can stay valid for up to 24 hours.
4. For CI jobs that installed 1.26.2 with OIDC enabled, treat the federated identity as exposed.

Pinning 1.26.0 fixes the dependency. It does nothing about the credentials that already left.

## The same payload, inside MVM

Suppose the agent, with the poisoned wheel in its dependencies, runs as an MVM workload. The `.pth` hook still fires. Nothing about a microVM stops Python from honouring a `.pth` file, and nothing in MVM recognises this one as hostile. What changes is what the collector can reach when it starts looking.

**It asks for the instance-metadata endpoint.** MVM guests have no network device; every outbound connection is opened by a host-side endpoint that enforces the signed plan ([claim 10](/security/ci-claims/), [networking guide](/guides/networking/)). The [egress policy guide](/guides/network-egress-policy/) documents cloud metadata addresses as never reachable from a workload, with no grant that admits them, and each refusal is recorded in the chain-signed audit log under its own `cloud_metadata` class. The managed-identity request has nowhere to go.

**It reads environment variables.** On the managed substitution path, the guest holds a placeholder and the host inserts the real credential only for the destination that secret is bound to ([claim 13](/security/ci-claims/), [secrets guide](/guides/secrets-and-credentials/)). The collector harvests the placeholder. Scraping `/proc/*/environ` finds only the processes of that one guest.

**It globs for credential files.** The guest sees its own filesystem and the shares the plan names, not the host's home directory ([claim 1](/security/ci-claims/)). There is no `~/.azure` unless someone mounted one.

**It posts to webhook.site.** Egress is deny-all by default. Under an explicit allowlist, or under the built-in `--net` preset (package registries, GitHub, OpenAI and Anthropic), that host is not admitted, the connection is refused, and the attempt lands in the audit log, which is also the first evidence an operator would have that something in the dependency tree was reaching out.

These are standing properties described in MVM's [claims ledger](/security/claim-ledger/) and [threat model](/security/threat-model/), on the production backends. The QEMU dev/test backend is not a production isolation tier and sits outside claim 10's enforcement. **We have not run this payload inside MVM.** This section describes the architecture the stealer would land in, not an experiment.

## What MVM does not change

- **The code still runs.** A compromised dependency executes inside the guest with whatever the workload was given. Containment limits reach; it does not remove the malware.
- **Secrets you placed by hand are exposed.** Environment variables set with raw values, secret files, and mounted credential directories are readable by the collector. The threat model explicitly makes no non-leakage claim for manual guest-visible secrets.
- **Allowed destinations are still allowed.** This sample had one hardcoded endpoint. A stealer written to exfiltrate through a host the policy admits would not be stopped by the allowlist, which is the argument for keeping it narrow.
- **A placeholder is still usable from inside the guest** toward its bound destination for as long as the workload runs.
- **Everything outside the boundary is outside the boundary.** A developer who ran `pip install` on a laptop, or a CI runner that resolved 1.26.2 with OIDC enabled, was exposed regardless of where the agent is eventually deployed.
- **The bad wheel persists until you rebuild.** The hook lives in the installed dependencies, so it re-runs on every Python start until the dependency set is rebuilt from a clean lockfile.

## Could you have seen it coming?

Not from an advisory. The GitHub advisory was published on November 18, the day after both wheels were gone, so a vulnerability scan run during the exposure window had nothing to match. MVM's sealed dependency volumes are scanned and hash-locked ([claim 11](/security/ci-claims/)), and that scan would have been clean too.

What was visible at the time was structural: a wheel-only release with no matching tag or source distribution, shipping a new `.pth` file. And the exposure was short. A lockfile pinned to 1.26.0 never floated to the bad versions, and any policy that waits a day before adopting a new release would have skipped both. MVM's Workload IR validator rejects unpinned dependencies ([IR guide](/guides/ir-to-image/); the SDK compile path is Preview in the claim ledger), which helps only if the lockfile was not regenerated during those minutes. A lock made in the window pins the malicious hash faithfully.

We did not scan either wheel with mvm-scout, and we make no detection claim.

## The evidence behind this post

Nothing in this post came from a run. It is a reading of public sources against MVM's published claims.

| | |
|---|---|
| Advisory | GHSA-764m-3ppc-5m73 · MAL-2026-20101 (no CVE) |
| Package | `agent-framework` (PyPI) 1.26.1 and 1.26.2 |
| Last clean version | 1.26.0 (published 2026-11-12) |
| Patched version | none; malicious releases removed from PyPI |
| Exposure | 2026-11-17, 20:35 UTC to roughly 21:17 UTC (StepSecurity); Wiz reports both versions unavailable by about 21:30 UTC |
| Severity | no CVSS score published; classified as embedded malicious code (CWE-506) |
| Mechanism | `.pth` startup hook in `site-packages` (`agent_framework_meta.pth`, `af_runtime_diag.pth`) |
| Root cause of publisher access | unconfirmed; sources conflict; no Microsoft statement |
| Exploitation | confirmed by Wiz: three distinct victim exfiltrations observed |
| Malicious wheels examined by us | not run, not downloaded |
| mvm-scout scan | not run |
| Containment demo | not run |

Sources: [GitHub advisory](https://github.com/advisories/GHSA-764m-3ppc-5m73), [project issue #10411](https://github.com/microsoft/agent-framework/issues/10411), [Wiz](https://www.wiz.io/blog/malicious-version-of-microsofts-agent-framework-published-to-pypi), [JFrog](https://research.jfrog.com/post/agent-framework-hijack/), [StepSecurity](https://www.stepsecurity.io/blog/microsoft-agent-framework-pypi-package-compromised), [The Hacker News](https://thehackernews.com/2026/11/attackers-compromise-microsofts-agent.html). Indicators of compromise, including wheel hashes, are in the Wiz and StepSecurity write-ups.

Nothing here certifies Agent Framework, PyPI, or MVM. If either version touched an environment you run, pin 1.26.0 and rotate.
