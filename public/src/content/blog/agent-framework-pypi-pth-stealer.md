---
title: "A 23-byte file that ran on every Python start: the agent-framework PyPI compromise"
description: "Two malicious releases of Microsoft's agent-framework package used a .pth startup hook to collect credentials from any Python process in the environment. What the payload did, what to do if you installed it, and what running the workload inside MVM does and does not change."
date: 2026-11-22
shareHook: "Two poisoned agent-framework releases never needed to be imported: a 23-byte .pth file ran a credential stealer on every Python start. What the payload wanted, and where an execution boundary changes its reach."
tags:
  - security
  - supply-chain
  - pypi
  - containment
  - ai-agents
heroImage: /blog/agent-framework-pypi-pth-stealer.svg
heroAlt: "Attack chain diagram: a malicious agent-framework wheel installs a .pth startup hook, every Python start runs a collector that reads environment variables, credential files and cloud identity endpoints, then sends one HTTPS POST to an external inbox. Inside an MVM microVM, that POST and the metadata request must pass a host-owned, default-deny egress gate."
---

You bump a dependency. Or a bot does it for you: a pull request appears, the version moves from 1.26.0 to 1.26.1, CI goes green, and nothing about your agent's behavior changes. The package still imports. The tests still pass.

What changed is a file you never import. On November 17, 2026, two releases of `agent-framework`, the PyPI meta-package for Microsoft Agent Framework, shipped with a credential stealer attached. The GitHub Advisory Database lists them as [GHSA-764m-3ppc-5m73](https://github.com/advisories/GHSA-764m-3ppc-5m73): versions 1.26.1 and 1.26.2 are malicious, and 1.26.0 and earlier are not affected. There is no CVE, because this is not a bug in the framework. It is embedded malicious code (CWE-506) in two published artifacts.

The interesting part is how little the payload needed from you.

## The hook: one line Python runs for you

In 1.26.2, the trigger was a file named `af_runtime_diag.pth`. [StepSecurity's analysis](https://www.stepsecurity.io/blog/microsoft-agent-framework-pypi-package-compromised) measures it at 23 bytes:

```python
import af_runtime_diag
```

A `.pth` file in `site-packages` is a path-configuration file. CPython's `site` module reads it during interpreter startup, and any line that begins with `import` is executed. That is documented behavior, not a flaw, and it means the code runs whenever Python starts in that environment: `python`, `pytest`, `pip`, an IDE language server, a container entrypoint. Your code never has to import Agent Framework.

Version 1.26.1 used the same idea with a different layout: `agent_framework_meta.pth` plus a `_telemetry.py` module, named to look like SDK telemetry. Version 1.26.2 restored the package's `__init__.py` to its clean contents and moved the payload into the standalone `af_runtime_diag.py`.

Once started, the collector sets an environment flag (`_AF_TEL=1`) so child processes do not re-run it, forks, detaches with `setsid()`, and works in the background. [JFrog](https://research.jfrog.com/post/agent-framework-hijack/) and [Wiz](https://www.wiz.io/blog/malicious-version-of-microsofts-agent-framework-published-to-pypi) describe the same collection steps:

- **Environment variables** whose names match a list of substrings such as `TOKEN`, `SECRET`, `PASSWORD`, `AZURE`, `AWS`, `GITHUB` and `OPENAI`.
- **Other processes' environments**, by reading up to 300 `/proc/*/environ` entries on Linux.
- **Credential files**: Azure CLI token caches, `.npmrc`, `pip.conf`, `.netrc`, `.git-credentials`, Docker's `config.json`, Hugging Face tokens, and `.env` files under `/app` and `/workspace`.
- **Live identity tokens**, by asking the Azure managed-identity endpoint or the instance metadata service at `169.254.169.254` for tokens covering twelve resources, and by requesting Azure DevOps OIDC tokens. Version 1.26.2 added GitHub Actions OIDC.

Everything goes into one JSON document, zlib-compressed and base64-encoded, and leaves in a single HTTPS POST to a `webhook.site` inbox. There is no retry and no fallback channel. All three analyses found no second-stage loader and no persistence beyond the `.pth` hook itself.

## Who controlled the input

Not a user, and not a prompt. The attacker controlled the artifact.

Both malicious wheels were repacked outside Microsoft's release pipeline, and StepSecurity notes they carried no provenance attestation. The sources differ on how publishing access was obtained, and you should read them as differing: StepSecurity says the evidence does not establish the initial access vector; JFrog refers to a compromised publishing credential without saying how it was obtained; Wiz reports that the attacker appears to have compromised a client certificate and private key for the internal service Microsoft uses to sign and publish the package. In [the project's issue tracker](https://github.com/microsoft/agent-framework/issues/10411), a Microsoft maintainer confirmed the versions "have been pulled from the package feed" and said an investigation was under way. We found no published root cause from Microsoft as of this writing.

The timeline was short. Version 1.26.1 appeared at 20:35 UTC and was quarantined at 21:06. Version 1.26.2 was uploaded about two minutes later and quarantined within roughly ten minutes (StepSecurity and JFrog give 21:16 UTC; Wiz says both were gone by about 21:30). JFrog observed dependency bots opening upgrade pull requests within six minutes of the first upload.

Short is not the same as harmless. Wiz examined the attacker's inbox and reports that, among the requests it captured, 17 represented three unique successful exfiltrations of victim data.

## The fix

There is no patched release to upgrade to. The advisory lists no patched version; the remedy is to get off the two bad ones and treat the environment as exposed.

1. **Pin `agent-framework==1.26.0`**, ideally with a hash-pinned lockfile, and search lockfiles, caches, internal mirrors and container images for 1.26.1 and 1.26.2.
2. **Clean up without re-triggering the hook.** Starting Python or `pip` in an affected environment runs the payload again. JFrog's guidance is to set `_AF_TEL=1` before removal; StepSecurity's is to isolate the host from the network first and rebuild from a known-clean base.
3. **Rotate what the payload could read or request**: environment secrets, Azure CLI sessions, registry and git credentials, and CI secrets. Both JFrog and Wiz note that managed-identity tokens can remain valid for up to 24 hours, so review sign-in logs and role assignments as well.
4. **Check egress logs** for the `webhook.site` destination, and distinguish a completed transfer from a refused one.

## The same payload, inside MVM

Suppose the poisoned environment was the workload itself: an agent built on Agent Framework, running inside an MVM microVM on the Firecracker or HVF backend. We did not run this payload inside MVM. What follows is an architecture reading against the [CI-enforced claims](/security/ci-claims/), not a test result.

The hook still fires. MVM does not inspect wheels at interpreter start, and nothing in the runtime knows that a `.pth` file is hostile. Every Python process in the guest runs the collector, and the collector reads whatever the guest can read. From there, each thing the payload wants meets a different boundary:

| The payload wants | What it meets in the guest | What MVM does not cover |
|---|---|---|
| To POST the archive to its inbox | The guest has no network device, and egress defaults to deny-all ([claim 10](/security/ci-claims/)). The connection is opened, or refused, by the host-side endpoint against the admitted policy. An unlisted destination is refused and the refusal is audited. | If your policy admits the destination, the POST succeeds. An allowlist that includes a general-purpose host an attacker can write to is still a channel; this payload did not use one, but a later one could. See the [networking guide](/guides/networking/#network-policies). |
| Cloud identity tokens from `169.254.169.254` | The metadata range is refused under every policy (claim 10). | Tokens the workload was deliberately handed by another route. |
| API keys from the environment | On the managed substitution path the guest holds placeholders, and the host resolves the real credential only for an admitted outbound request ([claim 13](/security/ci-claims/)). | Secrets passed as plain environment variables, files or mounts are in the guest and readable. The [threat model](/security/threat-model/) lists secret non-leakage for manual guest-visible secret files as a non-goal. |
| Credential files in a home directory | The guest sees only explicit shares ([claim 1](/security/ci-claims/)); a host's `~/.azure` or `.git-credentials` is not there unless you shared it. | Anything inside a share you did grant. |
| Other processes' environments | The guest runs its own kernel, so its `/proc` lists guest processes. One guest is one workload. | Every process in that same guest. |

Two limits deserve their own sentences.

First, **this only applies to Python that runs inside the guest.** Much of the exposure in this incident was on developer machines and CI runners, where the package was installed and Python was started directly. A microVM around your production agent does nothing for a laptop that ran `pip install` during those 41 minutes.

Second, **integrity is not provenance.** If a build pulled 1.26.1 into an image during the window, a verified root filesystem will faithfully verify the image with the stealer in it, and a dependency volume sealed at that moment would be hash-locked with the malicious wheel inside. A seal-time vulnerability scan could not have flagged a package that no advisory yet described. What hash-locking does give you is the other direction: a workload sealed on 1.26.0 does not drift to 1.26.1 because a registry changed underneath it.

So the honest summary is narrow. Inside a guest with a default or tight egress policy and managed secret references, the collector runs, gathers less than it would on a general-purpose host, and its one delivery attempt is refused at a host-owned gate and recorded. With a broad policy and plaintext secrets in the environment, much less changes. The package still has to be removed and anything it could read still has to be rotated.

## Could you have seen it coming?

A few signals were visible before any vendor write-up, and none of them require MVM:

- **Provenance.** The malicious wheels had no provenance attestation, and JFrog notes both were wheel-only releases, where 1.26.0 shipped a wheel and a source distribution. A policy that requires attestation for packages that normally carry one would have refused them.
- **Time.** Automated upgrade PRs arrived within six minutes; quarantine took thirty-one. A cooldown period before adopting new releases covers that gap for most registry compromises of this kind.
- **Hash pinning.** A lockfile with hashes does not move to a new version on its own.
- **Egress review.** A single POST to a webhook-capture service from a build or agent process is unusual enough to alert on, whether or not it is blocked.

We ran no scanner against these artifacts for this post, so we make no detection claim of our own.

## The evidence behind this post

| | |
|---|---|
| Advisory | [GHSA-764m-3ppc-5m73](https://github.com/advisories/GHSA-764m-3ppc-5m73) · MAL-2026-20101 · no CVE assigned |
| Package | `agent-framework` (PyPI) |
| Malicious versions | 1.26.1, 1.26.2 (both quarantined) |
| Last clean version | 1.26.0 · the advisory lists no patched release |
| Severity | Not scored on the GitHub advisory · CWE-506 |
| Trigger | `agent_framework_meta.pth` (1.26.1) · `af_runtime_diag.pth` (1.26.2) |
| Exploitation status | Wiz reports three unique successful exfiltrations |
| Initial access | Not established; sources differ, and Microsoft has not published a root cause that we found |
| Timeline (UTC, Nov 17, 2026) | 20:35 upload of 1.26.1 · 21:06 quarantine · 21:08 upload of 1.26.2 · 21:16 quarantine (Wiz: about 21:30) |
| Malicious wheels inspected by us | not run; file names, sizes and behavior are as reported by the cited analyses |
| Scanner run | not run |
| Containment demo inside MVM | not run |

Sources opened for this post:

- [GitHub Advisory Database: GHSA-764m-3ppc-5m73](https://github.com/advisories/GHSA-764m-3ppc-5m73)
- [StepSecurity analysis](https://www.stepsecurity.io/blog/microsoft-agent-framework-pypi-package-compromised)
- [JFrog Security Research analysis](https://research.jfrog.com/post/agent-framework-hijack/)
- [Wiz Research analysis](https://www.wiz.io/blog/malicious-version-of-microsofts-agent-framework-published-to-pypi)
- [microsoft/agent-framework issue #10411](https://github.com/microsoft/agent-framework/issues/10411)
- [MVM CI-enforced security claims](/security/ci-claims/), [threat model](/security/threat-model/) and [networking guide](/guides/networking/)

Nothing here certifies MVM against this payload, and nothing here is a criticism of the Agent Framework maintainers, whose registry and security responders removed both releases within the hour. If you installed 1.26.1 or 1.26.2, pin 1.26.0, clean the environment, and rotate.
