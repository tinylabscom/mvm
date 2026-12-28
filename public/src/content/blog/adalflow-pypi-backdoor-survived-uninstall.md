---
title: "The package you uninstalled was still running"
description: "On Christmas Eve, nine releases of the AdalFlow LLM framework on PyPI carried a credential stealer that took orders from its sender and stayed behind after the package was removed. What it reached for, and what it would meet inside MVM."
date: 2026-12-28
shareHook: "Nine poisoned AdalFlow releases stole keys on import, took commands from their sender, and kept running after pip uninstall. Inside MVM: placeholders for keys, no network card, and a system image it cannot write to."
tags:
  - security
  - supply-chain
  - containment
  - python
  - agent-frameworks
heroImage: /blog/adalflow-pypi-backdoor-survived-uninstall.svg
heroAlt: "A diagram of the attack chain: malicious adalflow releases 1.1.5 to 1.1.13 are uploaded to PyPI, importing the package starts a background loader, a second stage collects keys, logins and cloud tokens and sends them out, and the malware then takes commands and stays after the package is uninstalled. A strip below notes that inside MVM it finds no network card, placeholders in place of keys, and a read-only system image."
---

## The cleanup that started it again

Picture the morning of December 25, 2026. The scene is illustrative; the package, the files and the times are real.

You wake up to the news that AdalFlow, a Python framework for building LLM applications, shipped a credential stealer overnight. Your agent service rebuilt in that window and picked it up. So you do the sensible thing and type `pip uninstall adalflow`.

That command just ran the malware again.

By then the bad release had written two small files of its own into Python's packages folder. Python reads that folder every time it starts, and `pip` is a Python program. The package is gone and the intruder is still there. StepSecurity, the company that caught the attack, put it in one flat sentence:

> Uninstalling the package does not remove the persistence.

## Nine releases in two hours

At 21:48 UTC on December 24, `adalflow` 1.1.5 appeared on PyPI. It matched nothing in the project's GitHub repository, where the newest tag is still 1.1.4. Ten minutes later [StepSecurity](https://www.stepsecurity.io/blog/adalflow-pypi-supply-chain-attack) had opened [an issue](https://github.com/SylphAI-Inc/AdalFlow/issues/532) warning the maintainers. A second researcher filed [a separate report](https://github.com/SylphAI-Inc/AdalFlow/issues/533) the same day.

The attacker kept publishing while the reports came in. Eight more releases followed, the last of them 1.1.13 at 23:36. PyPI pulled the whole project at about midnight.

The OpenSSF malicious-packages database tracks it as [MAL-2026-22343](https://vulners.com/ossf/OSSF:MAL-2026-22343), and GitHub's advisory, GHSA-6vh8-p8w5-5x5q, rates it Critical according to [Ostorlab's summary](https://blog.ostorlab.co/adalflow-pypi-backdoor-credentials-ghsa-6vh8-p8w5-5x5q.html). There is no CVE, because there is no flaw in AdalFlow to assign one to. How the attacker got the right to publish is not known, and nobody has published a count of affected installs.

## What it took, and what it left

Importing the package started a quiet background thread. Its first job was to download the real payload from one of two servers the attacker controlled.

If both were blocked, it had a fallback: it read the payload out of the description text of another package on PyPI itself. A build machine that can install packages can usually reach PyPI.

The payload then went through the machine collecting:

- environment variables with secret-looking names: cloud, CI and AI provider keys;
- cloud logins, including fresh tokens requested from the cloud metadata service, the internal address where a cloud server picks up its own identity;
- Git, npm and PyPI credentials, SSH private keys, shell history and `.env` files;
- browser passwords and cookies, and crypto wallet files.

It packed all of that up and posted it to the attacker's server. Most stealers stop there. This one had two more steps.

It listened. The server's reply to the upload could carry a shell command to run, or a whole new payload to swap in. Whoever was on the other end could look at what arrived and send further instructions to the machines worth keeping.

And it stayed. It dropped a `.pth` file, a kind of file Python runs at every startup, into the packages folder. It added a scheduled job for the current user. Where it found itself running as root on Linux, it also installed a system service under a dull name and a hook into the login system.

The two reports differ at the edges. The second lists 1.1.5 to 1.1.12 and mentions extra ways of sending data out that StepSecurity's analysis does not describe.

There is no patched release. The last clean one is 1.1.4, so pin `adalflow==1.1.4`; while PyPI keeps the project quarantined you may need a copy you already had or a build from the 1.1.4 source. If any version from 1.1.5 to 1.1.13 was ever imported, treat that environment as compromised. Remove the leftover files before you start Python there again, rotate every credential it could read from a clean machine, and rebuild.

## The same import, inside MVM

MVM is a security layer for AI agents and the code they run. Each workload runs in its own small virtual machine, and the host decides what it can read, which secrets it holds and where it can connect. Those decisions are made outside the workload, where its code cannot change them.

So suppose the agent service runs as an MVM workload, with the poisoned release in its dependencies. The import still runs. MVM does not know this release is hostile. What changes is what the code can reach.

- **It wants its second stage. There is no network card.** Every connection out of the guest is opened by a gate on the host and checked against a list the operator approved before the workload started. The list starts empty. The attacker's servers are not on it, so they are [refused](/guides/network-egress-policy/#when-a-destination-is-refused). The PyPI fallback is refused as well unless you listed PyPI for the running service, which a service with its dependencies built into the image has no reason to do.
- **It wants cloud identity tokens. That address is never reachable.** The metadata service is [refused under every policy](/guides/network-egress-policy/#internal-addresses), and no setting re-admits it.
- **It wants the keys in the environment. It finds placeholders.** With MVM's [managed secrets](/guides/secrets-and-credentials/), the workload holds a stand-in for each key. The real value stays on the host and is swapped in only on a request to the destination that secret belongs to.
- **It wants SSH keys, Git logins and browser passwords. They are somewhere else.** A guest sees its own filesystem and the folders its plan explicitly shares. The home directory of the machine underneath is on the far side of a hardware virtualization boundary.
- **It wants orders. No reply arrives.** Commands come back in the server's answer to the upload. An upload to a server nobody listed never leaves, so there is nothing to obey.
- **It wants to stay. The system is read-only.** The root filesystem is [attached read-only](/reference/filesystem/#root-filesystem), so as long as the service's dependencies are built into the image, the packages folder cannot take a new file. The service and login hooks need root, and an MVM workload does not start as root and cannot become it. On the Firecracker backend, an image that has been altered [fails to boot](/security/matryoshka/#per-backend-tier-matrix).
- **It wants to go unnoticed. Each refusal is written down.** Every denied connection goes into a signed audit log, and a reach for the metadata service is labelled as exactly that.

Some things stay exposed. A key you typed into the guest's environment by hand is readable, and so is the data the service itself works with. A destination you allowed stays reachable, and a Python environment you keep on a writable volume can still be written to.

## Somewhere to stay

The uncomfortable part of this incident is the cleanup. Removing the package was easy. Removing what it had done meant knowing every file it wrote, on a machine you could no longer trust to tell you.

MVM settles that question before the bad release arrives. The code that runs your agent gets placeholders where the keys would be, no route out except the ones you named, and a system image it cannot write to. Each of those is a [published claim](/security/ci-claims/), backed by a named test that runs on every change to MVM, and the build fails if one of those tests disappears.

Cleanup is a much shorter job when the intruder had nowhere to stay.

## Sources

- [StepSecurity: AdalFlow compromised on PyPI](https://www.stepsecurity.io/blog/adalflow-pypi-supply-chain-attack)
- [AdalFlow issue #532, the first report](https://github.com/SylphAI-Inc/AdalFlow/issues/532)
- [AdalFlow issue #533, a second independent report](https://github.com/SylphAI-Inc/AdalFlow/issues/533)
- [OpenSSF malicious-packages record MAL-2026-22343](https://vulners.com/ossf/OSSF:MAL-2026-22343)
- [Ostorlab summary, with GHSA-6vh8-p8w5-5x5q](https://blog.ostorlab.co/adalflow-pypi-backdoor-credentials-ghsa-6vh8-p8w5-5x5q.html)
- [MVM network egress policy](/guides/network-egress-policy/)
- [MVM CI-enforced security claims](/security/ci-claims/)
