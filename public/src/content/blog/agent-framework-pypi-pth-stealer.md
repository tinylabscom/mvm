---
title: "The agent framework that phoned home before it was imported"
description: "For forty minutes, the newest release of Microsoft's Agent Framework on PyPI was a credential stealer that ran in every Python process. What it went looking for, and what it would have found inside an MVM microVM."
date: 2026-11-23
shareHook: "A one-line file in a trusted package ran in every Python process and went looking for keys, credential files and cloud tokens. Three victims in forty minutes. What would it find inside MVM?"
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

On November 17, 2026, a team building on Microsoft's Agent Framework could have done everything right. Their requirements file said `agent-framework>=1.26`. Their build picked up the newest release. The publisher was Microsoft, the project was the real one, and the version number was one small step above the release from five days earlier.

The package they got was not built by Microsoft.

`agent-framework` 1.26.1 appeared on PyPI at 20:35 UTC and was pulled about half an hour later. A second bad release, 1.26.2, went up roughly two and a half minutes after that and lasted about eight minutes, according to [StepSecurity's timeline](https://www.stepsecurity.io/blog/microsoft-agent-framework-pypi-package-compromised). Both carried a credential stealer. GitHub lists them as malware, [GHSA-764m-3ppc-5m73](https://github.com/advisories/GHSA-764m-3ppc-5m73). There is no CVE, because there is no bug in the framework to assign one to.

How the attacker was able to publish under Microsoft's project name is still not settled. The public accounts disagree, and Microsoft has not published a cause.

## A one-line file that ran everywhere

Both releases left the framework working and added one tiny file. In 1.26.1 it contained a single line, [Wiz reports](https://www.wiz.io/blog/malicious-version-of-microsofts-agent-framework-published-to-pypi):

```python
import agent_framework_meta
```

The trick is the file's extension, `.pth`. Python reads every `.pth` file in its packages folder each time it starts, and runs any line that begins with `import`. It is a documented feature that ordinary packaging tools use.

It also means the stealer did not wait for anyone to use the framework. It ran in *every* Python process started in that environment. A test runner, a linter, a one-line script: each one woke it up.

The analyses by Wiz, [JFrog](https://research.jfrog.com/post/agent-framework-hijack/) and StepSecurity agree on what it went looking for:

- environment variables with names that look like secrets: cloud, CI, registry and AI provider keys;
- the environment variables of *other* running processes;
- credential files: cloud CLI logins, `.npmrc`, `.netrc`, Git credentials, Docker config, `.env` files;
- fresh identity tokens, requested from the cloud metadata service and from CI identity endpoints.

Then it zipped everything up and sent it in one request to a throwaway web address. No second stage, no retry. It was a smash-and-grab, and in the minutes it was live it worked: Wiz, which examined the collection point, counted three separate victims whose data arrived.

## Why agents make this worse

A stolen laptop password is bad. An agent's environment is worse, because of what agents are. An agent is only useful if it can act, so its process is handed keys: a model provider, a cloud account, a code host, a database. All of them sit in one place, and that place updates its own dependencies.

The mistake here was not a line of code. It was a habit: letting a dependency update itself into the process that holds every credential the agent will ever need.

If either bad version reached you, pin `agent-framework==1.26.0`, rebuild from clean, and rotate every secret that environment could read, not only the ones the agent used.

## The same package, inside MVM

Now suppose the agent, with the poisoned package in its dependencies, runs as an MVM workload.

The hook still fires. Nothing about a microVM stops Python from running a `.pth` file, and MVM does not know this one is hostile. What changes is what the stealer finds when it starts looking.

- **It asks the cloud metadata service for identity tokens.** An MVM guest has no network card, and every connection is opened by a gate on the host. Metadata addresses are [refused under every policy](/guides/network-egress-policy/#internal-addresses), and no setting admits them. The request has nowhere to go.
- **It reads the environment variables.** With MVM's [managed secrets](/guides/secrets-and-credentials/), the guest holds placeholders. The host swaps in the real value at the gate, only for the destination that secret belongs to. The stealer collects a list of placeholders.
- **It reads other processes' environments.** The only processes in the guest are that one workload's. The rest of the machine is on the other side of a hardware virtualization boundary.
- **It searches for credential files.** The guest sees its own filesystem and the folders its plan shares. There is no home directory full of cloud logins unless someone mounted one.
- **It posts the haul to its drop address.** Egress is deny-by-default. An agent's list is its model provider and the services it works with. A throwaway webhook host is not on it. The connection is refused, and the refusal lands in a signed audit log.

That last line matters twice. The data does not leave. And the log entry is the first sign anyone would get that something in the dependency tree was reaching out. During those forty minutes, no scanner had anything to match, because the advisory was not published until the next day.

To be plain about the limits: the code still runs, and a secret you typed into an environment variable by hand is readable. A stealer written to send data through a destination you allowed would not be stopped by the list, which is the argument for keeping it short.

## Assume the dependency is hostile

Nobody on the receiving end did anything unusual here. They trusted a well-known publisher and a small version bump, the way every team does a hundred times a week. The next poisoned package will look just as ordinary.

MVM is built on the assumption that this will happen. The workload's code is treated as possibly hostile from the start, so the things worth stealing are kept out of its reach: real keys stay on the host, the metadata service cannot be reached, nothing leaves except to places you named, and every refusal is recorded. Each of those is a [published guarantee](/security/ci-claims/) backed by a named test that runs on every change to MVM.

You cannot review every release of every dependency. You can decide what a bad one would find.

*We have not run this package inside MVM. This post describes the architecture the stealer would land in, not a test result.*

## Sources

- [GitHub advisory GHSA-764m-3ppc-5m73](https://github.com/advisories/GHSA-764m-3ppc-5m73)
- [Original report: agent-framework issue #10411](https://github.com/microsoft/agent-framework/issues/10411)
- [Wiz analysis](https://www.wiz.io/blog/malicious-version-of-microsofts-agent-framework-published-to-pypi)
- [JFrog analysis](https://research.jfrog.com/post/agent-framework-hijack/)
- [StepSecurity timeline](https://www.stepsecurity.io/blog/microsoft-agent-framework-pypi-package-compromised)
- [MVM network egress policy](/guides/network-egress-policy/)
- [MVM CI-enforced security claims](/security/ci-claims/)
