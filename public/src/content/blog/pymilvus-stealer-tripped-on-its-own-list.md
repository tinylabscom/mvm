---
title: "The credential stealer that tripped on its own list"
description: "For about half an hour, the official Python client for the Milvus vector database carried code that gathered cloud, Git and AI-tool logins the moment it was imported. A bug stopped it from sending them. Here is what a working copy would meet inside MVM."
date: 2026-12-23
shareHook: "The official Milvus Python client shipped a credential stealer for half an hour. A bug in its own folder list kept it from sending anything. Luck is not a control: here is what a working copy would find inside MVM."
tags:
  - security
  - supply-chain
  - containment
  - python
  - vector-databases
heroImage: /blog/pymilvus-stealer-tripped-on-its-own-list.svg
heroAlt: "A diagram of the attack chain: a project bot account pushes 163 lines, the project's own release workflow publishes pymilvus 3.0.6 to PyPI, importing the package starts a collector for environment variables and cloud, Git and AI-tool logins, and the haul is posted to a bare IP address. A strip below notes that inside MVM the collector finds placeholders, no network card, and a host gate that refuses unlisted addresses."
---

## One import away

Picture a build on the morning of December 22, 2026. The scene is illustrative; the package and the times are real.

A retrieval service, the kind that lets an agent search a company's documents, rebuilds its container. Its requirements ask for `pymilvus`, the official Python client for the Milvus vector database. The build takes the newest release, 3.0.6, which reached PyPI at 07:24 UTC. The service starts and runs its first line: `import pymilvus`.

That line was enough. For about half an hour, importing the package also started a quiet background task that went through the machine gathering logins.

As far as the published analyses can tell, nobody lost anything. The reason is not a comforting one. The attacker made a mistake.

## What it came for

The bad code came from the real project, through its own release pipeline.

At 07:06 UTC an account called `sre-ci-robot`, the project's own automation bot, pushed 163 new lines to the top of the package's main file. The push went straight to the main branch with no pull request and no review. Within twenty minutes a release was tagged, and the project's normal release workflow built it and uploaded it to PyPI under the project's real publishing identity. How the bot account was taken over has not been disclosed.

`pymilvus` is downloaded about 3.3 million times a month. It sits underneath a lot of retrieval and agent code.

The analyses from [SafeDep](https://safedep.io/blog/pymilvus-pypi-compromise), [StepSecurity](https://www.stepsecurity.io/blog/pymilvus-compromised-pypi-3-0-6-credential-stealer), [JFrog](https://research.jfrog.com/post/pymilvus-pypi-compromise/) and [Snyk](https://snyk.io/blog/pymilvus-pypi-compromise-credential-stealer/) agree on what the new lines gathered:

- the environment variables of the running program, and of process 1, which in a container is usually where a deployment's secrets were injected;
- cloud and cluster logins: AWS, Azure and Kubernetes folders, and a Vault token;
- Git credentials, GitLab tokens and shell history;
- the saved logins of AI coding tools, including Claude Code, Codex, Gemini CLI and OpenCode.

That last item is worth a second look. A coding agent's login lets whoever holds it act as the developer, through a tool built to read code and run commands.

The plan was to compress all of it and send it in one request to a bare IP address on port 8080, over unencrypted HTTP. The code printed nothing, swallowed every error, and deleted its own helper names from the module.

## The mistake that saved everyone

The stealer kept a list of folders to search. Seven entries were written as pairs, a path and a label. The last six were written as a path alone. The loop expected pairs.

When it reached the Kubernetes folder, Python raised an error. The stealer's own catch-everything error handling swallowed it, and with it the step that sends the data. SafeDep put it plainly:

> It crashes while collecting files and never reaches the code that sends them.

Snyk describes a second, timing-related bug as well, and reports sandbox tests of the code as shipped: 120 runs, and none sent anything. With both mistakes corrected, all 120 did.

PyPI stopped listing 3.0.6 a little before 08:00 UTC. The sources put its time on the index at between 26 and 35 minutes. The maintainers rotated the bot's credentials and now require a named maintainer to approve each publish. There is no CVE, because there is no flaw in the client to assign one to.

If you use the package, pin `pymilvus==3.0.5`, the last clean release, and rebuild from clean caches. If 3.0.6 was ever imported somewhere, rotate what that environment could read anyway, and check your network logs for the address in the reports.

A working version of this stealer was two small corrections away.

## The same import, inside MVM

MVM is a security layer for the code that AI agents write and run, and for the services built around them. Each workload runs in its own small virtual machine, and the host decides what it can read, which secrets it holds and where it can connect. Those decisions sit outside the workload, where its code cannot change them.

So suppose the retrieval service runs as an MVM workload, and suppose the stealer had been written correctly.

The import still runs. MVM does not know this release is hostile, and it does not need to. What changes is what the stealer can reach.

- **It wants the environment variables. It finds placeholders.** With MVM's [managed secrets](/guides/secrets-and-credentials/), the workload is given a stand-in for each key. The real value stays on the host and is swapped in only on a request to the destination that secret belongs to. Process 1 is no better a target, because it belongs to a guest that holds this one workload and nothing else.
- **It wants the cloud, cluster and Git logins. The folders are not there.** A guest sees its own filesystem and the folders its plan explicitly shares. The `~/.aws` and `~/.kube` of the machine underneath are on the far side of a hardware virtualization boundary.
- **It wants the coding agent's login. That is outside too.** When an agent on your laptop sends the code it writes into an MVM guest to run, the import happens in the guest. The agent's own login files stay on the laptop.
- **It wants to send the haul to its server. There is no network card.** Every connection out of a guest is opened by a gate on the host, checked against a list the operator signed before the workload started. The list starts empty. A bare address on port 8080 that nobody listed is [refused](/guides/network-egress-policy/#when-a-destination-is-refused).
- **It wants to go unnoticed. The refusal is written down.** The stealer was built to stay silent, but it does not control the host. The denied connection goes into a signed audit log with its destination. SafeDep's automated triage flagged this release eight minutes after it was uploaded, which is fast. A refused connection is logged the moment it is attempted, and needs no advisory to exist first.

Two things stay true. A key you typed into the guest's environment by hand, or a credentials folder you chose to share in, is readable. And a stealer that sent its haul through a destination you had allowed would pass the gate, which is the argument for keeping the list short.

## Luck is not a control

The teams that imported 3.0.6 did nothing unusual. They trusted an official package, published by the project's own pipeline, one small version above the last. What protected them was a slip in a list.

The next stealer will be tested before it ships. The useful question is what it would find.

In MVM the answers are published claims: no host files beyond the ones you shared, placeholders where the raw secrets would be, and no network unless policy admits the destination. Each one is [backed by a named test](/security/ci-claims/) that runs on every change, and if the test goes missing the build fails. That is what separates a security boundary from a sandbox's promise about itself.

This time the attacker's bug did the protecting. Next time it should be something you chose.

## Sources

- [SafeDep: pymilvus 3.0.6 compromised on PyPI](https://safedep.io/blog/pymilvus-pypi-compromise)
- [StepSecurity: pymilvus 3.0.6 ships a credential stealer](https://www.stepsecurity.io/blog/pymilvus-compromised-pypi-3-0-6-credential-stealer)
- [JFrog Security Research analysis](https://research.jfrog.com/post/pymilvus-pypi-compromise/)
- [Snyk: pymilvus 3.0.6 supply chain attack explained](https://snyk.io/blog/pymilvus-pypi-compromise-credential-stealer/)
- [The Hacker News coverage](https://thehackernews.com/2026/12/hackers-abuse-pymilvus-release-pipeline.html)
- [MVM network egress policy](/guides/network-egress-policy/)
- [MVM CI-enforced security claims](/security/ci-claims/)
