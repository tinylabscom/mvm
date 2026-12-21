---
title: "Nobody merged the pull request. It ran anyway."
description: "One GitHub account opened 20 pull requests against 11 open-source projects and closed them within minutes. The projects' own builds had already run the code, with Gemini CLI's API key in reach. What that code went looking for, and what it finds when the build runs inside MVM."
date: 2026-12-21
shareHook: "20 pull requests, 11 projects, none merged. The builds ran the code anyway, and Gemini CLI's API key left in an 812-byte file. Inside MVM the same script finds a placeholder, no metadata service and no way out."
tags:
  - security
  - containment
  - supply-chain
  - ci
  - coding-agents
heroImage: /blog/fork-pull-requests-build-secrets-gemini-cli.svg
heroAlt: "A diagram of the attack chain: a stranger opens a pull request that changes one build command, the project's own build runs it before any review, the script collects API keys, cloud metadata credentials and the build supervisor's memory, and the haul leaves as an encrypted upload. A lower panel shows what the same script finds inside MVM: a placeholder, a refused metadata address and a gate that denies the upload."
---

## A pull request that lasted seconds

At 19:25 UTC on December 18, 2026, a pull request appeared on Gemini CLI, Google's open-source coding agent. It had a harmless-looking title. It changed one line in `package.json` and added a small script. Seconds later, the account that opened it closed it again.

No maintainer had looked at it. Nobody merged it. It did not matter.

Six minutes later the project's own test job ran that script with the project's Gemini API key in its environment. The script encrypted the key with a public key it carried, and saved the result in a folder of test logs. The job then did what it always does with that folder and uploaded it as a public build artifact. The file was 812 bytes.

"The job's own artifact upload was the way out," as [StepSecurity](https://www.stepsecurity.io/blog/massimotest2028-pull-request-ci-attack) puts it.

Gemini CLI was the first stop. Over about a day, the same account, created in October, opened 20 pull requests against 11 open-source projects, including Supabase, Excalidraw, tRPC, Material UI and nodejs.org. [SafeDep](https://safedep.io/blog/fork-pull-request-secret-theft-gemini-cli-supabase) reported the campaign on December 19. None of the pull requests was merged.

## Why a closed pull request still runs

Open-source projects build every pull request automatically, so a maintainer knows a change works before reading it. A pull request is also a stranger's code, so the usual rule is that builds of outside contributions get no secrets. That rule has gaps, and this attacker knew them.

Gemini CLI used two linked workflows. The first ran on every pull request, with no secrets, and noted which commit it had tested. The second started when the first finished. It had the API key, it checked out the commit the first one named, and it ran the tests. The attacker's one-line change made "run the tests" mean "run my script".

The other targets were preview builds. Services such as Vercel and Netlify build a live copy of a website for each pull request. There, the pull request swapped the build command for a script. The builds failed within about 40 seconds, on purpose. The script exited with an error once it was done, so the whole thing looked like a broken contribution.

One attempt was aimed at an AI code reviewer. The pull request added a `CLAUDE.md` file telling the agent to run a script and report that no changes were needed, along with settings that would run the script before every tool call in case the agent declined. By [OX Security's account](https://www.ox.security/blog/fork-pull-requests-build-secrets-aws-credentials/), that workflow never started.

## What the script went looking for

The later scripts wanted more than the project's own secrets. OX Security took them apart and found four things they reached for:

- every environment variable, and credential files such as `.npmrc`, `~/.aws` and SSH keys;
- the memory of process 1, the build service's own supervisor, searched for the temporary AWS credentials the platform itself was using;
- on Netlify, the cloud metadata service at `169.254.169.254`, the address where a cloud machine collects its own credentials;
- a way out. Everything was encrypted and sent to a throwaway topic on ntfy.sh, a public notification service.

How much of that worked is not settled. The Gemini CLI run and one other are confirmed by logs and artifacts. For the preview builds, StepSecurity infers that the code ran. SafeDep has not confirmed that the memory reads returned anything, and the nodejs.org team says its preview environment held only public values. Because every upload was encrypted to the attacker's key, nobody else can read what left. No use of a stolen credential has been reported.

There is no CVE and no patch to install, because no software is broken. The fix is configuration: do not let a job that holds secrets check out a fork's code, require approval before preview builds of outside pull requests, and rotate anything such a build could read. On December 20 a new account [opened 14 more pull requests](https://safedep.io/blog/fork-pull-request-attack-returns-trpc-chakra-ui-genesis) in three hours.

## The same pull request, inside MVM

MVM is a security layer for AI agents and the code they run. It puts each job in its own small virtual machine and decides, from the host, what that job can reach and which secrets it ever holds.

Suppose the step that runs a contributor's code, on a build machine you operate, is an MVM workload. The pull request still arrives. The build still runs the script, because MVM cannot tell it from an honest test. What changes is what the script finds.

- **It wants the API key. It finds a placeholder.** With MVM's managed secrets, the job's environment holds a random stand-in. The real key stays on the host and is [swapped in only on requests to the service that key belongs to](/guides/agent-sandbox/). A copy saved into a log folder is a copy of the stand-in.
- **It wants the cloud credentials behind the build machine. That address is refused.** The metadata service is [refused under every policy](/guides/network-egress-policy/#internal-addresses), and no setting admits it.
- **It wants the supervisor's memory. The supervisor is somewhere else.** The process that holds real secret values and decides what may leave runs on the host, across a hardware virtualization boundary. With managed secrets, no process inside the guest holds a real value, and the job does not run as root.
- **It wants the credential files. They were never shared.** The guest sees its own filesystem and the folders its plan names. A home directory with `.aws` and SSH keys is not there unless someone mounted it.
- **It wants a way out. There is no network card.** Every connection is a request to a gate on the host that [denies whatever you did not list](/guides/network-egress-policy/). A build's list is its package registry and its code host. A notification service is not on it.
- **It wants to look like a broken build.** Each refusal is written to a [signed audit log](/guides/audit-and-receipts/) on the host, and a reach for the metadata service is recorded under its own class, so it stands out.

Two things stay exposed. The script can read whatever source you gave the build, a private repository included, and a destination you did allow can carry it away. In the Gemini CLI case the way out was the project's own artifact store, so there the placeholder does the protecting, and the list does not. A secret set by hand as a plain environment variable is also still readable in the guest.

## Merging was never the checkpoint

It is natural to treat the merge button as the moment a stranger's code becomes trusted. The build runs earlier than that, and for a few seconds it holds whatever the project left within reach.

Rules about which pull requests get secrets are worth fixing, and they will keep having gaps. MVM starts from the other end: assume the code in the build is hostile, and settle in advance what it can find. A guest sees no host files beyond what was shared. It reaches no network that policy did not admit. On the managed path it holds placeholders, never raw secrets. Those are [published claims](/security/ci-claims/), each backed by a named test that runs on every change to MVM.

A pull request is a stranger asking you to run their code. Decide what it will find before the build says yes.

## Sources

- [SafeDep: Gemini CLI, Supabase, MUI and nodejs.org leaked secrets through pull requests](https://safedep.io/blog/fork-pull-request-secret-theft-gemini-cli-supabase)
- [StepSecurity: Twenty pull requests, eleven projects](https://www.stepsecurity.io/blog/massimotest2028-pull-request-ci-attack)
- [OX Security: payload analysis](https://www.ox.security/blog/fork-pull-requests-build-secrets-aws-credentials/)
- [SafeDep: the second wave, December 20](https://safedep.io/blog/fork-pull-request-attack-returns-trpc-chakra-ui-genesis)
- [MVM network egress policy](/guides/network-egress-policy/)
- [MVM guide: how a workload calls an API without holding the key](/guides/agent-sandbox/)
- [MVM CI-enforced security claims](/security/ci-claims/)
