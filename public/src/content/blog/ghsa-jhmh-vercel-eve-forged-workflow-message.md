---
title: "The message only the server was supposed to send"
description: "Self-hosted eve, Vercel's AI agent framework, accepted its own internal workflow messages from anyone who could reach one path. Where that led, and what a stranger's code would find if the agent server ran inside MVM."
date: 2026-12-25
shareHook: "An AI agent server posts messages to itself to keep its work moving. On self-hosted eve, nothing checked who sent them, and a forged one could end in code execution. What would that code find inside MVM?"
tags:
  - security
  - cve-teardown
  - containment
  - agent-frameworks
  - nodejs
heroImage: /blog/ghsa-jhmh-vercel-eve-forged-workflow-message.svg
heroAlt: "A diagram of the attack chain: a forged workflow message is posted to the flow path on a self-hosted eve server, the handler checks the message's shape but not its sender, the message names a code file on disk, and eve imports that file into its main process. A lower panel lists what that code meets inside MVM."
---

## One more line in the proxy config

If you put one of Vercel's eve agents on your own server this year, you probably did a small piece of housekeeping along the way. The deployment guide of the time said to forward a path called `/.well-known/workflow/` through your reverse proxy, the front door that hands web requests to your app. You added the line and moved on.

That path was never meant for visitors. It is how the agent talks to itself.

eve is a framework for AI agents that keep working through restarts. To manage that, it runs each agent as a workflow that can pause and resume, and it keeps the workflow moving by sending itself small HTTP messages at that path.

On December 18, 2026, Vercel published an advisory about that path. On self-hosted servers, nothing checked who had posted the message. Four days later Aikido Security, whose researchers reported the problem, [described where it leads](https://www.aikido.dev/blog/vercel-eve-rce-vulnerability): a stranger's code running inside the agent server, with no login.

Think about what that process is. An agent server holds the model provider's key and a credential for every system the agent acts on, along with the conversations and data passing through it. Aikido's advice to anyone who finds signs of misuse is to replace every credential the process could reach.

## A message with the right shape

The handler at that path did look at each message. It checked that the headers and fields were the ones a queue delivery should have. It never asked where the message came from. Anyone who could reach the address could write a message of the right shape, and the server would treat it as its own.

That alone let an outsider start any workflow the agent had registered, with input of their choosing, and disrupt runs already in progress.

Aikido took it a step further. A forged message can name a code file on the server's disk as part of its input, and eve imports that file into its main process. In Aikido's words, that places the code "outside the sandbox", next to the credentials and application data.

There is a catch. The file has to be on the disk already, and the attacker has to control what is in it. Neither Vercel nor Aikido says how it would get there, so a network connection is not the whole attack. Still, writing files is much of what agents do.

Who is exposed? Three things have to be true. You run eve 0.7.0 through 0.82.0. You host it yourself with `eve start` and the built-in workflow backend, which is the default. And an attacker can reach the path, from the internet or from inside your network. eve listens on every network interface by default and serves the path on the same port as the app, so a login on the app's ordinary routes does not cover it. Agents hosted on Vercel are not affected, and neither is local development with `eve dev`.

Vercel rates the flaw Critical, 9.3 out of 10, under the ID GHSA-jhmh-wq24-gp3p. No CVE number is listed. Nobody has reported it being used in a real attack, though Aikido cautions that a clean run history does not prove a server was untouched.

The fix shipped in eve 0.83.0 on October 23, with no advisory. Aikido reported the issue on December 8, and the advisory followed ten days later. For eight weeks, the upgrade looked like any other.

So check your version with `npm ls eve` and upgrade to 0.83.0 or later. The server now marks its own deliveries with a secret and turns away anything without it. If you cannot upgrade today, block `/.well-known/workflow/` at your proxy, and make sure the app's port cannot be reached some other way.

## The same message, inside MVM

MVM is a security layer for AI agents. It runs the agent as a workload behind a boundary that the agent's own code cannot reach. What may cross that boundary is decided on the host, from a signed plan.

Suppose an unpatched eve server runs that way, with its web port published so users can reach it. The internal path sits on that same port, so the forged message still arrives. If the attacker's file is there, it still loads. MVM does not read workflow messages and does not know this one is forged. What changes is what the code finds once it is running.

- **It wants the agent's keys. It finds placeholders.** With MVM's [managed secrets](/guides/secrets-and-credentials/), the workload never holds a real key. The host swaps in the real value on the way out, only on a request to the destination that key belongs to. A placeholder carried anywhere else is a string of no use.
- **It wants the cloud metadata service.** On most cloud machines that address hands identity tokens to whatever asks. From an MVM workload it is [refused under every policy](/guides/network-egress-policy/#internal-addresses), and no setting admits it.
- **It wants to send home what it found.** The guest has no network card. Every outbound connection is opened by a gate on the host, which denies any destination the operator did not list. The attacker's server is not on an agent's list, and the refusal is written to a signed audit log.
- **It wants the rest of your network.** A database or an admin panel on a private address is reachable only if a grant names that address. There is no local network inside the guest to scan.
- **It wants the machine's files.** SSH keys, cloud logins and other tools' config live on the host. The workload sees its own filesystem and the folders its plan shares, and [nothing beyond them](/security/threat-model/).
- **It wants to stay.** The workload is not root and cannot become root. The system image is mounted read-only, and on the Firecracker backend it is cryptographically sealed, so a tampered one [fails to boot](/security/verified-boot/). This holds as long as the agent's code lives on that image and only its data sits on a writable volume.

Two things stay exposed. Whatever the agent can read inside the guest, such as conversations and the data on its volumes, the code can read too, and an attacker who reaches the port can still start workflows and disrupt runs. The code can also call the services on the agent's list, as the agent, for as long as it runs. What it cannot do is leave with the keys.

## Where the server stands

Whatever sandbox an agent's work runs in, the server that accepted the forged message sits outside it. That is the weakness of a sandbox a program keeps for part of its own work: it does not cover the program.

A security boundary is a rule enforced where the code cannot reach it, with a test behind it. It applies to the whole server, whether or not the server is behaving. In MVM those rules are [published guarantees](/security/ci-claims/): real keys stay on the host, nothing leaves except to places you named, and every refusal is recorded. Each one is backed by a named test that runs on every change.

Sooner or later, something internal ends up on the public side of a proxy. Decide beforehand what is standing behind it.

## Sources

- [Vercel advisory GHSA-jhmh-wq24-gp3p](https://github.com/vercel/eve/security/advisories/GHSA-jhmh-wq24-gp3p)
- [Aikido Security write-up](https://www.aikido.dev/blog/vercel-eve-rce-vulnerability)
- [The fix in eve, pull request #5219](https://github.com/vercel/eve/pull/5219)
- [The upstream check in the Workflow SDK, pull request #5179](https://github.com/vercel/workflow/pull/5179)
- [MVM secrets and credentials](/guides/secrets-and-credentials/)
- [MVM network egress policy](/guides/network-egress-policy/)
- [MVM CI-enforced security claims](/security/ci-claims/)
