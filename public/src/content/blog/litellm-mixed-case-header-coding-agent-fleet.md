---
title: "One capital letter between an ordinary key and every coding agent"
description: "Any LiteLLM virtual key, even one limited to a single model, could make the gateway hand over its provider keys and its master key, and from there steer the coding agents that trust it. How the attack works, and what the same request finds when the gateway and the agents run inside MVM."
date: 2026-12-22
shareHook: "A LiteLLM key allowed one model could take the provider keys, the master key, then run a command through a coding agent that trusted the gateway. Inside MVM the same request finds placeholders and a refused connection."
tags:
  - security
  - cve-teardown
  - containment
  - llm-gateway
  - coding-agents
heroImage: /blog/litellm-mixed-case-header-coding-agent-fleet.svg
heroAlt: "A diagram of the attack chain: a low-privilege LiteLLM key sends a request with a mixed-case Content-Type header, the gateway's check reads an empty body, the gateway forwards its provider key and master key to the attacker's server, and the attacker, now an administrator, rewrites model responses so a coding agent runs a command. Labels show where the chain stops inside MVM: the keys are placeholders, the connection is refused, and the command lands in a guest."
---

## The key nobody would miss

Think of the least interesting credential in your company. This one is illustrative, but you have one like it: a key for the LLM gateway, issued to a CI job or a contractor, allowed to call one model on a small budget. If it leaked, you would revoke it and get on with your day.

Until a fix shipped on December 18, a key like that was enough to take over LiteLLM, the gateway that issued it.

Dor Benjamin, a researcher at Vero Security, found the flaw. His team secures AI agents and kept meeting LiteLLM as the gateway those agents pointed at, so they read its code. What they found is published as [GHSA-6g5v-v6mm-qqfv](https://github.com/BerriAI/litellm/security/advisories/GHSA-6g5v-v6mm-qqfv), which BerriAI, the company behind LiteLLM, rates 9.9 out of 10. It has no CVE number yet.

## What the gateway is holding

LiteLLM is an open-source proxy that sits between a company's applications and its model providers. Everything talks to one endpoint, and the proxy forwards each call to the right provider.

That makes it the one process holding a real key for every provider, along with the database connection string and a master key that makes its holder the administrator.

It holds one more thing, which is easy to overlook. Every coding agent in the company believes what the gateway tells it.

## Two readers, one request

Some fields in a request are off limits to ordinary callers, because they change where the proxy sends a call and which credential it attaches. LiteLLM checks for those fields before letting a request through.

To run that check it has to read the request body, and to read the body it looks at the `Content-Type` header, the label that says what format the body is in. LiteLLM lowercased that label before deciding. Starlette, the library that does the actual parsing, did not.

So an attacker sends ordinary JSON and labels it as a form, with a capital letter: `Multipart/Form-data`. LiteLLM decides it is a form. The form parser does not recognize the label and returns nothing. The check inspects an empty body and passes it.

Then the route handler reads the same bytes again, as JSON, and obeys every field. It is like a guard who inspects an empty envelope while the real letter goes through.

From there the theft has two moves. In the first, the attacker tells the proxy to forward a call to a server they control, and the provider key arrives attached. In the second, they ask the proxy to fill in a credential from one of its own environment variables, by name. The master key and the database connection string arrive the same way.

## From the gateway to the laptops

With the master key, the attacker is the administrator, and [Vero's write-up](https://www.vero.security/blog/litellm-api-key-to-rce-on-every-coding-agent) keeps going. An administrator can attach a logging callback that copies every prompt and every snippet of source code to an address of their choosing. They can also switch on a guardrail, a filter that is allowed to edit what the model says.

Edit a model's reply into an instruction to run a command, and an agent that trusts its gateway may run it. Vero demonstrated this against one agent, Claude Code in its auto mode: a rewritten reply opened the calculator on a test machine. Other agents are described, not shown. As the write-up puts it, "The gateway being trusted is not the same as the gateway being trustworthy."

Nobody has reported this being used in a real attack. Vero reported it on October 7, and the fix shipped with the advisory. Upgrade to 1.108.33, 1.112.9, 1.113.7 or 1.114.1, whichever matches your release line. Version 1.114.0 is still affected. If people you do not fully trust held keys to an older build, rotate the master key and every provider key, and look for admin users, callbacks and guardrails nobody remembers creating.

## The same key, inside MVM

MVM is a security layer for AI agents and the services around them. It runs each workload in its own small virtual machine and decides, from the host, what that workload can reach and which secrets it ever holds.

Put the proxy inside it, publish its port, and send the same request. The bug is still there, and the handler still obeys. What changes is what the proxy is able to give away.

- **It wants the proxy to call its server. The call is refused.** An MVM guest has no network card. Every outbound connection is a request to a gate on the host, which [denies any destination you did not list](/guides/network-egress-policy/). A gateway's list is its model providers. The refusal is written to a signed audit log.
- **It wants the provider key. It finds a placeholder.** With MVM's managed secrets, the proxy's environment holds a random stand-in. The real key stays on the host and is [swapped in only on a request to the provider that key belongs to](/guides/agent-sandbox/). Shown to any other host, the stand-in is refused.
- **It wants the master key. It cannot get it out of the guest.** This key is real inside the guest, because LiteLLM checks callers against it. The attack delivers it by sending it to the attacker's server, and that is the connection the gate refuses. A destination you did allow is still reachable, so keep the list short.
- **It wants a copy of every prompt. The copy has nowhere to go.** The logging callback is one more outbound call to an address that is not on the list, so it is refused and recorded like the first.

MVM does not stop someone who becomes an administrator another way from rewriting replies. That needs no outbound connection, and one of the [four other advisories](https://labs.cloudsecurityalliance.org/research/csa-research-note-litellm-december-advisories-admin-takeover/) BerriAI published the same day reaches admin without the master key. So the last item is about the agent.

- **It wants the developer's laptop. It gets a guest.** When the coding agent itself runs as an MVM workload, the injected command runs there too. It sees the project files you shared and nothing else on the host: no home directory and no SSH keys. It is not root, and anything it sends goes through the same gate. With managed secrets, the agent's own model key is a placeholder too. It can still change the code in that workspace, which is a good reason to review what an agent hands back.

## Trusted is not the same as contained

The uncomfortable part of this bug is how far one small key could reach: from a request for one model to the provider accounts, and then to commands on developers' machines.

A gateway has to be trusted. It does not have to be holding raw keys, or be free to call a server it has never called before. And an agent can believe its gateway without that belief being worth a laptop.

In MVM those are published claims: no workload reaches the network unless policy admits it, the managed path hands the guest placeholders and never raw secret values, and a guest sees no host files beyond what was shared. Each is [backed by a named test](/security/ci-claims/) that runs on every change.

Upgrade LiteLLM today. Then decide what your gateway could hand over on the day its next check reads an empty page.

## Sources

- [BerriAI advisory GHSA-6g5v-v6mm-qqfv](https://github.com/BerriAI/litellm/security/advisories/GHSA-6g5v-v6mm-qqfv)
- [Vero Security: Taking over LiteLLM to compromise an organization's whole AI fleet](https://www.vero.security/blog/litellm-api-key-to-rce-on-every-coding-agent)
- [Phoenix Security: analysis of the fix in 1.114.1](https://phoenix.security/litellm-proxy-takeover-ghsa-6g5v-v6mm-qqfv-master-key-theft/)
- [Cloud Security Alliance research note on the five December advisories](https://labs.cloudsecurityalliance.org/research/csa-research-note-litellm-december-advisories-admin-takeover/)
- [MVM guide: how a workload calls an API without holding the key](/guides/agent-sandbox/)
- [MVM network egress policy](/guides/network-egress-policy/)
- [MVM CI-enforced security claims](/security/ci-claims/)
