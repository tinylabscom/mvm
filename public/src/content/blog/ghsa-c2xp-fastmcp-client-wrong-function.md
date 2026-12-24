---
title: "The tool server that picked which function its client ran"
description: "A FastMCP advisory from December 22 shows how a tool server's reply could make the agent that called it run the wrong function, and then code. What that code would be after, and what it would find inside MVM."
date: 2026-12-24
shareHook: "An agent asks a tool server a question. The reply makes the agent call one of its own internal functions, chosen by the server. FastMCP fixed it on Dec 22. What would that code find inside MVM?"
tags:
  - security
  - cve-teardown
  - containment
  - mcp
  - python
heroImage: /blog/ghsa-c2xp-fastmcp-client-wrong-function.svg
heroAlt: "A diagram of the attack chain: a malicious MCP server replies with a schema whose root reference and title point at an internal function, the FastMCP client resolves the title to that function, calls it with the server's data, and code runs in the client process."
---

## A reply from a stranger

Picture an agent meeting a new tool server. The scene is illustrative; the bug behind it is real.

A developer adds a server a colleague recommended. The agent connects, asks what tools are on offer, and calls one. The server sends back a result, along with a description of what shape that result has.

That feels like the safe direction. The agent asked a question and got data back. Nothing the server sent was supposed to run.

On December 22, 2026, the maintainers of FastMCP, a Python library for building and connecting to these servers, published an advisory saying the reply could do more than that. A server could word its description so that the client called one of its own internal functions, chosen by the server and fed the server's data. On recent versions, that was shown to end with code running inside the client. The release that fixed it is named "Mistaken Identity."

Think about what a client process holds. An agent keeps its model provider key there, along with a token for every other tool it uses and whatever files sit on the machine around it. A proxy is a richer target still. It sits in front of many tool servers at once and holds the credentials for all of them.

## How a title became a function call

Tool servers speak MCP, the Model Context Protocol, which is the common way agents plug into tools. A server describes the data it returns with a schema, a small document that says "this is an object with these fields."

FastMCP's client turns that schema into Python types so it can check the data against them. A schema is allowed to refer to itself, with a root reference written `"$ref": "#"`. To resolve that reference, the client looked up the schema's title.

The title is a string the server picks. If it matched the name of something else in the client's conversion code, the reference resolved to that function instead of the type the client had just built. Checking the server's data against the "type" then meant calling the function with the server's data.

[The advisory](https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-c2xp-w798-5c6j) lists two ways in. One is a tool that advertises an output schema and returns structured data. The other is elicitation, a feature that lets a server ask the user for more input through a form; the form's schema is converted before the client's own handler sees it. A proxy built with `create_proxy()` relays elicitation by default, so one untrusted server upstream can reach the proxy process itself.

Who can pull this off? Anyone who runs a server your client connects to, or who takes over one you already use. No password is involved. The maintainers rate it 8.8 out of 10, High, under the ID GHSA-c2xp-w798-5c6j; no CVE number is listed for it. The wrong function can be called on every affected version back to 2.10.0. Code execution was demonstrated only on 4.1.8 and later. There are no reports of it being used in real attacks.

This is the second time this spot has given way. In October, an [earlier advisory](https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-gpgx-58w2-xwwf) described the same title being run as Python code, and a fix shipped. The December advisory says the new bug gets around that fix. That is not a mark against the project. Turning a stranger's schema into live types is hard to get right, and the project has now fixed it twice.

The fix is to upgrade: FastMCP 4.2.11, or 3.4.17 if you are on the 3.x line. There is no patched 2.x release. A root reference now always resolves to the type built for that schema, whatever the title says.

## The same reply, inside MVM

MVM is a security layer for AI agents. It runs the agent as a workload behind a boundary that the agent's own code cannot reach, and everything that crosses the boundary is decided on the host, from a signed plan.

Suppose the agent, with an unpatched FastMCP client, runs that way, and the tool server is on its list of allowed destinations.

The reply still arrives. The wrong function still runs, and so does the code. MVM does not parse schemas and does not know this server has turned hostile. What changes is what that code finds when it looks around.

- **It wants the agent's keys. It finds placeholders.** With MVM's [managed secrets](/guides/secrets-and-credentials/), the workload never holds a real key. The host swaps in the real value at the gate, only on a request to the destination that key belongs to. Sent to the attacker's server, a placeholder is a string of no use.
- **It wants the files on the machine. It sees a guest.** SSH keys, cloud logins and the config files of other tools live on the host. The workload sees its own filesystem and the folders its plan shares, and [nothing beyond them](/security/threat-model/).
- **It wants the cloud metadata service.** That address hands out identity tokens on most cloud machines. The gate [refuses it under every policy](/guides/network-egress-policy/#internal-addresses), and no setting admits it.
- **It wants the network around the agent.** The guest has no network card. Every connection is opened by a gate on the host that denies anything not listed, and a private address is reachable only if a grant names it. There is no internal network to scan from inside.
- **It wants to stay.** The workload is not root and cannot become root. The system image is mounted read-only, and on the Firecracker backend it is cryptographically sealed, so a tampered one [fails to boot](/security/verified-boot/). This holds as long as the agent's code lives on that image and only its data sits on a writable volume.
- **It wants to go unnoticed.** Each refused connection is written to a signed audit log, with the reason. An agent that suddenly reaches for the metadata service stands out.

One thing stays exposed, and it matters. The hostile server is itself an allowed destination. Whatever the agent can read inside the guest, such as the conversation, shared project files and results from other tools, can be sent back over that connection. If the workload is a proxy, the code can also tamper with the traffic passing through it. So share narrowly, and patch.

## "Only connect to servers you trust"

That was the workaround in October's advisory, and it is fair advice. It is also hard to live by. An agent gets more useful with every server it can talk to, and a server you trust today can be taken over tomorrow.

A security boundary asks a different question: when a server does turn on you, what is within its reach? Inside MVM the answer is short. Real keys stay on the host. The host's files are not there. Nothing leaves except to the places you named, and each refusal is recorded. These are [published guarantees](/security/ci-claims/), each backed by a named test that runs on every change to MVM.

Your agent will keep meeting strangers. Let it carry nothing they came for.

## Sources

- [FastMCP advisory GHSA-c2xp-w798-5c6j](https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-c2xp-w798-5c6j)
- [Advisory summary with affected versions and code paths (cve.now)](https://cve.now/GHSA-C2XP-W798-5C6J)
- [Earlier FastMCP advisory GHSA-gpgx-58w2-xwwf](https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-gpgx-58w2-xwwf)
- [FastMCP release notes for 4.2.11 and 3.4.17](https://gofastmcp.com/docs/updates)
- [MVM secrets and credentials](/guides/secrets-and-credentials/)
- [MVM network egress policy](/guides/network-egress-policy/)
- [MVM CI-enforced security claims](/security/ci-claims/)
