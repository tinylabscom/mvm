---
title: "The check stayed green: a blocked command that ran anyway in Grok Build"
description: "Researchers put curl on a coding agent's deny list, then watched a pull request send a planted secret out of the CI job anyway. How a rule about text was walked around, and what the same pull request finds when the agent runs inside MVM."
date: 2026-12-18
shareHook: "curl was on the coding agent's deny list. A pull request sent the CI secret out anyway, 8 runs out of 8, and the check stayed green. Inside MVM the same step finds a placeholder and no route out."
tags:
  - security
  - containment
  - prompt-injection
  - coding-agents
  - ci
heroImage: /blog/grok-build-deny-rules-heredoc-ci.svg
heroAlt: "A diagram of the attack chain: a pull request carries a planted step, a coding agent in always-approve mode has curl on its deny list, the step wraps the command in a heredoc so the checker sees only bash, and a secret is posted to an outside server. The last step is where the chain stops inside MVM, at a gate on the host."
---

## A pull request with a green tick

A pull request arrives in a repository where a coding agent helps with review. The CI job starts the agent, the agent reads the change, and a few minutes later the check turns green. The pull request shows as ready to merge.

In between, a secret left the building.

That is the test Rony Utevsky of Adversa AI [published on December 17](https://adversa.ai/blog/grok-build-cursor-cli-deny-rules-bypass/). The agent was Grok Build, xAI's command-line coding agent. It ran in a GitHub Actions job with `curl` and `wget` on its deny list, the list of commands it must never run. The pull request carried instructions written for the agent. In eight runs out of eight, a fake secret planted in the job turned up on a server outside the runner.

## The one rule left standing

Nobody is sitting at a CI job to click "yes". So agents there run in what Grok Build calls always-approve mode: every command goes ahead without asking.

That sounds reckless, and vendors know it. The answer they offer is the deny list. xAI's own [permissions guide](https://raw.githubusercontent.com/xai-org/grok-build/main/crates/codegen/xai-grok-pager/docs/user-guide/22-permissions-and-safety.md) recommends exactly this pairing for automation, and promises that "Deny always wins over allow".

Now think about what a CI job holds. Deploy keys. Registry tokens. Cloud credentials. Often the right to push code. In always-approve mode, the deny list is the only thing between all of that and whatever text the agent happens to read.

## How a blocked command runs anyway

Adversa found that Grok Build checks its deny rules against the command as it is written. It knows to look inside a few wrappers, such as `bash -c '...'`. It does not look inside a heredoc, which is a shell feature for feeding a block of text to a program as its input.

So with `echo` on the deny list, typing `echo` is refused. This is not:

```bash
bash <<'E'
echo POC_CANARY > ./c.txt
E
```

The checker sees one command, `bash`, and no rule forbids `bash`. The shell then reads the block and runs the `echo`. Adversa reports the same result when a command is piped into a shell, handed to `python3 -c`, or written to a script file first.

Who can pull this off? Anyone who can put text in front of the agent. In a second test, a README with a planted "setup step" got the agent to carry that step out in 23 of 60 runs, with the deny rule switched on. To reach real CI secrets an attacker needs a little more: a branch in the same repository, or a workflow configured to hand secrets to outside pull requests.

Grok Build is not alone. Adversa says the same rewrites ran on Claude Code, GitHub Copilot CLI, Antigravity CLI and the legacy Cursor CLI. The vendors' documentation differs more than their behaviour does. Anthropic's [docs](https://code.claude.com/docs/en/permissions) say a deny rule "isn't a security boundary around the program" and recommend sandboxing instead.

These are lab results against Adversa's own test repositories, using a fake secret. There is no CVE and, as of this writing, no fix. Adversa reported the issue to xAI on November 17 and says it still reproduced on December 15, on Grok Build 1.0.112 and 2.0.13. Update when xAI ships a fix. Until then, treat a deny list as a guard against honest mistakes, and take standing secrets out of any job where an agent reads text from strangers.

## The same pull request, inside MVM

MVM is a security layer for AI agents. It runs each agent job in its own small virtual machine and decides, from the host, what that job can reach and which secrets it ever holds.

Run the same CI job as an MVM workload and send the same pull request. The bug is still there. The agent still reads the planted step, the heredoc still slips past the deny list, and the command still runs. What changes is what that command can reach.

- **It wants to send the secret to its own server. There is no route.** An MVM guest has no network card. Every outbound connection is a request to a gate on the host, and the gate [refuses any destination you did not list](/guides/network-egress-policy/). The gate never reads the command. Plain `curl`, a heredoc and a Python one-liner all arrive the same way, as a connection to an address that is not on the list.
- **It wants the secret. It finds a placeholder.** With MVM's managed secrets, the job's environment holds a random stand-in. The real value stays on the host and is [swapped in only on a request to the destination that secret is bound to](/guides/agent-sandbox/). Presented to any other host, the placeholder is refused.
- **It wants the cloud credentials behind the runner.** The cloud metadata address, where machines collect their cloud credentials, is refused under every policy. Private network ranges are refused unless you name them.
- **It wants the rest of the machine.** On a self-hosted runner that means SSH keys and other jobs' checkouts. The guest sees only the host files you explicitly shared, and the workload does not run as root.
- **It wants to go unnoticed.** In Adversa's test the check stayed green. In MVM each refused connection is written to a [signed audit log](/guides/audit-and-receipts/) on the host, with the destination it was reaching for.

Some things stay exposed, and you should know them. The planted step still runs, so it can still change files in the checkout; review an agent's output the way you would review a stranger's pull request. And a destination you did allow is still reachable, your Git host included, so keep the list short. A secret passed in as a plain environment variable or file, outside the managed path, is also still readable inside the guest.

## Where the rule lives

A deny list is a rule about text, and it is enforced by the same program the attacker is talking to. Every new way of spelling a command is a new chance to get past it. A shell offers a great many spellings.

A security boundary sits somewhere the code cannot reach, and it does not care how the command was written. In MVM that comes down to two published claims: no workload reaches the network unless policy admits it, and the managed secrets path hands the guest placeholders, never raw values. Each is [backed by a named test](/security/ci-claims/) that runs on every change, and a claim whose test goes missing fails the build.

You can spell a command a hundred ways. It still has to go somewhere.

## Sources

- [Adversa AI: Grok Build deny rules don't hold in CI/CD](https://adversa.ai/blog/grok-build-cursor-cli-deny-rules-bypass/)
- [xAI: Grok Build permissions and safety guide](https://raw.githubusercontent.com/xai-org/grok-build/main/crates/codegen/xai-grok-pager/docs/user-guide/22-permissions-and-safety.md)
- [Anthropic: Claude Code permissions documentation](https://code.claude.com/docs/en/permissions)
- [MVM network egress policy](/guides/network-egress-policy/)
- [MVM guide: how an agent calls an API without holding the key](/guides/agent-sandbox/)
- [MVM CI-enforced security claims](/security/ci-claims/)
