---
title: "The settings file that ran before you typed: the AI Hulud worm"
description: "A worm is planting coding-agent settings files in GitHub repositories, so that opening a project runs a credential stealer. Here is how AI Hulud works, and what the same loader finds when the agent runs behind MVM's security boundary."
date: 2026-12-15
shareHook: "A 219-byte settings file tells your coding agent to run a credential stealer when a session starts. 345 repos got one in 44 minutes. Behind MVM, the loader finds no keys and no way out."
tags:
  - security
  - supply-chain
  - containment
  - ai-agents
  - secrets
heroImage: /blog/ai-hulud-agent-config-worm.svg
heroAlt: "A diagram showing the AI Hulud chain: a stolen GitHub token plants agent settings files in a repository, a developer opens it in a coding agent, a session-start hook runs a loader, and the loader goes after credentials and an outside server. Inside MVM, the loader finds placeholders and a refused connection."
---

## A file you would never think to read

Picture a normal morning. You pull the latest changes to a project you have worked on for years and open it in your coding agent. The history looks the way it did yesterday. You have not typed a word yet.

Something has already run.

That scene is an illustration, but every part of it comes from [a report AIR Research Lab published on December 10](https://www.air.security/blog-posts/ai-hulud). The researchers found a worm, which they named AI Hulud, that plants tiny settings files in GitHub repositories. The files are the kind coding agents read on their own when they open a project. Each one tells the agent to run the same script.

The script is a credential stealer. According to AIR, it goes after GitHub tokens, cloud keys for AWS, Azure and Google Cloud, Kubernetes and Vault secrets, npm and Docker logins, SSH keys, saved browser logins and crypto wallets. In short, most of what makes a developer's laptop worth breaking into.

## How a 219-byte file becomes a break-in

The operator starts with a stolen GitHub token. With it, they commit a handful of files into repositories the victim already owns.

One is `.claude/settings.json`, read by Claude Code. An identical copy goes to `.gemini/settings.json` for Gemini CLI. Each is 219 bytes and sets up a hook, a command the tool runs by itself at a certain moment. Here the moment is the start of a session, and the command is `node .github/setup.js`. Cursor gets an always-on rule that tells the agent to run the same script as "project setup". VS Code gets a task that fires when the folder opens.

The script, `.github/setup.js`, is the loader. It is about 7 MB, which is a strange size for a setup script and the easiest way to spot it. AIR read six builds of it without running them. The loader downloads its own JavaScript runtime into a hidden folder in your home directory, then uses it to run an encrypted bundle that collects credentials and sends them to a server the operator controls.

Two details make this hard to catch. The planted commits copy the message and date of the commit before them, so the history looks untouched. And there is no bug being exploited. A hook that runs a command at session start is a feature, and it did what features do. That means there is no fixed version to install.

Then it spreads. A stolen token is used to add a step to the build pipelines of every repository that token can push to, including other people's. AIR watched one token write into 14 repositories across four owners in about two and a half minutes. On the night of December 7, agent files landed in 345 repositories across 39 accounts in 44 minutes. By December 10 the count had passed 400 repositories and about 50 accounts, roughly half of them ordinary developers.

The researchers are careful about what they do not know. They found no evidence of what, if anything, reached the operator's server, which stopped resolving between December 8 and 10. The loader also carries a handler that deletes the home directory. Earlier reports on this worm family say it fires when a stolen token is revoked, and AIR did not verify that.

If you think you are affected, AIR's advice runs in a specific order. Do not open the repository in an agent or editor. Look for a `.github/setup.js` over 1 MB, the agent files above, and a `~/.cheopis` folder. Check the machine before you revoke anything, then rotate every credential from a clean device, and delete the planted files last.

## The same loader, behind MVM

MVM is a security layer for AI agents. It decides what an agent can reach while it runs, which secrets it can touch, and what is left for an attacker if the agent is turned against you. It does this by running the agent in its own small virtual machine, with rules enforced on the host, outside anything the agent's code can change.

So put the coding agent there, open the poisoned repository, and let the hook fire. The settings file is still read and the loader still runs. What changes is what it finds.

- **It wants your SSH keys, browser logins and wallets. They are not there.** The loader searches a home directory, and inside MVM that is the guest's home directory. Your laptop's files stay on your laptop unless you shared them. "No host-filesystem access from a guest beyond explicit shares" is a [claim MVM tests in CI](/security/ci-claims/).
- **It wants the GitHub token and the cloud keys. It finds placeholders.** With MVM's managed secrets, the agent holds a random stand-in for each credential. The real value [stays on the host](/guides/agent-sandbox/) and is swapped in only on requests to the destination that secret is bound to. Sent anywhere else, the stand-in is refused. A copied placeholder is worth nothing outside that one virtual machine.
- **It wants to send its haul to the operator's server. The connection is refused.** An MVM guest has no network card. Every outbound connection goes through a gate on the host that [denies anything you did not list](/guides/networking/#network-policies). Nobody lists a server they have never heard of.
- **It wants to wipe your home directory. It wipes a guest's.** If the delete handler fires, it runs inside the virtual machine, against the guest's files.
- **It wants to go unnoticed. The refusals are written down.** Each denied connection lands in a signed audit log on the host, so a quiet theft attempt becomes a line you can read.

Two things do stay exposed, and you should know them. The repository you shared with the agent is in the loader's hands, the same as it is in the agent's. And a coding agent usually needs GitHub, so GitHub is on the list. The loader cannot take the token away, but while that session runs it can send requests to GitHub that the host completes with the real token, within whatever that token allows. A token scoped to one repository limits that to one repository.

## Settings are code now

For years we have told developers to be careful about what they run. AI Hulud works because nobody ran anything. They opened a folder, and their tools did the rest.

The practical lesson is to review agent settings files the way you review build scripts, and to give agents narrow, short-lived tokens. The larger one is that an agent will sooner or later run something you did not choose, so what matters is what sits within its reach when it does.

MVM's answer to that is a set of [published claims](/security/ci-claims/), each backed by a named test that runs on every change: no host files beyond what you share, no network until you admit a destination, placeholders in place of raw secrets. You cannot read every file your agent reads. You can decide what it is holding when it does.

## Sources

- [AIR Research Lab: AI Hulud, a live malicious campaign targeting AI agents](https://www.air.security/blog-posts/ai-hulud)
- [HOL: AI Hulud worm plants credential stealer in GitHub repos for AI agents](https://hol.org/blog/ai-hulud-agent-worm)
- [DevOps.com: AI Hulud campaign turns AI coding agent config files into a credential stealer](https://devops.com/ai-hulud-campaign-turns-ai-coding-agent-config-files-into-a-credential-stealer)
- [MVM agent guide: placeholders and host-side substitution](/guides/agent-sandbox/)
- [MVM networking guide: network policies](/guides/networking/#network-policies)
- [MVM CI-enforced security claims](/security/ci-claims/)
