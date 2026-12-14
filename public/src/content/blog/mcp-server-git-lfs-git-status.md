---
title: "The git_status that ran a program — GHSA-6663-fm5v-gqm5 in mcp-server-git"
description: "Asking an agent to look at an unpacked repository could run a stranger's program as you, with a clean-looking result. The story of GHSA-6663-fm5v-gqm5 in mcp-server-git, and what that program finds inside an MVM microVM."
date: 2026-11-30
shareHook: "'Unzip this and tell me what changed.' The agent runs git status, a stranger's program runs as you, and the status comes back clean. What that program finds inside MVM."
tags:
  - security
  - cve-teardown
  - containment
  - mcp
  - git
heroImage: /blog/mcp-server-git-lfs-git-status.svg
heroAlt: "A diagram of the attack chain: an attacker-controlled .git/config, a read-only git_status call, the trusted Git LFS clean filter, and a program running as the server's user."
---

## "Unzip this and tell me what changed"

It is one of the most ordinary things you can ask a coding agent. Someone sends you a project as an archive. You unpack it, point your agent at the folder, and ask what is going on in there.

The agent's first move is nearly always the same: `git status`. It is the safest command in Git. It changes nothing. It only looks.

Until November 27, 2026, on the reference Git server that many agents use, that look could run a program of a stranger's choosing, as you, on your machine. All it took was having Git LFS installed, as many developers do. And the status came back clean.

## A promise with one trusted exception

The server is `mcp-server-git`, the reference tool that gives an AI agent access to Git. Its README makes a clear promise: a repository's own settings and hooks travel with it, so the server will never run a program they name.

That promise is hard to keep, because Git has many settings that name a program. The server handles them by listing the dangerous ones and blanking each out before it runs anything.

It made one deliberate exception. Programs from *your own* machine-wide Git configuration stay trusted. The most common one is Git LFS, the add-on for large files. You installed it. The repository did not. That is a reasonable line to draw.

The trouble is what the trusted program does next. Git LFS reads settings of its own from the repository's configuration, and several of those settings name programs.

So the server blanked out the settings Git would run, then started a trusted helper that went back and read the untrusted file again.

## Who controls the folder

[GHSA-6663-fm5v-gqm5](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-6663-fm5v-gqm5) describes the result: a repository's `.git/config` can name a program through Git LFS settings, and the server runs it during `git_status`. The advisory rates it High, 7.8, and describes the outcome as code running as the user who started the server.

A plain `git clone` is safe from this, because a clone does not copy the other side's `.git/config`. The attacker has to control the `.git` folder itself. The README names where that happens: an unpacked archive, a shared folder, a vendored tree.

For an agent, those are everyday inputs.

The detail that makes this one uncomfortable is in the advisory: the status route needs no network, and the tool's result looks normal. Nothing tells the agent, or you, that a program ran. No one has reported it being used in an attack.

The fix is `mcp-server-git` 2026.11.27. It blanks out the LFS settings too, and turns off LFS downloads during checkout so that it does not have to chase every setting one by one. Upgrade, and if you run the server from a container image, rebuild it.

It was also the second pass. A release nine days earlier fixed six advisories in the same server, several of them other routes from a repository's settings to a program. This route went through the one helper that release had chosen to keep trusting.

## What "as you" means

The words that matter in the advisory are "as the user." On a developer's laptop, that user has SSH keys, cloud logins, browser sessions, access tokens for the company's code, and the source of every other project on the disk. A program running as you does not need to break anything else. It already has it.

The advisory notes that the server's documented Docker setup mounts the user's home directory, writable. The reporter did not test that path, but the point stands: a container that can write to your home directory is not much of a wall.

That is the right question to ask of any boundary. When the program runs, and one day one will, what is within reach?

## The same folder, inside MVM

Suppose the agent and its Git server run inside an MVM guest, set up as in the [agent sandbox guide](/guides/agent-sandbox/), with only the unpacked project shared in.

The hostile setting is still there. `git_status` still starts Git LFS, and Git LFS still starts the program. MVM does not read Git configuration and does not stop any of that. What changes is the list of things the program can reach.

- **It wants your home directory.** A guest sees only the folders its plan shares. If you shared the project, the program has the project. Your SSH keys, cloud logins and other repositories are on the host and do not exist from inside the guest.
- **It wants to send something out, or fetch a second stage.** The guest has no network card. Every outbound connection goes through a gate on the host that denies anything you did not list. The attempt is refused and written to a signed audit log, which is also how you learn that a "clean" status was not.
- **It wants your tokens.** With MVM's [managed secrets](/guides/secrets-and-credentials/), the guest holds placeholders, and the host swaps in the real value only on a request to the service it belongs to. There is no raw token in the guest to copy.
- **It wants to settle in.** The guest's root filesystem is read-only and sealed. The next session starts from the same clean image.

The shared folder is the honest limit. The program can read and change everything in it, including your source, and the hostile setting is still sitting in that folder for the next tool that opens it. Share the one project you are working on, not your whole home directory, and treat an archive from a stranger as hostile even after the session.

## The helper you trusted

The lesson for anyone building agent tools is about where trust leaks. Trusting a helper because you installed it settles who chose the helper. It says nothing about whose input the helper reads.

The lesson for everyone running agents is shorter. An agent's job is to open things you have not read: repositories, archives, web pages, other people's tools. Somewhere in that pile there will eventually be a program that runs when it should not. No list of dangerous settings will ever be complete, and the maintainers of this server, who are careful, needed two passes in nine days.

What you can decide in advance is what that program finds. In MVM the answer is a guest with one shared folder, no network device, and no real credentials. Those are [published guarantees](/security/ci-claims/), each backed by a named test that runs on every change to MVM. The agent gets to be curious. Your laptop does not have to pay for it.

*We have not run this exploit inside MVM. This post describes the architecture the program would land in, not a test result.*

## Sources

- [GitHub advisory GHSA-6663-fm5v-gqm5](https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-6663-fm5v-gqm5)
- [Fix commit `cadcf656`](https://github.com/modelcontextprotocol/servers/commit/cadcf656aaa296a4883e700fdda66eed48c9da0a)
- [Release v2.6.0](https://github.com/modelcontextprotocol/servers/releases/tag/v2.6.0)
- [MVM agent sandbox guide](/guides/agent-sandbox/)
- [MVM CI-enforced security claims](/security/ci-claims/)
