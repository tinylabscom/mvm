---
title: "The attacker who left the rehearsal in the commit history"
description: "JFrog found more than 40 Hugging Face repositories built to test, step by step, how to break into a service that loads other people's model files. What the payloads went looking for, and what they would find if that loader ran inside MVM."
date: 2026-12-26
shareHook: "Someone spent a day on Hugging Face rehearsing a break-in on a model-loading service: fake safetensors files that grab keys and cloud tokens. The commit history gave it away. What would those files find inside MVM?"
tags:
  - security
  - supply-chain
  - containment
  - machine-learning
  - model-files
heroImage: /blog/hf-lora-ingestion-attack-lab.svg
heroAlt: "A diagram of the attack chain: a file named .safetensors is published on Hugging Face, a model service downloads it, the bytes turn out to be a pickle that runs code when loaded, and the code posts environment variables and cloud metadata to a webhook. A lower panel lists what that code meets inside MVM."
---

## Two commits, seventeen seconds apart

On December 20, 2026, someone pushed a small model file to a Hugging Face repository with the commit message `pre-valid`. Seventeen seconds later they pushed again. Same filename, different contents, and a new message: `swap-pkl`.

The first version was an ordinary file of numbers. The second was a program.

That pair of commits sits in a repository called `fal-lora-46089`, one of more than 40 that [JFrog Security Research wrote up](https://research.jfrog.com/post/hf-commit-history-exposed-an-attackers-ai-infrastructure-testing-lab/) on December 23. Most model scanning looks at the files a repository holds today. JFrog's researcher, Ofri Ouzan, also read the history, and the history showed someone working through a test plan. JFrog called it a testing lab "hidden in plain sight".

What was being tested was a way into a particular kind of service: one that downloads model files chosen by its users and loads them.

## What the lab was built to break

Plenty of AI products let you bring your own LoRA, a small add-on file that nudges an image model toward a style or a face. You paste a Hugging Face link, and the service fetches the file and loads it next to the base model.

Think about the process that does the loading. It runs on a cloud machine with an identity. It usually holds storage keys, a Hugging Face token and database details. It sits on an internal network beside job queues and dashboards. And all day long it opens files from strangers.

The repository names (`fal-lora-…`, `fal-ssrf-…`) and the text on the model cards led JFrog to infer that the intended target was fal.ai, a platform that runs AI models for its customers. That is an inference, and JFrog says it has no confirmation that anyone was compromised.

The work came from two accounts. One was created that same day and published about 40 repositories within hours. The other dated from 2023, had a normal-looking history, and added four. Their first model cards went up 164 seconds apart. JFrog cannot tell whether one person ran both or the older account was taken over.

## A file that only looks like numbers

The oldest trick in the set is the pickle. Pickle is a Python file format that can carry instructions as well as data, so loading one can run code. The safer format, safetensors, was designed to hold nothing but numbers. Some of the lab's files were pickles with a `.safetensors` name, a test of whether the loader trusts the label or checks the contents.

The `swap-pkl` commit tests something subtler. A careful service validates a file before loading it. If the file can change between the check and the load, the check was for nothing. The repository's history flips the same filename back and forth between harmless numbers and a pickle to probe for that gap.

When a pickle does load, JFrog found the payloads did a short list of things:

- collected environment variables, which is where services usually keep their keys;
- asked the cloud metadata service, an address inside every cloud machine that hands out the machine's own credentials;
- probed for internal services on the machine and around it;
- sent everything to a single throwaway address on webhook.site.

Other repositories tried to make the service itself fetch internal addresses, including the local ports used by Redis, Consul, Prometheus, Nomad and ComfyUI. Others held deliberately broken safetensors files to see how the parser fails.

There is no patch for this, because it is not a bug in one product. If you load model files you did not make, refuse pickle outright, decide by the file's contents and never by its name, and fetch a pinned revision so the bytes you checked are the bytes you load.

## The same file, inside MVM

MVM is a security layer for AI workloads. It runs a workload behind a boundary its own code cannot reach, and what crosses that boundary is decided on the host, from a signed plan.

Suppose the step that loads a customer's LoRA runs that way, and a loader mistake lets one of these pickles through. The code still runs. MVM does not inspect the file and does not know it is hostile. What changes is what the code can reach.

- **It wants the environment variables. It finds placeholders.** With MVM's [managed secrets](/guides/secrets-and-credentials/), the workload never holds a real key. The host swaps in the real value on the way out, only for the destination that key belongs to. A secret someone typed into an environment variable by hand is still readable.
- **It wants the machine's cloud identity.** The metadata addresses these payloads tried are [refused under every policy](/guides/network-egress-policy/#internal-addresses), and no setting admits them.
- **It wants Redis, Consul and the dashboards on localhost.** Inside the guest, localhost is the guest. The host's own local services are in the same never-reachable class as the metadata service, and a private address elsewhere on your network is reachable only if a grant names it.
- **It wants to send the haul to webhook.site.** The guest has no network card. Every outbound connection is opened by a gate on the host, which denies any destination the operator did not list. The loader does need Hugging Face to fetch files, so that one stays open, and a payload written to leave through a destination you allowed would not be stopped by the list.
- **It wants the next customer's job.** Give each load its own workload and the code sees one model, one job and the folders that plan shares. [Other workloads and the host's files](/security/threat-model/) are on the far side of a hardware virtualization boundary. A broken file that crashes the parser ends that one run.
- **It wants to go unnoticed.** Each refusal is written to a signed audit log with its reason, such as `cloud_metadata`. A model loader that suddenly asks for the metadata service is hard to miss.

That last one matters most for this story. A rehearsal is a series of small probes to learn what answers, and here each one leaves a record.

## Read the history, then decide what a file can reach

JFrog caught this because they looked at more than the final file. Most of us will not read the commit history of every model we load, and next time the rehearsal may happen somewhere private.

Checking files is worth doing, and the swap test exists to beat it. What a file can reach when a check fails is the part you control. In MVM that is a set of [published guarantees](/security/ci-claims/): real keys stay on the host with managed secrets, the metadata service is never reachable, nothing leaves except to places you named, and every refusal is recorded. Each is backed by a named test that runs on every change.

Someone is practising on loaders like yours. Make the practice runs come back empty.

## Sources

- [JFrog Security Research: Hugging Face's commit history exposed an attacker's AI infrastructure testing lab](https://research.jfrog.com/post/hf-commit-history-exposed-an-attackers-ai-infrastructure-testing-lab/)
- [The Hacker News coverage of the JFrog findings](https://thehackernews.com/2026/12/researchers-uncover-40-hugging-face.html)
- [MVM secrets and credentials](/guides/secrets-and-credentials/)
- [MVM network egress policy](/guides/network-egress-policy/)
- [MVM threat model](/security/threat-model/)
- [MVM CI-enforced security claims](/security/ci-claims/)
