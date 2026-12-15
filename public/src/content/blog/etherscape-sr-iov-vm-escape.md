---
title: "Etherscape: the safest network card is the one your VM doesn't have"
description: "Intel's Etherscape research turns a guest's SR-IOV network card into a route to the host kernel. How the escape works, why an AI agent's VM is the tenant in that story, and why an MVM guest has no card to attack."
date: 2026-12-14
shareHook: "A rented VM. No stolen password. A few messages to its own network card, and it owns the server. What Intel's Etherscape means for AI agents, and why MVM guests have no card to talk to."
tags:
  - security
  - etherscape
  - microvm
  - attack-surface
  - agent-containment
heroImage: /blog/etherscape-sr-iov-vm-escape.svg
heroAlt: "A guest with an SR-IOV virtual function can send crafted commands to the network card driver in the host kernel. An MVM workload has no NIC: its only path out is vsock to a per-VM host endpoint that checks every flow. Host driver patching remains the host operator's responsibility."
---

A customer rents a virtual machine. Nothing about it is special. No stolen password. No insider. No bug in the hypervisor.

Then the VM starts talking to its own network card in a way the card's driver never expected. A few messages later, the customer is running code in the kernel of the physical server. That is the same server that hosts everyone else.

This is Etherscape, which Intel's INT31 research team [presented at Black Hat Europe](https://www.securityweek.com/intels-etherscape-attack-turns-network-cards-into-a-vm-escape-route/) in London on December 10, 2026. Intel calls it a practical, "hypervisor-agnostic" VM escape. The hypervisor did its job. The attack went around it.

## How a network card becomes an exit

Cloud servers want fast networking, and the fastest path skips the hypervisor. A technology called SR-IOV splits one physical network card into many virtual functions and hands one directly to each VM. Packets travel from guest to hardware with almost nothing in between.

Something still has to manage those slices. That job belongs to a driver in the host kernel, which takes management requests from each VM's slice of the card. Read that sentence again: kernel code on the host, listening to whatever the guest sends.

Etherscape sends it crafted commands. According to Intel's researchers, the result is arbitrary code running with host kernel privileges, past several security mechanisms that were supposed to stop it.

It is not one bug. A follow-up search turned up more than 25 flaws rated high or critical across related drivers. One of them, CVE-2024-23497 in the Linux driver for Intel 800 Series Ethernet, was patched in August 2024. Intel says it worked with partners on fixes before going public, and it is releasing an open-source fuzzer for this class of driver.

Intel also says the same attack surface exists for other hardware handed to guests, such as GPUs and DPUs. The lesson is wider than network cards. Every device a guest can touch directly pulls a host driver into the security boundary.

## Your AI agent is the tenant in this story

Imagine you run compute for a research lab. A scientist asks an AI agent to analyze a dataset. The agent writes some code and runs it. Along the way it reads a paper, a web page and a file someone outside the lab uploaded.

You put that agent in a VM for exactly this reason. You do not know what it read, and you cannot review code it wrote thirty seconds ago.

From the server's point of view, that VM is the anonymous cloud tenant. If it holds a virtual function, one successful prompt injection is an exploit away from the kernel of the machine that holds your data, your credentials and every other workload.

You should patch the driver. But 25 serious flaws from one research sweep says something about the next one. The path stays open between patches.

## MVM guests have no network card to talk to

MVM starts from a different question. Not "is the driver patched?" but "why can the guest reach the driver at all?"

An MVM workload guest has no NIC. No virtual function. No emulated card either. That holds on every workload backend, and for the builder VM that assembles images. Device passthrough is unsupported, so there is no route by which a guest could be handed a slice of a physical card.

The guest's only way out is vsock, to a network endpoint on the host that belongs to that one VM. The host makes the real outbound connections, and the default policy is deny-all: no untrusted workload reaches the network unless policy explicitly admits the flow. The [NIC-less networking guide](/guides/networking/) describes the path, and the [security claim ledger](/security/ci-claims/) lists the tests behind it.

| What Etherscape needs | A VM with SR-IOV | An MVM workload guest |
| --- | --- | --- |
| A virtual function inside the guest | Yes | None |
| A channel to the host's network card driver | Yes, by design | None |
| Outbound network access | Direct to hardware | vsock to a per-VM host endpoint, admitted by policy |

So the agent can be fully compromised and the Etherscape path is still not there. MVM does not detect the exploit. It removes the thing the exploit talks to.

The same reasoning covers the GPU case Intel flags. MVM does not pass a GPU into a guest. A launch that explicitly opts in can have its CUDA and NVML calls forwarded to a host accelerator over vsock, which is a different path from passthrough. See [machine limitations](/guides/machine-limitations/) for the current status.

> **Evidence boundary.** This is an analysis of the architecture, not a test result. Nobody has run Intel's exploit against MVM, and this post does not claim otherwise.

## What this does not cover

- **The host is trusted.** MVM's threat model puts a malicious or compromised host out of scope. If another VM on the same physical server holds a virtual function and the driver is unpatched, that VM can take the server, and MVM guests go with it. On shared infrastructure, ask your provider about its driver patches.
- **vsock is still an interface.** The host endpoint is host code that reads what the guest sends. It is far narrower than a network card's management channel, and its framing and decoding are fuzzed, but it is not nothing. The opt-in GPU path adds a host endpoint of its own.
- **Other platforms can make the same choice.** Any sandbox that never hands a guest a virtual function sits outside Etherscape. In MVM it is not a setting an operator can forget: workload guests are built without a NIC.

## The question to ask of any sandbox

Etherscape will be patched, and then there will be another one. The durable question is simple: if the code inside turns hostile, what can it reach?

List every device the guest can touch. Each one is host kernel code listening to an untrusted program. The shorter the list, the less there is to patch in a hurry.

For an MVM workload guest the list is short. One vsock channel. One host endpoint that checks every flow against the admitted policy. The agent gets the access you signed for, and no hardware to argue with.

## Sources

- [Intel's Etherscape Attack Turns Network Cards Into a VM Escape Route](https://www.securityweek.com/intels-etherscape-attack-turns-network-cards-into-a-vm-escape-route/), SecurityWeek, for the Black Hat Europe talk, CVE-2024-23497 and Intel advisory INTEL-SA-00918.
