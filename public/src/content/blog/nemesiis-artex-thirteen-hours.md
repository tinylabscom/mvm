---
title: "Thirteen hours — what an AI agent did to 81 government servers the day after the patch"
description: "A day after Microsoft patched NemesIIS, an AI agent planted backdoors on 81 US government servers in under 13 hours. MVM would not have been on those Windows servers. The lesson is in the four steps that followed the bug."
date: 2026-12-14
shareHook: "A patch on Tuesday. An AI agent on Wednesday: 81 US government servers backdoored in under 13 hours. Patching lost the race. What matters is what a server hands over once the bug works."
tags:
  - security
  - incident
  - containment
  - ai-agents
  - patching
heroImage: /blog/nemesiis-artex-thirteen-hours.svg
heroAlt: "A timeline from Microsoft's patch on 8 December to the first exploit attempt at 07:28 UTC on 9 December, the first working web shell at 13:24, and working web shells on 81 US government servers by 02:09 on 10 December."
---

## Tuesday's patch, Wednesday's breach

On Tuesday, December 8, Microsoft shipped a fix for a flaw in the software behind a large share of the world's Windows web servers.

At 07:28 UTC on Wednesday, sensors run by the UK firm Infrawatch saw the first attempt to exploit it.

At 13:24, an attacker's own log recorded its first success: a working backdoor on a city government's server, and attempts on six federal ones.

At 02:09 on Thursday, the same log recorded working backdoors on 81 United States government servers.

Under thirteen hours, first entry to last. According to [Infrawatch's report](https://infrawatch.com/blog/artex-us-government-servers-nemesiis), the victims were 65 government bodies: seven federal agencies, three federal courts, ten state agencies and 45 cities, counties and towns across 24 states. On 31 of those servers the attacker had full system control. Infrawatch's chief executive told [CNN](https://www.cnn.com/2026/12/11/politics/chinese-speaking-hackers-ai-breach-80-us-government-websites) it was "one of the fastest and most widespread intrusions I've seen in my career."

The log also shows who was doing the work. It was mostly not a person.

## One task a minute

The flaw is called NemesIIS, [CVE-2026-142748](https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework/), and it scores 9.8 out of 10. It sits in classic ASP.NET, the part of Microsoft's .NET Framework that turns web pages into running code. A carefully malformed web address could slip the attacker's own code into that step. One request, no password, and the server compiles and runs what a stranger sent it.

Infrawatch says the attacker "almost certainly" drove the campaign with ARTEX, an open-source framework that hands hacking tasks to a large language model, or with a modified copy of it. The log counts at least 928 tasks in those thirteen hours, roughly one a minute. When a target's firewall blocked the public exploit, the tooling tried again: 23 variations, and more than 363 requests at a single stubborn server.

We know all this because the attacker made a mistake of their own. They left a folder on their staging server open to the internet, and Infrawatch read the working files. Some of the notes were in Chinese, which is the whole basis for "Chinese-speaking." No government has publicly attributed the campaign, and the server counts are the attacker's own records, not an independent check of each machine.

## Four steps after the bug

The bug got the agent through the door. What made the campaign a breach was what it could do next. The report describes four things.

1. **It wrote a file that stayed.** On each server it dropped a small hidden page into the website's own folder, a web shell. From then on, the attacker could send a request with the right key and run any command. The 81 servers held 123 of them.
2. **It promoted itself.** On 31 servers it used two freely available tools to climb from the web server's account to the most powerful account on the machine.
3. **It took the keys.** The web shells could pull out the server's session-encryption keys. With those, an attacker can forge a valid login even after the web shell is found and deleted, which is why the advice is to replace the keys, not only to patch.
4. **It read the secrets lying next to the application.** On one county's land-records server, the agent read a configuration file and took the database credentials inside it.

The report does not describe any movement deeper into those networks, or any other stolen data, and CNN could not determine whether there was any. Attempts on at least 1,386 military servers all failed, and the report does not say why.

## The race is lost

For years, the answer to a story like this has been: patch faster.

Infrawatch puts the gap between the patch and the first working access at about 23 hours, and says it was very likely shorter. The firm had already studied 128 AI-assisted intrusions, and those took four days on average. This one reached 65 organizations in half a day.

A city IT department does not test and roll out a .NET update across every server in 23 hours. Many federal agencies do not either. That is not negligence. Changing production systems safely takes longer than a day, and an agent that works through a target a minute does not wait.

Patching still matters, and if you run IIS with ASP.NET, the December 8 update, a search for unexpected `.aspx` files and new machine keys are today's job. But as a strategy, "be patched before the attacker arrives" now means being faster than software. The durable question is the other one. When the bug works, what does the server hand over?

## Where MVM fits, and where it does not

MVM would not have stopped this attack, and the reason is simple. These were Windows servers running Microsoft's web stack. MVM runs Linux workloads. It was never going to be on those machines.

What the campaign shows is the difference between a server that trusts its own software and a boundary that does not. Look at the four steps again. Each one used something the server granted by default. Here is how each default is set for a workload inside MVM.

- **A file that stays.** An MVM workload's root filesystem is read-only, and on the Firecracker backend it is cryptographically sealed, so [a tampered image fails to boot](/security/verified-boot/). Injected code has nowhere on that image to leave a page for later, as long as the application's code lives on the sealed image and only its data sits on a writable volume. Restart the workload and it is the image you built.
- **Promotion.** The workload runs as a non-root user with privilege escalation switched off in the kernel. "No guest binary can elevate to uid 0" is a [security claim MVM tests in CI](/security/ci-claims/) on every change. There is no top account to climb to.
- **Secrets next to the application.** With MVM's [managed secrets](/guides/secrets-and-credentials/), a credential the workload sends to an outside service exists in the guest only as a placeholder. The host swaps in the real value on the way out, for the one destination it belongs to.
- **The rest of the machine.** The guest sees only the folders its plan shares, has no network card, and reaches only the destinations an operator listed. Everything else is on the far side of a hardware virtualization boundary, and every refused connection is written to a signed audit log.

There are limits, and they matter here. Code injected into a running web server can still read whatever that server reads, for as long as it runs. Keys the application uses locally, like the session keys in this story, are in its memory. And a backdoor that answers over the website's own published port is inbound traffic, so a rule on outbound connections does not stop it from replying. MVM narrows what a compromised workload can keep and reach. It does not make a vulnerable application safe to leave unpatched.

## Build for the day the patch is late

The agents will not stay on Windows web servers. The same frameworks are being pointed at whatever is exposed, and a growing share of what is exposed is new: model gateways, agent tools, MCP servers, the software this blog writes about most weeks. Much of it runs on Linux, changes weekly, and has had far less scrutiny than a twenty-year-old Microsoft runtime that still had this in it.

So assume the next one-request bug is in something you run, and that you will hear about it after an agent does. A defense that depends on patching first has already been outrun.

A security boundary does not depend on the calendar. A workload that cannot rewrite its own code, cannot become root, holds placeholders instead of keys, and reaches only what you named is in the same position on the day before a patch as on the day after. In MVM those are [published guarantees](/security/ci-claims/), each backed by a named test that runs on every change. If a test goes missing, the build fails.

Thirteen hours is how long it took. The useful question for anyone running servers is not how to get under that number. It is how to make the number matter less.

*MVM does not run Windows or IIS, and nothing in this post was tested against NemesIIS. The comparison is between architectures, not a claim about what would have happened on the affected servers.*

## Sources

- [Infrawatch: ARTEX NemesIIS campaign compromised 81 U.S. government servers](https://infrawatch.com/blog/artex-us-government-servers-nemesiis)
- [CNN: Chinese-speaking hackers used AI to breach 80 different US government websites in hours](https://www.cnn.com/2026/12/11/politics/chinese-speaking-hackers-ai-breach-80-us-government-websites)
- [Rapid7: NemesIIS (CVE-2026-142748)](https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework/)
- [CERT-EU Security Advisory 2026-024](https://cert.europa.eu/publications/security-advisories/2026-024/)
- [MVM verified boot](/security/verified-boot/)
- [MVM CI-enforced security claims](/security/ci-claims/)
