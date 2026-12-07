---
title: "Refusals in a flood are counted in aggregate, with a signed gap entry when a count cannot be written"
author: Ari
date: 2026-12-05
branch: docs/v3-mailbox-design
cost: { minutes: 1, tokens: 828 }
id: l-ed34b5fa
scope: repo
status: active
src: agent
touches:
  - specs/contracts/mailbox-v3.md
---

## Decided
Ari accepted on 2026-12-05 that V3 mailbox refusals aggregate by sender, mailbox and reason (at most 256 live keys per mailbox, one overflow key). If a count write fails, the mailbox stops accepting and recovery writes a gap entry. Up to one flush interval of counts can be lost in a crash.

## Tried and ruled out
Recording every refusal durably before returning it: costs a write per refusal and lets a flood exhaust the reserved audit budget.

## Watch out
The candidate 2,048-byte signed audit line is still unmeasured (earlier lines reached about 16.5 KiB).

In the code: specs/contracts/mailbox-v3.md, section on audit events and bounds (commit 953cb6726c).
