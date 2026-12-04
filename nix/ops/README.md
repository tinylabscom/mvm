# `ops/` — host-side operational scripts

**Any script that mutates host state lives here**, not in `nix/`,
`devShells`, `shellHook`, or arbitrary places under `scripts/`.

The dividing line is whether the script changes something *outside its
own working directory*: filesystem permissions on system paths, group
membership, network interfaces, firewall rules, systemd units,
`/dev/kvm` accessibility, etc.

| Subdir | Purpose | When to run |
|---|---|---|
| [`permissions/`](permissions/) | One-shot privilege grants — `/dev/kvm` access, group membership. | Once per host, manually, by an administrator. |
| [`hetzner/`](hetzner/) | Upkeep of the self-hosted KVM runner: per-job cleanup and the hourly disk sweep. | `job-cleanup.sh` from CI; the sweep is installed on the box once. |

Every script in `ops/` MUST have a header listing:
- What host state it changes
- Why elevated privileges are required
- Whether it's idempotent

There is no host network setup to script. Workload microVMs boot without a
NIC and their egress leaves over vsock to a per-VM host endpoint, so `mvmctl`
creates no host bridge, TAP device, or firewall rule.

Contributor setup is not here: it is the root `flake.nix` dev shells, or the
package list in the development guide.

Neither `mvmctl` nor a flake output invokes these scripts. A contributor runs
them by hand, except `hetzner/job-cleanup.sh`, which `workspace-shard.yml` runs
on the self-hosted runner.
