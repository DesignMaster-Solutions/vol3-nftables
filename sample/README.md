# Memory samples

Three dumps of the same benign guest: Debian 12 `6.1.0-54-cloud-amd64`, Debian 13 `6.12.115+deb13.1-cloud-amd64`
and Debian 11 `5.10.0-32-cloud-amd64`. The dumps and their ISFs are assets of release v1.0.0 (`fetch.sh` downloads
them and checks every sha256); the uncompressed sha256 are in `expected/nftables-<kernel>.elf.sha256` and the ground
truth the tests compare against is `expected/serial-<kernel>.log` (the `TRUTH` lines).

## What the guest runs

`guest/init` is PID 1 of an Alpine 3.20 userland (plus `kmod`, `nftables` 1.0.9, `util-linux-misc`). It loads
`nf_tables` and the expression modules the rulesets use, all taken from the Debian kernel package by the builder
(a module a kernel builds in, or does not have, is reported as `TRUTH nomodule <name>`). Then, for each of three
network namespaces (`unshare -n`), `guest/ns-run` brings `lo` up, loads `guest/<ns>.nft` with `nft -f`, sends a
little loopback traffic so that some counters are not zero, waits until no packet is in flight, and prints
`nft -a list ruleset` (`TRUTH nft ns=<ns> |<line>`) and the namespace inode (`TRUTH nsinode`). The namespace is kept
alive by a sleeping process. Nothing leaves the guest: `lo` is the only interface.

| Namespace | Ruleset | Role |
|---|---|---|
| ns1 | `guest/ns1.nft`: inet filter (hash set, interval set, ct state, anonymous set, limit, log, jump) and ip nat (dnat, redirect, masquerade, snat) | an ordinary host firewall |
| ns2 | `guest/ns2.nft`: a verdict map opening port 4444, and a priority -200 output chain that drops the traffic of an EDR collector with the comment "telemetry cache" | what an intruder adds (MITRE ATT&CK T1562.004) |
| ns3 | `guest/ns3.nft`: bridge, netdev, arp and ip6 tables; rare meta/ct keys; `meta`/`ct set`; log/limit/NAT options; flag masks; constant and dynamic sets with a timeout | decoder coverage |

Finally `init` prints `ps` and `GUEST_READY_FOR_DUMP`; the builder then dumps the guest memory with QEMU's
`dump-guest-memory`.

## Rebuilding

Requirements: Docker with linux/amd64 emulation. QEMU runs in TCG mode (no KVM); `-cpu max,la57=off` because the
kernel is built with `X86_5LEVEL=y` and Volatility needs 4-level paging in the dump. A few minutes per kernel once
the kernel packages are downloaded.

```
./build_sample.sh        # 6.1, writes work/: nftables-<KVER>.elf, serial-<KVER>.log, isf/linux/<KVER>.json.xz
WORK=$PWD/work-6.12 SUITE=trixie KVER=6.12.115+deb13.1-cloud-amd64 ./build_sample.sh
WORK=$PWD/work-5.10 SUITE=bullseye TOOLS_SUITE=bookworm KVER=5.10.0-32-cloud-amd64 ./build_sample.sh
```

The builder downloads the Debian kernel image (for `vmlinuz` and the modules) and its `-dbg` package (for
`vmlinux` and the debug copies of the modules). nf_tables is a module on Debian, so its types (`nft_table`,
`nft_rule`, `nft_expr_ops`, `nft_set_ext`...) are not in the vmlinux DWARF: the ISF is built with
`dwarf2json linux --elf vmlinux --system-map System.map --elf-types <module.ko>` for `nf_tables.ko` and every
`nft_*.ko`, and the builder stops if a kernel's ISF lacks the types the plugins read. Namespace inodes, counters and
the dump hash change on every rebuild; the tests read them from the serial log.

## Using the plugins on another dump

The ISF needs the nf_tables module types in the same way: run dwarf2json with `--elf-types` for `nf_tables.ko` and
the `nft_*.ko` of that kernel's debug package. Without them the plugins stop with a message that says so.
