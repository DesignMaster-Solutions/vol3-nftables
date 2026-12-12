# vol3-nftables: the nftables ruleset from Linux memory (Volatility 3)

A memory-forensics examiner needs to see which ports a recovered firewall allowed before the machine was rebooted.
These two Volatility 3 plugins read the nftables firewall out of a Linux memory image: every table, chain, rule and
set of every network namespace, printed the way `nft -a list ruleset` prints it on the live system, so the result
can be diffed against the expected configuration or another dump. Firewall tampering (MITRE ATT&CK T1562.004:
opening a port, a verdict-map backdoor, a NAT redirect, a high-priority chain that silently drops an EDR's traffic)
lives only in kernel memory and disappears with a reboot or `nft flush ruleset`; the image keeps it.

Entry to the 2026 Volatility Plugin Contest, separate from our vol3-io-uring, vol3-cbpf, vol3-keyring,
vol3-fsnotify, vol3-ipc and vol3-ktls entries.

| Plugin | What it shows |
|---|---|
| `linux.nftables.Ruleset` | One row per line of `nft -a list ruleset`, per network namespace: tables, sets and maps with their elements, chains with type, hook, device, priority (by name, as `nft` prints it) and policy, and every rule with its handle, counters and comment. `--no-handles` prints like `nft list ruleset`; `--netns <inode>` keeps some namespaces. |
| `linux.nftables.Sets` | One row per element of every set and map, anonymous sets included (`{ 22, 443 }` in a rule): namespace, family, table, set, kind (set/map), kernel backend (rhash, hash, rbtree, bitmap, pipapo), type and the element as `nft` prints it (`10.10.0.0/16`, `1000-2000`, `4444 : accept`). An empty set gets one `(empty)` row. |

An expression the decoder does not know is printed raw in its place, as `[name hex-bytes]`; it is never dropped.

## Forensic applications

| What the plugins recover | Why it matters |
|---|---|
| The whole ruleset of every network namespace | Containers and intruders use namespaces nobody lists on the live host; each row carries the namespace inode as in `/proc/<pid>/ns/net`. |
| Rules, chains and NAT added after the last saved configuration | Diff against `/etc/nftables.conf` or a baseline dump: the format is the one of `nft`, line for line. |
| Verdict maps and sets | Backdoor switches (`tcp dport vmap @portmap`) and block/allow lists, element by element. |
| Chain priorities and policies | A `priority -200` output chain with `drop` runs before everything else; a policy changed to `accept` opens the host. |
| Rule comments | Intruders label their rules to look routine ("telemetry cache"); the comment is in kernel memory too. |
| Counters | Which rules actually matched traffic, and how much. |

## Install and run

Requires Volatility 3 (tested with 2.28.2) and an ISF that includes the nf_tables module types (next section). Use
the plugin directory with `-p`:

```
git clone https://github.com/DesignMaster-Solutions/vol3-nftables
vol -p vol3-nftables/plugins -s <isf dir> -f memory.elf linux.nftables.Ruleset
vol -p vol3-nftables/plugins -s <isf dir> -f memory.elf linux.nftables.Ruleset --netns 4026532172 --no-handles
vol -p vol3-nftables/plugins -s <isf dir> -f memory.elf -r json linux.nftables.Sets
```

Or copy `plugins/linux/nftables.py` and `nftables_lib.py` into `volatility3/framework/plugins/linux/`. Real output
on the samples is in [docs/usage.md](docs/usage.md); how it works and what it does not do is in
[docs/writeup.md](docs/writeup.md).

## Building the ISF

nf_tables is a module on Debian and most distributions, so its types (`nft_table`, `nft_rule`, `nft_expr_ops`,
`nft_set_ext`...) are not in the vmlinux DWARF. Build the ISF with the module types added:

```
dwarf2json linux --elf vmlinux --system-map System.map \
  --elf-types nf_tables.ko --elf-types nft_ct.ko --elf-types nft_nat.ko ... > <kernel>.json
```

with `nf_tables.ko` and the `nft_*.ko` of the kernel's debug package (`usr/lib/debug/lib/modules/<kernel>/kernel/
net/netfilter/` in Debian's `linux-image-*-dbg`). `sample/builder/inner.sh` does exactly that. Without these types
the plugins print no rows and say why; they do not guess offsets.

## December 12 correction: aligned port ranges

The submitted v1.0.0 printed ports `1024-2047` as `1024/6`. The correction restores both endpoints for ports and
Ethernet addresses, preserving IPv4/IPv6 prefixes and singleton values. Native nftables 1.0.9 output, regression
tests and mutation results are linked in the [correction report](docs/evidence/intervals-20261212/README.md).
This is a decoder correction; it does not introduce new memory samples or claim field validation.

## December 12 correction: mark interval byte order

The submitted decoder also reversed the value of mark interval keys: `0x00000400/22` became `0x00040000/22`.
The correction covers simple rbtree mark intervals while preserving ordinary mark keys and map values.
[Native comparison, regression results and limits](docs/evidence/mark-intervals-20261212/README.md) are part of
this entry. The new cases use explicit key fixtures, not new memory captures.

## Validation

`sample/` builds a benign guest (Alpine userland, nftables 1.0.9, QEMU) on three Debian kernels, 5.10.0-32,
6.1.0-54 and 6.12.115, with three network namespaces each: a host firewall, what an intruder adds, and a namespace
that covers the rest of the decoder (bridge, netdev, arp, ip6, rare meta/ct keys, meta/ct set, log/limit/NAT options,
flag masks, constant and dynamic sets). Before the dump the guest prints `nft -a list ruleset` of each namespace (see
[sample/README.md](sample/README.md)). The tests compare the plugins with that:

- `tests/test_plugins.py`: every line of `Ruleset` equals the guest's line, in order, for every namespace, with and
  without handles; the only tolerance is that a counter in memory may be greater than or equal to the one printed
  (the guest keeps running until the dump). `Sets` lists every element of every set and map; `--netns`; an ISF
  without the nf_tables types gives a message and no traceback.
- `tests/test_lib.py`: the same rules from what the reader read (JSON fixtures per kernel, no memory image needed),
  plus the decoder's corner cases, each checked against nftables 1.0.9 (its source or its output in the guest
  image).
- `tests/sabotage.py` breaks the memory reader one defect at a time and checks that a test fails;
  `tests/run_mutmut.sh` runs mutation testing on the decoder. Results are in [docs/writeup.md](docs/writeup.md).

```
sample/fetch.sh                      # release samples into sample/work*, sha256 checked
.venv/bin/pytest tests               # 6.1
KVER=6.12.115+deb13.1-cloud-amd64 NFT_WORK=$PWD/sample/work-6.12 .venv/bin/pytest tests
KVER=5.10.0-32-cloud-amd64 NFT_WORK=$PWD/sample/work-5.10 .venv/bin/pytest tests
```

## Troubleshooting

- *"the ISF has no nft_table"*: rebuild the ISF with `--elf-types` (above).
- *"nf_tables is not in the module list"*: no nftables ruleset was ever loaded in that kernel, or the module was
  unloaded. Nothing to read.
- *A rule shows `[name hex]`*: an expression the decoder does not translate (reject, quota, fib, socket...). Its
  position in the rule is right; the bytes are the expression's private data.
- *Unsatisfied symbol table requirement*: the ISF does not match the kernel.

## License

Volatility Software License 1.0 (LICENSE.txt), the license the contest asks for.
