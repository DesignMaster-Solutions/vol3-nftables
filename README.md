# vol3-nftables: the nftables ruleset from Linux memory (Volatility 3)

Status: in construction for the 2026 Volatility Plugin Contest. Nothing below is claimed until a test on a real
memory sample shows it; this README is updated with each commit.

Verified so far (Debian 6.1.0-54-cloud-amd64, `tests/`): `linux.nftables.Ruleset` prints, for every namespace of
the sample, the same lines as `nft -a list ruleset` run in the guest before the dump (three namespaces; ns3 covers
bridge, netdev, arp and ip6 tables, rare meta/ct keys, meta/ct set, log/limit/NAT options and flag masks);
`linux.nftables.Sets` lists every element of the named and anonymous sets and maps. The same holds on Debian 6.12.115+deb13.1-cloud-amd64 and Debian 11 5.10.0-32-cloud-amd64
(`KVER=<kernel> NFT_WORK=sample/work-<6.12|5.10> pytest tests`).

## How the output is checked

`tests/test_plugins.py` compares each line of the plugin with the line the guest printed (`TRUTH nft` lines of
`sample/expected/serial-*.log`). Lines must be equal, except the numbers after `counter packets N bytes M`: memory
may be greater than or equal to the serial, because the guest keeps running between printing the ruleset and the
dump and counters only grow.

## Scope

nftables is the packet filter of current Linux distributions (Debian 10+, RHEL 8+, firewalld's default backend).
An intruder who opens a port, adds a NAT redirect, or drops the traffic of an EDR agent changes the ruleset in the
kernel, and can flush it again before anyone runs `nft list ruleset`. The rules live in the kernel per network
namespace (`net->nft.tables` -> `nft_table` -> `nft_chain` -> `nft_rule` -> `nft_expr`, plus sets and objects).
Volatility 3's `linux.netfilter` lists the hook functions registered on each hook; no Volatility 3 plugin reads the
nftables tables, chains, rules or sets.

Planned plugins:

- `linux.nftables.Ruleset`: every table, chain (hook, priority, policy), rule (handle, expressions) and set per
  network namespace, printed in the format of `nft list ruleset` so it can be diffed against the live output or a
  saved configuration.
- `linux.nftables.Sets`: set and map elements (addresses, ports, verdicts), the place where block and allow lists
  usually live.
- Expressions the printer cannot decode are shown raw (name and bytes), never dropped.

Validation is against ground truth printed by a benign guest before the dump (`nft list ruleset` and
`nft -a list ruleset` in two network namespaces). Kernels: Debian 5.10, 6.1, 6.12 as in the sibling repos.

## License

Volatility Software License 1.0 (LICENSE.txt), the license the contest asks for.
