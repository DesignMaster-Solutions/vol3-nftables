# vol3-nftables: the nftables ruleset from Linux memory (Volatility 3)

Status: in construction for the 2026 Volatility Plugin Contest. Nothing below is claimed until a test on a real
memory sample shows it; this README is updated with each commit.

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
