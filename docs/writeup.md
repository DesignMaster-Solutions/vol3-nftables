# vol3-nftables: write-up

## Why

nftables is the packet filter of current Linux distributions: Debian 10 and later, RHEL 8 and later, and firewalld's
default backend all program the kernel through `nf_tables`, and `iptables` on those systems is usually the
`iptables-nft` front end writing nftables rules. Changing that ruleset is a standard intrusion step, catalogued by
MITRE ATT&CK as T1562.004 (Impair Defenses: Disable or Modify System Firewall):

- open a port or add an accept rule ahead of the policy (`tcp dport 4444 accept`);
- add a verdict map that turns ports into a backdoor switch (`tcp dport vmap @portmap`);
- add a NAT redirect that sends traffic somewhere else (`dnat to ...`, `redirect to :8080`);
- drop the traffic of an EDR or log collector from a high-priority chain, with a harmless-looking comment.

All of this lives in the kernel, per network namespace, and is gone after a reboot or an `nft flush ruleset`. An
intruder can also run it inside a network namespace nobody lists. A memory image keeps it.

Volatility 3 has `linux.malware.netfilter` (2.28.2), which lists the functions registered on each netfilter hook.
That shows *that* nf_tables is hooked in, not *what* the rules say: the plugin has no reference to `nft_table` or any
nf_tables structure. No Volatility 3 plugin reads the nftables tables, chains, rules or sets (checked on the 2.28.2
tree and with GitHub code and repository search on 2026-12-06). The closest work is the debugger side: pwndbg has a
kernel nftables walker (`pwndbg/aglib/kernel/nftables.py`) for kernel debugging; it runs inside a debugger and
prints each expression as its kernel struct fields, not as the `nft` statement.

## What the plugins show

- `linux.nftables.Ruleset`: every table, chain (type, hook, device, priority, policy), rule and set of every network
  namespace, in the text `nft -a list ruleset` prints, so it can be diffed against the live output, a saved
  configuration or another dump. `--no-handles` prints like `nft list ruleset`; `--netns <inode>` keeps one
  namespace.
- `linux.nftables.Sets`: one row per element of every set and map (including anonymous sets such as
  `{ 22, 443 }`), with the set type, kind and kernel backend (rhash, hash, rbtree, bitmap, pipapo). That is where
  block and allow lists usually live.

An expression the decoder does not know is printed raw, as `[name hex-bytes]`, in its place in the rule. It is never
dropped: a rule that reads `[quota 0a00...] accept` still tells the examiner that something precedes the accept.

## How it reads memory

1. `net_namespace_list` gives every `struct net`; its inode is the number `ls -l /proc/<pid>/ns/net` shows.
2. On the kernels tested, nf_tables keeps its per-namespace data in `net_generic` storage: the slot is
   `net->gen->ptr[nf_tables_net_id]`, and `nf_tables_net_id` is a static variable of the `nf_tables` module, read
   from the module's own symbol table (kallsyms).
3. `nftables_pernet.tables` -> `nft_table` -> `chains` (a base chain is the `chain` member of `nft_base_chain`, with
   `ops.hooknum`, `ops.priority`, `policy`) -> `rules` -> the expressions packed after each `nft_rule`, each starting
   with a pointer to its `nft_expr_ops`. The ops symbol name (`nft_cmp_fast_ops`, `nft_payload_fast_ops`...) tells
   which struct layout follows. The rule comment is the user data after the expressions.
4. Sets: `nft_table.sets` -> `nft_set`; elements are walked by backend (rhash/hash/rbtree/bitmap) and read
   through `nft_set_ext` offsets (key, key end, data, flags).
5. Objects of a pending transaction are skipped by generation mask, as the kernel does
   (`genmask & (1 << gencursor)`). Counters are summed over the per-CPU copies. Set timeouts are converted from
   jiffies with the kernel's own HZ (`tick_nsec`).
6. The decoder (`nftables_lib.py`, no Volatility dependency) turns the expressions back into `nft` statements:
   register tracking, payload offsets to header fields, the dependencies `nft` adds and later hides
   (`meta nfproto`, `meta l4proto`, `meta iiftype`), flag masks, prefixes, priorities by name, the line wrapping of
   set elements, and the symbol tables of nftables 1.0.9 (`src/rule.c`, `src/proto.c`, `src/meta.c`, `src/ct.c`).

Two details that cost time and are worth knowing for any module-based plugin: kernel pointers read from memory are
canonical (`0xffff...`), while symbol addresses from the ISF and from module kallsyms are 48-bit masked, so every
comparison of a pointer with a symbol has to go through the layer's address mask. And nf_tables is a module on
Debian: its types are not in the vmlinux DWARF, so the ISF is built with `dwarf2json --elf-types` for each
nf_tables/nft_* module from the kernel's -dbg package (`sample/builder/inner.sh`).

## Validation

Three Debian kernels (5.10.0-32-cloud-amd64, 6.1.0-54-cloud-amd64, 6.12.115+deb13.1-cloud-amd64), one QEMU guest
each, three network namespaces each:

- ns1: an ordinary host firewall (sets, interval set, ct state, limit, log, jump, NAT table);
- ns2: what an intruder adds (verdict map backdoor, a priority -200 chain that drops an EDR collector's traffic with
  the comment "telemetry cache");
- ns3: decoder coverage (bridge, netdev, arp and ip6 tables, rare meta/ct keys, `meta`/`ct set`, log/limit/NAT
  options, flag masks, constant and dynamic sets with a timeout).

Before the dump the guest prints `nft -a list ruleset` of each namespace on the serial console. The tests compare
the plugin output with those lines, one by one: they must be equal, except the numbers after
`counter packets N bytes M`, where memory may be greater than or equal to the serial (the guest keeps running
between printing and the dump, and counters only grow). All lines of all namespaces match on the three kernels.

The tests themselves are checked: each new test was seen failing before the fix it covers.

- `tests/sabotage.py` plants 15 defects in the memory reader, one at a time, and runs the plugin tests. A
  sabotage either makes a test fail (caught) or leaves the output of every plugin mode byte-identical on that sample
  (equivalent there). Caught: 9 of 9 non-equivalent on 6.1 and on 5.10, 8 of 8 on 6.12 (on 6.12 comparing list heads without
  the address mask does not change the output). Equivalent on all three samples: the
  generation-mask checks (no transaction was pending at dump time), per-CPU counter summing (the guest has one CPU),
  the interval end key (the rbtree backend stores ends as separate elements), the lookup inversion (no `!= @set`
  rule) and reading one byte less of the rule comment (only its terminating NUL is lost).
- `tests/run_mutmut.sh` runs mutmut 3 on the whole decoder (`nftables_lib.py`) against `tests/test_lib.py`: 1934
  mutants killed, 639 survived, 11 timeouts. The survivors in the functions whose result is the printed text
  (`fmt_value`, payload decoding, set declaration lines) were reviewed: what is left are equivalent mutants (an
  internal kind label never printed, a `<=` that cannot differ for the field sizes nft uses) or branches no sample
  reaches (expression and key types the three rulesets do not use).

## December 12 interval correction

The v1.0.0 decoder printed aligned port and Ethernet intervals in prefix notation even though nftables does not
allow that notation for these datatypes. The [correction and native-tool evidence](evidence/intervals-20261212/README.md)
include the before/after, 13 new regression cases and targeted mutation results. The original three-kernel samples
remain unchanged. This is an increment to this contest entry, not an additional entry.

## Limits

- Simple rbtree mark intervals now have native-output/decoder validation (see the
  [mark correction](evidence/mark-intervals-20261212/README.md)); ordinary mark values remain host-order.
  Mark keys in the separate key_end/pipapo path, other host-order interval datatypes and interface-name wildcard
  reconstruction remain unvalidated. No new mark-interval memory capture is included.

- Expressions decoded: payload, cmp, bitwise, byteorder, meta, ct, immediate, lookup (sets, maps, verdict maps),
  counter, log, limit, nat, masq, redir. Every other expression (reject, quota, objref, fib, socket, dynset,
  exthdr, range, queue, numgen, hash, tproxy...) is printed raw. Its presence and position are right; its meaning is
  left to the examiner.
- Not read: flowtables, named stateful objects (counters, quotas, limits as objects), set element timeouts and
  expirations, concatenated set keys beyond their raw bytes, hardware offload state.
- Only nf_tables. Rules loaded through the legacy `x_tables` (`iptables-legacy`) are a different structure.
- The text is the one of nftables 1.0.9 (the guest's version). Other `nft` versions print some statements
  differently; the comparison holds for this version.
- Needs an ISF with the types of the nf_tables modules (see above). Without them the plugins say so and stop;
  they do not guess offsets.
