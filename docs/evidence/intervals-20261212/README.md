# Aligned port and Ethernet intervals: correction and evidence

A memory-forensics examiner comparing a recovered firewall with its saved configuration needs the actual port
range, not an IP-style prefix that changes the meaning of the evidence.

## Defect and scope

The submitted v1.0.0 decoder treated every aligned power-of-two interval as a prefix. For an `inet_service`
set containing ports 1024 through 2047, it printed `1024/6` instead of `1024-2047`. The same bug turned
`00:00:00:00:04:00-00:00:00:00:07:ff` into `00:00:00:00:04:00/38`.

The correction keeps both endpoints for these two types. Singleton elements still print as single values;
IPv4 and IPv6 prefix formatting is unchanged. Set elements and verdict-map keys use the corrected decoder.
The memory reader and the released memory samples have not changed.

## Native oracle

[native-nft.log](native-nft.log) is the output of **nftables 1.0.9**, run in a disposable Docker network namespace
with `--network none --cap-add NET_ADMIN`; it did not change the host firewall. The userland came from the same
Alpine rootfs used to build the submitted samples (SHA256
`a3eaa514a21b160ea1aa01abbcbaa71c021c6ec966f91e49b1dd3efcd33a0ad0`).
Run [native-check.sh](native-check.sh) after building the sample guest image to repeat this check.

| Native input | v1.0.0 decoder | Corrected decoder / nft 1.0.9 |
|---|---|---|
| ports 1024–2047 | `1024/6` | `1024-2047` |
| all ports | `0/0` | `0-65535` |
| ports 32768–65535 | `32768/1` | `32768-65535` |
| Ethernet 00:00:00:00:04:00–00:00:00:00:07:ff | `00:00:00:00:04:00/38` | `00:00:00:00:04:00-00:00:00:00:07:ff` |

The native run also checks a singleton port and an IPv4 prefix. Unit tests additionally cover IPv6 prefixes,
non-aligned ranges, a verdict map, and the largest individual port.

The reference implementation is [nftables 1.0.9](https://www.netfilter.org/projects/nftables/files/nftables-1.0.9.tar.xz),
archive SHA256 `a3c304cd9ba061239ee0474f9afb938a9bb99d89b960246f66f0c3a0a85e14cd`.
`src/segtree.c:add_interval` checks `DTYPE_F_PREFIX` before creating a prefix. `src/datatype.c` sets that
flag on IPv4, IPv6 and mark, but not on `inet_service` or `ether_addr`.

## Regression and mutation tests

```
.venv/bin/pytest -q tests/test_port_intervals.py
.venv/bin/pytest -q tests
KVER=6.12.115+deb13.1-cloud-amd64 NFT_WORK=$PWD/sample/work-6.12 .venv/bin/pytest -q tests
KVER=5.10.0-32-cloud-amd64 NFT_WORK=$PWD/sample/work-5.10 .venv/bin/pytest -q tests
```

The new test file has 13 cases. Against the original v1.0.0 module it produced **6 failures and 7 passes**;
the corrected module passes all 13. This includes the public `elements()` path for sets and verdict maps,
not only the helper. The full suite passes **41 tests on each of three kernel samples**, with no skips:
[6.1 output](tests-6.1.log), [6.12 output](tests-6.12.log), [5.10 output](tests-5.10.log).
Existing sample comparisons are retained.

A targeted mutmut run on `_interval_text` produced **56 mutants: 55 killed, 1 survived, no timeout**.
The survivor removes the explicit `"big"` argument from `int.to_bytes`; that is already Python 3.11+'s default,
so it is equivalent on the tested Python 3.15 and CI Python 3.12. It is recorded, not counted as killed.
See [mutation-results.txt](mutation-results.txt). The rest of the decoder was not mutation-tested again in this
round; the previous whole-decoder results remain a separate historical measurement.

## Limits

This is native-tool output plus decoder regression evidence, not an incident-response case or a customer
endorsement. The new aligned intervals were not added to the released memory dumps, so this does not claim a
new end-to-end memory capture for those cases. The existing three-kernel memory tests guard the unchanged reader.

Other interval datatypes are outside this port/Ethernet correction. The subsequent
[mark interval correction](../mark-intervals-20261212/README.md) validates simple rbtree mark keys against native
output; it does not add a new memory capture. Interface-name wildcard intervals still require string
reconstruction. This is not a claim that every possible nftables ruleset is supported; the write-up lists the
broader reader and expression limits.
