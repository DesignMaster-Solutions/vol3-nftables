# Mark intervals: preserve the firewall value an examiner actually compares

A memory-forensics examiner comparing a recovered firewall with its saved configuration needs the correct packet
mark: reversing its bytes points to a different traffic class or verdict-map key.

## Defect and correction

v1.0.1 printed the mark range 0x400 through 0x7ff as `0x00040000/22`; native nftables 1.0.9 prints
`0x00000400/22`. The prefix length was right, but its value was byte-swapped. Singleton and non-aligned interval
keys were affected too. The correction formats simple rbtree mark interval keys in network byte order; ordinary
mark constants, non-interval set keys and map values keep their host-order interpretation.

| Native case | v1.0.1 | Corrected decoder / nft 1.0.9 |
|---|---|---|
| 0x400 through 0x7ff | `0x00040000/22` | `0x00000400/22` |
| singleton 0x12345678 in an interval set | `0x78563412` | `0x12345678` |
| 0x12345678 through 0x12345690 | `0x78563412-0x90563412` | `0x12345678-0x12345690` |
| 0x80000000 through 0xffffffff | `0x00000080/1` | `0x80000000/1` |

The reference implementation is [nftables 1.0.9](https://www.netfilter.org/projects/nftables/files/nftables-1.0.9.tar.xz)
(archive SHA256 `a3c304cd9ba061239ee0474f9afb938a9bb99d89b960246f66f0c3a0a85e14cd`).
`src/segtree.c:get_key_byteorder` explicitly requires big-endian integer interval keys and explains the conversion
before a meta-mark lookup. `src/datatype.c:mark_type` defines ordinary marks as host-endian and permits prefixes.
Thus changing the general mark formatter or the interval arithmetic would be wrong.

## Native comparison and reproducibility

[native-check.sh](native-check.sh) runs nftables 1.0.9 from the existing sample rootfs inside a disposable Docker
container, `--network none --cap-add NET_ADMIN`. It never changes the host firewall. The complete output is
[native-nft.log](native-nft.log), including native set/map declarations and netlink debug words.
The debug words are host-endian u32 renderings, **not a byte-by-byte hexdump**. In this little-endian environment,
interval debug word `00040000` represents bytes `00 00 04 00`; plain mark word `12345678` represents bytes
`78 56 34 12`.

[verify_native.py](verify_native.py) compares decoder results from explicitly constructed key fixtures with that
native output: **10/10 cases match** ([output](native-comparison.log)). Cases include prefix, singleton,
non-aligned range, upper half, full domain, zero, maximum, ordinary key, verdict map and mark-valued map.

From the repository root:

```
# Supply the existing guest image, or import sample/work/rootfs.tar as a temporary image.
NFT_IMAGE=vol3-nftables-guest sh docs/evidence/mark-intervals-20261212/native-check.sh
.venv/bin/python docs/evidence/mark-intervals-20261212/verify_native.py
.venv/bin/pytest -q tests/test_mark_intervals.py tests/test_port_intervals.py
```

The comparison script reads the checked-in native log. To check a new native run, save its complete output over
that log first. Fixture keys and native output validate the decoder; they are not a fresh memory capture.

## Regression and mutation evidence

The ten new regression cases produced **6 failures and 4 passes** with the old decoder
([red output](red.log)); all ten pass after the fix. They also check ordering, an initial zero end sentinel,
map values and ordinary mark keys. The previous thirteen port/address interval cases still pass.

The full suite passes **51 tests on each of the three existing memory samples**, without skips:
[6.1](tests-6.1.log), [6.12](tests-6.12.log), [5.10](tests-5.10.log).

Targeted mutmut on `_interval_value` and `_interval_text`: **68 mutants, 66 killed, 2 equivalent survivors,
no timeout** ([results](mutation-results.txt)). The survivors are:

- `_interval_value` #8: `data[:4]` becomes `data[:5]`. A simple mark key is four bytes, as read using `s["klen"]`
  in `Reader.element`, so both slices are identical in this scope. This is not a claim about malformed keys.
- `_interval_text` #41: removes the explicit `"big"` argument from `int.to_bytes`, which is already its default
  in the supported Python versions (local 3.15, CI 3.12).

Neither survivor is counted as killed. The whole decoder's older mutation totals remain a separate measurement.
The mutation runner now includes the mark regression file so future full runs exercise it too.

## Limits and contest relevance

This correction covers **simple, non-concatenated rbtree mark intervals**. It does not validate mark keys in the
separate `key_end`/pipapo path, interface-name wildcard reconstruction, other host-order interval datatypes,
big-endian kernel dumps, or a new memory sample containing these mark intervals. The unchanged three-kernel
samples guard regressions in the reader; no claim of field deployment or external user validation is made.

This is a functional increment to the already submitted vol3-nftables entry. It addresses usefulness,
completeness and clarity of documentation in the [2026 contest criteria](https://volatilityfoundation.org/volatility-plugin-contest/).
It is not a new entry and does not establish an improved judging score or a prize.
