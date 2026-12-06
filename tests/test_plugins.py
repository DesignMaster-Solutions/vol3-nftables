"""The plugins against the memory sample: every line of `nft -a list ruleset` the guest printed before the dump.

Comparison rule (README, "How the output is checked"): lines must be equal, except the numbers after
`counter packets N bytes M`, where memory may be >= the serial (the guest keeps running between printing the
ruleset and the dump, so counters can only grow)."""
import re

from conftest import needs_sample, nft_truth, nsinodes, ruleset_rows, sets_rows

COUNTER = re.compile(r"counter packets (\d+) bytes (\d+)")
pytestmark = needs_sample


def same_line(truth, mem):
    """True if mem is truth with counters equal or larger."""
    if COUNTER.sub("counter", truth) != COUNTER.sub("counter", mem):
        return False
    return all(int(m) >= int(t) for (t, m) in zip(
        [x for p in COUNTER.findall(truth) for x in p], [x for p in COUNTER.findall(mem) for x in p]))


def test_same_line_rule():
    assert same_line("counter packets 1 bytes 60 drop", "counter packets 3 bytes 180 drop")
    assert not same_line("counter packets 2 bytes 60 drop", "counter packets 1 bytes 60 drop")
    assert not same_line("counter packets 1 bytes 60 drop", "counter packets 1 bytes 60 accept")


def mem_lines(inode):
    return [r["Line"] for r in ruleset_rows() if r["NetNS"] == inode]


def test_ruleset_matches_nft_line_by_line():
    ns = nsinodes()
    truth = nft_truth()
    assert set(truth) == {"ns1", "ns2", "ns3"}
    for name, lines in truth.items():
        mem = mem_lines(ns[name])
        assert len(mem) == len(lines), (name, mem)
        for t, m in zip(lines, mem):
            assert same_line(t, m), (name, t, m)


def test_namespace_without_ruleset_prints_nothing():
    assert mem_lines(nsinodes()["init"]) == []


def test_sets_lists_every_element_of_the_named_sets():
    ns = nsinodes()
    got = {(r["NetNS"], r["Set"], r["Element"]) for r in sets_rows()}
    want = {(ns["ns1"], "blocked", e) for e in ("192.0.2.10", "198.51.100.7", "203.0.113.99")}
    want |= {(ns["ns1"], "admin_nets", e) for e in ("10.10.0.0/16", "172.16.5.0/24")}
    want |= {(ns["ns2"], "portmap", e) for e in ("4444 : accept", "31337 : drop")}
    want |= {(ns["ns1"], "__set0", e) for e in ("22", "443")}  # the anonymous set of `tcp dport { 22, 443 }`
    want |= {(ns["ns3"], "v6nets", e) for e in ("2001:db8::/32", "fe80::1")}
    want |= {(ns["ns3"], "ranges", e) for e in ("1000-2000", "3000")}
    want |= {(ns["ns3"], "macs", e) for e in ("02:00:00:00:00:01", "02:00:00:00:00:02")}
    want |= {(ns["ns3"], "marks", e) for e in ("10.0.0.1 : 0x00000001", "10.0.0.2 : 0x00000010")}
    assert got == want
