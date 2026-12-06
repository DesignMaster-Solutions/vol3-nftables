"""The plugins against the memory sample: every line of `nft -a list ruleset` the guest printed before the dump.

Comparison rule (README, "How the output is checked"): lines must be equal, except the numbers after
`counter packets N bytes M`, where memory may be >= the serial (the guest keeps running between printing the
ruleset and the dump, so counters can only grow)."""

import os
import re

from conftest import needs_sample, nft_truth, nsinodes, ruleset_rows, same_line, sets_rows, vol

pytestmark = needs_sample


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
    want |= {(ns["ns3"], "fixed", "192.0.2.1"), (ns["ns3"], "seen", "(empty)")}  # an empty set still gets a row
    want |= {(ns["ns3"], "marks", e) for e in ("10.0.0.1 : 0x00000001", "10.0.0.2 : 0x00000010")}
    assert got == want


def test_netns_option_keeps_only_that_namespace():
    ns2 = nsinodes()["ns2"]
    rows = vol("linux.nftables.Ruleset", "--netns", str(ns2))
    assert rows and {r["NetNS"] for r in rows} == {ns2}


def test_no_handles_prints_like_nft_list_ruleset():
    ns = nsinodes()
    rows = vol("linux.nftables.Ruleset", "--no-handles")
    for name, lines in nft_truth().items():
        mem = [r["Line"] for r in rows if r["NetNS"] == ns[name]]
        want = [re.sub(r" # handle \d+$", "", x) for x in lines]
        assert len(mem) == len(want) and all(map(same_line, want, mem)), name


def test_isf_without_nf_tables_types_stops_with_a_clear_message(tmp_path):
    """An ISF built from vmlinux alone (no --elf-types for the modules): no rows, no traceback, the reason."""
    import glob
    import json
    import lzma
    import subprocess
    from conftest import ELF, PLUGINS, VOL, WORK
    src = glob.glob(os.path.join(WORK, "isf", "linux", "*.json.xz"))[0]
    isf = json.load(lzma.open(src))
    isf["user_types"] = {k: v for k, v in isf["user_types"].items() if not k.startswith("nft_")}
    out = tmp_path / "isf" / "linux"
    out.mkdir(parents=True)
    with lzma.open(out / os.path.basename(src), "wt") as f:
        json.dump(isf, f)
    (tmp_path / "cache").mkdir()  # vol does not create it
    # own cache: the stripped ISF has the kernel's banner and must not become the one the identifier cache maps it to
    r = subprocess.run([VOL, "-q", "--cache-path", str(tmp_path / "cache"), "-p", PLUGINS, "-s", str(tmp_path / "isf"),
                        "-f", ELF, "linux.nftables.Ruleset"], capture_output=True, text=True)
    assert "Traceback" not in r.stderr
    assert "--elf-types" in r.stderr
    assert r.stdout.strip().splitlines()[-1].startswith("NetNS")  # header only
