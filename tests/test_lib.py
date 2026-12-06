"""Pure decoding tests: expression lists as the reader builds them -> the text `nft` prints."""
import nftables_lib as L


def E(name, **f):
    return {"name": name, "ops": "", "f": {"raw": b"", **f}}


def text(exprs, family="ip"):
    return L.rule_text({"exprs": exprs}, family, {})


def payload(base, off, ln, dreg=4):
    return E("payload", base=base, offset=off, len=ln, dreg=dreg)


def cmp(data, op=L.NFT_CMP_EQ, sreg=4):
    return E("cmp", sreg=sreg, len=len(data), op=op, data=data)


def test_byte_aligned_prefix_loads_only_the_prefix_bytes():
    # `ip saddr 10.0.0.0/8`: nft loads 1 byte of saddr and compares it, no bitwise
    assert text([payload(1, 12, 1), cmp(b"\x0a")]) == "ip saddr 10.0.0.0/8"
    assert text([payload(1, 12, 2), cmp(b"\x0a\x01")]) == "ip saddr 10.1.0.0/16"


def test_unknown_payload_stays_raw_offset_notation():
    assert text([payload(1, 13, 1), cmp(b"\x05")]) == "@nh,104,8 5"


def test_full_address_is_not_a_prefix():
    assert text([payload(1, 16, 4), cmp(b"\xc0\x00\x02\x32")]) == "ip daddr 192.0.2.50"


def test_undecodable_expression_is_kept_raw_never_dropped():
    out = text([E("frobnicate", raw=b"\x01\x02")])
    assert out == "[frobnicate 0102]"


def test_short_ifname_compare_is_a_wildcard():
    meta = E("meta", key=6, len=16, dreg=4)  # NFT_META_IIFNAME
    assert text([meta, cmp(b"eth")]) == 'iifname "eth*"'


def test_prio_offsets():
    # the 6.1 sample only has standard priorities, so a swapped sign survived (Impressora R1002 mutant)
    assert L.prio_text(5, "ip", "input") == "filter + 5"
    assert L.prio_text(-145, "ip", "forward") == "mangle + 5"
    assert L.prio_text(-5, "inet", "input") == "filter - 5"
    assert L.prio_text(25, "ip", "input") == "25"
    assert L.prio_text(-100, "ip", "input") == "-100"  # dstnat only names prerouting/output


def test_prio_reach_is_inclusive_10():
    # nftables 1.0.9 src/rule.c prio2str(): `const int reach = 10; if (abs(prio - std_prio) <= reach)`
    assert L.prio_text(10, "ip", "input") == "filter + 10"
    assert L.prio_text(-10, "ip", "input") == "filter - 10"
    assert L.prio_text(11, "ip", "input") == "11"


def test_prio_names_follow_std_prio_family_hook_compat():
    # bridge: dstnat only on prerouting, out only on output, srcnat only on postrouting, filter anywhere
    assert L.prio_text(-300, "bridge", "prerouting") == "dstnat"
    assert L.prio_text(-300, "bridge", "input") == "-300"
    assert L.prio_text(100, "bridge", "output") == "out"
    assert L.prio_text(100, "bridge", "forward") == "100"
    assert L.prio_text(300, "bridge", "input") == "300"
    assert L.prio_text(-200, "bridge", "forward") == "filter"
    # arp: only filter has a name
    assert L.prio_text(0, "arp", "input") == "filter"
    assert L.prio_text(-150, "arp", "input") == "-150"


def _unplain(o):
    if isinstance(o, dict):
        return bytes.fromhex(o["__bytes__"]) if set(o) == {"__bytes__"} else {k: _unplain(v) for k, v in o.items()}
    if isinstance(o, list):
        return [_unplain(v) for v in o]
    return o


def test_fixture_replays_every_serial_line():
    """What the Reader read from the 6.1 sample (tests/fixtures/, written by tests/fixture_plugins) decodes to the
    exact lines the guest's `nft -a list ruleset` printed: every expression of the sample, without the image."""
    import json
    import os
    from conftest import ROOT, nft_truth, nsinodes
    fx = os.path.join(ROOT, "tests", "fixtures", "6.1.0-54-cloud-amd64.json")
    by_inode = {ns["netns"]: _unplain(ns) for ns in json.load(open(fx))}
    serial = os.path.join(ROOT, "sample", "expected", "serial-6.1.0-54-cloud-amd64.log")
    if os.path.exists(serial):
        ids = nsinodes()
        for name, lines in nft_truth().items():
            assert L.ruleset_lines(by_inode[ids[name]]["tables"]) == lines, name


def test_meta_and_ct_set_statements():
    # text from nftables 1.0.9 for `meta mark set 0x00000007` and `ct mark set meta mark` (sample/guest/ns3.nft)
    imm = E("immediate", dreg=4, dlen=4, data=b"\x07\x00\x00\x00", code=0)
    assert text([imm, E("meta", key=3, len=4, sreg=4)]) == "meta mark set 0x00000007"
    assert text([E("meta", key=3, len=4, dreg=4), E("ct", key=3, len=4, sreg=4)]) == "ct mark set meta mark"


def test_prio_reach_is_ten():
    # nftables src/rule.c prio2str (e4fe22e, 3 Dec 2026): llabs(offset) <= reach, reach = 10
    assert L.prio_text(10, "ip", "input") == "filter + 10"
    assert L.prio_text(-10, "ip", "input") == "filter - 10"
    assert L.prio_text(11, "ip", "input") == "11"
