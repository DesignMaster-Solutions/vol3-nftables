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
    assert text([payload(1, 13, 1), cmp(b"\x05")]) == "@nh,104,8 0x5"  # nft 1.0.9 output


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
    """What the Reader read from the KVER sample (tests/fixtures/, written by tests/fixture_plugins) decodes to the
    lines the guest's `nft -a list ruleset` printed: every expression of the sample, without the image."""
    import json
    import os
    from conftest import KVER, ROOT, nft_truth, nsinodes, same_line
    fx = os.path.join(ROOT, "tests", "fixtures", KVER + ".json")
    by_inode = {ns["netns"]: _unplain(ns) for ns in json.load(open(fx))}
    ids = nsinodes()
    for name, lines in nft_truth().items():
        mem = L.ruleset_lines(by_inode[ids[name]]["tables"])
        assert len(mem) == len(lines) and all(map(same_line, lines, mem)), name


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


FMT_CASES = [  # (dtype, field bytes, text) as nft 1.0.9 prints them
    ("ipv4_addr", b"\xc0\x00\x02\x01", "192.0.2.1"),
    ("ipv6_addr", bytes.fromhex("20010db8000000000000000000000001"), "2001:db8::1"),
    ("inet_service", b"\x01\xbb", "443"),
    ("mark", b"\x2a\x00\x00\x00", "0x0000002a"),
    ("ct_state", b"\x06\x00\x00\x00", "established,related"),
    ("ct_status", b"\x10\x00\x00\x00", "snat"),
    ("ether_addr", bytes.fromhex("02aabbccddee"), "02:aa:bb:cc:dd:ee"),
    ("ether_type", b"\x86\xdd", "ip6"),
    ("ether_type", b"\x81\x00", "8021q"),
    ("ether_type", b"\x88\xcc", "0x88cc"),
    ("uid", b"\xe8\x03\x00\x00", "1000"),
    ("gid", b"\x64\x00\x00\x00", "100"),
    ("iface_index", b"\x02\x00\x00\x00", "2"),
    ("iface_type", b"\x04\x03", "loopback"),
    ("arp_op", b"\x00\x02", "reply"),
]


def test_fmt_value_reads_only_the_field_bytes_of_a_16_byte_register():
    # registers are 16-byte nft_data: bytes after the field are garbage from earlier expressions
    for dtype, b, want in FMT_CASES:
        assert L.fmt_value(dtype, b) == want, dtype
        assert L.fmt_value(dtype, b + b"\xee" * (16 - len(b))) == want, dtype


def test_symbols_outside_nft_tables_print_as_numbers():
    for dtype in ("icmp_type", "icmpv6_type", "pkt_type", "ct_dir", "inet_proto", "nf_proto"):
        assert L.fmt_value(dtype, b"\x63") == "99", dtype
    assert L.fmt_value("arp_op", b"\x00\x63") == "99"
    assert L.fmt_value("nf_proto", b"\x0a") == "ipv6"


def test_integer_field_uses_its_exact_length():
    # payload integer fields arrive cut to the field length (ip ttl, udp length): decimal, as in the serial
    assert L.fmt_value("integer", b"\x00\x00\x00\x00\x00\x00\x01\x00") == "256"


def test_unknown_datatype_prints_hex():
    assert L.fmt_value("type42", b"\x01\x02\x03") == "0x010203"


def test_payload_without_l2_dependency_stays_offset_notation():
    # ether saddr is only named in bridge/netdev or after `meta iiftype ether`
    assert text([payload(0, 6, 6), cmp(bytes.fromhex("020000000001"))], "ip") == "@ll,48,48 0x20000000001"


def test_transport_payload_without_l4_dependency_uses_th():
    assert text([payload(2, 2, 2), cmp(b"\x00\x35")], "inet") == "th dport 53"
    assert text([payload(2, 4, 1), cmp(b"\x07")], "inet") == "@th,32,8 0x7"


def test_unknown_payload_base_and_payload_set_stay_visible():
    assert text([payload(7, 0, 1), cmp(b"\x01")]) == "@b7,0,8 0x1"
    assert text([E("payload", base=1, offset=8, len=1, sreg=4, raw=b"\x01")]) == "[payload 01]"


def _set(**kw):
    s = {"name": "s", "handle": 3, "flags": 0, "ktype": 7, "dtype": 0, "klen": 4, "dlen": 0, "elements": [],
         "udata": b""}
    s.update(kw)
    return s


def test_set_lines_flags_timeout_and_no_handles():
    # text of nftables 1.0.9 for `flags constant`, `flags dynamic,timeout; timeout 1m` (checked in the guest image)
    assert L.set_lines(_set(flags=L.NFT_SET_CONSTANT), False) == ["\tset s {", "\t\ttype ipv4_addr",
                                                                   "\t\tflags constant", "\t}"]
    lines = L.set_lines(_set(flags=L.NFT_SET_EVAL | L.NFT_SET_TIMEOUT, timeout=60000), True)
    assert lines == ["\tset s { # handle 3", "\t\ttype ipv4_addr", "\t\tflags dynamic,timeout", "\t\ttimeout 1m", "\t}"]


def test_gre_protocol_and_unknown_l4_keep_th():
    dep = [E("meta", key=16, len=1, dreg=4), cmp(b"\x2f")]  # meta l4proto gre
    assert text(dep + [payload(2, 2, 2), cmp(b"\x00\x01")], "inet") == "gre protocol 0x0001"
    ospf = [E("meta", key=16, len=1, dreg=4), cmp(b"\x59")]
    assert text(ospf + [payload(2, 2, 2), cmp(b"\x00\x35")], "inet") == "th dport 53"


def test_unknown_datatype_of_a_power_of_two_length_is_hex_too():
    assert L.fmt_value("type42", b"\x01\x02") == "0x0102"
