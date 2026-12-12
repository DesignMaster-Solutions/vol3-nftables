"""nftables ruleset text from plain data, without Volatility imports (the tests run this on fixtures).

The reader (nftables.py) turns kernel memory into plain dicts: tables, chains, rules as lists of expressions with
their private fields, sets with their elements as bytes. This module prints them the way `nft [-a] list ruleset`
(nftables 1.0.x) does, undoing what nft's linearization did: register tracking (payload/meta/ct loads, bitwise,
cmp, lookup, immediate) and the removal of the protocol dependencies nft adds on its own (`meta nfproto ipv4`
before `ip saddr` in an inet table, `meta l4proto tcp` / `ip protocol tcp` before `tcp dport`). An expression this
printer does not know is printed raw, `[name hex]`, never dropped.

Data model (all ints are plain Python ints, bytes are the kernel's bytes):
  table  {family, name, handle, flags, chains: [chain], sets: [set]}
  chain  {name, handle, base: None | {type, hook, prio, policy, dev}, rules: [rule]}
  rule   {handle, exprs: [expr], udata: bytes}
  expr   {name, ops, f: {fields}}  ops = the kernel's ops symbol name (nft_cmp_fast_ops...), f as read by the reader
  set    {addr, name, handle, flags, ktype, dtype, klen, dlen, size, policy, timeout, gc_int, udata, backend,
          elements: [{key, key_end, data, verdict: (code, chain name) | None, flags}]}
"""
import ipaddress
import struct

# ---- constants (include/uapi/linux/netfilter*.h, nftables' datatype.h) -----------------------------------------

FAMILY = {1: "inet", 2: "ip", 3: "arp", 5: "netdev", 7: "bridge", 10: "ip6"}
HOOKS = {
    "netdev": {0: "ingress", 1: "egress"},
    "arp": {0: "input", 1: "output", 2: "forward"},
}
INET_HOOKS = {0: "prerouting", 1: "input", 2: "forward", 3: "output", 4: "postrouting", 5: "ingress"}

NF_DROP, NF_ACCEPT, NF_STOLEN, NF_QUEUE = 0, 1, 2, 3
VERDICT = {0: "drop", 1: "accept", 2: "stolen", 3: "queue", 4: "repeat", 5: "stop",
           -1: "continue", -2: "break", -3: "jump", -4: "goto", -5: "return"}

NFT_SET_ANONYMOUS, NFT_SET_CONSTANT, NFT_SET_INTERVAL, NFT_SET_MAP = 0x1, 0x2, 0x4, 0x8
NFT_SET_TIMEOUT, NFT_SET_EVAL, NFT_SET_OBJECT, NFT_SET_CONCAT = 0x10, 0x20, 0x40, 0x80
NFT_SET_ELEM_INTERVAL_END, NFT_SET_ELEM_CATCHALL = 0x1, 0x2
NFT_TABLE_F_DORMANT = 0x1
NFT_DATA_VERDICT = 0xFFFFFF00

# nftables datatype ids (src/datatype.h) as kept in set->ktype / set->dtype; concatenations pack 6 bits per field
TYPE_VERDICT, TYPE_INTEGER, TYPE_STRING, TYPE_LLADDR, TYPE_IPADDR, TYPE_IP6ADDR = 1, 4, 5, 6, 7, 8
TYPE_ETHERADDR, TYPE_ETHERTYPE, TYPE_INET_PROTOCOL, TYPE_INET_SERVICE, TYPE_MARK = 9, 10, 12, 13, 19
TYPE_IFINDEX, TYPE_CT_STATE, TYPE_IFNAME = 20, 26, 41
DATATYPES = {
    1: ("verdict", 4), 2: ("nf_proto", 1), 3: ("bitmask", 4), 4: ("integer", 4), 5: ("string", 0),
    6: ("ll_addr", 0), 7: ("ipv4_addr", 4), 8: ("ipv6_addr", 16), 9: ("ether_addr", 6), 10: ("ether_type", 2),
    11: ("arp_op", 2), 12: ("inet_proto", 1), 13: ("inet_service", 2), 14: ("icmp_type", 1), 15: ("tcp_flag", 1),
    18: ("time", 8), 19: ("mark", 4), 20: ("iface_index", 4), 21: ("iface_type", 2), 22: ("realm", 4),
    23: ("classid", 4), 24: ("uid", 4), 25: ("gid", 4), 26: ("ct_state", 4), 27: ("ct_dir", 1),
    28: ("ct_status", 4), 29: ("icmpv6_type", 1), 30: ("ct_label", 16), 31: ("pkt_type", 1),
    32: ("icmp_code", 1), 33: ("icmpv6_code", 1), 34: ("icmpx_code", 1), 35: ("devgroup", 4),
    36: ("dscp", 1), 37: ("ecn", 1), 38: ("fib_addrtype", 4), 39: ("boolean", 1), 40: ("ct_event", 4),
    41: ("ifname", 16), 42: ("igmp_type", 1), 43: ("day", 1), 44: ("hour", 4),
}
TYPE_BITS = 6

PROTOS = {1: "icmp", 2: "igmp", 4: "ipencap", 6: "tcp", 17: "udp", 33: "dccp", 41: "ipv6", 47: "gre", 50: "esp",
          51: "ah", 58: "ipv6-icmp", 89: "ospf", 103: "pim", 112: "vrrp", 132: "sctp", 136: "udplite"}
CT_STATE_BITS = [(1, "invalid"), (2, "established"), (4, "related"), (8, "new"), (64, "untracked")]
CT_STATUS_BITS = [(1, "expected"), (2, "seen-reply"), (4, "assured"), (8, "confirmed"), (16, "snat"),
                  (32, "dnat"), (512, "dying")]
TCP_FLAG_BITS = [(0x01, "fin"), (0x02, "syn"), (0x04, "rst"), (0x08, "psh"), (0x10, "ack"), (0x20, "urg"),
                 (0x40, "ecn"), (0x80, "cwr")]

CMP_OPS = {0: "", 1: "!= ", 2: "< ", 3: "<= ", 4: "> ", 5: ">= "}
NFT_CMP_EQ, NFT_CMP_NEQ = 0, 1
NFT_BITWISE_BOOL = 0

META_KEYS = {0: "length", 1: "protocol", 2: "priority", 3: "mark", 4: "iif", 5: "oif", 6: "iifname",
             7: "oifname", 8: "iiftype", 9: "oiftype", 10: "skuid", 11: "skgid", 12: "nftrace", 13: "rtclassid",
             14: "secmark", 15: "nfproto", 16: "l4proto", 17: "ibrname", 18: "obrname", 19: "pkttype",
             20: "cpu", 21: "iifgroup", 22: "oifgroup", 23: "cgroup", 24: "random", 25: "secpath",
             26: "iifkind", 27: "oifkind", 28: "ibrpvid", 29: "ibrvproto", 30: "time", 31: "day", 32: "hour",
             33: "sdif", 34: "sdifname", 35: "broute"}
META_UNQUALIFIED = {"iif", "oif", "iifname", "oifname", "iifgroup", "oifgroup"}
META_TYPE = {"length": "integer", "protocol": "ether_type", "mark": "mark", "iif": "iface_index",
             "oif": "iface_index", "iifname": "ifname", "oifname": "ifname", "skuid": "uid", "skgid": "gid",
             "nfproto": "nf_proto", "l4proto": "inet_proto", "pkttype": "pkt_type", "cpu": "integer",
             "ibrname": "ifname", "obrname": "ifname", "iifkind": "ifname", "oifkind": "ifname",
             "sdifname": "ifname", "priority": "classid", "iiftype": "iface_type", "oiftype": "iface_type"}
CT_KEYS = {0: "state", 1: "direction", 2: "status", 3: "mark", 4: "secmark", 5: "expiration", 6: "helper",
           7: "l3proto", 8: "saddr", 9: "daddr", 10: "protocol", 11: "proto-src", 12: "proto-dst",
           13: "label", 14: "packets", 15: "bytes", 16: "avgpkt", 17: "zone", 18: "event", 19: "ip saddr",
           20: "ip daddr", 21: "ip6 saddr", 22: "ip6 daddr", 23: "id"}
CT_TYPE = {"state": "ct_state", "status": "ct_status", "mark": "mark", "l3proto": "nf_proto",
           "protocol": "inet_proto", "proto-src": "inet_service", "proto-dst": "inet_service",
           "ip saddr": "ipv4_addr", "ip daddr": "ipv4_addr", "ip6 saddr": "ipv6_addr", "ip6 daddr": "ipv6_addr",
           "direction": "ct_dir", "expiration": "time", "packets": "integer", "bytes": "integer",
           "zone": "integer", "id": "integer"}
NFPROTO = {1: "inet", 2: "ipv4", 3: "arp", 5: "netdev", 7: "bridge", 10: "ipv6"}

# payload: base (0 link, 1 network, 2 transport, 3 inner) and byte offset/len -> (protocol, field, datatype)
NH_IP = {(9, 1): ("protocol", "inet_proto"), (12, 4): ("saddr", "ipv4_addr"), (16, 4): ("daddr", "ipv4_addr"),
         (8, 1): ("ttl", "integer"), (2, 2): ("length", "integer"), (4, 2): ("id", "integer"),
         (1, 1): ("dscp", "integer")}
NH_IP6 = {(6, 1): ("nexthdr", "inet_proto"), (8, 16): ("saddr", "ipv6_addr"), (24, 16): ("daddr", "ipv6_addr"),
          (7, 1): ("hoplimit", "integer"), (4, 2): ("length", "integer")}
NH_ARP = {(0, 2): ("htype", "integer"), (2, 2): ("ptype", "ether_type"), (4, 1): ("hlen", "integer"),
          (5, 1): ("plen", "integer"), (6, 2): ("operation", "arp_op")}
# symbol tables of nftables 1.0.9 (src/proto.c, src/meta.c, src/ct.c): value -> first name listed for it
ICMP_TYPES = {0: "echo-reply", 3: "destination-unreachable", 4: "source-quench", 5: "redirect", 8: "echo-request",
              9: "router-advertisement", 10: "router-solicitation", 11: "time-exceeded", 12: "parameter-problem",
              13: "timestamp-request", 14: "timestamp-reply", 15: "info-request", 16: "info-reply",
              17: "address-mask-request", 18: "address-mask-reply"}
ICMP6_TYPES = {1: "destination-unreachable", 2: "packet-too-big", 3: "time-exceeded", 4: "parameter-problem",
               128: "echo-request", 129: "echo-reply", 130: "mld-listener-query", 131: "mld-listener-report",
               132: "mld-listener-done", 133: "nd-router-solicit", 134: "nd-router-advert",
               135: "nd-neighbor-solicit", 136: "nd-neighbor-advert", 137: "nd-redirect", 138: "router-renumbering",
               141: "ind-neighbor-solicit", 142: "ind-neighbor-advert", 143: "mld2-listener-report"}
ARP_OPS = {1: "request", 2: "reply", 3: "rrequest", 4: "rreply", 8: "inrequest", 9: "inreply", 10: "nak"}
PKT_TYPES = {0: "host", 1: "broadcast", 2: "multicast", 3: "other"}
CT_DIRS = {0: "original", 1: "reply"}
ARPHRD = {1: "ether", 512: "ppp", 768: "ipip", 769: "ipip6", 772: "loopback", 776: "sit", 778: "ipgre"}
BITMASK_TYPES = ("ct_state", "ct_status", "tcp_flag")
L4_IMPLIES_L3 = {"icmp": "ip", "ipv6-icmp": "ip6"}
HEADER_NAME = {"ipv6-icmp": "icmpv6"}
TH = {
    "tcp": {(0, 2): ("sport", "inet_service"), (2, 2): ("dport", "inet_service"), (4, 4): ("sequence", "integer"),
            (8, 4): ("ackseq", "integer"), (13, 1): ("flags", "tcp_flag"), (14, 2): ("window", "integer"),
            (16, 2): ("checksum", "integer"), (18, 2): ("urgptr", "integer")},
    "udp": {(0, 2): ("sport", "inet_service"), (2, 2): ("dport", "inet_service"), (4, 2): ("length", "integer"),
            (6, 2): ("checksum", "integer")},
    "udplite": {(0, 2): ("sport", "inet_service"), (2, 2): ("dport", "inet_service")},
    "sctp": {(0, 2): ("sport", "inet_service"), (2, 2): ("dport", "inet_service")},
    "dccp": {(0, 2): ("sport", "inet_service"), (2, 2): ("dport", "inet_service")},
    "gre": {(2, 2): ("protocol", "ether_type")},
    "icmp": {(0, 1): ("type", "icmp_type"), (1, 1): ("code", "integer")},
    "ipv6-icmp": {(0, 1): ("type", "icmpv6_type"), (1, 1): ("code", "integer")},
    "th": {(0, 2): ("sport", "inet_service"), (2, 2): ("dport", "inet_service")},
}
LL_ETHER = {(0, 6): ("daddr", "ether_addr"), (6, 6): ("saddr", "ether_addr"), (12, 2): ("type", "ether_type")}
PAYLOAD_BASE = {0: "ll", 1: "nh", 2: "th", 3: "ih"}


# ---- value formatting ------------------------------------------------------------------------------------------

def _int_be(b):
    return int.from_bytes(b, "big")


def _int_le(b):
    return int.from_bytes(b, "little")


def bits_names(value, table):
    names = [n for bit, n in table if value & bit]
    rest = value & ~sum(bit for bit, _ in table)
    if rest:
        names.append("0x%x" % rest)
    return ",".join(names) if names else "0x0"


def ifname(b):
    s = b.split(b"\0", 1)[0].decode("latin-1")
    return '"%s"' % s


def fmt_value(dtype, b):
    """Text nft prints for a constant of datatype name `dtype` held in the register bytes `b`."""
    if dtype == "ipv4_addr":
        return str(ipaddress.IPv4Address(bytes(b[:4])))
    if dtype == "ipv6_addr":
        return str(ipaddress.IPv6Address(bytes(b[:16])))
    if dtype == "inet_service":
        return str(_int_be(b[:2]))
    if dtype == "inet_proto":
        return PROTOS.get(b[0], str(b[0]))
    if dtype == "nf_proto":
        return NFPROTO.get(b[0], str(b[0]))
    if dtype == "ifname":
        return ifname(b)
    if dtype == "mark":
        return "0x%08x" % _int_le(b[:4])
    if dtype == "ct_state":
        return bits_names(_int_le(b[:4]), CT_STATE_BITS)
    if dtype == "ct_status":
        return bits_names(_int_le(b[:4]), CT_STATUS_BITS)
    if dtype == "tcp_flag":
        return bits_names(b[0], TCP_FLAG_BITS)
    if dtype == "icmp_type":
        return ICMP_TYPES.get(b[0], str(b[0]))
    if dtype == "icmpv6_type":
        return ICMP6_TYPES.get(b[0], str(b[0]))
    if dtype == "pkt_type":
        return PKT_TYPES.get(b[0], str(b[0]))
    if dtype == "ct_dir":
        return CT_DIRS.get(b[0], str(b[0]))
    if dtype == "arp_op":
        return ARP_OPS.get(_int_be(b[:2]), str(_int_be(b[:2])))
    if dtype == "iface_type":  # meta iiftype is host order
        return ARPHRD.get(_int_le(b[:2]), "0x%04x" % _int_le(b[:2]))
    if dtype == "ether_addr":
        return ":".join("%02x" % x for x in b[:6])
    if dtype == "ether_type":
        et = _int_be(b[:2])
        return {0x0800: "ip", 0x86dd: "ip6", 0x0806: "arp", 0x8100: "8021q"}.get(et, "0x%04x" % et)
    if dtype in ("uid", "gid", "iface_index"):
        return str(_int_le(b[:4]))
    if dtype == "raw_payload":  # nft 1.0.9: `@nh,104,8 0x5`, hex without leading zeros
        return "0x%x" % _int_be(b)
    if dtype == "integer" and len(b) in (1, 2, 4, 8):
        return str(_int_be(b))  # payload fields are network order
    return "0x" + bytes(b).hex()


def datatype_name(t):
    """'type' text of a set key/data: concatenations are packed 6 bits per field, first field in the high bits."""
    fields = []
    while t:
        fields.append(t & ((1 << TYPE_BITS) - 1))
        t >>= TYPE_BITS
    if len(fields) <= 1:
        return DATATYPES.get(t if not fields else fields[0], ("type%d" % (fields[0] if fields else 0), 0))[0]
    return " . ".join(DATATYPES.get(f, ("type%d" % f, 0))[0] for f in reversed(fields))


def _field_types(t):
    fields = []
    while t:
        fields.append(t & ((1 << TYPE_BITS) - 1))
        t >>= TYPE_BITS
    return [DATATYPES.get(f, ("integer", 4)) for f in reversed(fields)] or [("integer", 4)]


def fmt_key(ktype, b):
    """A set element key (or map data) of datatype id `ktype`, concatenation fields aligned to 4 bytes."""
    fields = _field_types(ktype)
    if len(fields) == 1:
        return fmt_value(fields[0][0], b)
    out, off = [], 0
    for name, size in fields:
        size = size or 4
        out.append(fmt_value(name, b[off:off + size]))
        off += (size + 3) & ~3
    return " . ".join(out)


def fmt_verdict(code, chain=None):
    if code >= 0x80000000:
        code -= 1 << 32
    name = VERDICT.get(code & 0xFF if code >= 0 else code, "verdict(%d)" % code)
    if code >= 0 and code >> 16:  # NF_QUEUE with a queue number, NF_DROP with an errno: keep them visible
        name = "%s(0x%x)" % (name, code)
    if code in (-3, -4):
        return "%s %s" % (name, chain or "?")
    return name


def calculate_delim(dtype_id, count, anonymous):
    """nftables' calculate_delim(): set elements per line before wrapping (src/expression.c)."""
    newline = ",\n\t\t\t     "
    if anonymous:
        return ", ", count
    t = dtype_id
    if t in (2, 4, 11, 12, 13, 15, 16, 19, 20, 23, 24, 25, 27):
        return (", ", count) if count < 16 else (newline, 0)
    if t in (7, 26, 40, 41, 47):
        return (", ", count) if count < 2 else (newline, 0)
    return newline, count


def _prefix_len(mask):
    """Prefix length if `mask` (bytes) is a run of 1-bits from the top, else None."""
    v, n = _int_be(mask), len(mask) * 8
    plen = n - (((~v) & ((1 << n) - 1)).bit_length())
    return plen if v == (((1 << plen) - 1) << (n - plen)) else None


def _range_to_prefix(start, end_excl):
    """start/end (bytes, end exclusive as the kernel keeps an interval) -> 'a/len' or 'a-b' text pieces."""
    n = len(start) * 8
    a, b = _int_be(start), _int_be(end_excl) if end_excl is not None else (1 << n)
    size = b - a
    if size > 0 and size & (size - 1) == 0 and a % size == 0:
        return "prefix", n - (size.bit_length() - 1)
    return "range", (b - 1).to_bytes(len(start), "big")


def set_elements_text(s):
    """'a, b, c' text of a set's elements as nft prints them inside { }."""
    anonymous = bool(s["flags"] & NFT_SET_ANONYMOUS)
    dtype_id = s["ktype"] if s["ktype"] < 64 else 0
    out, count, d = [], 0, ""
    for text in elements(s):
        out.append(d + text)
        count += 1
        d, count = calculate_delim(dtype_id, count, anonymous)
    return "".join(out)


def elements(s):
    """Element texts in nft's order: sorted by key; intervals rebuilt from start/end pairs; maps 'k : v'."""
    els = [e for e in s["elements"] if not e.get("flags", 0) & NFT_SET_ELEM_CATCHALL]
    is_map = bool(s["flags"] & NFT_SET_MAP)
    keytype = _field_types(s["ktype"])
    out = []
    if s["flags"] & NFT_SET_INTERVAL and len(keytype) == 1 and not any(e.get("key_end") for e in els):
        # rbtree: a start element and an end element (INTERVAL_END flag) per interval, end key exclusive
        ordered = sorted(els, key=lambda e: (_int_be(e["key"]), not e.get("flags", 0) & NFT_SET_ELEM_INTERVAL_END))
        i = 0
        while i < len(ordered):
            e = ordered[i]
            if e.get("flags", 0) & NFT_SET_ELEM_INTERVAL_END:
                i += 1
                continue
            end = None
            if i + 1 < len(ordered) and ordered[i + 1].get("flags", 0) & NFT_SET_ELEM_INTERVAL_END:
                end = ordered[i + 1]["key"]
                i += 1
            i += 1
            out.append((_int_be(e["key"]), _interval_text(keytype[0][0], e["key"], end), e))
    elif els and any(e.get("key_end") for e in els):  # pipapo keeps start and inclusive end in one element
        for e in els:
            k, ke = e["key"], e["key_end"]
            txt = fmt_key(s["ktype"], k) if k == ke else "%s-%s" % (fmt_key(s["ktype"], k), fmt_key(s["ktype"], ke))
            out.append((_int_be(k), txt, e))
    else:
        for e in els:
            key = e["key"][:s["klen"]]
            out.append((_sort_key(keytype, key), fmt_key(s["ktype"], key), e))
        out.sort(key=lambda x: x[0])
    texts = []
    for _, txt, e in out:
        if is_map:
            txt += " : " + map_data_text(s, e)
        texts.append(txt)
    return texts


def _sort_key(keytype, key):
    if len(keytype) == 1 and keytype[0][0] in ("mark", "uid", "gid", "iface_index", "ct_state", "ct_status"):
        return _int_le(key)
    return _int_be(key)


def _interval_value(dtype, data):
    # nft converts integer interval keys to network order (segtree.c:get_key_byteorder).
    # Plain mark keys and map values still use fmt_value's host-order interpretation.
    if dtype == "mark":
        return "0x%08x" % _int_be(data[:4])
    return fmt_value(dtype, data)


def _interval_text(dtype, start, end_excl):
    kind, v = _range_to_prefix(start, end_excl)
    if kind == "prefix":
        if v == len(start) * 8:
            return _interval_value(dtype, start)
        if dtype not in ("inet_service", "ether_addr"):
            return "%s/%d" % (_interval_value(dtype, start), v)
        # Neither type has DTYPE_F_PREFIX in nftables 1.0.9.
        # Numeric ports and Ethernet addresses retain both endpoints.
        limit = _int_be(end_excl) if end_excl is not None else (1 << (len(start) * 8))
        v = (limit - 1).to_bytes(len(start), "big")
    return "%s-%s" % (_interval_value(dtype, start), _interval_value(dtype, v))


def map_data_text(s, e):
    if e.get("verdict") is not None:
        return fmt_verdict(*e["verdict"])
    if e.get("data") is None:
        return "?"
    return fmt_key(s["dtype"], e["data"][:s["dlen"]])


# ---- expression -> statement text (nft's netlink_delinearize, for the common expressions) ---------------------

class Sel:
    """What a register holds: a selector (payload/meta/ct field) or a constant."""

    def __init__(self, kind, text, dtype, length, value=None, mask=None, xor=None):
        self.kind, self.text, self.dtype, self.len = kind, text, dtype, length
        self.value, self.mask, self.xor = value, mask, xor


def _udata_comment(udata, ctype=0):
    """NFTNL_UDATA_*_COMMENT (TLV: type u8, len u8, value with its NUL) from rule/set user data."""
    off = 0
    while off + 2 <= len(udata):
        t, n = udata[off], udata[off + 1]
        if t == ctype:
            return udata[off + 2:off + 2 + n].split(b"\0", 1)[0].decode("utf-8", "replace")
        off += 2 + n
    return None


class RuleText:
    """Turns one rule's expressions into nft statements."""

    def __init__(self, family, sets_by_addr):
        self.family = family
        self.sets = sets_by_addr
        self.regs = {}
        self.stmts = []         # [text or None]
        self.deps = {}          # 'l3'|'l4' -> index in stmts of a removable dependency
        self.l3 = {"ip": "ip", "ip6": "ip6", "arp": "arp"}.get(family)
        self.l4 = None
        self.l2 = "ether" if family in ("bridge", "netdev") else None

    def raw(self, e):
        self.stmts.append("[%s %s]" % (e["name"], e["f"].get("raw", b"").hex()))

    def run(self, exprs):
        for e in exprs:
            fn = getattr(self, "x_" + e["name"], None)
            try:
                if fn is None or fn(e) is False:
                    self.raw(e)
            except (KeyError, IndexError, ValueError, TypeError, struct.error):
                self.raw(e)
        return " ".join(s for s in self.stmts if s)

    # loads
    def x_payload(self, e):
        f = e["f"]
        if "sreg" in f:  # payload set (mangle): printed raw
            return False
        base, off, ln = f["base"], f["offset"], f["len"]
        sel = None
        if base == 1:
            self._use_dep("l3")
            l3 = self.l3
            table = {"ip": NH_IP, "ip6": NH_IP6, "arp": NH_ARP}.get(l3)
            if table and (off, ln) in table:
                name, dt = table[(off, ln)]
                sel = Sel("payload", "%s %s" % (l3, name), dt, ln)
            elif table:
                # byte-aligned prefix (ip saddr 10.0.0.0/8): nft loads only the prefix bytes of the address
                for (foff, flen), (name, dt) in table.items():
                    if foff == off and dt.endswith("_addr") and ln < flen:
                        sel = Sel("payload", "%s %s" % (l3, name), dt, flen,
                                  mask=b"\xff" * ln + b"\0" * (flen - ln), xor=b"\0" * flen)
        elif base == 2:
            self._use_dep("l4")
            if L4_IMPLIES_L3.get(self.l4) == self.deps.get("l3", (0, None))[1]:
                self._use_dep("l3")  # icmp implies ipv4: nft drops the meta nfproto ipv4 it added for it
            proto = self.l4 if self.l4 in TH else "th"  # nft 1.0.9: `meta l4proto ospf th dport 53` -> th dport 53
            table = TH[proto]
            if (off, ln) in table:
                name, dt = table[(off, ln)]
                sel = Sel("payload", "%s %s" % (HEADER_NAME.get(proto, proto), name), dt, ln)
        elif base == 0 and (self._use_dep("l2") or self.l2 == "ether") and (off, ln) in LL_ETHER:
            name, dt = LL_ETHER[(off, ln)]
            sel = Sel("payload", "ether %s" % name, dt, ln)
        if sel is None:
            sel = Sel("payload", "@%s,%d,%d" % (PAYLOAD_BASE.get(base, "b%d" % base), off * 8, ln * 8),
                      "raw_payload", ln)
        self.regs[f["dreg"]] = sel

    def x_meta(self, e):
        f = e["f"]
        key = META_KEYS.get(f["key"], "key%d" % f["key"])
        text = key if key in META_UNQUALIFIED else "meta " + key
        if "dreg" not in f:
            return self._set_stmt(text, META_TYPE.get(key, "integer"), f.get("sreg"))
        self.regs[f["dreg"]] = Sel("meta", text, META_TYPE.get(key, "integer"), f.get("len", 4))  # 5.10 stores no len

    def _set_stmt(self, text, dtype, sreg):
        """`meta mark set <src>` / `ct mark set <src>`: the source register holds a constant or a selector."""
        src = self.regs.get(sreg)
        if src is None:
            return False
        self.stmts.append("%s set %s" % (text, fmt_value(dtype, src.value) if src.kind == "const" else src.text))

    def x_ct(self, e):
        f = e["f"]
        key = CT_KEYS.get(f["key"], "key%d" % f["key"])
        if "dreg" not in f:
            return self._set_stmt("ct " + key, CT_TYPE.get(key, "integer"), f.get("sreg"))
        direction = {0: "original ", 1: "reply "}.get(f.get("dir"), "") if f.get("dir") is not None and \
            f["key"] in (7, 8, 9, 10, 11, 12, 14, 15, 16, 19, 20, 21, 22, 17) else ""
        self.regs[f["dreg"]] = Sel("ct", "ct %s%s" % (direction, key), CT_TYPE.get(key, "integer"), f.get("len", 4))

    def x_bitwise(self, e):
        f = e["f"]
        if f.get("op", NFT_BITWISE_BOOL) != NFT_BITWISE_BOOL:
            return False
        src = self.regs.get(f["sreg"])
        if src is None or src.kind == "const":
            return False
        ln = f.get("len", src.len)
        self.regs[f["dreg"]] = Sel(src.kind, src.text, src.dtype, src.len,
                                   mask=bytes(f["mask"][:ln]), xor=bytes(f["xor"][:ln]))

    def x_byteorder(self, e):
        """hton/ntoh before a < or > on a host-order key: the selector is unchanged for printing."""
        f = e["f"]
        src = self.regs.get(f["sreg"])
        if src is None:
            return False
        self.regs[f["dreg"]] = src

    def x_immediate(self, e):
        f = e["f"]
        if f["dreg"] == 0:
            self.stmts.append(fmt_verdict(f["code"], f.get("chain")))
        else:
            self.regs[f["dreg"]] = Sel("const", None, None, f["dlen"], value=bytes(f["data"][:f["dlen"]]))

    # matches
    def x_cmp(self, e):
        f = e["f"]
        sel = self.regs.get(f["sreg"])
        if sel is None or sel.kind == "const":
            return False
        op, data = f["op"], bytes(f["data"][:f["len"]])
        if sel.mask is not None:
            data += b"\0" * (sel.len - len(data))  # a prefix load compares fewer bytes than the field
            self.stmts.append(self._masked(sel, op, data))
            return
        if sel.text in ("meta nfproto",) and op == NFT_CMP_EQ:
            self._dep("l3", {2: "ip", 10: "ip6"}.get(data[0]), "%s %s" % (sel.text, fmt_value(sel.dtype, data)))
            return
        if sel.text == "meta iiftype" and op == NFT_CMP_EQ:
            self._dep("l2", fmt_value(sel.dtype, data), "%s %s" % (sel.text, fmt_value(sel.dtype, data)))
            return
        if sel.text in ("meta l4proto", "ip protocol", "ip6 nexthdr") and op == NFT_CMP_EQ:
            self._dep("l4", PROTOS.get(data[0]), "%s %s" % (sel.text, fmt_value(sel.dtype, data)))
            return
        self.stmts.append("%s %s%s" % (sel.text, CMP_OPS.get(op, "?%d " % op), self._value(sel, data)))

    def _value(self, sel, data):
        if sel.dtype == "ifname" and len(data) < 16 and b"\0" not in data:
            return '"%s*"' % data.decode("latin-1")  # a cmp shorter than IFNAMSIZ without NUL is a wildcard
        return fmt_value(sel.dtype, data)

    def _masked(self, sel, op, data):
        mask, xor = sel.mask, sel.xor
        if not any(xor) and sel.dtype in BITMASK_TYPES and op in (NFT_CMP_EQ, NFT_CMP_NEQ) and data != mask:
            # nftables 1.0.9 relational_binop_postprocess(): flag list, negated flag list, or value / mask
            if not any(data):
                return "%s %s%s" % (sel.text, "" if op == NFT_CMP_NEQ else "! ", fmt_value(sel.dtype, mask))
            return "%s %s%s / %s" % (sel.text, "!= " if op == NFT_CMP_NEQ else "", fmt_value(sel.dtype, data),
                                     fmt_value(sel.dtype, mask))
        if not any(xor):
            plen = _prefix_len(mask)
            if plen is not None and op in (NFT_CMP_EQ, NFT_CMP_NEQ):
                return "%s %s%s/%d" % (sel.text, CMP_OPS[op], fmt_value(sel.dtype, data), plen)
        text = "%s & %s" % (sel.text, fmt_value(sel.dtype, mask))
        if any(xor):
            text += " ^ %s" % fmt_value(sel.dtype, xor)
        return "%s %s%s" % (text, "== " if op == NFT_CMP_EQ else CMP_OPS.get(op, "?"), fmt_value(sel.dtype, data))

    def _dep(self, layer, proto, text):
        self.stmts.append(text)
        if proto:
            self.deps[layer] = (len(self.stmts) - 1, proto)

    def _use_dep(self, layer):
        if layer in self.deps:
            idx, proto = self.deps.pop(layer)
            self.stmts[idx] = None
            setattr(self, layer, proto)

    def x_lookup(self, e):
        f = e["f"]
        sel = self.regs.get(f["sreg"])
        s = self.sets.get(f["set"])
        if sel is None or s is None:
            return False
        anonymous = s["flags"] & NFT_SET_ANONYMOUS
        target = "{ %s }" % set_elements_text(s) if anonymous else "@" + s["name"]
        neg = "!= " if f.get("invert") else ""
        if f.get("dreg") is not None and f["dreg"] == 0 and s["flags"] & NFT_SET_MAP:
            self.stmts.append("%s vmap %s" % (sel.text, target))
        elif s["flags"] & NFT_SET_MAP and f.get("dreg") is not None:
            self.regs[f["dreg"]] = Sel("map", "%s map %s" % (sel.text, target), datatype_name(s["dtype"]), s["dlen"])
        else:
            self.stmts.append("%s %s%s" % (sel.text, neg, target))

    # statements
    def x_counter(self, e):
        self.stmts.append("counter packets %d bytes %d" % (e["f"]["packets"], e["f"]["bytes"]))

    def x_log(self, e):
        f = e["f"]
        out = ["log"]
        if f.get("prefix") is not None:
            out.append('prefix "%s"' % f["prefix"])
        if f["type"] == 0:  # NF_LOG_TYPE_LOG
            if f["level"] != 4:
                out.append("level %s" % ["emerg", "alert", "crit", "err", "warn", "notice", "info", "debug",
                                         "audit"][f["level"]] if f["level"] <= 8 else "level %d" % f["level"])
            flags = f.get("logflags", 0)
            if flags & 0x0F == 0x0F:
                out.append("flags all")
            else:
                for bit, name in ((1, "tcp sequence"), (2, "tcp options"), (4, "ip options"), (8, "skuid"),
                                  (0x20, "ether")):
                    if flags & bit:
                        out.append("flags " + name)
        else:
            out.append("group %d" % f["group"])
            if f.get("snaplen"):
                out.append("snaplen %d" % f["snaplen"])
            if f.get("qthreshold"):
                out.append("queue-threshold %d" % f["qthreshold"])
        self.stmts.append(" ".join(out))

    def x_limit(self, e):
        f = e["f"]
        unit = {1: "second", 60: "minute", 3600: "hour", 86400: "day", 604800: "week"}.get(
            f["nsecs"] // 1000000000, "%ds" % (f["nsecs"] // 1000000000))
        over = "over " if f.get("invert") else ""
        if f["bytes"]:
            rate, ru = _bytes_unit(f["rate"])
            text = "limit rate %s%d %s/%s" % (over, rate, ru, unit)
            if f["burst"]:
                b, bu = _bytes_unit(f["burst"])
                text += " burst %d %s" % (b, bu)
        else:
            text = "limit rate %s%d/%s burst %d packets" % (over, f["rate"], unit, f["burst"])
        self.stmts.append(text)

    def _reg_value(self, reg, dtype):
        v = self.regs.get(reg)
        if v is None or v.value is None:
            raise KeyError(reg)
        return fmt_value(dtype, v.value)

    def _nat_target(self, f, addr_type):
        addr = ""
        if f.get("sreg_addr_min"):
            addr = self._reg_value(f["sreg_addr_min"], addr_type)
            if f.get("sreg_addr_max") and f["sreg_addr_max"] != f["sreg_addr_min"]:
                addr += "-" + self._reg_value(f["sreg_addr_max"], addr_type)
            if addr_type == "ipv6_addr":
                addr = "[%s]" % addr
        port = ""
        if f.get("sreg_proto_min"):
            port = ":" + self._reg_value(f["sreg_proto_min"], "inet_service")
            if f.get("sreg_proto_max") and f["sreg_proto_max"] != f["sreg_proto_min"]:
                port += "-" + self._reg_value(f["sreg_proto_max"], "inet_service")
        return addr + port

    def x_nat(self, e):
        f = e["f"]
        kind = {0: "snat", 1: "dnat"}.get(f["type"])
        if kind is None:
            return False
        fam = NFPROTO.get(f["family"], "")
        addr_type = "ipv6_addr" if f["family"] == 10 else "ipv4_addr"
        text = kind
        if self.family == "inet" and f.get("sreg_addr_min"):
            text += " " + {"ipv4": "ip", "ipv6": "ip6"}.get(fam, fam)
        target = self._nat_target(f, addr_type)
        if target:
            text += " to " + target
        self.stmts.append(text + _nat_flags(f.get("flags", 0)))

    def x_masq(self, e):
        f = e["f"]
        text = "masquerade"
        target = self._nat_target(f, "ipv4_addr")
        if target:
            text += " to " + target
        self.stmts.append(text + _nat_flags(f.get("flags", 0)))

    def x_redir(self, e):
        f = e["f"]
        text = "redirect"
        target = self._nat_target(f, "ipv4_addr")
        if target:
            text += " to " + target
        self.stmts.append(text + _nat_flags(f.get("flags", 0)))


def _nat_flags(flags):
    out = []
    if flags & 0x04:
        out.append("random")
    if flags & 0x10:
        out.append("fully-random")
    if flags & 0x08:
        out.append("persistent")
    return " " + ",".join(out) if out else ""


def _bytes_unit(n):
    for unit, div in (("mbytes", 1 << 20), ("kbytes", 1 << 10)):
        if n >= div and n % div == 0:
            return n // div, unit
    return n, "bytes"


def rule_text(rule, family, sets_by_addr):
    text = RuleText(family, sets_by_addr).run(rule["exprs"])
    comment = _udata_comment(rule.get("udata") or b"")
    if comment is not None:
        text += ' comment "%s"' % comment
    return text


# ---- chains, sets, tables --------------------------------------------------------------------------------------

STD_PRIOS = [(-300, "raw"), (-150, "mangle"), (-100, "dstnat"), (0, "filter"), (50, "security"), (100, "srcnat")]
BRIDGE_PRIOS = [(-300, "dstnat"), (-200, "filter"), (100, "out"), (300, "srcnat")]


def _prio_compat(prio, family, hook):
    """nftables 1.0.9 src/rule.c std_prio_family_hook_compat()."""
    if family == "bridge":
        return {-300: hook == "prerouting", -200: True, 100: hook == "output",
                300: hook == "postrouting"}.get(prio, False)
    if family in ("netdev", "arp"):
        return prio == 0
    if family not in ("inet", "ip", "ip6"):
        return False
    if prio == -100:
        return hook in ("prerouting", "output")
    if prio == 100:
        return hook in ("postrouting", "input")
    return True


def prio_text(prio, family, hook):
    """nftables' prio2str(): a standard priority name, 'name + n' within 10 of one, else the number."""
    for val, name in (BRIDGE_PRIOS if family == "bridge" else STD_PRIOS):
        off = prio - val
        if abs(off) <= 10 and _prio_compat(val, family, hook):
            return name if not off else "%s %s %d" % (name, "+" if off > 0 else "-", abs(off))
    return str(prio)


def hook_name(family, hook):
    return HOOKS.get(family, INET_HOOKS).get(hook, "hook%d" % hook)


def chain_lines(chain, family, sets_by_addr, handles):
    h = lambda n: " # handle %d" % n if handles else ""  # noqa: E731
    out = ["\tchain %s {%s" % (chain["name"], h(chain["handle"]))]
    b = chain.get("base")
    if b:
        hook = hook_name(family, b["hook"])
        dev = ' device "%s"' % b["dev"] if b.get("dev") else ""
        out.append("\t\ttype %s hook %s%s priority %s; policy %s;" % (
            b["type"], hook, dev, prio_text(b["prio"], family, hook), fmt_verdict(b["policy"])))
    for r in chain["rules"]:
        out.append("\t\t%s%s" % (rule_text(r, family, sets_by_addr), h(r["handle"])))
    out.append("\t}")
    return out


def set_type_text(s):
    t = datatype_name(s["ktype"])
    if s["flags"] & NFT_SET_MAP:
        t += " : " + ("verdict" if s["dtype"] == NFT_DATA_VERDICT else datatype_name(s["dtype"]))
    return t


def set_lines(s, handles):
    is_map = bool(s["flags"] & NFT_SET_MAP)
    out = ["\t%s %s {%s" % ("map" if is_map else "set", s["name"], " # handle %d" % s["handle"] if handles else "")]
    # order and conditions of nftables 1.0.9 src/rule.c set_print_declaration()
    out.append("\t\ttype " + set_type_text(s))
    if not s["flags"] & NFT_SET_CONSTANT:
        if s.get("policy"):  # NFT_SET_POL_MEMORY
            out.append("\t\tpolicy memory")
        if s.get("size"):
            out.append("\t\tsize %d" % s["size"])
    shown = s["flags"] & ~(NFT_SET_TIMEOUT if s.get("timeout") else 0)  # timeout flag redundant with a timeout
    if shown & (NFT_SET_CONSTANT | NFT_SET_INTERVAL | NFT_SET_TIMEOUT | NFT_SET_EVAL):
        out.append("\t\tflags " + ",".join(n for bit, n in (
            (NFT_SET_CONSTANT, "constant"), (NFT_SET_EVAL, "dynamic"), (NFT_SET_INTERVAL, "interval"),
            (NFT_SET_TIMEOUT, "timeout")) if s["flags"] & bit))
    if s.get("timeout"):
        out.append("\t\ttimeout %s" % _time_text(s["timeout"]))
    if s.get("gc_int"):
        out.append("\t\tgc-interval %s" % _time_text(s["gc_int"]))
    comment = _udata_comment(s.get("udata") or b"", 7)
    if comment is not None:
        out.append('\t\tcomment "%s"' % comment)
    if s["elements"]:
        out.append("\t\telements = { %s }" % set_elements_text(s))
    out.append("\t}")
    return [line for chunk in out for line in chunk.split("\n")]


def _time_text(ms):
    out, rest = [], ms
    for unit, n in (("d", 86400000), ("h", 3600000), ("m", 60000), ("s", 1000)):
        if rest >= n:
            out.append("%d%s" % (rest // n, unit))
            rest %= n
    if rest:
        out.append("%dms" % rest)
    return "".join(out) or "0s"


def table_lines(t, handles=True):
    """`nft [-a] list ruleset` lines of one table."""
    family = FAMILY.get(t["family"], "family%d" % t["family"])
    sets_by_addr = {s["addr"]: s for s in t["sets"]}
    out = ["table %s %s {%s" % (family, t["name"], " # handle %d" % t["handle"] if handles else "")]
    if t.get("flags", 0) & NFT_TABLE_F_DORMANT:
        out.append("\tflags dormant")
    blocks = [set_lines(s, handles) for s in t["sets"] if not s["flags"] & NFT_SET_ANONYMOUS]
    blocks += [chain_lines(c, family, sets_by_addr, handles) for c in t["chains"]]
    for i, b in enumerate(blocks):
        if i:
            out.append("")
        out.extend(b)
    out.append("}")
    return out


def ruleset_lines(tables, handles=True):
    out = []
    for t in tables:
        out.extend(table_lines(t, handles))
    return out
