# vol3-nftables: the nftables ruleset of every network namespace, read from Linux memory.
#   linux.nftables.Ruleset  tables, sets and chains with their rules, line by line in the format of
#                           `nft -a list ruleset` (--no-handles: `nft list ruleset`)
#   linux.nftables.Sets     elements of every named and anonymous set and map (addresses, ports, verdicts)
# Copyright 2026 Alan De Bortolo, Design Master Solutions LLC. Licensed under the Volatility Software License 1.0.

import logging
import os
import struct
import sys
from typing import Dict, Iterator, List, Optional

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.plugins.linux import lsmod

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import nftables_lib as L  # noqa: E402

vollog = logging.getLogger(__name__)

NFT_CHAIN_BASE = 0x1
NFT_DATA_VERDICT = 0xFFFFFF00
EXT_KEY, EXT_KEY_END, EXT_DATA, EXT_FLAGS = 0, 1, 2, 3
MAX_ITEMS = 1 << 16  # cap on any list walk (a corrupted next pointer must not loop forever)

# set backends: symbol of the nft_set_type whose embedded ops set->ops points to
BACKENDS = {"nft_set_rhash_type": "rhash", "nft_set_hash_type": "hash", "nft_set_hash_fast_type": "hash",
            "nft_set_rbtree_type": "rbtree", "nft_set_bitmap_type": "bitmap", "nft_set_pipapo_type": "pipapo",
            "nft_set_pipapo_avx2_type": "pipapo"}


class Unsupported(Exception):
    """The dump cannot be read with this ISF/kernel; the message says why."""


class Reader:
    """Walks net_namespace_list -> nftables_pernet (net_generic slot nf_tables_net_id) -> tables -> chains/sets ->
    rules -> expressions and reads them into the plain dicts nftables_lib prints."""

    def __init__(self, context: interfaces.context.ContextInterface, kernel_name: str):
        self.context = context
        self.vmlinux = context.modules[kernel_name]
        self.layer = context.layers[self.vmlinux.layer_name]
        if not self.vmlinux.has_type("nft_table"):
            raise Unsupported("the ISF has no nft_table: nf_tables is a module on most distributions and its types "
                              "are not in the vmlinux DWARF; rebuild the ISF with dwarf2json --elf-types "
                              "<nf_tables.ko from the -dbg package> (sample/README.md, 'Using the plugins on another dump')")
        self.syms: Dict[str, int] = {}
        self.names: Dict[int, str] = {}
        self.loaded: List[str] = []
        for m in lsmod.Lsmod.list_modules(context, kernel_name):
            name = utility.array_to_string(m.name)
            self.loaded.append(name)
            if name == "nf_tables" or name.startswith("nft_"):
                for sname, addr in m.get_symbols_names_and_addresses(max_symbols=1 << 20):
                    self.syms.setdefault(sname, addr)
                    self.names.setdefault(addr & self.layer.address_mask, sname)  # kallsyms gives 48-bit addresses
        if "nf_tables" not in self.loaded:
            raise Unsupported("nf_tables is not in the module list: no nftables ruleset was ever loaded in this "
                              "kernel (or the module was unloaded); modules loaded: %d" % len(self.loaded))
        if "nf_tables_net_id" not in self.syms:
            raise Unsupported("nf_tables_net_id not found in the nf_tables module symbols (kallsyms)")
        self.net_id = self.u32(self.syms["nf_tables_net_id"])
        self.cpu_offsets = self._cpu_offsets()

    # ---- primitives
    def obj(self, type_name: str, addr: int):
        return self.vmlinux.object(object_type=type_name, offset=addr, absolute=True)

    def read(self, addr: int, n: int) -> bytes:
        return bytes(self.layer.read(addr, n)) if n else b""

    def u32(self, addr: int) -> int:
        return struct.unpack("<I", self.read(addr, 4))[0]

    def u64(self, addr: int) -> int:
        return struct.unpack("<Q", self.read(addr, 8))[0]

    def off(self, type_name: str, member: str) -> int:
        return self.vmlinux.get_type(type_name).relative_child_offset(member)

    def cstr(self, addr: int, n: int = 256) -> str:
        if not addr:
            return ""
        data = self.read(addr, n)
        return data.split(b"\0", 1)[0].decode("utf-8", "replace")

    def list_entries(self, head_addr: int, type_name: str, member: str) -> Iterator[int]:
        """Addresses of the structs on a list_head (container_of each node)."""
        off = self.off(type_name, member)
        mask = self.layer.address_mask
        head = head_addr & mask  # symbol addresses and pointers read from memory can differ above bit 47
        node = self.u64(head_addr)
        seen = set()
        while node and node & mask != head:
            if node & mask in seen or len(seen) >= MAX_ITEMS:
                vollog.warning(f"list {type_name}.{member} at {head_addr:#x}: stopped after {len(seen)} nodes "
                               f"(node {node:#x}, head {head_addr:#x}, mask {mask:#x})")
                return
            seen.add(node & mask)
            yield node - off
            node = self.u64(node)

    def jiffies_to_ms(self, j: int) -> int:
        """set->timeout is kept in jiffies; HZ comes from tick_nsec (NSEC_PER_SEC / HZ) of this kernel."""
        if not j:
            return 0
        if not hasattr(self, "_hz"):
            tick = self.u64(self.vmlinux.get_absolute_symbol_address("tick_nsec")) \
                if self.vmlinux.has_symbol("tick_nsec") else 0
            self._hz = round(1e9 / tick) if tick else 0
        if not self._hz:
            raise Unsupported("tick_nsec not readable: set timeouts cannot be converted from jiffies")
        return j * 1000 // self._hz

    def _cpu_offsets(self) -> List[int]:
        if not self.vmlinux.has_symbol("__per_cpu_offset"):
            return [0]
        n = 1
        if self.vmlinux.has_symbol("nr_cpu_ids"):
            n = self.u32(self.vmlinux.get_absolute_symbol_address("nr_cpu_ids")) or 1
        base = self.vmlinux.get_absolute_symbol_address("__per_cpu_offset")
        return [self.u64(base + 8 * i) for i in range(min(n, 8192))]

    # ---- namespaces
    def namespaces(self) -> Iterator[Dict]:
        head = self.vmlinux.get_absolute_symbol_address("net_namespace_list")
        for net in self.list_entries(head, "net", "list"):
            netobj = self.obj("net", net)
            inum = int(netobj.ns.inum)
            gen = int(netobj.gen)
            pernet = self.u64(gen + 8 * self.net_id) if gen else 0
            if netobj.has_member("nft") and netobj.nft.has_member("gencursor"):
                gencursor = int(netobj.nft.gencursor)
            else:
                gencursor = int(self.obj("nftables_pernet", pernet).gencursor) if pernet else 0
            tables = []
            if pernet:
                for t in self.list_entries(pernet + self.off("nftables_pernet", "tables"), "nft_table", "list"):
                    try:
                        tables.append(self.table(t, gencursor))
                    except exceptions.InvalidAddressException as e:
                        vollog.warning(f"netns {inum}: table at {t:#x} unreadable: {e!r}")
            yield {"netns": inum, "net": net, "tables": [t for t in tables if t is not None]}

    def active(self, genmask: int, gencursor: int) -> bool:
        return not genmask & (1 << gencursor)

    # ---- tables, chains, rules
    def table(self, addr: int, gencursor: int) -> Optional[Dict]:
        t = self.obj("nft_table", addr)
        if not self.active(int(t.genmask), gencursor):
            return None
        d = {"addr": addr, "family": int(t.family), "name": self.cstr(int(t.name)), "handle": int(t.handle),
             "flags": int(t.flags), "chains": [], "sets": []}
        for s in self.list_entries(addr + self.off("nft_table", "sets"), "nft_set", "list"):
            st = self.set(s, gencursor)
            if st is not None:
                d["sets"].append(st)
        self.chain_names = {}
        chains = list(self.list_entries(addr + self.off("nft_table", "chains"), "nft_chain", "list"))
        for c in chains:
            self.chain_names[c] = self.cstr(int(self.obj("nft_chain", c).name))
        for c in chains:
            ch = self.chain(c, gencursor)
            if ch is not None:
                d["chains"].append(ch)
        return d

    def chain(self, addr: int, gencursor: int) -> Optional[Dict]:
        c = self.obj("nft_chain", addr)
        if not self.active(int(c.genmask), gencursor):
            return None
        d = {"addr": addr, "name": self.chain_names.get(addr) or self.cstr(int(c.name)), "handle": int(c.handle),
             "base": None, "rules": []}
        if int(c.flags) & NFT_CHAIN_BASE:
            b = self.obj("nft_base_chain", addr - self.off("nft_base_chain", "chain"))
            ctype = int(b.type)
            d["base"] = {"type": self.cstr(int(self.obj("nft_chain_type", ctype).name)) if ctype else "?",
                         "hook": int(b.ops.hooknum), "prio": int(b.ops.priority), "policy": int(b.policy),
                         "dev": self._base_dev(b)}
        for r in self.list_entries(addr + self.off("nft_chain", "rules"), "nft_rule", "list"):
            rule = self.obj("nft_rule", r)
            if not self.active(int(rule.genmask), gencursor):
                continue
            d["rules"].append(self.rule(r, rule))
        return d

    def _base_dev(self, b) -> Optional[str]:
        """Device of a netdev/inet-ingress chain: first nft_hook on hook_list (its ops.dev)."""
        if not self.vmlinux.has_type("nft_hook"):
            return None
        head = b.hook_list.vol.offset
        for h in self.list_entries(head, "nft_hook", "list"):
            hook = self.obj("nft_hook", h)
            if hook.has_member("ifname"):
                return utility.array_to_string(hook.ifname)
            dev = int(hook.ops.dev)
            return utility.array_to_string(self.obj("net_device", dev).name) if dev else None
        return None

    def rule(self, addr: int, rule) -> Dict:
        data = addr + self.off("nft_rule", "data")
        dlen = int(rule.dlen)
        exprs, pos = [], data
        while pos < data + dlen and len(exprs) < 256:
            ops = self.u64(pos)
            size = int(self.obj("nft_expr_ops", ops).size) if ops else 0
            if size < 8:
                exprs.append({"name": "corrupt", "ops": None, "f": {"raw": self.read(pos, data + dlen - pos)}})
                break
            exprs.append(self.expr(pos, ops, size))
            pos += size
        udata = b""
        if int(rule.udata):
            n = self.read(data + dlen, 1)[0] + 1
            udata = self.read(data + dlen + 1, n)
        return {"addr": addr, "handle": int(rule.handle), "exprs": exprs, "udata": udata}

    # ---- expressions
    def expr(self, pos: int, ops_addr: int, size: int) -> Dict:
        ops = self.obj("nft_expr_ops", ops_addr)
        etype = int(ops.type)
        name = self.cstr(int(self.obj("nft_expr_type", etype).name), 32) if etype else "?"
        opsname = self.names.get(ops_addr & self.layer.address_mask, "")
        priv = pos + self.off("nft_expr", "data")
        d = {"name": name, "ops": opsname, "f": {"raw": self.read(priv, size - (priv - pos))}}
        fn = getattr(self, "e_" + name, None)
        if fn is not None:
            try:
                d["f"].update(fn(priv, opsname))
            except (exceptions.InvalidAddressException, AttributeError, KeyError, IndexError) as e:
                vollog.debug(f"expression {name} at {pos:#x} left raw: {e}")
        return d
        return d

    def fields(self, type_name: str, addr: int, *names) -> Dict:
        o = self.obj(type_name, addr)
        out = {}
        for n in names:
            try:
                out[n] = int(getattr(o, n))
            except TypeError:
                # enum bitfield whose enum the ISF only has as a size-0 stub (nft_nat.type): read the bits directly
                off, tmpl = o.vol.members[n]
                pos, length = tmpl.vol.get("start_bit", 0), tmpl.vol.get("end_bit", 8) - tmpl.vol.get("start_bit", 0)
                out[n] = (int.from_bytes(self.read(addr + off, 8), "little") >> pos) & ((1 << length) - 1)
        return out

    def nft_data(self, addr: int, n: int = 16) -> bytes:
        return self.read(addr, n)

    def e_payload(self, p, opsname):
        if opsname == "nft_payload_set_ops":
            return self.fields("nft_payload_set", p, "base", "offset", "len", "sreg")
        return self.fields("nft_payload", p, "base", "offset", "len", "dreg")

    def e_cmp(self, p, opsname):
        if opsname == "nft_cmp_fast_ops":
            f = self.fields("nft_cmp_fast_expr", p, "data", "sreg", "len", "inv")
            n = f["len"] // 8
            return {"sreg": f["sreg"], "len": n, "op": L.NFT_CMP_NEQ if f["inv"] else L.NFT_CMP_EQ,
                    "data": struct.pack("<I", f["data"])[:n]}
        if opsname == "nft_cmp16_fast_ops":
            f = self.fields("nft_cmp16_fast_expr", p, "sreg", "len", "inv")
            return {"sreg": f["sreg"], "len": f["len"], "op": L.NFT_CMP_NEQ if f["inv"] else L.NFT_CMP_EQ,
                    "data": self.nft_data(p + self.off("nft_cmp16_fast_expr", "data"), f["len"])}
        f = self.fields("nft_cmp_expr", p, "sreg", "len", "op")
        f["data"] = self.nft_data(p + self.off("nft_cmp_expr", "data"), f["len"])
        return f

    def e_bitwise(self, p, opsname):
        if opsname == "nft_bitwise_fast_ops":
            f = self.fields("nft_bitwise_fast_expr", p, "mask", "xor", "sreg", "dreg")
            return {"sreg": f["sreg"], "dreg": f["dreg"], "op": L.NFT_BITWISE_BOOL, "len": 4,
                    "mask": struct.pack("<I", f["mask"]), "xor": struct.pack("<I", f["xor"])}
        f = self.fields("nft_bitwise", p, "sreg", "dreg", "op", "len")
        f["mask"] = self.nft_data(p + self.off("nft_bitwise", "mask"), f["len"])
        f["xor"] = self.nft_data(p + self.off("nft_bitwise", "xor"), f["len"])
        return f

    def e_byteorder(self, p, opsname):
        return self.fields("nft_byteorder", p, "sreg", "dreg", "op", "size")  # 6.12 dropped len

    def e_meta(self, p, opsname):
        return self._keyed("nft_meta", p, opsname, "key")

    def e_ct(self, p, opsname):
        return self._keyed("nft_ct", p, opsname, "key", "dir")

    def _keyed(self, type_name, p, opsname, *names):
        """nft_meta / nft_ct: `len` exists only from 5.13 on; the register is the anonymous union { dreg; sreg; },
        which Volatility flattens into the struct."""
        has_len = self.vmlinux.get_type(type_name).has_member("len")
        f = self.fields(type_name, p, *(names + (("len",) if has_len else ())))
        f["sreg" if "set" in opsname else "dreg"] = self.read(p + self.off(type_name, "dreg"), 1)[0]
        return f

    def e_immediate(self, p, opsname):
        f = self.fields("nft_immediate_expr", p, "dreg", "dlen")
        f["data"] = self.nft_data(p + self.off("nft_immediate_expr", "data"), 16)
        if f["dreg"] == 0:  # verdict register: struct nft_verdict { u32 code; struct nft_chain *chain; }
            v = p + self.off("nft_immediate_expr", "data")
            f["code"] = self.u32(v + self.off("nft_verdict", "code"))
            chain = self.u64(v + self.off("nft_verdict", "chain"))
            f["chain"] = self.chain_names.get(chain) or (self.cstr(int(self.obj("nft_chain", chain).name))
                                                         if chain else None)
        return f

    def e_lookup(self, p, opsname):
        f = self.fields("nft_lookup", p, "sreg", "dreg", "invert")
        f["set"] = self.u64(p + self.off("nft_lookup", "set"))
        return f

    def e_counter(self, p, opsname):
        percpu = self.u64(p + self.off("nft_counter_percpu_priv", "counter"))
        ob, op = self.off("nft_counter", "bytes"), self.off("nft_counter", "packets")
        tb = tp = 0
        for cpu_off in self.cpu_offsets:
            a = (percpu + cpu_off) & 0xFFFFFFFFFFFFFFFF
            tb += self.u64(a + ob)
            tp += self.u64(a + op)
        return {"bytes": tb, "packets": tp}

    def e_log(self, p, opsname):
        log = self.obj("nft_log", p)
        li = log.loginfo
        f = {"type": int(li.type), "level": int(li.u.log.level), "logflags": int(li.u.log.logflags),
             "group": int(li.u.ulog.group), "snaplen": int(li.u.ulog.copy_len),
             "qthreshold": int(li.u.ulog.qthreshold)}
        prefix = int(log.prefix)
        null = self.syms.get("nft_log_null_prefix")
        f["prefix"] = None if not prefix or prefix == null else self.cstr(prefix, 128)
        if f["prefix"] == "":
            f["prefix"] = None
        return f

    def e_limit(self, p, opsname):
        pkts = "pkts" in opsname
        if self.vmlinux.has_type("nft_limit_priv"):
            t = "nft_limit_priv"
            base = p + (self.off("nft_limit_priv_pkts", "limit") if pkts else 0)
        else:  # 5.10: struct nft_limit / nft_limit_pkts
            t = "nft_limit"
            base = p + (self.off("nft_limit_pkts", "limit") if pkts else 0)
        f = self.fields(t, base, "rate", "nsecs", "burst", "invert")
        f["bytes"] = not pkts
        return f

    def e_nat(self, p, opsname):
        return self.fields("nft_nat", p, "sreg_addr_min", "sreg_addr_max", "sreg_proto_min", "sreg_proto_max",
                           "type", "family", "flags")

    def e_masq(self, p, opsname):
        return self.fields("nft_masq", p, "flags", "sreg_proto_min", "sreg_proto_max")

    def e_redir(self, p, opsname):
        return self.fields("nft_redir", p, "flags", "sreg_proto_min", "sreg_proto_max")

    # ---- sets
    def set(self, addr: int, gencursor: int) -> Optional[Dict]:
        s = self.obj("nft_set", addr)
        if not self.active(int(s.genmask), gencursor):
            return None
        ops = int(s.ops) & self.layer.address_mask
        backend = BACKENDS.get(self.names.get(ops, ""), self.names.get(ops, "unknown"))
        d = {"addr": addr, "name": self.cstr(int(s.name)), "handle": int(s.handle), "flags": int(s.flags),
             "ktype": int(s.ktype), "dtype": int(s.dtype), "klen": int(s.klen), "dlen": int(s.dlen),
             "size": int(s.size), "policy": int(s.policy),
             "timeout": self.jiffies_to_ms(int(s.timeout)), "gc_int": int(s.gc_int),
             "nelems": int(s.nelems.counter), "backend": backend, "elements": [], "note": None}
        udlen = int(s.udlen)
        d["udata"] = self.read(int(s.udata), udlen) if udlen and int(s.udata) else b""
        priv = addr + self.off("nft_set", "data")
        walk = getattr(self, "walk_" + backend, None)
        if walk is None:
            d["note"] = f"elements not decoded: {backend} backend"
            return d
        try:
            for elem, ext_member in walk(priv):
                e = self.element(elem, ext_member, d, gencursor)
                if e is not None:
                    d["elements"].append(e)
        except exceptions.InvalidAddressException as e:
            d["note"] = f"element walk stopped: {e}"
        return d

    def element(self, elem: int, elem_type: str, s: Dict, gencursor: int) -> Optional[Dict]:
        ext = elem + self.off(elem_type, "ext")
        genmask = self.read(ext, 1)[0]
        if not self.active(genmask, gencursor):
            return None
        noff = self.vmlinux.get_type("nft_set_ext").vol.members["offset"][1].count
        offs = self.read(ext + self.off("nft_set_ext", "offset"), noff)
        e = {"key": self.read(ext + offs[EXT_KEY], s["klen"]), "key_end": None, "data": None, "verdict": None,
             "flags": self.read(ext + offs[EXT_FLAGS], 1)[0] if offs[EXT_FLAGS] else 0}
        if offs[EXT_KEY_END]:
            e["key_end"] = self.read(ext + offs[EXT_KEY_END], s["klen"])
        if offs[EXT_DATA]:
            a = ext + offs[EXT_DATA]
            if s["dtype"] == NFT_DATA_VERDICT:
                chain = self.u64(a + self.off("nft_verdict", "chain"))
                e["verdict"] = (self.u32(a + self.off("nft_verdict", "code")),
                                self.chain_names.get(chain) or (self.cstr(int(self.obj("nft_chain", chain).name))
                                                                if chain else None))
            else:
                e["data"] = self.read(a, s["dlen"])
        return e

    def walk_rhash(self, priv):
        tbl = self.u64(priv + self.off("nft_rhash", "ht") + self.off("rhashtable", "tbl"))
        bt = self.obj("bucket_table", tbl)
        if int(bt.nest):
            vollog.warning(f"rhash set at {priv:#x}: nested bucket table not walked")
            return
        size = int(bt.size)
        buckets = tbl + self.off("bucket_table", "buckets")
        node_off = self.off("nft_rhash_elem", "node")
        for i in range(min(size, 1 << 20)):
            node = self.u64(buckets + 8 * i) & ~1
            n = 0
            while node and not node & 1 and n < MAX_ITEMS:
                yield node - node_off, "nft_rhash_elem"
                node = self.u64(node)  # rhash_head.next; an odd value is the nulls marker ending the chain
                n += 1

    def walk_hash(self, priv):
        h = self.obj("nft_hash", priv)
        table = priv + self.off("nft_hash", "table")
        node_off = self.off("nft_hash_elem", "node")
        for i in range(min(int(h.buckets), 1 << 20)):
            node = self.u64(table + 8 * i)
            n = 0
            while node and n < MAX_ITEMS:
                yield node - node_off, "nft_hash_elem"
                node = self.u64(node)
                n += 1

    def walk_rbtree(self, priv):
        root = self.u64(priv + self.off("nft_rbtree", "root"))
        node_off = self.off("nft_rbtree_elem", "node")
        left, right = self.off("rb_node", "rb_left"), self.off("rb_node", "rb_right")
        stack, node, n = [], root, 0
        while (stack or node) and n < MAX_ITEMS:
            while node and len(stack) < 128:
                stack.append(node)
                node = self.u64(node + left)
            node = stack.pop()
            yield node - node_off, "nft_rbtree_elem"
            n += 1
            node = self.u64(node + right)

    def walk_bitmap(self, priv):
        for elem in self.list_entries(priv + self.off("nft_bitmap", "list"), "nft_bitmap_elem", "head"):
            yield elem, "nft_bitmap_elem"


def _requirements():
    return [
        requirements.ModuleRequirement(name="kernel", description="Linux kernel", architectures=["Intel32", "Intel64"]),
        requirements.VersionRequirement(name="lsmod", component=lsmod.Lsmod, version=(3, 0, 0)),
        requirements.ListRequirement(name="netns", element_type=int, optional=True,
                                     description="Only these network namespaces (inode numbers)"),
    ]


class _Base(interfaces.plugins.PluginInterface):
    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    def namespaces(self) -> List[Dict]:
        try:
            r = Reader(self.context, self.config["kernel"])
        except Unsupported as e:
            vollog.error(str(e))
            return []
        want = self.config.get("netns")
        return [ns for ns in r.namespaces() if not want or ns["netns"] in want]


class Ruleset(_Base):
    """The nftables ruleset of each network namespace, in the format of `nft -a list ruleset`."""

    @classmethod
    def get_requirements(cls):
        return _requirements() + [
            requirements.BooleanRequirement(name="no-handles", default=False, optional=True,
                                            description="Print like `nft list ruleset` (without # handle N)"),
        ]

    def _generator(self):
        handles = not self.config.get("no-handles")
        for ns in self.namespaces():
            for t in ns["tables"]:
                fam = L.FAMILY.get(t["family"], str(t["family"]))
                for line in L.table_lines(t, handles):
                    yield 0, (ns["netns"], fam, t["name"], line)

    def run(self):
        return renderers.TreeGrid([("NetNS", int), ("Family", str), ("Table", str), ("Line", str)],
                                  self._generator())


class Sets(_Base):
    """Elements of every nftables set and map (anonymous ones too), with the set backend and flags."""

    @classmethod
    def get_requirements(cls):
        return _requirements()

    def _generator(self):
        for ns in self.namespaces():
            for t in ns["tables"]:
                fam = L.FAMILY.get(t["family"], str(t["family"]))
                for s in t["sets"]:
                    kind = "map" if s["flags"] & L.NFT_SET_MAP else "set"
                    head = (ns["netns"], fam, t["name"], s["name"], kind, s["backend"], L.set_type_text(s))
                    texts = L.elements(s)
                    if not texts:
                        yield 0, head + (s["note"] or "(empty)",)
                    for x in texts:
                        yield 0, head + (x,)

    def run(self):
        return renderers.TreeGrid([("NetNS", int), ("Family", str), ("Table", str), ("Set", str), ("Kind", str),
                                   ("Backend", str), ("Type", str), ("Element", str)], self._generator())
