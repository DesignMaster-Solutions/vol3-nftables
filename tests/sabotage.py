"""Breaks the memory reader on purpose, one defect at a time, and checks that the memory tests notice each one.
A sabotage that leaves every test green is a hole in the tests, unless both plugins print exactly what they printed
before on this sample (an "equivalent" sabotage: the broken branch is not taken on this kernel).
The decoder (nftables_lib.py) is covered by tests/run_mutmut.sh; this covers nftables.py, which only a memory image
exercises. Needs the memory sample (sample/README.md). Usage: .venv/bin/python tests/sabotage.py [name filter]
Run it per kernel with KVER/NFT_WORK as for pytest."""
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
P = "linux/nftables.py"
SABOTAGES = [
    ("list heads compared without the address mask", P, "while node and node & mask != head:",
     "while node and node != head_addr:"),
    ("ops names looked up with the canonical pointer", P,
     'opsname = self.names.get(ops_addr & self.layer.address_mask, "")', 'opsname = self.names.get(ops_addr, "")'),
    ("inactive objects kept (genmask ignored)", P, "return not genmask & (1 << gencursor)", "return True"),
    ("generation bit of the other cursor", P, "return not genmask & (1 << gencursor)",
     "return not genmask & (1 << (gencursor ^ 1))"),
    ("pernet slot off by one", P, "self.u64(gen + 8 * self.net_id)", "self.u64(gen + 8 * (self.net_id + 1))"),
    ("base chain policy forced to accept", P, '"policy": int(b.policy)', '"policy": 1'),
    ("counter of the first CPU only", P, "for cpu_off in self.cpu_offsets:", "for cpu_off in self.cpu_offsets[:1]:"),
    ("rule comment read without the udata length byte", P, "n = self.read(data + dlen, 1)[0] + 1",
     "n = self.read(data + dlen, 1)[0]"),
    ("set timeout left in jiffies", P, "return j * 1000 // self._hz", "return j"),
    ("interval end ignored", P, 'e["key_end"] = self.read(ext + offs[EXT_KEY_END], s["klen"])',
     "pass"),
    ("map data never read", P, 'e["data"] = self.read(a, s["dlen"])', "pass"),
    ("verdict code and chain swapped in maps", P, 'e["verdict"] = (self.u32(a + self.off("nft_verdict", "code")),',
     'e["verdict"] = (0 * self.u32(a + self.off("nft_verdict", "code")),'),
    ("cmp_fast inversion ignored", P,
     '"op": L.NFT_CMP_NEQ if f["inv"] else L.NFT_CMP_EQ,\n                    "data": struct',
     '"op": L.NFT_CMP_EQ,\n                    "data": struct'),
    ("lookup inversion ignored", P, 'f = self.fields("nft_lookup", p, "sreg", "dreg", "invert")',
     'f = self.fields("nft_lookup", p, "sreg", "dreg")'),
    ("netns option ignored", P, 'want = self.config.get("netns")', "want = None"),
]


def outputs(plugins):
    """Text output of every plugin mode on the sample, the way the tests run them."""
    sys.path.insert(0, os.path.join(ROOT, "tests"))
    from conftest import ELF, WORK
    runs = [["linux.nftables.Ruleset"], ["linux.nftables.Ruleset", "--no-handles"], ["linux.nftables.Sets"]]
    return [subprocess.run([os.path.join(ROOT, ".venv", "bin", "vol"), "-q", "-r", "json", "-p", plugins,
                            "-s", os.path.join(WORK, "isf"), "-f", ELF, *p], capture_output=True, text=True).stdout
            for p in runs]


if __name__ == "__main__":
    holes = equivalent = 0
    only = sys.argv[1] if len(sys.argv) > 1 else ""
    baseline = None
    for name, f, old, new in SABOTAGES:
        if only not in name:
            continue
        d = tempfile.mkdtemp()
        shutil.copytree(os.path.join(ROOT, "plugins"), os.path.join(d, "plugins"))
        path = os.path.join(d, "plugins", f)
        src = open(path).read()
        assert src.count(old) == 1, f"anchor not unique/found: {name}"
        open(path, "w").write(src.replace(old, new))
        r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider",
                            os.path.join(ROOT, "tests", "test_plugins.py")],
                           env={**os.environ, "NFT_PLUGINS": os.path.join(d, "plugins")},
                           capture_output=True, text=True, timeout=1800)
        caught = r.returncode != 0
        if not caught and baseline is None:
            baseline = outputs(os.path.join(ROOT, "plugins"))
        same = not caught and outputs(os.path.join(d, "plugins")) == baseline
        equivalent += same
        holes += not caught and not same
        last = [x for x in r.stdout.splitlines() if x.startswith("FAILED")][:1]
        verdict = "CAUGHT" if caught else "SAME  " if same else "MISSED"
        print(f"{verdict}  {name}  {last[0][7:100] if last else ''}", flush=True)
        shutil.rmtree(d)
    ran = sum(only in s[0] for s in SABOTAGES)
    print(f"{ran - holes - equivalent}/{ran - equivalent} sabotages caught"
          + (f", {equivalent} equivalent on this sample (same output of every plugin mode)" if equivalent else ""))
    sys.exit(1 if holes else 0)
