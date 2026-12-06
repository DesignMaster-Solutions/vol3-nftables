import json
import os
import re
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "plugins", "linux"))

KVER = os.environ.get("KVER", "6.1.0-54-cloud-amd64")
SERIAL = os.path.join(ROOT, "sample", "expected", f"serial-{KVER}.log")
WORK = os.environ.get("NFT_WORK", os.path.join(ROOT, "sample", "work"))
ELF = os.path.join(WORK, f"nftables-{KVER}.elf")
VOL = os.path.join(ROOT, ".venv", "bin", "vol")
PLUGINS = os.environ.get("NFT_PLUGINS", os.path.join(ROOT, "plugins"))  # tests/sabotage.py points it elsewhere
needs_sample = pytest.mark.skipif(not os.path.exists(ELF), reason="memory sample not built/downloaded")


def truth_lines():
    """TRUTH lines the guest printed before the dump, without the prefix and the console's \\r."""
    return [x.rstrip("\r\n")[6:] for x in open(SERIAL, encoding="utf-8", errors="replace") if x.startswith("TRUTH ")]


def nsinodes():
    """{ns name: netns inode} (init, ns1, ns2)."""
    out = {}
    for x in truth_lines():
        m = re.match(r"nsinode ns=(\w+) net:\[(\d+)\]$", x)
        if m:
            out[m.group(1)] = int(m.group(2))
    return out


def nft_truth():
    """{ns name: [lines of `nft -a list ruleset`]} as the guest printed them."""
    out = {}
    for x in truth_lines():
        m = re.match(r"nft ns=(\w+) \|(.*)$", x)
        if m:
            out.setdefault(m.group(1), []).append(m.group(2))
    return out


def vol_full(plugin, *args):
    """(rows, stderr) of a plugin run with the JSON renderer."""
    cmd = [VOL, "-q", "-r", "json", "-p", PLUGINS, "-s", os.path.join(WORK, "isf"), "-f", ELF]
    r = subprocess.run(cmd + [plugin, *args], capture_output=True, text=True, check=True)
    return json.loads(r.stdout[r.stdout.index("["):]), r.stderr


def vol(plugin, *args):
    return vol_full(plugin, *args)[0]


_cache = {}


def ruleset_rows():
    if "ruleset" not in _cache:
        _cache["ruleset"] = vol("linux.nftables.Ruleset")
    return _cache["ruleset"]


def sets_rows():
    if "sets" not in _cache:
        _cache["sets"] = vol("linux.nftables.Sets")
    return _cache["sets"]


COUNTER = re.compile(r"counter packets (\d+) bytes (\d+)")


def same_line(truth, mem):
    """True if mem is truth with counters equal or larger (the guest keeps running until the dump)."""
    if COUNTER.sub("counter", truth) != COUNTER.sub("counter", mem):
        return False
    return all(int(m) >= int(t) for (t, m) in zip(
        [x for p in COUNTER.findall(truth) for x in p], [x for p in COUNTER.findall(mem) for x in p]))
