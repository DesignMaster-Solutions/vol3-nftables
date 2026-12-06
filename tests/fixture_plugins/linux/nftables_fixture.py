"""Test helper, not part of the release: dumps what the Reader read from a sample as JSON, so tests/test_lib.py can
replay the decoding of every rule of the sample without the memory image.

vol -p "plugins;tests/fixture_plugins" -s <isf> -f <elf> linux.nftables_fixture.Fixture > tests/fixtures/<kver>.json"""
import json

from volatility3.framework import interfaces, renderers
from volatility3.plugins.linux import nftables


def plain(o):
    if isinstance(o, bytes):
        return {"__bytes__": o.hex()}
    if isinstance(o, dict):
        return {str(k): plain(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [plain(v) for v in o]
    return o


class Fixture(nftables._Base):
    """One JSON line per network namespace (the Reader's dict, bytes as hex)."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls):
        return nftables._requirements()

    def _generator(self):
        for ns in self.namespaces():
            yield 0, (json.dumps(plain(ns), sort_keys=True),)

    def run(self):
        return renderers.TreeGrid([("Json", str)], self._generator())
