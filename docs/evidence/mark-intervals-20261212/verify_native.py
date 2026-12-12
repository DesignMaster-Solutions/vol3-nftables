"""Compare decoder text with the checked native output. No Volatility or network required."""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "plugins/linux"))
import nftables_lib as L

native = pathlib.Path(__file__).with_name("native-nft.log").read_text()
actual = dict(re.findall(r"(?:set|map) (\w+) \{.*?elements = \{ (.*?) \}", native, re.S))
cases = {
    "aligned": (0x400, 0x800), "one": (0x12345678, 0x12345679),
    "unaligned": (0x12345678, 0x12345691), "tail": (0x80000000, None),
    "whole": (0, None), "zero": (0, 1), "last": (0xffffffff, None),
}
for name, (start, end) in cases.items():
    elements = [{"key": start.to_bytes(4, "big")}]
    if end is not None:
        elements.append({"key": end.to_bytes(4, "big"), "flags": L.NFT_SET_ELEM_INTERVAL_END})
    recovered = {"flags": L.NFT_SET_INTERVAL, "ktype": L.TYPE_MARK, "klen": 4, "elements": elements}
    got = L.set_elements_text(recovered)
    assert got == actual[name], (name, got, actual[name])
    print(f"{name}: {got} == nft")
plain = {"flags": 0, "ktype": L.TYPE_MARK, "klen": 4,
         "elements": [{"key": bytes.fromhex("78563412")}]}
assert L.set_elements_text(plain) == actual["plain"]
print("plain: host-order key == nft")
mapped = {"flags": L.NFT_SET_INTERVAL | L.NFT_SET_MAP, "ktype": L.TYPE_MARK, "klen": 4,
          "dtype": L.TYPE_MARK, "dlen": 4, "elements": [
              {"key": bytes.fromhex("00000400"), "data": bytes.fromhex("78563412")},
              {"key": bytes.fromhex("00000800"), "flags": L.NFT_SET_ELEM_INTERVAL_END}]}
assert L.set_elements_text(mapped) == actual["marks"]
print("marks: network-order key / host-order value == nft")
mapped["elements"][0]["verdict"] = (L.NF_ACCEPT, None)
assert L.set_elements_text(mapped) == actual["verdicts"]
print("verdicts: network-order key / accept == nft")
print("10/10 native cases match; fixture keys, not a new memory capture")
