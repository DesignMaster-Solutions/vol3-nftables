"""Interval mark keys are big endian; plain keys and map values stay host order."""
import pytest

import nftables_lib as L


@pytest.mark.parametrize("start,end,want", [
    (0x400, 0x800, "0x00000400/22"),
    (0x12345678, 0x12345679, "0x12345678"),
    (0x12345678, 0x12345691, "0x12345678-0x12345690"),
    (0x80000000, None, "0x80000000/1"),
    (0, None, "0x00000000/0"),
    (0, 1, "0x00000000"),
    (0xffffffff, None, "0xffffffff"),
])
def test_mark_interval_native_text(start, end, want):
    assert L._interval_text("mark", start.to_bytes(4, "big"),
                            None if end is None else end.to_bytes(4, "big")) == want


def test_mark_set_order_and_zero_sentinel():
    # Deliberately shuffled raw kernel keys, including the initial end sentinel.
    interval = {"flags": L.NFT_SET_INTERVAL, "ktype": L.TYPE_MARK, "klen": 4,
                "elements": [
                    {"key": bytes.fromhex("12345679"), "flags": L.NFT_SET_ELEM_INTERVAL_END},
                    {"key": bytes.fromhex("00000800"), "flags": L.NFT_SET_ELEM_INTERVAL_END},
                    {"key": bytes.fromhex("12345678")},
                    {"key": bytes.fromhex("00000000"), "flags": L.NFT_SET_ELEM_INTERVAL_END},
                    {"key": bytes.fromhex("00000400")},
                ]}
    assert L.elements(interval) == ["0x00000400/22", "0x12345678"]


def test_mark_interval_maps_keep_values_host_order():
    interval = {"flags": L.NFT_SET_INTERVAL | L.NFT_SET_MAP, "ktype": L.TYPE_MARK, "klen": 4,
                "dtype": L.TYPE_MARK, "dlen": 4, "elements": [
                    {"key": bytes.fromhex("00000400"), "data": bytes.fromhex("78563412")},
                    {"key": bytes.fromhex("00000800"), "flags": L.NFT_SET_ELEM_INTERVAL_END},
                ]}
    assert L.elements(interval) == ["0x00000400/22 : 0x12345678"]
    interval["elements"][0]["verdict"] = (L.NF_ACCEPT, None)
    assert L.elements(interval) == ["0x00000400/22 : accept"]


def test_plain_mark_keys_and_register_values_keep_host_order():
    assert L.fmt_value("mark", bytes.fromhex("78563412")) == "0x12345678"
    plain = {"flags": 0, "ktype": L.TYPE_MARK, "klen": 4, "elements": [
        {"key": bytes.fromhex("78563412")}, {"key": bytes.fromhex("00040000")},
    ]}
    assert L.elements(plain) == ["0x00000400", "0x12345678"]
