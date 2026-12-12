"""Native port intervals must not acquire IP-prefix notation (nftables 1.0.9)."""
import pytest

import nftables_lib as L


@pytest.mark.parametrize("start,end,want", [
    (1024, 2048, "1024-2047"),
    (0, 1024, "0-1023"),
    (32768, None, "32768-65535"),
    (0, None, "0-65535"),
    (65535, None, "65535"),
    (443, 444, "443"),
    (1000, 2001, "1000-2000"),
])
def test_port_interval_matches_native_range(start, end, want):
    raw_start = start.to_bytes(2, "big")
    raw_end = None if end is None else end.to_bytes(2, "big")
    assert L._interval_text("inet_service", raw_start, raw_end) == want


def test_set_and_verdict_map_keep_aligned_port_range():
    interval = {
        "flags": L.NFT_SET_INTERVAL,
        "ktype": L.TYPE_INET_SERVICE,
        "klen": 2,
        "elements": [
            {"key": bytes.fromhex("0400"), "verdict": (L.NF_ACCEPT, None)},
            {"key": bytes.fromhex("0800"), "flags": L.NFT_SET_ELEM_INTERVAL_END},
        ],
    }
    assert L.elements(interval) == ["1024-2047"]
    interval["flags"] |= L.NFT_SET_MAP
    assert L.elements(interval) == ["1024-2047 : accept"]


@pytest.mark.parametrize("dtype,start,end,want", [
    ("ipv4_addr", "c0000200", "c0000300", "192.0.2.0/24"),
    ("ipv6_addr", "20010db8000000000000000000000000", "20010db9000000000000000000000000", "2001:db8::/32"),
    ("ipv4_addr", "c0000201", "c0000202", "192.0.2.1"),
    ("ipv4_addr", "c0000201", "c0000204", "192.0.2.1-192.0.2.3"),
])
def test_address_interval_format_is_preserved(dtype, start, end, want):
    assert L._interval_text(dtype, bytes.fromhex(start), bytes.fromhex(end)) == want


def test_ethernet_interval_matches_native_range():
    assert L._interval_text("ether_addr", bytes.fromhex("000000000400"), bytes.fromhex("000000000800")) == (
        "00:00:00:00:04:00-00:00:00:00:07:ff"
    )

