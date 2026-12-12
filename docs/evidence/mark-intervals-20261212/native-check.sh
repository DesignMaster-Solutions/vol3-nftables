#!/bin/sh
# The existing sample image or an imported sample/work/rootfs.tar supplies nftables 1.0.9.
# The firewall is confined to a disposable container; never use --network host.
set -eu
docker run --rm --platform linux/amd64 --network none --cap-add NET_ADMIN --entrypoint /bin/sh "${NFT_IMAGE:-vol3-nftables-guest}" -c 'set -eu
nft --version
nft --debug netlink -f - <<"NFT"
table inet mark_check {
 set aligned { type mark; flags interval; elements = { 0x400-0x7ff }; }
 set plain { type mark; elements = { 0x12345678 }; }
 set one { type mark; flags interval; elements = { 0x12345678 }; }
 set unaligned { type mark; flags interval; elements = { 0x12345678-0x12345690 }; }
 set tail { type mark; flags interval; elements = { 0x80000000-0xffffffff }; }
 set whole { type mark; flags interval; elements = { 0-0xffffffff }; }
 set zero { type mark; flags interval; elements = { 0 }; }
 set last { type mark; flags interval; elements = { 0xffffffff }; }
 map verdicts { type mark : verdict; flags interval; elements = { 0x400-0x7ff : accept }; }
 map marks { type mark : mark; flags interval; elements = { 0x400-0x7ff : 0x12345678 }; }
}
NFT
nft list table inet mark_check'
