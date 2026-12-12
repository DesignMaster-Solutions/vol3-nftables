#!/bin/sh
# Run only inside a fresh, network-isolated container. Never use --network host.
set -eu
# Build the sample guest first, or supply an imported copy of its rootfs via NFT_IMAGE.
docker run --rm --platform linux/amd64 --network none --cap-add NET_ADMIN --entrypoint /bin/sh "${NFT_IMAGE:-vol3-nftables-guest}" -c 'set -eu; nft --version; nft -f - <<"NFT"
table inet interval_check {
 set aligned_ports { type inet_service; flags interval; elements = { 1024-2047 }; }
 set all_ports { type inet_service; flags interval; elements = { 0-65535 }; }
 set tail_ports { type inet_service; flags interval; elements = { 32768-65535 }; }
 set one_port { type inet_service; flags interval; elements = { 1024 }; }
 set address_prefix { type ipv4_addr; flags interval; elements = { 10.0.0.0/24 }; }
 set ethernet_range { type ether_addr; flags interval; elements = { 00:00:00:00:04:00-00:00:00:00:07:ff }; }
}
NFT
nft list table inet interval_check'
