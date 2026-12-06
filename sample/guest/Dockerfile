# Guest userland (x86_64), built with --platform linux/amd64 and exported as an initramfs.
# The kernel modules (nf_tables, nft_*, nf_nat...) are added by the builder from the Debian kernel package.
FROM alpine:3.20
RUN apk add --no-cache kmod nftables util-linux-misc
COPY ns1.nft ns2.nft ns3.nft /etc/nft/
COPY ns-run /usr/local/bin/ns-run
COPY init /init
