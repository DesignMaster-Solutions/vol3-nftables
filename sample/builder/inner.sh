#!/bin/bash
# Runs inside the builder container with the work directory mounted at /work.
set -euo pipefail
cd /work
KVER="${KVER:-6.1.0-54-cloud-amd64}"
MEM="${MEM:-512}"
OUT="nftables-$KVER.elf"
# nf_tables and the expression modules the guest rulesets use; their DWARF (from the -dbg package) goes into the ISF
GUEST_MODULES="nf_tables nft_ct nft_nat nft_chain_nat nft_masq nft_redir nft_log nft_limit nf_log_syslog nfnetlink_log bridge nft_meta_bridge nft_counter nf_log_ipv4 nf_log_ipv6"

apt_kernel_list() {
  . /etc/os-release
  if [ -n "${SUITE:-}" ] && [ "$SUITE" != "$VERSION_CODENAME" ]; then  # kernel from another suite than the tools
    echo "deb [arch=amd64] http://deb.debian.org/debian $SUITE main" > /etc/apt/sources.list.d/kernel.list
  fi
  apt-get update -qq
}
unpack() {  # dpkg-deb -x reports a false EOF on the 5.10 -dbg data.tar.xz; plain tar reads it
  dpkg-deb -x "$1" "$2" || ar p "$1" data.tar.xz | tar -xJ -C "$2"
}

if [ ! -d "modules/lib/modules/$KVER" ]; then
  apt_kernel_list
  mkdir -p debs && (cd debs && apt-get download "linux-image-$KVER:amd64")
  rm -rf kimg && mkdir kimg && unpack debs/linux-image-${KVER}_*.deb kimg
  [ -f "vmlinuz-$KVER" ] || cp "kimg/boot/vmlinuz-$KVER" .
  mkdir -p modules && mv kimg/lib modules/ 2>/dev/null || mv kimg/usr/lib modules/
  rm -rf kimg
fi

# vmlinux and the debug copies of the netfilter modules (nf_tables is a module on Debian: its types are not in the
# vmlinux DWARF, see the check at the end)
if [ ! -f "vmlinux-$KVER" ] || [ ! -d dbgmod ]; then
  [ -f /etc/apt/sources.list.d/kernel.list ] || apt_kernel_list
  mkdir -p debs && (cd debs && apt-get download "linux-image-$KVER-dbg:amd64")
  rm -rf kpkg && mkdir kpkg && unpack debs/linux-image-$KVER-dbg_*.deb kpkg
  # bullseye ships a one-line stub in /boot and the real System.map in the -dbg package
  cp "$(ls "kpkg/usr/lib/debug/boot/System.map-$KVER" 2>/dev/null || echo "kimg/boot/System.map-$KVER")" .
  cp "kpkg/usr/lib/debug/boot/vmlinux-$KVER" .
  rm -rf dbgmod && mkdir dbgmod
  find kpkg/usr/lib/debug/lib/modules/$KVER/kernel/net/netfilter -name 'nf_tables.ko*' -o -name 'nft_*.ko*' \
    | xargs -I{} cp {} dbgmod/
  dpkg-deb -f debs/linux-image-$KVER-dbg_*.deb Version > kernel.version
  rm -rf kpkg debs/linux-image-$KVER-dbg_*.deb
fi
ls dbgmod | tr '\n' ' '; echo

echo "[inner] building initramfs from rootfs.tar"
rm -rf /tmp/rootfs && mkdir /tmp/rootfs && tar -xf rootfs.tar -C /tmp/rootfs
M="modules/lib/modules/$KVER"
depmod -b modules "$KVER"
python3 - "$M" $GUEST_MODULES > /tmp/mods <<'PYM'
import os, re, sys
root, want = sys.argv[1], sys.argv[2:]
dep = {}
for line in open(os.path.join(root, "modules.dep")):
    k, _, v = line.partition(":")
    dep[k] = v.split()
name = lambda p: re.sub(r"\.ko(\.\w+)?$", "", os.path.basename(p)).replace("-", "_")
out, todo = set(), [k for k in dep if name(k) in want]
builtin = {name(x.strip()) for x in open(os.path.join(root, "modules.builtin"))}
missing = set(want) - {name(k) for k in todo} - builtin
print(f"[inner] not in this kernel: {sorted(missing)}" if missing else "[inner] all guest modules found", file=sys.stderr)
while todo:
    k = todo.pop()
    if k not in out:
        out.add(k); todo += dep[k]
print("\n".join(sorted(out)))
PYM
cat /tmp/mods
mkdir -p "/tmp/rootfs/lib/modules/$KVER"
cp "$M"/modules.order "$M"/modules.builtin* "/tmp/rootfs/lib/modules/$KVER/" 2>/dev/null || true
(cd "$M" && cpio -pdm --quiet "/tmp/rootfs/lib/modules/$KVER" < /tmp/mods)
depmod -b /tmp/rootfs "$KVER"
(cd /tmp/rootfs && find . -print0 | cpio --null -o -H newc --quiet) | gzip -1 > initramfs.gz
rm -rf /tmp/rootfs

echo "[inner] booting guest (TCG, ${MEM} MB)"
rm -f serial.log qmp.sock "$OUT"
qemu-system-x86_64 -machine q35 -accel tcg -cpu max,la57=off -smp 1 -m "$MEM" \
  -kernel "vmlinuz-$KVER" -initrd initramfs.gz \
  -append "console=ttyS0 rdinit=/init quiet" \
  -display none -serial file:serial.log -monitor none \
  -qmp unix:qmp.sock,server=on,wait=off -no-reboot &
QPID=$!

for i in $(seq 1 900); do
  grep -q GUEST_READY_FOR_DUMP serial.log 2>/dev/null && break
  kill -0 "$QPID" 2>/dev/null || { echo "qemu died"; cat serial.log; exit 1; }
  if grep -q GUEST_FAILED serial.log 2>/dev/null; then cat serial.log; kill "$QPID"; exit 1; fi
  sleep 2
done
grep -q GUEST_READY_FOR_DUMP serial.log || { echo "timeout waiting for guest"; cat serial.log; exit 1; }
cat serial.log

echo "[inner] dump-guest-memory"
OUT="$OUT" python3 - <<'PY'
import json, os, socket
s = socket.socket(socket.AF_UNIX); s.connect("/work/qmp.sock"); f = s.makefile("rw")
def cmd(c, **a):
    f.write(json.dumps({"execute": c, "arguments": a} if a else {"execute": c}) + "\n"); f.flush()
    while True:
        r = json.loads(f.readline())
        if "return" in r or "error" in r:
            return r
f.readline(); print(cmd("qmp_capabilities"))
print(cmd("stop"))
print(cmd("dump-guest-memory", paging=False, protocol="file:/work/" + os.environ["OUT"]))
print(cmd("quit"))
PY
wait "$QPID" || true
ls -la "$OUT"

if [ ! -f "isf/linux/$KVER.json.xz" ]; then
  echo "[inner] dwarf2json ($(cat /usr/local/share/dwarf2json.rev))"
  mkdir -p isf/linux
  # vmlinux gives symbols and types; the netfilter modules add only their types (their symbols are relocated at
  # load time: the plugins resolve them through the module's kallsyms in the dump)
  TYPES=(); for k in dbgmod/*; do TYPES+=(--elf-types "$k"); done
  dwarf2json linux --elf "vmlinux-$KVER" --system-map "System.map-$KVER" "${TYPES[@]}" \
    | xz -T0 -6 > "isf/linux/$KVER.json.xz"
fi
xz -dc "isf/linux/$KVER.json.xz" | python3 -c '
import json, sys
u = json.load(sys.stdin)["user_types"]
need = ["nft_table", "nft_chain", "nft_base_chain", "nft_rule", "nft_expr", "nft_expr_ops", "nft_expr_type",
        "nft_set", "nft_set_ext", "nft_set_ops", "nft_rbtree_elem", "nft_payload", "nft_cmp_expr", "nft_bitwise",
        "nft_immediate_expr", "nft_lookup", "nft_meta", "nft_ct", "nft_nat", "nft_log"]
miss = [t for t in need if t not in u] + ([] if "nft_limit_priv" in u or "nft_limit" in u else ["nft_limit(_priv)"])
print("[inner] ISF nf_tables types:", "missing " + str(miss) if miss else "all present")
sys.exit(1 if miss else 0)'

ls -la isf/linux
cp serial.log "serial-$KVER.log"
sha256sum "$OUT" | tee "$OUT.sha256"
echo "[inner] done"
