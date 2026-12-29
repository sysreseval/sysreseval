#!/bin/bash
# The kernel of the guests (stage "kernel" of ../Dockerfile): the User Mode Linux of Debian's sources, corrected by the patches
# beside this file and configured as Debian's own package user-mode-linux but for the lines of sre.config.  Writes
# /out/kernel (linux.uml, its configuration, its patches, where it comes from) and /out/modules (the modules kept), and
# leaves nothing else behind.
#
# usage: build.sh [DIRECTORY]
# DIRECTORY: what another image with a guest (podman13, wifi13) wants besides what storage13 has, in files that may be missing:
# modules.kept (more modules to keep: a path under kernel/ a line, a directory or a .ko), modules.required (more names to
# check) and sre.config (more lines over those of ours: without it the kernel itself is the same).
set -euo pipefail
export LC_ALL=C
here=$(cd "$(dirname "$0")" && pwd)
more=${1:+$(cd "$1" && pwd)}
# more FILE: the lines of a list of DIRECTORY, nothing when it has none
more() { if [ -n "$more" ] && [ -e "$more/$1" ]; then list "$more/$1"; fi; }
# list FILE: the lines of a list without its comments
list() { sed 's/#.*//; s/[[:space:]]*$//; /^$/d' "$1"; }
configs=("$here/sre.config")
if [ -n "$more" ] && [ -e "$more/sre.config" ]; then configs+=("$more/sre.config"); fi
series=6.12
work=$(mktemp -d)
trap 'cd /; rm -rf "$work"' EXIT

arch=$(dpkg --print-architecture)
if [ "$arch" != amd64 ]; then
    echo "the kernel of the guests: amd64 only (no guest system of another architecture in our images; this is $arch)" >&2
    exit 1
fi

apt-get update
apt-get install -y --no-install-recommends gcc make bc bison flex libc6-dev libssl-dev libelf-dev perl python3-minimal \
    xz-utils kmod cpio rsync patch
cd "$work"
# _apt, the account apt downloads with, may not enter a private directory: it says so and downloads all the same
apt-get download user-mode-linux "linux-source-$series"
dpkg -x user-mode-linux_*.deb uml
dpkg -x "linux-source-${series}"_*.deb source
version=$(dpkg-deb -f "linux-source-${series}"_*.deb Version)
rm -f ./*.deb
mkdir tree
tar -x -f "source/usr/src/linux-source-$series.tar.xz" -C tree --strip-components=1
rm -rf source
zcat uml/usr/share/doc/user-mode-linux/config.gz > debian.config

# ----- the corrections: a patch that no longer applies as it is stops the build (corrected in Debian's sources since then?)
cd tree
for file in "$here"/*.patch; do
    patch -p1 --fuzz=0 --no-backup-if-mismatch < "$file"
done

# ----- the configuration
export ARCH=um SUBARCH=x86_64 KBUILD_BUILD_USER=sre KBUILD_BUILD_HOST=storage13
scripts/kconfig/merge_config.sh -m -O . ../debian.config "${configs[@]}" > ../merge.log
make -s olddefconfig
wrong=0
while IFS= read -r line; do
    case $line in
        CONFIG_*=*) grep -qxF -- "$line" .config || { echo "sre.config: $line is not in the configuration" >&2; wrong=1; } ;;
        "# CONFIG_"*" is not set")
            name=${line#\# }; name=${name% is not set}
            if grep -q "^$name=" .config; then echo "sre.config: $(grep "^$name=" .config) all the same" >&2; wrong=1; fi ;;
    esac
done < <(cat "${configs[@]}")
[ $wrong = 0 ]

# ----- the kernel and its modules
make -s -j"$(nproc)" linux modules
release=$(make -s kernelrelease)
make -s modules_install INSTALL_MOD_PATH="$work/all" INSTALL_MOD_STRIP=1
strip --strip-unneeded -o "$work/linux.uml" linux
cd "$work"

# ----- the modules kept: device-mapper and md, NFS, SMB (and the UTF-8 table of its file names), overlay and FUSE, the ciphers and TLS, quotas, netfilter (nftables and
# iptables), the traffic control, PPP, SCSI and iSCSI (both ends), the packet sockets of tcpdump, the sockets as ss reads them, IPv6, and every module one
# of them needs (modules.dep: dm-crypt needs encrypted-keys, of security/keys)
from=$work/all/lib/modules/$release
to=/out/modules/$release
mkdir -p "$to/kernel" /out/kernel
cp "$from"/modules.* "$to/"
cd "$from"
for d in arch crypto lib drivers/md fs/autofs fs/configfs fs/fuse fs/lockd fs/netfs fs/nfs fs/nfs_common fs/nfsd \
         fs/nls/nls_utf8.ko fs/overlayfs fs/quota fs/smb net/ipv4 net/ipv6 net/netfilter net/packet net/sched net/sunrpc net/tls net/unix \
         drivers/block/loop.ko drivers/block/zram drivers/net/dummy.ko drivers/net/ifb.ko drivers/net/veth.ko drivers/net/ppp drivers/net/slip \
         drivers/scsi drivers/target \
         $(more modules.kept); do
    if [ -e "kernel/$d" ]; then find "kernel/$d" -name '*.ko'; fi
done | sort -u > "$work/wanted"
awk 'NR == FNR { wanted[$1] = 1; next } { sub(/:$/, "", $1) } $1 in wanted { for (i = 1; i <= NF; i++) print $i }' \
    "$work/wanted" modules.dep | sort -u > "$work/kept"
xargs cp --parents -t "$to" < "$work/kept"

# ----- nothing a lab needs is missing
{ cat "$work/kept"; cat modules.builtin; } | sed 's|.*/||; s|\.ko$||' | tr - _ | sort -u > "$work/there"
missing=$({ list "$here/modules.required"; more modules.required; } | tr - _ | sort -u | comm -23 - "$work/there")
if [ -n "$missing" ]; then
    echo "modules.required: neither built in nor kept: ${missing//$'\n'/ }" >&2
    exit 1
fi
mkdir -p /lib/modules
ln -sfn "$to" "/lib/modules/$release"
depmod -a "$release"

install -m 755 "$work/linux.uml" /out/kernel/linux.uml
install -m 644 "$work/tree/.config" /out/kernel/config
install -m 644 "$work/uml/usr/share/doc/user-mode-linux/copyright" /out/kernel/copyright
install -m 644 "$here"/*.patch /out/kernel/
echo "$release" > /out/kernel/release
cat > /out/kernel/SOURCE <<END
linux.uml and its modules (in root.img) are built from the Debian source package linux, version $version
(the binary package linux-source-$series, https://snapshot.debian.org/package/linux/$version/), with the
patches beside this file and the configuration of the file config: that of Debian's package user-mode-linux,
changed by images/storage13/kernel/sre.config of SRE.  The kernel is under the GNU GPL, version 2.
END
du -sh /out/*
