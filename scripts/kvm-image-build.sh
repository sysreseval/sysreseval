#!/bin/bash
# Build the image of the virtual machine of the kathara-kvm engine of SRE: <kvm_dir>/image
# (system.qcow2, data-seed.img, stamp).  As root, on a host prepared by kvm-setup.sh, with the
# Internet (the Debian cloud image, the packages of Docker, the network plugin of Kathara with
# the switch types); a few minutes.  The image is the same for every host of a site: build it
# once and copy <kvm_dir>/image to the others (its owner there: the account of the virtual machine).
#
# What it does: downloads the Debian 13 cloud image (one dated build, pinned by its checksum)
# and starts it once with QEMU under the account of the machine.  cloud-init puts in it the
# files of scripts/etc/kvm-guest and the relay program, and runs sre-kvm-provision: Docker
# with its store on the data disk, the network plugin, the units of the guest (the relays, the
# clean-up, the programs that keep its memory and its clock), no ssh, AppArmor off as on the workstations.  The guest then powers itself off and the two disks
# become the image.  Nobody can log in to the machine: it has no password and no ssh.
#
# The Docker daemon of the image pulls straight from the registries, unless kvm_docker_config of
# params.py names a daemon.json of Docker (at a site whose hosts reach the registries through a
# mirror or a proxy: the host's own /etc/docker/daemon.json): its registry-mirrors,
# insecure-registries and proxies are given to the Docker of the image, during the build too (the
# network plugin is pulled through them); its other keys are left out, the guest setting its own.
# An image then carries the registry settings of the site it was built at: copy it only to the
# hosts of that site.
#
# Nothing is done when the image is there and was built from the same files and the same registry
# settings (FORCE=1 builds it again, with the packages of the day).  The disks of a host are made
# again from a new image at the next start of its virtual machine: the images of the labs it held
# are gone and must be preloaded again (sre preload-images --engine kathara-kvm).
#
# Environment: FORCE=1; KVM_IMAGE_TIMEOUT (seconds given to the guest, 1500); KVM_DOCKER_CONFIG
# (the daemon.json of this build in place of kvm_docker_config; empty: none).
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CONF="${SRE_KVM_CONF:-/etc/sre-kvm/host.env}"
GUEST="$ROOT/scripts/etc/kvm-guest"
RELAY="$ROOT/src/SRE/engine/kvm_relay.py"
VM="$ROOT/scripts/kvm-vm.sh"
SRC="$ROOT/src"
PYTHON="$ROOT/venv/bin/python"
[ -x "$PYTHON" ] || PYTHON=python3
# one dated build of the Debian 13 "generic" image (the "genericcloud" one has a reduced kernel),
# pinned by its SHA-512; cloud.debian.org sends the download to a mirror
DEBIAN_BUILD=20261123-2671
DEBIAN_IMAGE="debian-13-generic-amd64-$DEBIAN_BUILD.qcow2"
DEBIAN_URL="https://cloud.debian.org/images/cloud/trixie/$DEBIAN_BUILD/$DEBIAN_IMAGE"
DEBIAN_SHA512=562a4614952657a6ab8a89cda56eaf1bc85c8dfea51155184267bb6b6361eff215baf6afa2f8c2c8c2bad328ac6c30eead80664286ef4c8538368aeb7f87104f
SEED_DISK_SIZE=4G                   # the data disk of the image; a host grows its copy to kvm_disk_gb
BUILD_MEMORY_MB=2048
NIC_MAC=52:54:00:53:52:45           # also in kvm-vm.sh: the guest's network configuration names it
DONE_MARK=SRE-KVM-PROVISIONED
FAILED_MARK=SRE-KVM-FAILED
: "${FORCE:=}"
: "${KVM_IMAGE_TIMEOUT:=1500}"

case "${1:-}" in
    -h|--help)
        sed -n '2,/^set -eu$/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
        echo "usage: $(basename "$0")"
        exit 0;;
esac

fail() { echo "ERROR: $*" >&2; exit 1; }

param() {
    "$PYTHON" -W ignore -c 'import sys; sys.path.insert(0, sys.argv[1]); from SRE import params; print(getattr(params, sys.argv[2]))' \
        "$SRC" "$1" || fail "cannot read $1 in $SRC/SRE/params.py"
}

# registry_settings FILE: what the Docker of the guest takes of a daemon.json of Docker (its
# registry mirrors, the registries it reaches without a certificate it trusts, its proxies), as
# JSON on stdout; the other keys of the file, which would fight with what the guest sets, are
# named on stderr.  Exit 1, the reason on stderr, for a file that cannot be taken.
registry_settings() {
    "$PYTHON" -I -c '
import json, sys
path = sys.argv[1]
KEPT = ("insecure-registries", "proxies", "registry-mirrors")
PROXIES = ("http-proxy", "https-proxy", "no-proxy")
def refuse(why):
    sys.exit(f"{path}: {why}")
try:
    with open(path, encoding="utf-8") as stream:
        config = json.load(stream)
except OSError as e:
    refuse(e.strerror or str(e))
except ValueError as e:
    refuse(f"not JSON ({e})")
if not isinstance(config, dict):
    refuse("not a JSON object")
kept = {key: config[key] for key in KEPT if key in config}
if not kept:
    refuse("none of " + ", ".join(KEPT))
for key in ("insecure-registries", "registry-mirrors"):
    if key in kept and not (isinstance(kept[key], list) and all(isinstance(v, str) and v for v in kept[key])):
        refuse(f"{key}: a list of names is expected")
proxies = kept.get("proxies", {})
if not (isinstance(proxies, dict) and set(proxies) <= set(PROXIES) and all(isinstance(v, str) for v in proxies.values())):
    refuse("proxies: an object of strings is expected, whose keys are among " + ", ".join(PROXIES))
left = sorted(set(config) - set(KEPT))
if left:
    print(f"NOTE: left out of {path} (the virtual machine sets its own): " + ", ".join(left), file=sys.stderr)
print(json.dumps(kept, indent=2, sort_keys=True))
' "$1"
}

[ "$(id -u)" = 0 ] || fail "run this script as root"
[ -r "$CONF" ] || fail "$CONF is missing: prepare this host first (kvm-setup.sh)"
# shellcheck disable=SC1090
. "$CONF"
missing=""
for program in qemu-system-x86_64 curl mkfs.vfat sha512sum sha256sum base64 setpriv timeout python3; do
    command -v "$program" >/dev/null 2>&1 || missing="$missing $program"
done
[ -z "$missing" ] || fail "not installed:$missing (Debian packages: qemu-system-x86 curl dosfstools coreutils util-linux)"
[ "$(uname -m)" = x86_64 ] || fail "the image is built on an x86_64 host"
for file in sre-kvm-boot sre-kvm-clean sre-kvm-clock sre-kvm-memory sre-kvm-provision sre-kvm-boot.service \
        sre-kvm-clean.service sre-kvm-clock.service sre-kvm-api.service sre-kvm-display.service sre-kvm-ports.service \
        sre-kvm-memory.service; do
    [ -r "$GUEST/$file" ] || fail "$GUEST/$file is missing"
done

# the registry settings of the site given to the Docker of the image: kvm_docker_config of
# params.py, or KVM_DOCKER_CONFIG for this build (empty: none)
if [ "${KVM_DOCKER_CONFIG+set}" = set ]; then
    docker_config="$KVM_DOCKER_CONFIG"; docker_config_from=KVM_DOCKER_CONFIG
else
    docker_config="$(param kvm_docker_config)"; docker_config_from="kvm_docker_config of params.py"
    [ "$docker_config" != None ] || docker_config=""
fi
registry=""
if [ -n "$docker_config" ]; then
    registry="$(registry_settings "$docker_config")" \
        || fail "$docker_config_from = $docker_config: its registry settings cannot be given to the virtual machine"
fi

# ---- is there anything to do? -----------------------------------------------------------
# what the image is made from: the pinned build, every file put in the guest and the registry settings
recipe="$( { echo "$DEBIAN_BUILD $DEBIAN_SHA512 $SEED_DISK_SIZE $NIC_MAC"; cat "$GUEST"/sre-kvm-* "$RELAY"
             [ -z "$registry" ] || printf '%s\n' "$registry"; } | sha256sum | cut -d' ' -f1)"
image="$KVM_DIR/image"
if [ -z "$FORCE" ] && [ -s "$image/system.qcow2" ] && [ -s "$image/data-seed.img" ] \
        && [ "$(cut -d' ' -f1 "$image/stamp" 2>/dev/null)" = "$recipe" ]; then
    echo "The image of the virtual machine is already built: $(cat "$image/stamp")"
    exit 0
fi
! systemctl is-active --quiet sre-kvm-prepare.service 2>/dev/null \
    || fail "the virtual machine of this host runs: stop its projects first, the image is built while it is down"

# ---- the files of the build ---------------------------------------------------------------
build="$KVM_DIR/build"
install -d -m 0700 -o "$KVM_USER" -g "$KVM_USER" "$build"
if [ "$(sha512sum "$build/$DEBIAN_IMAGE" 2>/dev/null | cut -d' ' -f1)" != "$DEBIAN_SHA512" ]; then
    echo "Downloading $DEBIAN_IMAGE"
    rm -f "$build/$DEBIAN_IMAGE"
    curl -fsSL -o "$build/$DEBIAN_IMAGE.part" "$DEBIAN_URL" || fail "cannot download $DEBIAN_URL"
    got="$(sha512sum "$build/$DEBIAN_IMAGE.part" | cut -d' ' -f1)"
    [ "$got" = "$DEBIAN_SHA512" ] || fail "$DEBIAN_IMAGE: SHA-512 $got, expected $DEBIAN_SHA512"
    mv "$build/$DEBIAN_IMAGE.part" "$build/$DEBIAN_IMAGE"
fi
rm -f "$build/system.qcow2" "$build/data-seed.img" "$build/seed.img" "$build/console.log"
cp --sparse=always "$build/$DEBIAN_IMAGE" "$build/system.qcow2"
truncate -s "$SEED_DISK_SIZE" "$build/data-seed.img"

# what cloud-init does at the one boot of the build
seed="$(mktemp -d)"
mounted=""
cleanup() {
    [ -z "$mounted" ] || umount "$mounted" 2>/dev/null || true
    rm -rf "$seed"
    "$VM" release >/dev/null 2>&1 || true
}
trap cleanup EXIT
# put FILE PATH MODE: one entry of write_files
put() {
    printf "  - path: %s\n    permissions: '%s'\n    encoding: b64\n    content: %s\n" "$2" "$3" "$(base64 -w0 "$1")"
}
{
    echo '#cloud-config'
    echo 'hostname: sre-kvm'
    echo 'ssh_pwauth: false'
    echo 'write_files:'
    put "$RELAY" /usr/local/sbin/sre-kvm-relay 0755
    put "$GUEST/sre-kvm-boot" /usr/local/sbin/sre-kvm-boot 0755
    put "$GUEST/sre-kvm-clean" /usr/local/sbin/sre-kvm-clean 0755
    put "$GUEST/sre-kvm-clock" /usr/local/sbin/sre-kvm-clock 0755
    put "$GUEST/sre-kvm-memory" /usr/local/sbin/sre-kvm-memory 0755
    put "$GUEST/sre-kvm-provision" /usr/local/sbin/sre-kvm-provision 0755
    for unit in sre-kvm-boot.service sre-kvm-clean.service sre-kvm-api.service sre-kvm-display.service \
            sre-kvm-ports.service sre-kvm-memory.service sre-kvm-clock.service; do
        put "$GUEST/$unit" "/etc/systemd/system/$unit" 0644
    done
    printf 'fs.inotify.max_user_instances = 8192\nfs.inotify.max_user_watches = 1048576\n' > "$seed/sysctl"
    put "$seed/sysctl" /etc/sysctl.d/90-sre-kvm.conf 0644
    # shellcheck disable=SC2016
    printf 'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX apparmor=0"\n' > "$seed/grub"
    put "$seed/grub" /etc/default/grub.d/90-sre-kvm.cfg 0644
    # the registry settings of the site, which sre-kvm-boot adds to the daemon.json of the guest
    # (0600: the address of a proxy may hold a password)
    if [ -n "$registry" ]; then
        printf '%s\n' "$registry" > "$seed/docker-registry.json"
        put "$seed/docker-registry.json" /etc/sre-kvm/docker-registry.json 0600
    fi
    echo 'runcmd:'
    echo "  - [ sh, -c, \"if /usr/local/sbin/sre-kvm-provision > /var/log/sre-kvm-provision.log 2>&1; then echo $DONE_MARK > /dev/ttyS0; else tail -n 30 /var/log/sre-kvm-provision.log > /dev/ttyS0; echo $FAILED_MARK > /dev/ttyS0; fi\" ]"
    echo 'power_state:'
    echo '  mode: poweroff'
    echo '  message: the image of SRE is made'
    echo '  condition: true'
} > "$seed/user-data"
printf 'instance-id: sre-kvm-image-%s\nlocal-hostname: sre-kvm\n' "$recipe" > "$seed/meta-data"
truncate -s 8M "$build/seed.img"
mkfs.vfat -n CIDATA "$build/seed.img" >/dev/null
mounted="$seed/mnt"
mkdir "$mounted"
mount -o loop "$build/seed.img" "$mounted"
cp "$seed/user-data" "$seed/meta-data" "$mounted/"
umount "$mounted"
mounted=""
chown "$KVM_USER:$KVM_USER" "$build"/system.qcow2 "$build"/data-seed.img "$build"/seed.img

# ---- the one boot -------------------------------------------------------------------------
if [ -n "$registry" ]; then
    echo "The Docker daemon of the image gets the $(printf '%s\n' "$registry" | sed -n 's/^  "\([^"]*\)": .*/\1/p' | paste -sd, - | sed 's/,/, /g') of $docker_config"
fi
"$VM" modules || fail "the KVM modules cannot be loaded (a VirtualBox machine running?)"
echo "Building the image in a virtual machine (its console: $build/console.log)"
status=0
timeout "$KVM_IMAGE_TIMEOUT" setpriv --reuid "$KVM_USER" --regid "$KVM_USER" --init-groups \
    qemu-system-x86_64 -name sre-kvm-image -machine q35,accel=kvm -cpu host -smp 2 -m "${BUILD_MEMORY_MB}M" \
        -drive "file=$build/system.qcow2,if=none,id=d0,format=qcow2" \
        -device virtio-blk-pci,drive=d0,serial=sresys,bootindex=0 \
        -drive "file=$build/data-seed.img,if=none,id=d1,format=raw" \
        -device virtio-blk-pci,drive=d1,serial=sredata \
        -drive "file=$build/seed.img,if=none,id=d2,format=raw,readonly=on" \
        -device virtio-blk-pci,drive=d2,serial=sreseed \
        -netdev user,id=n0 -device "virtio-net-pci,netdev=n0,mac=$NIC_MAC" \
        -device virtio-rng-pci -display none -serial "file:$build/console.log" -no-reboot \
    || status=$?
"$VM" release >/dev/null 2>&1 || true
if ! grep -q "^$DONE_MARK" "$build/console.log" 2>/dev/null; then
    echo "---- the end of the console of the guest ($build/console.log)" >&2
    tail -n 40 "$build/console.log" 2>/dev/null | cut -c1-200 >&2 || true
    [ "$status" != 124 ] || fail "the guest did not finish in $KVM_IMAGE_TIMEOUT s"
    fail "the image was not made (QEMU ended with status $status)"
fi

# ---- the image ----------------------------------------------------------------------------
rm -rf "$image.new"
install -d -m 0700 -o "$KVM_USER" -g "$KVM_USER" "$image.new"
mv "$build/system.qcow2" "$build/data-seed.img" "$image.new/"
echo "$recipe $(date -u +%Y-%m-%dT%H:%M:%SZ) debian-$DEBIAN_BUILD" > "$image.new/stamp"
chown "$KVM_USER:$KVM_USER" "$image.new"/*
chmod 0600 "$image.new"/system.qcow2 "$image.new"/data-seed.img
rm -rf "$image.old"
[ ! -d "$image" ] || mv "$image" "$image.old"
mv "$image.new" "$image"
rm -rf "$image.old" "$build/seed.img"
echo "The image of the virtual machine is built: $(du -sh "$image" | cut -f1) in $image"
