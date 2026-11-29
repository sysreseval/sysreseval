#!/bin/bash
# What the systemd units of the virtual machine of the kathara-kvm engine run (the units are
# written by scripts/kvm-setup.sh, which also writes the values read here: /etc/sre-kvm/host.env).
#
#   kvm-vm.sh prepare        (root) before anything of the machine starts: refuses when a VirtualBox
#                            machine runs (it holds the processor's virtualization) or when the
#                            image is not built; loads the KVM modules by name (a blacklist of the
#                            site only stops their automatic loading and is not touched), KVM
#                            taking the virtualization only while one of its machines exists;
#                            makes the disks of this host from the image, the first time and
#                            each time the image is another one (the images of the labs the
#                            machine held are then gone: preload them again)
#   kvm-vm.sh files          (the account of the machine) the file daemon: the shared directory,
#                            the users of the guest mapped to the subordinate ids of the account
#   kvm-vm.sh net            (the account) the network of the machine: outbound only, and no way
#                            from the guest to the services of the host's loopback
#   kvm-vm.sh run            (the account) QEMU, in the foreground
#   kvm-vm.sh stop           (the account) asks the guest to power down
#   kvm-vm.sh ended          (root) after QEMU: a start that failed leaves its reason
#   kvm-vm.sh release        (root) once everything has stopped: unloads the modules this script
#                            loaded, so that the host is as before
#   kvm-vm.sh modules        (root) the modules alone, for the build of the image (release undoes it)
#   kvm-vm.sh wait-socket PATH   returns once the unix socket PATH exists (10 s at most)
#   kvm-vm.sh state WORD [WHY]   writes the state file the engine reads
#
# The state file holds one line: "starting", "running", "stopped", or "refused REASON TEXT" /
# "failed TEXT", REASON being one of: virtualbox, image, kvm.
set -eu

CONF="${SRE_KVM_CONF:-/etc/sre-kvm/host.env}"
[ -r "$CONF" ] || { echo "ERROR: $CONF is missing: run the set-up of the kathara-kvm engine (kvm-setup.sh)" >&2; exit 1; }
# shellcheck disable=SC1090
. "$CONF"

RUN="$(dirname "$KVM_STATE")/vm"        # the sockets of the machine: the account's alone
# the modules this script loaded and has not unloaded yet, kept from one run of the machine to
# the next: one that was still in use at a `release` is tried again at the following one
MINE="$(dirname "$KVM_STATE")/modules"
MODULES="vhost_vsock kvm_intel kvm_amd kvm"
# what the modules above pull in
DEPENDENCIES="vmw_vsock_virtio_transport_common vhost vhost_iotlb vsock irqbypass"
UNLOAD_TRIES=15                         # 0.2 s apart: a module stays in use a moment after its last user
POWER_DOWN_WAIT=300                     # tenths of a second given to the guest to power itself off
WRITE_STATE=yes

state() {
    [ "$WRITE_STATE" = yes ] || return 0
    local file="$KVM_STATE"
    install -d -m 0755 "$(dirname "$file")"
    printf '%s\n' "$*" > "$file.tmp"
    chmod 0644 "$file.tmp"
    mv "$file.tmp" "$file"
}

refuse() {                              # refuse REASON TEXT: the start stops here, the engine says why
    state refused "$@"
    shift
    echo "refused: $*" >&2
    exit 1
}

as_root() {
    [ "$(id -u)" = 0 ] || { echo "ERROR: $1 runs as root" >&2; exit 1; }
}

virtualbox_runs() {
    ps -eo comm= | grep -q -E '^(VBoxHeadless|VirtualBoxVM|VBoxSDL)$'
}

mine() {
    grep -q -x "$1" "$MINE" 2>/dev/null
}

# load NAME [PARAMETER...]: load the module when it is not, and note it, with what it pulled
# in, as loaded by this script
load() {
    local name="$1" before module
    [ ! -d "/sys/module/$name" ] || return 0
    before="$(ls /sys/module)"
    modprobe "$@" 2>/dev/null || return 1
    for module in "$name" $DEPENDENCIES; do
        if [ -d "/sys/module/$module" ] && ! printf '%s\n' "$before" | grep -q -x "$module" && ! mine "$module"; then
            echo "$module" >> "$MINE"
        fi
    done
}

# unload NAME: when this script loaded it; forgotten once it is gone
unload() {
    local tries=0
    mine "$1" || return 0
    while [ -d "/sys/module/$1" ] && [ "$tries" -lt "$UNLOAD_TRIES" ]; do
        modprobe -r "$1" 2>/dev/null || sleep 0.2
        tries=$((tries + 1))
    done
    [ -d "/sys/module/$1" ] || sed -i "/^$1\$/d" "$MINE"
}

load_modules() {
    virtualbox_runs && refuse virtualbox "a VirtualBox machine runs on this host"
    install -d -m 0700 -o "$KVM_USER" -g "$KVM_USER" "$RUN"
    load kvm enable_virt_at_load=0 || load kvm || refuse kvm "the kvm module cannot be loaded"
    if [ ! -d /sys/module/kvm_intel ] && [ ! -d /sys/module/kvm_amd ]; then
        if grep -q -w vmx /proc/cpuinfo; then processor=kvm_intel; else processor=kvm_amd; fi
        load "$processor" || refuse kvm "the $processor module cannot be loaded (virtualization disabled in the firmware?)"
    fi
    load vhost_vsock || refuse kvm "the vhost_vsock module cannot be loaded"
    [ -c /dev/kvm ] || refuse kvm "no /dev/kvm on this host"
}

# from_image NAME SOURCE [SIZE]: the disk NAME of this host, a sparse copy of SOURCE (grown to SIZE)
from_image() {
    cp --sparse=always "$2" "$KVM_DIR/$1.tmp"
    [ -z "${3:-}" ] || truncate -s "$3" "$KVM_DIR/$1.tmp"
    chown "$KVM_USER:$KVM_USER" "$KVM_DIR/$1.tmp"
    chmod 0600 "$KVM_DIR/$1.tmp"
    mv "$KVM_DIR/$1.tmp" "$KVM_DIR/$1"
}

case "${1:-}" in
prepare)
    as_root prepare
    state starting
    image="$KVM_DIR/image"
    [ -s "$image/system.qcow2" ] && [ -s "$image/data-seed.img" ] && [ -s "$image/stamp" ] \
        || refuse image "the image of the virtual machine is not built"
    [ -s "$KVM_DIR/config.img" ] || refuse image "no configuration disk: run kvm-setup.sh again"
    load_modules
    if [ ! -s "$KVM_DIR/system.qcow2" ] || [ ! -s "$KVM_DIR/data.img" ] \
            || ! cmp -s "$image/stamp" "$KVM_DIR/disks.stamp"; then
        echo "the disks of this host are made from the image $(cat "$image/stamp")"
        rm -f "$KVM_DIR/disks.stamp" "$KVM_DIR/system.qcow2" "$KVM_DIR/data.img"
        from_image system.qcow2 "$image/system.qcow2"
        from_image data.img "$image/data-seed.img" "${KVM_DISK_GB}G"
        cp "$image/stamp" "$KVM_DIR/disks.stamp"
    fi
    ;;

modules)
    as_root modules
    WRITE_STATE=no
    load_modules
    ;;

files)
    exec "$KVM_VIRTIOFSD" --socket-path="$RUN/files.sock" --shared-dir="$KVM_SHARED" --sandbox=namespace \
        --uid-map=":0:$KVM_BASE_ID:65536:" --gid-map=":0:$KVM_BASE_ID:65536:" --cache=auto --xattr
    ;;

net)
    # the guest gets an address of its own and reaches the outside through the host's stack;
    # the address of its gateway does not lead to the loopback of the host
    exec passt --foreground --socket "$RUN/net.sock" --ipv4-only --no-map-gw \
        --address "$KVM_GUEST_ADDRESS" --netmask 24 --gateway "$KVM_GUEST_GATEWAY"
    ;;

run)
    : > "$KVM_DIR/console.log"
    exec qemu-system-x86_64 -name sre-kvm -machine q35,accel=kvm,memory-backend=mem0 -cpu host \
        -smp "$KVM_CPUS" -m "${KVM_MEMORY_MB}M" \
        -object "memory-backend-memfd,id=mem0,size=${KVM_MEMORY_MB}M,share=on" \
        -drive "file=$KVM_DIR/system.qcow2,if=none,id=d0,format=qcow2,discard=unmap" \
        -device virtio-blk-pci,drive=d0,serial=sresys,bootindex=0 \
        -drive "file=$KVM_DIR/data.img,if=none,id=d1,format=raw,discard=unmap" \
        -device virtio-blk-pci,drive=d1,serial=sredata \
        -drive "file=$KVM_DIR/config.img,if=none,id=d2,format=raw,readonly=on" \
        -device virtio-blk-pci,drive=d2,serial=sreconf \
        -device "vhost-vsock-pci,guest-cid=$KVM_CID" \
        -chardev "socket,id=fs0,path=$RUN/files.sock" -device vhost-user-fs-pci,chardev=fs0,tag=srehome \
        -device virtio-balloon-pci,free-page-reporting=on \
        -netdev "stream,id=n0,server=off,addr.type=unix,addr.path=$RUN/net.sock" \
        -device virtio-net-pci,netdev=n0,mac=52:54:00:53:52:45 \
        -device virtio-rng-pci \
        -display none -serial "file:$KVM_DIR/console.log" \
        -qmp "unix:$RUN/qmp.sock,server=on,wait=off" 2> "$KVM_DIR/qemu.err"
    ;;

stop)
    # the guest is asked to power itself off, as by the button of a computer, and waited for:
    # systemd ends what is left of the unit as soon as this command returns
    "$KVM_PYTHON" "$KVM_RELAY" power-down --connect "unix:$RUN/qmp.sock" 2>/dev/null || exit 0
    waited=0
    while [ -n "${MAINPID:-}" ] && kill -0 "$MAINPID" 2>/dev/null && [ "$waited" -lt "$POWER_DOWN_WAIT" ]; do
        sleep 0.1
        waited=$((waited + 1))
    done
    ;;

ended)
    # after QEMU, however it ended: one that did not end well leaves its reason in the state
    # file.  A VirtualBox machine started meanwhile is the usual one (KVM then cannot take the
    # processor's virtualization)
    as_root ended
    if [ "${SERVICE_RESULT:-success}" != success ]; then
        if virtualbox_runs; then
            state refused virtualbox "a VirtualBox machine runs on this host"
        else
            state failed "$(tail -n 1 "$KVM_DIR/qemu.err" 2>/dev/null | cut -c1-200)"
        fi
    fi
    ;;

release)
    as_root release
    # only what this script loaded: the modules, then what they had pulled in
    for module in $MODULES $DEPENDENCIES; do
        unload "$module"
    done
    rm -rf "$RUN"
    case "$(cut -d' ' -f1 "$KVM_STATE" 2>/dev/null)" in
        refused|failed) ;;              # the reason stays until the next start
        *) state stopped;;
    esac
    ;;

wait-socket)
    for _ in $(seq 100); do
        [ -S "$2" ] && exit 0
        sleep 0.1
    done
    echo "ERROR: $2 did not appear" >&2
    exit 1
    ;;

state)
    shift
    state "$@"
    ;;

*)
    sed -n '2,/^set -eu$/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
