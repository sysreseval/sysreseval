#!/bin/bash
# What the systemd units of the virtual machine of the kathara-kvm engine run (the units are
# written by scripts/kvm-setup.sh, which also writes the values read here: /etc/sre-kvm/host.env).
#
#   kvm-vm.sh prepare        (root) before anything of the machine starts: refuses when a VirtualBox
#                            machine runs (it holds the processor's virtualization) or when the
#                            image is not built; loads the KVM modules by name (a blacklist of the
#                            site only stops their automatic loading and is not touched), KVM
#                            taking the virtualization only while one of its machines exists;
#                            refuses a directory of the machine (KVM_DIR) that another account
#                            than root could put its own in the place of; has the account of
#                            the machine make the disks (below)
#   kvm-vm.sh disks          (the account of the machine) makes the disks of this host from the
#                            image, the first time and each time the image is another one (the
#                            images of the labs the machine held are then gone: preload them
#                            again).  Root names no path in the directory of the machine, which
#                            is the account's: a name there is whatever the account made of it
#   kvm-vm.sh files          (the account of the machine) the file daemon: the shared directory,
#                            the users of the guest mapped to the subordinate ids of the account
#   kvm-vm.sh net            (the account) the network of the machine: outbound only, and no way
#                            from the guest to the services of the host's loopback
#   kvm-vm.sh part-failed files|net   (root) after the file daemon or the network, however it
#                            ended: one that could not be started leaves its reason, and what
#                            was started for the machine is stopped.  (One that dies under a
#                            running machine is left to the journal: the machine and the
#                            projects in it go on without it.)
#   kvm-vm.sh run            (the account) QEMU, in the foreground
#   kvm-vm.sh stop           (the account) asks the guest to power down
#   kvm-vm.sh ended          (root) after QEMU: a start that failed leaves its reason
#   kvm-vm.sh release        (root) once everything has stopped: unloads the modules this script
#                            loaded, so that the host is as before
#   kvm-vm.sh modules        (root) the modules alone, for the build of the image (release undoes it)
#   kvm-vm.sh wait-socket PATH   returns once the unix socket PATH exists (10 s at most, and
#                            no longer than the program of the unit lives)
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
# The socket of passt is in a directory of /tmp made for each run, $RUN/net being a link to it:
# the AppArmor profile Debian ships for passt lets it create its socket under /tmp (where passt
# puts it by default) or in a home directory, nowhere else, and has no site file to add a path to.
NET_DIR_PATTERN="/tmp/sre-kvm.XXXXXXXX"
# the modules this script loaded and has not unloaded yet, kept from one run of the machine to
# the next: one that was still in use at a `release` is tried again at the following one
MINE="$(dirname "$KVM_STATE")/modules"
# the directory of /tmp `prepare` made for this run, its name kept where root alone writes:
# `release` removes that one, never what a link of the account's directory names
NET_DIR_MADE="$(dirname "$KVM_STATE")/net-dir"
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

as_account() {                          # as the account of the machine, with its own group and no other
    setpriv --reuid "$KVM_USER" --regid "$KVM_USER" --clear-groups "$@"
}

# only_root_changes DIRECTORY: it and every directory above it, as the path is written and as it
# resolves, are root's and closed to the writes of everybody else
only_root_changes() {
    local path
    for path in "$1" "$(realpath -m -- "$1")"; do
        while :; do
            [ "$(stat -L -c %u "$path" 2>/dev/null)" = 0 ] || return 1
            [ $(( 0$(stat -L -c %a "$path") & 022 )) = 0 ] || return 1
            [ "$path" != / ] || break
            path="$(dirname "$path")"
        done
    done
}

remove_net_dir() {                      # the directory `prepare` made in /tmp, and no other
    local made
    made="$(cat "$NET_DIR_MADE" 2>/dev/null || true)"
    case "$made" in
        /tmp/sre-kvm.*/*|*..*) ;;
        /tmp/sre-kvm.*) rm -rf "$made";;
    esac
    rm -f "$NET_DIR_MADE"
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

# from_image NAME SOURCE [SIZE]: the disk NAME of this host, a sparse copy of SOURCE (grown to
# SIZE); run by the account of the machine
from_image() {
    rm -f "$KVM_DIR/$1.tmp"
    cp --sparse=always "$2" "$KVM_DIR/$1.tmp"
    [ -z "${3:-}" ] || truncate -s "$3" "$KVM_DIR/$1.tmp"
    chmod 0600 "$KVM_DIR/$1.tmp"
    mv "$KVM_DIR/$1.tmp" "$KVM_DIR/$1"
}

case "${1:-}" in
prepare)
    as_root prepare
    state starting
    # the path must lead where root thinks: the account of the machine alone works in it, but
    # the tests below and the units read it by its name
    only_root_changes "$(dirname "$KVM_DIR")" && [ -d "$KVM_DIR" ] && [ ! -L "$KVM_DIR" ] \
        || refuse image "the directory of the virtual machine ($KVM_DIR) is not a directory in a place that is root's alone: run kvm-setup.sh again"
    image="$KVM_DIR/image"
    [ -s "$image/system.qcow2" ] && [ -s "$image/data-seed.img" ] && [ -s "$image/stamp" ] \
        || refuse image "the image of the virtual machine is not built"
    [ -s "$KVM_DIR/config.img" ] || refuse image "no configuration disk: run kvm-setup.sh again"
    load_modules
    remove_net_dir                      # (one a run that never reached `release` left)
    net_dir="$(mktemp -d "$NET_DIR_PATTERN")"
    printf '%s\n' "$net_dir" > "$NET_DIR_MADE"
    chown "$KVM_USER:$KVM_USER" "$net_dir"
    as_account ln -sfn "$net_dir" "$RUN/net"
    if ! as_account "$0" disks; then
        state failed "its disks could not be made from its image: see journalctl -u sre-kvm-prepare.service"
        exit 1
    fi
    ;;

disks)
    [ "$(id -u)" != 0 ] || { echo "ERROR: disks runs as the account of the machine ($KVM_USER)" >&2; exit 1; }
    image="$KVM_DIR/image"
    umask 077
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
    # the address of its gateway does not lead to the loopback of the host.  Names: the guest
    # is told one address of its network, whose DNS queries passt hands to the resolver of the
    # host, whatever it is (a server of the site, or the stub of systemd-resolved on the
    # loopback, which passt gives to no guest once the gateway does not lead there).  That
    # resolver is named to passt: given an address to announce, it no longer reads it itself
    resolver="$(awk '$1 == "nameserver" && $2 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ { print $2; exit }' /etc/resolv.conf 2>/dev/null)"
    if [ -n "$resolver" ]; then
        set -- --dns-forward "$KVM_GUEST_DNS" --dns "$KVM_GUEST_DNS" --dns-host "$resolver"
    else
        echo "no IPv4 name server in /etc/resolv.conf: the virtual machine resolves no name" >&2
        set --
    fi
    exec passt --foreground --socket "$(readlink "$RUN/net")/net.sock" --ipv4-only --no-map-gw \
        --address "$KVM_GUEST_ADDRESS" --netmask 24 --gateway "$KVM_GUEST_GATEWAY" "$@"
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
        -netdev "stream,id=n0,server=off,addr.type=unix,addr.path=$RUN/net/net.sock" \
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

part-failed)
    as_root part-failed
    if [ "${SERVICE_RESULT:-success}" != success ]; then
        case "${2:-}" in
            net) what="its network (passt) could not be started: see journalctl -u sre-kvm-net.service";;
            *) what="its file daemon (virtiofsd) could not be started: see journalctl -u sre-kvm-files.service";;
        esac
        # only while the machine is being started: then it never starts, and nothing tells
        # systemd that what was started for it is no longer needed (stopping the first part
        # stops the others).  The first reason stays: the other part, stopped by that, ends
        # badly too, the state being "failed" by then.
        if [ "$(cut -d' ' -f1 "$KVM_STATE" 2>/dev/null)" = starting ]; then
            state failed "$what"
            systemctl --no-block stop sre-kvm-prepare.service 2>/dev/null || true
        fi
    fi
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
            # (read as the account: the file is in its directory, and what a name there
            # leads to is not root's to print)
            state failed "$(as_account tail -n 1 "$KVM_DIR/qemu.err" 2>/dev/null | tr -d '\000-\037\177' | cut -c1-200)"
        fi
    fi
    ;;

release)
    as_root release
    # only what this script loaded: the modules, then what they had pulled in
    for module in $MODULES $DEPENDENCIES; do
        unload "$module"
    done
    remove_net_dir
    rm -rf "$RUN"
    case "$(cut -d' ' -f1 "$KVM_STATE" 2>/dev/null)" in
        refused|failed) ;;              # the reason stays until the next start
        *) state stopped;;
    esac
    ;;

wait-socket)
    for _ in $(seq 100); do
        [ -S "$2" ] && exit 0
        # the program that makes it has ended (systemd names it to this command): no socket will come
        if [ -n "${MAINPID:-}" ] && ! kill -0 "$MAINPID" 2>/dev/null; then break; fi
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
