#!/bin/bash
# Prepare this host for the kathara-kvm engine of SRE: the labs run by Kathara and a Docker
# daemon inside a KVM virtual machine of the host.  As root, once; running it again changes
# nothing that is already right.  The parameters come from params.py (kvm_dir, kvm_user,
# kvm_docker_socket, kvm_state_file, kvm_observe_socket, kvm_memory_mb, kvm_cpus, kvm_disk_gb,
# kvm_idle_seconds, sre_user_public_dir, sre_host_ip, docker_gid).
#
# What it does:
# - checks the programs (Debian packages: qemu-system-x86 virtiofsd passt uidmap e2fsprogs);
# - creates the account of the virtual machine (kvm_user: a system account, member of the kvm
#   group), with one range of 65536 subordinate uids and gids: the users of the guest are
#   mapped to it, so that what a machine of a lab writes in the shared directory of its
#   project never belongs to root on the host;
# - creates kvm_dir (the account's, closed to everybody else) with the secret of the relay,
#   and the configuration disk the guest reads at each boot (the secret, the shared path);
# - writes /etc/sre-kvm/host.env (what the units read) and the units of systemd, and enables
#   the socket: the first connection to kvm_docker_socket starts the relay, which starts the
#   virtual machine; the machine is stopped once it has no project and nothing has used its
#   daemon for kvm_idle_seconds.  While it is down, no KVM module is loaded.  The web agent
#   measures the projects of the machine through kvm_observe_socket, which the relay opens
#   while it runs: what is asked there neither starts the machine nor keeps it running;
# - orders the units of SRE that stop projects (the web agent, the wipe at shutdown) after the
#   virtual machine and its relay, so that a shutdown stops them, and their projects, first.
#
# It does not build the image of the virtual machine: `make kvm-image` (scripts/kvm-image-build.sh),
# once on a host, the result being copied to the others (kvm_dir/image).
#
# Environment: KVM_CID (the vsock address of the guest, 42), KVM_SUBID_FIRST (the first
# subordinate id when the account has none: above every existing range by default),
# KVM_ORDERED_UNITS (the units ordered before the machine; empty: none), KVM_GUEST_ADDRESS,
# KVM_GUEST_GATEWAY and KVM_GUEST_DNS (the network between the guest and the host's own stack,
# a /24 that only exists between them: 10.0.2.15, 10.0.2.2, and 10.0.2.3 where the guest finds
# the resolver of the host; hosts of the site with addresses of that /24 are not reached from
# the machines of the labs: choose another one there).
set -e

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RANGE_SIZE=65536
CONF_DIR=/etc/sre-kvm
UNIT_DIR=/etc/systemd/system
API_PORT=2375                       # the vsock port of the Docker API in the guest
DISPLAY_PORT=6000                   # the vsock port of the display relay on the host
DISPLAY_PORTS=6000-6099             # the X displays :0 to :99 of the host
: "${KVM_CID:=42}"
: "${KVM_GUEST_ADDRESS:=10.0.2.15}"
: "${KVM_GUEST_GATEWAY:=10.0.2.2}"
: "${KVM_GUEST_DNS:=${KVM_GUEST_GATEWAY%.*}.3}"
: "${KVM_ORDERED_UNITS=sre-agent.service sysreseval-agent.service sre-wipe-at-shutdown.service}"

case "${1:-}" in
    -h|--help)
        sed -n '2,/^set -e$/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
        echo "usage: $(basename "$0")"
        exit 0;;
esac

fail() { echo "ERROR: $*" >&2; exit 1; }
note() { echo "NOTE: $*"; }

[ -f "$ROOT/src/SRE/params.py" ] || fail "no params.py of SRE in $ROOT/src/SRE (the kathara-kvm engine is set up from a checkout)"
SRC="$ROOT/src"
PYTHON="$ROOT/venv/bin/python"
[ -x "$PYTHON" ] || PYTHON=python3
[ "$(id -u)" = 0 ] || fail "run this script as root"
[ -d /run/systemd/system ] || fail "systemd is not running here: run this script once the host has booted"

param() {
    "$PYTHON" -W ignore -c 'import sys; sys.path.insert(0, sys.argv[1]); from SRE import params; print(getattr(params, sys.argv[2]))' \
        "$SRC" "$1" || fail "cannot read $1 in $SRC/SRE/params.py"
}
dir="$(param kvm_dir)"; user="$(param kvm_user)"; socket="$(param kvm_docker_socket)"
state="$(param kvm_state_file)"; cpus="$(param kvm_cpus)"
# the memory of the machine: the parameter, or half of the memory of this host when it is None
# (kvm_memory_of_host() of params.py, which the web agent calls too: one figure for both)
memory_given="$(param kvm_memory_mb)"
case "$memory_given" in
    None) ;;
    ''|0|*[!0-9]*) fail "kvm_memory_mb = $memory_given: a number of MiB is expected, or None for half of the memory of the host";;
esac
memory="$("$PYTHON" -W ignore -c 'import sys; sys.path.insert(0, sys.argv[1]); from SRE import params; print(params.kvm_memory_of_host())' \
    "$SRC")" || fail "cannot compute the memory of the virtual machine from $SRC/SRE/params.py"
disk="$(param kvm_disk_gb)"; idle="$(param kvm_idle_seconds)"
# the memory of the guest (its program sre-kvm-memory): what its machines of the labs leave it,
# and the file cache it keeps before giving memory back to the host
spare="$(param kvm_spare_mb)"; cache="$(param kvm_cache_mb)"
for pair in "the memory of the virtual machine=$memory" "kvm_spare_mb=$spare" "kvm_cache_mb=$cache"; do
    case "${pair#*=}" in ''|*[!0-9]*) fail "${pair%%=*} = ${pair#*=}: a number of MiB is expected";; esac
done
[ $((spare + cache)) -lt "$memory" ] \
    || fail "kvm_spare_mb + kvm_cache_mb = $((spare + cache)) MiB: no memory is left for the machines of the labs (the virtual machine has $memory MiB)"
shared="$(param sre_user_public_dir)"; host_ip="$(param sre_host_ip)"; cli_gid="$(param docker_gid)"
[ "$cpus" != None ] || cpus=$(( ($(nproc) + 1) / 2 ))
case "$dir" in /*) ;; *) fail "kvm_dir = $dir: an absolute path is expected";; esac
[ "$(dirname "$socket")" = "$(dirname "$state")" ] || fail "kvm_docker_socket and kvm_state_file must be in one directory"
# where the web agent measures the projects of the machine: in the directory kvm-vm.sh makes for
# the sockets of the machine (the relay, which runs as the account, creates it there)
observe="$(param kvm_observe_socket)"
[ "$(dirname "$observe")" = "$(dirname "$state")/vm" ] || fail "kvm_observe_socket = $observe: expected in $(dirname "$state")/vm"

# ---- what must be installed -------------------------------------------------------------
virtiofsd=""
for candidate in /usr/lib/qemu/virtiofsd /usr/libexec/virtiofsd "$(command -v virtiofsd 2>/dev/null)"; do
    if [ -n "$candidate" ] && [ -x "$candidate" ]; then virtiofsd="$candidate"; break; fi
done
missing=""
for program in qemu-system-x86_64 passt newuidmap newgidmap mkfs.ext4 modprobe python3; do
    command -v "$program" >/dev/null 2>&1 || missing="$missing $program"
done
[ -n "$virtiofsd" ] || missing="$missing virtiofsd"
[ -z "$missing" ] || fail "not installed:$missing (Debian packages: qemu-system-x86 virtiofsd passt uidmap e2fsprogs kmod)"
getent group kvm >/dev/null || fail "no group kvm on this host (it comes with the package qemu-system-x86)"
getent group "$cli_gid" >/dev/null || fail "no group with the gid $cli_gid (docker_gid of params.py)"
grep -q -w -E 'vmx|svm' /proc/cpuinfo || fail "the processors of this host have no hardware virtualization (or the firmware disables it)"

# ---- the account and its subordinate ids ------------------------------------------------
if ! getent passwd "$user" >/dev/null; then
    useradd --system --user-group --home-dir "$dir" --no-create-home --shell /usr/sbin/nologin \
        --comment "virtual machine of the kathara-kvm engine of SRE" "$user"
    echo "account $user created"
fi
id -nG "$user" | tr ' ' '\n' | grep -q -x kvm || { usermod --append --groups kvm "$user"; echo "$user added to the group kvm"; }
range_of() { awk -F: -v u="$user" '$1 == u { print $2, $3; exit }' "$1" 2>/dev/null; }
highest_end() { cat /etc/subuid /etc/subgid 2>/dev/null | awk -F: '$2 + $3 > m { m = $2 + $3 } END { print m + 0 }'; }
if [ -z "$(range_of /etc/subuid)" ] && [ -z "$(range_of /etc/subgid)" ]; then
    end="$(highest_end)"
    first="${KVM_SUBID_FIRST:-$(( (end / RANGE_SIZE + 1) * RANGE_SIZE ))}"
    [ "$first" -ge "$end" ] || fail "KVM_SUBID_FIRST = $first is inside an existing range of subordinate ids"
    [ "$first" -ge 100000 ] || first=100000
    last=$((first + RANGE_SIZE - 1))
    for id in "$first" "$last"; do
        ! getent passwd "$id" >/dev/null || fail "the uid $id is an account of this host: choose another KVM_SUBID_FIRST"
    done
    usermod --add-subuids "$first-$last" --add-subgids "$first-$last" "$user"
    echo "subordinate ids of $user: $first-$last"
fi
for file in /etc/subuid /etc/subgid; do
    set -- $(range_of "$file")
    [ -n "${2:-}" ] || fail "$user has a range in /etc/subuid or /etc/subgid but none in $file"
    [ "$2" -ge "$RANGE_SIZE" ] || fail "the range of $user in $file has $2 ids: $RANGE_SIZE are needed"
done
set -- $(range_of /etc/subuid); base="$1"
set -- $(range_of /etc/subgid)
[ "$1" = "$base" ] || fail "the ranges of $user in /etc/subuid ($base) and /etc/subgid ($1) must start at the same id"

# ---- the directory of the machine, its secret, its configuration disk -------------------
case "$(stat -f -c %T "$(dirname "$dir")" 2>/dev/null)" in
    nfs*) fail "kvm_dir = $dir is on NFS: the disks of the virtual machine need a local disk";;
esac
if [ ! -d "$dir" ]; then
    install -d -m 0700 -o "$user" -g "$user" "$dir"
    # btrfs: disk images are rewritten in place, which copy-on-write fragments (no effect elsewhere)
    chattr +C "$dir" 2>/dev/null || true
fi
chown "$user:$user" "$dir"
chmod 0700 "$dir"
if [ ! -s "$dir/token" ]; then
    (umask 077; od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > "$dir/token"; echo >> "$dir/token")
    chown "$user:$user" "$dir/token"
    echo "secret of the relay written: $dir/token"
fi
# what the guest reads at each boot; made again at each run (a path or the secret may have changed)
staging="$(mktemp -d)"
trap 'rm -rf "$staging"' EXIT
printf 'SRE_KVM_TOKEN=%s\nSRE_KVM_SHARED=%s\nSRE_KVM_HOST_IP=%s\nSRE_KVM_API_PORT=%s\nSRE_KVM_DISPLAY_PORT=%s\nSRE_KVM_DISPLAY_PORTS=%s\n' \
    "$(tr -d '\n' < "$dir/token")" "$shared" "$host_ip" "$API_PORT" "$DISPLAY_PORT" "$DISPLAY_PORTS" > "$staging/config.env"
printf 'SRE_KVM_SPARE_MB=%s\nSRE_KVM_CACHE_MB=%s\n' "$spare" "$cache" >> "$staging/config.env"
chmod 0600 "$staging/config.env"
if [ ! -s "$dir/config.img" ] || [ "$(cat "$dir/config.sum" 2>/dev/null)" != "$(sha256sum < "$staging/config.env")" ]; then
    rm -f "$dir/config.img.tmp"
    truncate -s 4M "$dir/config.img.tmp"
    mkfs.ext4 -q -F -L SRECONF -d "$staging" "$dir/config.img.tmp"
    chown "$user:$user" "$dir/config.img.tmp"; chmod 0600 "$dir/config.img.tmp"
    mv "$dir/config.img.tmp" "$dir/config.img"
    (umask 077; sha256sum < "$staging/config.env" > "$dir/config.sum")
    echo "configuration disk written: $dir/config.img"
fi
[ -d "$shared" ] || install -d -m 0755 -o "$(param sre_user)" "$shared"
# the account of the virtual machine serves that directory to the guest: it must enter it (a
# home directory as useradd makes it is closed to the other accounts)
runuser -u "$user" -- test -r "$shared" -a -x "$shared" \
    || fail "the account $user cannot enter $shared (sre_user_public_dir of params.py), the directory the virtual machine shares with the host: chmod 755 $shared"

# ---- what the units read ----------------------------------------------------------------
# write_if_changed FILE LINE...: true when the file was written
write_if_changed() {
    local file="$1" wanted; shift
    wanted="$(printf '%s\n' "$@")"
    [ "$(cat "$file" 2>/dev/null)" != "$wanted" ] || return 1
    install -d -m 0755 "$(dirname "$file")"
    printf '%s\n' "$wanted" > "$file"
    chmod 0644 "$file"
    echo "written: $file"
}
changed=no
write_if_changed "$CONF_DIR/host.env" \
    "# written by $(basename "$0") of SRE: the virtual machine of the kathara-kvm engine on this host" \
    "KVM_DIR=$dir" "KVM_USER=$user" "KVM_STATE=$state" "KVM_MEMORY_MB=$memory" "KVM_CPUS=$cpus" \
    "KVM_DISK_GB=$disk" "KVM_CID=$KVM_CID" "KVM_BASE_ID=$base" "KVM_SHARED=$shared" \
    "KVM_GUEST_ADDRESS=$KVM_GUEST_ADDRESS" "KVM_GUEST_GATEWAY=$KVM_GUEST_GATEWAY" "KVM_GUEST_DNS=$KVM_GUEST_DNS" \
    "KVM_VIRTIOFSD=$virtiofsd" "KVM_PYTHON=$(command -v python3)" \
    "KVM_RELAY=$ROOT/src/SRE/engine/kvm_relay.py" && changed=yes

vm="$ROOT/scripts/kvm-vm.sh"
relay="$(command -v python3) $ROOT/src/SRE/engine/kvm_relay.py"
run_dir="$(dirname "$socket")"
header="# written by $(basename "$0") of SRE (the kathara-kvm engine)"
write_if_changed "$UNIT_DIR/sre-kvm-docker.socket" "$header" \
    '[Unit]' 'Description=Docker daemon of the SRE virtual machine, as the host reaches it' \
    '[Socket]' "ListenStream=$socket" 'SocketMode=0660' 'SocketUser=root' "SocketGroup=$cli_gid" \
    'DirectoryMode=0755' 'Service=sre-kvm-relay.service' 'TriggerLimitIntervalSec=0' \
    '[Install]' 'WantedBy=sockets.target' && changed=yes
write_if_changed "$UNIT_DIR/sre-kvm-relay.service" "$header" \
    '[Unit]' 'Description=Relay of the Docker daemon of the SRE virtual machine' \
    'Wants=sre-kvm.service' 'After=sre-kvm.service' 'StartLimitIntervalSec=0' \
    '[Service]' "User=$user" \
    "ExecStart=$relay api-host --listen systemd --connect vsock:$KVM_CID:$API_PORT --token $dir/token --idle $idle --state $state --observe unix:$observe" && changed=yes
write_if_changed "$UNIT_DIR/sre-kvm-prepare.service" "$header" \
    '[Unit]' 'Description=Host side of the SRE virtual machine (KVM modules, disks)' 'StopWhenUnneeded=yes' \
    'StartLimitIntervalSec=0' \
    '[Service]' 'Type=oneshot' 'RemainAfterExit=yes' "ExecStart=$vm prepare" "ExecStopPost=$vm release" && changed=yes
write_if_changed "$UNIT_DIR/sre-kvm-files.service" "$header" \
    '[Unit]' 'Description=File daemon of the SRE virtual machine' 'StopWhenUnneeded=yes' \
    'Requires=sre-kvm-prepare.service' 'After=sre-kvm-prepare.service' \
    '[Service]' "User=$user" "ExecStart=$vm files" "ExecStartPost=$vm wait-socket $run_dir/vm/files.sock" \
    "ExecStopPost=+$vm part-failed files" 'SuccessExitStatus=1' && changed=yes
write_if_changed "$UNIT_DIR/sre-kvm-net.service" "$header" \
    '[Unit]' 'Description=Network of the SRE virtual machine' 'StopWhenUnneeded=yes' \
    'Requires=sre-kvm-prepare.service' 'After=sre-kvm-prepare.service' \
    '[Service]' "User=$user" "ExecStart=$vm net" "ExecStartPost=$vm wait-socket $run_dir/vm/net/net.sock" \
    "ExecStopPost=+$vm part-failed net" && changed=yes
write_if_changed "$UNIT_DIR/sre-kvm.service" "$header" \
    '[Unit]' 'Description=Virtual machine of the kathara-kvm engine of SRE' 'StopWhenUnneeded=yes' \
    'StartLimitIntervalSec=0' \
    'Requires=sre-kvm-prepare.service sre-kvm-files.service sre-kvm-net.service' \
    'After=sre-kvm-prepare.service sre-kvm-files.service sre-kvm-net.service' \
    'Wants=sre-kvm-display.service' \
    '[Service]' "User=$user" 'SupplementaryGroups=kvm' "ExecStart=$vm run" \
    "ExecStartPost=+$vm state running" "ExecStop=$vm stop" "ExecStopPost=+$vm ended" \
    'TimeoutStopSec=60' 'KillMode=mixed' && changed=yes
write_if_changed "$UNIT_DIR/sre-kvm-display.service" "$header" \
    '[Unit]' 'Description=X displays of the host for the SRE virtual machine' \
    'PartOf=sre-kvm.service' 'After=sre-kvm.service' \
    '[Service]' "User=$user" \
    "ExecStart=$relay display-host --listen vsock:$DISPLAY_PORT --ports $DISPLAY_PORTS --token $dir/token --peer-cid $KVM_CID" \
    'Restart=on-failure' 'RestartSec=2' && changed=yes
# the units of SRE that stop projects: after the machine at boot, so before it at a shutdown.
# After its relay too: systemd would otherwise stop the relay while they stop their projects
# (seen at a reboot: the socket was still there and nothing served it, so the last evaluation
# and the stop of a project of the machine waited for nothing, then `sre wipe` did until
# systemd killed it seven minutes later)
for unit in $KVM_ORDERED_UNITS; do
    systemctl cat "$unit" >/dev/null 2>&1 || continue
    write_if_changed "$UNIT_DIR/$unit.d/10-sre-kvm.conf" "$header" '[Unit]' \
        'After=sre-kvm-docker.socket sre-kvm-relay.service sre-kvm.service' && changed=yes
done
[ "$changed" = no ] || systemctl daemon-reload
systemctl is-enabled --quiet sre-kvm-docker.socket 2>/dev/null || systemctl enable --quiet sre-kvm-docker.socket
systemctl is-active --quiet sre-kvm-docker.socket || systemctl start sre-kvm-docker.socket

# ---- what is left to say ----------------------------------------------------------------
[ "$memory_given" = None ] && half=" (half of the memory of this host)" || half=""
echo "The kathara-kvm engine is set up on this host: $memory MiB at most$half, $cpus processor(s), the users of the guest are the ids $base to $((base + RANGE_SIZE - 1)) of the host."
if [ "$spare" = 0 ]; then limit="the machines of the labs have no memory limit in it"; else limit="the machines of the labs leave $spare MiB to its system"; fi
if [ "$cache" = 0 ]; then back="it keeps its file cache (it ends up holding the $memory MiB)"; else back="its file cache above $cache MiB goes back to the host"; fi
echo "Its memory: $limit, $back (read at its next start)."
[ -s "$dir/image/system.qcow2" ] || note "the image of the virtual machine is not there: build it with 'make kvm-image' in $ROOT (or copy $dir/image from a host that has it)"
allowed="$("$PYTHON" -W ignore -c 'import sys; sys.path.insert(0, sys.argv[1]); from SRE import params; print(" ".join(params.host_allowed_engines()))' "$SRC" 2>/dev/null || true)"
case " $allowed " in
    *" kathara-kvm "*) ;;
    *) note "params.py does not allow the engine on this host yet: container_engines_allowed (or container_engines_allowed_by_host) must name \"kathara-kvm\" (it allows: ${allowed:-?})";;
esac
if command -v VBoxManage >/dev/null 2>&1; then
    note "VirtualBox is installed here: while the virtual machine of SRE runs no VirtualBox machine can start, and a lab that needs it is refused while a VirtualBox machine runs"
fi
# What sre runs the code of a lab as once it has given root up: sre_user, the group docker_gid,
# no other group.  A Docker daemon of the host (not the one of the virtual machine) that
# answers it is root for whoever asks.
lab_user="$(param sre_user)"; docker_socket="$(param docker_socket_path)"
if [ -S "$docker_socket" ] && command -v setpriv >/dev/null 2>&1 \
        && setpriv --reuid "$lab_user" --regid "$cli_gid" --clear-groups test -w "$docker_socket" 2>/dev/null; then
    note "the Docker daemon of this host ($docker_socket) answers what sre runs a lab as ($lab_user, group $(getent group "$cli_gid" | cut -d: -f1)): the code of a lab can ask it for anything root does, so giving root up before a lab is loaded (root_only_at_entry of params.py) protects nothing on this host"
    note "that is the price of a Docker store kept on the host (the Kathara engine allowed beside this one, or the images copied from it: images_from_other_stores, sre preload-images --from-other-stores); without that need: remove Docker from the host, or disable docker.service and docker.socket, or set docker_gid to the group of $lab_user"
fi
