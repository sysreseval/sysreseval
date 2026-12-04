#!/bin/bash
# Prepare this host for the kathara-kvm engine of SRE: the labs run by Kathara and a Docker
# daemon inside a KVM virtual machine of the host.  As root, once; running it again changes
# nothing that is already right.  The parameters come from params.py (kvm_dir, kvm_user,
# kvm_docker_socket, kvm_state_file, kvm_observe_socket, kvm_ports_file, kvm_memory_mb, kvm_cpus, kvm_disk_gb,
# kvm_idle_seconds, sre_user_public_dir, sre_host_ip, sre_user, and the functions
# host_account_gid() and host_gives_root_up()).
#
# What it does:
# - checks the programs (Debian packages: qemu-system-x86 virtiofsd passt uidmap e2fsprogs);
# - creates the account of the virtual machine (kvm_user: a system account, member of the kvm
#   group), with one range of 65536 subordinate uids and gids: the users of the guest are
#   mapped to it, so that what a machine of a lab writes in the shared directory of its
#   project never belongs to root on the host;
# - creates kvm_dir (the account's, closed to everybody else) with the secret of the relay,
#   and the configuration disk the guest reads at each boot (the secret, the shared path).
#   Units that run as root work for that directory: it is refused where a directory above it is
#   not root's alone (another account could put its own in its place), and what is in it is
#   made by the account of the machine itself, root naming no path there;
# - writes /etc/sre-kvm/host.env (what the units read) and the units of systemd, and enables
#   the socket, which belongs to sre_user (the sre commands reach it by their uid, whatever
#   their group): the first connection to kvm_docker_socket starts the relay, which starts the
#   virtual machine; the machine is stopped once it has no project and nothing has used its
#   daemon for kvm_idle_seconds.  While it is down, no KVM module is loaded.  The web agent
#   measures the projects of the machine through kvm_observe_socket, which the relay opens
#   while it runs: what is asked there neither starts the machine nor keeps it running.  While
#   the machine runs, a relay of the host publishes on the host the ports its machines of the
#   labs publish (TCP and UDP, from net.ipv4.ip_unprivileged_port_start up: it has no
#   capability), and writes what it serves to kvm_ports_file for the engine;
# - orders the units of SRE that stop projects (the web agent, the wipe at shutdown) after the
#   virtual machine and its relay, so that a shutdown stops them, and their projects, first;
# - on a host none of whose engines needs root, where sre gives root up before the code of a
#   lab runs (root_only_at_entry of params.py), takes sre_user out of the groups that open the
#   Docker daemon of the host (who asks that daemon is root; not the daemon of the virtual
#   machine), restarts its user manager when it had started with such a group and runs no
#   project, and ends by saying whether anything that runs as sre_user still reaches that
#   daemon.  Run before params.py allows the engine on the host, it leaves the account in the
#   group and says to run it again.
#
# It does not build the image of the virtual machine: `make kvm-image` (scripts/kvm-image-build.sh),
# once on a host, the result being copied to the others (kvm_dir/image).
#
# Environment: KVM_CID (the vsock address of the guest, 42), KVM_SUBID_FIRST (the first
# subordinate id when the account has none: by default the first range above every existing
# range that holds no uid nor gid of an account or a group of the host; a KVM_SUBID_FIRST whose
# range holds one is refused),
# KVM_ORDERED_UNITS (the units ordered before the machine; empty: none), KVM_GUEST_ADDRESS,
# KVM_GUEST_GATEWAY and KVM_GUEST_DNS (the network between the guest and the host's own stack,
# a /24 that only exists between them: 10.0.2.15, 10.0.2.2, and 10.0.2.3 where the guest finds
# the resolver of the host; hosts of the site with addresses of that /24 are not reached from
# the machines of the labs: choose another one there), SRE_KEEP_DOCKER_GROUP (yes: sre_user
# stays a member of the groups that open the Docker daemon of the host).
set -e

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RANGE_SIZE=65536
ID_PROBE_STEP=1024                  # a directory that does not list its accounts is asked every that many ids of a range
CONF_DIR=/etc/sre-kvm
UNIT_DIR=/etc/systemd/system
API_PORT=2375                       # the vsock port of the Docker API in the guest
DISPLAY_PORT=6000                   # the vsock port of the display relay on the host
DISPLAY_PORTS=6000-6099             # the X displays :0 to :99 of the host
PORTS_PORT=2376                     # the vsock port of the relay of the published ports in the guest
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
param_call() {      # the answer of a function of params.py that takes no argument
    "$PYTHON" -W ignore -c 'import sys; sys.path.insert(0, sys.argv[1]); from SRE import params; print(getattr(params, sys.argv[2])())' \
        "$SRC" "$1" || fail "cannot ask $1() of $SRC/SRE/params.py"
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
shared="$(param sre_user_public_dir)"; host_ip="$(param sre_host_ip)"
# the account of the sre commands (the code of a lab runs as it), the group they work with on
# this host, and whether they give root up for good before the code of a lab runs
lab_user="$(param sre_user)"; cli_gid="$(param_call host_account_gid)"; gives_root_up="$(param_call host_gives_root_up)"
docker_socket="$(param docker_socket_path)"; docker_group_name="$(param docker_group)"
[ "$cpus" != None ] || cpus=$(( ($(nproc) + 1) / 2 ))
case "$dir" in /*) ;; *) fail "kvm_dir = $dir: an absolute path is expected";; esac
[ "$(dirname "$socket")" = "$(dirname "$state")" ] || fail "kvm_docker_socket and kvm_state_file must be in one directory"
# where the web agent measures the projects of the machine: in the directory kvm-vm.sh makes for
# the sockets of the machine (the relay, which runs as the account, creates it there)
observe="$(param kvm_observe_socket)"
[ "$(dirname "$observe")" = "$(dirname "$state")/vm" ] || fail "kvm_observe_socket = $observe: expected in $(dirname "$state")/vm"
# what the relay of the published ports serves: a file of the runtime directory of its unit
ports_file="$(param kvm_ports_file)"
ports_dir="$(dirname "$ports_file")"
case "$ports_dir" in
    /run/*/*) fail "kvm_ports_file = $ports_file: expected in a directory of /run itself (/run/<name>/<file>)";;
    /run/?*) ;;
    *) fail "kvm_ports_file = $ports_file: expected in a directory of /run itself (/run/<name>/<file>)";;
esac

# ---- what must be installed -------------------------------------------------------------
virtiofsd=""
for candidate in /usr/lib/qemu/virtiofsd /usr/libexec/virtiofsd "$(command -v virtiofsd 2>/dev/null)"; do
    if [ -n "$candidate" ] && [ -x "$candidate" ]; then virtiofsd="$candidate"; break; fi
done
missing=""
for program in qemu-system-x86_64 passt newuidmap newgidmap mkfs.ext4 modprobe python3 setpriv; do
    command -v "$program" >/dev/null 2>&1 || missing="$missing $program"
done
[ -n "$virtiofsd" ] || missing="$missing virtiofsd"
[ -z "$missing" ] || fail "not installed:$missing (Debian packages: qemu-system-x86 virtiofsd passt uidmap e2fsprogs kmod)"
getent group kvm >/dev/null || fail "no group kvm on this host (it comes with the package qemu-system-x86)"
getent group "$cli_gid" >/dev/null || fail "no group with the gid $cli_gid (docker_gid of params.py), the group the sre commands work with on a host one of whose engines needs root: give this host its engines in params.py first (container_engines_allowed_by_host), or set docker_gid"
grep -q -w -E 'vmx|svm' /proc/cpuinfo || fail "the processors of this host have no hardware virtualization (or the firmware disables it)"

# >>> the Docker daemon and the account (the same lines in podman-setup.sh and kvm-setup.sh)
# Who asks a Docker daemon that runs as root is root.  On a host where sre gives root up before
# the code of a lab runs (none of its engines needs root: host_gives_root_up() of params.py),
# nothing that runs as the account of the engine may reach the daemon of the host: the sre
# commands work there with the own group of the account (host_account_gid() of params.py), and
# the account leaves the groups that open the socket of the daemon (SRE_KEEP_DOCKER_GROUP=yes
# in the environment: it stays a member).
# Expects: lab_user, lab_uid, lab_gid (the account, its uid, its primary group), cli_gid (the
# group the sre commands work with on this host), gives_root_up (True or False),
# docker_socket, docker_group_name, SRC, PYTHON, and the functions param, fail and note.
declare -F say >/dev/null || say() { :; }
declare -F run >/dev/null || run() { "$@"; }
group_name() { getent group "$1" | cut -d: -f1; }
docker_gids() {         # the groups that open the Docker daemon of this host, the own group of the account left out
    {
        [ ! -S "$docker_socket" ] || stat -c %g "$docker_socket"
        getent group "$docker_group_name" | cut -d: -f3
    } | sort -u | grep -v -x "$lab_gid" || true
}
docker_groups_of_the_account() {    # the names of those the account is a member of
    local gid
    for gid in $(docker_gids); do
        case " $(id -G "$lab_user") " in *" $gid "*) group_name "$gid";; esac
    done
}
docker_processes_of_the_account() {     # the pids of its processes that have one of those groups: started before it left them
    local gids; gids="$(docker_gids | tr '\n' ' ')"
    [ -n "${gids// /}" ] || return 0
    # shellcheck disable=SC2086
    "$PYTHON" -W ignore -c 'import sys
sys.path.insert(0, sys.argv[1])
from SRE import procscan
found = set()
for gid in sys.argv[3:]:
    found.update(procscan.processes_with_group(int(sys.argv[2]), int(gid)) or [])
print(" ".join(str(pid) for pid in sorted(found)))' "$SRC" "$lab_uid" $gids 2>/dev/null || true
}
check_the_group_of_the_account() {
    local declared; declared="$(param sre_gid)"
    [ "$declared" != "$lab_gid" ] || return 0
    if [ "$gives_root_up" = True ]; then
        fail "sre_gid = $declared in params.py, and the primary group of $lab_user on this host is $lab_gid ($(group_name "$lab_gid")): on a host whose engines need no root the sre commands work with sre_gid, which must be that group"
    fi
    note "sre_gid = $declared in params.py, and the primary group of $lab_user on this host is $lab_gid ($(group_name "$lab_gid")): on a host whose engines need no root the sre commands work with sre_gid, which must be that group."
}
leave_the_groups_of_docker() {
    local group
    [ "$gives_root_up" = True ] || return 0
    for group in $(docker_groups_of_the_account); do
        if [ "${SRE_KEEP_DOCKER_GROUP:-no}" = yes ]; then
            say "$lab_user stays a member of the group $group (SRE_KEEP_DOCKER_GROUP=yes)"
        elif run gpasswd -d "$lab_user" "$group" >/dev/null 2>&1; then
            echo "$lab_user taken out of the group $group: nothing that runs as $lab_user may ask the Docker daemon of this host, which is root for whoever asks (SRE_KEEP_DOCKER_GROUP=yes keeps it a member)"
        else
            say "gpasswd -d $lab_user $group failed: the membership does not come from /etc/group"
        fi
    done
}
manager_of_the_account_has_docker() {   # its user manager started while the account was in such a group
    local pid; pid="$(systemctl show --property MainPID --value "user@$lab_uid.service" 2>/dev/null || true)"
    [ -n "$pid" ] && [ "$pid" != 0 ] || return 1
    case " $(docker_processes_of_the_account) " in *" $pid "*) return 0;; esac
    return 1
}
units_of_sre_in_the_manager() {         # how many networks (srelab-*) and machines (libpod-*) of projects it runs
    setpriv --reuid "$lab_uid" --regid "$lab_gid" --clear-groups env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin \
        XDG_RUNTIME_DIR="/run/user/$lab_uid" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$lab_uid/bus" \
        systemctl --user list-units --plain --no-legend 'srelab-*' 'libpod-*' 2>/dev/null 3>&- | grep -c . || true
}
restart_the_manager_that_has_docker() {
    # A user manager runs any unit the account asks for, with the groups it started with: one
    # that started before the account left the group is restarted.  That ends everything it
    # runs: only done when it runs nothing of SRE (else: the last check says which processes).
    local running
    [ "$gives_root_up" = True ] && [ "${SRE_KEEP_DOCKER_GROUP:-no}" != yes ] || return 0
    [ -z "$(docker_groups_of_the_account)" ] || return 0     # still a member: it would start with the group again
    manager_of_the_account_has_docker || return 0
    running="$(units_of_sre_in_the_manager)"
    say "the user manager of $lab_user has a group that opens the Docker daemon; units srelab-* or libpod-* it runs: $running"
    [ "$running" = 0 ] || return 0
    run systemctl restart "user@$lab_uid.service"
    echo "user manager of $lab_user restarted: it had started with a group that opens the Docker daemon of this host"
}
tell_whether_docker_is_within_reach() {     # tell_… yes|no: whether params.py allows the engine of this script on this host
    local groups processes within=""
    if [ ! -S "$docker_socket" ]; then
        say "no Docker daemon on this host ($docker_socket)"
        return 0
    fi
    groups="$(docker_groups_of_the_account | tr '\n' ' ')"; groups="${groups% }"
    if [ "$gives_root_up" != True ]; then
        # an engine of the host needs that daemon, or root is kept while a lab runs: by design
        say "this host is not one where sre gives root up before the code of a lab (its engines, root_only_at_entry of params.py): $lab_user reaches the Docker daemon as before"
        if [ "${1:-yes}" = no ] && [ -n "$groups" ]; then
            note "$lab_user is a member of the group $groups, which opens the Docker daemon of this host ($docker_socket). Once params.py gives this host engines that need no root, run this script again: it takes $lab_user out of that group. Until then sre status says there that the daemon is within reach of $lab_user."
        fi
        return 0
    fi
    # What sre runs the code of a lab as once it has given root up: the account, the group of
    # the commands, no other group
    if setpriv --reuid "$lab_user" --regid "$cli_gid" --clear-groups test -w "$docker_socket" 2>/dev/null; then
        within=yes
        note "the Docker daemon of this host ($docker_socket) answers what sre runs a lab as ($lab_user, group $(group_name "$cli_gid")): the code of a lab can ask it for anything root does, so giving root up before a lab is loaded (root_only_at_entry of params.py) protects nothing on this host. Its socket must be open neither to that group nor to everybody."
    fi
    # what a session of the account starts with: sg, cron, its user manager (which runs any unit it is asked)
    if [ -z "$within" ] && setpriv --reuid "$lab_user" --regid "$lab_gid" --init-groups test -w "$docker_socket" 2>/dev/null; then
        within=yes
        note "$lab_user reaches the Docker daemon of this host ($docker_socket) with its groups (${groups:-$(id -Gn "$lab_user")}): the code of a lab can ask it for anything root does (sg, cron, a unit of its user manager), so giving root up before a lab is loaded (root_only_at_entry of params.py) protects nothing on this host."
        if [ "${SRE_KEEP_DOCKER_GROUP:-no}" = yes ]; then
            note "That is what SRE_KEEP_DOCKER_GROUP=yes asks for: without it this script takes $lab_user out of that group."
        else
            note "That membership does not come from /etc/group (a directory of the site?): it is to be removed where it comes from."
        fi
    fi
    processes="$(docker_processes_of_the_account)"
    if [ -n "$processes" ]; then
        within=yes
        # shellcheck disable=SC2086
        note "$(set -- $processes; echo $#) process(es) of $lab_user, started before, still have a group that opens the Docker daemon of this host (pids: $processes): they keep it until they end. Its user manager (user@$lab_uid.service) is restarted by this script once it runs no project; the next boot does it too."
    fi
    [ -n "$within" ] || say "nothing that runs as $lab_user reaches the Docker daemon of this host ($docker_socket)"
}
# <<< the Docker daemon and the account
lab_uid="$(id -u "$lab_user" 2>/dev/null)" || fail "no account $lab_user on this host (sre_user of params.py)"
lab_gid="$(id -g "$lab_user")"
check_the_group_of_the_account
leave_the_groups_of_docker
restart_the_manager_that_has_docker

# ---- the account and its subordinate ids ------------------------------------------------
if ! getent passwd "$user" >/dev/null; then
    useradd --system --user-group --home-dir "$dir" --no-create-home --shell /usr/sbin/nologin \
        --comment "virtual machine of the kathara-kvm engine of SRE" "$user"
    echo "account $user created"
fi
id -nG "$user" | tr ' ' '\n' | grep -q -x kvm || { usermod --append --groups kvm "$user"; echo "$user added to the group kvm"; }
range_of() { awk -F: -v u="$user" '$1 == u { print $2, $3; exit }' "$1" 2>/dev/null; }
highest_end() { cat /etc/subuid /etc/subgid 2>/dev/null | awk -F: '$2 + $3 > m { m = $2 + $3 } END { print m + 0 }'; }
# The users of the guest are the subordinate ids of the account on the host: an id of that range
# that is also an account (or a group) of the host would give that account what the machines of
# the labs write in the shared directory, and the reverse.  (Seen on a workstation: its LDAP
# accounts went up to uid 220274, and the range this script picked started at 196608; only the two
# ends of a range were checked.)
# ids_taken FIRST LAST: the uids and gids of the accounts and groups of this host from FIRST to
# LAST, highest first.  What a directory lists (getent passwd: the files, sssd with enumerate =
# true) is seen whole; a directory that does not list its accounts is asked id by id, at the two
# ends of the range and every ID_PROBE_STEP ids.
ids_taken() {
    local first="$1" last="$2" id
    {
        getent passwd | cut -d: -f3
        getent group | cut -d: -f3
        id="$first"
        while :; do
            getent passwd "$id" >/dev/null 2>&1 && echo "$id"
            getent group "$id" >/dev/null 2>&1 && echo "$id"
            [ "$id" -lt "$last" ] || break
            id=$((id + ID_PROBE_STEP))
            [ "$id" -le "$last" ] || id="$last"
        done
    } | awk -v first="$first" -v last="$last" '$1 ~ /^[0-9]+$/ && $1 + 0 >= first && $1 + 0 <= last { print $1 + 0 }' | sort -n -r -u
}
holder_of() {           # holder_of ID: who has that id on this host
    local name
    if name="$(getent passwd "$1" | cut -d: -f1)" && [ -n "$name" ]; then echo "the account $name"
    elif name="$(getent group "$1" | cut -d: -f1)" && [ -n "$name" ]; then echo "the group $name"
    else echo "an account or a group"; fi
}
# first_free_range FIRST: FIRST, or the first id above it, at a multiple of RANGE_SIZE, whose range
# holds no id of an account or a group of this host
first_free_range() {
    local first="$1" taken
    while taken="$(ids_taken "$first" $((first + RANGE_SIZE - 1)) | head -n 1)" && [ -n "$taken" ]; do
        first=$(( (taken / RANGE_SIZE + 1) * RANGE_SIZE ))
        [ "$first" -le $((2147483647 - RANGE_SIZE)) ] || fail "no range of $RANGE_SIZE ids is free of the accounts of this host"
    done
    echo "$first"
}
# subordinate_first: the first id of the range to give the account: KVM_SUBID_FIRST (refused when
# its range holds an id of the host), else the first free range above every range given already
subordinate_first() {
    local end first taken
    end="$(highest_end)"
    first="${KVM_SUBID_FIRST:-$(( (end / RANGE_SIZE + 1) * RANGE_SIZE ))}"
    [ "$first" -ge "$end" ] || fail "KVM_SUBID_FIRST = $first is inside an existing range of subordinate ids"
    [ "$first" -ge 100000 ] || first=100000
    if [ -n "${KVM_SUBID_FIRST:-}" ]; then
        taken="$(ids_taken "$first" $((first + RANGE_SIZE - 1)) | head -n 1)"
        [ -z "$taken" ] || fail "KVM_SUBID_FIRST = $first: the range $first-$((first + RANGE_SIZE - 1)) holds the id $taken of $(holder_of "$taken") of this host: choose another KVM_SUBID_FIRST"
    else
        first="$(first_free_range "$first")" || exit 1
    fi
    echo "$first"
}
if [ -z "$(range_of /etc/subuid)" ] && [ -z "$(range_of /etc/subgid)" ]; then
    first="$(subordinate_first)" || exit 1
    last=$((first + RANGE_SIZE - 1))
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
# a range given before this check (by an older set-up, or by hand) is said, not changed: the
# virtual machine runs with it, and making it again takes the machine down and its disks with it
taken="$(ids_taken "$base" $((base + RANGE_SIZE - 1)) | head -n 1)"
[ -z "$taken" ] || note "the subordinate ids of $user ($base-$((base + RANGE_SIZE - 1)), the users of the virtual machine) hold the id $taken of $(holder_of "$taken") of this host: what the machines of the labs write in the shared directory with that id belongs to it on the host. Give $user another range: with no project running, systemctl stop sre-kvm-docker.socket sre-kvm-relay.service sre-kvm.service; usermod --del-subuids $base-$((base + RANGE_SIZE - 1)) --del-subgids $base-$((base + RANGE_SIZE - 1)) $user; then run this script again (KVM_SUBID_FIRST to choose where)."

# ---- the directory of the machine, its secret, its configuration disk -------------------
# Root makes the directory and nothing in it.  What is in it is the account's, and a name there
# is whatever the account made of it: the account makes it all itself.  And the path must lead
# where root thinks, for the units of the machine that run as root (kvm-vm.sh prepare): nobody
# but root may change a directory above it.  (The default of before, sre_pub_dir/kvm, lies in a
# directory of sre_user, the account the code of a lab runs as, which could put a directory of
# its own in the place of this one.)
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
as_account() { setpriv --reuid "$user" --regid "$user" --clear-groups "$@"; }
old_dir="$(param sre_pub_dir)/kvm"
stop_first="with no project running: systemctl stop sre-kvm-docker.socket sre-kvm-relay.service sre-kvm.service"
[ -d "$(dirname "$dir")" ] || fail "kvm_dir = $dir: no directory $(dirname "$dir")"
if ! only_root_changes "$(dirname "$dir")"; then
    moved=""
    [ "$dir" != "$old_dir" ] || moved=" It was the default place: take kvm_dir out of params.py (the default is now $(param sre_pub_dir)-kvm) or name another place there, and move the directory, $stop_first; mv $old_dir <the new place>; then run this script again."
    fail "kvm_dir = $dir: a directory above it is not root's alone (another owner, or its group or everybody may write there), and units that run as root work for that directory.$moved"
fi
if [ ! -e "$dir" ] && [ ! -L "$dir" ] && [ -d "$old_dir" ] && [ "$old_dir" != "$dir" ]; then
    fail "the directory of the virtual machine of this host is $old_dir, the default of before; it is now $dir (kvm_dir of params.py), which nobody but root can put something else in the place of. Move it, $stop_first; mv $old_dir $dir; then run this script again"
fi
case "$(stat -f -c %T "$(dirname "$dir")" 2>/dev/null)" in
    nfs*) fail "kvm_dir = $dir is on NFS: the disks of the virtual machine need a local disk";;
esac
if [ ! -e "$dir" ] && [ ! -L "$dir" ]; then
    install -d -m 0700 -o "$user" -g "$user" "$dir"
    # btrfs: disk images are rewritten in place, which copy-on-write fragments (no effect elsewhere)
    chattr +C "$dir" 2>/dev/null || true
fi
[ -d "$dir" ] && [ ! -L "$dir" ] || fail "kvm_dir = $dir: a directory is expected (not a link to one)"
case "$(stat -c %U "$dir")" in
    "$user") ;;
    root) chown "$user:$user" "$dir";;
    *) fail "kvm_dir = $dir belongs to $(stat -c %U "$dir"): the directory of the virtual machine is the one of $user alone";;
esac
chmod 0700 "$dir"
if ! as_account test -s "$dir/token"; then
    as_account sh -c 'umask 077 && { od -An -tx1 -N32 /dev/urandom | tr -d " \n"; echo; } > "$1"' sh "$dir/token" \
        || fail "$user could not write the secret of the relay: $dir/token"
    echo "secret of the relay written: $dir/token"
fi
token="$(as_account cat "$dir/token" | tr -d '\n')"
case "$token" in
    ''|*[!0-9a-f]*) fail "the secret of the relay ($dir/token) is not what this script writes (64 hexadecimal digits): remove the file and run this script again";;
esac
[ "${#token}" = 64 ] || fail "the secret of the relay ($dir/token) is not what this script writes (64 hexadecimal digits): remove the file and run this script again"
# what the guest reads at each boot; made again when it changes (a path or the secret)
configuration() {
    printf 'SRE_KVM_TOKEN=%s\nSRE_KVM_SHARED=%s\nSRE_KVM_HOST_IP=%s\nSRE_KVM_API_PORT=%s\nSRE_KVM_DISPLAY_PORT=%s\nSRE_KVM_DISPLAY_PORTS=%s\n' \
        "$token" "$shared" "$host_ip" "$API_PORT" "$DISPLAY_PORT" "$DISPLAY_PORTS"
    printf 'SRE_KVM_PORTS_PORT=%s\n' "$PORTS_PORT"
    printf 'SRE_KVM_SPARE_MB=%s\nSRE_KVM_CACHE_MB=%s\n' "$spare" "$cache"
}
sum="$(configuration | sha256sum)"
staging=""
trap '[ -z "$staging" ] || as_account rm -rf "$staging"' EXIT
if ! as_account test -s "$dir/config.img" || [ "$(as_account cat "$dir/config.sum" 2>/dev/null)" != "$sum" ]; then
    staging="$(as_account mktemp -d)"
    configuration | as_account sh -c 'umask 077 && cat > "$1/config.env"' sh "$staging"
    # shellcheck disable=SC2016
    as_account sh -c 'umask 077 && rm -f "$1/config.img.tmp" && truncate -s 4M "$1/config.img.tmp" \
        && mkfs.ext4 -q -F -L SRECONF -d "$2" "$1/config.img.tmp" && mv "$1/config.img.tmp" "$1/config.img"' sh "$dir" "$staging" \
        || fail "$user could not make the configuration disk: $dir/config.img"
    # (removed first: the file of a run of before is root's, in a directory of the account)
    printf '%s\n' "$sum" | as_account sh -c 'umask 077 && rm -f "$1/config.sum" && cat > "$1/config.sum"' sh "$dir"
    echo "configuration disk written: $dir/config.img"
fi
[ -d "$shared" ] || install -d -m 0755 -o "$lab_user" "$shared"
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
    '[Socket]' "ListenStream=$socket" 'SocketMode=0600' "SocketUser=$lab_user" \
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
    'Wants=sre-kvm-display.service sre-kvm-ports.service' \
    '[Service]' "User=$user" 'SupplementaryGroups=kvm' "ExecStart=$vm run" \
    "ExecStartPost=+$vm state running" "ExecStop=$vm stop" "ExecStopPost=+$vm ended" \
    'TimeoutStopSec=60' 'KillMode=mixed' && changed=yes
write_if_changed "$UNIT_DIR/sre-kvm-display.service" "$header" \
    '[Unit]' 'Description=X displays of the host for the SRE virtual machine' \
    'PartOf=sre-kvm.service' 'After=sre-kvm.service' \
    '[Service]' "User=$user" \
    "ExecStart=$relay display-host --listen vsock:$DISPLAY_PORT --ports $DISPLAY_PORTS --token $dir/token --peer-cid $KVM_CID" \
    'Restart=on-failure' 'RestartSec=2' && changed=yes
# the ports the machines of the labs publish in the guest, published on the host (as the
# account, no capability: the ports below net.ipv4.ip_unprivileged_port_start are refused by the
# engine), and what is served written to its runtime directory for the engine
write_if_changed "$UNIT_DIR/sre-kvm-ports.service" "$header" \
    '[Unit]' 'Description=Published ports of the machines of the SRE virtual machine' \
    'PartOf=sre-kvm.service' 'After=sre-kvm.service' \
    '[Service]' "User=$user" "RuntimeDirectory=${ports_dir#/run/}" 'RuntimeDirectoryMode=0755' \
    "ExecStart=$relay ports-host --api vsock:$KVM_CID:$API_PORT --connect vsock:$KVM_CID:$PORTS_PORT --token $dir/token --status $ports_file" \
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
# a socket that listened before this run keeps the owner it was made with until its unit starts
# again (a virtual machine may be running): given to the account now.  The commands of an
# installation of before reach it by their uid too.
if [ -S "$socket" ] && [ "$(stat -c '%U %a' "$socket")" != "$lab_user 600" ]; then
    chown "$lab_user:root" "$socket"
    chmod 0600 "$socket"
    echo "socket of the virtual machine given to $lab_user: $socket"
fi

# ---- what is left to say ----------------------------------------------------------------
[ "$memory_given" = None ] && half=" (half of the memory of this host)" || half=""
echo "The kathara-kvm engine is set up on this host: $memory MiB at most$half, $cpus processor(s), the users of the guest are the ids $base to $((base + RANGE_SIZE - 1)) of the host."
if [ "$spare" = 0 ]; then limit="the machines of the labs have no memory limit in it"; else limit="the machines of the labs leave $spare MiB to its system"; fi
if [ "$cache" = 0 ]; then back="it keeps its file cache (it ends up holding the $memory MiB)"; else back="its file cache above $cache MiB goes back to the host"; fi
echo "Its memory: $limit, $back (read at its next start)."
[ -s "$dir/image/system.qcow2" ] || note "the image of the virtual machine is not there: build it with 'make kvm-image' in $ROOT (or copy $dir/image from a host that has it)"
allowed="$("$PYTHON" -W ignore -c 'import sys; sys.path.insert(0, sys.argv[1]); from SRE import params; print(" ".join(params.host_allowed_engines()))' "$SRC" 2>/dev/null || true)"
case " $allowed " in
    *" kathara-kvm "*) engine_allowed=yes;;
    *) engine_allowed=no
       note "params.py does not allow the engine on this host yet: container_engines_allowed (or container_engines_allowed_by_host) must name \"kathara-kvm\" (it allows: ${allowed:-?})";;
esac
if command -v VBoxManage >/dev/null 2>&1; then
    note "VirtualBox is installed here: while the virtual machine of SRE runs no VirtualBox machine can start, and a lab that needs it is refused while a VirtualBox machine runs"
fi
# the Docker daemon of the host (not the one of the virtual machine) and what runs as sre_user
tell_whether_docker_is_within_reach "$engine_allowed"
