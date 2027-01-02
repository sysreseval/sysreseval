#!/bin/bash
# Prepare this host for the Podman engine of SRE (the default engine of the host, or one of its
# container_engines_allowed, in params.py).  Run once as root; running it again changes nothing.
#
# Where params.py leaves the engine to the host (container_engine = None), a host that has Docker
# and was never prepared uses Kathara, and this script is what makes Podman its engine: it is
# refused there while projects run, since their engine would no longer be one of the host's, and
# does its work a second time once the engine has changed.  To prepare such a host and keep
# Kathara its default engine, write container_engine = "kathara" in params.py first.
#
# The machines of a project are then rootless Podman containers of the account sre_user:
#   - the account gets a range of subordinate uids and gids (/etc/subuid, /etc/subgid), large
#     enough for podman_uid_ranges projects, each in a range of its own;
#   - its systemd user manager is started at boot (loginctl enable-linger): the hubs of
#     the networks are its units, and it makes the user namespace of Podman after each boot;
#   - that user manager gets every resource controller for its machines (a drop-in of
#     user@<uid>.service: cpu cpuset io memory pids, where systemd gives cpu memory pids): a
#     Kubernetes node asks for cpuset.  It applies when the user manager starts: at once when
#     no project runs, else at the next boot;
#   - the directory podman_dir gets the configuration and the image store of the engine.  It is
#     made by the account itself: where it lies in a directory of the account, a name there is
#     whatever the account made of it, and root names no path in it;
#   - the user namespace of the account is created, and Podman is asked to answer both as the
#     account and with the group the sre commands work with on this host (host_account_gid() of
#     params.py: the own group of the account where none of the engines of the host needs root,
#     else docker_gid);
#   - on a host none of whose engines needs root, where sre gives root up before the code of a
#     lab runs (root_only_at_entry of params.py), the account is taken out of the groups that
#     open the Docker daemon of the host (who asks that daemon is root), and its user manager is
#     restarted when it had started with such a group and runs no project.  The script ends by
#     saying whether anything that runs as the account still reaches that daemon.  Run before
#     params.py gives the host its engines, it leaves the account in the group and says to run
#     it again (SRE_KEEP_DOCKER_GROUP=yes: the account stays a member, and the script says what
#     that costs);
#   - the quota of kernel keys of a user is raised (a file of sysctl.d): the services of a
#     machine running systemd each use one;
#   - the kernel modules a machine cannot load itself are loaded, now and at each boot (a file of
#     modules-load.d): the kernel loads a TCP congestion control (BBR) on demand only for a
#     process with CAP_NET_ADMIN in the initial user namespace, which a rootless machine has not.
#     On a checkout, that file is also what says that this host is prepared (podman_setup_mark of
#     params.py);
#   - the services of SRE installed on the host (the web agent, the wipe at shutdown, the preload
#     of the images) are ordered after that user manager, by a drop-in each
#     (/etc/systemd/system/<unit>.d/10-sre-podman.conf): at a shutdown they stop, evaluate and
#     wipe the projects while the machines still run, where their unit files only know Docker;
#   - the address the machines reach the host at (sre_host_ip, the one of the default bridge of
#     Docker) is given to an interface of its own by a unit started at boot
#     (sre-host-address.service), unless Docker starts at boot and an interface (its bridge)
#     has the address: the unit is then removed.  A Docker that does not start at boot, or whose
#     bridge has another address (bip of daemon.json), gets the unit (PODMAN_HOST_ADDRESS=yes:
#     the unit, unless an interface has the address; no: never, the administrator gives the
#     host the address);
#   - on a host with the AppArmor profile of tcpdump (the package tcpdump of Debian and Ubuntu),
#     the site file of that profile (/etc/apparmor.d/local/usr.bin.tcpdump) gets two lines: a
#     tcpdump run in a machine is under that profile, which takes signals from unconfined
#     processes only, and those of a machine carry the label of the container runtime; without
#     the lines nothing in a machine ends a tcpdump (timeout, kill).  A site file that already
#     names a line, even commented out, keeps it as it is.
# It also says what the engine would refuse on this host: a lab with a switch without the switch
# program, a machine with an outside interface without pasta or without the host address.
#
# The values come from params.py of this installation; each can be given in the environment
# instead: PODMAN_USER, PODMAN_DIR, PODMAN_UID_RANGES, and PODMAN_SUBID_FIRST (the first
# subordinate id, when the account has no range yet: 20000000, or above the ranges already given
# to other accounts), PODMAN_ORDERED_UNITS (the services to order, separated by spaces; empty:
# none), SRE_KEEP_DOCKER_GROUP (above).  A registry mirror is the matter of the administrator:
# <podman_dir>/.config/containers/registries.conf (Podman reads that file under HOME, not under
# XDG_CONFIG_HOME); sre-podman runs podman on the store of the engine, as the engine does.
#
# With --verbose (-v) it details each step as it goes: what it reads and checks, what it finds
# and decides, every command it runs ("+ " then the command as it can be typed again; "[as
# <account>, group <gid>]" for those it runs as the account, the first such line saying how) and
# the lines of every file it writes ("| ").  What it does is the same with or without the option.
#
# `make podman-setup` runs it from a checkout; the Debian package sysreseval-podman installs it
# as /usr/sbin/sysreseval-podman-setup and runs it when it is installed.
set -e

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RANGE_SIZE=65536
CONTROLLERS="cpu cpuset io memory pids"
ADDRESS_INTERFACE=sre-host
ADDRESS_UNIT=sre-host-address.service
APPARMOR_DIR=/etc/apparmor.d
APPARMOR_ENABLED=/sys/module/apparmor/parameters/enabled
# the AppArmor labels the processes of a machine carry: the profile of the container runtime
MACHINE_LABELS="crun runc"
USAGE="usage: $(basename "$0") [--verbose]"

verbose=
for argument in "$@"; do
    case "$argument" in
        -h|--help)
            # the comment at the top of this file
            awk 'NR > 1 && !/^#/ { exit } NR > 1' "$0" | sed 's/^# \{0,1\}//'
            echo "$USAGE"
            exit 0;;
        -v|--verbose) verbose=1;;
        *) echo "$(basename "$0"): unknown argument: $argument" >&2; echo "$USAGE" >&2; exit 2;;
    esac
done

fail() { echo "ERROR: $*" >&2; exit 1; }
note() { echo "NOTE: $*"; }

# ---- what --verbose says ----------------------------------------------------------------
# On the descriptor 3, a copy of the standard output: the lines of a function whose output the
# script reads, $(…), are shown, not read.  The commands the script runs do not get it.
[ -z "$verbose" ] || exec 3>&1
step() { [ -z "$verbose" ] || printf '\n== %s\n' "$*" >&3; }     # the title of a step
say() { [ -z "$verbose" ] || printf '   %s\n' "$*" >&3; }        # what is read, found, decided
quoted() {      # quoted WORD...: the words as a shell reads them back
    local word out= q="'\\''"
    for word; do
        case "$word" in
            ''|*[!A-Za-z0-9_./:=@%+,-]*) word="'${word//\'/$q}'";;
        esac
        out="$out $word"
    done
    printf '%s' "${out# }"
}
run() {         # run COMMAND...: the command, said first
    [ -z "$verbose" ] || say "+ $(quoted "$@")"
    "$@" 3>&-
}

# ---- the layout of the installation -----------------------------------------------------
# a checkout (this script in <root>/scripts), or the Debian packages (in /usr/sbin)
step "the installation"
if [ -f "$ROOT/src/SRE/params.py" ]; then
    SRC="$ROOT/src"
    PYTHON="$ROOT/venv/bin/python"
    [ -x "$PYTHON" ] || PYTHON=python3
    keys_source="$ROOT/scripts/etc/sre-podman.conf"
    keys_conf=/etc/sysctl.d/60-sre-podman.conf
    modules_source="$ROOT/scripts/etc/sre-podman-modules.conf"
    modules_conf=/etc/modules-load.d/sre-podman.conf
    params_file="$SRC/SRE/params.py"
    say "a checkout: $ROOT (params.py read with $PYTHON)"
else
    SRC="${SRE_PACKAGE_DIR:-/usr/lib/sysreseval}"
    [ -f "$SRC/SRE/params.py" ] || fail "no params.py of SRE found ($ROOT/src/SRE, $SRC/SRE)"
    PYTHON=python3
    keys_source=
    keys_conf=/usr/lib/sysctl.d/60-sysreseval-podman.conf       # a file of the package
    modules_source=
    modules_conf=/usr/lib/modules-load.d/sysreseval-podman.conf # a file of the package
    params_file=/etc/sysreseval/params.py
    say "the Debian packages: $SRC (the site's parameters in $params_file)"
fi

[ "$(id -u)" = 0 ] || fail "run this script as root"
say "run as root"
# before anything is changed: the engine lives in the systemd user manager of the account
[ -d /run/systemd/system ] || fail "systemd is not running here (a container, the build of an image): run this script once the host has booted"
say "systemd runs this host (/run/systemd/system)"

param() {
    "$PYTHON" -W ignore -c 'import sys; sys.path.insert(0, sys.argv[1]); from SRE import params; print(getattr(params, sys.argv[2]))' \
        "$SRC" "$1" || fail "cannot read $1 in $SRC/SRE/params.py"
}
param_call() {      # the answer of a function of params.py that takes no argument
    "$PYTHON" -W ignore -c 'import sys; sys.path.insert(0, sys.argv[1]); from SRE import params; print(getattr(params, sys.argv[2])())' \
        "$SRC" "$1" || fail "cannot ask $1() of $SRC/SRE/params.py"
}
step "the values"
for variable in PODMAN_USER PODMAN_DIR PODMAN_UID_RANGES PODMAN_SUBID_FIRST PODMAN_ORDERED_UNITS PODMAN_HOST_ADDRESS; do
    [ -z "${!variable+set}" ] || say "given in the environment: $variable=${!variable}"
done
: "${PODMAN_USER:=$(param sre_user)}"
: "${PODMAN_DIR:=$(param podman_dir)}"
: "${PODMAN_UID_RANGES:=$(param podman_uid_ranges)}"
user="$PODMAN_USER"; dir="$PODMAN_DIR"
ranges="$PODMAN_UID_RANGES"; [ "$ranges" -ge 1 ] 2>/dev/null || ranges=1
cli_gid="$(param_call host_account_gid)"        # the group the sre commands work with once they have dropped root
gives_root_up="$(param_call host_gives_root_up)"   # True: root given up for good before the code of a lab runs
docker_socket="$(param docker_socket_path)"; docker_group_name="$(param docker_group)"
say "the account of the engine (sre_user): $user"
say "the directory of the engine (podman_dir): $dir"
say "projects at once, each in a uid range of its own (podman_uid_ranges): $PODMAN_UID_RANGES, taken as $ranges"
say "the group the sre commands work with once they have dropped root (host_account_gid() of params.py): $cli_gid"
say "root given up for good before the code of a lab runs on this host (host_gives_root_up() of params.py): $gives_root_up"
# container_engine = None in params.py: this host has Docker and was never prepared for Podman, so
# its engine is Kathara until the file $modules_conf is written below (podman_setup_mark of
# params.py).  The values above are those of a Kathara host: the script starts again from there.
engine_changes=
if [ "$(param_call host_engine_is_chosen)" = False ] && [ "$(param_call host_container_engine)" = kathara ]; then
    engine_changes=1
    say "container_engine is not set in params.py: the engine of this host, Kathara until now, is Podman once this script has prepared it"
    if [ "$(param_call host_allowed_engines)" = "('kathara',)" ]; then
        projects_dir="$(param sre_projects_dir)"
        running="$(find "$projects_dir" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | grep -c . || true)"
        say "projects in $projects_dir: $running"
        [ "$running" = 0 ] || fail "$running project(s) run on this host with Kathara, and this script makes Podman its engine (container_engine is not set in params.py): stop them first (sre wipe), or write container_engine = \"kathara\" in $params_file to keep Kathara the default engine. Nothing was changed."
    fi
fi

# ---- what must be installed -------------------------------------------------------------
step "the programs the engine runs"
missing=""
for program in podman newuidmap newgidmap vde_plug nsenter setpriv systemd-run loginctl ip tar; do
    if command -v "$program" >/dev/null 2>&1; then
        say "$program: $(command -v "$program")"
    else
        missing="$missing $program"
    fi
done
[ -z "$missing" ] || fail "not installed:$missing (Debian packages: podman uidmap vdeplug util-linux iproute2 systemd)"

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

step "the account $user"
uid="$(id -u "$user" 2>/dev/null)" || fail "no account $user on this host"
gid="$(id -g "$user")"              # its primary group: the only one newuidmap makes a user namespace for
getent group "$cli_gid" >/dev/null || fail "no group with the gid $cli_gid (docker_gid of params.py), the group the sre commands work with on a host one of whose engines needs root: give this host its engines in params.py first (container_engine_by_host, container_engines_allowed_by_host), or set docker_gid"
say "uid $uid, primary group $gid ($(getent group "$gid" | cut -d: -f1)): the only group newuidmap makes a user namespace for"
say "the group of the sre command: $cli_gid ($(getent group "$cli_gid" | cut -d: -f1))"
lab_user="$user"; lab_uid="$uid"; lab_gid="$gid"
[ "$user" != "$(param sre_user)" ] || check_the_group_of_the_account
step "the groups of $user that open the Docker daemon of this host ($docker_socket)"
say "the groups of $user: $(id -Gn "$user")"
leave_the_groups_of_docker

# ---- subordinate uids and gids ----------------------------------------------------------
step "the subordinate uids and gids of $user (/etc/subuid, /etc/subgid)"
needed=$((ranges * RANGE_SIZE))
say "$ranges range(s) of $RANGE_SIZE ids: $needed ids needed"
range_of() { awk -F: -v u="$user" '$1 == u { print $2, $3; exit }' "$1" 2>/dev/null; }
highest_end() { cat /etc/subuid /etc/subgid 2>/dev/null | awk -F: '$2 + $3 > m { m = $2 + $3 } END { print m + 0 }'; }
if [ -z "$(range_of /etc/subuid)" ] && [ -z "$(range_of /etc/subgid)" ]; then
    say "$user has no range in either file: one is given"
    first="${PODMAN_SUBID_FIRST:-20000000}"
    end="$(highest_end)"
    say "the ranges given to other accounts end at $end; the first id would be $first"
    if ! [ "$first" -ge "$end" ]; then
        first=$(( (end / RANGE_SIZE + 1) * RANGE_SIZE ))
        say "$first instead: the next multiple of $RANGE_SIZE above them"
    fi
    # one range more than the projects: the first one is left to the images as Podman stores
    # them (a project in it would see the files of the user of id 1 of an image as root's)
    count=$(( (ranges + 1) * RANGE_SIZE ))
    last=$((first + count - 1))
    say "$((ranges + 1)) ranges (the first one is left to the images, no project runs in it): $count ids, $first-$last"
    for id in "$first" "$last"; do
        ! getent passwd "$id" >/dev/null || fail "the uid $id is an account of this host: choose another PODMAN_SUBID_FIRST"
    done
    say "neither $first nor $last is the uid of an account"
    run usermod --add-subuids "$first-$last" --add-subgids "$first-$last" "$user"
    echo "subordinate ids of $user: $first-$last"
else
    for file in /etc/subuid /etc/subgid; do
        set -- $(range_of "$file")
        [ -n "${2:-}" ] || fail "$user has a range in /etc/subuid or /etc/subgid but none in $file"
        [ "$2" -ge "$needed" ] || fail "the range of $user in $file has $2 ids: $needed are needed for podman_uid_ranges = $ranges"
        [ -z "$verbose" ] || say "$file: $1-$(($1 + $2 - 1)), $2 ids: enough, kept"
        # the first uid range is left to the images: without one range more, one project fewer
        if [ "$2" -lt $(( (ranges + 1) * RANGE_SIZE )) ] && [ "$ranges" -gt 1 ]; then
            note "the range of $user in $file has $2 ids: no project runs in the first uid range (the ids of the images as Podman stores them), so $((ranges - 1)) project(s) run at a time on this host, not $ranges (podman_uid_ranges). $(( (ranges + 1) * RANGE_SIZE )) ids give the $ranges."
        fi
    done
fi

# ---- the user manager of the account ----------------------------------------------------
# write_if_changed FILE LINE...: true when the file was written
write_if_changed() {
    local file="$1" wanted line; shift
    wanted="$(printf '%s\n' "$@")"
    if [ "$(cat "$file" 2>/dev/null)" = "$wanted" ]; then
        say "$file: already as wanted"
        return 1
    fi
    run install -d -m 0755 "$(dirname "$file")"
    if [ -n "$verbose" ]; then
        say "write $file:"
        for line; do say "| $line"; done
    fi
    printf '%s\n' "$wanted" > "$file"
    run chmod 0644 "$file"
    echo "written: $file"
}
step "the controllers the machines may use (the user manager of $user reads them when it starts)"
if write_if_changed "/etc/systemd/system/user@$uid.service.d/10-sre-podman.conf" \
        "# written by $(basename "$0") of SRE: the machines of the Podman engine get every controller" \
        '[Service]' "Delegate=$CONTROLLERS"; then
    run systemctl daemon-reload
fi
restart_the_manager_that_has_docker
runtime="/run/user/$uid"
wait_for_the_manager() {
    say "wait for the user manager of $user: its bus $runtime/bus (30 s at most)"
    for _ in $(seq 60); do
        if [ -S "$runtime/bus" ]; then say "$runtime/bus is there"; return 0; fi
        sleep 0.5
    done
    fail "the user manager of $user did not start (no $runtime/bus)"
}
step "the user manager of $user, started at boot"
run loginctl enable-linger "$user"
wait_for_the_manager

# ---- the directory of the engine --------------------------------------------------------
# The directory is the account's, and by default it lies in another directory of the account
# (sre_pub_dir): a name there is whatever the account made of it, a link to a file of root as
# well.  So the account makes it all itself, and root names no path in it.  Only where the
# account cannot make the directory (a place of the administrator's choice), root makes that one
# directory, in a place nobody else can change.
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
as_account() {      # as_account COMMAND...: as the account, with its own group and no other, and a bare environment
    [ -z "$verbose" ] || say "+ [as $user, group $gid] $(quoted "$@")"
    ( cd / && setpriv --reuid "$uid" --regid "$gid" --clear-groups env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 "$@" ) 3>&-
}
step "the directory of the engine: $dir (made by $user itself)"
case "$dir" in /*) ;; *) fail "podman_dir = $dir: an absolute path is expected";; esac
if ! as_account install -d -m 700 "$dir" 2>/dev/null; then
    say "$user cannot make $dir (or it is not its own)"
    only_root_changes "$(dirname "$dir")" \
        || fail "podman_dir = $dir: $user cannot make it, and root does not make it in a directory that is not root's alone ($(dirname "$dir"))"
    [ ! -L "$dir" ] || fail "podman_dir = $dir is a symbolic link: a directory is expected"
    run install -d -m 700 -o "$uid" -g "$gid" "$dir"
fi
filesystem="$(as_account stat -f -c %T "$dir")" || true
case "$filesystem" in
    nfs*|cifs|smb*|fuse.sshfs) fail "$dir is on a network filesystem: podman_dir must be a local disk";;
esac
say "its filesystem: $filesystem (a local disk)"
as_account install -d -m 700 "$dir/config" "$dir/config/containers" "$dir/data" \
    || fail "$user could not make the directories of the engine in $dir (config, config/containers, data)"
conf="$dir/config/containers/containers.conf"
if ! as_account test -e "$conf" && ! as_account test -L "$conf"; then
    # keyring: a machine with systemd would use up the key quota of the account;
    # exit_command_delay: the helpers of a finished exec leave at once (300 s by default)
    set -- "# written by $(basename "$0") of SRE" '[containers]' 'keyring = false' '' \
        '[engine]' 'exit_command_delay = 1'
    if [ -n "$verbose" ]; then
        say "keyring = false: a machine with systemd would use up the key quota of the account"
        say "exit_command_delay = 1: the helpers of a finished exec leave at once, not after 300 s"
        say "write $conf:"
        for line; do say "| $line"; done
    fi
    printf '%s\n' "$@" | as_account sh -c 'umask 022 && cat > "$1"' sh "$conf" \
        || fail "$user could not write $conf"
    echo "written: $conf"
else
    say "$conf exists: left as it is"
fi

account_environment=(PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8
    HOME="$dir" USER="$user" LOGNAME="$user" XDG_RUNTIME_DIR="$runtime"
    XDG_CONFIG_HOME="$dir/config" XDG_DATA_HOME="$dir/data"
    DBUS_SESSION_BUS_ADDRESS="unix:path=$runtime/bus")
with_group() {      # with_group GID command...: the command as the account, with that group and no other
    local group="$1"; shift
    [ -z "$verbose" ] || say "+ [as $user, group $group] $(quoted "$@")"
    ( cd "$dir" && setpriv --reuid "$uid" --regid "$group" --clear-groups env -i "${account_environment[@]}" "$@" ) 3>&-
}
step "how the commands of $user are run"
say "\"+ [as $user, group G] COMMAND\" below stands for: the group G and no other, this environment and no other"
[ -z "$verbose" ] || say "  cd $(quoted "$dir") && $(quoted setpriv --reuid "$uid" --regid G --clear-groups env -i "${account_environment[@]}") COMMAND"

# ---- the controllers of a user manager that was already running --------------------------
# It reads its unit when it starts.  Restarting it ends everything it runs: only done when it
# runs nothing of SRE (no network, no machine).
step "the controllers the user manager of $user has"
manager_cgroup="/sys/fs/cgroup/user.slice/user-$uid.slice/user@$uid.service"
has_controllers() {
    local given; given=" $(cat "$manager_cgroup/cgroup.controllers" 2>/dev/null) "
    for controller in $CONTROLLERS; do
        case "$given" in *" $controller "*) ;; *) return 1;; esac
    done
}
if [ -d "$manager_cgroup" ] && ! has_controllers; then
    say "$manager_cgroup/cgroup.controllers: $(cat "$manager_cgroup/cgroup.controllers" 2>/dev/null) ($CONTROLLERS wanted): it started before the drop-in"
    running="$(with_group "$gid" systemctl --user list-units --plain --no-legend 'srelab-*' 'libpod-*' 2>/dev/null | grep -c . || true)"
    say "units srelab-* (networks) or libpod-* (machines) it runs: $running"
    if [ "$running" = 0 ]; then
        say "nothing of SRE runs there: restarted"
        run systemctl restart "user@$uid.service"
        wait_for_the_manager
        if has_controllers; then
            echo "user manager of $user restarted: its machines get $CONTROLLERS"
        else
            note "the user manager of $user has the controllers $(cat "$manager_cgroup/cgroup.controllers" 2>/dev/null) only ($CONTROLLERS asked): a Kubernetes node will not start in a machine."
        fi
    else
        note "projects run on this host: their machines keep the controllers $(cat "$manager_cgroup/cgroup.controllers") until the user manager of $user starts again (the next boot); a Kubernetes node needs cpuset."
    fi
elif [ -d "$manager_cgroup" ]; then
    say "$manager_cgroup/cgroup.controllers: $(cat "$manager_cgroup/cgroup.controllers"): every one of $CONTROLLERS"
else
    say "no $manager_cgroup: nothing to check"
fi

# ---- the user namespace of the account --------------------------------------------------
step "the user namespace of $user (made with its primary group $gid)"
mapped_ids() { with_group "$gid" podman unshare cat /proc/self/uid_map 2>/dev/null | awk '$1 != 0 { n += $3 } END { print n + 0 }'; }
mapped="$(mapped_ids)"
say "it maps $mapped subordinate uids (the lines of uid_map but the one of uid 0; $needed needed)"
if [ "$mapped" -lt "$needed" ]; then
    # a namespace made before the range was given (or enlarged): made again
    say "made before the range was given or enlarged: made again"
    with_group "$gid" podman system migrate >/dev/null 2>&1 || true
    mapped="$(mapped_ids)"
    say "it maps $mapped subordinate uids"
fi
[ "$mapped" -ge "$needed" ] || fail "the user namespace of $user maps $mapped subordinate uids: $needed are needed (podman unshare cat /proc/self/uid_map)"
# what the sre command does: it joins that namespace with its own group, and starts units
step "what the sre command does: it joins that namespace with the group $cli_gid, and starts units"
with_group "$cli_gid" podman info --format 'podman {{.Version.Version}}, {{.Host.OCIRuntime.Name}}, images in {{.Store.GraphRoot}} ({{.Store.GraphDriverName}})' \
    || fail "podman does not answer as $user with the group $cli_gid"
with_group "$cli_gid" systemd-run --user --collect --wait --quiet true || fail "the user manager of $user does not run a unit"
say "the unit ran"

# ---- the key quota of a project ---------------------------------------------------------
step "the quota of kernel keys of a user (each service of a machine running systemd uses one)"
maxkeys="$(sysctl -n kernel.keys.maxkeys)" || true; maxbytes="$(sysctl -n kernel.keys.maxbytes)" || true
say "kernel.keys.maxkeys = $maxkeys (20000 at least), kernel.keys.maxbytes = $maxbytes (2000000 at least)"
if [ "$maxkeys" -lt 20000 ] || [ "$maxbytes" -lt 2000000 ]; then
    if [ -n "$keys_source" ]; then
        if [ -n "$verbose" ]; then
            say "copy $keys_source to $keys_conf:"
            while IFS= read -r line; do say "| $line"; done < "$keys_source"
        fi
        run install -m 0644 -o root -g root "$keys_source" "$keys_conf"
        echo "written: $keys_conf"
    fi
    [ -f "$keys_conf" ] || fail "no $keys_conf (a file of the package sysreseval-podman)"
    if [ -n "$verbose" ] && [ -z "$keys_source" ]; then
        say "$keys_conf (a file of the package sysreseval-podman):"
        while IFS= read -r line; do say "| $line"; done < "$keys_conf"
    fi
    run sysctl -q -p "$keys_conf"
    echo "kernel.keys.maxkeys = $(sysctl -n kernel.keys.maxkeys)"
else
    say "large enough"
fi

# ---- the kernel modules a machine cannot load ---------------------------------------------
# The kernel loads a TCP congestion control on demand only for a process that has CAP_NET_ADMIN
# in the initial user namespace, which a machine of the engine has not (BBR, in the labs): the
# modules of the file are loaded at each boot by systemd-modules-load, and now.
step "the kernel modules a machine of the engine cannot load itself (loaded at boot by systemd-modules-load)"
if [ -n "$modules_source" ]; then
    if [ "$(cat "$modules_conf" 2>/dev/null)" = "$(cat "$modules_source")" ]; then
        say "$modules_conf: already as wanted"
    else
        if [ -n "$verbose" ]; then
            say "copy $modules_source to $modules_conf:"
            while IFS= read -r line; do say "| $line"; done < "$modules_source"
        fi
        run install -D -m 0644 -o root -g root "$modules_source" "$modules_conf"
        echo "written: $modules_conf"
    fi
fi
[ -f "$modules_conf" ] || fail "no $modules_conf (a file of the package sysreseval-podman)"
for module in $(sed -e 's/#.*//' "$modules_conf"); do
    if [ -d "/sys/module/$module" ]; then
        say "$module: loaded"
    elif run modprobe "$module"; then
        echo "loaded: $module"
    else
        echo "NOTE: the kernel module $module could not be loaded: what uses it in a lab does not work with the Podman engine on this host."
    fi
done

# The host is prepared: where params.py leaves it its engine, that is Podman from now on.  The
# group of the commands and whether root is given up follow from the engine: all of it again.
if [ -n "$engine_changes" ]; then
    [ "$(param_call host_container_engine)" = podman ] \
        || fail "$modules_conf is written and the engine of this host is still not Podman (podman_setup_mark of params.py: $(param podman_setup_mark))"
    echo "The engine of this host is now Podman (container_engine is not set in $params_file; it was Kathara). The set-up is done again with what that changes."
    exec "$BASH" "$0" ${verbose:+--verbose}
fi

# ---- the order of the services of SRE ---------------------------------------------------
# A unit ordered after the user manager is stopped before it: the machines, their networks and
# the namespace of Podman are there until the services that act on the projects are done.
step "the services of SRE, ordered after the user manager of $user (at a shutdown they stop before it)"
ordered_units=${PODMAN_ORDERED_UNITS-sre-agent.service sysreseval-agent.service sre-wipe-at-shutdown.service sre-preload-images.service sysreseval-preload-images.service}
[ -n "$ordered_units" ] || say "PODMAN_ORDERED_UNITS is empty: none"
reload=
for unit in $ordered_units; do
    if ! systemctl cat "$unit" >/dev/null 2>&1; then       # not installed on this host
        say "$unit: not installed"
        continue
    fi
    if write_if_changed "/etc/systemd/system/$unit.d/10-sre-podman.conf" \
            "# written by $(basename "$0") of SRE: the Podman engine runs in the user manager of $user" \
            '[Unit]' "Wants=user@$uid.service" "After=user@$uid.service"; then
        reload=1
    fi
done
[ -z "$reload" ] || run systemctl daemon-reload

# ---- the address of the host ------------------------------------------------------------
# A machine with an outside interface reaches the host at sre_host_ip (its X server, the X
# desktops of the web agent, the services of the labs' gateways).  Where Docker starts at boot
# with its default bridge, the bridge has that address.  Elsewhere an interface of SRE carries
# it, alone (a /32: no route).
host_ip="$(param sre_host_ip)"
step "the address machines with an outside interface reach the host at: $host_ip (sre_host_ip)"
address_unit="/etc/systemd/system/$ADDRESS_UNIT"
docker_installed() { command -v dockerd >/dev/null 2>&1 || systemctl cat docker.service >/dev/null 2>&1; }
# Docker makes its bridge at boot, before the unit runs (After=docker.service); one that waits
# for its socket alone (docker.socket) makes it later, if ever.
docker_at_boot() { [ "$(systemctl is-enabled docker.service 2>/dev/null)" = enabled ]; }
interfaces_with_the_address() { ip -4 -o addr show | awk -v a="$host_ip/" -v own="$ADDRESS_INTERFACE" '$2 != own && index($4, a) == 1 { print $2 }'; }
on_another_interface() { [ -n "$(interfaces_with_the_address)" ]; }
# Whether the unit is wanted (address=yes or no) and why (why).  auto: the unit, unless Docker
# starts at boot and an interface has the address: its bridge, which gets it back at each boot.
# A Docker merely installed is not enough (seen on a host whose Docker had a bridge of another
# address, bip of daemon.json, and then was disabled: no interface had the address, and every
# lab with an outside interface was refused).
choose_address() {
    case "${PODMAN_HOST_ADDRESS:=auto}" in
        auto) ;;
        yes|no) address="$PODMAN_HOST_ADDRESS"; why="PODMAN_HOST_ADDRESS=$address"; return 0;;
        *) fail "PODMAN_HOST_ADDRESS=$PODMAN_HOST_ADDRESS: auto, yes or no";;
    esac
    if ! docker_installed; then
        address=yes; why="no Docker on this host: an interface of its own ($ADDRESS_INTERFACE) carries the address"
    elif ! docker_at_boot; then
        address=yes; why="Docker is installed but does not start at boot (docker.service is not enabled): an interface of its own ($ADDRESS_INTERFACE) carries the address"
    elif ! on_another_interface; then
        address=yes; why="Docker starts at boot but no interface but $ADDRESS_INTERFACE has $host_ip (its bridge has another address: bip of /etc/docker/daemon.json?): an interface of its own ($ADDRESS_INTERFACE) carries the address"
    else
        address=no; why="Docker starts at boot and $(interfaces_with_the_address | sort -u | tr '\n' ' ')has $host_ip: the address is the one of its bridge"
    fi
}
choose_address
say "$why"
if [ "$address" = no ]; then
    if [ -e "$address_unit" ]; then
        say "$address_unit is not wanted: removed"
        run systemctl disable --now "$ADDRESS_UNIT" >/dev/null 2>&1 || true
        run rm -f "$address_unit"
        run systemctl daemon-reload
        echo "removed: $address_unit"
    else
        say "no $address_unit: nothing to do"
    fi
elif [ -e "$address_unit" ] || [ "$PODMAN_HOST_ADDRESS" = auto ] || ! on_another_interface; then
    # After Docker, when there is one: the unit does nothing where another interface has the
    # address by then (a Docker installed after this script was run).  auto wants it even when
    # an interface has the address now: what has it does not get it back at boot (the bridge of
    # a Docker that no longer starts at boot keeps its address until then).
    if write_if_changed "$address_unit" \
            "# written by $(basename "$0") of SRE: the address the machines of a project reach the host at" \
            "# (sre_host_ip of params.py), on a host where the bridge of Docker does not have it" \
            '[Unit]' \
            'Description=Address of the host for the machines of SysResEval (Podman engine)' \
            'After=docker.service' \
            'Before=sre-agent.service sysreseval-agent.service' \
            '' \
            '[Service]' \
            'Type=oneshot' \
            'RemainAfterExit=yes' \
            "ExecStart=/bin/sh -c 'if ip -4 -o addr show | grep -v \" $ADDRESS_INTERFACE \" | grep -q \" $host_ip/\"; then exit 0; fi; ip link show $ADDRESS_INTERFACE >/dev/null 2>&1 || ip link add $ADDRESS_INTERFACE type dummy; ip addr replace $host_ip/32 dev $ADDRESS_INTERFACE && ip link set $ADDRESS_INTERFACE up'" \
            "ExecStop=-/bin/sh -c 'ip link delete $ADDRESS_INTERFACE'" \
            '' \
            '[Install]' \
            'WantedBy=multi-user.target'; then
        run systemctl daemon-reload
        run systemctl enable "$ADDRESS_UNIT" >/dev/null 2>&1
        run systemctl restart "$ADDRESS_UNIT" || fail "$ADDRESS_UNIT did not start (systemctl status $ADDRESS_UNIT)"
    elif ! systemctl is-active --quiet "$ADDRESS_UNIT"; then
        say "$ADDRESS_UNIT is not active: started"
        run systemctl enable "$ADDRESS_UNIT" >/dev/null 2>&1
        run systemctl start "$ADDRESS_UNIT" || fail "$ADDRESS_UNIT did not start (systemctl status $ADDRESS_UNIT)"
    else
        say "$ADDRESS_UNIT is active"
    fi
else
    say "$(interfaces_with_the_address | sort -u | tr '\n' ' ')has $host_ip already: no unit"
fi

# ---- AppArmor: a tcpdump run in a machine -----------------------------------------------
# A program of a machine whose path has a profile on the host runs under that profile.  The
# one of tcpdump takes signals from "unconfined" processes only, and the processes of a machine
# carry the label of the container runtime: `timeout 5 tcpdump` never ends there, `kill` does
# nothing (Ctrl-C in a terminal works: that signal comes from the kernel).  The site file of
# the profile gets a line per label; one it already names, even commented out, is left alone.
step "AppArmor: a tcpdump run in a machine, ended by a signal of the machine"
tcpdump_signals() {
    local profile="$APPARMOR_DIR/usr.bin.tcpdump" site="$APPARMOR_DIR/local/usr.bin.tcpdump" label rule line added=
    if [ ! -f "$profile" ]; then
        say "no $profile (the package tcpdump): nothing to do"
        return 0
    fi
    if ! grep -q '<local/usr.bin.tcpdump>' "$profile"; then     # a profile without a site file
        say "$profile includes no site file: left alone"
        return 0
    fi
    say "$profile takes signals from unconfined processes only, those of a machine carry the labels: $MACHINE_LABELS"
    for label in $MACHINE_LABELS; do
        rule="signal (receive) peer=$label,"
        if grep -qsF "$rule" "$site"; then
            say "$site names \"$rule\" already (perhaps commented out): kept"
            continue
        fi
        if [ -z "$added" ]; then
            run install -d -m 0755 "$(dirname "$site")"
            line="# written by $(basename "$0") of SRE: a machine of the Podman engine may end its tcpdump (timeout, kill)"
            say "append to $site:"
            say "| $line"
            echo "$line" >> "$site"
            added=1
        fi
        say "| $rule"
        echo "$rule" >> "$site"
    done
    [ -n "$added" ] || return 0
    echo "written: $site"
    # loaded again where AppArmor is on and the profile in use
    if [ "$(cat "$APPARMOR_ENABLED" 2>/dev/null)" = Y ] && [ ! -e "$APPARMOR_DIR/disable/usr.bin.tcpdump" ] \
            && command -v apparmor_parser >/dev/null 2>&1; then
        say "AppArmor is on and the profile in use: loaded again"
        run apparmor_parser -r "$profile" || note "the AppArmor profile of tcpdump was not loaded again (apparmor_parser -r $profile): a tcpdump run in a machine cannot be ended there until it is."
    else
        say "not loaded (AppArmor off, the profile disabled, or no apparmor_parser): the lines are there for the day it is"
    fi
}
tcpdump_signals

# ---- what a lab may need on top ---------------------------------------------------------
step "what a lab may need on top"
switch="$(param vde_switch_program)"
if [ -x "$switch" ]; then
    say "the switch program of 'switch' and 'managed' networks: $switch"
else
    note "no switch program ($switch): a lab with a 'switch' or 'managed' network is refused; $(param vde_switch_hint)."
fi
cable="$(param cable_program)"
if [ -x "$cable" ]; then
    say "the cable program of 'cable' networks: $cable"
else
    note "no cable program ($cable): a 'cable' network is a hub, where a machine does not see the other end go down; $(param cable_hint)."
fi
if command -v pasta >/dev/null 2>&1; then
    say "pasta, for an outside interface ('bridged'): $(command -v pasta)"
else
    note "pasta is not installed (Debian package passt): a lab with an outside interface ('bridged') is refused."
fi
if ip -4 -o addr show | grep -q " $host_ip/"; then
    say "$host_ip is an address of this host"
else
    note "no interface of this host has $host_ip (sre_host_ip; the bridge of Docker has it once Docker runs): a lab with an outside interface is refused."
fi

engines="$("$PYTHON" -W ignore -c 'import sys; sys.path.insert(0, sys.argv[1]); from SRE import params; print(" ".join(params.host_allowed_engines()))' "$SRC" 2>/dev/null || true)"
case " $engines " in *" podman "*) engine_allowed=yes;; *) engine_allowed=no;; esac
step "whether what runs as $user reaches the Docker daemon of this host"
tell_whether_docker_is_within_reach "$engine_allowed"
echo "The Podman engine is ready on this host: $ranges project(s) at a time, each in a uid range of its own."
say "the engines this host allows (params.py): ${engines:-unknown}"
case " $engines " in
    *" podman "*) ;;
    *) note "this host does not use the Podman engine yet (its engines: ${engines:-unknown}): set container_engine = \"podman\" (or an entry of container_engine_by_host), or add \"podman\" to container_engines_allowed, in $params_file." ;;
esac
