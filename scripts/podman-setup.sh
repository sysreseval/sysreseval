#!/bin/bash
# Prepare this host for the Podman engine of SRE (the default engine of the host, or one of its
# container_engines_allowed, in params.py).  Run once as root; running it again changes nothing.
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
#   - the directory podman_dir gets the configuration and the image store of the engine;
#   - the user namespace of the account is created, and Podman is asked to answer both as the
#     account and with the group the sre command runs with (docker_gid);
#   - the quota of kernel keys of a user is raised (a file of sysctl.d): the services of a
#     machine running systemd each use one;
#   - the kernel modules a machine cannot load itself are loaded, now and at each boot (a file of
#     modules-load.d): the kernel loads a TCP congestion control (BBR) on demand only for a
#     process with CAP_NET_ADMIN in the initial user namespace, which a rootless machine has not;
#   - the services of SRE installed on the host (the web agent, the wipe at shutdown, the preload
#     of the images) are ordered after that user manager, by a drop-in each
#     (/etc/systemd/system/<unit>.d/10-sre-podman.conf): at a shutdown they stop, evaluate and
#     wipe the projects while the machines still run, where their unit files only know Docker;
#   - on a host without Docker, the address the machines reach the host at (sre_host_ip, the one
#     of the bridge of Docker) is given to an interface of its own by a unit started at boot
#     (sre-host-address.service).  With Docker installed the unit is removed: the bridge has it
#     (PODMAN_HOST_ADDRESS=yes: the unit all the same, for a Docker that does not use that
#     address; no: never, the administrator gives the host the address);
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
# none).  A registry mirror is the matter of the administrator:
# <podman_dir>/config/containers/registries.conf.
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
step "the values"
for variable in PODMAN_USER PODMAN_DIR PODMAN_UID_RANGES PODMAN_SUBID_FIRST PODMAN_ORDERED_UNITS PODMAN_HOST_ADDRESS; do
    [ -z "${!variable+set}" ] || say "given in the environment: $variable=${!variable}"
done
: "${PODMAN_USER:=$(param sre_user)}"
: "${PODMAN_DIR:=$(param podman_dir)}"
: "${PODMAN_UID_RANGES:=$(param podman_uid_ranges)}"
user="$PODMAN_USER"; dir="$PODMAN_DIR"
ranges="$PODMAN_UID_RANGES"; [ "$ranges" -ge 1 ] 2>/dev/null || ranges=1
cli_gid="$(param docker_gid)"       # the group the sre command runs with once it has dropped root
say "the account of the engine (sre_user): $user"
say "the directory of the engine (podman_dir): $dir"
say "projects at once, each in a uid range of its own (podman_uid_ranges): $PODMAN_UID_RANGES, taken as $ranges"
say "the group the sre command runs with once it has dropped root (docker_gid): $cli_gid"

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

step "the account $user"
uid="$(id -u "$user" 2>/dev/null)" || fail "no account $user on this host"
gid="$(id -g "$user")"              # its primary group: the only one newuidmap makes a user namespace for
getent group "$cli_gid" >/dev/null || fail "no group with the gid $cli_gid (docker_gid of params.py)"
say "uid $uid, primary group $gid ($(getent group "$gid" | cut -d: -f1)): the only group newuidmap makes a user namespace for"
say "the group of the sre command: $cli_gid ($(getent group "$cli_gid" | cut -d: -f1))"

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
    count=$(( (ranges + 1) * RANGE_SIZE ))      # one range to spare for a container without a range of its own
    last=$((first + count - 1))
    say "$((ranges + 1)) ranges (one to spare for a container without a range of its own): $count ids, $first-$last"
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
step "the directory of the engine: $dir"
run install -d -m 700 -o "$uid" -g "$gid" "$dir"
filesystem="$(stat -f -c %T "$dir")" || true
case "$filesystem" in
    nfs*|cifs|smb*|fuse.sshfs) fail "$dir is on a network filesystem: podman_dir must be a local disk";;
esac
say "its filesystem: $filesystem (a local disk)"
run install -d -m 700 -o "$uid" -g "$gid" "$dir/config" "$dir/config/containers" "$dir/data"
conf="$dir/config/containers/containers.conf"
if [ ! -e "$conf" ]; then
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
    printf '%s\n' "$@" > "$conf"
    run chown "$uid:$gid" "$conf"; run chmod 644 "$conf"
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
# desktops of the web agent, the services of the labs' gateways).  Where Docker runs, its bridge
# has that address.  Without Docker an interface of SRE carries it, alone (a /32: no route).
host_ip="$(param sre_host_ip)"
step "the address machines with an outside interface reach the host at: $host_ip (sre_host_ip)"
address_unit="/etc/systemd/system/$ADDRESS_UNIT"
docker_installed() { command -v dockerd >/dev/null 2>&1 || systemctl cat docker.service >/dev/null 2>&1; }
interfaces_with_the_address() { ip -4 -o addr show | awk -v a="$host_ip/" -v own="$ADDRESS_INTERFACE" '$2 != own && index($4, a) == 1 { print $2 }'; }
on_another_interface() { [ -n "$(interfaces_with_the_address)" ]; }
case "${PODMAN_HOST_ADDRESS:=auto}" in
    auto) if docker_installed; then address=no; else address=yes; fi;;
    yes|no) address="$PODMAN_HOST_ADDRESS";;
    *) fail "PODMAN_HOST_ADDRESS=$PODMAN_HOST_ADDRESS: auto, yes or no";;
esac
case "$PODMAN_HOST_ADDRESS:$address" in
    auto:no) say "Docker is installed (dockerd or docker.service): the address is the one of its bridge";;
    auto:yes) say "no Docker on this host: an interface of its own ($ADDRESS_INTERFACE) carries the address";;
    *) say "PODMAN_HOST_ADDRESS=$address";;
esac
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
elif [ -e "$address_unit" ] || ! on_another_interface; then
    # After Docker, when there is one: the unit does nothing where another interface has the
    # address by then (a Docker installed after this script was run).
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

if id -Gn "$user" | tr ' ' '\n' | grep -qx "$(getent group "$cli_gid" | cut -d: -f1)" && [ "$cli_gid" != "$gid" ]; then
    note "$user is a member of the group $(getent group "$cli_gid" | cut -d: -f1) (docker_gid of params.py): what runs as $user can reach the Docker daemon."
    note "On a host that only uses the Podman engine, take $user out of that group and set docker_gid to $gid."
else
    say "the groups of $user: $(id -Gn "$user")"
fi
# What sre runs the code of a lab as once it has given root up: the account, the group
# docker_gid, no other group.  A Docker daemon that answers it is root for whoever asks.
docker_socket="$(param docker_socket_path)"
if [ -S "$docker_socket" ] && setpriv --reuid "$user" --regid "$cli_gid" --clear-groups test -w "$docker_socket" 2>/dev/null; then
    note "the Docker daemon of this host ($docker_socket) answers what sre runs a lab as ($user, group $(getent group "$cli_gid" | cut -d: -f1)): the code of a lab can ask it for anything root does, so giving root up before a lab is loaded (root_only_at_entry of params.py) protects nothing on this host."
    note "That is the price of a Docker store kept beside Podman (the images copied from it: images_from_other_stores, sre preload-images --from-other-stores). Without that need: remove Docker, or disable docker.service and docker.socket, or set docker_gid to $gid."
else
    say "no Docker daemon answers $user with the group $cli_gid ($docker_socket)"
fi
echo "The Podman engine is ready on this host: $ranges project(s) at a time, each in a uid range of its own."
engines="$("$PYTHON" -W ignore -c 'import sys; sys.path.insert(0, sys.argv[1]); from SRE import params; print(" ".join(params.host_allowed_engines()))' "$SRC" 2>/dev/null || true)"
say "the engines this host allows (params.py): ${engines:-unknown}"
case " $engines " in
    *" podman "*) ;;
    *) note "this host does not use the Podman engine yet (its engines: ${engines:-unknown}): set container_engine = \"podman\" (or an entry of container_engine_by_host), or add \"podman\" to container_engines_allowed, in $params_file." ;;
esac
