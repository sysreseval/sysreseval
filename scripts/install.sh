#!/usr/bin/env bash
# SRE installer — interactive configuration of src/SRE/params.py, then
# venv setup and production build. Must run as root on a Linux host.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$SCRIPT_DIR")"
PARAMS="$REPO_DIR/src/SRE/params.py"
ETC_DIR="$SCRIPT_DIR/etc"

# ── output helpers ─────────────────────────────────────────────────────────────

die()  { echo "ERROR: $*" >&2; exit 1; }
warn() { echo "WARNING: $*" >&2; }
hr()   { printf '\n=== %s ===\n' "$*"; }

# ── prompt helpers ─────────────────────────────────────────────────────────────

# Convert space-separated integers to a Python list literal: "1 2" → "[1, 2]"
to_py_list() {
    local s="${1// /}"
    [[ -z $s ]] && { echo "[]"; return; }
    echo "[$(echo "$1" | tr -s ' ' ',')]"
}

prompt_int() {
    local label="$1" default="$2" value
    while :; do
        read -rp "$label [${default}]: " value
        value="${value:-$default}"
        [[ $value =~ ^[0-9]+$ ]] && { echo "$value"; return; }
        echo "  → '$value' is not a valid integer, try again." >&2
    done
}

prompt_int_list() {
    local label="$1" value bad
    while :; do
        read -rp "$label (space-separated, or Enter for none): " value
        bad=""
        for tok in $value; do
            [[ $tok =~ ^[0-9]+$ ]] || { bad="$tok"; break; }
        done
        [[ -z $bad ]] && { echo "$value"; return; }
        echo "  → '$bad' is not a valid integer, try again." >&2
    done
}

prompt_str() {
    local label="$1" default="$2" value
    read -rp "$label [${default}]: " value
    echo "${value:-$default}"
}

# Space-separated list of absolute paths. Enter accepts $default; "-" yields empty.
prompt_str_list() {
    local label="$1" default="$2" value bad
    while :; do
        read -rp "$label (space-separated, '-' for none) [${default}]: " value
        value="${value:-$default}"
        [[ $value == "-" ]] && { echo ""; return; }
        bad=""
        for tok in $value; do
            [[ $tok == /* ]] || { bad="$tok"; break; }
        done
        [[ -z $bad ]] && { echo "$value"; return; }
        echo "  → '$bad' is not an absolute path, try again." >&2
    done
}

# Returns Python bool literal "True" or "False"; default is "y" or "n".
prompt_bool() {
    local label="$1" default="$2" value
    while :; do
        read -rp "$label [${default}]: " value
        value="${value:-$default}"
        case "${value,,}" in
            y|yes|true)  echo "True";  return ;;
            n|no|false)  echo "False"; return ;;
        esac
        echo "  → '$value' is not yes/no, try again." >&2
    done
}

prompt_choice() {
    local label="$1" default="$2" value
    shift 2
    local choices=("$@")
    local choices_str
    choices_str=$(IFS='|'; echo "${choices[*]}")
    while :; do
        read -rp "$label (${choices_str}) [${default}]: " value
        value="${value:-$default}"
        for c in "${choices[@]}"; do
            [[ $value == "$c" ]] && { echo "$value"; return; }
        done
        echo "  → '$value' is not one of: ${choices_str}, try again." >&2
    done
}

# Returns 0 on yes, 1 on no. Default applies on Enter.
confirm() {
    local label="$1" default="${2:-N}" value
    read -rp "$label [${default}] " value || return 1
    value="${value:-$default}"
    [[ ${value,,} == y* ]]
}

# >>> the engines of this host
# What the installer asks about the container engines, and the two lines of params.py that
# say it.  Plain bash only (no associative array, no ${x,,}): tests/test_packaging.py runs
# these lines by themselves, with the bash of any system.
ENGINES="podman kathara kathara-kvm"

# engines_of_answer WORDS...: the engines named, each once, in the order given, on one line.
# The names may be separated by spaces, commas or "+" ("podman+kathara-kvm"), in any case.
# Status 1 when a word is not an engine, or when nothing is named.
engines_of_answer() {
    local words word found=""
    words="$(printf '%s' "$*" | tr 'A-Z' 'a-z' | tr ',+\t' '   ')"
    case "$words" in *[!a-z\ -]*) return 1;; esac
    for word in $words; do
        case " $ENGINES " in *" $word "*) ;; *) return 1;; esac
        case " $found " in *" $word "*) ;; *) found="$found $word";; esac
    done
    [ -n "$found" ] || return 1
    echo "${found# }"
}

# has_engine NAME: whether NAME is among the engines chosen for this host ($engines)
has_engine() { case " $engines " in *" $1 "*) return 0;; esac; return 1; }

# engines_tuple NAMES...: these names as a Python tuple: ("podman", "kathara-kvm")
engines_tuple() {
    local name text=""
    for name in "$@"; do text="$text, \"$name\""; done
    text="${text#, }"
    [ $# -ne 1 ] || text="$text,"      # a tuple of one name needs its comma
    echo "($text)"
}

# engines_of_params FILE: the engines FILE gives a host, its default engine first, on one line:
# what container_engine and container_engines_allowed say (the per-host parameters are not
# read).  "podman" when container_engine is None (the line of the sources), and when the two lines
# cannot be read that way.
engines_of_params() {
    local file="$1" default allowed
    default="$(sed -n -e 's/^container_engine = None.*/podman/p' \
                      -e 's/^container_engine = "\([a-z-]*\)".*/\1/p' "$file")"
    allowed="$(sed -n 's/^container_engines_allowed = [[(]\([^])]*\)[])].*/\1/p' "$file" | tr -d "\"'" | tr ',' ' ')"
    engines_of_answer "$default" "$allowed" || echo podman
}

# engines_offered FILE: the engines the question offers, its default answer: those of
# engines_of_params, but on a host where SRE is installed already (it has the account sre) and
# whose FILE leaves the engine to the host (None), those the host has now: a host that runs
# Docker alone is not moved to Podman by an Enter.
engines_offered() {
    local said
    if grep -q '^container_engine = None' "$1" && id -u sre >/dev/null 2>&1 \
            && said="$(engines_said "$1")"; then
        echo "$said"
        return 0
    fi
    engines_of_params "$1"
}

# default_offered CURRENT NAMES: the default engine offered for a host that gets the engines
# NAMES: its default engine of before (the first word of CURRENT) when it is among them, else
# the first one named.
default_offered() {
    case " $2 " in *" ${1%% *} "*) echo "${1%% *}";; *) echo "${2%% *}";; esac
}

# prompt_engines DEFAULT: asks which engines to install until the answer names engines only;
# Enter takes DEFAULT.  The engines on one line.
prompt_engines() {
    local default="$1" answer names
    while :; do
        read -r -p "engines to install ($ENGINES) [$default]: " answer || return 1
        [ -n "$answer" ] || answer="$default"
        if names="$(engines_of_answer "$answer")"; then
            echo "$names"
            return 0
        fi
        echo "  → '$answer': the engines are $ENGINES (several: separated by spaces), try again." >&2
    done
}

# set_engines FILE DEFAULT NAMES...: the two lines of FILE that give a host its engines: its
# default one, and the list of them when there are several (None for one engine: the default
# one alone).  The comments of both lines are kept.  Status 1 when FILE does not end up
# saying so.
set_engines() {
    local file="$1" default="$2" names allowed=None
    shift 2
    names="$(engines_of_answer "$default" "$@")" || return 1
    # shellcheck disable=SC2086
    case "$names" in *" "*) allowed="$(engines_tuple $names)";; esac
    sed -e "s|^container_engine = None|container_engine = \"$default\"|" \
        -e "s|^container_engine = \"[a-z-]*\"|container_engine = \"$default\"|" \
        -e "s|^container_engines_allowed = None|container_engines_allowed = $allowed|" \
        -e "s|^container_engines_allowed = [[(][^])]*[])]|container_engines_allowed = $allowed|" \
        "$file" > "$file.engines" || return 1
    cat "$file.engines" > "$file" || return 1
    rm -f "$file.engines"
    grep -q "^container_engine = \"$default\"" "$file" && grep -q "^container_engines_allowed = $allowed" "$file"
}

# engines_said FILE [HOST]: the engines FILE gives this host (HOST), its default engine first, on
# one line, as the sre commands read them (params.host_allowed_engines(): the entries by host and
# the two functions container_engine_of_host / container_engines_allowed_of_host included).
# Status 1 and the message of params.py when it gives none, or when there is no Python 3.10+.
engines_said() {
    local python
    python="$(command -v python3.13 || command -v python3)" || { echo "no python3 to read it"; return 1; }
    "$python" -I -W ignore -c 'import importlib.util, sys
try:
    spec = importlib.util.spec_from_file_location("sre_params_said", sys.argv[1])
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    print(" ".join(module.host_allowed_engines(*sys.argv[2:3])))
except (Exception, SystemExit) as e:
    print(e)
    sys.exit(1)' "$@"
}
# <<< the engines of this host

# Update a "key = value" line in $PARAMS and verify the change.
# Args:
#   $1 anchor — basic-regex prefix that uniquely identifies the line (e.g. "sre_uid = ")
#   $2 line   — full replacement line
update_param() {
    local anchor="$1" replacement="$2"
    grep -qE "^${anchor}" "$PARAMS" \
        || die "params.py is missing a line matching: ^${anchor}"
    # Use | as sed delimiter; escape any | inside the replacement.
    local sed_repl="${replacement//|/\\|}"
    sed -i "s|^${anchor}.*|${sed_repl}|" "$PARAMS"
    grep -qxF "$replacement" "$PARAMS" \
        || die "Failed to apply update: $replacement"
}

# ── checks ─────────────────────────────────────────────────────────────────────

[[ $EUID -eq 0 ]] || die "This script must be run as root (use sudo)."
[[ -f $PARAMS ]]  || die "Cannot find $PARAMS — run from a checkout of the sre repo."

# Always-present POSIX / coreutils tools — die immediately if absent.
for tool in sed grep stat getent useradd groupadd usermod install; do
    command -v "$tool" >/dev/null 2>&1 || die "Required tool not found in PATH: $tool"
done

# ── container engines ─────────────────────────────────────────────────────────

# What runs the machines of the labs on this host: one engine or several.  Asked first: the
# packages, the group of the sre command and the last steps of this script depend on it.
hr "Container engines"
cat <<'EOF'
What runs the machines of the labs on this host. Several engines can be installed side by side:
  podman       rootless Podman containers of the sre user (no Docker needed; nothing of a
               lab runs as root)
  kathara      Docker containers wired by Kathara (needs the Docker daemon on this host; the
               root of a machine is root on this host)
  kathara-kvm  Kathara and Docker inside a KVM virtual machine of this host (no Docker needed
               on the host; needs hardware virtualization)
The default is podman alone: it runs every lab that comes with SRE. Answer "kathara" for a host
whose labs run on Docker, and add kathara-kvm for labs of your own that Podman cannot run.
EOF
# the default answer is what this host has already (this script run again), Podman on a first run
current_engines=$(engines_offered "$PARAMS")
engines=$(prompt_engines "$current_engines")
# The default engine of the host: what runs a lab that accepts several of its engines.  Offered:
# the one params.py has when it is among those chosen, else the first one named.
default_engine=${engines%% *}
if [[ $engines == *" "* ]]; then
    # shellcheck disable=SC2086
    default_engine=$(prompt_choice "default engine of this host, what runs a lab that accepts several" \
        "$(default_offered "$current_engines" "$engines")" $engines)
fi
# The virtual machine of kathara-kvm needs the hardware virtualization of the processors.  A
# tree may be built here for other hosts, so this is a question, not a refusal.
if has_engine kathara-kvm && ! grep -q -w -E 'vmx|svm' /proc/cpuinfo 2>/dev/null; then
    warn "The processors of this host have no hardware virtualization (or the firmware disables it): the kathara-kvm engine cannot run here."
    confirm "Go on anyway (a tree built for other hosts)?" "N" || { echo "Aborted."; exit 0; }
fi

# Executables that may be missing on a fresh host. Map: executable → Debian/Ubuntu package.
declare -A APT_PKG=(
    [asciinema]=asciinema
    [make]=make
    [gcc]=gcc
    [dot]=graphviz                 # provides dot/neato/etc., used at runtime by the python `graphviz` package via .pipe()
    [python3.13]=python3.13
)
if has_engine kathara; then
    APT_PKG+=([docker]=docker.io)
fi
if has_engine podman; then
    # the engine (podman, the user namespace tools, the plugs of the networks, the outside
    # interface, the pause process of the rootless namespace) and what builds its switch
    APT_PKG+=([podman]=podman [newuidmap]=uidmap [vde_plug]=vdeplug [pasta]=passt [catatonit]=catatonit
              [cmake]=cmake [curl]=curl)
fi
if has_engine kathara-kvm; then
    # the virtual machine (QEMU, its network, the subordinate ids of its account, its disks)
    # and what builds its image; its file daemon is not on PATH: virtiofsd_ok below
    APT_PKG+=([qemu-system-x86_64]=qemu-system-x86 [passt]=passt [newuidmap]=uidmap [mkfs.ext4]=e2fsprogs
              [mkfs.vfat]=dosfstools [curl]=curl)
fi
# The bus of the systemd user manager of sre (the Podman engine starts its networks there):
# a package without a command of its own.
dbus_user_session_ok() {
    ! has_engine podman || [[ -e /usr/lib/systemd/user/dbus.socket || -e /lib/systemd/user/dbus.socket ]]
}
# The file daemon of the virtual machine of kathara-kvm: a package whose program is not on PATH.
virtiofsd_ok() {
    ! has_engine kathara-kvm || [[ -x /usr/lib/qemu/virtiofsd || -x /usr/libexec/virtiofsd ]] \
        || command -v virtiofsd >/dev/null 2>&1
}

# Debian-family Python is split into multiple packages; python3.13 alone has
# no `ensurepip`, so `python3.13 -m venv` produces a venv with a broken `pip`.
# These can't be keyed by an executable in PATH (they ship stdlib modules and
# headers), so they're installed unconditionally on Debian-like hosts below.
PY_EXTRA_PKGS=(python3.13-venv python3.13-dev)

is_debian_like() {
    [[ -r /etc/os-release ]] || return 1
    local id id_like
    # shellcheck disable=SC1091
    id=$(. /etc/os-release; echo "${ID:-}")
    # shellcheck disable=SC1091
    id_like=$(. /etc/os-release; echo "${ID_LIKE:-}")
    [[ $id == debian || $id == ubuntu ]] && return 0
    [[ $id_like == *debian* ]] && return 0
    return 1
}

# True when `python3.13 -m venv` would build a working venv (ensurepip present).
py_venv_ok() {
    command -v python3.13 >/dev/null 2>&1 \
        && python3.13 -c 'import ensurepip' >/dev/null 2>&1
}

# The network plugin of Kathara makes a cable on Docker 28 and later only (cable_docker_version of
# params.py): with an earlier one, the docker.io of Debian 13 for instance, a cable is a hub.
CABLE_DOCKER=28
# docker_before_cables VERSION: whether this version of Docker (26.1.5+dfsg1) is earlier; no when it
# does not read.
docker_before_cables() {
    local major="${1%%.*}"
    [[ $major =~ ^[0-9]+$ ]] && (( 10#$major < CABLE_DOCKER ))
}
warn_old_docker() {  # warn_old_docker WHAT: WHAT is the Docker in question
    warn "$1 is too old for the cables of the network plugin, which need Docker $CABLE_DOCKER or later."
    echo "  The labs run with it, but each cable between two machines is a hub: a machine does not see" >&2
    echo "  the interface at the other end go down.  For real cables, install the packages docker-ce and" >&2
    echo "  docker-ce-cli of docker.com, or answer \"podman\" for the engine: see \"Docker $CABLE_DOCKER or later for" >&2
    echo "  the cables\" in the installation guide." >&2
}
# The version of the Docker daemon of this host, empty when it does not answer.
docker_running() {
    docker version --format '{{.Server.Version}}' 2>/dev/null || true
}
# The version of the package docker.io this host would install, empty without one.
docker_offered() {
    { LC_ALL=C apt-cache policy docker.io 2>/dev/null || true; } | sed -n 's/^  Candidate: \([0-9]*:\)\{0,1\}\([0-9].*\)$/\2/p'
}

check_executables() {
    local missing=() pkgs=() tool listed=" "
    for tool in "${!APT_PKG[@]}"; do
        command -v "$tool" >/dev/null 2>&1 && continue
        missing+=("$tool")
        # (two engines may ask the same package for two of its programs: listed once)
        case "$listed" in *" ${APT_PKG[$tool]} "*) continue;; esac
        pkgs+=("${APT_PKG[$tool]}")
        listed+="${APT_PKG[$tool]} "
    done
    # python3.13 alone produces a broken venv (no pip) on Debian-family
    # systems; pull in the extra packages whenever we're already touching apt.
    local need_py_extra=0
    if command -v python3.13 >/dev/null 2>&1 && ! py_venv_ok; then
        need_py_extra=1
        pkgs+=("${PY_EXTRA_PKGS[@]}")
    fi
    local need_dbus=0
    if ! dbus_user_session_ok; then
        need_dbus=1
        pkgs+=(dbus-user-session)
    fi
    local need_virtiofsd=0
    if ! virtiofsd_ok; then
        need_virtiofsd=1
        pkgs+=(virtiofsd)
    fi
    [[ ${#missing[@]} -eq 0 && $need_py_extra -eq 0 && $need_dbus -eq 0 && $need_virtiofsd -eq 0 ]] && return 0

    echo
    [[ ${#missing[@]} -gt 0 ]] && warn "Missing executables: ${missing[*]}"
    [[ $need_py_extra -eq 1 ]] && warn "python3.13 is installed but lacks ensurepip — need: ${PY_EXTRA_PKGS[*]}"
    [[ $need_dbus -eq 1 ]] && warn "the user session bus is not installed — need: dbus-user-session"
    [[ $need_virtiofsd -eq 1 ]] && warn "the file daemon of the virtual machine is not installed — need: virtiofsd"

    if is_debian_like && command -v apt-get >/dev/null 2>&1; then
        echo "Detected Debian/Ubuntu — the following packages would provide them:"
        printf '    %s\n' "${pkgs[@]}"
        if [[ $listed == *" docker.io "* ]]; then
            local offered
            offered="$(docker_offered)"
            if docker_before_cables "$offered"; then
                warn_old_docker "The package docker.io of this distribution, Docker $offered,"
                echo "  Answer no to install docker-ce first, then run this script again." >&2
            elif [[ -z $offered ]]; then     # no package list on this host yet
                echo "With a docker.io older than Docker $CABLE_DOCKER (Debian 13 has 26.1.5), the cables of the labs are hubs: see \"Docker $CABLE_DOCKER or later for the cables\" in the installation guide."
            fi
        fi
        if confirm "Install them now via apt-get?" "Y"; then
            apt-get update || warn "apt-get update failed; continuing anyway."
            DEBIAN_FRONTEND=noninteractive apt-get install -y "${pkgs[@]}" || \
                warn "apt-get install reported errors; verifying what was actually installed."
            local still=() t
            for t in "${missing[@]}"; do
                command -v "$t" >/dev/null 2>&1 || still+=("$t")
            done
            py_venv_ok || still+=("python3.13-venv")
            dbus_user_session_ok || still+=("dbus-user-session")
            virtiofsd_ok || still+=("virtiofsd")
            [[ ${#still[@]} -eq 0 ]] && return 0
            warn "Still missing after install: ${still[*]}"
            for t in "${still[@]}"; do
                case "$t" in
                    python3.13)
                        echo "  → python3.13 may not be in your distro's default repos." \
                             "On Ubuntu < 24.04 add the deadsnakes PPA; on Debian < 13 upgrade or build from source." ;;
                esac
            done
            die "Install the remaining tools manually and re-run."
        fi
    else
        echo "Not a recognised Debian/Ubuntu system — install the listed tools with your distro's package manager."
    fi
    die "Cannot continue without: ${missing[*]} ${PY_EXTRA_PKGS[*]}"
}
check_executables

if has_engine kathara; then
    DOCKER_SOCKET=/var/run/docker.sock
    [[ -S $DOCKER_SOCKET ]] || die "Docker socket $DOCKER_SOCKET not found. Is the Docker daemon running? Try: systemctl start docker"

    docker_gid=$(stat -c '%g' "$DOCKER_SOCKET")
    echo "Detected Docker socket GID: $docker_gid"
else
    # no engine of this host asks a Docker daemon of the host: the sre command runs with the
    # group of the sre user (set below, once the group exists)
    docker_gid=""
fi
if has_engine podman || has_engine kathara-kvm; then
    [[ -d /run/systemd/system ]] || die "systemd is not running on this host: the Podman engine needs the systemd user manager of the sre user, and the kathara-kvm engine the units that start its virtual machine."
fi

# ── interactive prompts ────────────────────────────────────────────────────────

hr "Runtime root location"
echo "Script location: $REPO_DIR"
if [[ $REPO_DIR == "/opt/sre" ]]; then
    default_main_sre_dir="/opt/sre"
else
    echo "(install.sh is normally located at /opt/sre/scripts/install.sh)"
    default_main_sre_dir="$REPO_DIR"
fi
main_sre_dir=$(prompt_str "main_sre_dir (runtime root)" "$default_main_sre_dir")
[[ $main_sre_dir == /* ]] || die "main_sre_dir must be an absolute path."

# Shell-wrapper installs put venv/, src/, lib/, lab/ side-by-side under main_sre_dir
# and the wrappers find them via paths relative to their own location, so the repo
# being installed must already live at main_sre_dir. (A venv built at REPO_DIR and
# copied elsewhere breaks because activate scripts bake in VIRTUAL_ENV as an
# absolute path.)
if [[ $REPO_DIR != "$main_sre_dir" ]]; then
    die "REPO_DIR ($REPO_DIR) is not main_sre_dir ($main_sre_dir).
       Copy or move the repo to $main_sre_dir first, then re-run
       $main_sre_dir/scripts/install.sh."
fi

hr "SRE user configuration"
sre_uid=$(prompt_int "sre UID" 1100)
sre_gid=$(prompt_int "sre GID" 1100)
[[ -n $docker_gid ]] || docker_gid="$sre_gid"

hr "Directories"
sre_pub_dir=$(prompt_str "sre_pub_dir" "/var/lib/sre")
sre_user_public_dir=$(prompt_str "sre_user_public_dir" "/home/sre")

hr "Security"
allow_privileged_machines=$(prompt_bool "allow_privileged_machines (y/n)" "y")
exec_host_raw=$(prompt_choice "execute_commands_on_host" "shell" "shell" "split" "False")
if [[ $exec_host_raw == "False" ]]; then
    exec_host_py="False"
else
    exec_host_py="\"${exec_host_raw}\""
fi

echo
echo "Extra authorized source directories for srelab.py files."
echo "The lab directory (main_sre_dir + '/lab') is always included; list any others below."
authorized_src_extra=$(prompt_str_list "extra authorized src dirs" "/home")
authorized_src_dir_py="[main_sre_dir + '/lab'"
for d in $authorized_src_extra; do
    authorized_src_dir_py+=", '$d'"
done
authorized_src_dir_py+="]"

hr "Admin access (optional)"
echo "Users/groups listed here will be treated as administrators by SRE."
admin_uids_raw=$(prompt_int_list "admin UIDs")
admin_gids_raw=$(prompt_int_list "admin GIDs")
admin_uids_py=$(to_py_list "$admin_uids_raw")
admin_gids_py=$(to_py_list "$admin_gids_raw")

hr "External terminal emulator"
echo "The GUI opens machine connections in an external terminal. Only terminals"
echo "that accept a separate '--title TITLE'-style option are supported."
# name → cmd_prefix python list ("<bin>" is replaced by the resolved path) and title option.
declare -A TERM_PREFIX=(
    [mate-terminal]='["<bin>", "--"]'
    [gnome-terminal]='["<bin>", "--"]'
    [xfce4-terminal]='["<bin>", "-x"]'
    [xterm]='["<bin>", "-e"]'
    [terminator]='["<bin>", "-x"]'
)
declare -A TERM_TITLE_OPT=(
    [mate-terminal]="--title"
    [gnome-terminal]="--title"
    [xfce4-terminal]="--title"
    [xterm]="-title"
    [terminator]="-T"
)
# Preferred order (mate-terminal first so it is the natural default).
TERM_ORDER=(mate-terminal gnome-terminal xfce4-terminal xterm terminator)
found_terms=()
declare -A TERM_BIN=()
for t in "${TERM_ORDER[@]}"; do
    if bin=$(command -v "$t" 2>/dev/null); then
        found_terms+=("$t")
        TERM_BIN[$t]="$bin"
    fi
done
chosen_term=""
terminal_cmd_prefix_py=""
terminal_title_opt_val=""
if (( ${#found_terms[@]} == 0 )); then
    warn "None of the supported terminal emulators are installed (${TERM_ORDER[*]})."
    echo "  Leaving terminal settings in params.py unchanged (default: mate-terminal)."
    echo "  Install one of them, or edit terminal_cmd_prefix / terminal_title_opt by hand."
else
    term_default="${found_terms[0]}"
    for t in "${found_terms[@]}"; do
        [[ $t == mate-terminal ]] && { term_default="mate-terminal"; break; }
    done
    chosen_term=$(prompt_choice "Which terminal emulator should the GUI use?" "$term_default" "${found_terms[@]}")
    terminal_cmd_prefix_py="${TERM_PREFIX[$chosen_term]/<bin>/${TERM_BIN[$chosen_term]}}"
    terminal_title_opt_val="${TERM_TITLE_OPT[$chosen_term]}"
fi

# ── summary ────────────────────────────────────────────────────────────────────

hr "Configuration summary"
printf '  %-28s = %s\n' \
    engines                     "$engines"                     \
    container_engine            "$default_engine"              \
    main_sre_dir                "$main_sre_dir"                \
    sre_uid                     "$sre_uid"                     \
    sre_gid                     "$sre_gid"                     \
    docker_gid                  "$docker_gid"                  \
    sre_pub_dir                 "$sre_pub_dir"                 \
    sre_user_public_dir         "$sre_user_public_dir"         \
    allow_privileged_machines   "$allow_privileged_machines"   \
    execute_commands_on_host    "$exec_host_py"                \
    authorized_src_dir          "$authorized_src_dir_py"       \
    admin_uids                  "$admin_uids_py"               \
    admin_gids                  "$admin_gids_py"                \
    terminal_emulator           "${chosen_term:-(unchanged)}"
echo
confirm "Proceed with these settings?" "N" || { echo "Aborted."; exit 0; }

# ── patch params.py ────────────────────────────────────────────────────────────

backup="$PARAMS.bak.$(date +%Y%m%d-%H%M%S)"
cp -p "$PARAMS" "$backup"
echo "Saved backup → $backup"

echo "Patching $PARAMS …"
update_param 'main_sre_dir = '              "main_sre_dir = \"${main_sre_dir}\""
update_param 'sre_uid = '                   "sre_uid = ${sre_uid}"
update_param 'sre_gid = '                   "sre_gid = ${sre_gid}"
update_param 'docker_gid = '                "docker_gid = ${docker_gid}"
# the engines: the default one and, when there are several, the list of them (the comments of
# the two lines are kept: only the values change)
# shellcheck disable=SC2086
set_engines "$PARAMS" "$default_engine" $engines \
    || die "Failed to apply update: container_engine = \"${default_engine}\" and container_engines_allowed (${engines})"
if ! grep -q '^container_engine_by_host = {}' "$PARAMS" || ! grep -q '^container_engines_allowed_by_host = {}' "$PARAMS"; then
    warn "params.py also names engines host by host (container_engine_by_host, container_engines_allowed_by_host): those entries win on the hosts they name."
fi
# what the commands will read for this host: a site may have written the two functions of
# params.py again (container_engine_of_host, container_engines_allowed_of_host)
# shellcheck disable=SC2086
if ! said="$(engines_said "$PARAMS")"; then
    warn "params.py does not give this host its engines: $said"
elif [[ $said != "$(engines_of_answer "$default_engine" $engines)" ]]; then
    warn "params.py gives this host the engines \"$said\", not \"$engines\": its functions container_engine_of_host / container_engines_allowed_of_host, or its entries by host, decide here."
fi
update_param 'sre_pub_dir = '               "sre_pub_dir = \"${sre_pub_dir}\""
update_param 'sre_user_public_dir = '       "sre_user_public_dir = \"${sre_user_public_dir}\""
update_param 'allow_privileged_machines = ' "allow_privileged_machines = ${allow_privileged_machines}"
update_param 'execute_commands_on_host:'    "execute_commands_on_host: Literal[\"shell\", \"split\", False] = ${exec_host_py}"
update_param 'authorized_src_dir = '        "authorized_src_dir = ${authorized_src_dir_py}"
update_param 'admin_uids = '                "admin_uids = ${admin_uids_py}"
update_param 'admin_gids = '                "admin_gids = ${admin_gids_py}"
if [[ -n $chosen_term ]]; then
    update_param 'terminal_cmd_prefix = ' "terminal_cmd_prefix = ${terminal_cmd_prefix_py}"
    update_param 'terminal_title_opt = '  "terminal_title_opt = \"${terminal_title_opt_val}\""
fi
echo "Done."

# `make install` refuses while debug_mode = True.
if grep -qE '^debug_mode[[:space:]]*=[[:space:]]*True' "$PARAMS"; then
    echo "Disabling debug_mode (required for production install) …"
    (cd "$REPO_DIR" && make remove-debug-mode)
fi

# ── create sre user and group ──────────────────────────────────────────────────

hr "User and group setup"

ensure_group() {
    local name="$1" gid="$2"
    if getent group "$name" >/dev/null; then
        local existing
        existing=$(getent group "$name" | cut -d: -f3)
        if [[ $existing == "$gid" ]]; then
            echo "Group '$name' (GID $gid) already exists — OK."
        else
            warn "Group '$name' exists with GID $existing (you asked $gid). Keeping existing."
        fi
    elif getent group "$gid" >/dev/null; then
        warn "GID $gid already in use by '$(getent group "$gid" | cut -d: -f1)'. Skipping group creation."
    else
        groupadd -g "$gid" "$name"
        echo "Created group '$name' (GID $gid)."
    fi
}

ensure_user() {
    local name="$1" uid="$2" gid="$3" home="$4"
    if getent passwd "$name" >/dev/null; then
        local existing
        existing=$(getent passwd "$name" | cut -d: -f3)
        if [[ $existing == "$uid" ]]; then
            echo "User '$name' (UID $uid) already exists — OK."
        else
            warn "User '$name' exists with UID $existing (you asked $uid). Keeping existing."
        fi
    elif getent passwd "$uid" >/dev/null; then
        warn "UID $uid already in use by '$(getent passwd "$uid" | cut -d: -f1)'. Skipping user creation."
    else
        useradd -u "$uid" -g "$gid" -r -s /usr/sbin/nologin -d "$home" "$name"
        echo "Created user '$name' (UID $uid)."
    fi
}

ensure_group sre "$sre_gid"
ensure_user  sre "$sre_uid" "$sre_gid" /home/sre

# Reset the install tree to root:root first, then hand specific subdirs over to
# the sre user below. Without this, files checked in / extracted with stale
# 1100:1100 ownership keep that uid even when the admin picks a different sre
# uid — which leaves dirs that nobody on the host actually owns.
chown -R root:root "$main_sre_dir"

# >>> the directories of the account
mkdir -p "$sre_user_public_dir" "$sre_pub_dir"
# Given to sre: the two directories, not what they hold.  On a host in use (this script run
# again) a project keeps its owner, and the files of the store of the Podman engine keep the
# subordinate ids they have: given to sre, they leave every machine of a project without its
# system, and no project starts any more.
chown sre:sre "$sre_user_public_dir" "$sre_pub_dir"
chmod 755 "$sre_user_public_dir"
# <<< the directories of the account

# Make the install tree world-readable. sysreseval runs as the logged-in
# student (not as the sre user) and imports modules from src/ during
# startup — so any path component without o+r/o+x breaks the GUI for
# everyone but root. `X` adds execute only to dirs and already-executable
# files; `go-w` strips group/other write for safety. The privileged
# subtrees (lab/, lib/) are tightened immediately below; runtime state
# under $sre_pub_dir is permission-restricted separately.
chmod -R a+rX,go-w "$main_sre_dir"

# Hand lab/ and lib/ to the sre user and strip world access. lab/ holds
# srelab.py grading logic and lib/ holds helper modules loaded inside
# srelab.py after sre drops privileges — neither should be readable by
# students. Mode 0750 on dirs, 0640 on files: sre owner has full access,
# sre group reads, other has nothing. Runs after the world-readable pass
# above so it overrides those bits on these two subtrees only.
for d in lab lib; do
    [[ -d $main_sre_dir/$d ]] || continue
    chown -R sre:sre "$main_sre_dir/$d"
    chmod -R u=rwX,g=rX,o= "$main_sre_dir/$d"
done

if has_engine kathara; then
    # Add sre to docker group (membership by GID).
    docker_group=$(getent group "$docker_gid" | cut -d: -f1 || true)
    if [[ -n $docker_group ]]; then
        echo "Adding sre to Docker group '$docker_group' …"
        usermod -aG "$docker_group" sre
    else
        warn "No group found for Docker GID $docker_gid; skipping usermod."
    fi
else
    # No engine of this host asks a Docker daemon of the host: sre is not made a member of the
    # docker group (the set-ups of the engines below take it out of it).
    # The sre command runs with the group of the sre user: the real one, when a group named sre
    # existed already with another GID than the one asked above.
    actual_gid=$(id -g sre)
    if [[ $actual_gid != "$docker_gid" ]]; then
        docker_gid="$actual_gid"
        update_param 'docker_gid = ' "docker_gid = ${docker_gid}"
        echo "docker_gid = ${docker_gid} (the group of the sre user)."
    fi
fi

# ── optional system files ─────────────────────────────────────────────────────

# Copy a template to a system location, substituting /opt/sre with $main_sre_dir.
# The templates under scripts/etc/ keep /opt/sre as a placeholder so they remain
# valid as standalone files (manual installs into /opt/sre work without any sed).
install_templated() {
    local src="$1" dst="$2" mode="$3"
    sed "s|/opt/sre|${main_sre_dir}|g" "$src" \
        | install -m "$mode" -o root -g root /dev/stdin "$dst"
}

hr "Optional system files"

if [[ -f $ETC_DIR/sudoers.d-sre ]]; then
    echo "The sudoers rule is required: sysreseval invokes 'sudo ${main_sre_dir}/sbin/sre --user'"
    echo "through sre-wrapper, so without it the GUI cannot start labs."
    if confirm "Install $ETC_DIR/sudoers.d-sre to /etc/sudoers.d/sre?" "Y"; then
        install_templated "$ETC_DIR/sudoers.d-sre" /etc/sudoers.d/sre 0440
        if visudo -c -f /etc/sudoers.d/sre >/dev/null; then
            echo "Installed /etc/sudoers.d/sre."
        else
            rm -f /etc/sudoers.d/sre
            die "sudoers file failed visudo validation; not installed."
        fi
    else
        warn "Skipping sudoers install — sysreseval will not be able to start labs until you install it manually."
    fi
fi

if [[ -f $ETC_DIR/sysreseval.desktop ]]; then
    if confirm "Install $ETC_DIR/sysreseval.desktop to /usr/share/applications/?" "Y"; then
        install_templated "$ETC_DIR/sysreseval.desktop" /usr/share/applications/sysreseval.desktop 0644
        echo "Installed /usr/share/applications/sysreseval.desktop."
    fi
fi

if [[ -f $ETC_DIR/sre_bash_completion ]]; then
    if confirm "Install $ETC_DIR/sre_bash_completion to /etc/bash_completion.d/sre?" "Y"; then
        install -m 0644 -o root -g root "$ETC_DIR/sre_bash_completion" /etc/bash_completion.d/sre
        echo "Installed /etc/bash_completion.d/sre."
    fi
fi

if [[ -f $ETC_DIR/sre-preload-images.service ]] && command -v systemctl >/dev/null 2>&1; then
    if confirm "Install systemd unit sre-preload-images.service?" "N"; then
        # systemd derives mount-unit names by escaping the mount point path: strip the
        # leading "/", replace remaining "/" with "-", append ".mount".
        mount_unit_name="$(echo "${main_sre_dir#/}" | tr '/' '-').mount"
        sed -e "s|/opt/sre|${main_sre_dir}|g" -e "s|opt-sre\.mount|${mount_unit_name}|g" \
            "$ETC_DIR/sre-preload-images.service" \
            | install -m 0644 -o root -g root /dev/stdin /etc/systemd/system/sre-preload-images.service
        systemctl daemon-reload
        echo "Installed sre-preload-images.service (not enabled)."
        echo "  → enable with: systemctl enable --now sre-preload-images.service"
        echo "  → note: the unit requires ${mount_unit_name} (the systemd mount unit for ${main_sre_dir})."
    fi
fi

if [[ -f $ETC_DIR/sre-wipe-at-shutdown.service ]] && command -v systemctl >/dev/null 2>&1; then
    if confirm "Install systemd unit sre-wipe-at-shutdown.service (runs 'sre wipe' when the machine halts)?" "N"; then
        install_templated "$ETC_DIR/sre-wipe-at-shutdown.service" /etc/systemd/system/sre-wipe-at-shutdown.service 0644
        systemctl daemon-reload
        echo "Installed sre-wipe-at-shutdown.service (not enabled)."
        echo "  → enable with: systemctl enable --now sre-wipe-at-shutdown.service"
    fi
fi

# The web site (docs: docs/sphinx/installation.md, "The web portal") is made of two daemons, asked about one after the
# other: a host may get either, both, or none.
# params.agent_config_file / web_config_file of the checkout layout, read by the two units
web_etc_dir=/etc/sreweb

# >>> the packages of the Display tab
# The virtual X desktops of the agent (the Display tab, [display] of agent.toml): TigerVNC's Xvnc,
# the window manager openbox and the core fonts of the X server.  The Recommends of the Debian
# package sysreseval-agent; offered here to a host that gets the agent.
# = CORE_FONTS_DIR of src/sreweb/agent/display.py
X_CORE_FONTS_DIR=/usr/share/fonts/X11/misc
# display_missing_packages: the packages of the desktops not installed on this host, on one line,
# judged as the agent does: the programs it runs (Xvnc, openbox) and the fonts.dir of the core fonts.
# (a string, not an array: an empty array is "unbound" under set -u in the bash 3 of some systems)
display_missing_packages() {
    local names=""
    command -v Xvnc >/dev/null 2>&1 || names+=" tigervnc-standalone-server"
    command -v openbox >/dev/null 2>&1 || names+=" openbox"
    [[ -f $X_CORE_FONTS_DIR/fonts.dir ]] || names+=" xfonts-base"
    echo "${names# }"
}

# display_packages_step: offers to install the packages of the desktops that are missing.  Never
# fatal: the Display tab is optional, off until [display] enabled = true.
display_packages_step() {
    local missing still
    missing=$(display_missing_packages)
    if [[ -z $missing ]]; then
        echo "The packages of the Display tab (Xvnc, openbox, the X core fonts) are installed."
        return 0
    fi
    echo "The Display tab (virtual X desktops, [display] of agent.toml) needs TigerVNC's Xvnc, the window"
    echo "manager openbox and the core fonts of the X server (without them X programs print font"
    echo "warnings and draw with substitutes). Missing here: $missing"
    if ! is_debian_like || ! command -v apt-get >/dev/null 2>&1; then
        echo "Not a recognised Debian/Ubuntu system — install them with your distro's package manager."
        return 0
    fi
    if confirm "Install them now via apt-get ($missing)?" "Y"; then
        apt-get update || warn "apt-get update failed; continuing anyway."
        # (one word per package: $missing split on purpose)
        # shellcheck disable=SC2086
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends $missing \
            || warn "apt-get install reported errors; verifying what was actually installed."
        still=$(display_missing_packages)
        if [[ -n $still ]]; then
            warn "Still missing for the Display tab: $still (install them by hand; the agent runs without them, its desktops do not)."
        else
            echo "Installed the packages of the Display tab."
        fi
    fi
}
# <<< the packages of the Display tab

if [[ -f $ETC_DIR/sre-agent.service ]] && command -v systemctl >/dev/null 2>&1; then
    echo
    echo "sre-agent: the agent of a pool host of the web site (remote use of the labs from a browser)."
    echo "It is needed on every host where the web users run their labs. It runs as root and drives the"
    echo "sre command for them, as sudo does for the students of the GUI: it starts, evaluates and stops"
    echo "their projects, owns their terminals and, for the Display tab, their virtual X desktops. Only"
    echo "the portal (sre-web) talks to it: a token and mutual TLS. Configuration: $web_etc_dir/agent.toml."
    echo "Not needed on a host used through the GUI only."
    agent_unit_new=0
    if confirm "Install the systemd unit sre-agent.service (not enabled)?" "N"; then
        install_templated "$ETC_DIR/sre-agent.service" /etc/systemd/system/sre-agent.service 0644
        systemctl daemon-reload
        mkdir -p "$web_etc_dir"
        if [[ ! -e $web_etc_dir/agent.toml ]]; then
            install -m 0600 -o root -g root "$ETC_DIR/agent.toml" "$web_etc_dir/agent.toml"
            echo "Installed the example $web_etc_dir/agent.toml: edit it (token, listen, allowed clients)."
            echo "The agent refuses to start with the token of the example, which everybody can read, and"
            echo "listens on the loopback alone until listen names the address the portal reaches."
        fi
        agent_unit_new=1
    fi
    # The desktops of the Display tab: their user and their packages, for the unit installed now or
    # by an earlier run of this script.
    if [[ -f /etc/systemd/system/sre-agent.service ]]; then
        if ! getent passwd sreweb-x11 >/dev/null; then
            if confirm "Create the sreweb-x11 system user (the virtual X desktops of the Display tab run as it)?" "Y"; then
                adduser --system --group --home /nonexistent --no-create-home --shell /usr/sbin/nologin sreweb-x11
            fi
        fi
        display_packages_step
    fi
    if (( agent_unit_new )); then
        echo "Installed sre-agent.service (not enabled)."
        echo "  → edit $web_etc_dir/agent.toml (and [display] enabled = true for the Display tab), then: systemctl enable --now sre-agent.service"
    fi
fi

if [[ -f $ETC_DIR/sre-web.service ]] && command -v systemctl >/dev/null 2>&1; then
    echo
    echo "sre-web: the portal of the web site, on ONE host only (a pool host or another one). It serves"
    echo "the pages, authenticates the users (anonymous, LDAP or a reverse proxy), keeps the pool of"
    echo "hosts and relays every request about a project to the agent (sre-agent) of its host. It runs"
    echo "as the unprivileged sre-web user and needs neither Docker nor the labs; TLS is done by a"
    echo "reverse proxy in front of it, or by the portal itself. Configuration: $web_etc_dir/web.toml."
    if confirm "Install the systemd unit sre-web.service (not enabled)?" "N"; then
        install_templated "$ETC_DIR/sre-web.service" /etc/systemd/system/sre-web.service 0644
        systemctl daemon-reload
        mkdir -p "$web_etc_dir"
        web_toml_new=0
        if [[ ! -e $web_etc_dir/web.toml ]]; then
            install -m 0600 -o root -g root "$ETC_DIR/web.toml" "$web_etc_dir/web.toml"
            echo "Installed the example $web_etc_dir/web.toml: edit it (secret, authentication, hosts)."
            echo "The portal refuses to start with the secret and the tokens of the example, which everybody can read."
            web_toml_new=1
        fi
        web_user_new=0
        if ! getent passwd sre-web >/dev/null; then
            if confirm "Create the sre-web system user (the portal runs as it)?" "Y"; then
                adduser --system --group --home /nonexistent --no-create-home --shell /usr/sbin/nologin sre-web
                web_user_new=1
            fi
        fi
        # The portal reads web.toml as sre-web: root:sre-web 0640 (it holds the cookie secret and
        # the agent tokens).  A file of before is left alone unless its user has just been created.
        if (( web_toml_new || web_user_new )) && getent group sre-web >/dev/null; then
            chown root:sre-web "$web_etc_dir/web.toml" && chmod 0640 "$web_etc_dir/web.toml"
        fi
        echo "Installed sre-web.service (not enabled)."
        echo "  → edit $web_etc_dir/web.toml, then: systemctl enable --now sre-web.service"
    fi
fi

# Raise the kernel inotify limits. Privileged labs run systemd (PID 1) in each
# container; the Debian default fs.inotify.max_user_instances = 128 is exhausted
# once a couple of privileged labs run side by side, after which systemd in any
# new container exits at startup with "Failed to create control group inotify
# object: Too many open files".
if [[ -f $ETC_DIR/sre-inotify.conf ]]; then
    if confirm "Install $ETC_DIR/sre-inotify.conf to /etc/sysctl.d/60-sre-inotify.conf?" "Y"; then
        install -m 0644 -o root -g root "$ETC_DIR/sre-inotify.conf" /etc/sysctl.d/60-sre-inotify.conf
        echo "Installed /etc/sysctl.d/60-sre-inotify.conf."
        if command -v sysctl >/dev/null 2>&1; then
            sysctl --system >/dev/null && echo "Applied sysctl settings."
        else
            warn "sysctl not found — inotify limits will take effect on next boot."
        fi
    fi
fi

# ── build and install ──────────────────────────────────────────────────────────

cd "$REPO_DIR"

hr "Running make venv"
make venv

hr "Running make install"
make install

# What each engine of this host needs, one engine after the other.
if has_engine kathara; then
    # ── network plugin with the switch types ───────────────────────────────────

    # Labs may declare networks that are switches or managed switches (VLANs, console)
    # instead of hubs.  Those need the VDE network plugin of the Kathara fork, built
    # here and installed in place of the stock plugin (which only knows hubs and is
    # what Kathara downloads by itself).  Labs with hubs only work either way; a cable is a
    # hub with the stock plugin.
    hr "Kathara network plugin (switch types)"
    echo "Labs with 'switch' or 'managed' networks need the network plugin of the"
    echo "Kathara fork, and so does the link state of a 'cable' (a hub without it); it"
    echo "replaces the stock kathara/katharanp_vde plugin.  It is"
    echo "downloaded from Docker Hub, or built here (a few minutes) when it is not"
    echo "published.  Run 'make network-plugin' later otherwise."
    docker_version=$(docker_running)
    ! docker_before_cables "$docker_version" || warn_old_docker "Docker $docker_version, which runs on this host,"
    if confirm "Build and install it now?" "Y"; then
        make network-plugin || warn "the network plugin was not installed — run 'make network-plugin' in $REPO_DIR once fixed."
    fi
fi
if has_engine podman; then
    # ── the Podman engine ──────────────────────────────────────────────────────

    # The switch of the networks of mode 'switch' and 'managed' (a vde_switch that carries
    # large frames, built here in a few seconds), the cable of those of mode 'cable' (one C
    # source), then the host itself: the subordinate ids
    # and the user manager of sre, the directory of the engine, the order of the units
    # installed above, and the address of the host where there is no Docker.
    hr "Podman engine"
    make vde-switch || warn "the switch program was not built — run 'make vde-switch' in $REPO_DIR once fixed (labs with a switch are refused until then)."
    make sre-cable || warn "the cable program was not built — run 'make sre-cable' in $REPO_DIR once fixed (a cable is a hub until then)."
    make podman-setup || warn "the host is not ready for the Podman engine — run 'make podman-setup' in $REPO_DIR once what is reported above is fixed."
fi
if has_engine kathara-kvm; then
    # ── the kathara-kvm engine ─────────────────────────────────────────────────

    # The host itself (the account of the virtual machine, its directory, the units that start
    # the machine with the first project and stop it after the last), then the image of the
    # machine, the same for every host: built here, or copied from a host that has it.
    hr "kathara-kvm engine"
    if make kvm-setup; then
        echo "The virtual machine needs its image, the same for every host: it is built here"
        echo "(with the Internet, a few minutes; nothing is done when it is there and up to"
        echo "date), or copied from a host that has it (the directory 'image' of kvm_dir)."
        echo "Run 'make kvm-image' later otherwise."
        if confirm "Build it now?" "Y"; then
            make kvm-image || warn "the image of the virtual machine was not built — run 'make kvm-image' in $REPO_DIR once fixed."
        fi
    else
        warn "the host is not ready for the kathara-kvm engine — run 'make kvm-setup' then 'make kvm-image' in $REPO_DIR once what is reported above is fixed."
    fi
fi

# ── symlinks in /usr/local/{bin,sbin} ──────────────────────────────────────────

hr "Optional symlinks in /usr/local/{bin,sbin}"
echo "Adds symlinks so 'sre', 'sysreseval', and 'sre-wrapper' can be launched"
echo "without their full path (alternative to adding ${main_sre_dir}/bin and"
echo "${main_sre_dir}/sbin to the system-wide PATH)."

bin_files=()
sbin_files=()
[[ -d $REPO_DIR/bin  ]] && while IFS= read -r f; do bin_files+=("$f");  done < <(find "$REPO_DIR/bin"  -maxdepth 1 -type f -executable -printf '%f\n')
[[ -d $REPO_DIR/sbin ]] && while IFS= read -r f; do sbin_files+=("$f"); done < <(find "$REPO_DIR/sbin" -maxdepth 1 -type f -executable -printf '%f\n')

install_symlink() {
    local src="$1" dst="$2"
    if [[ -e $dst && ! -L $dst ]]; then
        warn "Skipping $dst — not a symlink, refusing to overwrite."
        return
    fi
    ln -sfn "$src" "$dst"
    echo "  $dst → $src"
}

if (( ${#bin_files[@]} + ${#sbin_files[@]} == 0 )); then
    warn "No executables found under $REPO_DIR/bin or $REPO_DIR/sbin; skipping symlinks."
elif confirm "Create symlinks in /usr/local/bin and /usr/local/sbin?" "Y"; then
    install -d -m 0755 /usr/local/bin /usr/local/sbin
    for f in "${bin_files[@]}";  do install_symlink "${main_sre_dir}/bin/$f"  "/usr/local/bin/$f";  done
    for f in "${sbin_files[@]}"; do install_symlink "${main_sre_dir}/sbin/$f" "/usr/local/sbin/$f"; done
fi

# ── done ───────────────────────────────────────────────────────────────────────

hr "Installation complete"
cat <<EOF
Built artifacts:
  $main_sre_dir/sbin/sre          (shell wrapper → venv python + src/sre.py)
  $main_sre_dir/bin/sysreseval    (shell wrapper → venv python + src/sysreseval.py)
  $main_sre_dir/bin/sre-wrapper   (compiled C sudo wrapper)

Backup of params.py: $backup

Next steps (manual):
EOF
if has_engine kathara; then
    echo "  - Verify Docker access for the sre user: 'sudo -u sre docker ps'."
    docker_version=$(docker_running)
    ! docker_before_cables "$docker_version" \
        || echo "  - Docker $docker_version is older than $CABLE_DOCKER: the cables of the labs are hubs (see \"Docker $CABLE_DOCKER or later for the cables\" in the installation guide)."
else
    echo "  - See what this host runs, and whether the sre user reaches a Docker daemon left on it: 'sudo $main_sre_dir/sbin/sre status'."
fi

# ── X11 access for lab virtual machines ─────────────────────────────────────────

# Lab containers run graphical (X11) apps that display on the host's X server,
# which must accept TCP connections on port 6000 (display :0). Modern X servers
# ship with '-nolisten tcp', so this is off until an admin enables it. Purely
# informational — never alters the exit status (the installer may run headless).
hr "X11 access for lab virtual machines"
if command -v ss >/dev/null 2>&1; then
    x_listening=$(ss -ltn 2>/dev/null)
elif command -v netstat >/dev/null 2>&1; then
    x_listening=$(netstat -ltn 2>/dev/null)
else
    x_listening=""
    echo "Neither 'ss' nor 'netstat' is available — skipping the X server TCP check."
fi
if [[ -n $x_listening ]]; then
    if grep -qE ':6000[[:space:]]' <<<"$x_listening"; then
        echo "X server is listening on TCP port 6000 — X11 apps in lab virtual machines can reach it."
    else
        warn "No X server is listening on TCP port 6000."
        echo "  To run graphical (X11) applications inside the lab virtual machines, the host's"
        echo "  X server must accept TCP connections on port 6000 (disabled by default via"
        echo "  '-nolisten tcp'). See 'Post-install steps' in docs/sphinx/installation.md for"
        echo "  how to enable it for your display manager."
    fi
fi

# ── the web site ───────────────────────────────────────────────────────────────

# >>> the web site
# The guided set-up of the web site, offered last: scripts/install-web.sh asks its own questions
# and needs what was installed above (the sre account, the venv, the commands) to make this host
# a pool host too.  It is a script of its own because a machine that only serves the site needs
# nothing else of this one.  A set-up that fails is told with the command to run again: the
# installation of the labs is complete either way.
web_site_step() {
    local script="$SCRIPT_DIR/install-web.sh"
    [[ -f $script ]] && command -v systemctl >/dev/null 2>&1 || return 0
    hr "The web site"
    echo "The labs can also be used from a browser: a portal (sre-web) behind a reverse proxy signs"
    echo "the users in and relays them to the agent (sre-agent) of the host that runs their project."
    echo "scripts/install-web.sh sets a whole site up on this host: the portal, nginx or Apache, the"
    echo "certificates and, as you answer, the sign-in with an LDAP directory, a MariaDB database and"
    echo "the agent of this host; on the host itself or as a Docker Compose stack.  It can be run"
    echo "later, and again at any time."
    if confirm "Set the web site up on this host now?" "N"; then
        bash "$script" || warn "The set-up of the web site did not finish: run '$script' again."
    else
        echo "Not now.  Later: $script"
    fi
}
web_site_step
# <<< the web site
