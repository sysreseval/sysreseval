import grp
import os
import pwd
import re
import socket
import stat
from datetime import datetime
from typing import Literal, NamedTuple

from pathlib import Path

#################################################################################
#
# Layout and site parameters
#
# Plain top-level assignments: scripts/install.sh patches them, `sre update` merges them (the
# values of the site are kept) and the site parameters file (site_params_file below) may set any
# of them.  A value of None means "the default of the installation layout", computed in the
# "Derived parameters" block below, after the site parameters file has been read.  Also the two
# functions that give a host its container engines, which a site may write again here or in its
# site parameters file (`sre update` keeps them too: update_params_functions below).
#
#################################################################################

# "checkout": a git tree (/opt/sre, scripts/install.sh, the venv); "fhs": the Debian package
# (set by debian/rules on the installed copy: /usr/lib/sysreseval, /usr/share/sysreseval,
# /etc/sysreseval, /var/lib/sre)
install_layout = "checkout"

sre_user = "sre"
sre_uid = 1100          # None: the uid of sre_user
sre_gid = 1100          # None: the gid of sre_user
docker_group = "docker"
docker_gid = 988        # None: the gid of docker_group, else of docker_socket_path, else sre_gid

admin_uids = []
admin_gids = [2000]

main_sre_dir = "/opt/sre"

# Override main_sre_dir with the actual install root derived from this file's
# location, so a single build/checkout works from any install path. Without
# this, lib_dir stays at the build-time value and `from utils import ...` in
# srelab.py files fails when sre is installed somewhere other than /opt/sre.
# The marker file (src/sre.py) sits in a world-readable directory so this
# probe works whether we're imported by the privileged CLI or by sysreseval
# running as an unprivileged student (lab/ and lib/ are sre:sre-only).
_candidate = Path(__file__).resolve().parent.parent.parent
if (_candidate / "src" / "sre.py").is_file():
    main_sre_dir = str(_candidate)
del _candidate
sre_pub_dir = "/var/lib/sre"
sre_user_public_dir = None   # None: /home/sre (checkout), sre_pub_dir/home (fhs)

lab_dir = None               # None: main_sre_dir/lab (checkout), sre_pub_dir/lab (fhs)
shipped_lab_dir = None       # None: lab_dir (checkout), /usr/share/sysreseval/lab (fhs): the labs of the package
lib_dir = None               # None: main_sre_dir/lib
graphicdir = None            # None: main_sre_dir/graphics (checkout), /usr/share/sysreseval/graphics (fhs)
fontdir = None               # None: graphicdir/fonts (checkout), /usr/share/fonts/truetype/dejavu (fhs)
translations_dirs = None     # None: [<root>/translations, main_sre_dir/translations] (checkout), [/usr/share/sysreseval/translations] (fhs)
locale_dirs = None           # None: [<root>/locale, main_sre_dir/locale] (checkout), [/usr/share/locale] (fhs)
archive_dirs = None          # None: [sre_pub_dir/archives]; an entry ending with @@@day: one subdirectory per day there, with @@@daystart: per day a project started, with @@@start: per running project (@@@day@@@start, @@@daystart@@@start: both)
archive_dirs_by_host = {}    # host name -> the archive directories of that host, for the hosts that differ from archive_dirs (theirs replace it): {"s17": ["/var/lib/sre/archives@@@day"]}; None there: [sre_pub_dir/archives]
sre_wrapper = None           # None: main_sre_dir/bin/sre-wrapper (checkout), /usr/bin/sre-wrapper (fhs)
sysreseval_exe = None        # None: main_sre_dir/bin/sysreseval (checkout), /usr/bin/sysreseval (fhs)
sre_exe = None               # None: main_sre_dir/sbin/sre (checkout), /usr/sbin/sre (fhs)
docker_socket_path = "/var/run/docker.sock"   # absent: no Docker daemon on this host (`sre update` skips the wipe)
self_update_allowed = None   # None: True (checkout), False (fhs: the package is updated with apt); `sre update`
network_plugin_hint = None   # None: how to install the network plugin with the switch types, by layout
kathara_hint = None          # None: how to get a Kathara with the switch modes, by layout
kathara_missing_hint = None  # None: what to do on a host whose engine is Kathara and that has no Kathara, by layout
podman_setup_hint = None     # None: how to prepare a host for the Podman engine, by layout
vde_switch_hint = None       # None: how to get the switch program of the Podman engine, by layout
cable_hint = None            # None: how to get the cable program of the Podman engine, by layout
cable_docker_hint = None     # None: what to do on a host whose Docker is too old for the cables of the network plugin
kvm_setup_hint = None        # None: how to prepare a host for the kathara-kvm engine, by layout
container_engine = None      # the default engine, what runs the machines of a project when nothing else is asked: "podman" (rootless Podman under sre_user, on a host prepared by `make podman-setup` or by the package sysreseval-podman), "kathara" (Docker through Kathara) or "kathara-kvm" (Kathara and Docker in a virtual machine of the host, prepared by `make kvm-setup`).  None: Podman, except on a host that has Docker and was never prepared for Podman, which goes on with Kathara (default_container_engine() below); "podman" never falls back on Docker
container_engine_by_host = {}  # host name -> default engine, for the hosts that differ from container_engine: {"s17": "podman"}
container_engines_allowed = None      # the engines a host may run projects with: ("kathara", "podman", "kathara-kvm"); None: its default engine only.  A lab that does not accept the default engine (its `container_engines`) then runs with another allowed one
container_engines_allowed_by_host = {}  # host name -> allowed engines, for the hosts that differ from container_engines_allowed: {"s17": ("podman", "kathara", "kathara-kvm")}


def _of_this_host(by_host: dict, hostname: str | None):
    """`(name, value)` of the entry of *by_host* for this host (for *hostname*): looked up by the
    name the machine gives itself, then by that name cut at its first dot; `None` without one."""
    if hostname is None:
        hostname = socket.gethostname()
    for name in (hostname, hostname.split('.')[0]):
        if name in by_host:
            return name, by_host[name]
    return None


# The two functions below give a host its default engine and the engines it may use. They take
# the name the host gives itself (socket.gethostname(): "s17.example.org"), and what they return
# is checked by host_container_engine() / host_allowed_engines() below. Their default code reads
# the four parameters above. A site may write its own versions here, or in its site parameters
# file (`sre update` keeps a function the site changed). For example, the room s on Podman:
#     def container_engine_of_host(hostname):
#         if re.fullmatch(r"s\d+(\..*)?", hostname):
#             return "podman"
#         entry = _of_this_host(container_engine_by_host, hostname)
#         return container_engine if entry is None else entry[1]
def container_engine_of_host(hostname: str):
    """The default engine of the host *hostname*: its entry of container_engine_by_host (by that
    name, then by that name cut at its first dot), else container_engine.  None: the host itself
    says, see container_engine."""
    entry = _of_this_host(container_engine_by_host, hostname)
    return container_engine if entry is None else entry[1]


def container_engines_allowed_of_host(hostname: str):
    """The engines the host *hostname* may run projects with (None: its default engine alone):
    its entry of container_engines_allowed_by_host, else container_engines_allowed."""
    entry = _of_this_host(container_engines_allowed_by_host, hostname)
    return container_engines_allowed if entry is None else entry[1]


images_from_other_stores = False  # True: when a project is started or restored, an image the store of its engine lacks is first copied from the store of another engine of this host that has it (one that can be asked at once: a virtual machine that is stopped is not started for it), and downloaded only when none has it or the copy fails.  What `sre preload-images --from-other-stores` does ahead of time.  A copy saves the download, not always the time
images_never_copied_from = ()  # the engines whose image store is never a source of those copies, the ones of a start or a restore as the ones of `sre preload-images --from-other-stores`: ("kathara-kvm",), whose virtual machine is then neither asked nor started (by that option) to see what it holds; one alone: "kathara-kvm"; (): every engine is a source.  The store of such an engine still receives copies: what it is given ahead of time is said by agent_preload_engines and by the option --engine
images_kept_by_prune = ()  # the images `sre preload-images --prune` / `--prune-only` (and the web agent asked to prune old images) never remove, as patterns of names: ("prom/*", "registry.example.org/*", "debian:12"); a pattern is one of the shell (*, ?, [...]), compared with the name of an image with and without its registry and its tag; (): only the images the lab files name and those a container was made from are kept.  For a host whose Docker daemon also holds images that are not those of the labs
agent_preload_engines = ("podman", "kathara")  # the engines whose image store the web agent fills when the portal gives the host its turn to preload ([preload] of agent.toml), in this order; one alone: "podman"; None: every engine the host allows, "kathara-kvm" too (whose virtual machine is started for it).  An engine the host does not allow is left out; a host that allows none of them needs an entry below.  `sre preload-images` run by hand is not concerned (its option --engine)
agent_preload_engines_by_host = {}  # host name -> the same, for the hosts that differ from agent_preload_engines: {"s17": ("podman", "kathara"), "s18": None}; these must be engines the host allows
podman_dir = None            # None: sre_pub_dir/podman: configuration and image store of the Podman engine (a local disk, never NFS)
podman_uid_ranges = 256      # Podman engine: each project runs in a uid range of its own, so this is how many projects a host runs at once (1: they all share one range)
vde_switch_program = None    # None: main_sre_dir/bin/sre-vde-switch: the switch of the Podman engine for 'switch' and 'managed' networks, built by `make vde-switch` (checkout) or shipped by the package sysreseval-podman (fhs); the vde_switch of Debian ("/usr/bin/vde_switch") loses the frames above 1518 bytes
cable_program = None         # None: main_sre_dir/bin/sre-cable: the cable of the Podman engine for 'cable' networks, built by `make sre-cable` (checkout) or shipped by the package sysreseval-podman (fhs); without it those networks are hubs
kvm_dir = None               # None: sre_pub_dir + "-kvm" (/var/lib/sre-kvm): the image, the disks and the secret of the virtual machine of the kathara-kvm engine (a local disk, never NFS). Every directory above it must be root's alone, units that run as root working for it: never below sre_pub_dir, which is sre_user's (the default until 2026-12, sre_pub_dir/kvm: the set-up of the engine says how to move it)
kvm_user = "sre-kvm"         # the account that runs that virtual machine (QEMU, its file daemon, its network), made by the set-up of the engine: never sre_user, whose rights the code of a lab has
kvm_docker_socket = "/run/sre-kvm/docker.sock"   # the Docker daemon of the virtual machine as the host reaches it: a socket of systemd, whose first connection starts the machine
kvm_state_file = "/run/sre-kvm/state"            # what the units of the virtual machine say of it (starting, running, stopped, refused and why)
kvm_memory_mb = None         # the memory of the virtual machine at most, in MiB; None: half of the memory of the host (kvm_memory_of_host() below: 8192 on a workstation of 16 GiB).  Not set aside: the host gives what the guest uses, and gets back what it no longer uses (kvm_cache_mb)
kvm_spare_mb = 256           # in that machine, the memory kept out of the reach of the machines of the labs: they are limited as a whole to the rest, less what its system and its Docker daemon use, so that a machine they fill goes on answering; 0: no limit (a filled machine stops answering, its daemon included)
kvm_cache_mb = 512           # the file cache the guest keeps: what is above goes back to the host, and the web site then counts the machine for what it holds; 0: the guest keeps its cache, which ends up filling kvm_memory_mb while projects run, and the web site counts the whole of it
kvm_room_check = True        # a lab that does not fit in the memory that machine has left is not started there ("this host has no room for this lab at the moment"), whoever starts it and however; False: it is started anyway, and a machine filled that way leaves its labs nearly stopped
kvm_weight_mb = 5.0          # for that check, the memory one unit of the weight of a lab stands for, in MiB (the figure the web site counts a lab with before it is measured: [pool] weight_memory_mb of web.toml)
kvm_cpus = None              # its processors; None: half of those of the host
kvm_disk_gb = 40             # the size of its data disk (the images of the labs it runs); the file grows as it fills
kvm_docker_config = None     # a daemon.json of Docker (e.g. "/etc/docker/daemon.json") whose registry-mirrors, insecure-registries and proxies the Docker daemon of that machine gets when its image is built (make kvm-image; KVM_DOCKER_CONFIG=<file> or empty overrides it for one build): the registry mirror or proxy of a site that does not let its hosts reach Docker Hub directly; None: none
kvm_idle_seconds = 300       # the virtual machine is stopped once it has no project and nothing has used its daemon for this long; 0: it is never stopped
kvm_start_timeout = 90       # seconds a command waits for the daemon of a virtual machine that is being started
web_dir = None              # None: main_sre_dir/web (checkout), /usr/share/sysreseval/web (fhs): templates and static files of sre-web
web_config_file = None       # None: /etc/sreweb/web.toml (checkout), /etc/sysreseval/web.toml (fhs): configuration of sre-web
agent_config_file = None     # None: /etc/sreweb/agent.toml (checkout), /etc/sysreseval/agent.toml (fhs): configuration of sre-agent
# Site parameters file: a Python file executed into this module after the parameters above (any
# of them may be set there) and before the derived ones.  It must be owned by root (or by the
# user running the program) and not writable by the group or others.  None: /etc/sysreseval/params.py
# in the fhs layout (shipped by the Debian package), no file on a checkout.
site_params_file = None

# debug_mode:
# - allow environment variables SRE_WRAPPER and SRE_PUB_DIR to overcome the default value (insecure)
# - allow "sysreseval --debug"
debug_mode = False

# If True, sysreseval will use the last field in the gecos string and save it in the answers
# of the user as email (to be used in the pdfs generated with "sre outline")
email_in_gecos_last_field: bool = True

max_docker_concurrency = 16

# The Networks tab shows the state of the link of each machine (up, no carrier, down), read again
# every so many seconds while the tab is on the screen; 0: the column is not there, nothing is read.
# The kathara-kvm engine reads a project of more than two machines less often.
link_states_interval = 2.0

display_marks_in_auto_evaluations_by_default = False
use_numerical_marks_by_default = True
default_maximum_mark = 20

# Scope bitmask values for GradeElement.scope. A grade element is visible in
# self-eval (sre eval --auto-eval) if scope & SELF_EVAL_SCOPE, and in non-auto
# eval / outline / sheet if scope & EXO_EVAL_SCOPE.
SELF_EVAL_SCOPE = 1
EXO_EVAL_SCOPE = 2
BOTH_EVAL_SCOPE = SELF_EVAL_SCOPE | EXO_EVAL_SCOPE  # 3
grade_scopes = (SELF_EVAL_SCOPE, EXO_EVAL_SCOPE, BOTH_EVAL_SCOPE)

default_eval_interval_during_exams = 60  # default duration between two evaluations in exam mode
default_eval_interval_without_exam_mode = 60  # default interval (seconds) for eval outside exam mode when the lab does not define eval_interval_without_exam_mode (0 for no periodic evals)
default_save_record_interval_during_exams = 60     # use 0 to disable saving
# The hints a project takes from the other projects of the same lab of its student (`sre transfer-hints`, which the
# web agent runs for the portal): those the student still had before them that long before the start of the project
# (a hint stays on the screen of its project: who gives the hints tells the last time the student had that project
# before them: the portal of the web site counts a project of the site until its student's last action in it, and a
# project of the Qt GUI until it is closed).  A number of seconds, "30m", "4h", "2d", or "infinity"; 0 = none.
# The lab attribute hint_transfer_period wins over it.
default_hint_transfer_period = "4h"

default_exam_duration = 90  # default exam duration in minutes when "duration" is absent from exam.json


default_inactivity_threshold_in_watch_command = 90  # default inactivity (no eval) from a project before triggering an alert in watch
default_dashboard_refresh_interval_in_watch_command = 1

max_duration_between_exam_pre_start_and_start = 60  # duration in seconds

default_exec_shell = "/bin/bash"

# `sre update`: where the new versions of SRE come from (a GitHub repository) and what the
# command refreshes in lab/ (the other entries of lab/ are the site's own labs and are kept)
update_github_repository = "sysreseval/sysreseval"
update_github_api_url = "https://api.github.com"
update_tarball_url = "https://codeload.github.com/{repository}/tar.gz/{commit}"
update_default_branch = "main"       # followed by `sre update --main` (the default is the latest release)
update_http_timeout = 60             # seconds, per request
update_lab_subdirs = ["sre"]         # entries of lab/ owned by the repository, reinstalled by `sre update`

#################################################################################
#
# Security settings
#
#################################################################################

allow_privileged_machines = True
disable_volume_mount_on_root_partition = False

# On a host none of whose engines needs root (container_engine, container_engines_allowed and
# their _by_host forms name "podman" and "kathara-kvm" only), a command gives root up for good
# before it imports the file of a lab: the code of a lab never runs in a process that is root
# or that can become root again.  False: such a host works as the others do (the effective uid
# lowered while the lab is imported, root in reserve).  A host that allows "kathara" is not
# concerned: its machines are root's on the host whatever the command does.
# On such a host the commands also work with the own group of the account (sre_gid) instead of
# docker_gid (host_account_gid() below), so that the code of a lab cannot ask a Docker daemon
# left on the host; False gives that group back too, and with it root to whoever asks Docker.
root_only_at_entry = True

# For identifying the users, use the environment variable SUDO_USER instead of USER_USERNAME
# SUDO_USER is set by sudo itself, thus not spoofable (but in some configurations don't give the current USER variable)
# USER_USERNAME is set by sre-wrapper from USER (spoofable by the user)
use_sudo_user_for_username = True

# In user mode (--user: sre-wrapper, hence the GUI, and the student path of the web agent) a
# caller only sees and drives their own projects and those started by root or the sre user
# (`sudo sre start ...`); the GUI lists the same projects.  False: every local user sees and
# acts on every project of the host (the behaviour of the versions before 0.14).
check_project_owner = True

# Should projects be able to execute commands on the host (which might be useful)
# shell : execution through subprocess.run with shell=True which allow pipes
# split : execution through shlex.split to forbid pipes
# False : no execution permitted on the host
execute_commands_on_host: Literal["shell", "split", False] = "shell"


authorized_src_dir = None    # None: [lab_dir, shipped_lab_dir, '/home']

# External terminal emulator used to open machine connections.
# The command is built as: terminal_cmd_prefix[:-1] + [terminal_title_opt, title] + terminal_cmd_prefix[-1:] + [sre_wrapper, "connect", project, machine]
# The title is passed as a two-token pair (terminal_title_opt, title), so only
# terminals that accept a separate "--title TITLE"-style option work here.
# Uncomment ONE pair below (binary path may differ on your host; check with `command -v`):
#   gnome-terminal:
#     terminal_cmd_prefix = ["/usr/bin/gnome-terminal", "--"]
#     terminal_title_opt = "--title"
#   xfce4-terminal:
#     terminal_cmd_prefix = ["/usr/bin/xfce4-terminal", "-x"]
#     terminal_title_opt = "--title"
#   xterm:
#     terminal_cmd_prefix = ["/usr/bin/xterm", "-e"]
#     terminal_title_opt = "-title"
#   terminator:
#     terminal_cmd_prefix = ["/usr/bin/terminator", "-x"]
#     terminal_title_opt = "-T"
terminal_cmd_prefix = ["/usr/bin/mate-terminal", "--"]
terminal_title_opt = "--title"

# The weight of a machine in the load its project puts on a host: 1 = one plain idle container of
# the base image.  The weight of a lab is the sum of the weights of its machines (hidden ones
# included), stored by `sre make-titles` in titles.json and carried by `sre list --with-titles`:
# the first estimate the web portal has of what a project of the lab costs, until it has measured
# some.  A machine takes the `weight` of its spec, else the weight of its image here (by short
# name: "netdev13" for sysreseval/netdev13:1.35), else default_machine_weight.  The stored
# weights are those of the last `sre make-titles` run: run it again after a change here.
# The figures below come from real projects measured on a classroom workstation (2026-11, the
# Debian 13 images; a plain container idles at 1 to 3 MiB): they make the weight of a lab, at
# the 3.9 MiB a unit those projects used (the web portal counts 5, a margin), what its project
# used at the peak of its evaluations, within a factor of two for most labs.  An image says what
# is installed, not what runs: give a machine its own `weight` when it differs (a plain host on
# the network device image weighs 1).
default_machine_weight = 1.0
image_weights = {
    "init12": 12, "init13": 12,     # systemd as PID 1 and the service of the lab (bind9, a DHCP server): 37 MiB on average
    "netdev13": 6,                  # zebra and the routing daemons: 26 to 31 MiB per router, 1 MiB per host of the lab
    "identity13": 8,                # slapd, Postfix, Dovecot: 30 MiB (the AAA lab's machines, FreeRADIUS, slapd,
                                    # a KDC, hostapd: 41 MiB, say 'weight': 10 in their specs)
    "proxy13": 10,                  # nginx, Varnish, HAProxy: 28 MiB
    "web13": 15,                    # Apache or nginx with PHP-FPM (the MariaDB machines of the web hosting lab
                                    # weigh more, say so in their specs)
    "voip13": 7,                    # Asterisk: 21 MiB
    "monitoring13": 14,             # Prometheus, Nagios and their exporters: 49 MiB
    "observability13": 25,          # systemd and one of Grafana (234 MiB), Loki + Jaeger + Prometheus (152), Alloy (90 to
                                    # 100), otelcol: the observability lab gives each machine its own weight
    "devops13": 45,                 # systemd, containerd and dockerd before any container: 170 MiB
    "nsm13": 28,                    # systemd and Cowrie: 109 MiB at an evaluation's peak (a Zeek sensor: 233 MiB
                                    # with the offline runs of the grader, say 'weight': 60 in its spec)
    "mobile13": 15,                 # systemd and one function of a 5G network (an AMF, an SMF, a UPF, a UERANSIM gNB
                                    # or UE: 45 to 70 MiB); a whole Open5GS core with its MongoDB weighs 290 MiB: the
                                    # 5G core lab gives each machine its own weight
    "ad13": 40,                     # a member of a domain, in a guest of 160 MiB; a controller holds 370 to 630 MiB: the
                                    # Active Directory lab gives each machine its own weight
    "mongo13": 45,                  # systemd and one mongod: 160 to 190 MiB; the MongoDB lab gives each machine its own
                                    # weight
    "storage13": 50,                # a guest system under a kernel of its own (lib/uml.py): 115 to 185 MiB measured in
                                    # projects just solved, some 200 for a guest used for long
    "wifi13": 33,                   # the same with 128 MiB for its guest: a radio, hostapd or wpa_supplicant
    "podman13": 80,                 # such a guest with Podman and its containers: it fills the memory it is given (the
                                    # Podman labs give each machine its own weight)
}


#################################################################################
#
# Site parameters file
#
#################################################################################

def _load_site_params(path: str, namespace: dict) -> None:
    """Execute the site parameters file *path* into *namespace* (the globals of this module).
    The file is refused when it is not owned by root or by the current user, or when its group or
    others may write it: `sre` runs it as root.  A failure stops the program with the file name
    and the line."""
    try:
        st = os.stat(path)
        if st.st_uid not in (0, os.geteuid()):
            raise PermissionError(f"not owned by root (uid {st.st_uid})")
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise PermissionError("writable by the group or others")
        with open(path, encoding='utf-8') as f:
            code = compile(f.read(), path, 'exec')
    except SyntaxError as e:
        raise SystemExit(f"sre: {path}:{e.lineno}: {e.msg}") from e
    except OSError as e:
        raise SystemExit(f"sre: {path}: {e}") from e
    try:
        exec(code, namespace)
    except SystemExit:
        raise
    except Exception as e:
        lineno = e.__traceback__.tb_next.tb_lineno if e.__traceback__ and e.__traceback__.tb_next else '?'
        raise SystemExit(f"sre: {path}:{lineno}: {type(e).__name__}: {e}") from e


if site_params_file is None and install_layout == "fhs":
    site_params_file = "/etc/sysreseval/params.py"
if debug_mode:
    site_params_file = os.environ.get("SRE_SITE_PARAMS", site_params_file) or None
if site_params_file and os.path.isfile(site_params_file):
    _load_site_params(site_params_file, globals())

if debug_mode:
    sre_wrapper = os.environ.get("SRE_WRAPPER", sre_wrapper)
    sre_pub_dir = os.environ.get("SRE_PUB_DIR", sre_pub_dir)


#################################################################################
#
# Derived parameters: the defaults of the installation layout for the parameters left to None
# above (an `if` block each: not parameters of their own for `sre update`)
#
#################################################################################

_fhs = install_layout == "fhs"
_root = Path(__file__).resolve().parent.parent.parent   # the checkout (<root>/src/SRE/params.py)
if _fhs:
    main_sre_dir = "/usr/lib/sysreseval"
if sre_uid is None:
    try:
        sre_uid = pwd.getpwnam(sre_user).pw_uid
    except KeyError:
        sre_uid = 1100
if sre_gid is None:
    try:
        sre_gid = pwd.getpwnam(sre_user).pw_gid
    except KeyError:
        sre_gid = 1100
if docker_gid is None:
    try:
        docker_gid = grp.getgrnam(docker_group).gr_gid
    except KeyError:
        try:
            docker_gid = os.stat(docker_socket_path).st_gid
        except OSError:
            docker_gid = sre_gid
if sre_user_public_dir is None:
    sre_user_public_dir = sre_pub_dir + "/home" if _fhs else "/home/sre"
if lab_dir is None:
    lab_dir = sre_pub_dir + "/lab" if _fhs else main_sre_dir + "/lab"
if shipped_lab_dir is None:
    shipped_lab_dir = "/usr/share/sysreseval/lab" if _fhs else lab_dir
if lib_dir is None:
    lib_dir = main_sre_dir + "/lib"
if graphicdir is None:
    graphicdir = "/usr/share/sysreseval/graphics" if _fhs else main_sre_dir + "/graphics"
if fontdir is None:
    fontdir = "/usr/share/fonts/truetype/dejavu" if _fhs else graphicdir + "/fonts"
if translations_dirs is None:
    translations_dirs = ["/usr/share/sysreseval/translations"] if _fhs \
        else [str(_root / "translations"), main_sre_dir + "/translations"]
if locale_dirs is None:
    locale_dirs = ["/usr/share/locale"] if _fhs else [str(_root / "locale"), main_sre_dir + "/locale"]
if archive_dirs is None:
    archive_dirs = [sre_pub_dir + '/archives']
# From here on archive_dirs is what THIS host uses: its entry of archive_dirs_by_host when it has
# one (looked up like its engines: the name the machine gives itself, then that name cut at its
# first dot), in place of the value of the site.  One directory may be named without a list.
if not isinstance(archive_dirs_by_host, dict):
    raise SystemExit(f"sre: archive_dirs_by_host = {archive_dirs_by_host!r} in params.py: a dictionary is expected "
                     f"(host name -> archive directories)")
_entry = _of_this_host(archive_dirs_by_host, None)
if _entry is not None:
    archive_dirs = [sre_pub_dir + '/archives'] if _entry[1] is None else _entry[1]
if isinstance(archive_dirs, (str, os.PathLike)):
    archive_dirs = [archive_dirs]
if _entry is not None:
    if not (isinstance(archive_dirs, (list, tuple)) and all(
            isinstance(_d, (str, os.PathLike)) and os.fspath(_d) for _d in archive_dirs)):
        raise SystemExit(f"sre: archive_dirs_by_host[{_entry[0]!r}] = {_entry[1]!r} in params.py: a list of "
                         f"directories is expected")
    archive_dirs = list(archive_dirs)
del _entry
if sre_wrapper is None:
    sre_wrapper = "/usr/bin/sre-wrapper" if _fhs else main_sre_dir + "/bin/sre-wrapper"
if sysreseval_exe is None:
    sysreseval_exe = "/usr/bin/sysreseval" if _fhs else main_sre_dir + "/bin/sysreseval"
if sre_exe is None:
    sre_exe = "/usr/sbin/sre" if _fhs else main_sre_dir + "/sbin/sre"
if authorized_src_dir is None:
    authorized_src_dir = list(dict.fromkeys([lab_dir, shipped_lab_dir, '/home']))
if self_update_allowed is None:
    self_update_allowed = not _fhs
if network_plugin_hint is None:
    network_plugin_hint = ("Install it with `sysreseval-network-plugin` (see the installation guide)." if _fhs
                           else f"Install it with `make network-plugin` in {main_sre_dir} (see the installation guide).")
if kathara_hint is None:
    kathara_hint = "upgrade the python3-kathara package" if _fhs else "install it again with `make venv`"
if kathara_missing_hint is None:
    kathara_missing_hint = (
        'install the package sysreseval-podman (the Podman engine, the default one of a host that has this package '
        'unless container_engine of /etc/sysreseval/params.py names another), or the packages python3-kathara and '
        'docker.io' if _fhs
        else f'install it with `make venv` in {main_sre_dir}, or choose the Podman engine: '
             f'container_engine = "podman" in params.py and `make podman-setup`')
if podman_setup_hint is None:
    podman_setup_hint = ("prepare this host for the Podman engine with `sysreseval-podman-setup`, as root "
                         "(package sysreseval-podman)" if _fhs
                         else f"prepare this host for the Podman engine with `make podman-setup` in {main_sre_dir}, as root")
if vde_switch_hint is None:
    vde_switch_hint = ("install the package sysreseval-podman" if _fhs
                       else f"build it with `make vde-switch` in {main_sre_dir}")
if cable_hint is None:
    cable_hint = ("install the package sysreseval-podman" if _fhs
                  else f"build it with `make sre-cable` in {main_sre_dir}")
if cable_docker_hint is None:
    cable_docker_hint = ("Install a later Docker (the packages `docker-ce` and `docker-ce-cli` of docker.com), or use the "
                         "Podman engine (see the installation guide).")
if kvm_setup_hint is None:
    kvm_setup_hint = ("the kathara-kvm engine is not in the packages yet: prepare this host from a checkout of SRE "
                      "(`make kvm-setup` then `make kvm-image`, as root)" if _fhs
                      else f"prepare this host for the kathara-kvm engine with `make kvm-setup` then `make kvm-image` "
                           f"in {main_sre_dir}, as root")
if podman_dir is None:
    podman_dir = sre_pub_dir + "/podman"
if kvm_dir is None:
    kvm_dir = sre_pub_dir + "-kvm"
if vde_switch_program is None:
    vde_switch_program = main_sre_dir + "/bin/sre-vde-switch"
if cable_program is None:
    cable_program = main_sre_dir + "/bin/sre-cable"
if web_dir is None:
    web_dir = "/usr/share/sysreseval/web" if _fhs else main_sre_dir + "/web"
if web_config_file is None:
    web_config_file = "/etc/sysreseval/web.toml" if _fhs else "/etc/sreweb/web.toml"
if agent_config_file is None:
    agent_config_file = "/etc/sysreseval/agent.toml" if _fhs else "/etc/sreweb/agent.toml"
del _fhs, _root


#################################################################################
#
# Don't modify parameters below
#
#################################################################################

sre_version = "0.29.1"
default_docker_image_version = "1.55"
# Version of the images that have their own, e.g. {"identity13": "1.35"}; the others take
# default_docker_image_version.  Both lines are written by `make images` from images/Makefile
# (VERSION and its VERSION_<image> lines): keep this one on a single line.
docker_image_versions = {"base12": "1.38", "init12": "1.38", "mongo13": "1.56", "storage13": "1.65", "podman13": "1.63", "wifi13": "1.64", "netdev13": "1.66", "security13": "1.66", "ad13": "1.67", "cdev13": "1.68"}
# The last version of the images renamed since: base → base12 and init → init12 (2026-11-18), frr →
# routing-frr, and the images built on base13 / init13 took a 13 suffix (monitoring → monitoring13...,
# 2026-11-25), some of them merged the same day (routing-frr, sdn, ntp → netdev13; ldap-mail, aaa →
# identity13; docker, vagrant, ansible → devops13).  They are never built again but stay on Docker Hub under
# that version, so a lab that still names them (sre_docker_image("base")) keeps running.  Not written
# by `make images`.
legacy_docker_image_versions = {
    "base": "1.33", "init": "1.33", "frr": "1.33",
    "routing-frr": "1.35", "ansible": "1.35", "ntp": "1.35", "sdn": "1.35",
    "ldap-mail": "1.35", "proxy": "1.35", "monitoring": "1.35", "voip": "1.35", "aaa": "1.35",
    "scan": "1.35", "docker": "1.35", "vagrant": "1.35",
}
sre_docker_namespace = "sysreseval"

def sre_docker_image(image_name: str = "base13") -> str:
    version = docker_image_versions.get(
        image_name, legacy_docker_image_versions.get(image_name, default_docker_image_version))
    return f"{sre_docker_namespace}/{image_name}:{version}"

def docker_image_short_name(image: str) -> str:
    """The name of an image without its registry, namespace, tag and digest: ``netdev13`` for
    ``sysreseval/netdev13:1.35`` or ``registry:5000/sysreseval/netdev13@sha256:...`` (the
    key of ``image_weights``)."""
    return image.partition('@')[0].rpartition('/')[2].partition(':')[0]

default_docker_image = sre_docker_image()

# `sre update`: state file of the installed version (commit, manifest of the installed files, pristine
# upstream values of params.py), lock and temporary directory, all in main_sre_dir
update_state_file_name = ".sre-update.json"
update_lock_file_name = ".sre-update.lock"
update_tmp_prefix = ".sre-update-"
update_params_follow_new = ("sre_version", "default_docker_image_version",
                            "docker_image_versions", "legacy_docker_image_versions")  # always take the new value
# The top-level functions of params.py that `sre update` handles as parameters: a function the
# site changed is kept like a value the site changed (the others are code of the distribution)
update_params_functions = ("container_engine_of_host", "container_engines_allowed_of_host")
update_params_backup_suffix = ".bak."   # params.py.bak.<YYYYmmdd-HHMMSS>, like scripts/install.sh
update_system_templates_dir = "scripts/etc"   # files installed by hand on every host (sudoers, .desktop...)
# keys of the state file
update_state_commit = "commit"
update_state_ref = "ref"
update_state_updated_at = "updated_at"
update_state_previous_commit = "previous_commit"
update_state_files = "files"
update_state_params_upstream = "params_upstream"

sre_projects_dir = sre_pub_dir + "/projects"

sre_name_env_variable = "SRE_LAB_NAME"
sre_xauth_cookie_env_variable = "SRE_XAUTH_COOKIE"
sre_host_ip_env_variable = "SRE_HOST_IP"
# the web agent gives `sre start` the number of the virtual X display of the project (digits);
# the x11_host machines then get SRE_DISPLAY=<sre_host_ip>:<number>, used by the images' .bashrc
# in place of <sre_host_ip>:0 (the X server of a workstation)
sre_x11_display_env_variable = "SRE_X11_DISPLAY"
sre_display_env_variable = "SRE_DISPLAY"
# the web agent sets it to origin_web for every `sre` it runs: the origin written in the origin
# file of a new project (origin.py); ignored when sudo launched sre (the student path)
sre_origin_env_variable = "SRE_ORIGIN"
# the web agent sets it to sre_exam_start_env_value for the `sre start` of a project of an exam
# of the web site, a privileged call it makes for the student: the script of the lab
# (adjust_parameters) is then told of an exam and of a start that is no instructor's, as
# for an exam of the host; ignored when sudo launched sre (the student path)
sre_exam_start_env_variable = "SRE_EXAM_START"
sre_exam_start_env_value = "1"

sre_host_ip = "172.17.0.1"

exetests_path = lib_dir + "/exetests.py"
exetests_machines_path = '/usr/local/sbin/exetests.py'
exetests_env_name = 'EXETESTS'
exetests_separator = '@@@'
default_timeout = 20
default_state_cmd_timeout = 120  # seconds, for NetScheme.cmd() / host_cmd() (0 = no timeout)

exit_code_flavor_form_needed = 3
exit_code_flavor_not_allowed = 4
exit_code_host_full = 5      # `sre start` / `sre restore`: the engine has no room for the project (engine.EngineFull); nothing was started, the same command may succeed later

default_show_nat_network = True
default_host_network_color = "deepskyblue"
default_host_network_name = "Internet"
default_host_network_shape = "hexagon"
default_host_network_exploded = False
default_host_network_edge_relative_length = 1.0

# Module-level `ipv6` lab option: None = leave Kathara's own enable_ipv6 setting (False by default),
# True/False = force IPv6 on/off in every machine; Machine(ipv6=...) overrides it per machine.
default_ipv6 = None

# Container engines (values of `container_engine`, `container_engine_by_host`, `container_engines_allowed`
# and `container_engines_allowed_by_host`, and of the `container_engines` attribute of a lab)
container_engine_kathara = "kathara"
container_engine_podman = "podman"
container_engine_kathara_kvm = "kathara-kvm"
container_engines = (container_engine_kathara, container_engine_podman, container_engine_kathara_kvm)
# The engines the commands stay root for (`Engine.needs_root` of each): the root of a machine of
# theirs is root on the host.  Named here so that what follows from them is answered from this
# file alone, which is root's, on hosts that have the software of their own engines only.
container_engines_that_need_root = (container_engine_kathara,)
# What `container_engine = None` looks at (default_container_engine()).  The engine of a host decides
# whether root is given up before the code of a lab runs (host_gives_root_up()): only files that
# root alone can change are looked at, never podman_dir, which the account the labs run as could
# rename.  The first is there once the host is prepared for the Podman engine: with the packages, a
# program of sysreseval-podman; on a checkout, the file `make podman-setup` always writes once
# Podman has answered.  The others say that Docker is installed, running or not.
podman_setup_mark = ("/usr/sbin/sysreseval-podman-setup" if install_layout == "fhs"
                     else "/etc/modules-load.d/sre-podman.conf")
docker_daemon_programs = ("/usr/bin/dockerd", "/usr/sbin/dockerd", "/usr/local/bin/dockerd")
# The Docker daemon of the virtual machine of the kathara-kvm engine for who watches it (the web
# agent measures its projects there): a connection made there is no use of the machine (it never
# keeps it running), and the socket only exists while the relay of the machine runs (it never
# starts it).  In the directory the units of the machine make for its own sockets, beside the
# state file: root and kvm_user alone enter it.
kvm_observe_socket = os.path.dirname(kvm_state_file) + "/vm/observe.sock"
# The ports the machines of the labs publish in that virtual machine are published on the host by
# a relay of the host (kvm_relay.py ports-host, its unit sre-kvm-ports.service, as kvm_user),
# which writes there what it serves and why it does not serve a port: the engine reads it when it
# starts a project, and waits that long at most for the ports of the project.  The directory is
# the runtime directory of that unit (/run/<one name>).
kvm_ports_file = "/run/sre-kvm-ports/ports.json"
kvm_ports_timeout = 10
kvm_unit = "sre-kvm.service"    # the unit that runs that virtual machine (its cgroup tells what it holds of the memory of the host)
kvm_memory_least_mb = 2048      # a virtual machine is never given less: its guest takes about 1 GiB for itself
# What a machine of a lab costs that virtual machine beyond what it holds itself, in MiB: Docker
# keeps one helper process per container outside the container's own group (measured: 9.0 to
# 9.3).  Counted when the room of the machine is checked before a start, and by the web agent in
# the memory of a project of the machine (sreweb.agent.usage.VM_CONTAINER_OVERHEAD_MB, the same).
kvm_container_overhead_mb = 9.0
kvm_room_headroom = 0.2         # the part of the memory in use in that machine left to the projects that run when the room is checked: they hold less when nobody works in them than when they are evaluated (0: none)
kvm_room_hold_seconds = 45      # a project being started counts for what it has not taken yet for this long (all of its need at first, nothing at the end)
kvm_room_timeout = 15           # seconds the virtual machine has to say what room it has; without an answer it is taken to be full
kvm_memory_fallback_mb = 4096   # ... and this much on a host whose memory cannot be read


def kvm_memory_of_host(meminfo: str = "/proc/meminfo") -> int:
    """The memory the virtual machine of the kathara-kvm engine may take on this host, in MiB:
    `kvm_memory_mb` when it is a number, else half of the memory of the host, at least
    `kvm_memory_least_mb`.  The memory of the host is counted in whole GiB (`MemTotal` of
    *meminfo* rounded up: a machine of 16 GiB shows about 15.4 of them), so that the figure is
    the same after an update of its kernel: the set-up of the engine gives it to the machine,
    and the web agent tells it to the portal later.  `kvm_memory_fallback_mb` when *meminfo*
    cannot be read."""
    if isinstance(kvm_memory_mb, int) and not isinstance(kvm_memory_mb, bool) and kvm_memory_mb > 0:
        return kvm_memory_mb
    try:
        with open(meminfo, encoding="ascii", errors="replace") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    host_gib = -(-int(line.split()[1]) // (1024 * 1024))
                    return max(kvm_memory_least_mb, host_gib * 1024 // 2)
    except (OSError, ValueError, IndexError):
        pass
    return kvm_memory_fallback_mb
lab_engines_attribute = "container_engines"     # the module attribute of a lab: the engines it accepts


def _asked(name: str, hostname: str, by_host: dict, by_host_name: str, default, default_name: str) -> tuple:
    """`(value, source)`: what the function *name* of the site zone (`container_engine_of_host`,
    `container_engines_allowed_of_host`, looked up when called: a site parameters file or a test
    may have replaced it) gives the host *hostname*, and the parameter a message about that
    value names: the entry of *by_host* or *default* when they hold that value (the function of
    the distribution, or one of the site's that falls back on them), else the call of the
    function.  ValueError, naming the call, when the function fails."""
    call = f"{name}({hostname!r})"
    try:
        value = globals()[name](hostname)
    except Exception as e:
        raise ValueError(f"{call} in params.py: {type(e).__name__}: {e}") from e
    entry = _of_this_host(by_host, hostname)
    table, source = (default, default_name) if entry is None else (entry[1], f"{by_host_name}[{entry[0]!r}]")
    return value, (source if value == table else call)


def default_container_engine() -> str:
    """The default engine of the machine this runs on when its parameters name none
    (`container_engine = None`): Podman, but for a host that runs Docker and was never prepared
    for Podman (an installation of before Podman was the default, updated since), which goes on
    with Kathara.  With the packages, Podman is there with the package sysreseval-podman and
    Kathara is the engine of a host without it.  A Docker daemon that is stopped counts: the
    engine of a host does not change with it."""
    if os.path.exists(podman_setup_mark):
        return container_engine_podman
    if install_layout == "fhs" or any(map(os.path.exists, (docker_socket_path, *docker_daemon_programs))):
        return container_engine_kathara
    return container_engine_podman


def _engine_of_host(hostname: str | None) -> tuple:
    """`(engine, source)`: what `container_engine_of_host()` gives this host (*hostname*), and the
    parameter (or the call) a message about it names.  Where it gives `None`, the engines the
    host is allowed may decide: a list without Podman or without Kathara leaves the host nothing
    to say, its engine is Podman when the list has it, else the first one of the list.  `None`:
    the parameters leave the engine to the host."""
    if hostname is None:
        hostname = socket.gethostname()
    engine, source = _asked("container_engine_of_host", hostname, container_engine_by_host,
                            "container_engine_by_host", container_engine, "container_engine")
    if engine is None:
        allowed, _ = _asked("container_engines_allowed_of_host", hostname, container_engines_allowed_by_host,
                            "container_engines_allowed_by_host", container_engines_allowed,
                            "container_engines_allowed")
        if isinstance(allowed, (tuple, list)) and not (container_engine_podman in allowed
                                                       and container_engine_kathara in allowed):
            engine = next((name for name in (container_engine_podman, *allowed)
                           if name in allowed and name in container_engines), None)
    return engine, source


def host_engine_is_chosen(hostname: str | None = None) -> bool:
    """Whether the parameters decide the default engine of this host (of *hostname*); otherwise
    `default_container_engine()` gives it.  ValueError when a function of the site fails."""
    return _engine_of_host(hostname)[0] is not None


def host_container_engine(hostname: str | None = None) -> str:
    """The default container engine of this host (of *hostname*): what
    `container_engine_of_host()` gives the name the machine gives itself (by default its entry
    of `container_engine_by_host`, looked up by that name, then by that name cut at its first
    dot, else `container_engine`), and where that is `None`, `default_container_engine()`, which
    looks at the machine this runs on (but see `_engine_of_host()` for a host whose allowed
    engines leave it no choice).  ValueError, naming the parameter or the function, when
    the value is not an engine or the function fails."""
    engine, source = _engine_of_host(hostname)
    if engine is None:
        return default_container_engine()
    if engine not in container_engines:
        raise ValueError(f"{source} = {engine!r} in params.py: not a container engine "
                         f"({', '.join(container_engines)})")
    return engine


def _check_engines(engines, value, source: str):
    """ValueError, naming the parameter (or the function) *source* and its *value*, unless
    *engines* is a list of container engines that is not empty."""
    if isinstance(engines, str) or not isinstance(engines, (tuple, list)) or not engines:
        raise ValueError(f"{source} = {value!r} in params.py: a list of container engines is expected "
                         f"({', '.join(container_engines)})")
    for engine in engines:
        if engine not in container_engines:
            raise ValueError(f"{source} = {value!r} in params.py: {engine!r} is not a container engine "
                             f"({', '.join(container_engines)})")


def host_allowed_engines(hostname: str | None = None) -> tuple:
    """The engines this host (*hostname*) may run projects with, its default engine first, then
    the others in the order the parameter gives: what `container_engines_allowed_of_host()`
    gives the name the machine gives itself (by default its entry of
    `container_engines_allowed_by_host`, looked up like the default engine, else
    `container_engines_allowed`), `None` meaning the default engine alone.  ValueError, naming
    the parameter or the function, when the value is not a list of engines or leaves the
    default engine of the host out, or when the function fails."""
    if hostname is None:
        hostname = socket.gethostname()
    default = host_container_engine(hostname)
    allowed, source = _asked("container_engines_allowed_of_host", hostname, container_engines_allowed_by_host,
                             "container_engines_allowed_by_host", container_engines_allowed,
                             "container_engines_allowed")
    if allowed is None:
        return (default,)
    _check_engines(allowed, allowed, source)
    if default not in allowed:
        raise ValueError(f"{source} = {allowed!r} in params.py: the default engine of this host, {default!r}, "
                         f"is not among them")
    return (default,) + tuple(engine for engine in dict.fromkeys(allowed) if engine != default)


def host_preload_engines(hostname: str | None = None) -> tuple | None:
    """The engines whose image store the web agent of this host (of *hostname*) fills when it
    preloads the images of the labs, in the order given; `None`: nothing is said, every engine
    the host allows.  The entry of the host in `agent_preload_engines_by_host`, looked up like
    its default engine, else `agent_preload_engines`; one engine may be named without a list.
    The value of the site is for hosts whose engines differ: an engine this host does not allow
    is left out of it.  ValueError, naming the parameter, when the value is not a list of
    engines, when the entry of the host names an engine it does not allow, or when the host
    allows none of those of the site."""
    if hostname is None:
        hostname = socket.gethostname()
    entry = _of_this_host(agent_preload_engines_by_host, hostname)
    if entry is None:
        value, source = agent_preload_engines, "agent_preload_engines"
    else:
        value, source = entry[1], f"agent_preload_engines_by_host[{entry[0]!r}]"
    if value is None:
        return None
    engines = (value,) if isinstance(value, str) else value
    _check_engines(engines, value, source)
    allowed = host_allowed_engines(hostname)
    refused = [engine for engine in engines if engine not in allowed]
    if refused and entry is not None:
        raise ValueError(f"{source} = {value!r} in params.py: this host does not allow the engine "
                         f"{refused[0]!r} (it allows: {', '.join(allowed)})")
    if len(refused) == len(engines):
        raise ValueError(f"{source} = {value!r} in params.py: this host allows none of these engines "
                         f"(it allows: {', '.join(allowed)})")
    return tuple(engine for engine in dict.fromkeys(engines) if engine in allowed)


def engines_never_copied_from() -> tuple:
    """The engines whose image store is never the source of a copy between the stores of a host
    (`images_never_copied_from`), allowed there or not; one engine may be named without a list.
    They stay engines an image is copied to.  ValueError, naming the parameter, when the value
    is not a list of engines."""
    value = images_never_copied_from
    if value is None or value == () or value == []:
        return ()
    engines = (value,) if isinstance(value, str) else value
    _check_engines(engines, value, "images_never_copied_from")
    return tuple(dict.fromkeys(engines))


def host_needs_no_root(hostname: str | None = None) -> bool:
    """Whether none of the engines this host (*hostname*) allows needs root.  Answered from
    `params.py` and, where it leaves the engine to the host (`container_engine = None`), from
    files root alone can change (`default_container_engine()`).  False when the parameters name
    no engine properly (the command then ends on that, with the message of the parameter)."""
    try:
        names = host_allowed_engines(hostname)
    except ValueError:
        return False
    return not set(names) & set(container_engines_that_need_root)


def host_gives_root_up(hostname: str | None = None) -> bool:
    """Whether this host (*hostname*) is one where a command gives root up for good before the
    code of a lab runs: none of the engines it allows needs root, and `root_only_at_entry` is
    not turned off."""
    return bool(root_only_at_entry) and host_needs_no_root(hostname)


def host_account_gid(hostname: str | None = None) -> int:
    """The group the commands of sre work with once they have dropped root, on this host
    (*hostname*).  `docker_gid`, the group that opens the Docker daemon of the host, where an
    engine needs that daemon.  The own group of the account (`sre_gid`) on a host where root
    is given up before the code of a lab (`host_gives_root_up`): who asks a Docker daemon that
    runs as root is root, so nothing that runs as the account may reach one there."""
    return sre_gid if host_gives_root_up(hostname) else docker_gid


# Switch type of a network (`mode` of a `_network_specs` entry, Kathara collision domain mode):
# a hub sends every frame to every machine, a switch learns the MAC addresses, a managed switch
# also has VLANs and a management console.
network_mode_hub = "hub"
network_mode_switch = "switch"
network_mode_managed = "managed"
# A cable-hub is a hub with exactly two visible machines (and any number of hidden ones): the
# schema a student sees draws one line between the two machines in place of the hub.
network_mode_cable_hub = "cable-hub"
# A cable joins exactly two machines, both visible, and carries their link state: an interface has
# its carrier when the interface at the other end is up.  Drawn as a cable-hub is.  A hub on a host
# that cannot make one (`start.set_cables`), unless the lab sets `cables_required_attribute`.
network_mode_cable = "cable"
network_modes = (network_mode_hub, network_mode_switch, network_mode_managed, network_mode_cable_hub,
                 network_mode_cable)
# The modes of a network that the students see as a line between two machines
cable_network_modes = (network_mode_cable_hub, network_mode_cable)
# The modes whose machines share a hub: nothing is asked of the engine for them
hub_network_modes = (network_mode_hub, network_mode_cable_hub)
# info.json: the names of the networks of the machines it lists that are drawn as a line
# (`cable_network_modes`; the field of InfoLab)
info_cable_networks_keyword = "cable_networks"
default_network_mode = network_mode_hub
# The network plugin of Kathara (kathara and kathara-kvm) and the cable program of Podman, as `sre
# status` and the web agent tell them (`engine/network_plugin.py`; the Network column of the Pool
# page).  The version is the `KATHARA_PLUGIN_VERSION` of the environment of the plugin: an integer
# raised at each published build (the builds before 3 carry none); this one is the build the
# scripts of this tree install (`scripts/network-plugin.sh`, the image of the kathara-kvm engine)
network_plugin_version = 3
# That plugin makes a cable from the network namespace of the machine, which Docker gives it when it
# asks it to join the network.  Until 27 Docker asks before it creates that namespace: no machine
# with a cable starts there, so a cable is a hub on such a host (`engine/network_plugin.py`,
# docker_too_old()).  The version of the API of Docker 28.0, and that version as the messages say it
# (`scripts/network-plugin.sh` has the same two)
cable_docker_api = (1, 48)
cable_docker_version = "28"
status_network_keyword = "network"                  # {engine: the entry below}, for the engines of the host
network_check_verdict_keyword = "verdict"           # one of network_check_verdicts
network_check_version_keyword = "version"           # the version of the plugin (null: a build before the number)
network_check_expected_keyword = "expected"         # network_plugin_version
network_check_modes_keyword = "modes"               # the modes the plugin declares (hub alone: the stock plugin)
network_check_reference_keyword = "reference"       # what the plugin was installed by (a digest, a tag)
network_check_enabled_keyword = "enabled"           # the plugin is enabled (Kathara enables it at its first deploy)
network_check_error_keyword = "error"               # why the daemon was not read
network_check_seen_at_keyword = "seen_at"           # the virtual machine: when its answer was read (epoch), when it does not run now
network_check_docker_keyword = "docker"             # the version of the Docker daemon, when it is too old for a cable (cable_docker_api)
network_check_path_keyword = "path"                 # the cable program of Podman
network_check_current = "current"                   # the build this tree installs
network_check_newer = "newer"                       # a later build than the one this tree installs
network_check_older = "older"                       # an earlier build that has the cable
network_check_unversioned = "unversioned"           # a build before the version number that has the cable
network_check_no_cable = "no_cable"                 # the cables of a lab would be hubs (a plugin without the mode, a Docker too old, no cable program)
network_check_no_plugin = "no_plugin"               # no network plugin of Kathara on that daemon
network_check_cable = "cable"                       # Podman: the cable program is there
network_check_unknown = "unknown"                   # the virtual machine does not run and nothing was seen of its image
network_check_error = "error"                       # the daemon did not answer
network_check_verdicts = (network_check_current, network_check_newer, network_check_older, network_check_unversioned,
                          network_check_no_cable, network_check_no_plugin, network_check_cable, network_check_unknown,
                          network_check_error)
# The state of the link of a machine, as the machine itself sees its interface (`sre links --json`,
# the `links` event of the web agent, the Networks tab)
link_up = "up"
link_no_carrier = "no-carrier"     # the interface is up and the other end is not
link_down = "down"
link_missing = "missing"           # the interface is no longer in the machine (deleted, renamed, moved away)
link_states = (link_up, link_no_carrier, link_down, link_missing)
link_states_keyword = "states"     # {machine: {interface: state} | None (the machine does not run)}
min_vlan_id = 1
max_vlan_id = 4094
# `@machine` in a command of NetScheme.switch_cmd() / Grade.test_switch() stands for the number of
# the switch port the machine is plugged into.
switch_port_reference_prefix = "@"
switch_cmd_error_code = -2  # exit code of a switch command that could not be run at all
# Console commands (first word of the line) a student may run on a managed switch.  Everything
# else (plugin/*, port/create, port/remove, port/epclose, debug/*, ...) is refused in user mode.
switch_user_commands = (
    "help", "showinfo",
    "port/showinfo", "port/print", "port/allprint", "port/setvlan",
    "vlan/create", "vlan/remove", "vlan/addport", "vlan/delport", "vlan/print", "vlan/allprint",
    "hash/showinfo", "hash/print", "hash/find",
    "fstp/showinfo", "fstp/print", "fstp/setfstp", "fstp/setedge", "fstp/bonus",
)
switch_console_exit_commands = ("exit", "quit", "logout")
# An open console checks this often (seconds) that its project still exists, and ends when it does not
switch_console_watch_interval = 1.0

default_machine_shape = "box"
default_network_shape = "ellipse"

pdf_schema_file = "schema.pdf"
pdf_info_file = "informations.pdf"

# Terminal appearance defaults (overridable via ~/.config/sysreseval)
terminal_font_size = 12  # font size in points
# "theme" (black on white in the light theme, white on black in the dark one), "white_on_black" or "black_on_white"
terminal_color_scheme = "theme"
interface_theme = "light"  # the theme of the GUI: "light", "dark" or "system" (the colour scheme of the desktop)
content_font_size = 12  # font size in points for information/questions views
# default stylesheet of the documents drawn from lab markdown (Informations, Questions, form
# questions): Qt draws the tables without cell padding, the columns touch each other otherwise
content_style_sheet = "th, td { padding: 2px 8px; }"
default_form_field_lines = 4  # visible lines of a @@{name:+}@@ multi-line form field
default_inline_field_width = 10  # width in characters of a @@{name~:regex}@@ inline form field
# the first option of every dropdown of a question form, of value '' (form_spec.parse_form_description(placeholder=)):
# a form saves all its fields once one changes, so an untouched dropdown is stored with this option, which no answer
# matches, instead of its first real option; the label follows the language of the form text shown
form_choice_placeholder = {
    'en': "Please choose the correct answer",
    'fr': "Veuillez choisir la bonne réponse",
    'de': "Bitte wählen Sie die richtige Antwort",
}
system_font_size = 10  # font size in points for menus, titles, labels

# Instructor mode (`sre start --instructor-mode`, `sre set-instructor-mode`): default colours of the
# texts wrapped in instructor(); a call may override them (instructor(text, color=, background=))
instructor_text_color = "#b00020"
instructor_background_color = "#ffe3e3"
# Delimiters of an instructor fragment inside a text of info.json (private-use characters):
# <begin><color>;<background><args end><content><end>
instructor_begin_mark = "\ue000"
instructor_args_end_mark = "\ue001"
instructor_end_mark = "\ue002"
# Hints of the questions (hint() of a lab file): default colours of a hint the student has taken; a call
# may override them (hint(text, color=, background=)).  A hint is a fragment like an instructor one, with
# its level after the colours: <begin><color>;<background>;<level><args end><content><end>
hint_text_color = "#0b5d1e"
hint_background_color = "#e2f4e5"

thats_all_folks_svg = graphicdir + "/Thats_all_folks.svg"
sysreseval_logo_svg = graphicdir + "/sysreseval.svg"
machine_icon_svg_file = graphicdir + "/machine.svg"
machine_forbidden_icon_svg_file = graphicdir + "/machine-forbidden.svg"
switch_icon_svg_file = graphicdir + "/switch.svg"
cloud_icon_svg_file = graphicdir + "/cloud.svg"
# the `shape` values of a network (`_network_specs`) drawn as an icon by the GUI schema and the export
# PDF when icons are on (as the default network shape otherwise) instead of a graphviz node shape
network_shape_icons = {"cloud": cloud_icon_svg_file}

# TrueType fonts embedded in the PDFs of "sre export" and "sre outline" (downloaded by "make fonts"
# into fontdir, the fonts-dejavu packages in the fhs layout): {style: file} with the styles ''
# (regular), 'B', 'I' and 'BI'. A missing style uses the regular file. If the regular file cannot
# be loaded, the core Helvetica/Courier fonts are used and the text is reduced to Latin-1.
pdf_font_files = {
    '': fontdir + "/DejaVuSans.ttf",
    'B': fontdir + "/DejaVuSans-Bold.ttf",
    'I': fontdir + "/DejaVuSans-Oblique.ttf",
    'BI': fontdir + "/DejaVuSans-BoldOblique.ttf",
}
pdf_mono_font_files = {
    '': fontdir + "/DejaVuSansMono.ttf",
    'B': fontdir + "/DejaVuSansMono-Bold.ttf",
}

exam_only_affix = ["_EXAM_", "_OLD_", "_DRAFT_", "_TESTS_", "_HIDDEN_"]

exam_json_name = "exam.json"
# the lock of whoever writes exam.json (the exam commands, the web agent), beside it: mode 0600
# and owned by the sre user, so that a student can neither open it nor hold it
exam_lock_name = "exam.json.lock"
exam_json_keyword = "exam_json"
exam_start_after = "start_after"
exam_end_before = "end_before"
exam_eval_interval = "eval_interval"
exam_pre_start_date = "pre_start_date"
exam_started_at = "started_at"
exam_ended_at = "ended_at"
exam_duration = "duration"
exam_labs = "labs"
exam_record_sessions = "record_sessions"
# the marker of an exam.json the web agent wrote for an exam of the web site (sre-web): the id
# and title of that exam, the revision of its definition, the portal it comes from
exam_web = "web"
exam_web_id = "id"
exam_web_title = "title"
exam_web_rev = "rev"
exam_web_origin = "origin"


def parse_lab_entry(entry) -> tuple[str, str | None]:
    """Parse a labs entry: new [lab, flavor] list or legacy plain string.
    Returns (lab_cli_arg, flavor_name_or_None)."""
    if isinstance(entry, list):
        return entry[0], entry[1]
    return entry, None  # backward compat with old exam.json


srelab_py_name = "srelab.py"
shipped_lab_link_name = "sre"       # the shipped labs inside lab_dir: lab/sre (a symlink to shipped_lab_dir in the fhs layout)
titles_file_name = "titles.json"
# The options of titles.json: every key starting with titles_reserved_prefix is an option, never an entry
titles_reserved_prefix = "@"
titles_sort_key = "@sort"           # the order of the entries of the directory in the lab tree
titles_sort_name = "name"           # by file name (the default)
titles_sort_title = "title"         # by title, in the user's language
titles_sort_manual = "manual"       # the order of the entries in titles.json
titles_sort_modes = (titles_sort_name, titles_sort_title, titles_sort_manual)
# A subtitle of the manual order: a key starting with titles_subtitle_prefix written among the
# entries (the rest of the key only makes it unique: "@subtitle routing"), its value a text
# (str / {lang: text}); it heads the entries that follow it in the file, up to the next subtitle
titles_subtitle_prefix = "@subtitle"
# The weights of the labs of the directory, {local name: number}: computed by `sre make-titles`
# (never written by hand: every run replaces them), see image_weights
titles_weights_key = "@weights"
# The engines the labs of a directory accept ({local name: [engine, ...]}, only the labs that
# restrict them), computed by `sre make-titles` like the weights and never written by hand
titles_engines_key = "@engines"
# The languages the labs of a directory exist in ({local name: [code, ...]}, the lab's own
# language first), computed by `sre make-titles` like the weights and never written by hand
titles_languages_key = "@languages"
# The labs of a directory whose projects may be saved and restored ({local name: true}, only the
# labs that set allow_save_restore), computed by `sre make-titles` like the weights and never
# written by hand
titles_save_restore_key = "@save_restore"
# The labs of a directory that students start from the web site only ({local name: true}, only
# the labs that set disable_local_run), computed by `sre make-titles` like the weights and never
# written by hand
titles_disable_local_run_key = "@disable_local_run"
# The flavor the labs of a directory start with ({local name: preset name | {field: value}}), written
# by hand and kept by `sre make-titles`: a lab that has one starts with it, without its form
titles_flavors_key = "@flavors"
# The attributes of the lab files a directory overwrites ({local name | "*": {attribute: value}}, "*" for
# every lab of the directory, the table of a lab winning over it), written by hand and kept by
# `sre make-titles`; the attributes that may be written there: titles_attribute_kinds, below
titles_attributes_key = "@attributes"
titles_all_labs_key = "*"
language_code_pattern = r"[a-z]{2,3}(?:[-_][A-Za-z0-9]{2,8})?"   # a language code as stored there: fr, en, pt-BR
lab_weight_attribute = "lab_weight"  # the module attribute of a lab that sets its weight itself
lab_weight_decimals = 2             # a stored weight is rounded to this many decimals
# The keys of the entries of `sre list --with-titles`
lab_list_name_key = "name"
lab_list_title_key = "title"
lab_list_kind_key = "kind"
lab_list_sort_key = "sort"          # the titles_sort_* mode the entry is placed among its siblings by
lab_list_weight_key = "weight"      # the weight of a "lab" entry, when titles.json has one
lab_list_engines_key = "engines"    # the engines a "lab" entry accepts, when titles.json restricts them
lab_list_languages_key = "languages"  # the languages a "lab" entry exists in, when titles.json tells them
lab_list_save_restore_key = "save_restore"  # true on a "lab" entry whose projects may be saved and restored, when titles.json tells it
# true on a "lab" entry the caller cannot start on this host, when titles.json tells it: given to a
# student at the host alone (never to the web agent, an instructor or a privileged caller)
lab_list_disable_local_run_key = "disable_local_run"
lab_list_subtitle_key = "subtitle"  # the subtitle shown right before the entry (the first one shown of its group)
lab_list_kind_dir = "dir"
lab_list_kind_lab = "lab"
# The README of a directory of the lab tree, shown under the tree when the directory is opened in
# the Open project dialog / the Open page: README.md, and README.<lang>.md for the users of a language
lab_readme_file_name = "README.md"
lab_readme_pattern = r"README(?:\.([a-z]{2,3}))?\.md"   # group 1: the language of a variant
lab_readme_default_key = ""         # the key of README.md among the texts of a directory ({"": ..., "fr": ...})
lab_readme_max_size = 65536         # bytes: a bigger README is not shown
lab_list_readme_key = "readme"      # `sre list --with-titles --with-readmes`: the texts of a "dir" entry
data_json_name = "data.json"
# The envelope Data0.to_json() / save_to_json_file() write: the class of the Data and its fields
data_json_type_key = "__type__"
data_json_data_key = "data"
# Keys/markers used inside data.json by Data0.to_dict()/from_dict()
data_json_ips6_key = "ips6"          # Data0.ips6 container (IPv6Interface values)
data_json_nets6_key = "nets6"        # Data0.nets6 container (IPv6Network values)
data_json_iface_marker = "__iface__" # standalone IPv4Interface / IPv6Interface field
data_json_mac_marker = "__mac__"     # standalone netaddr.EUI field
private_dir_name = ".private"
files_dir_name = "files"
private_mount_dir_name = "mnt"
user_public_dir_name = "user_public_dir"
shared_dir_name = "shared"
records_dir_name = "records"
recorder_idle_time_limit = 10  # seconds; passed to asciinema --idle-time-limit to compress idle gaps in .cast files
recorder_config_dir = sre_pub_dir + "/asciinema"  # ASCIINEMA_CONFIG_HOME — avoids asciinema falling back to $HOME/.config (which the sre user cannot write)
recorder_env_variable = "SRE_IN_RECORDER"  # set for `sre connect` when the terminal is being recorded already (or must not be)
save_records_if_due = "if-due"   # the values of `sre eval --save-records`: when the last save is older than the interval of the lab,
save_records_now = "now"         # or whatever its age
use_asciinema_for_records = True  # True: prefer asciinema (fall back to script if missing). False: always record with script(1).
eval_in_progress_name = "eval_in_progress"
auto_eval_log_name = "auto_eval.log"
# .private: its time is when `sre eval-exam` last began an evaluation of the project (a student's
# call leaves alone a project evaluated less than half the interval of the exam ago)
exam_eval_stamp_name = "exam_eval"
# the hints the student took in the project, one JSON line each ({question, level, at}: SRE/hints.py); private:
# only `sre hint` adds a line, and info.json holds the text of the levels listed there and of no other
hints_log_name = "hints.log"
hints_lock_name = "hints.lock"   # held while that log is read or grows and while info.json is written from it
hints_log_max_size = 1 << 20     # bytes of the log read at most
exam_self_evals_name = "exam_self_evals.json"  # public: the self-evaluations used in the exam, for the GUI to show
exam_self_evals_keyword = "exam_self_evals"    # {max, used, left} in what `sre eval` prints and in the web project
debug_project_marker_name = "debug_project"
instructor_mode_marker_name = "instructor_mode"
# Origin file (.private/origin.json), written once when the project is created (`sre start`,
# `sre restore`, `sre pre-start-exam`) and read by `sre status`: who started the project and from where
origin_json_name = "origin.json"
origin_keyword = "origin"          # origin_local or origin_web
origin_local = "local"             # the Qt GUI through sre-wrapper, or sre run by root
origin_web = "web"                 # the web agent (sre-agent), for a browser user
origin_user_keyword = "user"       # the user who created the project (SRE.username)
origin_engine_keyword = "engine"   # the container engine of the project; missing in a project created before it was recorded
# The sources a project was started with (.private/sources.json, SRE/source_ids.py): the lab file and the
# files of lib/ it uses, each named by the id git gives its content, written once by `sre start` /
# `sre restore` / `sre pre-start-exam`.  An evaluation puts the digest of that block in its archive
# (archive_start_sources_keyword) beside the block of the sources that graded it (archive_sources_keyword)
sources_json_name = "sources.json"
sources_max_size = 1 << 20                      # bytes of that file read at most
sources_lab_keyword = "lab"                     # {file, id, version}: the lab file
sources_lib_keyword = "lib"                     # {file name: id}: the files of lib/ the lab uses; also how such a file is told ("lib/dhcp.py")
sources_attributes_keyword = "attributes"       # what the titles.json of the lab's directory overwrites, as that file gives it; only when it does
sources_digest_keyword = "digest"               # one short name for the three above
sources_file_keyword = "file"                   # the lab file, from lab_dir when it is below it, else its base name
sources_id_keyword = "id"                       # the id git gives the content of the lab file
sources_version_keyword = "version"             # what the lab says its version is (lab_version_attribute); only when it does
sources_digest_length = 12                      # hexadecimal digits of a digest
# The parameters the script of a lab adjusted when the project started (.private/adjusted_parameters.json,
# SRE/adjust_parameters.py), written once by `sre start` / `sre restore` / `sre pre-start-exam` for a lab that
# names a script (adjust_parameters_attribute) whose answer is not empty, and applied on the lab module by
# every later command of the project, over what the lab file and the titles.json of its directory say.
# The same object is the key archive_adjusted_parameters_keyword of each evaluation of such a project
adjusted_parameters_name = "adjusted_parameters.json"
adjusted_parameters_max_size = 1 << 16          # bytes of that file read at most
adjusted_attributes_keyword = "attributes"      # {attribute: value}: what is set on the lab module
adjusted_flavor_keyword = "flavor"              # the flavor the script gave (a preset name or field values); also the key of its answer
adjusted_script_keyword = "script"              # the script that answered, its resolved path
# Keys of the document printed by `sre status --json` (the projects also use running_lab_name_keyword,
# origin_keyword and origin_user_keyword)
status_sre_version_keyword = "sre_version"
status_agent_keyword = "agent"
status_agent_running_keyword = "running"            # true / false, null without /proc
status_agent_pids_keyword = "pids"                  # sorted list, null without /proc
status_agent_configured_keyword = "configured"      # agent_config_file exists (a pool host)
status_agent_config_file_keyword = "config_file"    # agent_config_file
status_projects_keyword = "projects"                # one dict per running project, in start order
status_lab_name_keyword = "lab_name"
# ... the container engines of the host (host_allowed_engines()); the three are null when the
# engine parameters of params.py name no engine properly
status_engines_keyword = "engines"                  # the engines the host allows, its default one first
status_default_engine_keyword = "default_engine"    # host_container_engine()
status_engines_not_set_up_keyword = "engines_not_set_up"  # engine -> the path it needs and that is missing ({} when none)
# ... where this host writes the archives of its evaluations
status_archive_dirs_keyword = "archive_dirs"        # archive_dirs as this host uses it (the entries as given, their suffixes included: archive_dir_suffixes)
status_archive_dirs_host_keyword = "archive_dirs_host"  # the name of its entry of archive_dirs_by_host; null: it uses the archive_dirs of the site
# ... on a host where root is given up before the code of a lab (host_gives_root_up()): whether
# what runs as sre_user can ask the Docker daemon of the host, which is root for whoever asks.
# null on the other hosts, where the account reaches that daemon by design
status_docker_keyword = "docker_daemon"
status_docker_socket_keyword = "socket"             # docker_socket_path
status_docker_present_keyword = "present"           # a socket is there
status_docker_group_keyword = "group"               # the group of the socket (its name, else its gid as text); null without a socket
status_docker_reach_keyword = "within_reach"        # true when one of the reasons below holds
status_docker_reasons_keyword = "reasons"           # why, among the five values below
status_docker_processes_keyword = "processes"       # the pids of the processes of the account whose groups open the socket; null without /proc
status_docker_reason_socket = "socket"              # the socket is open to the account whatever its groups
status_docker_reason_commands = "commands"          # its group is the one the sre commands work with (host_account_gid())
status_docker_reason_member = "member"              # the account is a member of its group
status_docker_reason_processes = "processes"        # processes of the account, started before, still have a group that opens it
status_docker_reason_access_list = "access_list"    # the kernel lets the account in though neither the mode nor the group of the socket says so
# Operations log (GUI "Log" tab): every `sre state` / `sre eval` of a debug project appends what it
# executed, every `sre state` of an instructor-mode project too; lives in the public project dir,
# never written for the other projects
operations_log_name = "operations.log"
operations_log_max_output_chars = 16384  # per command output written to operations.log
operations_log_view_max_lines = 100000   # block cap of the GUI Log tab
auto_eval_count_keyword = "auto_eval_count"
# Hints: the keys of one hint taken (a line of hints.log, an entry of the `hints` list of an archive, which
# adds the title of the question and how many levels it has), the key of that list in an archive (missing
# when the lab has no hint, empty when none was taken), and the keys of info.json: per question how many
# levels it has and how many were taken, and the text of the lab about the hints (Grade0.set_hints_text());
# all three only in the info.json of a lab that has hints
hint_question_keyword = "question"
hint_level_keyword = "level"
hint_at_keyword = "at"
hint_title_keyword = "title"
hint_levels_keyword = "levels"
archive_hints_keyword = "hints"
info_hints_keyword = "hints"
info_hints_used_keyword = "hints_used"
info_hints_text_keyword = "hints_text"
# A hint taken in another project of the same lab of the student and given to this one (`sre transfer-hints`): the
# key of its line of hints.log, and of its entry in an archive, that names the project it was taken in; what
# that command reads ({"hints": [{question, level, taken, seen, from}]}: `taken` the time it was taken, `seen`
# the last time its student had it before them in that project, both in seconds since the epoch, the second
# optional) and prints ({"added": the lines the log gained}); and, in info.json, how many of the levels taken of a
# question came that way (only when there is one)
hint_from_keyword = "from"
hint_taken_keyword = "taken"
hint_seen_keyword = "seen"
transfer_hints_keyword = "hints"
transfer_hints_added_keyword = "added"
transfer_hints_max_size = 1 << 20     # bytes read of what `sre transfer-hints` is given
info_hints_transferred_keyword = "hints_transferred"
# Hint penalties (SRE/hint_penalties.py): what the hints taken cost on a grade element.  The key of a grade
# element, in the JSON of `sre eval` and in the grade_list of an archive, only for an element a rule applies
# to: one entry per scope the rule holds in ({kind, value, points}: percent or points, the value of the levels
# taken, the points removed from the grade).  In info.json, per question whose hints have a cost: per scope
# and per level, what it costs then (groups [kind, value, number of grade elements])
hint_penalty_keyword = "hint_penalty"
hint_penalty_self_keyword = "self"
hint_penalty_exo_keyword = "exo"
hint_penalty_kind_keyword = "kind"
hint_penalty_value_keyword = "value"
hint_penalty_points_keyword = "points"
hint_penalty_percent = "percent"      # the kinds: a share of the grade obtained
hint_penalty_points = "points"        # or points
info_hint_costs_keyword = "hint_costs"
# Hint messages (SRE/hint_messages.py): the words a lab wrote for the text shown beside the button of the hints,
# in place of the sentence sre writes from the costs.  In info.json, per question that has some: one entry per
# level of its hints, the message read before that level is taken ({language: text}) or null (the sentence of sre)
info_hint_messages_keyword = "hint_messages"
hint_message_max_length = 400     # characters of one message in one language
# What an evaluation would have given had the student taken no hint: the total of the grades obtained and
# the mark computed from it, per scope.  Keys of an archive, the two of a scope only when a grade element has
# a penalty rule in that scope (also while no hint is taken: they then equal the usual total and mark)
archive_total_without_hints_self_keyword = "total_grade_without_hints_self_eval"
archive_mark_without_hints_self_keyword = "mark_without_hints_self_eval"
archive_total_without_hints_exo_keyword = "total_grade_without_hints_exo_eval"
archive_mark_without_hints_exo_keyword = "mark_without_hints_exo_eval"
# the same in the summary of an archive and in its record for the web site (SRE/archive_summary.py): the
# scope of the other evaluations (exo), then the self-evaluations
summary_grade_without_hints_keyword = "grade_without_hints"
summary_mark_without_hints_keyword = "mark_without_hints"
summary_self_grade_without_hints_keyword = "self_grade_without_hints"
summary_self_mark_without_hints_keyword = "self_mark_without_hints"
info_json_name = "info.json"

answer_dir_name = "answers"
answer_file_name = "answers.json"
cheat_file_name = "cheat.json"
cheat_file_max_size = 1_000_000  # bytes: a bigger answers/cheat.json is refused (answers.consume_cheat_file)
# decompressed bytes of an evaluation archive the web agent reads at most (archive_summary.read_archive: the
# archive directories may be a site or NFS directory; a zstd bomb there must not exhaust the agent)
archive_max_size = 64 << 20
# bytes of the files saved in one evaluation archive at most (its `files`: Grade0.save_in_archive() and the lab
# attribute files_to_save_in_archives); the rest of archive_max_size is for the outputs of the commands. The
# biggest files are the ones left out: an archive over archive_max_size would not be read by the web site at all
archive_files_max_size = 48 << 20

hostname_keyword = "hostname"
login_keyword = "login"
fullname_keyword = "fullname"
email_keyword = "email"
language_keyword = "language"
group_keyword = "group"            # the student group of the owner (web front-end, when configured)
client_keyword = "client"          # the program that wrote the answers file: client_local or client_web
client_local = "local"             # the Qt GUI on the student's workstation
client_web = "web"                 # the web agent (sre-agent), for a browser user

# Languages selectable in the GUI language priority dialog
available_language_in_interface = ['en', 'fr', 'de']
language_display_names = {'en': 'English', 'fr': 'Français', 'de': 'Deutsch'}

running_lab_name_keyword = "running_lab_name"
eval_date_keyword = "eval_date"
re_eval_date_keyword = "re_eval_date"
archive_data_json_keyword = "data_json"         # the data of the evaluated project, the text of its data.json (what `sre start -d` takes from an archive)
archive_engine_keyword = "container_engine"     # the container engine of the evaluated project; missing in an archive written before it was recorded
archive_sre_version_keyword = "sre_version"     # the sre_version of the evaluation (kept by sre re-eval); missing in an archive written before it was recorded
archive_re_eval_sre_version_keyword = "re_eval_sre_version"   # the sre_version of each successive sre re-eval, oldest first; only in a re-evaluated archive
# the parameters the script of the lab adjusted when the evaluated project started (the object of its
# adjusted_parameters_name file); only in an archive of a project that has that file.  The same name in the
# summary of an archive and in its record for the web site (SRE/archive_summary.py)
archive_adjusted_parameters_keyword = "adjusted_parameters"
# The sources that graded an evaluation (SRE/source_ids.py): the block of the lab file and of the files of
# lib/ it uses, each named by the id git gives its content; missing in an archive written before it was
# recorded.  Kept by `sre re-eval`, which adds the block of each successive re-evaluation, oldest first,
# under the second key (only in a re-evaluated archive).  The third key is the digest of the block the
# project was started with (its sources_json_name file); missing for a project started before that file
archive_sources_keyword = "sources"
archive_re_eval_sources_keyword = "re_eval_sources"
archive_start_sources_keyword = "start_sources"
# `sre report outline --manifest`: the member of the zip that tells, for each PDF, whose report it is
# and the result of its best evaluation (read by the Archives page of the web site, which hands each
# report to its student).  An entry also uses login_keyword, fullname_keyword, email_keyword,
# hostname_keyword and eval_date_keyword
report_manifest_name = "manifest.json"
report_manifest_version = 1
report_manifest_version_keyword = "version"
report_manifest_reports_keyword = "reports"           # one entry per PDF, in the order of the PDFs
report_manifest_file_keyword = "file"                 # the name of the PDF in the zip
report_manifest_lab_keyword = "lab"                   # the file name of the lab, as in the name of the PDF
report_manifest_lab_name_keyword = "lab_name"         # its whole path: two labs may have one file name
report_manifest_instance_start_keyword = "instance_start"  # the start of the instance, with --separate-instances; else null
report_manifest_grade_keyword = "grade"               # the total of the best evaluation
report_manifest_max_grade_keyword = "max_grade"
report_manifest_mark_keyword = "mark"                 # null when the evaluation has none
report_manifest_maximum_mark_keyword = "maximum_mark"

sysreseval_answers_updated_at = 'answers_updated_at'
sysreseval_exam_time_remaining = 'exam_time_remaining'
sysreseval_exam_started_at = 'exam_started_at'
sysreseval_exam_duration = 'exam_duration'
sysreseval_exam_mode = 'exam_mode'

initial_state_name = "initial"
save_state_name = "save"
restore_state_name = "restore"
# States applied by the lab lifecycle itself (start / save / restore), never listed as user states
lifecycle_state_names = (initial_state_name, save_state_name, restore_state_name)

# --- save / restore of running projects (`sre save`, `sre restore`) ---
save_file_suffix = ".sre"
save_file_magic = b"SRESAVE1\n"
save_format_version = 1
save_stdio_arg = "-"                    # `sre restore -` reads the save file from stdin
save_tmp_dir = sre_pub_dir + "/tmp"     # not /tmp (may be a small tmpfs): full-image saves can be large
# The state files of the web agent of the host (the projects it manages: their idle clock, their
# display, their exam), which `sre save` reads too: a directory of root's beside sre_pub_dir, never
# in it (`state_dir` of agent.toml names another, which must be root's alone as well).  Until
# 2026-12 the default was sre_pub_dir/web-agent, in the directory of the sre account: the agent
# takes the files of that one over at its start (SRE/agent_state.py).
agent_state_dir = sre_pub_dir + "-agent"
agent_former_state_dir_name = "web-agent"
save_kathara_name = "kathara.tar"       # payload member: the Kathara save archive
save_user_public_member = "user_public" # payload member: contents of the user public dir (shared/, volumes)
# payload: extended header records of a file the machines of the project own (their uid and gid
# as the machines see them: the same save file restores with any engine)
save_machine_uid_record = "SRE.machine_uid"
save_machine_gid_record = "SRE.machine_gid"
# keys of the cleartext JSON header line
save_meta_format_version = "format_version"
save_meta_sre_version = "sre_version"
save_meta_running_lab_name = "running_lab_name"
save_meta_lab_name = "lab_name"
save_meta_srelab_file = "srelab_file"
save_meta_username = "username"
save_meta_saved_at = "saved_at"
save_meta_debug_project = "debug_project"
save_meta_full_images = "full_images"
save_meta_shared_path = "shared_path"
save_meta_encrypted = "encrypted"
save_meta_kdf_salt = "kdf_salt"
save_meta_kdf_iterations = "kdf_iterations"
save_kdf_iterations = 600_000
save_cipher_chunk_size = 16 * 1024 * 1024
# The saved projects of the web site used from the host itself (`sre save --store`, `sre restore --store`,
# `sre saves`: SRE/save_store.py, the store of `[saves]` of agent_config_file).  The keys of what
# `sre saves list --json` prints, read by the Qt GUI:
saves_configured_keyword = "configured"   # this host has a store of saved projects (false: the GUI keeps to its files)
saves_available_keyword = "available"     # ... and it can be used now
saves_reason_keyword = "reason"           # why it cannot ('' when it can)
saves_list_keyword = "saves"              # the saves of the user: the keys of a sidecar (sreweb/savestore.py) + the three below
saves_restorable_keyword = "restorable"   # this save can be restored on this host by this user
saves_why_not_keyword = "why_not"         # why not ('' when it can)
saves_lab_title_keyword = "lab_title"     # the title of its lab, as `sre list --with-titles` gives it (dict | str | None)
saves_quota_keyword = "quota"             # {"max": how many the user may have (0: no limit), "used": how many they have}
saves_quota_max_keyword = "max"
saves_quota_used_keyword = "used"
# ... and the keys of a save the GUI shows (those of sreweb/savestore.py: tests/test_save_store.py checks them)
saves_id_keyword = "id"
saves_lab_keyword = "lab"
saves_comment_keyword = "comment"
saves_saved_at_keyword = "saved_at"
saves_size_keyword = "size"
# Lab attribute (True when the lab does not set it; read only with allow_save_restore): students may save the lab
# to a file of theirs and restore it from one.  False: only into the saved projects above, which they cannot write.
allow_local_save_restore_attribute = "allow_local_save_restore"
# Lab attribute (False when the lab does not set it): True = a student starts the lab from the web site only,
# never at the host itself (the Qt GUI).  Instructors, privileged callers and the labs of an exam are not concerned.
disable_local_run_attribute = "disable_local_run"
# Lab attribute: True = the lab is not started on a host that would make its 'cable' networks hubs
cables_required_attribute = "cables_required"
# Lab attribute (True when the lab does not set it; the field of InfoLab too): False = the state of the links of
# the machines is not told to the students in the Networks tab, nor by `sre links`
show_link_states_attribute = "show_link_states"
# Lab attribute (0 when the lab does not set it; the field of InfoLab too): how many self-evaluations a student may
# run during an exam, whatever allow_self_grade says (exam_self_evals.py)
max_self_grades_in_exam_attribute = "max_self_grades_in_exam"
# Lab attribute (False when the lab does not set it): True = the hints of the lab (its hint() texts) are ignored:
# none is offered to a student nor written in the info.json of their project, `sre hint` takes none, and the
# grading counts none (Grade0.hints_used() is 0).  An instructor still reads them in the instructor view.
no_hints_attribute = "no_hints"
# Lab attribute (none when the lab does not set it: its hints are free): what the hints of a question cost on
# the grade elements that name it, per level: a list (["20%", "35%", "50%"] or [0.5, 1]), or one list per
# scope ({"self": [...], "exo": [...]}); a grade element may have its own (SRE/hint_penalties.py)
hint_penalties_attribute = "hint_penalties"
# Lab attribute (False when the lab does not set it): True = a grade element that names no question
# (add_grade_element(hints=)) takes the questions registered just before it
hint_penalties_by_order_attribute = "hint_penalties_by_order"
# Lab attribute (none when the lab does not set it: sre writes the sentence itself from the costs): the text
# shown beside the button of the hints of a question before a level that costs something is taken: one text for
# every level, or a list with one text per level; the placeholders {penalty}, {penalty_now}, {cost}, {now},
# {level} and {levels} are filled from the costs.  A question may have its own
# (question_text(..., hint_messages=); SRE/hint_messages.py)
hint_messages_attribute = "hint_messages"
# Lab attribute (default_hint_transfer_period when the lab does not set it): a project of the lab takes the hints
# its student had in another project of the same lab that still ran that long before its own start: a number of
# seconds, "30m", "4h", "2d", "infinity"; 0 = it takes none (SRE/periods.py, `sre transfer-hints`)
hint_transfer_period_attribute = "hint_transfer_period"
# Lab attribute (no cap when the lab does not set it): the highest level of the hints of a question that is
# offered to a student and counted: a whole number, 0 = none.  A level above it is neither written in the
# info.json of a student's project nor taken by `sre hint`, and one taken before counts for nothing
max_hint_level_attribute = "max_hint_level"
# Lab attribute (none when the lab does not set it): a Python script run once when a project of the lab starts,
# whose function adjust_parameters(context) returns the attributes (those of titles_attribute_kinds but this
# one) and the flavor that project gets, over the lab file and the titles.json of its directory
# (SRE/adjust_parameters.py).  A path, relative to the directory of the file that names it: the real directory
# of the lab file, or the directory of the titles.json; "" in a titles.json = no script
adjust_parameters_attribute = "adjust_parameters"
adjust_parameters_function = "adjust_parameters"    # the function such a script defines
# Lab attribute (none when the lab does not set it): the version its author gives the lab, a label written by
# hand: a short text on one line ("3", "2026-12 b") or a whole number.  Recorded with the ids of the sources
# of a project and of an evaluation (SRE/source_ids.py), which tell the content whatever the label says.  Not
# among the attributes a titles.json may overwrite: the version is the one of the file
lab_version_attribute = "lab_version"
lab_version_max_length = 64

# The attributes of a lab file that the titles.json of its directory may overwrite (titles_attributes_key),
# each with the kind of value it takes there: any other name, or a value of another kind, is an error
titles_attribute_bool = "bool"            # true or false
titles_attribute_count = "count"          # a whole number, 0 or more
titles_attribute_positive = "positive"    # a number above 0
titles_attribute_strings = "strings"      # a list of non-empty strings
titles_attribute_hint_penalties = "hint penalties"   # the penalties of the hints (SRE/hint_penalties.py)
titles_attribute_hint_messages = "hint messages"     # a text or a list of texts, each a string or a table
#                                                      {language: text} (SRE/hint_messages.py)
titles_attribute_period = "period"        # a number of seconds, "4h", "infinity" (SRE/periods.py)
titles_attribute_script = "script"        # the path of a Python script, "" for none
titles_attribute_kinds = {
    no_hints_attribute: titles_attribute_bool,
    max_hint_level_attribute: titles_attribute_count,
    adjust_parameters_attribute: titles_attribute_script,
    hint_penalties_attribute: titles_attribute_hint_penalties,
    hint_penalties_by_order_attribute: titles_attribute_bool,
    hint_messages_attribute: titles_attribute_hint_messages,
    hint_transfer_period_attribute: titles_attribute_period,
    "no_mark_on_self_grade": titles_attribute_bool,
    "allow_self_grade": titles_attribute_bool,
    "hide_potential_penalty_grades_in_self_grade": titles_attribute_bool,
    "eval_before_exit": titles_attribute_bool,
    "display_marks_in_auto_evaluations": titles_attribute_bool,
    "use_numerical_marks": titles_attribute_bool,
    "allow_user_states": titles_attribute_bool,
    "flavor_form_at_startup": titles_attribute_bool,
    show_link_states_attribute: titles_attribute_bool,
    "export_kathara_project": titles_attribute_bool,
    "export_schema_pdf": titles_attribute_bool,
    disable_local_run_attribute: titles_attribute_bool,
    "delay_between_self_grade": titles_attribute_count,
    max_self_grades_in_exam_attribute: titles_attribute_count,
    "eval_interval_without_exam_mode": titles_attribute_count,
    "maximum_mark": titles_attribute_positive,
    "archive_dirs": titles_attribute_strings,
}

self_grade_timestamp_dir = sre_pub_dir + "/last_self_grades"

# --- re-evaluations queued for the web portal (`sre re-eval --update-web`, web_updates.py) ---
# one <original archive name>.json per pending update (the record of archive_summary.archive_record),
# served by the web agent of the host to the portal, which replaces the row of that archive
web_updates_dir_name = "web-updates"
web_updates_dir = sre_pub_dir + "/" + web_updates_dir_name
web_updates_suffix = ".json"
web_updates_max_age = 24 * 3600     # seconds: an update the portal never took (its evaluation is not there) is dropped
web_updates_max_size = 8 << 20      # bytes: a bigger entry is refused
archive_keyword = "archive"         # the file name of an archive in its record

# --- the drain of a pool host asked on the host itself (`sre set-drain`, local_drain.py) ---
# two files of sre_pub_dir: the request `sre set-drain` leaves for the web agent of the host, and
# what that agent publishes for sre (whether a local drain is allowed); both name the boot they
# were written in, and are ignored after a reboot
local_drain_json_name = "local-drain.json"
agent_state_json_name = "agent.json"
local_drain_max_size = 4096                 # bytes: a bigger file is refused
boot_id_keyword = "boot_id"                 # /proc/sys/kernel/random/boot_id when the file was written
local_drain_keyword = "local_drain"         # the object of agent.json, and of the agent of `sre status --json`
local_drain_asked_at_keyword = "asked_at"   # epoch seconds
local_drain_allowed_keyword = "allowed"     # whether the host may ask for its own drain, as the agent says now
local_drain_default_keyword = "default"     # what allow_local_drain of agent.toml says
local_drain_asked_keyword = "asked"         # `sre status --json`: a local drain is asked

srelab_link_name = "srelab"

graphviz_default_nodesep = 0.8
graphviz_default_ranksep = 1.5
graphviz_default_splines = "curved"
graphviz_default_overlap = "prism"


class SRE:
    args = None
    module_rvlab = None
    eval_obj = None
    username = None


def datetime_to_string(dt) -> str:
    return f"{dt:%Y%m%d%H%M%S}"


def string_to_datetime(string) -> datetime:
    return datetime.strptime(string, "%Y%m%d%H%M%S")


def get_lab_name_from_cli_arg(lab_cli_arg: str, is_path: bool) -> str:
    if is_path:
        lab_cli_arg = os.path.abspath(lab_cli_arg)
    return lab_cli_arg.replace("/", "@")


def get_running_lab_name(lab_name: str, instance_start_date: datetime, username: str = None) -> str:
    if username is None:
        if SRE.username is None:
            username = ""
        else:
            username = SRE.username
    if exetests_separator in lab_name:
        raise ValueError(f"lab_name must not contain '{exetests_separator}': {lab_name!r}")
    if exetests_separator in username:
        raise ValueError(f"username must not contain '{exetests_separator}': {username!r}")
    return f"{datetime_to_string(instance_start_date)}@@@{lab_name}@@@{username}"


running_lab_name_match_pattern = '^([0-9]+)@@@(.+)@@@(.+)$'


def get_lab_name_from_running_lab_name(running_lab_name: str) -> str:
    match = re.match(running_lab_name_match_pattern, running_lab_name)
    if match:
        return match.group(2)
    else:
        return 'ERROR-running_lab_name-ILLEGAL-FORMAT'


def get_username_from_running_lab_name(running_lab_name: str) -> str:
    match = re.match(running_lab_name_match_pattern, running_lab_name)
    if match:
        return match.group(3)
    return ''


def get_start_date_string_from_running_lab_name(running_lab_name: str) -> str:
    """Instance start date (YYYYmmddHHMMSS digits) encoded in a running_lab_name,
    or '' when the name does not follow get_running_lab_name().  The digits
    sort chronologically, so callers compare/sort the string and only convert
    it with string_to_datetime() for display."""
    match = re.match(running_lab_name_match_pattern, running_lab_name)
    return match.group(1) if match else ''


def get_abbreviated_lab_name_from_running_lab_name(running_lab_name: str) -> str:
    name = get_lab_name_from_running_lab_name(running_lab_name).replace("@", "/").rpartition("/")[2]
    return name.removesuffix(".py")


def get_current_srelab_file_from_running_lab_name(running_lab_name: str) -> str:
    lab_name = get_lab_name_from_running_lab_name(running_lab_name)
    pathstr = lab_name.replace("@", "/")
    if not pathstr.startswith("/"):
        abspath = (Path(lab_dir) / pathstr).resolve()
    else:
        abspath = Path(pathstr).resolve()
    if abspath.name.endswith(".py"):
        return str(abspath)
    else:
        return str(abspath / srelab_py_name)


def get_srelab_dir(running_lab_name: str):
    lab_name = get_lab_name_from_running_lab_name(running_lab_name)
    pathstr = lab_name.replace("@", "/")
    if not pathstr.startswith("/"):
        abspath = (Path(lab_dir) / pathstr).resolve()
    else:
        abspath = Path(pathstr).resolve()
    if abspath.name.endswith(".py"):
        return None
    else:
        return str(abspath)


def project_has_directory(running_lab_name=None) -> bool:
    if running_lab_name.endswith(".py"):
        return False
    else:
        return True


def get_archive_name(running_lab_name: str, date: datetime) -> str:
    return f"{datetime_to_string(date)}_{running_lab_name}.zst"


# Matches the basename produced by get_archive_name(): group 1 is the eval
# date (YYYYmmddHHMMSS), group 2 the running_lab_name (which may itself
# contain '@', '_' and '.').  Use with re.fullmatch.
archive_name_match_pattern = r'(\d{14})_(.+)\.zst'


def get_date_from_archive_name(filename: str) -> datetime | None:
    """Creation (eval) date encoded in an archive filename, or None when the
    name does not follow get_archive_name() or the digits are not a date."""
    match = re.fullmatch(archive_name_match_pattern, Path(filename).name)
    if not match:
        return None
    try:
        return string_to_datetime(match.group(1))
    except ValueError:
        return None


# An entry of archive_dirs (the one of this file, the one of a lab) may end with suffixes that give its
# directory subdirectories, where the archives (and the exam recordings) of an evaluation are written:
#   @@@day       one per day, the day of the evaluation (the clock of the host that evaluates):
#                <directory>/<day>/<archive>.  An archive is then in the directory of the day its name
#                starts with.
#   @@@daystart  one per day too, the day the project started (the day its running lab name starts
#                with), in place of @@@day: every archive of a project is in one day directory, also
#                when the project runs past midnight.
#   @@@start     one per running project, named as the project: <directory>/<running lab name>/<archive>.
# A day suffix and @@@start combine, in any order, the day above the project:
# <directory>/<day>/<running lab name>/<archive>.  With both day suffixes @@@daystart wins.
archive_dir_by_day_suffix = "@@@day"
archive_dir_by_start_day_suffix = "@@@daystart"
archive_dir_by_project_suffix = "@@@start"
archive_dir_suffixes = (archive_dir_by_day_suffix, archive_dir_by_start_day_suffix, archive_dir_by_project_suffix)
archive_day_format = "%Y-%m-%d"                     # the name of the subdirectory of a day
archive_day_match_pattern = r'\d{4}-\d{2}-\d{2}'    # use with re.fullmatch
# the name of the subdirectory of a project: a running lab name (digits, the separator, the rest;
# one path component).  Use with re.fullmatch: what the writers make and what the readers take
archive_project_dir_match_pattern = r'[0-9]+@@@[^/\x00]+'


class ArchiveDir(NamedTuple):
    """An entry of archive_dirs, as split_archive_dir() reads it."""
    directory: str      # the directory it names
    by_day: bool        # one subdirectory per day there
    start_day: bool     # ... the day the project started, not the day of the evaluation (never without by_day)
    by_project: bool    # one subdirectory per running project (under the one of the day, with by_day)

    @property
    def structured(self) -> bool:
        """Whether the archives are in subdirectories."""
        return self.by_day or self.by_project

    @property
    def suffix(self) -> str:
        """The suffixes that give another directory this layout ('' for a plain directory)."""
        day = archive_dir_by_start_day_suffix if self.start_day else archive_dir_by_day_suffix if self.by_day else ''
        return day + (archive_dir_by_project_suffix if self.by_project else '')


def split_archive_dir(entry) -> ArchiveDir:
    """An entry of archive_dirs: the directory it names and the subdirectories its suffixes ask for
    (archive_dir_suffixes, read from the end of the entry, in any order; a trailing ``/`` dropped
    first).  A suffix that would leave no directory name is part of the name; an entry without
    suffix is given back as it is."""
    entry = str(entry)
    directory = entry.rstrip('/') or entry
    found = set()
    stripped = True
    while stripped:
        stripped = False
        for suffix in archive_dir_suffixes:
            if directory.endswith(suffix) and len(directory) > len(suffix):
                directory = directory[:-len(suffix)]
                found.add(suffix)
                stripped = True
                break
    if not found:
        return ArchiveDir(entry, False, False, False)
    start_day = archive_dir_by_start_day_suffix in found
    return ArchiveDir(directory, start_day or archive_dir_by_day_suffix in found, start_day,
                      archive_dir_by_project_suffix in found)


def archive_day(date) -> str:
    """The name of the subdirectory of the day of *date* (a date or a datetime)."""
    return date.strftime(archive_day_format)


def archive_day_of_name(name) -> str | None:
    """The day (as archive_day) that *name* starts with: an archive name, a running lab name or a
    14-digit date, all of which begin with YYYYmmdd.  None when it does not begin so."""
    digits = str(name or '')[:8]
    if len(digits) != 8 or not (digits.isascii() and digits.isdigit()):
        return None
    return f"{digits[:4]}-{digits[4:6]}-{digits[6:]}"


def archive_project_dir(running_lab_name) -> str:
    """The name of the subdirectory of a project (an entry of archive_dirs with
    archive_dir_by_project_suffix): its running lab name.  ValueError for a name that is no
    running lab name in one path component (the readers would not take its directory)."""
    name = str(running_lab_name or '')
    if not re.fullmatch(archive_project_dir_match_pattern, name):
        raise ValueError(f"{name!r} is not a running lab name: no archive directory of that name")
    return name


def archive_write_levels(entry, date, running_lab_name) -> tuple[str, list]:
    """``(directory, names)`` for an entry of archive_dirs: its directory and the subdirectories,
    each inside the one before, where the archive of an evaluation of *running_lab_name* made at
    *date* is written (none for a plain entry; the day, then the project).  The day is the one
    of *date*; with archive_dir_by_start_day_suffix, the one the running lab name starts with
    (the day of *date* for a name that begins with no date)."""
    where = split_archive_dir(entry)
    names = []
    if where.by_day:
        started = archive_day_of_name(running_lab_name) if where.start_day else None
        names.append(started or archive_day(date))
    if where.by_project:
        names.append(archive_project_dir(running_lab_name))
    return where.directory, names


def archive_write_dir(entry, date, running_lab_name) -> str:
    """Where the archive of an evaluation of *running_lab_name* made at *date* is written for an
    entry of archive_dirs: the directory itself, or its subdirectory (archive_write_levels)."""
    directory, names = archive_write_levels(entry, date, running_lab_name)
    return os.path.join(directory, *names)


# --- the pack of a project (SRE/archive_pack.py, sbin/sre-archives) ---
# The archives of a closed project replaced by one file, in the directory they were in:
#   pack_<running lab name>.tzst
# a tar stream in one zstandard frame: the manifest first, then one member per archive (the name of
# the archive with archive_pack_member_suffix in place of archive_suffix), the bytes of the archive
# decompressed.  An archive that was packed keeps its path for every reader (archive_pack.load).
# The name of a pack is neither the one of an archive (archive_name_match_pattern, "*.zst") nor the
# one of the directory of a project: a reader older than the packs ignores them.
archive_suffix = ".zst"
archive_pack_prefix = "pack_"
archive_pack_suffix = ".tzst"                       # the short form of ".tar.zst"
# group 1: the running lab name.  Use with re.fullmatch
archive_pack_name_match_pattern = r'pack_([0-9]+@@@[^/\x00]+)\.tzst'
archive_pack_member_suffix = ".msgpack"
archive_pack_manifest_name = "MANIFEST.json"
archive_pack_format = "sre-archives-pack"           # the value of archive_pack_format_key
archive_pack_version = 1                            # ... of archive_pack_version_key: a reader refuses a later one
archive_pack_format_key = "format"
archive_pack_version_key = "version"
archive_pack_project_key = "running_lab_name"
archive_pack_archives_key = "archives"              # one object per archive, with the four keys below
archive_pack_name_key = "name"                      # the file name of the archive
archive_pack_size_key = "size"                      # bytes of the archive once decompressed (the member)
archive_pack_sha256_key = "sha256"                  # of those bytes, in hexadecimal
archive_pack_mtime_key = "mtime"                    # the time of the file of the archive, seconds since the epoch
# true in the manifest of a pack made in a directory named as its project (an entry of archive_dirs with
# archive_dir_by_project_suffix), never written otherwise: the tool may then put the pack in the directory
# above and remove that directory (--replace-directories), and gives the archives back in such a directory
archive_pack_project_directory_key = "project_directory"
archive_pack_level = 19                             # zstandard level of a pack
archive_pack_window_log = 25                        # its window (32 MiB): what a reader must accept
archive_pack_manifest_max_size = 16 << 20           # bytes of the manifest a reader takes at most
# bytes of the archives of one pack, once decompressed, at most: the tool leaves a project that has more as
# separate files, and a reader with a limit (the web agent, the portal) refuses a pack that has more
archive_pack_max_size = 256 << 20


def archive_pack_name(running_lab_name) -> str:
    """The name of the pack of a project (in the directory its archives were in).  ValueError for a
    name that is no running lab name in one path component (archive_project_dir)."""
    return f"{archive_pack_prefix}{archive_project_dir(running_lab_name)}{archive_pack_suffix}"


def archive_dirs_entry_of_host(hostname: str | None = None) -> str | None:
    """The name of the entry of archive_dirs_by_host that gives this host (*hostname*) its archive
    directories, looked up like its engines (the name the machine gives itself, then that name cut
    at its first dot); None: it has no entry and uses the archive_dirs of the site.  archive_dirs
    itself is already what this host uses (see the derived parameters)."""
    entry = _of_this_host(archive_dirs_by_host, hostname)
    return None if entry is None else entry[0]


def private_lab_dir(running_lab_name: str) -> str:
    return f"{sre_projects_dir}/{running_lab_name}/{private_dir_name}"


def auto_eval_log_filename(running_lab_name: str) -> str:
    return f"{private_lab_dir(running_lab_name)}/{auto_eval_log_name}"


def exam_eval_stamp_filename(running_lab_name: str) -> str:
    return f"{private_lab_dir(running_lab_name)}/{exam_eval_stamp_name}"


def hints_log_filename(running_lab_name: str) -> str:
    return f"{private_lab_dir(running_lab_name)}/{hints_log_name}"


def hints_lock_filename(running_lab_name: str) -> str:
    return f"{private_lab_dir(running_lab_name)}/{hints_lock_name}"


def exam_self_evals_filename(running_lab_name: str) -> str:
    return f"{public_lab_dir(running_lab_name)}/{exam_self_evals_name}"


def debug_project_marker_filename(running_lab_name: str) -> str:
    return f"{private_lab_dir(running_lab_name)}/{debug_project_marker_name}"


def instructor_mode_marker_filename(running_lab_name: str) -> str:
    return f"{private_lab_dir(running_lab_name)}/{instructor_mode_marker_name}"


def origin_filename(running_lab_name: str) -> str:
    return f"{private_lab_dir(running_lab_name)}/{origin_json_name}"


def adjusted_parameters_filename(running_lab_name: str) -> str:
    return f"{private_lab_dir(running_lab_name)}/{adjusted_parameters_name}"


def sources_filename(running_lab_name: str) -> str:
    return f"{private_lab_dir(running_lab_name)}/{sources_json_name}"


def operations_log_filename(running_lab_name: str) -> str:
    return f"{public_lab_dir(running_lab_name)}/{operations_log_name}"


def link_to_user_public_dir(running_lab_name: str) -> str:
    return f"{sre_projects_dir}/{running_lab_name}/{private_dir_name}/{user_public_dir_name}"


def public_lab_dir(running_lab_name: str) -> str:
    return f"{sre_projects_dir}/{running_lab_name}"


def info_filename(running_lab_name: str) -> str:
    return f"{sre_projects_dir}/{running_lab_name}/{info_json_name}"


def data_filename(running_lab_name: str) -> str:
    return f"{sre_projects_dir}/{running_lab_name}/{private_dir_name}/{data_json_name}"


def private_mount_dir(running_lab_name: str) -> str:
    return f"{sre_projects_dir}/{running_lab_name}/{private_dir_name}/{private_mount_dir_name}"


def files_dir(running_lab_name: str) -> str:
    return f"{sre_projects_dir}/{running_lab_name}/{private_dir_name}/{files_dir_name}"


def records_dir(running_lab_name: str) -> str:
    return f"{sre_projects_dir}/{running_lab_name}/{private_dir_name}/{records_dir_name}"


def srelab_link_filename(running_lab_name: str) -> str:
    return f"{private_lab_dir(running_lab_name)}/{srelab_link_name}"


def answers_filename(running_lab_name: str) -> str:
    return f"{sre_projects_dir}/{running_lab_name}/{answer_dir_name}/{answer_file_name}"


def cheat_filename(running_lab_name: str) -> str:
    return f"{sre_projects_dir}/{running_lab_name}/{answer_dir_name}/{cheat_file_name}"


def answers_dir(running_lab_name: str) -> str:
    return f"{sre_projects_dir}/{running_lab_name}/{answer_dir_name}"


def self_grade_timestamp_file(lab_name: str, username: str | None = None) -> str:
    """The cooldown file of the self-evaluations of a lab: one per lab and owner (``sre eval``
    passes the owner of the project), so that the students of a shared host do not block each
    other; the old per-lab file is used when *username* is not given."""
    if username:
        return f"{self_grade_timestamp_dir}/{lab_name}@@@{username}"
    return f"{self_grade_timestamp_dir}/{lab_name}"


