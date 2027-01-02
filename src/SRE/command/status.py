"""``sre status``: what runs on this machine (privileged only, read-only).

Prints the version of SRE, the container engines of the host, whether the web agent
(``sre-agent``) runs, and every running project with its origin, the user who created it and its
container engine::

    sre 0.17.0
    container engines: podman (default), kathara-kvm (not set up: /run/sre-kvm/docker.sock is missing)
    sre-agent: running (pid 812)
    local drain: allowed, not asked
    running projects: 2
    ORIGIN  USER   ENGINE   PROJECT
    web     alice  podman   20261118091203@@@sre@dhcp.py@@@alice
    local   bob    kathara  20261118091540@@@sre@nftables-filter1.py@@@bob

The origin and the user come from the origin file of each project (``origin.py``, written by
``sre start``); a project created before that file existed shows ``?`` and the user of its name.
The engine is the one that file records, else the default engine of the host (what every
command asks for such a project: ``engine_name_of_project()``).
The projects are those of ``sre stop-all`` run by a privileged caller: the directories holding an
``info.json``, in start order.

The ``container engines:`` line names the engines the host allows, its default one first
(``params.host_allowed_engines()``: ``container_engine`` / ``container_engines_allowed``, their
``_by_host`` tables, or the two functions a site may write again), read from ``params.py`` alone;
an engine whose store or socket is not on the host is *not set up* (:func:`host_engines`,
``engine.missing_on_this_host()``: the checks ``sre update`` makes before its wipe).  Parameters
that name no engine properly give ``container engines: unknown (<what is wrong with them>)``
when the command runs as the account; run by root, ``sre.py`` ends every command on that
message at its entry, before the action.  Where the parameters leave the engine to the host and
the host goes on with Kathara (``params.default_container_engine()``), a second line says so
(:func:`default_engine_lines`; not in the document of ``--json``).

The ``local drain:`` line is there on a pool host whose agent knows the drains asked on the host
itself (``sre set-drain``, ``local_drain.py``): ``forbidden``, ``allowed, not asked`` or ``allowed,
asked on 2026-11-19 at 17:02:10``.

With ``--json`` the same information is printed as one JSON document (:func:`status_dict`), for
scripts::

    {"sre_version": "0.17.0",
     "engines": ["podman", "kathara-kvm"], "default_engine": "podman",
     "engines_not_set_up": {"kathara-kvm": "/run/sre-kvm/docker.sock"},
     "agent": {"running": true, "pids": [812], "configured": true, "config_file": "/etc/sreweb/agent.toml",
               "local_drain": {"allowed": true, "asked": false, "asked_at": null}},
     "projects": [{"running_lab_name": "20261118091203@@@sre@dhcp.py@@@alice", "lab_name": "sre@dhcp.py",
                   "origin": "web", "user": "alice", "engine": "podman"}]}

``engines``, ``default_engine`` and ``engines_not_set_up`` (an engine and the path it misses,
``{}`` when every engine is set up) are ``null`` when the engine parameters are wrong;
``running`` and ``pids`` are ``null`` without ``/proc``; ``local_drain`` is ``null`` when the agent
of the host says nothing about it (no agent, an older one), ``asked_at`` is in epoch seconds;
``origin`` is ``null`` where the table shows ``?`` (and ``engine`` when the engine parameters of
``params.py`` name no engine).

The agent has neither a pid file nor a local socket, and its unit name depends on the layout:
it is looked for in ``/proc`` (:func:`agent_pids`, on the scan of ``procscan.py``).

On a host where the commands give root up before the code of a lab (none of its engines needs
root: ``params.host_gives_root_up()``), one more line says whether what runs as the account of
the engine can ask the Docker daemon of the host, which is root for whoever asks
(:func:`docker_reach`)::

    Docker daemon: out of reach of sre
    Docker daemon: WITHIN REACH of sre (sre is a member of the group docker; 2 of its processes have that group: 812, 934): ...
    Docker daemon: none

and the document of ``--json`` has ``docker_daemon``: ``{"socket": "/var/run/docker.sock",
"present": true, "group": "docker", "within_reach": true, "reasons": ["member", "processes"],
"processes": [812, 934]}``, ``null`` on the other hosts (the account reaches the daemon there
by design).  The set-up of the engine takes the account out of that group; this line tells a
host on which it was not run since.

One line per engine of the host that is set up tells what the cables of a lab need there
(:func:`network_checks`, ``engine/network_plugin.py``): the network plugin of Kathara of the
Docker daemon of kathara and of kathara-kvm (that of the virtual machine is asked on the socket
of its relay for who observes: only while the machine runs, which it never starts), with its
version against the one the scripts of this tree install, and the cable program of Podman::

    network plugin (kathara): 3, the build of this sre (hub, switch, managed, cable)
    network plugin (kathara-kvm): not known while the virtual machine does not run
    network plugin (kathara): no version, older than the build of this sre (3): Install it with ...
    network plugin (kathara): no cable (hub, switch, managed): the cables of a lab are hubs. Install it with ...
    network plugin (kathara): 3 (hub, switch, managed, cable), but Docker 26.1.5 is too old for a cable (28 or later is needed): ...
    cable program (podman): /opt/sre/bin/sre-cable

and the document of ``--json`` has ``network``: ``{engine: {"verdict": "current", "version": 3,
"expected": 3, "modes": [...], "reference": "...", "enabled": true}}`` (``params.network_check_*``;
``{"verdict": "cable", "path": ...}`` for Podman; ``"docker": "26.1.5"`` more, and the verdict
``no_cable``, where the Docker daemon is too old for the cables of the plugin), ``null`` when the
engine parameters are wrong.

After these lines, one tells where this host writes the archives of its evaluations
(:func:`host_archives`: ``params.archive_dirs``, which is already the value of this host, and the
entry of ``archive_dirs_by_host`` it comes from when the host has one)::

    archive directories: /var/lib/sre/archives (by day), /home/sre-archives
    archive directories (archive_dirs_by_host['s17']): /var/lib/sre/archives (by day)
    archive directories: none

``(by day)``: the entry ends with ``params.archive_dir_by_day_suffix``, one subdirectory per day
there; ``(by start day)``: with ``params.archive_dir_by_start_day_suffix``, the day being the one
each project started; ``(by project)``: with ``params.archive_dir_by_project_suffix``, one
subdirectory per running project; ``(by day and project)`` and ``(by start day and project)``:
both, the projects in the days (:func:`archive_layout`).  The document of ``--json`` has
``archive_dirs`` (the entries as ``params.py`` gives them, the suffixes included; ``null`` when
the parameter is no list) and ``archive_dirs_host`` (the name of the entry of
``archive_dirs_by_host``, ``null`` when the host uses ``archive_dirs``).

That question is the one thing the command does as root: ``sre.py`` lowers root for it instead
of giving it up, :func:`action_status` raises it around :func:`docker_reach` alone and gives
it up for good before anything is read in the directories of the account.
"""
import grp
import json
import os
import stat
import time
from typing import NamedTuple

from .. import local_drain, params
from ..engine import EngineError, engine_name_of_project, missing_on_this_host, network_plugin
from ..origin import read_origin
from ..procscan import command_lines, processes_by_groups, processes_with_group, runs_script
from ..utils import user_not_allowed
from ..utils_privileges import drop_privileges_permanently, gain_privileges
from .stop_all import accessible_projects

#: How the agent appears in a command line: the script both launchers exec, or the module.
AGENT_SCRIPT = 'sre_agent.py'
AGENT_MODULE = 'sreweb.agent'

UNKNOWN_ORIGIN = '?'
_COLUMNS = ('ORIGIN', 'USER', 'ENGINE', 'PROJECT')


def _is_agent(argv: list[str]) -> bool:
    """A Python interpreter running the agent's script or module: not the shell wrapper that
    execs it, nor an editor or a grep naming the file."""
    return runs_script(argv, AGENT_SCRIPT, AGENT_MODULE)


def agent_pids(proc: str = '/proc') -> list[int] | None:
    """The pids of the running web agents (normally one), sorted; ``None`` when *proc* cannot
    be listed (not a Linux system).  A process that ended meanwhile or cannot be read is skipped."""
    lines = command_lines(proc)
    if lines is None:
        return None
    return sorted(pid for pid, argv in lines if _is_agent(argv))


def agent_line(pids: list[int] | None, configured: bool) -> str:
    """The ``sre-agent:`` line for the *pids* of :func:`agent_pids`; *configured*: the agent's
    configuration file exists (without it the host is not a pool host)."""
    if pids is None:
        state = "unknown (no /proc)"
    elif pids:
        state = f"running ({'pid' if len(pids) == 1 else 'pids'} {', '.join(str(pid) for pid in pids)})"
    elif configured:
        state = "not running"
    else:
        state = f"not running (no {params.agent_config_file})"
    return f"sre-agent: {state}"


class HostEngines(NamedTuple):
    """The container engines of this host, as :func:`host_engines` finds them."""
    names: tuple        # the engines the host allows, its default one first; () when the parameters are wrong
    missing: dict       # engine -> the path it needs on the host and that is not there
    problem: str        # what is wrong with the engine parameters of params.py, '' when nothing


def host_engines() -> HostEngines:
    """The engines this host allows (its default one first: ``params.host_allowed_engines()``,
    from ``params.py`` alone, never from a project) and those of them that are not set up on
    it (``missing_on_this_host()``)."""
    try:
        names = tuple(params.host_allowed_engines())
    except ValueError as e:
        return HostEngines((), {}, str(e))
    return HostEngines(names, {name: path for name in names if (path := missing_on_this_host(name))}, '')


def engines_line(engines: HostEngines) -> str:
    """The ``container engines:`` line for the *engines* of :func:`host_engines`."""
    if not engines.names:
        return f"container engines: unknown ({engines.problem})"
    shown = []
    for index, name in enumerate(engines.names):
        notes = ['default'] if index == 0 else []
        if name in engines.missing:
            notes.append(f"not set up: {engines.missing[name]} is missing")
        shown.append(f"{name} ({', '.join(notes)})" if notes else name)
    return f"container engines: {', '.join(shown)}"


def default_engine_lines(engines: HostEngines) -> list[str]:
    """The line that follows :func:`engines_line` on a host that runs Kathara because nothing
    was chosen for it (``container_engine = None``) and it was never prepared for Podman, the
    default engine; none on any other host."""
    if not engines.names or engines.names[0] != params.container_engine_kathara or params.host_engine_is_chosen():
        return []
    return [f"container_engine is not set: {engines.names[0]}, the Podman engine was never set up on this host"]


class HostArchives(NamedTuple):
    """Where this host writes the archives of its evaluations, as :func:`host_archives` finds it."""
    dirs: tuple | None  # the entries of params.archive_dirs, as text; None when the parameter is no list
    entry: str | None   # the name of the entry of archive_dirs_by_host they come from; None: the archive_dirs of the site
    problem: str        # what is wrong with the parameter, '' when nothing


def host_archives() -> HostArchives:
    """The archive directories of this host (``params.archive_dirs``: ``params.py`` has already
    put the entry of the host in ``archive_dirs_by_host`` there) and the name of that entry
    (``params.archive_dirs_entry_of_host()``), from ``params.py`` alone."""
    try:
        entry = params.archive_dirs_entry_of_host()
        dirs = tuple(str(directory) for directory in params.archive_dirs)
    except TypeError:
        return HostArchives(None, None, f"archive_dirs = {params.archive_dirs!r} in params.py")
    return HostArchives(dirs, entry, '')


def archive_layout(entry) -> tuple[str, str]:
    """``(directory, layout)`` of an entry of ``archive_dirs``: the directory it names and what
    its suffixes give it, in words (``''`` for a plain directory, ``by day``, ``by start day``,
    ``by project``, ``by day and project``, ``by start day and project``)."""
    where = params.split_archive_dir(entry)
    levels = []
    if where.by_day:
        levels.append('start day' if where.start_day else 'day')
    if where.by_project:
        levels.append('project')
    return where.directory, f"by {' and '.join(levels)}" if levels else ''


def archives_line(archives: HostArchives) -> str:
    """The ``archive directories:`` line for the *archives* of :func:`host_archives`."""
    if archives.dirs is None:
        return f"archive directories: unknown ({archives.problem})"
    shown = []
    for entry in archives.dirs:
        directory, layout = archive_layout(entry)
        shown.append(f"{directory} ({layout})" if layout else directory)
    source = '' if archives.entry is None else f" (archive_dirs_by_host[{archives.entry!r}])"
    return f"archive directories{source}: {', '.join(shown) or 'none'}"


def _engine_of(running_lab_name: str) -> str:
    try:
        return engine_name_of_project(running_lab_name)
    except EngineError:     # no record, and the parameters of the host name no engine
        return UNKNOWN_ORIGIN


def project_rows() -> list[tuple[str, str, str, str]]:
    """``(origin, user, engine, running_lab_name)`` of every running project, in start order."""
    rows = []
    for running_lab_name, _lab_hash in accessible_projects():
        origin = read_origin(params.origin_filename(running_lab_name))
        engine = _engine_of(running_lab_name)
        if origin is None:
            rows.append((UNKNOWN_ORIGIN, params.get_username_from_running_lab_name(running_lab_name), engine,
                         running_lab_name))
        else:
            rows.append((origin[params.origin_keyword], origin[params.origin_user_keyword], engine,
                         running_lab_name))
    return rows


def local_drain_line(drain: dict) -> str:
    """The ``local drain:`` line for the *drain* of ``local_drain.summary()``."""
    if not drain[params.local_drain_allowed_keyword]:
        state = "forbidden"
    elif not drain[params.local_drain_asked_keyword]:
        state = "allowed, not asked"
    else:
        asked_at = time.localtime(drain[params.local_drain_asked_at_keyword])
        state = f"allowed, asked on {time.strftime('%Y-%m-%d', asked_at)} at {time.strftime('%H:%M:%S', asked_at)}"
    return f"local drain: {state}"


def _login_groups() -> list:
    """The groups a session of the account starts with (its user manager, ``sg``, cron)."""
    try:
        return os.getgrouplist(params.sre_user, params.sre_gid)
    except (KeyError, OSError):
        return [params.sre_gid]


def _opens(path: str, uid: int, gid: int, groups) -> bool | None:
    """Whether a process of the user *uid* with the group *gid* and the other *groups* may write
    to *path*: asked of the kernel, by a child that becomes such a process.  The mode of a
    socket does not tell when it has an access list (an entry may open it to one more user or
    group, or shut the group that owns it).  ``None``: not asked, this process is not root and
    cannot become another."""
    if os.geteuid() != 0:
        return None
    child = os.fork()
    if child == 0:
        answer = 2
        try:
            os.setgroups(list(groups))
            os.setresgid(gid, gid, gid)
            os.setresuid(uid, uid, uid)
            answer = 0 if os.access(path, os.W_OK) else 1
        finally:
            os._exit(answer)
    return {0: True, 1: False}.get(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]))


def docker_reach(proc: str = '/proc', login_groups=None, opens=None) -> dict | None:
    """Whether what runs as the account of the engine can ask the Docker daemon of this host,
    and why: the object ``docker_daemon`` of the document.  ``None`` on a host where the
    account reaches that daemon by design (an engine of the host uses it, or root is kept
    while the code of a lab runs: nothing to tell).

    Who asks a Docker daemon that runs as root is root.  On a host where a command gives root
    up before the code of a lab, the code of a lab that reaches one has given nothing up: the
    group the commands work with (``params.host_account_gid()``) is not the one of the socket
    there, but the account may still be a member of it (``sg``, cron, its user manager), and a
    process started before it left the group keeps it.

    Run by root, the command asks the kernel (*opens*: :func:`_opens`) whether the account
    opens the socket alone, with the groups of a session, and with the groups of each of its
    processes; otherwise it reads the mode and the group of the socket."""
    if not params.host_gives_root_up():
        return None
    opens = _opens if opens is None else opens
    reach = {params.status_docker_socket_keyword: params.docker_socket_path,
             params.status_docker_present_keyword: False, params.status_docker_group_keyword: None,
             params.status_docker_reach_keyword: False, params.status_docker_reasons_keyword: [],
             params.status_docker_processes_keyword: []}
    try:
        socket_ = os.stat(params.docker_socket_path)
    except OSError:
        return reach
    if not stat.S_ISSOCK(socket_.st_mode):
        return reach
    reach[params.status_docker_present_keyword] = True
    try:
        reach[params.status_docker_group_keyword] = grp.getgrgid(socket_.st_gid).gr_name
    except KeyError:
        reach[params.status_docker_group_keyword] = str(socket_.st_gid)
    mode, reasons = stat.S_IMODE(socket_.st_mode), reach[params.status_docker_reasons_keyword]
    path, uid, account = params.docker_socket_path, params.sre_uid, params.host_account_gid()
    login = _login_groups() if login_groups is None else login_groups
    by_its_group = bool(mode & 0o020) and socket_.st_gid == account
    open_to_it = bool(mode & 0o002 or (socket_.st_uid == uid and mode & 0o200))
    alone = opens(path, uid, account, [])       # what a command of sre runs the code of a lab as
    if alone is None:                           # not asked: what the mode and the group of the socket say
        if open_to_it:
            reasons.append(params.status_docker_reason_socket)
        if by_its_group:
            reasons.append(params.status_docker_reason_commands)
        if mode & 0o020:
            if socket_.st_gid in login:
                reasons.append(params.status_docker_reason_member)
            reach[params.status_docker_processes_keyword] = processes_with_group(uid, socket_.st_gid, proc)
    elif alone:                                 # every process of the account opens it: none to name
        reasons.append(params.status_docker_reason_commands if by_its_group
                       else params.status_docker_reason_socket if open_to_it
                       else params.status_docker_reason_access_list)
    else:
        if opens(path, uid, account, login):
            reasons.append(params.status_docker_reason_member if mode & 0o020 and socket_.st_gid in login
                           else params.status_docker_reason_access_list)
        by_groups = processes_by_groups(uid, proc)
        reach[params.status_docker_processes_keyword] = None if by_groups is None else sorted(
            pid for gids, pids in by_groups.items()
            if gids - {account} and opens(path, uid, account if account in gids else min(gids), sorted(gids))
            for pid in pids)
    if reach[params.status_docker_processes_keyword]:
        reasons.append(params.status_docker_reason_processes)
    reach[params.status_docker_reach_keyword] = bool(reasons)
    return reach


_SHOWN_PIDS = 8


def network_checks() -> dict | None:
    """What the cables of a lab need with each engine of the host that is set up
    (``engine/network_plugin.py``): the network plugin of Kathara of the daemon of the host
    (kathara) and of the virtual machine (kathara-kvm: on the socket of its relay for who
    observes, while it runs; never started for it), the cable program of Podman.  Asked as root:
    those sockets are root's and the account's of the machine.  ``None`` when the parameters
    name no engine."""
    try:
        names = params.host_allowed_engines()
    except ValueError:
        return None
    entries = {}
    for name in names:
        if missing_on_this_host(name):
            continue
        if name == params.container_engine_kathara:
            entries[name] = network_plugin.docker_entry(params.docker_socket_path)
        elif name == params.container_engine_kathara_kvm:
            entries[name] = (network_plugin.docker_entry(params.kvm_observe_socket)
                             if os.path.exists(params.kvm_observe_socket) else network_plugin.unknown_entry())
        elif name == params.container_engine_podman:
            entries[name] = network_plugin.cable_entry()
    return entries


def network_line(engine: str, entry: dict) -> str:
    """The line of an *engine* for its entry of :func:`network_checks`."""
    verdict = entry.get(params.network_check_verdict_keyword)
    if engine == params.container_engine_podman:
        path = entry.get(params.network_check_path_keyword) or params.cable_program
        if verdict == params.network_check_cable:
            return f"cable program ({engine}): {path}"
        return f"cable program ({engine}): missing ({path}): the cables of a lab are hubs; {params.cable_hint}"
    head = f"network plugin ({engine})"
    kathara = engine == params.container_engine_kathara
    kvm_hint = f"{params.kvm_setup_hint[:1].upper()}{params.kvm_setup_hint[1:]}."
    hint = params.network_plugin_hint if kathara else kvm_hint
    docker = entry.get(params.network_check_docker_keyword)
    too_old = f"Docker {docker} is too old for a cable ({params.cable_docker_version} or later is needed)"
    also = f" {too_old}." if docker else ''     # said after what the plugin lacks: another plugin is not enough
    if verdict == params.network_check_unknown:
        return f"{head}: not known while the virtual machine does not run"
    if verdict == params.network_check_error:
        return f"{head}: not read ({entry.get(params.network_check_error_keyword) or '?'})"
    if verdict == params.network_check_no_plugin:
        return f"{head}: none: the cables of a lab are hubs, and a lab with switches is refused. {hint}{also}"
    version = entry.get(params.network_check_version_keyword)
    expected = entry.get(params.network_check_expected_keyword)
    modes = ', '.join(entry.get(params.network_check_modes_keyword) or ())
    shown = 'no version' if version is None else str(version)
    if verdict == params.network_check_no_cable:
        if docker and params.network_mode_cable in (entry.get(params.network_check_modes_keyword) or ()):
            build = '' if version == expected else f", not the build of this sre ({expected})"
            return (f"{head}: {shown}{build} ({modes}), but {too_old}: the cables of a lab are hubs. "
                    f"{params.cable_docker_hint if kathara else kvm_hint}")
        return f"{head}: no cable ({modes}): the cables of a lab are hubs. {hint}{also}"
    if verdict == params.network_check_current:
        return f"{head}: {shown}, the build of this sre ({modes})"
    if verdict == params.network_check_newer:
        return f"{head}: {shown}, newer than the build of this sre ({expected}) ({modes})"
    return f"{head}: {shown}, older than the build of this sre ({expected}): {hint}"


def docker_line(reach: dict) -> str:
    """The ``Docker daemon:`` line for the *reach* of :func:`docker_reach`."""
    user = params.sre_user
    if not reach[params.status_docker_present_keyword]:
        return "Docker daemon: none"
    if not reach[params.status_docker_reach_keyword]:
        return f"Docker daemon: out of reach of {user}"
    group, reasons = reach[params.status_docker_group_keyword], reach[params.status_docker_reasons_keyword]
    why = []
    if params.status_docker_reason_socket in reasons:
        why.append(f"its socket {reach[params.status_docker_socket_keyword]} is open to {user}")
    if params.status_docker_reason_commands in reasons:
        why.append(f"the sre commands work with the group {group}")
    if params.status_docker_reason_member in reasons:
        why.append(f"{user} is a member of the group {group}")
    if params.status_docker_reason_access_list in reasons:
        why.append(f"the access list of its socket {reach[params.status_docker_socket_keyword]} opens it to {user} "
                   f"or to a group of {user}")
    if params.status_docker_reason_processes in reasons:
        processes = reach[params.status_docker_processes_keyword]
        shown = ', '.join(str(pid) for pid in processes[:_SHOWN_PIDS]) + (', ...' if len(processes) > _SHOWN_PIDS else '')
        why.append(f"{len(processes)} of its processes started with a group that opens it: {shown}"
                   if len(why) else
                   f"{len(processes)} process{'' if len(processes) == 1 else 'es'} of {user} started with a group "
                   f"that opens it: {shown}")
    by_the_set_up = {params.status_docker_reason_member, params.status_docker_reason_processes}
    what_to_do = (f"Run the set-up of the engine of this host again, which takes {user} out of that group."
                  if set(reasons) <= by_the_set_up else
                  "The owner, the group or the access list of that socket is to be changed on this host.")
    return (f"Docker daemon: WITHIN REACH of {user} ({'; '.join(why)}): the code of a lab can do on this host "
            f"what root does. {what_to_do}")


def status_lines(pids: list[int] | None, configured: bool, rows: list[tuple[str, str, str, str]],
                 drain: dict | None = None, docker: dict | None = None,
                 engines: HostEngines | None = None, network: dict | None = None,
                 archives: HostArchives | None = None) -> list[str]:
    """*drain*: ``local_drain.summary()``, ``None`` when the agent of the host says nothing about
    the local drains (no line then).  *docker*: :func:`docker_reach`, ``None`` on a host where
    it tells nothing (no line then).  *engines*: :func:`host_engines` (no line without it; a
    second one on some hosts, :func:`default_engine_lines`).
    *network*: :func:`network_checks` (one line per engine it tells).  *archives*:
    :func:`host_archives` (no line without it)."""
    lines = [f"sre {params.sre_version}",
             *([engines_line(engines), *default_engine_lines(engines)] if engines is not None else []),
             *(network_line(engine, entry) for engine, entry in (network or {}).items()),
             *([archives_line(archives)] if archives is not None else []),
             agent_line(pids, configured),
             *([local_drain_line(drain)] if drain is not None else []),
             *([docker_line(docker)] if docker is not None else []),
             f"running projects: {len(rows) if rows else 'none'}"]
    if rows:
        table = [_COLUMNS, *rows]
        widths = [max(len(row[i]) for row in table) for i in range(len(_COLUMNS) - 1)]
        lines += ['  '.join([*(cell.ljust(width) for cell, width in zip(row, widths)), row[-1]]) for row in table]
    return lines


def status_dict(pids: list[int] | None, configured: bool, rows: list[tuple[str, str, str, str]],
                drain: dict | None = None, docker: dict | None = None,
                engines: HostEngines | None = None, network: dict | None = None,
                archives: HostArchives | None = None) -> dict:
    """The document of ``sre status --json``: the inputs of :func:`status_lines`, without the
    display placeholders (``None`` for an unknown origin, without ``/proc``, for the local
    drain of a host whose agent says nothing about it, for the Docker daemon of a host the
    account reaches it on by design, for the engines of a host whose parameters name none
    properly, or for the archive directories when they are not given or no list)."""
    known = engines is not None and bool(engines.names)
    return {
        params.status_sre_version_keyword: params.sre_version,
        params.status_engines_keyword: list(engines.names) if known else None,
        params.status_default_engine_keyword: engines.names[0] if known else None,
        params.status_engines_not_set_up_keyword: dict(engines.missing) if known else None,
        params.status_network_keyword: network,
        params.status_archive_dirs_keyword:
            None if archives is None or archives.dirs is None else list(archives.dirs),
        params.status_archive_dirs_host_keyword: None if archives is None else archives.entry,
        params.status_agent_keyword: {
            params.status_agent_running_keyword: None if pids is None else bool(pids),
            params.status_agent_pids_keyword: pids,
            params.status_agent_configured_keyword: configured,
            params.status_agent_config_file_keyword: params.agent_config_file,
            params.local_drain_keyword: drain,
        },
        params.status_docker_keyword: docker,
        params.status_projects_keyword: [{
            params.running_lab_name_keyword: running_lab_name,
            params.status_lab_name_keyword: params.get_lab_name_from_running_lab_name(running_lab_name),
            params.origin_keyword: None if origin == UNKNOWN_ORIGIN else origin,
            params.origin_user_keyword: user,
            params.origin_engine_keyword: None if engine == UNKNOWN_ORIGIN else engine,
        } for origin, user, engine, running_lab_name in rows],
    }


def action_status(as_json: bool = False):
    user_not_allowed()
    # Whether the account opens the socket of the Docker daemon is asked of the kernel, by a
    # child that becomes the account (`_opens`): that takes root.  Raised for that question
    # alone, and given up for good before the files of the account are read.
    gain_privileges()
    try:
        docker = docker_reach()
        # the sockets of the Docker daemons are root's (and the account's of the virtual machine)
        network = network_checks()
    finally:
        drop_privileges_permanently()
    pids, configured, rows = agent_pids(), os.path.exists(params.agent_config_file), project_rows()
    drain, engines, archives = local_drain.summary(), host_engines(), host_archives()
    if as_json:
        print(json.dumps(status_dict(pids, configured, rows, drain, docker, engines, network, archives),
                         ensure_ascii=False))
    else:
        print('\n'.join(status_lines(pids, configured, rows, drain, docker, engines, network, archives)))
