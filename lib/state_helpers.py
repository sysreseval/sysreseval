import posixpath
import re
import shlex
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface, IPv6Address, IPv6Interface, IPv6Network

from SRE.lib_sre import NetScheme0
from net_config import REMOUNT_PROC_SYS_CMD, remount_proc_sys, set_ipv6_forward


def set_unbound_server(net_scheme: NetScheme0, machine: str):
    """Write a permissive Unbound DNS config and start the service on *machine*."""
    set_basic_unbound_server(net_scheme=net_scheme, machine=machine)


def set_basic_unbound_server(net_scheme: NetScheme0, machine: str):
    """Write /etc/unbound/unbound.conf (listen on 0.0.0.0, allow all) and start unbound on *machine*."""
    net_scheme.file(machine=machine, filename='/etc/unbound/unbound.conf', content="""
# Unbound configuration file for Debian.
#
# See the unbound.conf(5) man page.
#
# See /usr/share/doc/unbound/examples/unbound.conf for a commented
# reference config file.
#
# The following line includes additional configuration files from the
# /etc/unbound/unbound.conf.d directory.
include-toplevel: "/etc/unbound/unbound.conf.d/*.conf"
server:
    interface: 0.0.0.0
    access-control: 0.0.0.0/0 allow
""")
    net_scheme.cmd(machine, "systemctl start unbound")


def set_nat_gateway(net_scheme: NetScheme0, machine: str):
    """Add an iptables MASQUERADE rule on *machine*'s bridged interface.

    The machine must have been declared with ``bridged=True``; Kathara appends
    the bridged interface as the next ``eth{N}`` after all topology-defined
    adapters (i.e. its index equals the highest assigned interface number + 1).
    """
    m = net_scheme.get_machine(machine)
    iface_numbers = [a.interface for a in m.net_adapters.values()]
    bridged_iface = (max(iface_numbers) + 1) if iface_numbers else 0
    net_scheme.cmd(machine,
                   f"sh -c 'iptables -t nat -C POSTROUTING -o eth{bridged_iface} -j MASQUERADE 2>/dev/null"
                   f" || iptables -t nat -A POSTROUTING -o eth{bridged_iface} -j MASQUERADE'")


def _hosts_line(ip: str, name: str, domain_extension: str, separator: str) -> str:
    return f"{ip}{separator}{name}{separator}{name}.{domain_extension}"


def _hosts_address(table, container, machine_name: str, index: int, attr: str):
    """Address (without prefix) of one machine/network, from the explicit *table*
    ({machine: [addresses in topology order]}) when given, else from the data container
    attribute *attr*; None when absent."""
    if table is not None:
        addrs = table.get(machine_name, [])
        return str(addrs[index]).split('/')[0] if index < len(addrs) else None
    if container is None:
        return None
    ip_obj = getattr(container, attr, None)
    return None if ip_obj is None else str(ip_obj).split('/')[0]


def hosts_file_content(net_scheme: NetScheme0, domain_extension: str, included=None, ips=None,
                       separator: str = "\t\t", ipv6: bool = False, ips6=None) -> str:
    """Return /etc/hosts lines for the given machines.

    Args:
        net_scheme: the NetScheme0 instance
        domain_extension: domain suffix (e.g. 'example.com')
        included: list of machine names; defaults to get_visibles_machines()
        ips: dict {machine_name: [IPv4Interface|IPv4Address, ...]} one ip per network,
             in the same order as host_interfaces_from_topology().
             If None, addresses are read from net_scheme.data.ips.*
        separator: string placed between fields (default: two tabs)
        ipv6: also write an IPv6 line (right after the IPv4 one) for every machine/network
              that has one, from *ips6* or from net_scheme.data.ips6.*
        ips6: dict {machine_name: [IPv6Interface|IPv6Address, ...]} like *ips* (ipv6=True)
    """
    if included is None:
        included = [m.name for m in net_scheme.get_visibles_machines()]

    machine_nets = net_scheme.host_interfaces_from_topology()
    lines = []

    for machine_name in included:
        nets = machine_nets.get(machine_name, [])
        single = len(nets) == 1

        for i, net_name in enumerate(nets):
            name = machine_name if single else f"{machine_name}_{net_name}"
            ip = _hosts_address(ips, net_scheme.data.ips, machine_name, i, name)
            if ip is not None:
                lines.append(_hosts_line(ip, name, domain_extension, separator))
            if ipv6:
                ip6 = _hosts_address(ips6, getattr(net_scheme.data, 'ips6', None), machine_name, i, name)
                if ip6 is not None:
                    lines.append(_hosts_line(ip6, name, domain_extension, separator))

    return '\n'.join(lines) + '\n' if lines else ''


def create_hosts_file(net_scheme: NetScheme0, domain_extension: str, machine_list=None, included=None, ips=None,
                      separator: str = "\t\t", ipv6: bool = False, ips6=None):
    """Write /etc/hosts to each machine in machine_list.

    Each file starts with the standard loopback entries (127.0.0.1 localhost and
    127.0.1.1 for the machine itself, plus the ::1 / ff02::1 / ff02::2 lines of a
    Debian host when ipv6=True), followed by the lines produced by
    hosts_file_content() for the machines in included.

    Args:
        net_scheme: the NetScheme0 instance
        domain_extension: domain suffix appended to every hostname (e.g. 'example.com')
        machine_list: machines that receive the /etc/hosts file; defaults to get_visibles_machines()
        included: machines whose entries appear in the hosts table; passed through to
                  hosts_file_content() — defaults to get_visibles_machines() when None
        ips: dict {machine_name: [IPv4Interface|IPv4Address, ...]} — see hosts_file_content()
        separator: string placed between fields (default: two tabs)
        ipv6, ips6: see hosts_file_content()
    """
    if machine_list is None:
        machine_list = included if included is not None else [m.name for m in net_scheme.get_visibles_machines()]

    hosts = hosts_file_content(net_scheme=net_scheme, domain_extension=domain_extension, included=included, ips=ips,
                               separator=separator, ipv6=ipv6, ips6=ips6)

    for m in machine_list:
        hosts_start = f"127.0.0.1\t\tlocalhost\n127.0.1.1\t\t{m}\t\t{m}.{domain_extension}\n"
        if ipv6:
            hosts_start += ("::1\t\tlocalhost ip6-localhost ip6-loopback\n"
                            "ff02::1\t\tip6-allnodes\n"
                            "ff02::2\t\tip6-allrouters\n")
        net_scheme.file(machine=m, filename='/etc/hosts', content=hosts_start + hosts, permissions=0o0644,
                        owner="root:root")


def change_password(net_scheme: NetScheme0, machine: str, username: str, password: str):
    """Set *username*'s password on *machine* via chpasswd.

    The password is written to a temporary file (never passed on the command line).
    """
    # Write "username:password" to a file so the password never appears in a shell command.
    net_scheme.file(machine=machine, filename='/tmp/.sre_chpasswd',
                    content=f'{username}:{password}\n', permissions=0o600)
    net_scheme.cmd(machine, 'sh -c "chpasswd < /tmp/.sre_chpasswd; rm -f /tmp/.sre_chpasswd"')


def create_user(net_scheme: NetScheme0, machine: str, username: str, password: str, uid: int = None, gid: int = None, shell: str = "/bin/bash"):
    """Create *username* on *machine* (if not already present) and set its password.

    Uses ``useradd -m`` with optional *uid*/*gid* and login *shell*.  The password is written to a
    temporary file; the username is passed via an environment variable to prevent shell injection.
    """
    # Write "username:password" to a file so the password never appears in a shell command.
    net_scheme.file(machine=machine, filename='/tmp/.sre_chpasswd',
                    content=f'{username}:{password}\n', permissions=0o600)
    useradd_opts = f" -s {shlex.quote(shell)}"
    if uid is not None:
        useradd_opts += f" -u {int(uid)}"
    if gid is not None:
        useradd_opts += f" -g {int(gid)}"
    # Pass the username via an env var so no user-controlled text appears inside the sh -c string.
    # "$SRE_USER" is double-quoted in the shell command to prevent word-splitting and glob expansion.
    net_scheme.cmd(machine,
                   f"env SRE_USER={shlex.quote(username)} "
                   f"sh -c 'id \"$SRE_USER\" >/dev/null 2>&1"
                   f" || useradd{useradd_opts} -m -k /etc/skel \"$SRE_USER\";"
                   f" chpasswd < /tmp/.sre_chpasswd; rm -f /tmp/.sre_chpasswd'")


def setup_simple_tcp_server(net_scheme: NetScheme0, machine: str, port: int, answer: str,
                            ip: "str | IPv4Interface | IPv4Address | IPv6Interface | IPv6Address" = None,
                            ipv6: bool = False):
    """Setup and (re)launch an idempotent TCP server on *machine*.

    The server listens on *port* — bound to *ip* if provided (the network prefix of an
    ``IPv4Interface`` / ``IPv6Interface`` is stripped; the address decides the family), to
    ``0.0.0.0`` otherwise, or to ``::`` (dual-stack: IPv4 clients too) with ``ipv6=True`` and
    no *ip*. On each client connection it sends *answer* (UTF-8) and closes the socket.
    Calling this function again for the same *port* kills the previous instance before
    relaunching.
    """
    if ip is None:
        bind_addr = "::" if ipv6 else "0.0.0.0"
    elif isinstance(ip, (IPv4Interface, IPv6Interface)):
        bind_addr = str(ip.ip)
    else:
        bind_addr = str(ip).split('/')[0]
    family = "AF_INET6" if ':' in bind_addr else "AF_INET"
    # a '::' listener also accepts IPv4 clients (mapped addresses) unless IPV6_V6ONLY is set
    v6only_line = "    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)\n" if bind_addr == "::" else ""

    script_path = f"/usr/local/sbin/sre_tcp_server_{port}.py"
    answer_file = f"/var/lib/sre_tcp_server_{port}.answer"
    log_file = f"/var/log/sre_tcp_server_{port}.log"
    pid_file = f"/run/sre_tcp_server_{port}.pid"

    net_scheme.file(machine=machine, filename=answer_file, content=answer, permissions=0o644)

    # The script double-forks AND closes the stdio fds inherited from docker exec —
    # otherwise exec_run keeps streaming and the state op hangs forever. After the
    # second fork, fds 0/1/2 are reopened on /dev/null (stdin) and the per-port log
    # file (stdout/stderr), so binding/startup failures land in the log. The daemon
    # also writes its PID to a per-port file so the launcher can kill the previous
    # instance without using `pkill -f` (which would match the launcher's own sh -c
    # argument and kill the shell before the python3 command runs).
    script_content = (
        "#!/usr/bin/env python3\n"
        "import os, socket, traceback\n"
        "if os.fork() != 0: os._exit(0)\n"
        "os.setsid()\n"
        "if os.fork() != 0: os._exit(0)\n"
        "# detach from docker exec's stdio so exec_run can return\n"
        "for fd in (0, 1, 2):\n"
        "    try: os.close(fd)\n"
        "    except OSError: pass\n"
        "os.open(os.devnull, os.O_RDONLY)  # fd 0\n"
        f"_log = os.open({log_file!r}, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)  # fd 1\n"
        "os.dup2(_log, 2)  # fd 2 = log\n"
        f"with open({pid_file!r}, 'w') as _pf: _pf.write(str(os.getpid()))\n"
        "try:\n"
        f"    with open({answer_file!r}, 'rb') as f:\n"
        "        answer = f.read()\n"
        f"    s = socket.socket(socket.{family}, socket.SOCK_STREAM)\n"
        "    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        f"{v6only_line}"
        f"    s.bind(({bind_addr!r}, {int(port)}))\n"
        "    s.listen(16)\n"
        "    while True:\n"
        "        conn, _ = s.accept()\n"
        "        try:\n"
        "            conn.sendall(answer)\n"
        "        finally:\n"
        "            conn.close()\n"
        "except Exception:\n"
        "    traceback.print_exc()\n"
        "    os._exit(1)\n"
    )
    net_scheme.file(machine=machine, filename=script_path, content=script_content, permissions=0o755)

    quoted_script = shlex.quote(script_path)
    quoted_pidfile = shlex.quote(pid_file)
    # If a previous instance left a PID file, kill it and give the kernel a moment
    # to release the port; ignore stale PIDs. Then launch the new daemon. The script
    # daemonizes itself, so this command returns immediately.
    net_scheme.cmd(machine,
                   f"sh -c '[ -f {quoted_pidfile} ] && kill $(cat {quoted_pidfile}) 2>/dev/null; "
                   f"sleep 0.2; "
                   f"python3 {quoted_script}'")


def _on_off(flag: bool) -> str:
    return "on" if flag else "off"


def _plain_v6(addr) -> str:
    """IPv6 address without prefix, from a string or an ipaddress object."""
    if isinstance(addr, IPv6Interface):
        return str(addr.ip)
    return str(addr).split('/')[0]


def render_radvd_conf(prefixes: dict, *, rdnss=None, dnssl=None, min_rtr_adv_interval: int = 3,
                      max_rtr_adv_interval: int = 10, adv_autonomous: bool = True, adv_on_link: bool = True,
                      adv_router_addr: bool = False, adv_managed: bool = False,
                      adv_other_config: bool = False) -> str:
    """Text of /etc/radvd.conf announcing *prefixes* (see set_radvd() for the arguments).

    *adv_managed* / *adv_other_config* set the M / O flags of the advertisements
    (``AdvManagedFlag on;`` / ``AdvOtherConfigFlag on;``: addresses / the other parameters are
    to be obtained by DHCPv6); the lines are written only when True.
    """
    if not prefixes:
        raise ValueError("set_radvd: no prefix to advertise")
    blocks = []
    for iface, plist in prefixes.items():
        iface_name = f"eth{iface}" if isinstance(iface, int) else str(iface)
        if isinstance(plist, (str, IPv6Network, IPv6Interface)):
            plist = [plist]
        nets = [IPv6Network(str(p), strict=False) for p in plist]
        if not nets:
            raise ValueError(f"set_radvd: no prefix for {iface_name}")
        for net in nets:
            if adv_autonomous and net.prefixlen != 64:
                raise ValueError(f"set_radvd: {net} is not a /64, SLAAC (adv_autonomous) needs 64-bit prefixes")
        lines = [
            f"interface {iface_name}",
            "{",
            "    AdvSendAdvert on;",
            f"    MinRtrAdvInterval {int(min_rtr_adv_interval)};",
            f"    MaxRtrAdvInterval {int(max_rtr_adv_interval)};",
        ]
        if adv_managed:
            lines.append("    AdvManagedFlag on;")
        if adv_other_config:
            lines.append("    AdvOtherConfigFlag on;")
        for net in nets:
            lines += [
                f"    prefix {net}",
                "    {",
                f"        AdvOnLink {_on_off(adv_on_link)};",
                f"        AdvAutonomous {_on_off(adv_autonomous)};",
                f"        AdvRouterAddr {_on_off(adv_router_addr)};",
                "    };",
            ]
        if rdnss:
            lines.append(f"    RDNSS {' '.join(_plain_v6(a) for a in rdnss)} {{ }};")
        if dnssl:
            lines.append(f"    DNSSL {' '.join(str(d) for d in dnssl)} {{ }};")
        lines.append("};")
        blocks.append('\n'.join(lines))
    return '\n\n'.join(blocks) + '\n'


def set_radvd(net_scheme: NetScheme0, machine: str, prefixes: dict, step: int = 1, *,
              rdnss=None, dnssl=None, min_rtr_adv_interval: int = 3, max_rtr_adv_interval: int = 10,
              adv_autonomous: bool = True, adv_on_link: bool = True, adv_router_addr: bool = False,
              adv_managed: bool = False, adv_other_config: bool = False,
              enable_forwarding: bool = True) -> str:
    """Write /etc/radvd.conf on *machine* and (re)start radvd: the machine then announces the
    given prefixes in router advertisements, so the hosts of those LANs configure themselves
    with SLAAC (see set_slaac_client()) and learn it as their default router.

    Args:
        prefixes: ``{interface: [prefix, ...]}`` — the interface as ``'eth1'`` or ``1``, each
                  prefix as an ``IPv6Network``, an ``IPv6Interface`` (its network is used) or
                  a string; with *adv_autonomous* every prefix must be a /64 (SLAAC).
        rdnss: optional list of recursive DNS server addresses announced in the RAs.
        dnssl: optional list of DNS search domains announced in the RAs.
        min_rtr_adv_interval, max_rtr_adv_interval: radvd timers in seconds (short by
                  default so that hosts configure themselves within seconds of the state).
        adv_autonomous, adv_on_link, adv_router_addr: the prefix flags (radvd.conf(5)).
        adv_managed, adv_other_config: the M and O flags of the advertisements (the hosts
                  are to get their addresses / their other parameters from DHCPv6).
        enable_forwarding: also set net.ipv6.conf.all.forwarding=1 (radvd requires it and a
                  router advertising a prefix forwards anyway); False to leave it as is.

    Returns the radvd.conf text (render_radvd_conf() gives it without applying it).  Hosts must
    accept RAs: Kathara starts every machine with forwarding enabled, which makes the kernel
    ignore RAs unless accept_ra=2 — call set_slaac_client() on them.
    """
    content = render_radvd_conf(prefixes, rdnss=rdnss, dnssl=dnssl, min_rtr_adv_interval=min_rtr_adv_interval,
                                max_rtr_adv_interval=max_rtr_adv_interval, adv_autonomous=adv_autonomous,
                                adv_on_link=adv_on_link, adv_router_addr=adv_router_addr,
                                adv_managed=adv_managed, adv_other_config=adv_other_config)
    net_scheme.file(machine=machine, filename='/etc/radvd.conf', content=content, permissions=0o644, step=step)
    if enable_forwarding:
        set_ipv6_forward(net_scheme, machine, True, step=step)
    net_scheme.cmd(machine, 'systemctl enable radvd', step=step)
    net_scheme.cmd(machine, 'systemctl restart radvd', step=step)
    return content


def set_slaac_client(net_scheme: NetScheme0, machine: str, interfaces=None, step: int = 1):
    """Make *machine* accept router advertisements (SLAAC address + default route) on
    *interfaces* (``'eth0'`` or ``0``; default: every interface of the topology).

    Sets ``accept_ra=2`` and ``autoconf=1`` per interface: Kathara starts the machines of an
    IPv6 lab with forwarding enabled, and a forwarding host ignores RAs unless accept_ra=2.
    It keeps working after set_ipv6_forward(net_scheme, machine, False).
    """
    if interfaces is None:
        m = net_scheme.get_machine(machine)
        interfaces = sorted(a.interface for a in m.net_adapters.values())
    names = [f"eth{i}" if isinstance(i, int) else str(i) for i in interfaces]
    remount_proc_sys(net_scheme, machine)
    for iface in names:
        net_scheme.cmd(machine, f'sysctl -w net.ipv6.conf.{iface}.accept_ra=2', step=step)
        net_scheme.cmd(machine, f'sysctl -w net.ipv6.conf.{iface}.autoconf=1', step=step)


# ---------------------------------------------------------------------------
# Daemons kept across `sre save` / `sre restore`
# ---------------------------------------------------------------------------
# A save captures files only: a restored container runs none of the processes of the saved one.
# save() records the daemons running on a machine (save_daemons), restore() reads the record in
# a multi_pass state (read_saved_daemons), relaunches them once the network is back
# (restart_saved_daemons) and removes the record (forget_saved_daemons).  The record lives under
# /var/lib: Kathara's filesystem diff leaves out /run and /tmp.

SAVED_DAEMONS_FILE = '/var/lib/sre_saved_daemons'

# Interfaces that ifup never brings back here: the loopback is up in every container.
_IFUP_SKIPPED = ('lo',)

_DAEMON_NAME_RE = re.compile(r'[\w.+-]+')

# Wait (30 s at most) until systemd has finished booting a container started with
# entrypoint /sbin/init: a restored one may still be booting when the restore state runs, and
# `systemctl` fails before its bus is up (`is-system-running` then prints "offline").
WAIT_FOR_SYSTEMD_CMD = ("timeout 30 sh -c 'while :; do "
                        "case \"$(systemctl is-system-running --wait 2>/dev/null)\" in "
                        "running|degraded) exit 0;; esac; sleep 1; done'; true")


@dataclass(frozen=True)
class SavedProcess:
    """A process recorded by save_daemons(): its command line and the systemd service whose
    cgroup held it (None: launched by hand, or no systemd in the container)."""
    argv: tuple
    unit: str | None = None


@dataclass(frozen=True)
class SavedDaemons:
    """Record of one machine: the interfaces brought up by ifupdown and the recorded processes."""
    ifup: tuple = ()
    processes: tuple = ()


def record_daemons_cmd(names, path: str = SAVED_DAEMONS_FILE) -> str:
    """Shell command writing to *path* the record of the daemons named *names* (process names,
    matched exactly by `pgrep -x`):

        ifup<TAB>eth0                      one line per interface of `ifquery --state`
        proc<TAB><unit|-><TAB>argv0<TAB>…  one line per process (argv from /proc/PID/cmdline)

    *unit* is the `*.service` of /proc/PID/cgroup, `-` for a process outside any service."""
    names = list(names)
    if not names:
        raise ValueError("record_daemons_cmd: no daemon name")
    for name in names:
        if not _DAEMON_NAME_RE.fullmatch(name):
            raise ValueError(f"record_daemons_cmd: invalid daemon name {name!r}")
    pattern = '|'.join(names)
    return ("{ ifquery --state 2>/dev/null | while IFS='=' read -r i _; do printf 'ifup\\t%s\\n' \"$i\"; done; "
            f"for p in $(pgrep -x '{pattern}'); do "
            "u=$(grep -o '[^/]*\\.service' /proc/$p/cgroup 2>/dev/null | head -n 1); "
            "printf 'proc\\t%s\\t' \"${u:--}\"; tr '\\0' '\\t' 2>/dev/null < /proc/$p/cmdline; echo; "
            f"done; }} > {shlex.quote(path)}")


def save_daemons(net_scheme: NetScheme0, machine: str, names, step: int = 1,
                 path: str = SAVED_DAEMONS_FILE) -> None:
    """Record on *machine* the running daemons named *names* (call it from the save() state)."""
    net_scheme.cmd(machine, record_daemons_cmd(names, path), step=step)


def parse_saved_daemons(text: str) -> SavedDaemons:
    """Parse the record written by record_daemons_cmd(); malformed lines are skipped, and so is
    a process that exited while it was recorded (empty command line)."""
    ifup, processes = [], []
    for line in (text or '').splitlines():
        fields = line.split('\t')
        while fields and fields[-1] == '':
            fields.pop()
        if len(fields) == 2 and fields[0] == 'ifup':
            ifup.append(fields[1])
        elif len(fields) >= 3 and fields[0] == 'proc' and fields[2]:
            unit = fields[1] if fields[1] not in ('', '-') else None
            processes.append(SavedProcess(argv=tuple(fields[2:]), unit=unit))
    return SavedDaemons(ifup=tuple(ifup), processes=tuple(processes))


def read_saved_daemons(net_scheme: NetScheme0, machine: str, step: int = 1,
                       path: str = SAVED_DAEMONS_FILE) -> SavedDaemons:
    """Read the record of *machine* in a `@sre_state(multi_pass=True)` restore(): empty until the
    command has run (first pass), and when the machine has no record."""
    output, _ = net_scheme.cmd(machine, f"cat {shlex.quote(path)} 2>/dev/null; true", step=step)
    return parse_saved_daemons(output)


def restart_saved_daemons(net_scheme: NetScheme0, machine: str, saved: SavedDaemons, step: int = 1) -> None:
    """Relaunch on *machine* the daemons of *saved*: `systemctl start` for each recorded service,
    the same command line, detached, for each process launched by hand, `ifup`, detached too, for
    each interface ifupdown had brought up (static or dhcp stanza).  A process whose last argument
    is one of these interfaces is left to ifup (the dhclient of an `inet dhcp` stanza).

    Nothing waits for a DHCP lease: a dhclient whose server does not answer falls back to its
    recorded lease after its `timeout` (60 s by default, ~80 s measured with `ifup`)."""
    ifup = [iface for iface in saved.ifup if iface not in _IFUP_SKIPPED]
    units = list(dict.fromkeys(p.unit for p in saved.processes if p.unit))
    for unit in units:
        net_scheme.cmd(machine, f"systemctl start {shlex.quote(unit)}", step=step, allow_error=True)
    for proc in saved.processes:
        if proc.unit or proc.argv[-1] in ifup:
            continue
        net_scheme.cmd(machine, f"setsid -f {shlex.join(proc.argv)} </dev/null >/dev/null 2>&1",
                       step=step, allow_error=True)
    for iface in ifup:
        net_scheme.cmd(machine, f"mkdir -p /run/network; setsid -f ifup {shlex.quote(iface)} </dev/null >/dev/null 2>&1",
                       step=step, allow_error=True)


def forget_saved_daemons(net_scheme: NetScheme0, machine: str, step: int = 1,
                         path: str = SAVED_DAEMONS_FILE) -> None:
    """Remove the record of *machine* (last step of restore())."""
    net_scheme.cmd(machine, f"rm -f {shlex.quote(path)}", step=step)


# ---------------------------------------------------------------------------
# Kernel network state kept across `sre save` / `sre restore`
# ---------------------------------------------------------------------------
# What a student sets with `ip route` or `sysctl -w`, and what a counter of nftables has
# counted, lives in the kernel of the machine: a save, which captures files, keeps none of it.
# save() records it in files of the machine (save_network_state); restore() puts it back once
# the lab has redone its own configuration, on a later step (restore_network_state), and the
# record is removed.  IPv4 routes only.  Not kept: the addresses, the neighbour tables, the
# rules of a table that is not named (save_firewall() below records the whole firewall).  Files
# a save leaves out (/etc/hosts, /etc/resolv.conf) can be recorded too and written back in place,
# and so can the MTU of every interface (`ip link set … mtu`), on request.

SAVED_NETWORK_DIR = '/var/lib/sre_saved_network'

# The owners and modes of the directories (save_directories / restore_directories below): the
# record, the trees a save leaves out (those of SRE.engine.save_format), the program that puts
# them back (stdlib only: the machines have python3, exetests.py is Python).
SAVED_DIRECTORIES_FILE = '/var/lib/sre_saved_directories'
_UNSAVED_TREES = ('/proc', '/sys', '/dev', '/run', '/tmp', '/hosthome', '/shared', '/hostlab')
RESTORE_DIRECTORIES_PATH = '/usr/local/sbin/sre_restore_directories.py'
RESTORE_DIRECTORIES_SCRIPT = r'''#!/usr/bin/env python3
"""Put back the mode, owner and group of the directories recorded by save_directories() of SRE's
lib/state_helpers.py (records "<d|f> <octal mode> <uid> <gid> <path>" separated by NUL bytes: a
directory, or a file of the trees named to it); only the paths that differ are changed, links are
never followed."""
import os
import stat
import sys


def main(path):
    try:
        with open(path, 'rb') as f:
            data = f.read()
    except FileNotFoundError:
        return 0
    fixed = 0
    for record in data.split(b'\0'):
        parts = record.split(b' ', 4)
        if len(parts) != 5 or parts[0] not in (b'd', b'f'):
            continue
        try:
            mode, uid, gid = int(parts[1], 8), int(parts[2]), int(parts[3])
            st = os.lstat(parts[4])
        except (ValueError, OSError):
            continue
        if not (stat.S_ISDIR(st.st_mode) if parts[0] == b'd' else stat.S_ISREG(st.st_mode)):
            continue                                        # no longer what it was: left alone
        owners = (st.st_uid, st.st_gid) != (uid, gid)
        if owners:
            os.lchown(parts[4], uid, gid)
        if owners or stat.S_IMODE(st.st_mode) != mode:     # a chown may clear the set-id bits
            os.chmod(parts[4], mode)
            fixed += 1
    print(f"put back: {fixed}")
    return 0


sys.exit(main(sys.argv[1]))
'''

# One route per line as `ip route replace` takes it back: a multipath route on one line
# (`ip -o` ends its lines with a backslash), without the words that tell the state of a link.
# The routes of the addresses themselves (proto kernel) come back with the addresses.
_LIST_ROUTES = ("ip -o -4 route show | sed -e 's/\\\\//g' -e 's/ linkdown//g' -e 's/ dead//g' "
                "| grep -v ' proto kernel '")

_SYSCTL_NAME_RE = re.compile(r'[A-Za-z0-9_]+(\.[A-Za-z0-9_-]+)+')
_NFT_FAMILIES = ('ip', 'ip6', 'inet', 'arp', 'bridge', 'netdev')
_NFT_TABLE_RE = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')


def save_routes_cmd(directory: str = SAVED_NETWORK_DIR) -> str:
    """The command recording the IPv4 routes of a machine that are not those of its addresses."""
    d = shlex.quote(directory)
    return f"mkdir -p {d} && {{ {_LIST_ROUTES}; true; }} > {d}/routes"


def restore_routes_cmd(directory: str = SAVED_NETWORK_DIR) -> str:
    """The command putting the recorded routes back: the routes the machine has by then (those
    the lab has just set again) are removed first, so that a route the student had deleted stays
    deleted.  Nothing is done without a record.  Its status is 1 when a route was refused."""
    f = shlex.quote(directory) + '/routes'
    return (f"( [ -f {f} ] || exit 0; set -f; rc=0; "
            f"{_LIST_ROUTES} | while read -r route; do ip -4 route del $route; done; "
            f'while read -r route; do [ -z "$route" ] || ip -4 route replace $route || rc=1; done < {f}; '
            "exit $rc )")


def save_sysctls_cmd(names, directory: str = SAVED_NETWORK_DIR) -> str:
    """The command recording the kernel parameters *names* of a machine, as `sysctl -p` reads
    them (`name = value`); a parameter the kernel does not have is left out."""
    names = list(names)
    for name in names:
        if not isinstance(name, str) or not _SYSCTL_NAME_RE.fullmatch(name):
            raise ValueError(f"not a kernel parameter name: {name!r}")
    if not names:
        raise ValueError("no kernel parameter to record")
    d = shlex.quote(directory)
    return f"mkdir -p {d} && {{ sysctl -e {' '.join(names)} 2>/dev/null; true; }} > {d}/sysctls"


def restore_sysctls_cmd(directory: str = SAVED_NETWORK_DIR) -> str:
    """The command setting the recorded kernel parameters again (`/proc/sys` made writable
    first, as for any `sysctl -w` of a state).  Nothing is done without a record."""
    f = shlex.quote(directory) + '/sysctls'
    return f"[ ! -s {f} ] || {{ {REMOUNT_PROC_SYS_CMD}; sysctl -q -p {f}; }}"


def _nft_table(table) -> tuple:
    """``(family, name)`` of a table given by its name (an `ip` table) or as that pair."""
    family, name = ('ip', table) if isinstance(table, str) else tuple(table)
    if family not in _NFT_FAMILIES or not isinstance(name, str) or not _NFT_TABLE_RE.fullmatch(name):
        raise ValueError(f"not a table of nftables: {table!r}")
    return family, name


def save_nft_table_cmd(table, directory: str = SAVED_NETWORK_DIR) -> str:
    """The command recording a table of nftables with what its counters have counted: a file
    `nft -f` loads in place of the table of the same name.  No record for a table that is not
    there."""
    family, name = _nft_table(table)
    d = shlex.quote(directory)
    f = f"{d}/nft-{family}-{name}"
    return (f"mkdir -p {d} && {{ echo 'table {family} {name}'; echo 'delete table {family} {name}'; "
            f"nft list table {family} {name}; }} > {f} 2>/dev/null || rm -f {f}; true")


def restore_nft_tables_cmd(directory: str = SAVED_NETWORK_DIR) -> str:
    """The command loading every recorded table again, each in place of the table the lab has
    just made.  Its status is 1 when a table was refused."""
    d = shlex.quote(directory)
    return f'( rc=0; for f in {d}/nft-*; do [ ! -f "$f" ] || nft -f "$f" || rc=1; done; exit $rc )'


_FILE_PATH_RE = re.compile(r'(/[A-Za-z0-9_.+-]+)+')


def _saved_file_path(path) -> str:
    """*path* checked: absolute, normalised, made of plain names (no space, no `..`)."""
    if (not isinstance(path, str) or not _FILE_PATH_RE.fullmatch(path) or posixpath.normpath(path) != path
            or '..' in path.split('/')):
        raise ValueError(f"not a file path to record: {path!r}")
    return path


def save_files_cmd(paths, directory: str = SAVED_NETWORK_DIR) -> str:
    """The command recording the files *paths* (absolute paths) under `files/` of the record: the
    files a save leaves out, `/etc/hosts` and `/etc/resolv.conf`.  A file that is not there
    leaves no record."""
    if isinstance(paths, str):
        paths = [paths]
    paths = [_saved_file_path(p) for p in paths]
    if not paths:
        raise ValueError("no file to record")
    d = shlex.quote(directory)
    parts = []
    for path in paths:
        p = shlex.quote(path)
        parts.append(f"{{ [ ! -f {p} ] || {{ mkdir -p {d}/files{shlex.quote(posixpath.dirname(path))} "
                     f"&& cat {p} > {d}/files{p}; }}; }}")
    return " && ".join(parts)


def restore_files_cmd(directory: str = SAVED_NETWORK_DIR) -> str:
    """The command writing the recorded files back, in place (`cat >`: under Docker /etc/hosts
    and /etc/resolv.conf are mounts, which cannot be replaced).  Nothing is done without a record.
    Its status is 1 when a file could not be written."""
    f = shlex.quote(directory) + '/files'
    return (f"( [ -d {f} ] || exit 0; cd {f} || exit 1; set -f; rc=0; "
            "for p in $(find . -type f); do cat \"$p\" > \"${p#.}\" || rc=1; done; exit $rc )")


def save_mtus_cmd(directory: str = SAVED_NETWORK_DIR) -> str:
    """The command recording the MTU of every interface of a machine, one `name mtu` line each
    (`ip -o link`: the names without their `@ifN` peer)."""
    d = shlex.quote(directory)
    return (f"mkdir -p {d} && ip -o link show | sed -n -E "
            f"'s/^[0-9]+: ([^:@ ]+)(@[^: ]*)?: .* mtu ([0-9]+) .*/\\1 \\3/p' > {d}/mtus")


def restore_mtus_cmd(directory: str = SAVED_NETWORK_DIR) -> str:
    """The command setting the recorded MTUs again (the same value leaves an interface as it is).
    Nothing is done without a record.  Its status is 1 when an MTU was refused."""
    f = shlex.quote(directory) + '/mtus'
    return (f'( [ -f {f} ] || exit 0; rc=0; while read -r name mtu; do '
            f'[ -z "$name" ] || ip link set dev "$name" mtu "$mtu" || rc=1; done < {f}; exit $rc )')


_DEVICE_NAME_RE = re.compile(r'[A-Za-z0-9_.:-]{1,15}')


def save_addresses_cmd(devices, directory: str = SAVED_NETWORK_DIR) -> str:
    """The command recording the IPv4 addresses of scope global of the interfaces *devices* (a list of
    names), one `name address/prefix` line each: an address a student put on `lo` (an anycast service
    address) or took from it; the `127.0.0.1/8` of `lo` (scope host) is left out.  An interface the
    machine does not have records nothing."""
    if isinstance(devices, str):
        raise ValueError(f"a list of interface names, not a string: {devices!r}")
    devices = list(devices)
    for name in devices:
        if not isinstance(name, str) or not _DEVICE_NAME_RE.fullmatch(name):
            raise ValueError(f"not an interface name: {name!r}")
    if not devices:
        raise ValueError("no interface to record")
    d = shlex.quote(directory)
    shows = "; ".join(f"ip -o -4 addr show dev {name} scope global 2>/dev/null" for name in devices)
    return f"mkdir -p {d} && {{ {shows}; true; }} | awk '{{print $2, $4}}' > {d}/addresses"


def restore_addresses_cmd(directory: str = SAVED_NETWORK_DIR) -> str:
    """The command putting the recorded addresses back (`ip addr replace`: an address the lab has set
    again is left as it is).  An address that is no longer recorded is not removed: the lab sets the
    addresses of its start, the record adds what the student had added.  Nothing is done without a
    record.  Its status is 1 when an address was refused."""
    f = shlex.quote(directory) + '/addresses'
    return (f'( [ -f {f} ] || exit 0; rc=0; while read -r dev addr; do '
            f'[ -z "$dev" ] || ip addr replace "$addr" dev "$dev" || rc=1; done < {f}; exit $rc )')


def save_network_state(net_scheme: NetScheme0, machine: str, sysctls=(), nft_tables=(), files=(), step: int = 1,
                       directory: str = SAVED_NETWORK_DIR, routes: bool = True, mtus: bool = False,
                       addresses=()) -> None:
    """Record on *machine* what a save does not keep of its network (call it from the save()
    state): its IPv4 routes (not with ``routes=False``: the routes of a routing daemon, which
    computes them again, and whose next-hop objects `ip route replace` could not name after a
    restore), the kernel parameters *sysctls*, the tables *nft_tables* of nftables (names of `ip`
    tables, or `(family, name)` pairs) with their counters, the *files* a save leaves out
    (`/etc/hosts`, `/etc/resolv.conf`), with ``mtus=True`` the MTU of every interface
    (restore_network_state(..., mtus=True) puts them back) and, with *addresses* (interface names:
    ``('lo',)``), the IPv4 addresses of scope global of those interfaces
    (restore_network_state(..., addresses=True) puts them back).  The whole firewall, whatever its
    tables are named and iptables included: save_firewall()."""
    d = shlex.quote(directory)
    net_scheme.cmd(machine, f"rm -rf {d}", step=step)       # nothing of an earlier save
    if routes:
        net_scheme.cmd(machine, save_routes_cmd(directory), step=step)
    if mtus:
        net_scheme.cmd(machine, save_mtus_cmd(directory), step=step)
    if addresses:
        net_scheme.cmd(machine, save_addresses_cmd(addresses, directory), step=step)
    if sysctls:
        net_scheme.cmd(machine, save_sysctls_cmd(sysctls, directory), step=step)
    for table in nft_tables:
        net_scheme.cmd(machine, save_nft_table_cmd(table, directory), step=step)
    if files:
        net_scheme.cmd(machine, save_files_cmd(files, directory), step=step)


def save_directories_cmd(path: str = None, root: str = '/', files_under=()) -> str:
    """The command recording, in *path*, the mode, owner and group of every directory of the machine
    below *root* (one file system: `-xdev`; the trees a save leaves out are skipped), and of the
    regular files below the trees *files_under*: one record ``<d|f> <octal mode> <uid> <gid> <path>``
    per path, separated by NUL bytes.  GNU find."""
    path = shlex.quote(path or SAVED_DIRECTORIES_FILE)
    base = root.rstrip('/')
    prune = ' -o '.join(f"-path {shlex.quote(base + tree)}" for tree in _UNSAVED_TREES)
    # a tree that is not there records nothing and does not cancel the record
    files = "".join(f"; find {shlex.quote(tree)} -xdev -type f -printf 'f %m %U %G %p\\0' 2>/dev/null || true"
                    for tree in files_under)
    return (f"{{ find {shlex.quote(root)} -xdev \\( {prune} \\) -prune -o -type d -printf 'd %m %U %G %p\\0'"
            f"{files}; }} > {path}.tmp && mv -f {path}.tmp {path}")


def restore_directories_cmd(path: str = None) -> str:
    """The command putting back the recorded mode, owner and group of every directory that differs
    (nothing without a record), then removing the record; it prints how many were put back."""
    p = shlex.quote(path or SAVED_DIRECTORIES_FILE)
    return f"python3 -I {RESTORE_DIRECTORIES_PATH} {p} && rm -f {p}"


def save_directories(net_scheme: NetScheme0, machine: str, step: int = 1, path: str = None,
                     files_under=()) -> None:
    """Record on *machine* the mode, owner and group of its directories, and of the files below the
    trees *files_under* (call it from the save() state).  Why: neither engine keeps them for a
    directory that holds changed paths (a save archives the paths no other changed path lies below;
    the restore makes the directories around them as tar does, owned by root, mode 755): a database
    whose data directory belongs to its daemon, a home directory closed to the others, a setgid
    directory come back changed.  *files_under*: trees whose files are recorded too, for a host whose
    engine changes them at each start of a machine (until 2026-12-07 the start-up of both engines ran
    `chmod -R 777 /var/www/*`; a Kathara older than the commit a05e3a0 of the fork still does)."""
    net_scheme.cmd(machine, save_directories_cmd(path, files_under=files_under), step=step, timeout=120)


def restore_directories(net_scheme: NetScheme0, machine: str, step: int = 1, path: str = None) -> None:
    """Put back on *machine* what save_directories() recorded (call it from restore(), before the
    services that use those directories are started again).  Only the directories that differ
    are changed; a machine without a record is left as it is."""
    net_scheme.file(machine, RESTORE_DIRECTORIES_PATH, RESTORE_DIRECTORIES_SCRIPT, permissions=0o755, step=step)
    net_scheme.cmd(machine, restore_directories_cmd(path), step=step, timeout=120)


def restore_network_state(net_scheme: NetScheme0, machine: str, step: int = 1,
                          directory: str = SAVED_NETWORK_DIR, mtus: bool = False, addresses: bool = False) -> None:
    """Put back on *machine* what save_network_state() recorded, then remove the record.  Call
    it from restore() on a step after the one that redoes the configuration of the lab: the
    routes need the addresses, a table loaded here replaces the one the lab has made, a file is
    written over the one the lab wrote.  A machine without a record (a save file older than the
    record) is left as the lab made it.  ``mtus=True`` (for a save made with it) sets the
    recorded MTUs first, ``addresses=True`` (for a save made with *addresses*) the recorded
    addresses next, before the routes; without them the commands are those of the labs written
    before them."""
    if mtus:
        net_scheme.cmd(machine, restore_mtus_cmd(directory), step=step)
    if addresses:
        net_scheme.cmd(machine, restore_addresses_cmd(directory), step=step)
    net_scheme.cmd(machine, restore_nft_tables_cmd(directory), step=step)
    net_scheme.cmd(machine, restore_sysctls_cmd(directory), step=step)
    net_scheme.cmd(machine, restore_routes_cmd(directory), step=step)
    net_scheme.cmd(machine, restore_files_cmd(directory), step=step)
    net_scheme.cmd(machine, f"rm -rf {shlex.quote(directory)}", step=step)


# ---------------------------------------------------------------------------
# The firewall of a machine across `sre save` / `sre restore`: nftables and iptables
# ---------------------------------------------------------------------------
# The rules of a firewall live in the kernel: a save, which captures files, keeps none of them.
# save() records them in a directory of the machine (save_firewall); restore() loads them again
# once the lab has redone its own configuration, then removes the record (restore_firewall).
# What is recorded (measured in sysreseval/base13:1.38, nftables 1.1.3, iptables 1.8.11):
# - the whole nftables ruleset, as `nft -f` takes it back in one transaction, and each of its
#   tables on its own;
# - the rules of iptables, with both engines.  `iptables` is iptables-nft: its rules are nft
#   tables (`ip filter` with INPUT…), and nft lists a rule that uses an extension of iptables
#   (`-m recent`, `-j LOG`…) as `xt match "recent"`, which `nft -f` refuses ("unsupported xtables
#   compat expression"): one such rule and the whole ruleset is refused.  iptables-legacy rules
#   never show in nft.
# The record of a save is left in the machines of the project that was saved (no lab code runs
# after the capture); the next save replaces it.

SAVED_FIREWALL_DIR = '/var/lib/sre_saved_firewall'

_IPTABLES_TOOLS = ('iptables', 'ip6tables')
_IPTABLES_ENGINES = ('nft', 'legacy')

# What is kept of a `*-save -c` output: the sections (`*table` … `COMMIT`) that hold something,
# a rule, a chain of the user or a policy other than ACCEPT, the comments left out.  Rules and
# chains of Docker's embedded DNS (DOCKER_OUTPUT, DOCKER_POSTROUTING) do not count: put back in a
# new container they would point at the port of the old one.  iptables-nft-save also prints an
# empty section (the default chains) for an nft table named like one of iptables that it cannot
# read (`ip nat` with `prerouting`…): restored, it would add chains that were never there.
_IPTABLES_KEEP_AWK = ' '.join((
    '/^#/ { next }',
    '/^\\*/ { section = $0 "\\n"; keep = 0; next }',
    '/^COMMIT/ { if (keep) printf "%s%s\\n", section, $0; section = ""; next }',
    '/^:/ { section = section $0 "\\n"; if ($2 == "-" && $1 !~ /^:DOCKER_/) keep = 1;'
    ' if ($2 != "-" && $2 != "ACCEPT") keep = 1; next }',
    'NF { section = section $0 "\\n"; if ($0 !~ /DOCKER_/) keep = 1 }',
))


def save_firewall_cmd(directory: str = SAVED_FIREWALL_DIR) -> str:
    """The command recording the firewall of a machine in *directory* (removed first):
    `ruleset.nft` (`flush ruleset` and `nft list ruleset`: counters and the elements of the sets
    included), `tables/<n>` (each table of `nft list tables` as `table F T`, `delete table F T` and
    its listing; numbered, a name may hold a `/`), and `<tool>-<engine>.rules` for iptables and
    ip6tables with the nft and legacy engines (`*-save -c`, the sections that hold something).  A
    program that is not there, or that fails, leaves no file."""
    d = shlex.quote(directory)
    keep = shlex.quote(_IPTABLES_KEEP_AWK)
    parts = [
        f"rm -rf {d}",
        f"mkdir -p {d}/tables || exit 1",
        ("if command -v nft >/dev/null 2>&1; then "
         f"{{ echo 'flush ruleset'; nft list ruleset; }} > {d}/ruleset.nft 2>/dev/null || rm -f {d}/ruleset.nft; "
         f"nft list tables 2>/dev/null | {{ i=0; while read -r _ family table; do i=$((i + 1)); "
         f"{{ echo \"table $family $table\"; echo \"delete table $family $table\"; nft list table \"$family\" \"$table\"; }} "
         f"> {d}/tables/$i 2>/dev/null || rm -f {d}/tables/$i; done; }}; fi"),
    ]
    for tool in _IPTABLES_TOOLS:
        for engine in _IPTABLES_ENGINES:
            name = f"{tool}-{engine}"
            parts.append(f"if command -v {name}-save >/dev/null 2>&1; then "
                         f"{name}-save -c 2>/dev/null | awk {keep} > {d}/{name}.rules; "
                         f"[ -s {d}/{name}.rules ] || rm -f {d}/{name}.rules; fi")
    return "( " + "; ".join(parts) + "; true )"


def restore_firewall_cmd(directory: str = SAVED_FIREWALL_DIR) -> str:
    """The command loading the recorded firewall again, then removing the record.  Nothing is done
    without a record.

    The whole ruleset first, in one transaction (the nft tables and those iptables-nft made).  When
    nft refuses it (a rule using an extension of iptables): the ruleset is emptied, iptables-nft
    rebuilds its tables, then each table nft can read is loaded on its own, in place of whatever is
    there (an nft table named like one of iptables, `ip nat`, comes back as it was); in a table nft
    still refuses, the default chains iptables added that the table did not have are removed.  The
    legacy rules of iptables in both cases.  Its status is 1 when something could not be put back: an
    iptables restore that fails, or a table nft refuses that no iptables record holds."""
    d = shlex.quote(directory)
    ruleset = f"{d}/ruleset.nft"
    nft_restores = "".join(f"[ ! -f {d}/{tool}-nft.rules ] || {tool}-nft-restore -c < {d}/{tool}-nft.rules || rc=1; "
                           for tool in _IPTABLES_TOOLS)
    legacy_restores = "".join(f"[ ! -f {d}/{tool}-legacy.rules ] || {tool}-legacy-restore -c < {d}/{tool}-legacy.rules "
                              f"|| rc=1; " for tool in _IPTABLES_TOOLS)
    # A table nft refuses that an iptables record holds was made again by iptables-nft-restore, with
    # every default chain of its table: those the table did not have (an empty OUTPUT) go.
    extra_chains = ("nft list table \"$family\" \"$table\" 2>/dev/null | awk '$1 == \"chain\" {print $2}' | "
                    "while read -r chain; do awk -v c=\"$chain\" '$1 == \"chain\" && $2 == c {found = 1} "
                    "END {exit !found}' \"$f\" || nft delete chain \"$family\" \"$table\" \"$chain\" 2>/dev/null; done")
    tables = (f"for f in {d}/tables/*; do [ -f \"$f\" ] || continue; nft -f \"$f\" 2>/dev/null && continue; "
              "read -r _ family table < \"$f\"; "
              "case $family in ip) record=iptables-nft;; ip6) record=ip6tables-nft;; *) record=none;; esac; "
              f"if grep -qx \"\\*$table\" {d}/$record.rules 2>/dev/null; then {extra_chains}; else rc=1; fi; done; ")
    return (f"( [ -d {d} ] || exit 0; rc=0; "
            f"if [ -f {ruleset} ] && nft -f {ruleset} 2>/dev/null; then :; else "
            f"[ ! -f {ruleset} ] || nft flush ruleset || rc=1; "
            f"{nft_restores}{tables}fi; "
            f"{legacy_restores}"
            f"rm -rf {d}; exit $rc )")


def save_firewall(net_scheme: NetScheme0, machine: str, step: int = 1, directory: str = SAVED_FIREWALL_DIR) -> None:
    """Record the firewall of *machine*, nftables and iptables (both engines), for restore_firewall()
    (call it from the save() state).  Record it only on a machine whose ruleset the lab empties at
    start: under Docker a container also holds the nat table of Docker's embedded DNS, which would
    come back pointing at the port of the old container."""
    net_scheme.cmd(machine, save_firewall_cmd(directory), step=step)


def restore_firewall(net_scheme: NetScheme0, machine: str, step: int = 1, directory: str = SAVED_FIREWALL_DIR) -> None:
    """Load again on *machine* the firewall save_firewall() recorded, in place of the one the lab has
    just made, then remove the record (call it from restore(), on a step after the one that redoes
    the configuration of the lab).  A machine without a record is left as the lab made it."""
    net_scheme.cmd(machine, restore_firewall_cmd(directory), step=step)
