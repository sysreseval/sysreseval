"""The Debian packaging (debian/, packaging/, scripts/build-deb.sh) stays consistent with the code:
the dependencies of control, the files of the install list, the version of the changelog."""
import os
import re
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from SRE import params

ROOT = Path(__file__).parent.parent
DEBIAN = ROOT / 'debian'
CONTROL = (DEBIAN / 'control').read_text()

# top-level modules imported by src/ (src/tools excepted: optional cloud clients) → Debian packages
IMPORT_TO_PACKAGE = {
    'Kathara': 'python3-kathara', 'PySide6': 'python3-pyside6.qtcore', 'cryptography': 'python3-cryptography',
    'docker': 'python3-docker', 'fpdf': 'python3-fpdf', 'graphviz': 'python3-graphviz',
    'markdown': 'python3-markdown', 'msgpack': 'python3-msgpack', 'netaddr': 'python3-netaddr',
    'odf': 'python3-odf', 'urllib3': 'python3-urllib3', 'zstandard': 'python3-zstandard',
    'aiohttp': 'python3-aiohttp', 'aiohttp_jinja2': 'python3-aiohttp-jinja2', 'jinja2': 'python3-jinja2',
    'ldap3': 'python3-ldap3', 'pymysql': 'python3-pymysql', 'yarl': 'python3-yarl',
}
LOCAL_MODULES = {'SRE', 'sysreseval', 'sreweb'} | {p.stem for p in (ROOT / 'lib').glob('*.py')}
# the Python code of each binary package: what src/ holds, minus the web front-end (sysreseval-web
# ships src/sreweb: its agent subpackage imports SRE, which sysreseval-agent depends on)
PACKAGE_SOURCES = {'sysreseval': ('src', ('tools', 'sreweb')), 'sysreseval-web': ('src/sreweb', ())}


def _imported_modules(subtree='src', excluded=('tools', 'sreweb')):
    found = set()
    for path in (ROOT / subtree).rglob('*.py'):
        if set(excluded) & set(path.relative_to(ROOT / subtree).parts):
            continue
        for m in re.finditer(r'^(?:from|import)\s+([A-Za-z_][A-Za-z0-9_]*)', path.read_text(), re.M):
            found.add(m.group(1))
    return found - set(sys.stdlib_module_names) - LOCAL_MODULES


def _pyside6_modules(subtree: str) -> set:
    """The PySide6 submodules (QtCore, QtTest…) imported by the Python files of a subtree."""
    found = set()
    for path in (ROOT / subtree).rglob('*.py'):
        found |= set(re.findall(r'from PySide6\.(Qt\w+) import', path.read_text()))
    return found


def _stanza(package: str) -> str:
    return CONTROL.split(f'Package: {package}\n', 1)[1].split('\nPackage: ', 1)[0]


class TestControl:
    @pytest.mark.parametrize('package', sorted(PACKAGE_SOURCES))
    def test_every_third_party_import_has_a_package(self, package):
        subtree, excluded = PACKAGE_SOURCES[package]
        modules = _imported_modules(subtree, excluded)
        unknown = modules - set(IMPORT_TO_PACKAGE)
        assert not unknown, f"imports without a Debian package in tests/test_packaging.py: {sorted(unknown)}"
        stanza = _stanza(package)
        for module in modules:
            assert IMPORT_TO_PACKAGE[module] in stanza, (package, module)

    def test_pyside6_modules(self):
        """Debian ships one package per Qt module (python3-pyside6.qtcore, .qttest…) where pip's
        PySide6 has them all: a new `from PySide6.QtX` passes `make tests` in the venv and breaks
        the package build, whose unit tests only have the `<!nocheck>` Build-Depends (QtTest of
        tests/test_gui_form_question.py: no packages for 0.17.0 and 0.18.0).  The modules of src/
        are runtime dependencies of sysreseval; those of src/ and tests/ are Build-Depends."""
        source = CONTROL.split('\nPackage: ', 1)[0]
        runtime = _pyside6_modules('src')
        for qt in runtime:
            assert f'python3-pyside6.{qt.lower()},' in _stanza('sysreseval'), qt
        for qt in runtime | _pyside6_modules('tests'):
            assert f'python3-pyside6.{qt.lower()} <!nocheck>' in source, qt

    def test_kathara_requirements_are_mapped(self):
        """packaging/kathara: the requirements kept by the patch all exist as python3-* packages."""
        patch = (ROOT / 'packaging' / 'kathara' / 'debian' / 'patches' / '01-debian-dependencies.patch').read_text()
        kept = re.findall(r'^[ +]\s+"([a-z0-9]+)["<>=]', patch, re.M)       # context and added lines
        assert set(kept) == {'binaryornot', 'docker', 'requests', 'pyroute2', 'rich', 'fs', 'chardet'}
        removed = re.findall(r'^-\s+"([a-z0-9-]+)', patch, re.M)
        assert {'kubernetes', 'setuptools', 'libtmux', 'appscript', 'pypiwin32', 'windows-curses'} <= set(removed)


SBIN_LAUNCHERS = {'sre': 'sysreseval', 'sre-web': 'sysreseval-web', 'sre-web-tool': 'sysreseval-web',
                  'sre-agent': 'sysreseval-agent'}


class TestFiles:
    @pytest.mark.parametrize('install', sorted(p.name for p in DEBIAN.glob('*.install')))
    def test_install_sources_exist(self, install):
        for line in (DEBIAN / install).read_text().splitlines():
            src = line.split()[0]
            if src.startswith('debian/build/'):
                continue        # built by debian/rules
            matches = list(ROOT.glob(src)) if '*' in src else [ROOT / src]
            assert matches and all(m.exists() for m in matches), src

    def test_launchers_name_existing_scripts(self):
        for launcher in (DEBIAN / 'launchers').iterdir():
            text = launcher.read_text()
            target = re.search(r'/usr/lib/sysreseval/(\S+\.py)', text).group(1)
            assert (ROOT / 'src' / target).is_file(), launcher.name
            package = SBIN_LAUNCHERS.get(launcher.name, 'sysreseval')
            bindir = 'sbin' if launcher.name in SBIN_LAUNCHERS else 'bin'
            assert f'[usr/{bindir}/{launcher.name}]' in (DEBIAN / f'{package}.lintian-overrides').read_text(), \
                launcher.name
            install = (DEBIAN / f'{package}.install').read_text()
            assert f'debian/launchers/{launcher.name} usr/{bindir}/' in install, launcher.name

    def test_units_of_the_web_packages(self):
        """Neither enabled nor started by the package, and restarted by an upgrade when they run.
        Seen on a Debian 13 host: with `--no-enable --no-start` alone, debhelper (13.24) stops
        the unit in the preinst of an upgrade and has nothing start it again; the agent stayed
        down until the next boot.  `--restart-after-upgrade` makes it a try-restart in the
        postinst instead (a unit that does not run stays stopped), and no stop before."""
        rules = (DEBIAN / 'rules').read_text()
        for package, unit in (('sysreseval-web', 'sysreseval-web'), ('sysreseval-agent', 'sysreseval-agent')):
            text = (DEBIAN / f'{package}.{unit}.service').read_text()
            assert f'ExecStart=/usr/sbin/{unit.replace("sysreseval-", "sre-")}' in text
            assert f'\tdh_installsystemd -p {package} --name={unit} --no-enable --no-start --restart-after-upgrade\n' in rules
        # the preload of the images is a one-shot unit: an upgrade must not run it again
        assert '\tdh_installsystemd -p sysreseval --name=sysreseval-preload-images --no-enable --no-start\n' in rules
        assert 'Depends: ${misc:Depends},\n         sysreseval (>= ${source:Version}),' in _stanza('sysreseval-agent')

    def test_agent_units_stop_before_the_network_file_systems(self):
        """When the machine halts the agent closes the web projects by running sre: in both
        layouts its unit is ordered after remote-fs.target (stopped before the unmounts), and the
        checkout one, which runs from /opt/sre, keeps that mount until it has stopped.  Without
        the ordering systemd tried to unmount /opt/sre while the agent was closing a project:
        the unmount failed (busy), the network went down with the NFS mount still there and the
        machine never powered off (seen on the pool hosts, reproduced on z07 on 2026-11-11)."""
        checkout = (ROOT / 'scripts' / 'etc' / 'sre-agent.service').read_text()
        packaged = (DEBIAN / 'sysreseval-agent.sysreseval-agent.service').read_text()
        for text in (checkout, packaged):
            after = re.search(r'^After=(.*)$', text, re.M).group(1).split()
            assert {'network-online.target', 'docker.service', 'remote-fs.target'} <= set(after)
        assert re.search(r'^RequiresMountsFor=/opt/sre$', checkout, re.M)

    def test_wipe_at_shutdown_unit(self):
        """`sre wipe` when the machine halts: an ExecStop of a unit that stays active, stopped
        after the agents and before Docker and the unmounts; ordering only, since a Requires
        would wipe the projects at every restart of Docker."""
        text = (ROOT / 'scripts' / 'etc' / 'sre-wipe-at-shutdown.service').read_text()
        directives = dict(line.split('=', 1) for line in text.splitlines() if '=' in line and not line.startswith('#'))
        assert directives['Type'] == 'oneshot' and directives['RemainAfterExit'] == 'yes'
        assert directives['ExecStop'] == '/opt/sre/sbin/sre wipe'
        assert {'docker.service', 'remote-fs.target'} <= set(directives['After'].split())
        assert set(directives['Before'].split()) == {'sre-agent.service', 'sysreseval-agent.service'}
        assert directives['RequiresMountsFor'] == '/opt/sre'
        assert not {'Requires', 'BindsTo', 'PartOf'} & set(directives)
        install = (ROOT / 'scripts' / 'install.sh').read_text()
        assert 'install_templated "$ETC_DIR/sre-wipe-at-shutdown.service"' in install

    def test_sudoers_rule_names_the_fhs_paths(self):
        text = (DEBIAN / 'sysreseval.sudoers').read_text()
        assert 'Defaults!/usr/sbin/sre env_keep' in text and 'NOPASSWD: /usr/sbin/sre --user *' in text

    def test_set_param_rewrites_a_line(self, tmp_path):
        f = tmp_path / 'params.py'
        f.write_text('a = 1\ninstall_layout = "checkout"   # comment\nb = 2\n')
        subprocess.run([str(DEBIAN / 'set-param'), str(f), 'install_layout', '"fhs"'], check=True)
        assert f.read_text() == 'a = 1\ninstall_layout = "fhs"\nb = 2\n'
        assert subprocess.run([str(DEBIAN / 'set-param'), str(f), 'missing', '1'], capture_output=True).returncode == 1

    def test_set_param_lines_exist_in_params(self):
        text = (ROOT / 'src' / 'SRE' / 'params.py').read_text()
        for name in re.findall(r'debian/set-param \$\(PARAMS\) (\w+)', (DEBIAN / 'rules').read_text()):
            assert len(re.findall(rf'^{name} = ', text, re.M)) == 1, name

    def test_changelog_has_an_entry_for_sre_version(self):
        """A bump of params.sre_version comes with a changelog entry (scripts/build-deb.sh adds the
        entry of the build on top, so any entry counts)."""
        versions = re.findall(r'^sysreseval \(([^)]+)\)', (DEBIAN / 'changelog').read_text(), re.M)
        assert params.sre_version in {v.rsplit('-', 1)[0] for v in versions}, versions

    def test_kathara_pin(self):
        text = (ROOT / 'packaging' / 'kathara' / 'pin.sh').read_text()
        assert re.search(r'^KATHARA_COMMIT=[0-9a-f]{40}$', text, re.M)
        assert re.search(r'^KATHARA_DATE=\d{8}', text, re.M)
        changelog = (ROOT / 'packaging' / 'kathara' / 'debian' / 'changelog').read_text()
        sha = re.search(r'^KATHARA_COMMIT=([0-9a-f]{7})', text, re.M).group(1)
        date = re.search(r'^KATHARA_DATE=(\d{8})', text, re.M).group(1)
        assert changelog.startswith(f'kathara (3.8.3+git{date}.{sha}-1)')

    @pytest.mark.parametrize('script', ['scripts/build-deb.sh', 'scripts/network-plugin.sh', 'scripts/podman-setup.sh',
                                        'scripts/vde-switch-build.sh', 'scripts/install.sh',
                                        'scripts/kvm-setup.sh', 'scripts/kvm-vm.sh', 'scripts/kvm-image-build.sh',
                                        'scripts/etc/kvm-guest/sre-kvm-boot', 'scripts/etc/kvm-guest/sre-kvm-clean',
                                        'scripts/etc/kvm-guest/sre-kvm-provision',
                                        'scripts/release.sh',
                                        'scripts/apt-repo.sh', 'debian/sysreseval.postinst', 'debian/sysreseval-agent.postinst',
                                        'debian/sysreseval.postrm', 'debian/sysreseval-podman.postinst',
                                        'debian/sysreseval-podman.postrm', 'debian/set-param'])
    def test_shell_syntax(self, script):
        subprocess.run(['bash', '-n', str(ROOT / script)], check=True)


class TestVirtualMachineOfTheKvmEngine:
    """The kathara-kvm engine on a host: three scripts of a checkout (not packaged yet) and the
    files put in the image of its virtual machine.  What they do is checked on a real host
    (`make kvm-tests`); here, that they hold together."""
    SETUP = (ROOT / 'scripts' / 'kvm-setup.sh').read_text()
    VM = (ROOT / 'scripts' / 'kvm-vm.sh').read_text()
    BUILD = (ROOT / 'scripts' / 'kvm-image-build.sh').read_text()
    GUEST = ROOT / 'scripts' / 'etc' / 'kvm-guest'

    @pytest.mark.parametrize('script', ['kvm-setup.sh', 'kvm-image-build.sh'])
    def test_help(self, script):
        result = subprocess.run([str(ROOT / 'scripts' / script), '--help'], capture_output=True, text=True)
        assert result.returncode == 0 and result.stdout.rstrip().endswith(f"usage: {script}")
        assert 'kathara-kvm' in result.stdout and 'set -e' not in result.stdout

    def test_the_scripts_are_run_by_their_path(self):
        for script in ('scripts/kvm-setup.sh', 'scripts/kvm-vm.sh', 'scripts/kvm-image-build.sh',
                       'scripts/etc/kvm-guest/sre-kvm-boot', 'scripts/etc/kvm-guest/sre-kvm-clean',
                       'scripts/etc/kvm-guest/sre-kvm-provision'):
            assert os.access(ROOT / script, os.X_OK), script

    def test_the_units_run_what_the_helper_knows(self):
        """Each `kvm-vm.sh <word>` a unit of the set-up runs is a case of that script."""
        asked = set(re.findall(r'\$vm ([a-z-]+)', self.SETUP))
        known = set(re.findall(r'^([a-z-]+)\)$', self.VM, re.M))
        assert asked == {'prepare', 'release', 'files', 'net', 'run', 'state', 'stop', 'ended', 'wait-socket',
                         'part-failed'}
        assert asked <= known and 'modules' in known, asked - known
        assert '"$VM" modules' in self.BUILD and '"$VM" release' in self.BUILD

    def test_the_units_that_stop_projects_stop_before_the_relay_too(self):
        """The web agent and the wipe at shutdown are ordered after the virtual machine, its
        socket AND its relay: at a shutdown systemd stops them first.  Without the relay in the
        list it was stopped at the same instant as the agent (a real reboot: the project of the
        machine was never closed, and `sre wipe` waited seven minutes for a daemon nothing
        served any more)."""
        assert "'After=sre-kvm-docker.socket sre-kvm-relay.service sre-kvm.service'" in self.SETUP
        assert self.SETUP.count('10-sre-kvm.conf') == 1
        assert ': "${KVM_ORDERED_UNITS=sre-agent.service sysreseval-agent.service sre-wipe-at-shutdown.service}"' in self.SETUP

    def test_the_account_of_the_machine_must_enter_the_shared_directory(self):
        """It serves that directory to the guest, and a home directory as `useradd` makes it
        (`/home/sre` of an account created by hand) is closed to the other accounts: said by
        the set-up, not by a virtual machine that cannot start its file daemon."""
        assert 'runuser -u "$user" -- test -r "$shared" -a -x "$shared"' in self.SETUP
        assert 'cannot enter $shared (sre_user_public_dir of params.py)' in self.SETUP and 'chmod 755 $shared' in self.SETUP

    def test_what_the_helper_reads_is_written_by_the_setup(self):
        read = set(re.findall(r'\$\{?(KVM_[A-Z_]+)', self.VM)) | set(re.findall(r'\$\{?(KVM_[A-Z_]+)', self.BUILD))
        written = set(re.findall(r'"(KVM_[A-Z_]+)=', self.SETUP))
        assert read - {'KVM_IMAGE_TIMEOUT'} <= written, read - written

    def test_the_units_of_the_host(self):
        units = set(re.findall(r'\$UNIT_DIR/(sre-kvm[a-z-]*\.(?:socket|service))', self.SETUP))
        assert units == {'sre-kvm-docker.socket', 'sre-kvm-relay.service', 'sre-kvm-prepare.service',
                         'sre-kvm-files.service', 'sre-kvm-net.service', 'sre-kvm.service', 'sre-kvm-display.service'}
        # the relay only wants the machine (a machine that cannot start must not keep the socket
        # from being served), ends with it, and neither has a start limit
        assert "'Wants=sre-kvm.service' 'After=sre-kvm.service' 'StartLimitIntervalSec=0'" in self.SETUP
        assert "'TriggerLimitIntervalSec=0'" in self.SETUP and '--state $state' in self.SETUP
        assert self.SETUP.count("'StopWhenUnneeded=yes'") == 4
        # where the web agent measures the machine: a socket of the relay itself (never one of
        # systemd, whose first connection would start the machine), in the directory the helper
        # makes for the sockets of the machine, which is the account's alone
        assert '--observe unix:$observe"' in self.SETUP and 'observe="$(param kvm_observe_socket)"' in self.SETUP
        assert 'RUN="$(dirname "$KVM_STATE")/vm"' in self.VM and 'install -d -m 0700 -o "$KVM_USER" -g "$KVM_USER" "$RUN"' in self.VM
        assert os.path.dirname(params.kvm_observe_socket) == os.path.dirname(params.kvm_state_file) + '/vm'
        assert self.SETUP.count('ListenStream=') == 1
        # the socket of the daemon: the group of the commands of SRE, nobody else
        assert "'SocketMode=0660' 'SocketUser=root' \"SocketGroup=$cli_gid\"" in self.SETUP

    def test_the_network_of_the_machine_does_not_lead_to_the_loopback_of_the_host(self):
        assert 'exec passt --foreground' in self.VM and '--no-map-gw' in self.VM
        # ...but the guest must resolve names on a host whose resolver is on the loopback
        # (systemd-resolved): passt carries the DNS queries sent to one address, and only those
        assert '--dns-forward "$KVM_GUEST_DNS" --dns "$KVM_GUEST_DNS" --dns-host "$resolver"' in self.VM
        assert ': "${KVM_GUEST_DNS:=${KVM_GUEST_GATEWAY%.*}.3}"' in self.SETUP
        assert '-netdev user' not in self.VM, "QEMU's own network maps the gateway to the loopback of the host"

    def test_the_socket_of_passt_is_where_its_apparmor_profile_lets_it_be(self):
        """Debian's profile of passt allows a socket under /tmp or in a home directory only (seen
        on a host with AppArmor on: `apparmor="DENIED" operation="mknod" profile="passt"
        name="/run/sre-kvm/vm/net.sock"`), and has no site file."""
        assert 'NET_DIR_PATTERN="/tmp/sre-kvm.' in self.VM and 'mktemp -d "$NET_DIR_PATTERN"' in self.VM
        assert '--socket "$(readlink "$RUN/net")/net.sock"' in self.VM
        assert 'addr.path=$RUN/net/net.sock' in self.VM and 'wait-socket $run_dir/vm/net/net.sock' in self.SETUP
        assert '--socket "$RUN/' not in self.VM

    def test_a_part_that_cannot_start_says_so(self):
        """The file daemon and the network are started before the machine: when one fails the
        machine never starts, and nothing else would tell why nor stop the other parts."""
        for part in ('files', 'net'):
            assert f'"ExecStopPost=+$vm part-failed {part}"' in self.SETUP
        failed = self.VM.split('\npart-failed)\n')[1].split('\nended)\n')[0]
        assert 'state failed "$what"' in failed and 'systemctl --no-block stop sre-kvm-prepare.service' in failed
        assert '"${SERVICE_RESULT:-success}" != success' in failed
        # only for a machine that is being started (a part that dies under a running machine
        # must not take the projects down; and the first reason stays), and the wait for a
        # socket does not outlive the program that makes it
        assert '= starting ]; then' in failed and failed.index('= starting ]') < failed.index('state failed')
        waiting = self.VM.split('\nwait-socket)\n')[1].split('\n    ;;\n')[0]
        assert '! kill -0 "$MAINPID"' in waiting

    @pytest.mark.parametrize('resolv, resolver', [
        ('nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n', '127.0.0.53'),
        ('domain example.org\nnameserver 10.0.0.1\nnameserver 10.0.0.2\n', '10.0.0.1'),
        ('# nameserver 9.9.9.9\nnameserver fd17::3\nnameserver 192.0.2.7\n', '192.0.2.7'),
        ('nameserver fd17::3\n', ''), ('', ''),
    ])
    def test_the_resolver_of_the_host_named_to_passt(self, tmp_path, resolv, resolver):
        """The first IPv4 name server of the host's resolv.conf (the machine has IPv4 only)."""
        program = re.search(r'resolver="\$\(awk \'(.*?)\' /etc/resolv.conf', self.VM).group(1)
        (tmp_path / 'resolv.conf').write_text(resolv)
        found = subprocess.run(['awk', program, str(tmp_path / 'resolv.conf')], capture_output=True, text=True, check=True)
        assert found.stdout.strip() == resolver

    def test_the_files_of_the_guest(self):
        shipped = sorted(path.name for path in self.GUEST.iterdir())
        assert shipped == ['sre-kvm-api.service', 'sre-kvm-boot', 'sre-kvm-boot.service', 'sre-kvm-clean',
                           'sre-kvm-clean.service', 'sre-kvm-display.service', 'sre-kvm-memory',
                           'sre-kvm-memory.service', 'sre-kvm-provision']
        for name in shipped:        # each one checked, and put in the image, by the build
            assert name in self.BUILD.split('# ---- is there anything to do?')[0], name
            assert name in self.BUILD.split("echo 'write_files:'")[1], name
        provision = (self.GUEST / 'sre-kvm-provision').read_text()
        for unit in (name for name in shipped if name.endswith('.service')):
            assert unit in provision, f"{unit} is not enabled in the image"
        assert 'put "$RELAY" /usr/local/sbin/sre-kvm-relay' in self.BUILD
        for unit in ('sre-kvm-api.service', 'sre-kvm-display.service'):
            assert '/usr/local/sbin/sre-kvm-relay' in (self.GUEST / unit).read_text()

    def test_no_ordering_cycle_in_the_guest(self):
        """A service ordered before a socket unit comes before every service: systemd then drops
        the socket of Docker (seen on the first image)."""
        boot = (self.GUEST / 'sre-kvm-boot.service').read_text()
        before = re.search(r'^Before=(.*)$', boot, re.M).group(1).split()
        assert before == ['docker.service', 'containerd.service']

    def test_the_guest_is_told_the_same_things_by_both_sides(self):
        """The configuration disk the set-up writes and the boot script that reads it."""
        boot = (self.GUEST / 'sre-kvm-boot').read_text()
        written = set(re.findall(r'(SRE_KVM_[A-Z_]+)=%s', self.SETUP))
        read = set(re.findall(r'\$\{?(SRE_KVM_[A-Z_]+)', boot))
        assert written == read == {'SRE_KVM_TOKEN', 'SRE_KVM_SHARED', 'SRE_KVM_HOST_IP', 'SRE_KVM_API_PORT',
                                   'SRE_KVM_DISPLAY_PORT', 'SRE_KVM_DISPLAY_PORTS', 'SRE_KVM_SPARE_MB',
                                   'SRE_KVM_CACHE_MB'}
        for serial in ('sredata', 'sreconf'):
            assert f'serial={serial}' in self.VM and f'virtio-{serial}' in boot
        assert 'tag=srehome' in self.VM and 'virtiofs srehome' in boot

    def test_one_network_card_for_the_build_and_for_the_machine(self):
        """The guest's network configuration, written at the build, names the card by its address."""
        mac = re.search(r'^NIC_MAC=(\S+)', self.BUILD, re.M).group(1)
        assert f'mac={mac}' in self.VM

    def test_the_image_is_pinned(self):
        assert re.search(r'^DEBIAN_SHA512=[0-9a-f]{128}$', self.BUILD, re.M)
        assert 'sha512sum' in self.BUILD and 'curl -fsSL' in self.BUILD

    def test_the_memory_of_the_machine_is_one_figure(self):
        """The set-up gives the machine what `kvm_memory_of_host()` says, and the web agent tells
        the portal the same: a parameter left to follow the host is computed in one place."""
        assert 'print(params.kvm_memory_of_host())' in self.SETUP
        assert 'memory="$(param kvm_memory_mb)"' not in self.SETUP
        assert '"KVM_MEMORY_MB=$memory"' in self.SETUP
        agent = (ROOT / 'src' / 'sreweb' / 'agent' / 'app.py').read_text()
        assert 'params.kvm_memory_of_host()' in agent and 'params.kvm_memory_mb' not in agent

    def test_the_makefile(self):
        makefile = (ROOT / 'Makefile').read_text()
        assert 'kvm-setup:\n\t@$(ROOT_DIR)/scripts/kvm-setup.sh' in makefile
        assert 'kvm-image:\n\t@FORCE="$(FORCE)" $(ROOT_DIR)/scripts/kvm-image-build.sh' in makefile
        assert 'kvm-tests:' in makefile and 'tests/test_kvm_lifecycle.py' in makefile


class TestADockerDaemonTheLabsReach:
    """On a host whose engines need no root, `sre` gives root up before the code of a lab runs
    (`root_only_at_entry` of params.py) and keeps the group `docker_gid`.  Where a Docker daemon
    of the host answers that group, the code of a lab still has root for the asking: the two
    set-up scripts end by saying so, having asked with the ids the lab runs with."""
    SCRIPTS = {'podman-setup.sh': '\necho "The Podman engine is ready', 'kvm-setup.sh': None}
    START = '# What sre runs the code of a lab as once it has given root up'

    def check_of(self, script: str) -> str:
        text = (ROOT / 'scripts' / script).read_text()
        assert text.count(self.START) == 1
        check = self.START + text.split(self.START, 1)[1]
        end = self.SCRIPTS[script]
        return check if end is None else check.split(end, 1)[0]

    def run(self, script, tmp_path, answers: bool, daemon: bool = True):
        """The check of *script*, run with the helpers of the script replaced: the lines it
        printed (`setpriv` notes what it was asked and answers as *answers* says)."""
        if daemon:      # (bound by a relative name: the path of a test directory is too long for a socket)
            here = os.getcwd()
            os.chdir(tmp_path)
            try:
                listener = socket.socket(socket.AF_UNIX)
                listener.bind('docker.sock')
            finally:
                os.chdir(here)
        prelude = '\n'.join([
            'set -e',
            f'param() {{ case "$1" in docker_socket_path) echo {tmp_path}/docker.sock;; sre_user) echo sre;; esac; }}',
            'note() { echo "NOTE: $*"; }', 'say() { echo "say: $*"; }', 'getent() { echo "docker:x:988:"; }',
            f'setpriv() {{ echo "setpriv $*"; return {0 if answers else 1}; }}',
            'user=sre; cli_gid=988; gid=1100', ''])
        result = subprocess.run(['bash', '-c', prelude + self.check_of(script)], capture_output=True, text=True)
        if daemon:
            listener.close()
        assert result.returncode == 0, result.stderr
        return result.stdout.splitlines()

    @pytest.mark.parametrize('script', SCRIPTS)
    def test_asked_with_the_ids_a_lab_runs_with(self, script):
        """The account, the group the drop keeps, and no other group (the account may be in the
        docker group, which the command does not keep; the group may be the docker one, which
        the account is not in)."""
        check = self.check_of(script)
        assert '--regid "$cli_gid" --clear-groups test -w "$docker_socket"' in check
        assert 'docker_socket="$(param docker_socket_path)"' in check
        account = '"$user"' if script == 'podman-setup.sh' else '"$lab_user"'
        assert f'setpriv --reuid {account} ' in check
        source = (ROOT / 'scripts' / script).read_text()
        assert 'cli_gid="$(param docker_gid)"' in source.split(self.START, 1)[0]

    @pytest.mark.parametrize('script', SCRIPTS)
    def test_a_daemon_that_answers_is_told_with_what_to_do(self, script, tmp_path):
        lines = self.run(script, tmp_path, answers=True)
        asked = [line for line in lines if line.startswith('setpriv ')]
        assert asked == [f'setpriv --reuid sre --regid 988 --clear-groups test -w {tmp_path}/docker.sock']
        notes = [line for line in lines if line.startswith('NOTE: ')]
        assert len(notes) == 2
        assert 'root_only_at_entry of params.py' in notes[0] and '(sre, group docker)' in notes[0]
        assert 'protects nothing on this host' in notes[0]
        for remedy in ('remove Docker', 'disable docker.service and docker.socket', 'set docker_gid to'):
            assert remedy in notes[1], remedy
        assert 'images_from_other_stores' in notes[1] and '--from-other-stores' in notes[1]

    @pytest.mark.parametrize('script', SCRIPTS)
    @pytest.mark.parametrize('daemon', [True, False])
    def test_nothing_is_noted_otherwise(self, script, tmp_path, daemon):
        """A daemon that does not answer those ids, or no daemon: the host is as it should be."""
        lines = self.run(script, tmp_path, answers=False, daemon=daemon)
        assert not any(line.startswith('NOTE: ') for line in lines)
        if not daemon:
            assert not any(line.startswith('setpriv ') for line in lines)

    def test_the_parameters_the_notes_name_exist(self):
        assert params.root_only_at_entry is True or params.root_only_at_entry is False
        for name in ('images_from_other_stores', 'docker_socket_path', 'docker_gid', 'sre_user'):
            assert hasattr(params, name), name


class TestHostWithoutDocker:
    """A host may run the Podman engine and have no Docker at all: the units start there, the
    package sysreseval-podman brings what the engine needs without bringing Docker, and the
    setup script works from a checkout and from the package."""
    SETUP = (ROOT / 'scripts' / 'podman-setup.sh').read_text()
    RULES = (DEBIAN / 'rules').read_text()

    @pytest.mark.parametrize('unit', ['scripts/etc/sre-agent.service', 'debian/sysreseval-agent.sysreseval-agent.service',
                                      'debian/sysreseval.sysreseval-preload-images.service'])
    def test_units_want_docker_and_do_not_require_it(self, unit):
        """Requires= would keep the unit from starting where docker.service does not exist; the
        order after Docker stays for the hosts that have it."""
        text = (ROOT / unit).read_text()
        lines = [line for line in text.splitlines() if not line.startswith('#')]
        assert 'Wants=docker.service' in lines
        assert not any(line.startswith(('Requires=', 'BindsTo=')) and 'docker' in line for line in lines)
        assert 'docker.service' in re.search(r'^After=(.*)$', text, re.M).group(1).split()

    @pytest.mark.parametrize('unit', ['scripts/etc/sre-agent.service', 'debian/sysreseval-agent.sysreseval-agent.service'])
    def test_the_socket_of_docker_is_optional_for_the_agent(self, unit):
        """A path of ReadWritePaths= that does not exist stops the start of the unit, unless it
        has a leading dash."""
        paths = re.search(r'^ReadWritePaths=(.*)$', (ROOT / unit).read_text(), re.M).group(1).split()
        assert '-/var/run/docker.sock' in paths and '/var/run/docker.sock' not in paths

    def test_docker_and_kathara_are_alternatives_to_podman(self):
        """A plain `apt install sysreseval` still brings Docker (the first alternative); with
        sysreseval-podman none of them is installed.  The package itself is named among the
        alternatives, not only podman, which it depends on: the apt of trixie resolves the
        dependencies of the first package named before it looks at those of the next one, and
        installed Docker beside sysreseval-podman when sysreseval came first (forky's did not).
        A package named on the command line is marked before any dependency is resolved."""
        stanza = _stanza('sysreseval')
        for line in ('docker.io | docker-ce | podman | sysreseval-podman,',
                     'docker-cli | docker-ce-cli | podman | sysreseval-podman,',
                     'python3-docker | podman | sysreseval-podman,', 'python3-kathara | podman | sysreseval-podman,'):
            assert f'\n         {line}\n' in stanza, line
        # the unfavourable order is the one the installation test uses
        scenario = (ROOT / 'scripts' / 'build-deb.sh').read_text().split('test_podman_main() {', 1)[1]
        assert scenario.index('sysreseval_*.deb') < scenario.index('sysreseval-podman_*.deb')

    def test_the_podman_package(self):
        stanza = _stanza('sysreseval-podman')
        assert stanza.startswith('Architecture: any\n')        # it ships a compiled program
        depends = [d.strip() for d in stanza.split('Depends:', 1)[1].split('\nDescription:', 1)[0].split(',')]
        assert {'podman', 'uidmap', 'vdeplug', 'passt', 'catatonit', 'dbus-user-session',
                'sysreseval (= ${binary:Version})', '${shlibs:Depends}'} <= set(depends)
        assert not any('docker' in d or 'kathara' in d for d in depends)

    def test_the_switch_is_built_from_the_vendored_archive(self):
        """A package build has no network: scripts/build-deb.sh fetches the archive on the host
        and puts it in the sources, debian/rules builds from it (still checked against the
        SHA-256 pinned in the build script of the switch)."""
        build_deb = (ROOT / 'scripts' / 'build-deb.sh').read_text()
        assert 'scripts/vde-switch-build.sh" --fetch "$sources/vde-2.tar.gz"' in build_deb
        assert 'arcname=f"{prefix}/vendor/vde-2.tar.gz"' in build_deb
        assert 'VDE_ARCHIVE = vendor/vde-2.tar.gz' in self.RULES
        assert 'VDE_ARCHIVE=$(CURDIR)/$(VDE_ARCHIVE)' in self.RULES and 'scripts/vde-switch-build.sh' in self.RULES
        assert re.search(r'^\s+cmake,$', CONTROL.split('\nPackage: ', 1)[0], re.M)
        script = (ROOT / 'scripts' / 'vde-switch-build.sh').read_text()
        assert 'checked "$VDE_ARCHIVE"' in script and re.search(r'VDE_SHA256:=[0-9a-f]{64}\}', script)

    def test_the_package_puts_the_files_where_the_code_expects_them(self):
        assert (DEBIAN / 'sysreseval-podman.install').read_text() == 'debian/build/sre-vde-switch usr/lib/sysreseval/bin/\n'
        assert 'scripts/podman-setup.sh $(PODMAN)/usr/sbin/sysreseval-podman-setup' in self.RULES
        assert 'scripts/etc/sre-podman.conf $(PODMAN)/usr/lib/sysctl.d/60-sysreseval-podman.conf' in self.RULES
        # the setup script reads the sysctl file of the package, the parameters name its command
        assert 'keys_conf=/usr/lib/sysctl.d/60-sysreseval-podman.conf' in self.SETUP
        # the kernel modules a rootless machine cannot load (BBR): the same file in both layouts
        assert ('scripts/etc/sre-podman-modules.conf $(PODMAN)/usr/lib/modules-load.d/sysreseval-podman.conf'
                in self.RULES)
        assert 'modules_conf=/usr/lib/modules-load.d/sysreseval-podman.conf' in self.SETUP
        assert 'modules_source="$ROOT/scripts/etc/sre-podman-modules.conf"' in self.SETUP
        modules = (ROOT / 'scripts' / 'etc' / 'sre-podman-modules.conf').read_text()
        assert [line for line in modules.splitlines() if not line.startswith('#')] == ['tcp_bbr']
        source = (ROOT / 'src' / 'SRE' / 'params.py').read_text()
        assert '`sysreseval-podman-setup`' in source and 'vde_switch_program = main_sre_dir + "/bin/sre-vde-switch"' in source
        assert '[usr/sbin/sysreseval-podman-setup]' in (DEBIAN / 'sysreseval-podman.lintian-overrides').read_text()

    def test_the_setup_script_knows_both_layouts(self):
        assert '[ -f "$ROOT/src/SRE/params.py" ]' in self.SETUP and '/usr/lib/sysreseval' in self.SETUP
        result = subprocess.run([str(ROOT / 'scripts' / 'podman-setup.sh'), '--help'], capture_output=True, text=True)
        assert result.returncode == 0 and 'sysreseval-podman-setup' in result.stdout and 'make podman-setup' in result.stdout
        assert result.stdout.rstrip().endswith('usage: podman-setup.sh [--verbose]') and 'set -e' not in result.stdout
        assert '--verbose' in result.stdout.rsplit('usage:', 1)[0]      # the header says what it does

    def test_the_setup_script_refuses_an_argument_it_does_not_know(self):
        """Before anything is read or changed (a mistyped --verbose must not run the setup)."""
        result = subprocess.run([str(ROOT / 'scripts' / 'podman-setup.sh'), '--verbos'], capture_output=True, text=True)
        assert result.returncode == 2 and result.stdout == ''
        assert result.stderr.splitlines() == ['podman-setup.sh: unknown argument: --verbos', 'usage: podman-setup.sh [--verbose]']

    def _verbose_helpers(self):
        """The part of the setup script that --verbose uses (say, run, quoted…)."""
        return re.search(r'^# ---- what --verbose says -+\n.*?(?=^# ---- )', self.SETUP, re.M | re.S).group(0)

    def test_verbose_shows_commands_as_they_can_be_typed_again(self, tmp_path):
        words = ['usermod', '--add-subuids', '20000000-22162687', 'two words', "it's", '', 'a&b', '$HOME',
                 'line\nbreak', '\\back', "{{.Version.Version}} ({{.Store.GraphDriverName}})", 'Delegate=cpu cpuset']
        script = tmp_path / 'quoted.sh'
        script.write_text(f'verbose=1\n{self._verbose_helpers()}line="$(quoted "$@")"\n'
                          'printf "%s\\n" "$line" >&2\neval "back=($line)"\nprintf "%s\\0" "${back[@]}"\n')
        result = subprocess.run(['bash', str(script)] + words, capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
        assert result.stdout.split('\0')[:-1] == words
        assert result.stderr.startswith("usermod --add-subuids 20000000-22162687 'two words' 'it'\\''s' '' 'a&b' '$HOME'")

    def test_verbose_says_every_command_that_changes_the_host(self):
        """Each one goes through run(), which says it before it runs it (the commands run as the
        account go through with_group(), which says them too)."""
        changing = r'usermod|loginctl|install|chown|chmod|rm|apparmor_parser|sysctl -q|modprobe|' \
                   r'systemctl (?:daemon-reload|restart|enable|disable|start|stop)'
        position = re.compile(rf'(?:^\s*|[;&|]\s*|\b(?:then|if|elif|do|else)\s+|!\s+)(run\s+)?({changing})(?=\s)', re.M)
        code = '\n'.join(line for line in self.SETUP.splitlines() if not line.lstrip().startswith('#'))
        found = [(m.group(2), bool(m.group(1))) for m in position.finditer(code)]
        assert len(found) >= 20
        assert [command for command, said in found if not said] == []

    def test_the_setup_script_changes_nothing_where_systemd_does_not_run(self):
        """The postinst of the package runs it in image builds and containers too: it must say
        so in one line before it gives the account its subordinate ids or writes a file."""
        check = self.SETUP.index('[ -d /run/systemd/system ] || fail "systemd is not running here')
        for change in ('usermod --add-subuids', 'write_if_changed "/etc/systemd', 'loginctl enable-linger "$user"', 'install -d -m 700'):
            assert check < self.SETUP.index(change), change

    def test_what_the_setup_script_writes_is_removed_with_the_package(self):
        """The unit of the host address and the drop-ins are written into /etc by the setup
        script, not shipped: the postrm removes them by the names the script uses."""
        postrm = (DEBIAN / 'sysreseval-podman.postrm').read_text()
        unit = re.search(r'^ADDRESS_UNIT=(\S+)$', self.SETUP, re.M).group(1)
        assert unit == 'sre-host-address.service' and f'/etc/systemd/system/{unit}' in postrm
        assert self.SETUP.count('.d/10-sre-podman.conf') >= 2 and '/etc/systemd/system/*.d/10-sre-podman.conf' in postrm
        postinst = (DEBIAN / 'sysreseval-podman.postinst').read_text()
        assert 'sysreseval-podman-setup' in postinst and '/run/systemd/system' in postinst

    def test_the_setup_waits_for_the_account_of_sysreseval(self):
        """The setup needs the sre user, which the postinst of sysreseval creates.  On a first
        install dpkg configured sysreseval-podman BEFORE sysreseval (seen on a Debian 13 host:
        "no account sre on this host", and the host was left unprepared): sysreseval names the
        package among its alternatives to Docker, so the order of the two is open.  sysreseval
        therefore activates a trigger once it is configured, and the setup runs at the configure
        step only when the user is already there, else when the trigger is processed."""
        assert (DEBIAN / 'sysreseval-podman.triggers').read_text() == 'interest-noawait sysreseval-configured\n'
        activated = (DEBIAN / 'sysreseval.postinst').read_text()
        assert 'dpkg-trigger --no-await sysreseval-configured' in activated
        # after everything the postinst of sysreseval does (the user, the directories, the modes)
        assert activated.index('adduser --system') < activated.index('chmod -R u=rX,g=rX,o=') \
            < activated.index('dpkg-trigger --no-await sysreseval-configured')
        postinst = (DEBIAN / 'sysreseval-podman.postinst').read_text()
        configure = postinst.split('    configure)', 1)[1].split(';;', 1)[0]
        triggered = postinst.split('    triggered)', 1)[1].split(';;', 1)[0]
        assert 'if getent passwd sre >/dev/null; then\n            setup\n' in configure
        assert triggered.strip() == 'setup'

    TCPDUMP_PROFILE = 'profile tcpdump /usr/bin/tcpdump {\n  include <abstractions/base>\n' \
                      '  include if exists <local/usr.bin.tcpdump>\n}\n'
    TCPDUMP_RULES = ['signal (receive) peer=crun,', 'signal (receive) peer=runc,']

    def _tcpdump_signals(self, tmp_path, enabled='Y', verbose=False):
        """The function of the setup script run on a directory of profiles of the test, with a
        stand-in for apparmor_parser that writes its arguments to `loaded`."""
        function = re.search(r'^tcpdump_signals\(\) \{\n.*?^\}\n', self.SETUP, re.M | re.S).group(0)
        helpers = f'verbose={"1" if verbose else ""}\n{self._verbose_helpers()}'
        labels = re.search(r'^MACHINE_LABELS=.*$', self.SETUP, re.M).group(0)
        programs = tmp_path / 'bin'
        programs.mkdir(exist_ok=True)
        parser = programs / 'apparmor_parser'
        parser.write_text(f'#!/bin/sh\necho "$@" >> {tmp_path}/loaded\n')
        parser.chmod(0o755)
        (tmp_path / 'enabled').write_text(enabled + '\n')
        script = tmp_path / 'sysreseval-podman-setup'       # the name the package gives the script
        script.write_text(f'set -e\nnote() {{ echo "NOTE: $*"; }}\n{helpers}APPARMOR_DIR={tmp_path}/apparmor.d\n'
                          f'APPARMOR_ENABLED={tmp_path}/enabled\n{labels}\n{function}tcpdump_signals\n')
        result = subprocess.run(['bash', str(script)], capture_output=True, text=True,
                                env=dict(os.environ, PATH=f'{programs}{os.pathsep}{os.environ["PATH"]}'))
        assert result.returncode == 0, result.stderr
        return result.stdout

    def test_a_tcpdump_of_a_machine_can_be_ended_on_a_host_with_apparmor(self, tmp_path):
        """Seen on a Debian 13 host with AppArmor: `timeout 3 tcpdump` in a machine never ended.
        A tcpdump of a machine runs under the tcpdump profile of the host, which takes signals
        from unconfined processes only, and those of a machine carry the label of the container
        runtime.  The setup script adds one line per label to the site file of the profile, once,
        and has the profile loaded again."""
        profiles = tmp_path / 'apparmor.d'
        profiles.mkdir()
        site = profiles / 'local' / 'usr.bin.tcpdump'
        # no such profile on the host (the package tcpdump is not installed): nothing is written
        assert self._tcpdump_signals(tmp_path) == '' and not site.exists()
        (profiles / 'usr.bin.tcpdump').write_text(self.TCPDUMP_PROFILE)
        assert self._tcpdump_signals(tmp_path) == f'written: {site}\n'
        lines = site.read_text().splitlines()
        assert lines[0].startswith('# written by sysreseval-podman-setup of SRE: ') and lines[1:] == self.TCPDUMP_RULES
        assert (tmp_path / 'loaded').read_text() == f'-r {profiles}/usr.bin.tcpdump\n'
        # again: nothing written, nothing loaded
        assert self._tcpdump_signals(tmp_path) == ''
        assert site.read_text().splitlines() == lines and (tmp_path / 'loaded').read_text().count('\n') == 1

    def test_the_site_file_of_the_tcpdump_profile_keeps_what_the_administrator_wrote(self, tmp_path):
        """Lines are only added; one the file already names, even commented out, is left as it
        is (how an administrator declines it); and the postrm of the package removes the lines
        of the setup script and nothing else."""
        profiles = tmp_path / 'apparmor.d'
        (profiles / 'local').mkdir(parents=True)
        (profiles / 'usr.bin.tcpdump').write_text(self.TCPDUMP_PROFILE)
        site = profiles / 'local' / 'usr.bin.tcpdump'
        own = '# site rules\n/srv/captures/** rw,\n# signal (receive) peer=crun,\n'
        site.write_text(own)
        assert self._tcpdump_signals(tmp_path) == f'written: {site}\n'
        text = site.read_text()
        assert text.startswith(own) and text.count('peer=crun,') == 1
        added = text[len(own):].splitlines()
        assert len(added) == 2 and added[0].startswith('# written by ') and added[1] == self.TCPDUMP_RULES[1]
        # the postrm: its sed expressions, applied here to the lines of the file
        postrm = (DEBIAN / 'sysreseval-podman.postrm').read_text()
        assert 'site=/etc/apparmor.d/local/usr.bin.tcpdump' in postrm
        expressions = re.findall(r"-e '/\^([^']*?)(\$?)/d'", postrm)
        assert [e[0] for e in expressions] == ['# written by sysreseval-podman-setup of SRE: '] + self.TCPDUMP_RULES

        def removed(line):
            return any(line == start if whole else line.startswith(start) for start, whole in expressions)
        assert [line for line in text.splitlines() if not removed(line)] == own.splitlines()

    @pytest.mark.parametrize('enabled, disabled', [('N', False), ('Y', True)])
    def test_the_tcpdump_profile_is_not_loaded_where_it_is_not_in_use(self, tmp_path, enabled, disabled):
        """AppArmor off on the host (apparmor=0), or the profile disabled: the lines are written,
        for the day the profile is used, and nothing is loaded."""
        profiles = tmp_path / 'apparmor.d'
        (profiles / 'disable').mkdir(parents=True)
        (profiles / 'usr.bin.tcpdump').write_text(self.TCPDUMP_PROFILE)
        if disabled:
            (profiles / 'disable' / 'usr.bin.tcpdump').symlink_to(profiles / 'usr.bin.tcpdump')
        assert self._tcpdump_signals(tmp_path, enabled=enabled).startswith('written: ')
        assert (profiles / 'local' / 'usr.bin.tcpdump').read_text().splitlines()[1:] == self.TCPDUMP_RULES
        assert not (tmp_path / 'loaded').exists()

    def test_the_tcpdump_step_runs_and_a_profile_without_site_file_is_left_alone(self, tmp_path):
        assert re.search(r'^tcpdump_signals$', self.SETUP, re.M)        # defined and called
        profiles = tmp_path / 'apparmor.d'
        profiles.mkdir()
        (profiles / 'usr.bin.tcpdump').write_text('profile tcpdump /usr/bin/tcpdump {\n}\n')
        assert self._tcpdump_signals(tmp_path) == '' and not (profiles / 'local').exists()

    def test_the_tcpdump_step_with_verbose(self, tmp_path):
        """--verbose says what it finds, the lines it appends and the commands it runs; what it
        does is what it does without the option."""
        profiles = tmp_path / 'apparmor.d'
        profiles.mkdir()
        assert self._tcpdump_signals(tmp_path, verbose=True) == f'   no {profiles}/usr.bin.tcpdump (the package tcpdump): nothing to do\n'
        (profiles / 'usr.bin.tcpdump').write_text(self.TCPDUMP_PROFILE)
        site = profiles / 'local' / 'usr.bin.tcpdump'
        lines = self._tcpdump_signals(tmp_path, verbose=True).splitlines()
        assert lines[1:] == [f'   + install -d -m 0755 {profiles}/local', f'   append to {site}:',
                             '   | ' + site.read_text().splitlines()[0],
                             '   | signal (receive) peer=crun,', '   | signal (receive) peer=runc,',
                             f'written: {site}', '   AppArmor is on and the profile in use: loaded again',
                             f'   + apparmor_parser -r {profiles}/usr.bin.tcpdump']
        assert site.read_text().splitlines()[1:] == self.TCPDUMP_RULES
        assert (tmp_path / 'loaded').read_text() == f'-r {profiles}/usr.bin.tcpdump\n'
        again = self._tcpdump_signals(tmp_path, verbose=True).splitlines()
        assert again[1:] == [f'   {site} names "{rule}" already (perhaps commented out): kept' for rule in self.TCPDUMP_RULES]

    def test_the_host_address_unit(self):
        """Written only where Docker is not installed (its bridge has the address), and the unit
        itself does nothing when another interface has the address by the time it starts."""
        assert 'auto) if docker_installed; then address=no; else address=yes; fi;;' in self.SETUP
        start = re.search(r'"ExecStart=(.*)" \\$', self.SETUP, re.M).group(1)
        assert 'then exit 0; fi' in start and 'type dummy' in start and 'ip addr replace $host_ip/32' in start
        assert "'After=docker.service'" in self.SETUP

    def test_the_installer_of_a_checkout_asks_for_the_engine(self):
        """scripts/install.sh: Docker (its package, its socket, its group, the network plugin)
        for Kathara only; for Podman the packages of the engine, the group of sre for the sre
        command, the switch and the setup of the host."""
        install = (ROOT / 'scripts' / 'install.sh').read_text()
        assert install.index('prompt_choice "container engine of this host"') < install.index('\ncheck_executables\n')
        base = install.split('declare -A APT_PKG=(', 1)[1].split(')', 1)[0]
        assert '[docker]' not in base, "Docker must not be asked of a host that runs Podman"
        podman, kathara = re.search(r'if \[\[ \$engine == podman \]\]; then\n(.*?)\nelse\n(.*?)\nfi', install, re.S).groups()
        for command, package in (('podman', 'podman'), ('newuidmap', 'uidmap'), ('vde_plug', 'vdeplug'),
                                 ('pasta', 'passt'), ('catatonit', 'catatonit'), ('cmake', 'cmake')):
            assert f'[{command}]={package}' in podman, command
        assert '[docker]=docker.io' in kathara and 'dbus-user-session' in install
        socket_check = install.split('if [[ $engine == kathara ]]; then\n    DOCKER_SOCKET=', 1)[1].split('\nfi\n', 1)[0]
        assert 'die "Docker socket' in socket_check and 'docker_gid=""' in socket_check.split('\nelse\n', 1)[1]
        assert 'sed -i "s|^container_engine = \\"[a-z]*\\"|container_engine = \\"${engine}\\"|" "$PARAMS"' in install
        last = install.split('hr "Running make install"', 1)[1]
        assert last.index('make network-plugin') < last.index('\nelse\n') < last.index('make vde-switch') \
            < last.index('make podman-setup')
        # the line the installer rewrites exists once in params.py, with a value it matches
        source = (ROOT / 'src' / 'SRE' / 'params.py').read_text()
        assert len(re.findall(r'^container_engine = "[a-z]*"', source, re.M)) == 1

    def test_the_install_test_has_a_scenario_without_docker(self):
        build_deb = (ROOT / 'scripts' / 'build-deb.sh').read_text()
        assert '--stage test-podman' in build_deb and 'test-podman) test_podman_main;;' in build_deb
        scenario = build_deb.split('test_podman_main() {', 1)[1].split('\n}\n', 1)[0]
        assert 'python3-kathara_' not in scenario and 'sysreseval-podman_*.deb' in scenario
        for package in ('docker.io', 'docker-ce', 'python3-docker', 'python3-kathara'):
            assert f' {package} ' in scenario.split('for docker_package in', 1)[1].split(';', 1)[0] + ' '


class TestRelease:
    """scripts/release.sh: the version comparison and the changelog entry it writes (its helper
    modes; the git / gh steps are not run here)."""
    SCRIPT = str(ROOT / 'scripts' / 'release.sh')

    @pytest.mark.parametrize('old, new, greater', [
        ('0.13.1', '0.13.2', True), ('0.13.1', '0.14.0', True), ('0.9', '0.10.0', True), ('0.13.1', '1.0', True),
        ('0.13.1', '0.13.1', False), ('0.13.2', '0.13.1', False), ('0.10.0', '0.9.9', False),
    ])
    def test_compare(self, old, new, greater):
        rc = subprocess.run([self.SCRIPT, '--compare', old, new]).returncode
        assert (rc == 0) is greater

    def test_changelog_entry(self):
        out = subprocess.run([self.SCRIPT, '--changelog-entry', '0.13.2'], capture_output=True, text=True,
                             check=True).stdout
        lines = out.splitlines()
        assert lines[0] == 'sysreseval (0.13.2-1) unstable; urgency=medium'
        assert lines[1] == '' and lines[2] == '  * Release 0.13.2.' and lines[3] == ''
        maintainer = re.search(r'^ -- (.*>)  ', (DEBIAN / 'changelog').read_text(), re.M).group(1)
        assert lines[4].startswith(f' -- {maintainer}  ')
        assert re.search(r'  \w{3}, \d{1,2} \w{3} \d{4} \d\d:\d\d:\d\d [+-]\d{4}$', lines[4])

    def test_changelog_entry_with_notes(self):
        notes = "Debian packages for trixie and forky, published in the apt repository of the project on GitHub Pages.\n- new `make release` target\n  (and `make release-setup`)\n* fixes\n"
        out = subprocess.run([self.SCRIPT, '--changelog-entry', '0.13.2', '-m', notes], capture_output=True, text=True,
                             check=True).stdout.splitlines()
        assert out[2] == '  * Debian packages for trixie and forky, published in the apt repository of the'
        assert out[3] == '    project on GitHub Pages.'
        assert out[4] == '  * new `make release` target (and `make release-setup`)'
        assert out[5] == '  * fixes' and out[6] == '' and out[7].startswith(' -- ')

    def test_workflows(self):
        release = (ROOT / '.github' / 'workflows' / 'release.yml').read_text()
        pages = (ROOT / '.github' / 'workflows' / 'pages.yml').read_text()
        assert '-dbgsym_' in release and 'scripts/build-deb.sh' in release
        assert 'scripts/apt-repo.sh' in pages and 'APT_SIGNING_KEY' in pages and 'workflows: [release]' in pages

    def test_makefile_calls_the_script(self):
        text = (ROOT / 'Makefile').read_text()
        assert 'scripts/network-plugin.sh' in text and 'scripts/build-deb.sh' in text
