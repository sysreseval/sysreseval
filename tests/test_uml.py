"""lib/uml.py and lib/uml_guest.py (`sre-guest`) without a guest: the configuration, the commands that carry a script, the
disks and the files the tool keeps, and its talk with the management console of the kernel (a stand-in socket)."""
import base64
import importlib.util
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import uml  # noqa: E402
from SRE import params  # noqa: E402


@pytest.fixture()
def tool(monkeypatch):
    """The program of the machine, its paths in a directory of its own (short: the name of a socket has 104 bytes)."""
    spec = importlib.util.spec_from_file_location('uml_guest_under_test', _REPO / 'lib' / 'uml_guest.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    with tempfile.TemporaryDirectory(dir='/tmp', prefix='sre-uml-') as directory:
        work = f"{directory}/w"
        os.makedirs(f"{work}/run/guest")
        for name, value in {'CONF': f"{directory}/conf.json", 'WORK': work, 'RUN': f"{work}/run", 'KEY': f"{work}/key",
                            'LOCK': f"{directory}/lock", 'PACK_DIR': f"{directory}/pack", 'PACK': f"{directory}/pack/p"}.items():
            monkeypatch.setattr(module, name, value)
        Path(module.CONF).write_text(uml.guest_configuration('disks1', {'b': 100, 'c': 50}, absent=['c']))
        yield module


class Scheme:
    """A NetScheme that notes what a state registers."""

    def __init__(self):
        self.ops = []

    def cmd(self, machine, command, **options):
        self.ops.append(('cmd', machine, command, options))
        return '', 0

    def file(self, machine, filename, content, **options):
        self.ops.append(('file', machine, filename, content, options))


class TestLibrary:
    def test_configuration(self):
        conf = json.loads(uml.guest_configuration('m', {'b': 800, 'p': 10}, absent=['p'], memory=300))
        assert conf == {'name': 'm', 'mem': 300, 'disks': {'b': 800, 'p': 10}, 'absent': ['p'], 'nets': []}

    @pytest.mark.parametrize('disks, absent', [({'a': 1}, ()), ({'q': 1}, ()), ({'bb': 1}, ()), ({'b\n': 1}, ()), ({'b': 1}, ['c'])])
    def test_a_disk_that_cannot_be(self, disks, absent):
        with pytest.raises(ValueError):
            uml.guest_configuration('m', disks, absent)

    def test_the_interfaces_of_the_machine_that_the_guest_takes_over(self):
        assert json.loads(uml.guest_configuration('m', {}, nets=['eth0', 'eth1']))['nets'] == ['eth0', 'eth1']
        ns = Scheme()
        uml.start_guest(ns, 'm', {}, nets=['eth0'])
        assert json.loads(next(op[3] for op in ns.ops if op[2] == uml.CONF_PATH))['nets'] == ['eth0']

    @pytest.mark.parametrize('nets', [['eth1'], ['eth0', 'eth2'], ['eth1', 'eth0'], ['lo'], 'eth0', ['eth0'] * 2,
                                      [f'eth{i}' for i in range(5)]])
    def test_interfaces_that_cannot_be(self, nets):
        with pytest.raises(ValueError):
            uml.guest_configuration('m', {}, nets=nets)

    def test_whose_terminals_and_what_the_kernel_is_told(self):
        assert not {'user', 'kernel'} & set(json.loads(uml.guest_configuration('m', {})))      # as before for the other labs
        ns = Scheme()
        uml.start_guest(ns, 'm', {}, user='admin', kernel=['security=apparmor', 'audit=1'])
        conf = json.loads(next(op[3] for op in ns.ops if op[2] == uml.CONF_PATH))
        assert conf['user'] == 'admin' and conf['kernel'] == ['security=apparmor', 'audit=1']
        assert json.loads(uml.guest_configuration('m', {}, kernel='audit=1'))['kernel'] == ['audit=1']

    @pytest.mark.parametrize('options', [{'user': 'a b'}, {'user': 'a;id'}, {'user': ''}, {'user': '-x'}, {'user': 'admin\n'},
                                         {'kernel': ['a b']}, {'kernel': ['init=/bin/sh;id']}, {'kernel': ['']}, {'kernel': ["x='"]}])
    def test_an_account_or_a_word_that_cannot_be(self, options):
        with pytest.raises(ValueError):
            uml.guest_configuration('m', {}, **options)

    def test_the_network_of_a_guest(self, tmp_path):
        script = uml.network_script({'eth0': ['10.1.0.11/24', '10.1.0.12/24'], 'eth1': ['10.2.0.11/24']},
                                    [('eth0', '0.0.0.0/0', '10.1.0.1')], hosts='10.1.0.10 files\n')
        stand_ins = ''.join(f'{name}() {{ echo "{name} $*"; }}\n' for name in ('systemctl', 'networkctl', 'chown'))
        (tmp_path / 'etc/systemd/network').mkdir(parents=True)
        script = script.replace('/etc/', f'{tmp_path}/etc/').replace('/usr/lib/systemd/systemd-networkd-wait-online', 'echo waited')
        done = subprocess.run(['sh', '-e', '-c', stand_ins + script], capture_output=True, text=True)
        assert done.returncode == 0, done.stderr
        assert (tmp_path / 'etc/hosts').read_text() == '127.0.0.1 localhost\n10.1.0.10 files\n'
        first, second = ((tmp_path / f'etc/systemd/network/20-eth{i}.network').read_text() for i in (0, 1))
        assert first.startswith('[Match]\nName=eth0\n') and '[Route]\nDestination=0.0.0.0/0\nGateway=10.1.0.1\n' in first
        assert first.count('Address=') == 2 and 'Route' not in second and 'Address=10.2.0.11/24\n' in second
        lines = done.stdout.splitlines()
        assert 'networkctl reload' in lines and lines[-1] == 'waited --timeout=30 -i eth0 -i eth1'

    def test_an_interface_without_address(self):
        """The line of a PPPoE session: waiting for an address there would keep each boot 30 s."""
        script = uml.network_script({'eth0': ['10.1.0.1/24'], 'eth1': []})
        assert script.splitlines()[-1].endswith(' --timeout=30 -i eth0 -i eth1:carrier')
        texts = [base64.b64decode(line.split()[1]).decode() for line in script.splitlines() if '20-eth' in line and line.startswith('echo ')]
        assert len(texts) == 2 and 'RequiredForOnline' not in texts[0]
        assert texts[1].startswith('[Match]\nName=eth1\n\n[Link]\nRequiredForOnline=carrier\n\n[Network]\n') and '\nAddress=' not in texts[1]

    @pytest.mark.parametrize('addresses, routes', [({'eth0\n': []}, []), ({'vec0': []}, []),
                                                   ({'eth0': ['10.0.0.1/24']}, [('eth1', '0.0.0.0/0', '10.0.0.2')])])
    def test_a_network_that_cannot_be(self, addresses, routes):
        with pytest.raises(ValueError):
            uml.network_script(addresses, routes)

    def test_the_image_names_every_interface(self):
        """vec1 of the kernel is eth0 of the guest, and so on: the files of the image and the library go together."""
        directory = _REPO / 'images' / 'storage13' / 'guest' / 'etc' / 'systemd' / 'network'
        for i in range(4):
            text = (directory / f'05-eth{i}.link').read_text()
            assert f'OriginalName=vec{i + 1}\n' in text and f'Name=eth{i}\n' in text
            assert uml._INTERFACE.fullmatch(f'eth{i}')

    def test_nginx_waits_for_the_lab_that_wants_it(self):
        """It is in the system of every guest: started at boot, it would take the port 80 of the labs that do not use it."""
        text = (_REPO / 'images' / 'storage13' / 'Dockerfile').read_text()
        assert re.search(r'systemctl [^\n&;]*disable[^\n&;]* nginx', text)

    def test_a_guest_short_of_memory_keeps_its_terminals(self):
        """Without it systemd stops the whole of ssh.service when one process of it is killed: every terminal, and the evaluation."""
        unit = _REPO / 'images' / 'storage13' / 'guest' / 'etc' / 'systemd' / 'system' / 'ssh.service.d' / '10-guest.conf'
        assert 'OOMPolicy=continue' in unit.read_text().splitlines()

    def test_start(self):
        ns = Scheme()
        uml.start_guest(ns, 'm', {'b': 800})
        files = {op[2]: (op[3], op[4].get('permissions', 0o644)) for op in ns.ops if op[0] == 'file'}
        assert files[uml.TOOL_PATH] == ((_REPO / 'lib' / 'uml_guest.py').read_text(), 0o755)
        assert files[uml.SHELL_PATH][1] == 0o755 and json.loads(files[uml.CONF_PATH][0])['name'] == 'm'
        assert [op[2] for op in ns.ops if op[0] == 'cmd'] == [f"{uml.TOOL_PATH} start"]

    def test_a_fresh_start_throws_the_guest_away_first(self):
        ns = Scheme()
        uml.start_guest(ns, 'm', {'b': 800}, fresh=True)
        assert [op[2] for op in ns.ops if op[0] == 'cmd'] == [f"{uml.TOOL_PATH} reset", f"{uml.TOOL_PATH} start"]

    def test_the_specification_of_a_machine(self):
        assert uml.GUEST_MACHINE['shell'] == uml.SHELL_PATH and 'storage13:' in uml.GUEST_MACHINE['image']
        assert 'privileged' not in uml.GUEST_MACHINE

    @pytest.mark.parametrize('script, status', [("echo 'a b' \"$HOME\"\nfalse\necho no\n", 1), ("cat; echo end\nexit 7", 7)])
    def test_a_script_gets_there_whole(self, tmp_path, script, status):
        """The stand-in tool runs its command as the shell of the guest does."""
        fake = tmp_path / 'sre-guest'
        fake.write_text('#!/bin/sh\n[ "$1" = run ] && shift && exec bash -c "$1"\n')
        fake.chmod(0o755)
        command = uml.script_cmd(script).replace(uml.TOOL_PATH, str(fake))
        assert '\n' not in command
        done = subprocess.run(['sh', '-c', command], capture_output=True, text=True, env={**os.environ, 'HOME': '/h', 'TMPDIR': str(tmp_path)})
        assert done.returncode == status and 'no\n' not in done.stdout
        assert os.listdir(tmp_path) == ['sre-guest']                 # the script leaves nothing

    def test_write_file(self, tmp_path):
        path = tmp_path / "a dir" / "it's"
        script = uml.write_file(str(path), "é\n$x `y`\n", 0o640, "nobody").replace('chown', 'true')
        assert subprocess.run(['sh', '-e', '-c', script]).returncode == 0
        assert path.read_text() == "é\n$x `y`\n" and path.stat().st_mode & 0o777 == 0o640

    def test_save_and_restore(self):
        ns = Scheme()
        uml.save_guest(ns, 'm')
        uml.restore_guest(ns, 'm')
        assert [op[2] for op in ns.ops] == [f"{uml.TOOL_PATH} pack", f"{uml.TOOL_PATH} unpack"]


class Grade:
    data = 'the data'

    def __init__(self):
        self.tests = []

    def test(self, machine, command, step=1, timeout=0, **options):
        self.tests.append((machine, command, step, timeout, options))
        return 'out', 3


class TestInside:
    """The helpers written for ordinary machines, on guests."""

    def test_the_other_machines_are_untouched(self):
        ns, plain = Scheme(), Scheme()
        for target in (uml.Inside(ns, ['g']), plain):
            target.cmd('m', 'id', step=2, timeout=7, allow_error=True)
            target.file('m', '/a', 'x', permissions=0o600, owner='u:g', step=3)
        assert ns.ops == plain.ops and len(ns.ops) == 2

    def test_a_command(self):
        ns = Scheme()
        assert uml.Inside(ns, ['g']).cmd('g', "echo 'a b'", step=4, allow_error=True) == ('', 0)
        assert ns.ops == [('cmd', 'g', uml.guest_cmd("echo 'a b'"), {'step': 4, 'timeout': params.default_state_cmd_timeout, 'allow_error': True})]

    def run(self, tmp_path, command):
        """*command* with a stand-in tool that runs what it is given as the shell of the guest does."""
        fake = tmp_path / 'sre-guest'
        fake.write_text('#!/bin/sh\n[ "$1" = run ] && shift && exec bash -c "$1"\n')
        fake.chmod(0o755)
        script = command.replace(uml.TOOL_PATH, str(fake))
        return subprocess.run(['sh', '-c', script], capture_output=True, text=True)

    @pytest.mark.parametrize('content', ["é\n$x `y`\n", b'\x00\xff\n'])
    def test_files(self, tmp_path, content):
        ns, path = Scheme(), tmp_path / 'a dir' / 'f'
        view = uml.Inside(ns, 'g')                                    # one name alone
        view.file('g', str(path), content, permissions=0o600, owner=f'{os.getuid()}:{os.getgid()}', step=2)
        view.append_to_file('g', str(path), content)
        assert [(op[0], op[1], op[3]['step']) for op in ns.ops] == [('cmd', 'g', 2), ('cmd', 'g', 1)]
        for op in ns.ops:
            done = self.run(tmp_path, op[2])
            assert done.returncode == 0, done.stderr
        raw = content.encode() if isinstance(content, str) else content
        assert path.read_bytes() == raw * 2 and path.stat().st_mode & 0o777 == 0o600

    def test_what_a_guest_cannot_have(self):
        with pytest.raises(TypeError):
            uml.Inside(Scheme(), ['g']).file('g', '/a', 'x', mtime=0)
        with pytest.raises(TypeError):
            uml.Inside(Scheme(), ['g']).append_to_file('g', '/a', 'x', permissions=0o600)

    def test_a_test_waits_for_a_guest_that_was_off(self):
        grade = Grade()
        view = uml.Inside(grade, ['g'])
        assert view.test('g', 'id', timeout=5, allow_error=True) == ('out', 3)
        view.test('g', 'id', step=2, timeout=500)
        view.test('m', 'id', timeout=5)
        view.test('m', 'id')
        assert grade.tests == [('g', uml.guest_cmd('id'), 1, uml.TEST_TIMEOUT, {'allow_error': True}), ('g', uml.guest_cmd('id'), 2, 500, {}),
                               ('m', 'id', 1, 5, {}), ('m', 'id', 1, params.default_timeout, {})]

    def test_the_rest_is_that_of_the_target(self):
        assert uml.Inside(Grade(), ['g']).data == 'the data'
        with pytest.raises(AttributeError):
            uml.Inside(Grade(), ['g']).nothing


class TestImage:
    """images/storage13: what its build checks is what the labs need."""
    KERNEL = _REPO / 'images' / 'storage13' / 'kernel'

    def lines(self, name):
        return [line for line in (self.KERNEL / name).read_text().splitlines() if line]

    def test_nftables_has_the_families_of_ip(self):
        config = self.lines('sre.config')
        assert {f'CONFIG_NF_TABLES_{family}=y' for family in ('INET', 'IPV4', 'IPV6', 'NETDEV')} <= set(config)
        assert 'CONFIG_NFT_NAT=m' in config and 'CONFIG_NFT_MASQ=m' in config

    def test_what_the_performance_lab_measures(self):
        assert {'CONFIG_PSI=y', '# CONFIG_PSI_DEFAULT_DISABLED is not set'} <= set(self.lines('sre.config'))
        text = (_REPO / 'images' / 'storage13' / 'Dockerfile').read_text()
        assert 'sysstat iotop;' in text and 'systemctl disable sysstat.service sysstat-collect.timer' in text

    def test_every_line_of_the_fragment_is_one_the_build_can_check(self):
        for line in self.lines('sre.config'):
            assert re.fullmatch(r'CONFIG_[A-Z0-9_]+=\S+|# CONFIG_[A-Z0-9_]+ is not set|# (?!CONFIG_).*', line), line

    def test_the_modules_of_the_labs(self):
        names = [line for line in self.lines('modules.required') if not line.startswith('#')]
        assert len(names) == len(set(names)) and all(re.fullmatch(r'[A-Za-z0-9_-]+', name) for name in names)
        assert {'dm-thin-pool', 'dm-crypt', 'raid456', 'nfsd', 'rpcsec_gss_krb5', 'tls', 'pppoe', 'nft_nat', 'sch_tbf', 'act_police',
                'dm-delay', 'zram'} <= set(names)

    def test_both_ends_of_iscsi_and_the_several_paths(self):
        """The iSCSI lab: Debian's kernel has all of it, our fragment used to leave SCSI out."""
        config = set(self.lines('sre.config'))
        assert {'CONFIG_SCSI=m', 'CONFIG_ISCSI_TCP=m', 'CONFIG_TARGET_CORE=m', 'CONFIG_ISCSI_TARGET=m', 'CONFIG_DM_MULTIPATH=m'} <= config
        assert not {'# CONFIG_SCSI is not set', '# CONFIG_TARGET_CORE is not set'} & config
        assert {'iscsi_tcp', 'sd_mod', 'iscsi_target_mod', 'target_core_iblock', 'dm-multipath', 'dm-service-time'} <= set(self.lines('modules.required'))
        kept = next(line for line in self.lines('build.sh') if 'drivers/scsi' in line)
        assert 'drivers/target' in kept

    def test_nothing_of_iscsi_starts_by_itself(self):
        """Nor is a name of initiator written in the image: it would be that of every guest."""
        text = (_REPO / 'images' / 'storage13' / 'Dockerfile').read_text()
        layer = next(part for part in text.split('\nRUN ') if 'targetcli-fb' in part)
        disabled = set(re.search(r'systemctl disable ([^;]*);', layer).group(1).split())
        assert disabled == {'multipathd.service', 'iscsid.service', 'iscsid.socket', 'open-iscsi.service',
                            'rtslib-fb-targetctl.service'}
        assert "echo 'GenerateName=yes' > /etc/iscsi/initiatorname.iscsi" in layer

    def test_the_build_script(self):
        assert subprocess.run(['bash', '-n', str(self.KERNEL / 'build.sh')]).returncode == 0
        text = (self.KERNEL / 'build.sh').read_text()
        assert 'set -euo pipefail' in text and 'sre.config' in text and 'modules.required' in text

    def test_the_timer_signal_that_was_forgotten(self):
        """gcc writes the two variables in the other order without the barrier: a guest whose timers are all dead."""
        added = re.findall(r'^\+(?!\+\+)(.*)$', (self.KERNEL / 'lost-alarm.patch').read_text(), re.M)
        assert added[-1] == '\t\tbarrier();'
        lines = (self.KERNEL / 'build.sh').read_text().splitlines()
        assert lines.index('for file in "$here"/*.patch; do') < next(i for i, line in enumerate(lines) if line.startswith('make -s -j'))
        assert any(line.startswith('    patch -p1 --fuzz=0 ') for line in lines)      # an error of it ends the build
        assert any(re.search(r'\bpatch$', line) for line in lines if line.startswith('    xz-utils '))

    def test_the_radius_client_is_that_of_identity13(self):
        """pppd reads the same files on an ordinary machine and in a guest."""
        ours, theirs = _REPO / 'images/storage13/guest/etc/radiusclient', _REPO / 'images/identity13/radiusclient'
        names = {f.name for f in theirs.iterdir()} - {'README'}
        assert {f.name for f in ours.iterdir()} == names and 'dictionary' in names
        for name in names:
            assert (ours / name).read_bytes() == (theirs / name).read_bytes(), name

    def test_what_watches_a_host_waits_for_the_lab_that_wants_it(self):
        """auditd, AppArmor: they would slow the start of the guests of the other labs."""
        text = (_REPO / 'images' / 'storage13' / 'Dockerfile').read_text()
        layer = next(part for part in text.split('\nRUN ') if 'install -y --no-install-recommends auditd' in part)
        assert {'auditd', 'audit-rules', 'apparmor', 'lynis.timer'} <= set(re.search(r'systemctl disable ([^;|]*)', layer).group(1).split())
        assert 'grep -qx CONFIG_AUDITSYSCALL=y' in text and 'grep -qx CONFIG_SECURITY_APPARMOR=y' in text

    def test_nothing_of_the_access_network_starts_by_itself(self):
        text = (_REPO / 'images' / 'storage13' / 'Dockerfile').read_text()
        disabled = re.search(r'systemctl disable ([^;]*);', text).group(1).split()
        assert {'nftables', 'iperf3', 'nginx', 'nfs-server'} <= set(disabled)

    def test_another_image_adds_its_modules(self, tmp_path):
        """`build.sh DIRECTORY`: its lists, without their comments; the files that are not there add nothing."""
        text = (self.KERNEL / 'build.sh').read_text()
        functions = '\n'.join(line for line in text.splitlines() if re.match(r'(more|list)(\(\)|=)', line))
        assert functions.count('\n') == 2
        (tmp_path / 'modules.kept').write_text('# tun: pasta\ndrivers/net/tun.ko\n\nnet/bridge  # all of it\n')

        def lists(*args):
            script = f'set -euo pipefail\n{functions}\nmore modules.kept; more modules.required; echo end'
            return subprocess.run(['bash', '-c', script, 'build.sh', *args], capture_output=True, text=True, check=True).stdout.split()

        assert lists(str(tmp_path)) == ['drivers/net/tun.ko', 'net/bridge', 'end']
        assert lists() == ['end']
        assert text.count('more modules.kept') == text.count('more modules.required') == 1

    def test_each_guest_makes_its_own_machine_id(self):
        """systemd takes the id of D-Bus when /etc/machine-id is empty: one id, hence one address of bridge, for every guest."""
        text = (_REPO / 'images' / 'storage13' / 'Dockerfile').read_text()
        assert ': > etc/machine-id; rm -f var/lib/dbus/machine-id;' in text


class TestPodmanImage:
    """images/podman13: the guest of storage13 with Podman."""
    IMAGE = _REPO / 'images' / 'podman13'

    def lines(self, name):
        text = (self.IMAGE / 'kernel' / name).read_text()
        return [line for line in text.splitlines() if line and not line.startswith('#')]

    def test_the_modules_of_the_containers(self):
        assert {'drivers/net/tun.ko', 'net/bridge'} <= set(self.lines('modules.kept'))
        names = self.lines('modules.required')
        assert len(names) == len(set(names)) and all(re.fullmatch(r'[a-z0-9_]+', name) for name in names)
        assert {'tun', 'bridge', 'veth', 'overlay'} <= set(names)

    def test_what_it_copies_from_the_other_images_is_there(self):
        text = (self.IMAGE / 'Dockerfile').read_text()
        copied = re.findall(r'^COPY --from=(storage13|devops13)(?: --chmod=\d+)? (\S+) ', text, re.M)
        assert {directory for directory, _ in copied} == {'storage13', 'devops13'}
        for directory, path in copied:
            if '*' not in path:                         # the tarballs: made by `make docker-hub-images`
                assert (_REPO / 'images' / directory / path).exists(), path
        makefile = (_REPO / 'images' / 'Makefile').read_text()
        assert re.search(r'^CONTEXTS_podman13 := storage13 devops13$', makefile, re.M)
        assert re.search(r'^podman13: base13 docker-hub-images$', makefile, re.M)

    def test_the_machine_keeps_its_way_in(self):
        """The labs and their students write /root/.ssh/authorized_keys: the key of the machine is read elsewhere too."""
        sshd = (self.IMAGE / 'guest/etc/ssh/sshd_config.d/20-machine-key.conf').read_text()
        tmpfiles = (self.IMAGE / 'guest/usr/lib/tmpfiles.d/sre-machine-key.conf').read_text()
        assert re.search(r'^AuthorizedKeysFile \.ssh/authorized_keys /etc/ssh/machine_keys/%u$', sshd, re.M)
        assert re.search(r'^f\+\^ /etc/ssh/machine_keys/root 0600 root root - ssh\.authorized_keys\.root$', tmpfiles, re.M)
        assert 'ssh.authorized_keys.root' in (_REPO / 'lib' / 'uml_guest.py').read_text()

    def test_each_guest_makes_its_own_machine_id(self):
        """systemd takes the id of D-Bus when /etc/machine-id is empty: one id, hence one address of bridge, for every guest."""
        text = (self.IMAGE / 'Dockerfile').read_text()
        assert ': > etc/machine-id; rm -f var/lib/dbus/machine-id;' in text

    def test_no_unit_of_podman_is_enabled(self):
        text = (self.IMAGE / 'Dockerfile').read_text()
        disabled = re.search(r'systemctl disable ([^;]*?)2>', text).group(1).replace('\\\n', ' ').split()
        assert {'podman.socket', 'podman-restart.service', 'podman-auto-update.timer'} <= set(disabled)


class TestDomainImage:
    """images/ad13: a guest as that of storage13 with the packages of a domain, for the controllers and the members."""
    IMAGE = _REPO / 'images' / 'ad13'

    def stages(self):
        """{name of the stage, '' for the image itself: its text}."""
        parts = re.split(r'^FROM (\S+)(?: AS (\w+))?\n', (self.IMAGE / 'Dockerfile').read_text(), flags=re.M)
        return {parts[i + 1] or '': parts[i + 2] for i in range(1, len(parts), 3)}

    def test_what_it_copies_from_storage13_is_there(self):
        text = (self.IMAGE / 'Dockerfile').read_text()
        copied = re.findall(r'^COPY --from=storage13 (\S+) ', text, re.M)
        assert {'kernel/', 'guest/etc/systemd/', 'guest/etc/ssh/', 'guest/etc/fstab'} <= set(copied)
        for path in copied:
            assert (_REPO / 'images' / 'storage13' / path).exists(), path
        makefile = (_REPO / 'images' / 'Makefile').read_text()
        assert re.search(r'^CONTEXTS_ad13 := storage13$', makefile, re.M) and re.search(r'^ad13: init13$', makefile, re.M)

    def test_the_same_packages_in_the_guest_and_on_the_machine(self):
        """The web module is for the machine alone; the script belongs to the build and stays in neither."""
        stages = self.stages()
        run = '--mount=type=bind,source=domain.sh,target=/domain.sh SRE_IMAGE_BUILD=1 bash /domain.sh'
        assert run in stages['guest'] and f'{run} libapache2-mod-auth-gssapi' in stages['']
        assert sum(run in text for text in stages.values()) == 2 and 'COPY domain.sh' not in ''.join(stages.values())
        assert 'a2dismod -f auth_gssapi' in stages[''] and 'gssapi' not in stages['guest']

    def test_the_script_runs_in_a_build_only(self, tmp_path):
        """It changes PAM and nsswitch.conf: without the word of the Dockerfile it stops before anything."""
        # an empty PATH: even without its guard the script would find no command to run
        done = subprocess.run([shutil.which('bash'), str(self.IMAGE / 'domain.sh')], capture_output=True, text=True,
                              cwd=tmp_path, env={'PATH': str(tmp_path)})
        assert done.returncode == 1 and 'for the build of an image only' in done.stderr and not done.stdout

    def test_no_service_of_a_domain_starts_by_itself(self):
        text = (self.IMAGE / 'domain.sh').read_text()
        units = re.search(r'^for unit in (.*); do$', text, re.M).group(1).split()
        assert set(units) == {'smbd', 'nmbd', 'winbind', 'samba-ad-dc', 'sssd'}
        for unit in units:
            assert f'/etc/systemd/system/multi-user.target.wants/{unit}.service' in text, unit

    def test_each_guest_makes_its_own_machine_id(self):
        """systemd takes the id of D-Bus when /etc/machine-id is empty: one id, hence one identity, for every guest."""
        assert ': > etc/machine-id; rm -f var/lib/dbus/machine-id;' in self.stages()['disk']

    def test_the_file_system_of_a_sysvol(self):
        """security.NTACL and the ACLs: ext4 is built in, no list of modules tells it."""
        assert 'CONFIG_EXT4_FS_SECURITY=y' in self.stages()[''] and 'CONFIG_EXT4_FS_POSIX_ACL=y' in self.stages()['']
        config = (_REPO / 'images' / 'storage13' / 'kernel' / 'sre.config').read_text()
        assert not re.search(r'EXT4_FS_(SECURITY|POSIX_ACL) is not set', config)


class TestTool:
    def test_no_guest(self, tool):
        assert tool.pid() is None and not tool.connected()
        tool.stop()
        tool.cut()                                                    # nothing to do

    def test_a_pid_of_another_program_is_not_the_guest(self, tool):
        Path(f"{tool.RUN}/guest/pid").write_text(f"{os.getpid()}\n")
        assert tool.pid() is None

    def test_reset_keeps_what_is_not_a_disk(self, tool, capsys):
        for name in ('root.cow', 'disk-b', 'disk-c', 'key', 'key.pub'):
            Path(tool.WORK, name).write_text('x')
        assert tool.main(['reset']) == 0
        assert sorted(os.listdir(tool.WORK)) == ['key', 'key.pub', 'run']

    def test_reset_of_a_guest_that_never_ran(self, tool, monkeypatch):
        monkeypatch.setattr(tool, 'WORK', tool.WORK + '-none')
        assert tool.main(['reset']) == 0

    def test_a_disk_is_a_file_with_holes_and_stays(self, tool):
        tool.make_disk('b', 100)
        path = Path(tool.disk_file('b'))
        assert path.stat().st_size == 100 * 1024 * 1024 and path.stat().st_blocks * 512 < 1024 * 1024
        path.write_bytes(b'data')
        tool.make_disk('b', 100)
        assert path.read_bytes() == b'data'

    def test_plug_and_unplug_of_a_guest_that_is_off(self, tool):
        assert tool.main(['plug', 'c']) == 0 and tool.configuration()['absent'] == []
        assert tool.main(['unplug', 'b']) == 0 and tool.configuration()['absent'] == ['b']
        assert tool.main(['plug', 'd', '30']) == 0 and tool.configuration()['disks']['d'] == 30
        assert os.path.getsize(tool.disk_file('d')) == 30 * 1024 * 1024

    def test_a_disk_nobody_knows(self, tool, capsys):
        assert tool.main(['plug', 'e']) == 1 and tool.main(['unplug', 'e']) == 1
        assert 'no disk e' in capsys.readouterr().err

    @pytest.mark.parametrize('args', [[], ['what'], ['plug'], ['run']])
    def test_a_wrong_order(self, tool, args, capsys):
        assert tool.main(args) == 2

    def test_a_configuration_that_does_not_read(self, tool, capsys):
        Path(tool.CONF).write_text('{')
        assert tool.main(['status']) == 1 and 'conf.json' in capsys.readouterr().err

    def test_unpack_without_a_pack(self, tool, capsys):
        assert tool.main(['unpack']) == 1

    @pytest.mark.parametrize('own, guest', [('02:42:ac:11:00:02', '06:42:ac:11:00:02'), ('06:00:00:00:00:01\n', '02:00:00:00:00:01'),
                                            ('00:16:3e:00:00:01', '06:16:3e:00:00:01')])
    def test_the_guest_has_a_hardware_address_of_its_own(self, tool, own, guest):
        assert tool.hardware_address(own) == guest
        first = int(guest[:2], 16)
        assert first & 1 == 0 and first & 2                           # one machine, an address given locally

    def test_the_interfaces_on_the_command_line(self, tool, monkeypatch):
        monkeypatch.setattr(tool, 'take_over', lambda name: f'06:00:00:00:00:0{name[-1]}')
        own = f'bpffile={tool.FILTER}'
        assert tool.interfaces({'nets': []}) == [f'vec0:transport=raw,ifname={tool.INNER},depth=64,mac={tool.GUEST_MAC},{own}']
        assert tool.interfaces({'nets': ['eth0', 'eth1']})[1:] == [
            f'vec1:transport=raw,ifname=eth0,depth=64,mac=06:00:00:00:00:00,{own}',
            f'vec2:transport=raw,ifname=eth1,depth=64,mac=06:00:00:00:00:01,{own}']

    def test_a_capture_in_the_guest_shows_a_packet_once(self, tool):
        """The socket of an interface is also given what the machine sends, the packets of the guest: the filter drops them."""
        steps = [struct.unpack_from('=HBBI', tool.INCOMING, at) for at in range(0, len(tool.INCOMING), 8)]

        def kept(packet_type):
            value, at = None, 0
            while True:
                code, yes, no, k = steps[at]
                at += 1
                if code == 0x30:                                      # load a byte: SKF_AD_OFF + SKF_AD_PKTTYPE
                    assert k == 2 ** 32 - 0x1000 + 4
                    value = packet_type
                elif code == 0x15:                                    # jump when equal
                    at += yes if value == k else no
                else:
                    assert code == 0x06                               # return: the length kept
                    return k

        assert [kept(t) >= 65535 for t in (0, 1, 2, 3)] == [True] * 4     # to us, broadcast, multicast, to somebody else
        assert kept(4) == 0                                               # PACKET_OUTGOING

    def test_a_configuration_written_before_there_were_networks(self, tool):
        conf = json.loads(Path(tool.CONF).read_text())
        del conf['nets']
        Path(tool.CONF).write_text(json.dumps(conf))
        assert tool.configuration()['nets'] == []

    def test_a_configuration_written_before_there_were_accounts(self, tool):
        assert (tool.configuration()['user'], tool.configuration()['kernel']) == ('root', [])

    def test_the_words_for_the_kernel_come_last(self, tool, monkeypatch):
        """The last `security=` of a command line is the one that counts."""
        started = []

        class Started(Exception):
            pass

        def popen(args, **options):
            started.extend(args)
            raise Started

        for path in (tool.KEY, f"{tool.KEY}.pub"):
            Path(path).write_text('ssh-ed25519 AAAA guest\n')
        monkeypatch.setattr(tool.subprocess, 'Popen', popen)
        for name in ('must', 'link'):                                 # the memory of the guest, its line to the machine
            monkeypatch.setattr(tool, name, lambda *args: None)
        monkeypatch.setattr(tool, 'interfaces', lambda conf: [])
        for name in ('MEMORY', 'FILTER', 'CONSOLE', 'CONTROL'):       # nothing is written out of the directory of the test
            monkeypatch.setattr(tool, name, f"{tool.WORK}/{name.lower()}")
        with pytest.raises(Started):
            tool.start_kernel({**tool.configuration(), 'disks': {}, 'kernel': ['security=apparmor']})
        assert started[0] == tool.KERNEL and started[-1] == 'security=apparmor'

    @pytest.mark.parametrize('user', ['root', 'admin'])
    def test_a_terminal_is_a_session_of_the_account(self, tool, monkeypatch, user):
        conf = {**json.loads(Path(tool.CONF).read_text()), 'user': user}
        Path(tool.CONF).write_text(json.dumps(conf))
        Path(f"{tool.KEY}.pub").write_text('ssh-ed25519 AAAA guest\n')
        runs = []

        def run(args, **options):
            runs.append(args)
            return subprocess.CompletedProcess(args, 0)

        monkeypatch.setattr(tool, 'start', lambda quiet=True: None)
        monkeypatch.setattr(tool.subprocess, 'run', run)
        assert tool.shell() == 0
        assert runs[-1][-1] == f'{user}@{tool.GUEST_ADDRESS}' and '-tt' in runs[-1]
        # the commands of the lab and of the evaluation stay those of root
        assert len(runs) == (1 if user == 'root' else 2) and tool.ssh('id')[-2:] == [f'root@{tool.GUEST_ADDRESS}', 'id']
        if user != 'root':
            assert runs[0][-2] == f'root@{tool.GUEST_ADDRESS}' and 'ssh-ed25519 AAAA guest' in runs[0][-1]

    def test_no_such_account(self, tool, monkeypatch):
        Path(f"{tool.KEY}.pub").write_text('ssh-ed25519 AAAA guest\n')
        monkeypatch.setattr(tool.subprocess, 'run', lambda args, **options: subprocess.CompletedProcess(args, 1))
        with pytest.raises(tool.GuestError):
            tool.welcome('nobody-here')

    def test_only_the_standard_library(self):
        """The program is alone on its machine."""
        import ast
        tree = ast.parse((_REPO / 'lib' / 'uml_guest.py').read_text())
        names = {a.name.split('.')[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        names |= {n.module.split('.')[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        assert names <= set(sys.stdlib_module_names)


class TestConsole:
    """The protocol of the management console (mconsole of User Mode Linux)."""

    @pytest.fixture()
    def kernel(self, tool):
        """A stand-in kernel: it notes the requests and gives the prepared answers, (error, more, text) each."""
        requests, answers = [], []
        server = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        server.bind(f"{tool.RUN}/guest/mconsole")
        server.settimeout(10)

        def serve():
            try:
                while True:
                    data, sender = server.recvfrom(4096)
                    if data == b'end':
                        return
                    magic, version, length = struct.unpack('=III', data[:12])
                    requests.append((magic, version, data[12:12 + length].decode(), len(data)))
                    for error, more, text in answers.pop(0):
                        raw = text.encode() + b'\0'
                        server.sendto(struct.pack('=III512s', error, more, len(raw), raw), sender)
            except OSError:
                return

        thread = threading.Thread(target=serve)
        thread.start()
        yield requests, answers
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.sendto(b'end', f"{tool.RUN}/guest/mconsole")
        thread.join(10)
        server.close()

    def test_an_answer_in_two_pieces(self, tool, kernel):
        requests, answers = kernel
        answers.append([(0, 1, 'one '), (0, 0, 'two\n')])
        assert tool.mconsole('version') == 'one two'
        assert requests == [(0xcafebabe, 2, 'version', 12 + 512)]
        assert os.listdir(tool.RUN) == ['guest']                      # its own socket is gone

    def test_a_refusal(self, tool, kernel):
        kernel[1].append([(1, 0, 'Device is currently open')])
        with pytest.raises(tool.GuestError, match='currently open'):
            tool.mconsole('remove ubdb')

    def test_unplug_of_a_disk_in_use_changes_nothing(self, tool, kernel, monkeypatch, capsys):
        monkeypatch.setattr(tool, 'pid', lambda: 4242)
        kernel[1].append([(1, 0, 'Device is currently open')])
        assert tool.main(['unplug', 'b']) == 1 and tool.configuration()['absent'] == ['c']

    def test_plug_while_the_guest_runs(self, tool, kernel, monkeypatch):
        monkeypatch.setattr(tool, 'pid', lambda: 4242)
        kernel[1].extend([[(0, 0, '')], [(0, 0, '')]])
        assert tool.main(['plug', 'c']) == 0
        assert [r[2] for r in kernel[0]] == ['config ubdc', f"config ubdc={tool.disk_file('c')}"]
        assert tool.configuration()['absent'] == []


def test_the_script_travels_in_base64():
    assert base64.b64encode(b"x\n").decode() in uml.script_cmd("x\n")
