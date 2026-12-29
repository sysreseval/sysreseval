"""lib/podman_helpers.py: the parsers on real outputs and the commands.

The fixtures of tests/mock_data/podman_helpers/ are the outputs of the commands of the module, run on
Podman 5.4.2 inside lab machines (devops13 + the Podman layer of 1.44, Kathara, 2026-12-17): root's store of
a host (web published with a read-only bind mount and restart policy always, the network backnet, the pod
shop, the volume cachedata, the secret dbpw, sandbox in --userns=auto:size=2048, the Quadlet unit shopq with
its health check), a rootless user alice (subordinate ids 524288:65536, linger), a user without a session,
the lab registry (signed and unsigned images, a Docker-format and an OCI build), pulls into empty stores.
"""
import ipaddress
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))
sys.path.insert(0, str(_REPO / 'tests' / 'lab'))

import guest_helpers  # noqa: E402
import podman_helpers as ph  # noqa: E402
import uml  # noqa: E402
from SRE import params  # noqa: E402

MOCK = _REPO / 'tests' / 'mock_data' / 'podman_helpers'


def _read(name):
    return (MOCK / f'{name}.txt').read_text()


@pytest.fixture(scope='module')
def root():
    return ph.parse_snapshot(_read('snapshot_root'))


@pytest.fixture(scope='module')
def alice():
    return ph.parse_snapshot(_read('snapshot_alice'))


# ---------------------------------------------------------------------------
# the snapshot of root's store
# ---------------------------------------------------------------------------


class TestRootSnapshot:
    def test_complete(self, root):
        assert root.complete and root.session
        assert set(root.containers) == {'web', 'db', '37c8b7a45169-infra', 'shop-cache', 'shop-web', 'sandbox',
                                        'shopq'}

    def test_web(self, root):
        web = root.container('web')
        assert ph.running(web)
        assert ph.published(web, 80) == [8123]
        assert ph.published(web, 443) == []
        assert ph.restart_policy(web) == 'always'
        mount = ph.mount_at(web, '/usr/share/nginx/html/')
        assert mount['Source'] == '/srv/site' and mount['RW'] is False
        assert ph.create_command(web)[:3] == ['podman', 'run', '-d']

    def test_network_and_volume(self, root):
        assert ph.has_subnet(root.network('backnet'), '10.89.42.0/24')
        assert ph.subnets(root.network('backnet')) == [('10.89.42.0/24', '10.89.42.1')]
        assert ph.networks_of(root.container('db')) == ['backnet']
        assert ph.ip_on(root.container('db'), 'backnet').startswith('10.89.42.')
        assert root.volume('cachedata')['Mountpoint'].endswith('/cachedata/_data')
        assert ph.mount_at(root.container('db'), '/data')['Name'] == 'cachedata'

    def test_pod(self, root):
        assert [c['Name'] for c in root.members('shop')] == ['37c8b7a45169-infra', 'shop-cache', 'shop-web']
        assert ph.pod_published(root.pod('shop'), 8080) == [8124]
        assert ph.same_net_ns(root, root.members('shop'))
        assert not ph.same_net_ns(root, [root.container('web'), root.container('db')])
        assert root.members('nothere') == []

    def test_sandbox_in_a_user_namespace(self, root):
        sandbox = root.container('sandbox')
        proc = root.proc(sandbox)
        assert proc.first_map == (0, 2000000, 2048)
        assert proc.uid == 2000000 and proc.host_uid(0) == 2000000 and proc.host_uid(5000) == -1
        assert proc.cap_eff == 0
        assert proc.pids_max == '37' and proc.memory_max == str(96 * 1024 * 1024)
        assert ph.id_maps(sandbox) == ['0:2000000:2048']
        assert sandbox['HostConfig']['ReadonlyRootfs'] is True
        # root's other containers: the identity map, root's capabilities
        web = root.proc(root.container('web'))
        assert web.first_map == (0, 0, 4294967295) and web.cap_eff not in (0, -1)

    def test_quadlet_container(self, root):
        assert [c['Name'] for c in root.by_label('PODMAN_SYSTEMD_UNIT', 'shopq.service')] == ['shopq']
        shopq = root.container('shopq')
        assert ph.labels_of(shopq)['io.containers.autoupdate'] == 'registry'
        assert ph.healthcheck(shopq)[0] == 'CMD-SHELL' and '/health' in ph.healthcheck(shopq)[1]
        assert ph.on_failure(shopq) == 'kill'
        assert ph.health(shopq) == 'healthy'

    def test_images_secrets_registries(self, root):
        assert root.image('nginx:alpine')['Id'].startswith('4e1344beeb53')
        assert root.image('docker.io/library/nginx:1.30-alpine') is root.image('nginx:alpine')
        assert root.image('registry:5000/team7/app:prod') is not None
        assert root.image('nothere:1') is None
        shopq = root.container('shopq')
        assert root.image_by_id('sha256:' + shopq['Image']) is root.image('registry:5000/team7/app:prod')
        assert root.secrets == ['dbpw']
        assert root.registry('registry:5000')['Insecure'] is True
        assert root.registry('docker.io') is None

    def test_secret_leaks(self, root):
        assert not ph.secret_leaks(root.container('db'), 'p4ss-Secret-9')
        assert ph.secret_leaks({'Config': {'Env': ['PW=p4ss-Secret-9']}}, 'p4ss-Secret-9')
        assert not ph.secret_leaks({'Config': {}}, '')


class TestRootlessSnapshot:
    def test_alice(self, alice):
        assert alice.complete and alice.session
        db = alice.container('db')
        proc = alice.proc(db)
        # redis runs as uid 999 in the container: 524288 + 999 - 1 on the host
        assert proc.uid_map == ((0, 1003, 1), (1, 524288, 65536))
        assert proc.uid == 525286 == proc.host_uid(999)
        assert proc.host_uid(0) == 1003
        assert ph.has_subnet(alice.network('appnet'), '10.91.7.0/24')

    def test_limits(self, alice):
        proc = alice.proc(alice.container('cruncher'))
        assert (proc.memory_max, proc.pids_max, proc.cpu_max) == (str(64 * 1024 * 1024), '23', '50000 100000')

    def test_quadlet_container_of_a_user(self, alice):
        assert alice.container('systemd-blog') is not None
        assert ph.published(alice.container('systemd-blog'), 80) == [8400]

    def test_no_session(self):
        snap = ph.parse_snapshot(_read('snapshot_nobody'))
        assert not snap.session and not snap.complete and snap.containers == {}

    def test_tolerant(self):
        snap = ph.parse_snapshot("=== containers\nnot json\n{\"no\": \"name\"}\n=== procs\nshort\tline\n")
        assert snap.containers == {} and snap.procs == {} and not snap.complete
        assert ph.parse_snapshot('') == ph.PodmanSnapshot()
        assert ph.running(None) is False and ph.published(None, 80) == [] and ph.restart_policy(None) == ''


# ---------------------------------------------------------------------------
# units, files
# ---------------------------------------------------------------------------


class TestUnits:
    def test_root(self):
        units = ph.parse_units(_read('units_root'))
        assert units['shopq.service']['Type'] == 'notify'
        assert ph.unit_generated(units['shopq.service'], '/etc/containers/systemd')
        assert units['podman-restart.service']['UnitFileState'] == 'disabled'
        assert units['nothere.service']['LoadState'] == 'not-found'
        assert not ph.unit_generated(units['podman-restart.service'], '/etc/containers/systemd')

    def test_user(self):
        units = ph.parse_units(_read('units_alice'))
        blog = units['blog.service']
        assert ph.unit_generated(blog, '/home/alice/.config/containers/systemd/')
        assert not ph.unit_generated(blog, '/etc/containers/systemd')
        assert blog['WantedBy'] == 'default.target' and blog['UnitFileState'] == 'generated'

    def test_no_session(self):
        assert ph.parse_units(ph.NO_SESSION + "\n") == {}


class TestFiles:
    def test_root(self):
        files = ph.parse_files(_read('files_root'))
        assert '/root/.config/containers/podman-connections.json' not in files
        assert 'alpine' in files['/etc/containers/registries.conf.d/shortnames.conf']
        assert files['/etc/containers/registries.d/lab.yaml'].startswith('docker:')
        assert ph.subid_entries(files['/etc/subuid'], 'containers') == [(2000000, 1000000)]
        assert ph.subid_entries(files['/etc/subuid'], 'nobody') == []
        quadlet = files['/etc/containers/systemd/shopq.container']
        assert ph.ini_value(quadlet, 'Container', 'HealthOnFailure') == 'kill'
        assert ph.ini_value(quadlet, 'Service', 'Restart') == 'on-failure'
        assert ph.ini_value(quadlet, 'Container', 'Nothing') is None

    def test_user(self):
        files = ph.parse_files(_read('files_alice'))
        assert ph.subid_entries(files['/etc/subuid'], 'alice') == [(524288, 65536)]
        blog = files['/home/alice/.config/containers/systemd/blog.container']
        assert ph.ini_values(blog, 'Container', 'PublishPort') == ['8400:80']
        assert ph.ini_value(blog, 'Install', 'WantedBy') == 'default.target'

    def test_ini(self):
        text = "[Container]\n# PublishPort=1:1\nPublishPort=1:2\nPublishPort = 3:4\n[Service]\nPublishPort=9:9\n"
        assert ph.ini_values(text, 'Container', 'PublishPort') == ['1:2', '3:4']
        assert ph.ini_value(text, 'Container', 'PublishPort') == '3:4'


# ---------------------------------------------------------------------------
# a registry, pulls into an empty store
# ---------------------------------------------------------------------------


class TestRegistry:
    def test_view(self):
        view = ph.parse_registry(_read('registry'))
        assert view.tags['team7/app'] == ['oci', 'prod']
        assert 'nothere/x' not in view.tags
        assert view.image('nothere/x:1') is None
        prod, oci = view.image('team7/app:prod'), view.image('team7/app:oci')
        assert prod['digest'] != oci['digest']
        assert view.labels('team7/app:prod')['org.opencontainers.image.version'] == '1.0.0'
        assert view.config('team7/app:prod')['User'] == 'app'
        assert '8080/tcp' in view.config('team7/app:prod')['ExposedPorts']
        # the raw configuration keeps the health check of a Docker-format build, an OCI one has none
        assert view.config('team7/app:prod')['Healthcheck']['Test'][0] == 'CMD-SHELL'
        assert view.config('team7/app:oci').get('Healthcheck') is None

    def test_signatures(self):
        view = ph.parse_registry(_read('registry'))
        assert view.signed('secure/app:1')
        assert not view.signed('secure/rogue:1') and not view.signed('nothere/x:1')

    def test_same_image(self):
        view = ph.parse_registry(_read('registry'))
        root = ph.parse_snapshot(_read('snapshot_root'))
        # the store's image id of a locally built image = the configuration digest in the registry,
        # while its manifest digest differs (the pushed manifest names compressed layers)
        local = root.image('registry:5000/team7/app:prod')
        assert ph.same_image(local['Id'], view.image('team7/app:prod')['config_digest'])
        assert local['Digest'] != view.image('team7/app:prod')['digest']
        assert not ph.same_image('', '') and not ph.same_image('abc', 'sha256:abd')


class TestScratchPull:
    def test_alias(self):
        pull = ph.parse_scratch_pull(_read('pull_alias'))
        assert pull.ref == 'toolbox:2.1' and pull.ok and pull.image_id.startswith('3ea06e4cb95e')

    def test_signed_and_rogue(self):
        assert ph.parse_scratch_pull(_read('pull_signed')).ok
        rogue = ph.parse_scratch_pull(_read('pull_rogue'))
        assert not rogue.ok and rogue.refused_unsigned and rogue.code == 125
        assert ph.parse_scratch_pull(_read('pull_rogue_open')).ok

    def test_failures(self):
        for name in ('pull_nomirror', 'pull_shortname'):
            pull = ph.parse_scratch_pull(_read(name))
            assert not pull.ok and not pull.refused_unsigned and pull.image_id == ''
        assert 'did not resolve to an alias' in ph.parse_scratch_pull(_read('pull_shortname')).message
        assert ph.parse_scratch_pull('').code == -1


# ---------------------------------------------------------------------------
# the commands
# ---------------------------------------------------------------------------


def _syntax_ok(command):
    for shell in ('sh', 'bash'):
        result = subprocess.run([shell, '-n', '-c', command], capture_output=True, text=True)
        assert result.returncode == 0, (shell, result.stderr, command)


class TestCommands:
    @pytest.mark.parametrize('command', [
        ph.snapshot_cmd(), ph.snapshot_cmd('alice'),
        ph.units_cmd(['a.service', 'b.service']), ph.units_cmd(['a.service'], user='bob'),
        ph.files_cmd(['/etc/containers/registries.conf.d/*.conf', '~/.config/x'], user='bob'),
        ph.registry_cmd(5100, ['team/x'], ['team/x:1', 'team/y:2']),
        ph.scratch_pull_cmd('kit:1'), ph.scratch_pull_cmd('r:1/a/b:c', open_policy=True, insecure=True),
        ph.add_user_cmd('bob', 524288, password='pw'), ph.linger_cmd('bob'),
        ph.quadlet_reload_cmd(['a.service'], user='bob'), ph.quadlet_reload_cmd(),
        ph.wait_http_cmd('http://localhost:5000/v2/'), ph.as_user('bob', 'podman ps'),
    ])
    def test_syntax(self, command):
        _syntax_ok(command)

    def test_user_scope(self):
        command = ph.snapshot_cmd('alice')
        assert command.startswith("if id alice >/dev/null 2>&1 && [ -d /run/user/$(id -u alice) ]")
        assert 'runuser -u alice -- env XDG_RUNTIME_DIR=/run/user/$(id -u alice)' in command
        assert ph.NO_SESSION in command
        assert 'runuser' not in ph.snapshot_cmd()

    def test_add_user(self):
        command = ph.add_user_cmd('bob', 524288)
        assert '-K SUB_UID_COUNT=0 -K SUB_GID_COUNT=0' in command
        assert '--add-subuids 524288-589823 --add-subgids 524288-589823' in command
        assert ph.subid_range(524288) == '524288-589823'

    def test_scratch_pull_options(self):
        plain = ph.scratch_pull_cmd('kit:1')
        assert '--signature-policy' not in plain and '--tls-verify' not in plain
        assert '--storage-driver vfs' in plain and 'rm -rf "$d"' in plain
        both = ph.scratch_pull_cmd('kit:1', open_policy=True, insecure=True)
        assert '--signature-policy "$d/policy.json" --tls-verify=false' in both

    def test_as_user_quotes(self):
        command = ph.as_user("bob", "echo 'a b'")
        assert shlex.split(command) == ['runuser', '-l', 'bob', '-c', "echo 'a b'"]

    def test_files_cmd_runs(self, tmp_path):
        (tmp_path / 'a.conf').write_text('x = 1')     # no final newline: the echo after it
        (tmp_path / 'b.conf').write_text('y = 2\n')
        command = ph.files_cmd([f"{tmp_path}/*.conf", f"{tmp_path}/none.txt"])
        out = subprocess.run(['sh', '-c', command], capture_output=True, text=True).stdout
        files = ph.parse_files(out)
        # the final newline of a file is not kept (the echo after each file adds one in any case)
        assert files == {f"{tmp_path}/a.conf": 'x = 1', f"{tmp_path}/b.conf": 'y = 2'}


class _Scheme:
    """What a state asks of its NetScheme: (machine, command, step) and the files."""

    def __init__(self):
        self.commands, self.files = [], []

    def cmd(self, machine, command, step=1, timeout=0, **options):
        self.commands.append((machine, command, step))

    def file(self, machine, filename, content, permissions=0o644, owner='root:root', step=1, **options):
        self.files.append((machine, filename))


class TestHostInAGuest:
    ADDRESS = ipaddress.IPv4Interface('192.0.2.7/24')

    def start(self, **options):
        scheme = _Scheme()
        ph.start_podman_host(scheme, 'host1', self.ADDRESS, **options)
        script, = [text for text in (guest_helpers.script(c) for _m, c, _s in scheme.commands) if text]
        return scheme, script

    def test_the_specification_of_a_machine(self):
        assert ph.PODMAN_HOST == {**uml.GUEST_MACHINE, 'image': params.sre_docker_image('podman13')}
        assert 'privileged' not in ph.PODMAN_HOST and 'entrypoint' not in ph.PODMAN_HOST

    def test_the_script(self):
        scheme, script = self.start(gateway=ipaddress.IPv4Address('192.0.2.1'), hosts='192.0.2.9 registry\n', step=3)
        assert {(m, s) for m, _c, s in scheme.commands} == {('host1', 3)} and {m for m, _f in scheme.files} == {'host1'}
        _syntax_ok(script)
        _commands, files = guest_helpers.done(c for _m, c, _s in scheme.commands)
        network = '\n'.join(text for text, _mode, _owner in files.values())
        assert 'Address=192.0.2.7/24' in network and 'Gateway=192.0.2.1' in network and '192.0.2.9 registry' in network
        # the disks are made and mounted once, before anything is written in them
        lines = script.splitlines()
        for letter, place in (('b', '/home'), ('c', '/var/lib/containers')):
            order = [lines.index(f'mkfs.ext4 -q -L {place.rpartition("/")[2]} -m 0 /dev/ubd{letter}'),
                     lines.index(f"echo '/dev/ubd{letter} {place} ext4 defaults 0 2' >> /etc/fstab"),
                     lines.index('systemctl daemon-reload'), lines.index(f'mount {place}')]
            assert order == sorted(order)
        assert set(ph.HOST_DISKS) == {'b', 'c'}
        # podman-user-wait-network-online.service of a user waits for it, now and after a reboot
        assert lines.index('systemctl add-wants -q multi-user.target network-online.target') < lines.index('systemctl start network-online.target')

    def test_no_gateway(self):
        _scheme, script = self.start()
        assert 'Gateway=' not in script and '0.0.0.0/0' not in script

    @pytest.mark.parametrize('fresh', [False, True])
    def test_a_fresh_start_throws_the_host_away_first(self, fresh):
        scheme, _script = self.start(fresh=fresh)
        orders = [c.split()[1] for _m, c, _s in scheme.commands if c.startswith(uml.TOOL_PATH) and ' run ' not in c]
        assert orders == (['reset', 'start'] if fresh else ['start'])

    def test_a_command_of_the_grader(self):
        class Grade:
            def test(self, machine, command, step=1, timeout=0, **options):
                self.asked = (machine, command, step, timeout, options)
                return 'out', 0

        grade = Grade()
        assert ph.host_test(grade, 'host1', "echo 'a b'", timeout=5, step=2) == 'out'
        machine, command, step, timeout, options = grade.asked
        assert (machine, step, timeout, options) == ('host1', 2, uml.TEST_TIMEOUT, {'allow_error': True})
        assert guest_helpers.plain(command) == "cd /; echo 'a b'" and guest_helpers.graded(command) == "echo 'a b'"
