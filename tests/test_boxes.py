"""lib/boxes.py with its two programs of a machine, box_run.py (the given containers, the images) and box_probe.py (what the
grader reads), without a container: images and layers on real archives, the readings on files and on lines of /proc."""
import base64
import hashlib
import importlib.util
import io
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
import types
import zlib
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import box_probe  # noqa: E402
import box_run  # noqa: E402
import boxes  # noqa: E402

BASE = {'bin/sh': 'a shell\n', 'etc/passwd': 'root:x:0:0\n'}


@pytest.fixture()
def base(monkeypatch):
    """A base image of one small layer in place of that of BusyBox."""
    monkeypatch.setattr(box_run, 'base_layers', lambda: [box_run.layer(BASE)])


def _written(script):
    """{path: bytes} of the files a script writes (``uml.write_file()``)."""
    return {m[2]: base64.b64decode(m[1]) for m in re.finditer(r'echo (\S*) \| base64 -d > (\S+)', script)}


# ---------------------------------------------------------------------------
# images
# ---------------------------------------------------------------------------


class TestImages:
    LAYERS = [{'www/page': 'old\n', 'www/draft': 'secret\n', 'www/kept': 'k\n'}, {'www/page': 'new\n', 'www/draft': None}]

    def test_an_archive_is_that_of_docker_save(self, base, tmp_path):
        archive = str(tmp_path / 'images' / 'demo.tar')
        box_run.make_image(archive, 'demo:1', self.LAYERS)
        with tarfile.open(archive) as tar:
            manifest = json.load(tar.extractfile('manifest.json'))
            assert [entry['RepoTags'] for entry in manifest] == [['demo:1']] and len(manifest[0]['Layers']) == 3
            config = json.load(tar.extractfile(manifest[0]['Config']))
            # each blob has the name of its content, and the configuration names the layers in the same order
            for name, digest in zip(manifest[0]['Layers'], config['rootfs']['diff_ids'], strict=True):
                assert hashlib.sha256(tar.extractfile(name).read()).hexdigest() == name.rpartition('/')[2] == digest.removeprefix('sha256:')

    def test_a_deletion_is_an_empty_file_with_a_prefix(self):
        with tarfile.open(fileobj=io.BytesIO(box_run.layer(self.LAYERS[1]))) as tar:
            assert [(m.name, m.size) for m in tar.getmembers()] == [('www', 0), ('www/.wh.draft', 0), ('www/page', 4)]

    def test_unpacked_the_layers_are_applied_in_their_order(self, base, tmp_path):
        archive, root = str(tmp_path / 'demo.tar'), tmp_path / 'root'
        box_run.make_image(archive, 'demo:1', self.LAYERS)
        box_run.unpack(archive, str(root))
        assert (root / 'www/page').read_text() == 'new\n' and (root / 'bin/sh').exists()
        assert sorted(os.listdir(root / 'www')) == ['kept', 'page']

    def test_the_settings_are_read_compressed_or_not(self, tmp_path):
        settings = {'name': 'demo', 'program': ['sleep', '1']}
        for data in (json.dumps(settings).encode(), zlib.compress(json.dumps(settings).encode())):
            (tmp_path / 's').write_bytes(data)
            assert box_run.read_settings(str(tmp_path / 's')) == settings

    def test_the_capabilities_have_the_numbers_of_the_kernel(self):
        number = box_run.CAPABILITIES.index
        assert (number('chown'), number('net_admin'), number('sys_admin'), number('checkpoint_restore')) == (0, 12, 21, 40)
        with pytest.raises(ValueError, match='chwon'):
            box_run.drop_capabilities(['chwon'])


class TestProcesses:
    # 1 ─ 10 (the unit) ─ 11 ─ 12 (the program); 20: a process that left, known by its environment
    PARENTS = {1: 0, 10: 1, 11: 10, 12: 11, 20: 1, 30: 1}

    @pytest.fixture()
    def machine(self, monkeypatch):
        environ = {20: b'BOX=demo\0A=1\0', 30: b'BOX=demon\0'}
        real = Path.read_bytes

        def read(path):
            found = re.fullmatch(r'/proc/(\d+)/environ', str(path))
            return environ.get(int(found[1]), b'') if found else real(path)
        monkeypatch.setattr(Path, 'read_bytes', read)
        monkeypatch.setattr(box_run, 'parents', lambda: dict(self.PARENTS))

    def test_the_processes_of_a_box(self, machine):
        assert box_run.processes_of('demo', 10) == {10, 11, 12, 20}
        assert box_run.processes_of('demo', 0) == {20}                        # the unit has no process any more

    def test_a_stop_kills_them_all_and_nothing_else(self, machine, monkeypatch):
        killed = set()
        monkeypatch.setattr(os, 'kill', lambda pid, number: killed.add((pid, int(number))))
        monkeypatch.setenv('MAINPID', '10')
        box_run.stop('demo')
        assert killed == {(pid, 9) for pid in (10, 11, 12, 20)}

    @pytest.mark.parametrize('lines, program', [
        ({10: 'sh', 11: 'unshare', 12: 'sleep'}, 12),
        ({10: 'sh', 11: 'unshare', 12: 'sleep', 20: 'sleep'}, 12)])            # the deepest one in the namespaces
    def test_the_program_is_the_end_of_the_chain(self, machine, monkeypatch, lines, program):
        monkeypatch.setattr(box_probe, 'command', lambda args, **options: ('10\n', 0))
        monkeypatch.setattr(box_probe, 'arguments', lambda path: [word for pid, word in lines.items() if path == f'/proc/{pid}/cmdline'])
        monkeypatch.setattr(box_probe, 'read', lambda path: 'NSpid:\t12\t1\n' if '/12/' in path else 'NSpid:\t9\n')
        assert box_probe.program_of('demo') == program

    def test_no_program_when_the_unit_is_stopped(self, monkeypatch):
        monkeypatch.setattr(box_probe, 'command', lambda args, **options: ('0\n', 0))
        assert box_probe.program_of('demo') is None


# ---------------------------------------------------------------------------
# the readings
# ---------------------------------------------------------------------------


HOST = """20 1 98:0 / / rw,relatime - ext4 /dev/root rw
21 20 0:5 / /dev rw - devtmpfs devtmpfs rw
22 20 0:20 / /proc rw - proc proc rw
23 20 0:21 / /sys rw - sysfs sysfs rw
"""
PIVOTED = """40 39 98:0 /srv/boxes/demo/root / rw - ext4 /dev/root rw
41 40 0:40 / /proc rw - proc proc rw
42 40 0:41 / /dev rw - tmpfs tmpfs rw,mode=755
43 42 0:5 /null /dev/null rw - devtmpfs devtmpfs rw
44 40 98:0 /srv/volumes/v /data ro,relatime - ext4 /dev/root rw
"""


class TestMounts:
    @pytest.fixture()
    def seen(self, monkeypatch):
        tables = {'/proc/1/mountinfo': HOST}
        monkeypatch.setattr(box_probe, 'read', lambda path: tables.get(str(path), ''))

        def _seen(text):
            tables['/proc/7/mountinfo'] = text
            return box_probe.shown_of_host(box_probe.mounts(7), ['/srv/boxes/demo/root', '/srv/volumes/v'])
        return _seen

    def test_a_pivoted_box_shows_nothing_of_the_host(self, seen):
        assert seen(PIVOTED) == []
        volume = box_probe.mounts(7)[-1]
        assert (volume['point'], volume['root'], 'ro' in volume['options']) == ('/data', '/srv/volumes/v', True)

    @pytest.mark.parametrize('line, point', [
        ('50 40 98:0 / /old rw - ext4 /dev/root rw', '/old'),                    # the old root
        ('50 40 98:0 /etc /etc rw - ext4 /dev/root rw', '/etc'),                 # a directory of the disk
        ('50 40 0:5 / /dev rw - devtmpfs devtmpfs rw', '/dev'),                  # the whole /dev
        ('50 40 0:20 / /proc rw - proc proc rw', '/proc')])                      # its processes
    def test_what_is_left_of_the_host(self, seen, line, point):
        assert seen(PIVOTED + line + '\n') == [point]

    def test_a_new_sys_is_not_the_one_of_the_host(self, seen):
        assert seen(PIVOTED + '50 40 0:21 / /sys ro - sysfs sysfs rw\n') == []


class TestLayers:
    @pytest.fixture()
    def plan(self, base, tmp_path, monkeypatch):
        """An image and its layers unpacked by hand, as a student does; the deletion is a device 0:0 for ``os.lstat()``."""
        archive, made = str(tmp_path / 'demo.tar'), set()
        box_run.make_image(archive, 'demo:1', TestImages.LAYERS)
        for number, blob in enumerate(box_run.image_layers(archive), 1):
            with tarfile.open(fileobj=io.BytesIO(blob)) as tar:
                tar.extractall(tmp_path / str(number), filter='fully_trusted')
        real = os.lstat

        def lstat(path, **options):
            if str(path) in made:
                return types.SimpleNamespace(st_mode=stat.S_IFCHR, st_rdev=0, st_ino=0, st_uid=0, st_gid=0)
            return real(path, **options)
        monkeypatch.setattr(os, 'lstat', lstat)

        def device(path):
            Path(path).touch()
            made.add(str(path))
        return {'archive': archive, 'directories': [str(tmp_path / str(n)) for n in (1, 2, 3)], 'roots': [], 'read': []}, tmp_path, device

    def _read(self, plan):
        return box_probe.read_layers(plan)['unpacked']

    def test_unpacked_with_its_whiteout(self, plan):
        plan, directory, device = plan
        (directory / '3/www/.wh.draft').unlink()
        device(directory / '3/www/draft')
        assert self._read(plan) == [{'there': True, 'files': True, 'deleted': n == 3, 'deletions': True, 'marks': 0} for n in (1, 2, 3)]

    def test_the_mark_left_as_it_is(self, plan):
        last = self._read(plan[0])[2]
        assert last['files'] and not last['deletions'] and last['marks'] == 1

    def test_two_layers_exchanged_or_one_changed(self, plan):
        plan, directory, _ = plan
        (directory / '1/etc/passwd').write_text('changed\n')
        plan['directories'][1:] = plan['directories'][:0:-1]
        assert [layer['files'] for layer in self._read(plan)] == [False, False, False]

    def test_a_layer_that_is_missing(self, plan):
        plan, directory, _ = plan
        plan['directories'][2] = str(directory / 'nowhere')
        assert self._read(plan)[2]['there'] is False

    def test_the_options_of_an_overlay_and_its_line_of_fstab(self, plan, monkeypatch):
        plan, directory, _ = plan
        root = str(directory / '2')
        line = f"60 20 0:50 / {root} rw - overlay overlay rw,lowerdir=/l/3:/l/1,upperdir=/c/a,workdir=/w/a"
        real = box_probe.read
        texts = {'/proc/self/mountinfo': line, '/etc/fstab': f"# a line\noverlay {root}/ overlay lowerdir=/l/3:/l/1 0 0\n/dev/a /b ext4\n"}
        monkeypatch.setattr(box_probe, 'read', lambda path: texts.get(str(path)) or real(path))
        found = box_probe.read_layers({**plan, 'roots': [root, '/nowhere'], 'read': ['/www/page', '/none']})['roots']
        assert found[root] == {'type': 'overlay', 'lower': ['/l/3', '/l/1'], 'upper': '/c/a', 'work': '/w/a',
                               'files': {'/www/page': 'old\n', '/none': None}, 'fstab': [['overlay', 'lowerdir=/l/3:/l/1']]}
        assert found['/nowhere']['type'] == '' and found['/nowhere']['fstab'] == []

    def test_a_layer_made_by_a_student(self, tmp_path):
        (tmp_path / 'layer.tar').write_bytes(box_run.layer({'etc/motd': 'hello\n', 'etc/hostname': None}))
        found = box_probe.read_archive(str(tmp_path / 'layer.tar'))
        assert found == {'etc': 'd', 'etc/motd': 'f hello\n', boxes.whiteout('etc/hostname'): 'f '}


#: engines a student may write: what `mini run <archive> <command>` prints for the four commands of the probe
ENGINE = '''#!{python}
import os, re, sys, tarfile, json, io
args = sys.argv[3:]
files = {{}}
with tarfile.open(sys.argv[2]) as tar:
    names = json.load(tar.extractfile("manifest.json"))[0]["Layers"]
    for name in {order}:
        with tarfile.open(fileobj=io.BytesIO(tar.extractfile(name).read())) as layer:
            for m in layer.getmembers():
                if ".wh." in m.name:
                    {delete}
                elif m.isreg():
                    files["/" + m.name] = layer.extractfile(m).read().decode()
{more}
if args[0] == "cat":
    print("".join(files[a] for a in args[1:]), end="")
elif "ls -a" in args[2]:
    print("\\n".join([".", ".."] + sorted(f[5:] for f in files if f.startswith("/srv/"))))
elif "exit" in args[2]:
    sys.exit({status})
else:
    print({inside})
'''
RIGHT = {'order': 'names', 'delete': 'files.pop("/" + m.name.replace(".wh.", ""), None)', 'more': '', 'inside': '"1\\n3\\n1"',
         'status': 'int(args[2].split()[1])'}


class TestMini:
    @pytest.fixture()
    def run(self, base, tmp_path, monkeypatch):
        monkeypatch.setattr(box_probe, 'mounts', lambda pid: [])
        monkeypatch.setattr(box_probe, 'temporary', lambda: {str(p) for p in (tmp_path / 'tmp').iterdir()})
        (tmp_path / 'tmp').mkdir()

        def _run(**change):
            program = tmp_path / 'mini'
            program.write_text(ENGINE.format(python=sys.executable, **{**RIGHT, **change}))
            program.chmod(0o755)
            return {key for key, value in box_probe.read_mini({'program': str(program)}).items() if value}
        _run.directory = tmp_path / 'tmp'
        return _run

    def test_a_right_engine(self, run):
        assert run() == {'order', 'deleted', 'isolated', 'status', 'clean'}

    def test_each_mistake_costs_its_own_point(self, run):
        everything = {'order', 'deleted', 'isolated', 'status', 'clean'}
        assert run(order='reversed(names)') == everything - {'order', 'deleted'}
        assert run(delete='pass') == everything - {'deleted'}
        assert run(status='0') == everything - {'status'}
        assert run(inside='"812\\n60\\n1"') == everything - {'isolated'}            # no namespace of its own
        assert run(inside='"1\\n3\\n0"') == everything - {'isolated'}               # a chroot: no mount on /
        assert run(more=f'open("{run.directory}/left", "w").close()') == everything - {'clean'}

    def test_no_engine(self, tmp_path):
        assert box_probe.read_mini({'program': str(tmp_path / 'none')}) == {}


class TestProbe:
    def test_a_reading_that_fails_says_so_and_the_others_go_on(self, tmp_path, monkeypatch, capsys):
        plan = {'archive': str(tmp_path / 'none.tar'), 'owners': {'tree': str(tmp_path), 'files': ['/x']}}
        monkeypatch.setattr(sys, 'argv', ['box_probe.py', json.dumps(plan)])
        assert box_probe.main() == 0
        text = capsys.readouterr().out
        assert json.loads(text)['archive']['error'].startswith('FileNotFoundError')
        assert boxes.parse_probe(text) == {'archive': {}, 'owners': {'met': [[os.getuid(), os.stat(tmp_path).st_gid]], 'files': {'/x': None}}}

    @pytest.mark.parametrize('text', [None, '', 'sh: not found', '[1]', '{"boxes": '])
    def test_an_answer_that_is_none(self, text):
        assert boxes.parse_probe(text) == {}

    def test_the_two_forms_of_a_page(self):
        assert boxes.parse_page('box: demo\nclient: 192.0.2.7\n') == {'box': 'demo', 'client': '192.0.2.7'}
        assert boxes.parse_page('SERVER=client\nCLIENT_IP=192.0.2.7\n') == {'server': 'client', 'client_ip': '192.0.2.7'}
        assert boxes.parse_page(None) == {}


# ---------------------------------------------------------------------------
# a box as the lab reads it
# ---------------------------------------------------------------------------


def _found(**change):
    """What the probe prints for a box with everything of its own (from a real machine)."""
    own = dict.fromkeys(box_probe.NAMESPACES, True)
    return {'argv': ['sleep', 'infinity'], 'numbers': ['1837', '1'], 'own': own, 'hostname': 'x', 'uid': 0, 'root': '/',
            'first': ['sleep', 'infinity'], 'proc_of_host': False, 'uid_map': [['0', '300000', '65536']], 'gid_map': [['0', '300000', '65536']],
            'capabilities': {'CapPrm': '0000000000000401', 'CapEff': '0000000000000401', 'CapBnd': '0000000000000401'},
            'no_new_privs': '1', 'cgroup': '/boxes/x', 'cgroup_seen': '/', 'limits': {'cpu.max': '25000 100000', 'memory.max': 'max'},
            'mounts': [{'point': '/', 'root': '/srv/x'}, {'point': '/a', 'root': '/1'}, {'point': '/a', 'root': '/2'}], **change}


class TestBox:
    def test_everything_of_its_own(self):
        box = boxes.Box(_found())
        assert box and box.runs() and box.own('uts', 'net', 'cgroup') and box.is_first and box.own_proc and box.pivoted
        assert box.limited_to(['net_bind_service', 'chown']) and box.no_new_privs and box.maps(300000) and box.cpu_percent == 25
        assert box.mount('/a')['root'] == '/2' and box.mount('/b') == {}

    def test_a_box_that_does_not_run(self):
        box = boxes.Box(None)
        assert not (box or box.runs() or box.own('uts') or box.is_first or box.own_proc or box.pivoted or box.no_new_privs
                    or box.limited_to([]) or box.maps(0) or box.mount('/') or box.of_host or box.devices or box.file('/x'))
        assert box.cpu_percent is None and box.owner('/x') is None and box.cgroup == box.limit('pids.max') == ''

    def test_a_shell_left_as_the_first_process(self):
        """`exec` forgotten: the program is not number 1, but its /proc is right."""
        box = boxes.Box(_found(numbers=['1837', '3'], first=['sh', '-c', 'hostname x; sleep infinity']))
        assert box.runs() and not box.is_first and box.own_proc

    def test_the_proc_of_the_host_or_none(self):
        assert not boxes.Box(_found(first=['/sbin/init'], proc_of_host=True)).own_proc
        assert not boxes.Box(_found(first=[])).own_proc

    def test_a_chroot_is_no_pivot(self):
        assert not boxes.Box(_found(root='/srv/boxes/x/root')).pivoted

    @pytest.mark.parametrize('argv, right', [
        (['/usr/bin/sleep', 'infinity'], True), (['busybox', 'sleep', 'infinity'], True), (['sleep', '3600'], False), (['sh'], False)])
    def test_its_program(self, argv, right):
        assert boxes.Box(_found(argv=argv)).runs() is right

    def test_rights_that_are_not_exact(self):
        rights = _found()['capabilities']
        assert not boxes.Box(_found()).limited_to(['chown'])
        assert not boxes.Box(_found(capabilities={**rights, 'CapBnd': '000001ffffffffff'})).limited_to(['net_bind_service', 'chown'])
        assert not boxes.Box(_found(uid_map=[['0', '0', '1'], ['1', '300000', '65536']])).maps(300000)

    @pytest.mark.parametrize('text, percent', [('max 100000', None), ('20000 100000', 20), ('2000 10000', 20), ('', None), ('1 0', None)])
    def test_the_share_of_a_processor(self, text, percent):
        assert boxes.Box(_found(limits={'cpu.max': text})).cpu_percent == percent

    @pytest.mark.parametrize('typed', ['CAP_CHOWN', 'cap_chown', ' chown '])
    def test_a_typed_capability(self, typed):
        assert boxes.capability(typed) == 'chown'
        assert boxes.capability(None) == ''

    def test_a_small_dev(self):
        small = {'null': 'c 1:3', 'zero': 'c 1:5', 'urandom': 'c 1:9'}
        assert boxes.small_dev({**small, 'shm': 'd', 'tty': 'c 5:0'})
        for change in ({'ubda': 'b 98:0'}, {'kmsg': 'c 1:11'}, {'null': '-'}):
            assert not boxes.small_dev({**small, **change})


class TestScripts:
    def test_the_settings_can_be_edited_and_are_read_back(self):
        settings = {'name': 'demo', 'program': ['sleep', 'infinity'], 'mounts': [{'type': 'proc', 'target': '/proc'}], 'memory': 1}
        text = boxes.settings_text(settings)
        assert json.loads(text) == settings and '  "program": ["sleep", "infinity"],\n' in text

    def test_a_given_container_in_the_open_or_not(self):
        shown = _written(boxes.given_script('demo', {'program': ['x']}))
        assert json.loads(shown['/srv/boxes/demo/box.json']) == {'name': 'demo', 'program': ['x']}
        hidden = _written(boxes.given_script('demo', {'program': ['a secret']}, hidden=True))
        assert set(hidden) == {'/var/lib/boxes/demo', '/srv/boxes/demo/start'}
        assert b'secret' not in hidden['/var/lib/boxes/demo'] and b'a secret' in zlib.decompress(hidden['/var/lib/boxes/demo'])

    @pytest.mark.parametrize('name', ['', 'a b', '../x', 'Demo', 'a-name', 'x' * 13])
    def test_a_name_that_is_refused(self, name):
        with pytest.raises(ValueError):
            boxes.start_script(name, '#!/bin/sh\n')

    def test_the_unit_holds_nothing_of_the_solution(self):
        for word in ('unshare', 'Private', 'Protect', 'Memory', 'Tasks', 'Capability', 'NoNew', 'Slice'):
            assert word not in boxes.UNIT

    def test_every_script_is_read_by_bash(self):
        script = (boxes.install_script() + boxes.tree_script('/srv/x', {'etc/motd': 'a\n'}) + boxes.network_units_script(['demo', 'web'])
                  + boxes.image_script('/srv/i.tar', 'i:1', TestImages.LAYERS) + boxes.start_script('demo', '#!/bin/sh\n'))
        for text in (script, boxes.NETWORK_CLEAN):
            done = subprocess.run(['bash', '-n'], input=text, capture_output=True, text=True)
            assert done.returncode == 0, done.stderr

    def test_the_two_programs_are_the_files_of_this_directory(self):
        files = _written(boxes.install_script())
        for path in (boxes.RUN, boxes.PROBE):
            assert files[path] == (_REPO / 'lib' / Path(path).name).read_bytes()

    def test_the_programs_need_the_standard_library_only(self):
        """They are run in a machine, where neither `SRE` nor the other modules of lib/ are."""
        for name in ('box_run', 'box_probe'):
            spec = importlib.util.spec_from_file_location(name, _REPO / 'lib' / f'{name}.py')
            names = re.findall(r'^(?:import|from) (\w+)', Path(spec.origin).read_text(), flags=re.M)
            assert set(names) - set(sys.stdlib_module_names) <= {'box_run'}
