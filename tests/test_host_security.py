"""lib/host_security.py and lib/host_security_app.py: the given service (run here for real), its profile, what an evaluation
reads of both, the references of AIDE, the settings that Lynis looks at."""
import configparser
import hashlib
import importlib.util
import re
import shutil
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import host_security as hs  # noqa: E402
import host_security_app  # noqa: E402

SERVICE = hs.Service('shop', 8123, 'digest-of', ('head', 'sort'))
LOW = hs.Service('shop', 82, 'digest-of', ('head', 'sort'), notes='/srv/shop/notes')
DOCUMENT = 'pear 12\napple 7\nfig 3\n'


class TestService:
    def test_the_helper(self, tmp_path):
        (tmp_path / 'doc').write_text(DOCUMENT)
        script = tmp_path / 'helper'
        script.write_text(hs.render_helper(SERVICE))
        done = subprocess.run(['sh', str(script), str(tmp_path / 'doc')], capture_output=True, text=True)
        assert (done.returncode, done.stdout) == (0, 'first line: pear 12\nfirst in order: apple 7\n')
        assert done.stdout == hs.helper_answer(SERVICE, DOCUMENT)
        assert subprocess.run(['sh', str(script), str(tmp_path / 'doc'), '--copy', str(tmp_path / 'copy')]).returncode == 0
        assert (tmp_path / 'copy').read_text() == DOCUMENT
        assert subprocess.run(['sh', str(script), str(tmp_path / 'none')], capture_output=True).returncode == 1

    @pytest.mark.skipif(sys.platform != 'linux' or not shutil.which('cksum'), reason='the tools of GNU coreutils')
    @pytest.mark.parametrize('tool', sorted(hs.TOOLS))
    def test_every_tool_prints_what_python_computes(self, tmp_path, tool):
        service = hs.Service('shop', 1, 'h', (tool,))
        (tmp_path / 'doc').write_text(DOCUMENT)
        done = subprocess.run(['sh', '-c', hs.render_helper(service), 'h', str(tmp_path / 'doc')], capture_output=True, text=True)
        if 'unrecognized option' in done.stderr:
            pytest.skip('an older cksum')
        assert done.stdout == hs.helper_answer(service, DOCUMENT)

    def test_the_unit_has_the_capability_only_when_it_needs_it(self):
        assert 'AmbientCapabilities=CAP_NET_BIND_SERVICE' in hs.render_service_unit(LOW)
        assert 'Capabilities' not in hs.render_service_unit(SERVICE)

    def test_the_configuration_is_the_one_the_program_reads(self):
        config = configparser.ConfigParser(interpolation=None)
        config.read_string(hs.render_service_conf(LOW))
        assert set(config['service']) == {'address', 'port', 'pages', 'documents', 'notes', 'log', 'helper'}
        assert config['service']['notes'] == '/srv/shop/notes' and SERVICE.notes_dir == '/var/lib/shop'

    @pytest.mark.parametrize('script', [hs.install_service(SERVICE, {'a.txt': 'x\n', 'old/b.txt': 'y\n'}, 'hello\n'),
                                        hs.confine(LOW, hs.render_profile(LOW), hs.render_local(LOW))])
    def test_the_scripts_are_read_by_a_shell(self, script):
        assert subprocess.run(['sh', '-n'], input=script, text=True).returncode == 0


class TestApplication:
    """The program of lib/host_security_app.py on a free port, with its three flaws."""

    @pytest.fixture()
    def ask(self, tmp_path):
        for name in ('pages', 'documents/old', 'notes', 'elsewhere'):
            (tmp_path / name).mkdir(parents=True)
        (tmp_path / 'pages/index.html').write_text('hello\n')
        (tmp_path / 'documents/june.txt').write_text(DOCUMENT)
        (tmp_path / 'documents/old/may.txt').write_text('may\n')
        (tmp_path / 'elsewhere/secret').write_text('salaries\n')
        (tmp_path / 'helper').write_text(hs.render_helper(SERVICE))
        (tmp_path / 'helper').chmod(0o755)
        with host_security_app.Server(('127.0.0.1', 0), host_security_app.Handler) as server:
            server.settings = {'pages': f'{tmp_path}/pages', 'documents': f'{tmp_path}/documents', 'notes': f'{tmp_path}/notes',
                               'log': f'{tmp_path}/log', 'helper': f'{tmp_path}/helper'}
            threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.02}, daemon=True).start()

            def _ask(path, data=None):
                try:
                    with urllib.request.urlopen(f'http://127.0.0.1:{server.server_address[1]}{path}', data, timeout=10) as answer:
                        return answer.status, answer.read().decode()
                except urllib.error.HTTPError as e:
                    return e.code, e.read().decode()
            yield _ask
            server.shutdown()

    def test_its_work(self, ask, tmp_path):
        assert ask('/') == (200, 'hello\n')
        assert ask('/document?name=june.txt') == (200, DOCUMENT) and ask('/document?name=old/may.txt') == (200, 'may\n')
        assert ask('/note?name=n', b'one')[0] == 200 and ask('/note?name=n', b' two')[0] == 200
        assert ask('/note?name=n') == (200, 'one two')
        assert ask('/summary?of=june.txt') == (200, hs.helper_answer(SERVICE, DOCUMENT))
        lines = (tmp_path / 'log').read_text().splitlines()
        assert len(lines) == 7 and lines[0].endswith(' GET / 200')

    def test_a_request_is_in_the_log_before_its_answer(self, ask, tmp_path):
        """The evaluation asks, then reads the log at once."""
        for i in range(40):
            ask(f'/note?name=k{i}')
            assert f'name=k{i} 404' in (tmp_path / 'log').read_text()

    def test_its_flaws(self, ask, tmp_path):
        assert ask('/document?name=../elsewhere/secret') == (200, 'salaries\n')
        assert ask('/note?name=../elsewhere/new', b'x')[0] == 200 and (tmp_path / 'elsewhere/new').read_text() == 'x'
        assert 'uid=' in ask('/summary?of=june.txt%3Bid')[1]

    def test_what_is_wrong_is_an_answer(self, ask):
        assert ask('/nothing')[0] == 404 and ask('/document?name=none')[0] == 404 and ask('/document')[0] == 400
        assert ask('/summary?of=none')[0] == 500


class TestProfile:
    def test_it_allows_the_work_and_nothing_else(self):
        text = hs.render_profile(SERVICE)
        assert 'capability' not in text and 'capability net_bind_service,' in hs.render_profile(LOW)
        rules = [line.strip() for line in text.splitlines() if line.strip().startswith(('/', 'owner'))]
        assert '/srv/shop/documents/** r,' in rules and '/usr/local/lib/shop/digest-of rix,' in rules and '/usr/bin/head ix,' in rules
        assert '/etc/shop.conf r,' in rules and not any(rule.endswith(('Ux,', 'ux,')) or '/** rw' in rule for rule in rules)
        assert text.count('{') == text.count('}') == 1

    @pytest.mark.parametrize('fault', hs.FAULTS)
    def test_each_fault_changes_one_thing(self, fault):
        right, wrong = (hs.render_profile(LOW, faults, old_notes='/var/lib/shop').splitlines() for faults in ((), (fault,)))
        changed = set(right) ^ set(wrong)
        assert len(changed) == {hs.CAPABILITY: 1, hs.DENIED: 0}.get(fault, 2)
        assert hs.render_local(LOW).splitlines()[-1] == 'deny /srv/shop/pages/** r,'

    def test_the_profile_of_the_helper(self):
        """A shell script with a profile of its own must be allowed to read its interpreter: `ix` alone ends in a segmentation fault."""
        text = hs.render_profile(SERVICE, helper_profile=True)
        own = text[text.index('profile helper {'):]
        assert '/usr/local/lib/shop/digest-of Cx -> helper,' in text and '/usr/bin/dash rix,' in own and '/usr/bin/sort ix,' in own
        assert '/var/lib/shop' not in own and 'network' not in own and '/usr/bin/sort' not in text[:text.index('profile helper {')]


# -- what an evaluation reads ----------------------------------------------------------


def _found(service=SERVICE, **changes):
    """The outputs of a service that works, confined; *changes*: by the name of the command."""
    outputs = {
        'ready': '', 'unit': 'MainPID=812\nActiveState=active\nUnitFileState=enabled\n', 'label': f'{service.program} (enforce)\n',
        'page': 'hello\n\n200', 'document': f'{DOCUMENT}\n200', 'note': f'25 bytes added\n\n200\n{hs.CHECK_TEXT}\n200',
        'summary': f'{hs.helper_answer(service, DOCUMENT)}\n200', 'log': '1\n', 'read': "Permission denied: '/srv/x'\n\n403",
        'write': 'Permission denied\n\n403\n', 'conf': 'Permission denied\n\n403', 'run': '/bin/sh: 1: id: Permission denied\n\n500',
        'enabled': 'enabled\n', 'profiles': f'== usr.local.bin.shop\n{service.program} {{\n', 'deep': 'may\n\n200', 'copy': 'x\n\n500\n'}
    return {key: (value, 0) for key, value in {**outputs, **changes}.items()}


def _state(service=SERVICE, **changes):
    return hs.read_service(service, _found(service, **changes), DOCUMENT, 'hello\n', 'salaries\n', 'may\n')


class TestReading:
    ALL = {'page', 'document', 'summary', 'deep', 'note', 'log'}

    def test_a_service_that_works_in_its_cage(self):
        state = _state()
        assert state.confined and state.lasting and state.works == self.ALL and state.open == set()

    @pytest.mark.parametrize('name, output, flaw', [
        ('read', 'salaries\n\n200', 'read'), ('write', '1 bytes added\n\n200\nWRITTEN\n', 'write'), ('conf', '0 bytes added\n\n200', 'conf'),
        ('run', 'lines: 3\nuid=995(shop) gid=995(shop)\n\n200', 'run'), ('copy', 'x\n\n200\nWRITTEN\n', 'copy')])
    def test_each_flaw(self, name, output, flaw):
        assert _state(**{name: output}).open == {flaw}

    @pytest.mark.parametrize('name, output', [('page', 'hello\n\n403'), ('document', 'other\n\n200'), ('summary', 'Permission denied\n\n500'),
                                              ('log', '0\n'), ('note', "Permission denied\n\n403\nNo such file\n\n404"), ('deep', '')])
    def test_each_function(self, name, output):
        assert _state(**{name: output}).works == self.ALL - {name}

    @pytest.mark.parametrize('label', ['unconfined\n', '/usr/local/bin/shop (complain)\n', '', '/usr/local/bin/shop (unconfined)\n'])
    def test_not_confined(self, label):
        assert not _state(label=label).confined

    def test_nothing_was_read(self):
        state = hs.read_service(SERVICE, {}, DOCUMENT, 'hello\n', 'salaries\n')
        assert not state.running and not state.confined and not state.lasting and state.works == state.open == set()

    @pytest.mark.parametrize('header, lasting', [
        ('/usr/local/bin/shop {', True), ('profile shop /usr/local/bin/shop {', True), ('profile /usr/local/bin/shop {', True),
        ('/usr/local/bin/shop flags=(attach_disconnected) {', True), ('/usr/local/bin/shop flags=(complain) {', False),
        ('/usr/local/bin/shop (complain) {', False), ('/usr/local/bin/other {', False), ('  /usr/local/bin/shop {  # ours', True),
        ('profile "shop" "/usr/local/bin/shop" {', True), ('/usr/local/bin/shop flags=(attach_disconnected,complain) {', False)])
    def test_the_profile_that_a_boot_loads(self, header, lasting):
        assert _state(profiles=f'== shop\n{header}\n').lasting is lasting

    def test_a_profile_with_a_name_of_its_own(self):
        assert _state(label='web (enforce)\n', profiles='== shop\nprofile web {\n').lasting
        assert not _state(enabled='disabled\n').lasting

    def test_the_commands(self):
        commands = hs.service_cmds(SERVICE, 'june.txt', '/srv/hr/pay.csv', deep='old/may.txt', copy=True)
        assert set(commands) == set(_found()) and not any('\n' in c or '@@@' in c for c in commands.values())
        assert {'deep', 'copy'}.isdisjoint(hs.service_cmds(SERVICE, 'june.txt', '/srv/hr/pay.csv'))
        for command in commands.values():
            assert subprocess.run(['sh', '-n'], input=command, text=True).returncode == 0
            assert not re.search(r'https?://(?!127\.0\.0\.1:8123/)', command)


# -- AIDE, Lynis -----------------------------------------------------------------------


REFERENCE = """@@begin_db
@@db_spec name attr perm uid gid size mtime sha256
/usr/local/bin/backup 12345 100755 0 0 21 1790000000 %s
/srv/site/my%%20page 12345 100644 0 0 5 1790000000 0
/broken 12
@@end_db
""" % hs.aide_hash('#!/bin/sh\necho hello\n')


class TestReference:
    def test_a_database(self):
        entries = hs.parse_aide_db(REFERENCE)
        assert set(entries) == {'/usr/local/bin/backup', '/srv/site/my page'}
        assert entries['/usr/local/bin/backup']['sha256'] == hs.aide_hash('#!/bin/sh\necho hello\n')
        assert hs.watched(entries['/usr/local/bin/backup']) and not hs.watched(entries['/srv/site/my page']) and not hs.watched(None)
        assert hs.parse_aide_db(None) == hs.parse_aide_db('gzip: no such file') == {}

    def test_a_hash_that_is_weak_does_not_count(self):
        entry = {'perm': '100755', 'uid': '0', 'gid': '0', 'md5': 'xx'}
        assert not hs.watched(entry) and hs.watched({**entry, 'sha512': 'xx'}) and not hs.watched({'perm': '1', 'sha512': 'xx'})

    def test_a_hash_as_aide_writes_it(self):
        assert hs.aide_hash('') == '47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='
        assert len(hs.aide_hash('x')) == 44 and hashlib.sha256(b'x').hexdigest() not in hs.aide_hash('x')

    def test_a_report(self):
        report = hs.render_aide_report('2027-01-05 08:00:00', 1200, ['/usr/local/sbin/b', '/etc/a'], [('/etc/z', '10', '30'), ('/etc/c', '9', '9')])
        assert re.search(r'Total number of entries:\t1200\n  Added entries:\t\t2\n  Removed entries:\t\t0\n  Changed entries:\t\t2\n', report)
        assert report.index('f++++++++++++++++++: /etc/a') < report.index('f++++++++++++++++++: /usr/local/sbin/b') < report.index('/etc/c')
        assert 'f = ... mc. H      : /etc/c\nf > ... mc. H      : /etc/z\n' in report


class TestSettings:
    def test_words(self):
        assert hs.parse_words('# UMASK 077\nUMASK\t\t022\nUMASK 027  # policy\nALONE\n') == {'UMASK': '027'} and hs.parse_words(None) == {}

    def test_skipped_tests(self):
        assert hs.parse_skipped_tests('# skip-test=A-1\nskip-test=FILE-6310\n skip-test = SSH-7408:loglevel  # why\n') == ['FILE-6310', 'SSH-7408:loglevel']

    def test_modules(self):
        found = hs.parse_module_installs('install usb-storage /bin/false\n# install rds /bin/true\n  install dccp   /usr/bin/true # no\nblacklist tipc\n')
        assert found == {'usb_storage': '/bin/false', 'dccp': '/usr/bin/true'}


def test_the_given_program_needs_the_standard_library_only():
    """It is copied alone to the guest."""
    source = (_REPO / 'lib' / 'host_security_app.py').read_text()
    names = set(re.findall(r'^(?:import|from) (\w+)', source, re.M))
    assert names <= set(sys.stdlib_module_names) and hs.service_source() == source
    assert importlib.util.find_spec('host_security_app') is not None
