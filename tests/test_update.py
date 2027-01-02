"""
`sre update` refreshes the installed tree from the GitHub repository: the pure logic of
`SRE.update` (GitHub answers, tarball, install plan, three-way merge of params.py, state file,
permissions) and the sequence of `SRE.command.update.action_update()` (checks, prompts, wipe as a
subprocess, files replaced, state written, make targets).  No network, no root: the HTTP opener,
the privilege helpers, `subprocess.run`, what gives a file its owner and the prompts are replaced.

`lab/` and `lib/` of an installed tree belong to the sre user, whose rights the code of a lab has,
and the update runs as root: `TestTheTreesOfTheAccount` plants what that user can plant there
(links, fifos, a directory swapped) and looks at what is outside the tree afterwards.
"""
import email.message
import errno
import io
import json
import os
import re
import stat
import sys
import tarfile
import urllib.error
from pathlib import Path
from types import SimpleNamespace

import pytest

from SRE import params
from SRE import update as upd
from SRE.command import update as update_cmd

SHA = 'f' * 40
OLD_SHA = 'a' * 40
TOP = f'sysreseval-{SHA}'

OLD_PARAMS = '''import os
from typing import Literal
from pathlib import Path

sre_uid = 1000  # the site's uid
sre_gid = 1100
main_sre_dir = "/opt/sre"
_candidate = Path(__file__).resolve().parent.parent.parent
if (_candidate / "src" / "sre.py").is_file():
    main_sre_dir = str(_candidate)
del _candidate
debug_mode = True
max_docker_concurrency = 16
execute_commands_on_host: Literal["shell", "split", False] = "split"
old_param = 1
switch_user_commands = ("help", "showinfo")
pdf_font_files = {
    '': "a.ttf",
    'B': "b.ttf",
}
sre_version = "0.9.1"
default_docker_image_version = "1.30"
if debug_mode:
    sre_pub_dir = os.environ.get("SRE_PUB_DIR", "/x")


class SRE:
    args = None


def f(x):
    return x
'''

NEW_PARAMS = '''import os
from typing import Literal
from pathlib import Path

sre_uid = 1100
sre_gid = 1100
main_sre_dir = "/opt/sre"
_candidate = Path(__file__).resolve().parent.parent.parent
if (_candidate / "src" / "sre.py").is_file():
    main_sre_dir = str(_candidate)
del _candidate
debug_mode = False
max_docker_concurrency = 32
execute_commands_on_host: Literal["shell", "split", False] = "shell"
new_param = 7
switch_user_commands = (
    "help", "showinfo",
    "vlan/create",
)
pdf_font_files = {
    '': "a.ttf",
    'B': "b.ttf",
}
sre_version = "0.9.2"
default_docker_image_version = "1.31"
if debug_mode:
    sre_pub_dir = os.environ.get("SRE_PUB_DIR", "/x")


class SRE:
    args = None


def f(x):
    return x
'''

# pristine values of the installed version: sre_uid and execute_commands_on_host were customised
# here, max_docker_concurrency both here and upstream (conflict), switch_user_commands upstream only
UPSTREAM = {'sre_uid': '1100', 'sre_gid': '1100', 'main_sre_dir': "'/opt/sre'", 'debug_mode': 'False',
            'max_docker_concurrency': '8', 'execute_commands_on_host': "'shell'", 'old_param': '1',
            'switch_user_commands': "('help', 'showinfo')", 'sre_version': "'0.9.1'",
            'default_docker_image_version': "'1.30'"}

OLD_MAKEFILE = "venv:\n\trm -rf venv\n\t# a comment\n\tpip install a\n\nfonts:\n\techo x\n"
NEW_MAKEFILE = "venv:\n\trm -rf venv\n\t# another comment\n\tpip install a\n\tpip install b\n\nfonts:\n\techo x\n"

UPSTREAM_FILES = {
    'Makefile': NEW_MAKEFILE,
    'README.md': 'new readme\n',
    'src/sre.py': 'print("new")\n',
    'src/SRE/__init__.py': '',
    'src/SRE/params.py': NEW_PARAMS,
    'src/SRE/command/__init__.py': '',
    'src/SRE/command/newcmd.py': 'def action_newcmd():\n    pass\n',
    'lab/sre/x.py': 'x = 2\n',
    'lab/sre/sub/y.py': 'y = 1\n',
    'lab/other/z.py': 'z = 1\n',
    'lib/a.py': 'a = 2\n',
    'lib/new.py': 'n = 1\n',
    'sbin/sre': '#!/bin/sh\n',
    'scripts/etc/sudoers.d-sre': 'new rule\n',
    'scripts/vde-switch-build.sh': ': "${VDE_COMMIT:=new}"\n',
    'src/sre-cable/sre-cable.c': 'int new;\n',
    'docs/html/index.html': '<html/>\n',
}
EXECUTABLE = {'sbin/sre'}

INSTALLED_FILES = {
    'Makefile': OLD_MAKEFILE,
    'README.md': 'old readme\n',
    'src/sre.py': 'print("old")\n',
    'src/SRE/__init__.py': '',
    'src/SRE/params.py': OLD_PARAMS,
    'src/SRE/params.py.bak.20260101-000000': 'ancient\n',
    'src/SRE/command/__init__.py': '',
    'src/SRE/command/oldcmd.py': 'def action_oldcmd():\n    pass\n',
    'src/SRE/__pycache__/params.cpython-313.pyc': 'bytecode',
    'lab/sre/x.py': 'x = 1\n',
    'lab/sre/old.py': 'gone upstream\n',
    'lab/em/mine.py': 'mine = 1\n',
    'lib/a.py': 'a = 1\n',
    'lib/local.py': 'local = 1\n',
    'lib/dropped.py': 'd = 1\n',
    'sbin/sre': '#!/bin/sh\nold\n',
    'scripts/etc/sudoers.d-sre': 'old rule\n',
    'venv/bin/python': 'venv',
    'build/exetests/x': 'build',
    'graphics/fonts/DejaVuSans.ttf': 'font',
    'bin/sre-wrapper': 'binary',
    'bin/sre-vde-switch': 'switch',
    'bin/sre-cable': 'cable',
    'src/sre-cable/sre-cable.c': 'int old;\n',
    'scripts/vde-switch-build.sh': ': "${VDE_COMMIT:=old}"\n',
    'docs/html/index.html': '<html/>\n',
}
# what a previous update installed (or the git index): names the files upstream dropped since
INSTALLED_MANIFEST = ['Makefile', 'README.md', 'src/sre.py', 'src/SRE/__init__.py', 'src/SRE/params.py',
                      'src/SRE/command/__init__.py', 'src/SRE/command/oldcmd.py', 'lab/sre/x.py',
                      'lab/sre/old.py', 'lib/a.py', 'lib/dropped.py', 'sbin/sre',
                      'scripts/etc/sudoers.d-sre', 'docs/html/index.html']


def write_tree(root: Path, files: dict[str, str], executable=()) -> Path:
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        if rel in executable:
            path.chmod(0o755)
    return root


@pytest.fixture
def upstream_tree(tmp_path):
    return write_tree(tmp_path / 'upstream', UPSTREAM_FILES, EXECUTABLE)


@pytest.fixture
def tarball(tmp_path, upstream_tree):
    """The source tarball as codeload serves it: one top directory `sysreseval-<sha>`, a PAX
    comment with the commit; plus a symlink and a `..` member that must be skipped."""
    path = tmp_path / 'source.tar.gz'
    with tarfile.open(path, 'w:gz', format=tarfile.PAX_FORMAT, pax_headers={'comment': SHA}) as tar:
        tar.add(upstream_tree, arcname=TOP)
        link = tarfile.TarInfo(f'{TOP}/lib/link.py')
        link.type = tarfile.SYMTYPE
        link.linkname = '/etc/passwd'
        tar.addfile(link)
        evil = tarfile.TarInfo(f'{TOP}/../evil.txt')
        evil.size = 4
        tar.addfile(evil, io.BytesIO(b'evil'))
    return path


@pytest.fixture
def installed(tmp_path):
    root = write_tree(tmp_path / 'opt_sre', INSTALLED_FILES, EXECUTABLE)
    (root / '.git').mkdir()
    (root / '.git' / 'HEAD').write_text('ref: refs/heads/main\n')
    (root / '.git' / 'refs' / 'heads').mkdir(parents=True)
    (root / '.git' / 'refs' / 'heads' / 'main').write_text(OLD_SHA + '\n')
    return root


class Given:
    """In place of `upd._give`: the owner each file and directory was given, by inode (a plain
    user gives nothing away); the mode is really set."""

    def __init__(self):
        self.owners = {}
        self.modes = {}

    def __call__(self, fd, owner, mode):
        inode = os.fstat(fd).st_ino
        self.owners[inode] = owner
        self.modes[inode] = mode
        os.fchmod(fd, mode)

    def owner(self, path: Path):
        """The owner given to what *path* names now (not followed), None when it was given none."""
        return self.owners.get(os.lstat(path).st_ino)

    def mode(self, path: Path):
        return self.modes.get(os.lstat(path).st_ino)


IDS = dict(sre_uid=1100, sre_gid=1101)


def state_of(root: Path, **kwargs) -> upd.UpdateState:
    state = upd.UpdateState(commit=OLD_SHA, ref='0.9.1', updated_at='2026-01-01T00:00:00',
                            previous_commit=None, files=list(INSTALLED_MANIFEST), params_upstream=dict(UPSTREAM))
    for key, value in kwargs.items():
        setattr(state, key, value)
    upd.write_state(root, state)
    return state


# --- GitHub ------------------------------------------------------------------------------------

class FakeResponse:
    def __init__(self, body: bytes, headers=None):
        self._body = io.BytesIO(body)
        self.headers = email.message.Message()
        for key, value in (headers or {}).items():
            self.headers[key] = value

    def read(self, n=-1):
        return self._body.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def fake_opener(answers: dict, requests: list):
    """`answers`: url -> bytes | dict (JSON) | Exception."""
    def opener(request, timeout=None):
        requests.append(request)
        answer = answers.get(request.full_url, KeyError(request.full_url))
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, dict):
            answer = json.dumps(answer).encode()
        return FakeResponse(answer)
    return opener


def http_error(url, code, headers=None):
    message = email.message.Message()
    for key, value in (headers or {}).items():
        message[key] = value
    return urllib.error.HTTPError(url, code, 'error', message, io.BytesIO(b''))


API = 'https://api.github.com'
REPO = 'sysreseval/sysreseval'
KW = dict(repository=REPO, api_url=API, timeout=5)


class TestGithub:
    def test_latest_release_then_its_commit(self):
        requests = []
        opener = fake_opener({
            f'{API}/repos/{REPO}/releases/latest': {'tag_name': '0.11.0'},
            f'{API}/repos/{REPO}/commits/0.11.0': {'sha': SHA, 'commit': {'committer': {'date': '2026-10-07T10:19:24Z'}}},
        }, requests)
        target = upd.resolve_release(opener=opener, **KW)
        assert target == upd.Target(commit=SHA, ref='0.11.0', kind=upd.KIND_RELEASE, date='2026-10-07T10:19:24Z')
        assert [r.full_url for r in requests] == [f'{API}/repos/{REPO}/releases/latest',
                                                  f'{API}/repos/{REPO}/commits/0.11.0']
        for request in requests:
            assert request.get_header('User-agent') == upd.USER_AGENT
            assert request.get_header('Accept') == upd.GITHUB_ACCEPT
            assert request.get_header('Authorization') is None

    def test_token_header(self):
        requests = []
        opener = fake_opener({f'{API}/repos/{REPO}/commits/main': {'sha': SHA}}, requests)
        upd.resolve_ref('main', opener=opener, token='secret', kind=upd.KIND_BRANCH, **KW)
        assert requests[0].get_header('Authorization') == 'Bearer secret'

    def test_ref_short_sha_and_branch(self):
        opener = fake_opener({f'{API}/repos/{REPO}/commits/aa5c8d0': {'sha': SHA}}, [])
        target = upd.resolve_ref('aa5c8d0', opener=opener, **KW)
        assert target.commit == SHA and target.ref == 'aa5c8d0' and target.kind == upd.KIND_REF and target.date is None

    def test_no_release(self):
        url = f'{API}/repos/{REPO}/releases/latest'
        opener = fake_opener({url: http_error(url, 404)}, [])
        with pytest.raises(upd.UpdateError, match='no release published.*--main'):
            upd.resolve_release(opener=opener, **KW)

    @pytest.mark.parametrize('code', [404, 422])   # GitHub answers 422 to commits/<unknown ref>
    def test_unknown_ref(self, code):
        url = f'{API}/repos/{REPO}/commits/nope'
        opener = fake_opener({url: http_error(url, code)}, [])
        with pytest.raises(upd.UpdateError, match="unknown ref 'nope'"):
            upd.resolve_ref('nope', opener=opener, **KW)

    def test_rate_limit(self):
        url = f'{API}/repos/{REPO}/commits/main'
        opener = fake_opener({url: http_error(url, 403, {'x-ratelimit-remaining': '0', 'x-ratelimit-reset': '0'})}, [])
        with pytest.raises(upd.UpdateError, match='rate limit exceeded.*GITHUB_TOKEN'):
            upd.resolve_ref('main', opener=opener, **KW)

    def test_other_http_error(self):
        url = f'{API}/repos/{REPO}/commits/main'
        opener = fake_opener({url: http_error(url, 500)}, [])
        with pytest.raises(upd.UpdateError, match='HTTP 500'):
            upd.resolve_ref('main', opener=opener, **KW)

    def test_no_network(self):
        url = f'{API}/repos/{REPO}/commits/main'
        opener = fake_opener({url: urllib.error.URLError('Name or service not known')}, [])
        with pytest.raises(upd.UpdateError, match='cannot reach api.github.com'):
            upd.resolve_ref('main', opener=opener, **KW)

    def test_bad_answers(self):
        url = f'{API}/repos/{REPO}/commits/main'
        with pytest.raises(upd.UpdateError, match='no commit sha'):
            upd.resolve_ref('main', opener=fake_opener({url: {'sha': 'short'}}, []), **KW)
        with pytest.raises(upd.UpdateError, match='invalid answer'):
            upd.resolve_ref('main', opener=fake_opener({url: b'not json'}, []), **KW)

    def test_download(self, tmp_path):
        url = 'https://codeload.github.com/x/tar.gz/' + SHA
        payload = os.urandom(3 * upd.DOWNLOAD_CHUNK + 17)
        requests = []
        size = upd.download_tarball(url, tmp_path / 't.tgz', timeout=5, opener=fake_opener({url: payload}, requests))
        assert size == len(payload) and (tmp_path / 't.tgz').read_bytes() == payload
        assert requests[0].get_header('Accept') is None
        with pytest.raises(upd.UpdateError, match='empty download'):
            upd.download_tarball(url, tmp_path / 'e.tgz', timeout=5, opener=fake_opener({url: b''}, []))


# --- tarball -----------------------------------------------------------------------------------

class TestTarball:
    def test_extract(self, tarball, tmp_path):
        tree, skipped, pax_sha = upd.extract_tarball(tarball, tmp_path / 'out')
        assert tree == tmp_path / 'out' / TOP and pax_sha == SHA
        assert (tree / 'src' / 'SRE' / 'params.py').read_text() == NEW_PARAMS
        assert (tree / 'sbin' / 'sre').stat().st_mode & 0o111
        assert sorted(skipped) == [f'{TOP}/../evil.txt', f'{TOP}/lib/link.py']
        assert not (tmp_path / 'evil.txt').exists() and not (tree / 'lib' / 'link.py').exists()

    def test_two_top_directories(self, tmp_path):
        path = tmp_path / 'two.tgz'
        with tarfile.open(path, 'w:gz') as tar:
            for name in ('a', 'b'):
                info = tarfile.TarInfo(f'{name}/f')
                info.size = 1
                tar.addfile(info, io.BytesIO(b'x'))
        with pytest.raises(upd.UpdateError, match='one top-level directory'):
            upd.extract_tarball(path, tmp_path / 'out')

    def test_not_a_tarball(self, tmp_path):
        path = tmp_path / 'bad.tgz'
        path.write_bytes(b'garbage')
        with pytest.raises(upd.UpdateError, match='cannot extract'):
            upd.extract_tarball(path, tmp_path / 'out')


# --- state -------------------------------------------------------------------------------------

class TestState:
    def test_round_trip_and_keys(self, tmp_path):
        state = upd.UpdateState(commit=SHA, ref='0.11.0', updated_at='2026-10-16T12:00:00', previous_commit=OLD_SHA,
                                files=['b', 'a'], params_upstream={'x': '1'})
        path = upd.write_state(tmp_path, state)
        assert path == tmp_path / params.update_state_file_name
        data = json.loads(path.read_text())
        assert data == {params.update_state_commit: SHA, params.update_state_ref: '0.11.0',
                        params.update_state_updated_at: '2026-10-16T12:00:00',
                        params.update_state_previous_commit: OLD_SHA, params.update_state_files: ['a', 'b'],
                        params.update_state_params_upstream: {'x': '1'}}
        assert stat.S_IMODE(path.stat().st_mode) == 0o644
        assert upd.read_state(tmp_path) == upd.UpdateState(commit=SHA, ref='0.11.0', updated_at='2026-10-16T12:00:00',
                                                            previous_commit=OLD_SHA, files=['a', 'b'],
                                                            params_upstream={'x': '1'})

    def test_missing_and_broken(self, tmp_path):
        assert upd.read_state(tmp_path) is None
        (tmp_path / params.update_state_file_name).write_text('{')
        with pytest.raises(upd.UpdateError, match='cannot read'):
            upd.read_state(tmp_path)

    def test_git_head(self, installed):
        assert upd.git_head(installed) == OLD_SHA
        (installed / '.git' / 'refs' / 'heads' / 'main').unlink()
        (installed / '.git' / 'packed-refs').write_text(f'# pack-refs\n{SHA} refs/heads/main\n^{OLD_SHA}\n')
        assert upd.git_head(installed) == SHA
        (installed / '.git' / 'HEAD').write_text(OLD_SHA + '\n')
        assert upd.git_head(installed) == OLD_SHA
        (installed / '.git' / 'HEAD').write_text('ref: refs/heads/none\n')
        assert upd.git_head(installed) is None
        assert upd.git_head(installed.parent) is None

    def test_installed_manifest_sources(self, installed, monkeypatch):
        assert upd.installed_manifest(installed, state_of(installed)) == (INSTALLED_MANIFEST, 'state')
        monkeypatch.setattr(upd, '_git', lambda main_dir, *args: 'lab/em/m.py\0lib/a.py\0src/sre.py\0')
        assert upd.installed_manifest(installed, None) == (['lib/a.py', 'src/sre.py'], 'git')
        monkeypatch.setattr(upd, '_git', lambda main_dir, *args: None)
        assert upd.installed_manifest(installed, None) == (None, 'none')


# --- plan --------------------------------------------------------------------------------------

class TestPlan:
    @pytest.mark.parametrize('rel, included', [
        ('src/sre.py', True), ('lib/a.py', True), ('lab/sre/x.py', True), ('lab/sre/sub/y.py', True),
        ('lab/other/z.py', False), ('lab/titles.json', False), ('src/SRE/params.py', False),
        ('src/SRE/__pycache__/x.pyc', False), ('src/x.pyc', False), ('../x', False), ('/etc/passwd', False),
        ('Makefile', True), ('docs/html/x.html', True), ('venv/bin/python', False), ('build/x', False),
        ('.git/HEAD', False), ('graphics/fonts/DejaVuSans.ttf', False), ('graphics/machine.svg', True),
        ('bin/sre-wrapper', False), ('bin/sysreseval', True), ('src/SRE/params.py.bak.20260101-000000', False),
        ('bin/sre-vde-switch', False), ('scripts/vde-switch-build.sh', True),
        ('bin/sre-cable', False), ('src/sre-cable/sre-cable.c', True),
        ('.sre-update.json', False), ('.sre-update.lock', False), ('.sre-update-abc/tree/x', False),
    ])
    def test_include_member(self, rel, included):
        assert upd.include_member(rel) is included

    def test_packaging_sources_are_not_installed(self):
        assert not upd.include_member('debian/control') and not upd.include_member('debian/rules')
        assert not upd.include_member('packaging/kathara/debian/rules')

    def test_plan(self, upstream_tree, installed):
        plan = upd.plan_install(upstream_tree, installed, INSTALLED_MANIFEST)
        assert plan.params_src == upstream_tree / 'src' / 'SRE' / 'params.py'
        assert 'src/SRE/params.py' not in plan.to_install
        assert plan.new == ['lab/sre/sub/y.py', 'lib/new.py', 'src/SRE/command/newcmd.py']
        assert plan.changed == ['Makefile', 'README.md', 'lab/sre/x.py', 'lib/a.py', 'sbin/sre',
                                'scripts/vde-switch-build.sh', 'scripts/etc/sudoers.d-sre',
                                'src/sre.py', 'src/sre-cable/sre-cable.c']
        assert plan.unchanged == ['docs/html/index.html', 'src/SRE/__init__.py', 'src/SRE/command/__init__.py']
        assert plan.skipped == ['lab/other/z.py']
        assert plan.to_delete == ['lab/sre/old.py', 'lib/dropped.py', 'src/SRE/command/oldcmd.py']
        assert 'src/SRE/params.py' in plan.manifest and 'lab/other/z.py' not in plan.manifest
        assert set(plan.to_install) == set(plan.manifest) - {'src/SRE/params.py'}

    def test_no_manifest_no_deletion(self, upstream_tree, installed):
        assert upd.plan_install(upstream_tree, installed, None).to_delete == []

    def test_manifest_entries_never_outside_the_rules(self, upstream_tree, installed):
        manifest = ['lab/em/mine.py', 'lib/local.py', 'venv/bin/python', 'bin/sre-wrapper',
                    'graphics/fonts/DejaVuSans.ttf', 'build/exetests/x', 'src/SRE/params.py',
                    'src/SRE/params.py.bak.20260101-000000', params.update_state_file_name, '../x', 'missing.py']
        (installed / params.update_state_file_name).write_text('{}')
        plan = upd.plan_install(upstream_tree, installed, manifest)
        # lib/local.py is not in the tarball but a manifest that names it (a git index) makes it
        # deletable; everything else is protected, outside the rules or absent
        assert plan.to_delete == ['lib/local.py']

    def test_params_missing(self, upstream_tree, installed):
        (upstream_tree / 'src' / 'SRE' / 'params.py').unlink()
        with pytest.raises(upd.UpdateError, match='params.py is missing'):
            upd.plan_install(upstream_tree, installed, None)


# --- params.py ---------------------------------------------------------------------------------

class TestParams:
    def test_extract(self):
        values = upd.extract_params(OLD_PARAMS)
        assert list(values) == ['sre_uid', 'sre_gid', 'main_sre_dir', 'debug_mode', 'max_docker_concurrency',
                                'execute_commands_on_host', 'old_param', 'switch_user_commands', 'pdf_font_files',
                                'sre_version', 'default_docker_image_version']
        assert values['sre_uid'].source == 'sre_uid = 1000  # the site\'s uid\n'
        assert values['sre_uid'].value_repr == '1000'
        assert values['execute_commands_on_host'].value_repr == "'split'"
        assert values['pdf_font_files'].lineno + 3 == values['pdf_font_files'].end_lineno
        assert values['main_sre_dir'].value_repr == "'/opt/sre'"   # the assignment inside the `if` is ignored
        assert all(v.keepable for v in values.values())

    def test_extract_shared_line(self):
        values = upd.extract_params('a = 1; b = 2\nc = 3\n')
        assert not values['a'].keepable and not values['b'].keepable and values['c'].keepable

    def test_extract_syntax_error(self):
        with pytest.raises(upd.UpdateError, match='cannot parse'):
            upd.extract_params('a = (\n')

    def test_diff_without_upstream(self):
        diff = upd.diff_params(OLD_PARAMS, NEW_PARAMS, follow_new=params.update_params_follow_new)
        assert [(o.name, n.name) for o, n in diff.changed] == [('sre_uid', 'sre_uid'), ('debug_mode', 'debug_mode'),
                                                              ('max_docker_concurrency', 'max_docker_concurrency'),
                                                              ('execute_commands_on_host', 'execute_commands_on_host'),
                                                              ('switch_user_commands', 'switch_user_commands')]
        assert all(origin == upd.ORIGIN_CONFLICT for origin in diff.origin.values())
        assert [o.name for o, n in diff.follow_new] == ['sre_version', 'default_docker_image_version']
        assert [v.name for v in diff.added] == ['new_param']
        assert [v.name for v in diff.dropped] == ['old_param']
        assert diff.unchanged == ['sre_gid', 'main_sre_dir', 'pdf_font_files']

    def test_diff_with_upstream(self):
        diff = upd.diff_params(OLD_PARAMS, NEW_PARAMS, follow_new=params.update_params_follow_new, upstream=UPSTREAM)
        assert diff.origin == {'sre_uid': upd.ORIGIN_SITE, 'debug_mode': upd.ORIGIN_SITE,
                               'max_docker_concurrency': upd.ORIGIN_CONFLICT,
                               'execute_commands_on_host': upd.ORIGIN_SITE,
                               'switch_user_commands': upd.ORIGIN_UPSTREAM}
        diff = upd.diff_params(OLD_PARAMS, NEW_PARAMS, upstream={})
        assert set(diff.origin.values()) == {upd.ORIGIN_CONFLICT}

    def test_diff_identical(self):
        diff = upd.diff_params(NEW_PARAMS, NEW_PARAMS)
        assert diff.changed == diff.added == diff.dropped == diff.follow_new == []

    def test_cosmetic_difference_is_not_a_change(self):
        diff = upd.diff_params('a = "x"\nb = (1,\n     2)\n', "a = 'x'\nb = (1, 2)\n")
        assert diff.changed == [] and diff.unchanged == ['a', 'b']

    def test_merge(self):
        merged = upd.merge_params(NEW_PARAMS, OLD_PARAMS, {'sre_uid', 'debug_mode', 'execute_commands_on_host',
                                                           'switch_user_commands'})
        assert 'sre_uid = 1000  # the site\'s uid\n' in merged          # trailing comment kept
        assert 'debug_mode = True\n' in merged
        assert 'Literal["shell", "split", False] = "split"' in merged
        assert 'switch_user_commands = ("help", "showinfo")\n' in merged   # multi-line new value replaced
        assert '"vlan/create"' not in merged
        assert 'max_docker_concurrency = 32\n' in merged                 # not kept
        assert 'new_param = 7\n' in merged and 'old_param' not in merged
        assert 'sre_version = "0.9.2"\n' in merged
        assert merged.endswith('def f(x):\n    return x\n')
        values = upd.extract_params(merged)
        assert values['sre_uid'].value_repr == '1000' and values['switch_user_commands'].value_repr == "('help', 'showinfo')"
        compile(merged, 'params.py', 'exec')

    def test_merge_keeps_a_longer_value(self):
        old = 'a = (\n    1,\n    2,\n)\nb = 1\n'
        new = 'b = 2\na = (1, 2, 3)\n'
        assert upd.merge_params(new, old, {'a'}) == 'b = 2\na = (\n    1,\n    2,\n)\n'

    def test_merge_last_line_without_newline(self):
        assert upd.merge_params('a = 1\nb = 2\n', 'b = 1\na = 5', {'a'}) == 'a = 5\nb = 2\n'

    def test_merge_refusals(self):
        with pytest.raises(upd.UpdateError, match='not a parameter of both'):
            upd.merge_params('a = 1\n', 'b = 1\n', {'a'})
        with pytest.raises(upd.UpdateError, match='shares a line'):
            upd.merge_params('a = 1\n', 'a = 2; b = 1\n', {'a'})

    def test_merge_identity(self):
        assert upd.merge_params(NEW_PARAMS, NEW_PARAMS, set(upd.extract_params(NEW_PARAMS))) == NEW_PARAMS

    def test_image_versions_follow_new(self):
        """The versions of the images (the default one and those of single images) are not a choice
        of the site: the new values are taken, nothing is asked."""
        old = 'default_docker_image_version = "1.34"\ndocker_image_versions = {"voip": "1.33"}\n'
        new = 'default_docker_image_version = "1.35"\ndocker_image_versions = {"ldap-mail": "1.36"}\n'
        diff = upd.diff_params(old, new, follow_new=params.update_params_follow_new)
        assert [o.name for o, n in diff.follow_new] == ['default_docker_image_version', 'docker_image_versions']
        assert diff.changed == [] and diff.origin == {}
        assert upd.merge_params(new, old, set()) == new

    def test_check_params(self, tmp_path):
        upd.check_params(NEW_PARAMS, tmp_path / 'params.py')
        with pytest.raises(upd.UpdateError, match='does not run: NameError'):
            upd.check_params('a = 1\nb = a + dropped_name\n', tmp_path / 'params.py')
        with pytest.raises(upd.UpdateError, match='does not compile'):
            upd.check_params('a = (\n', tmp_path / 'params.py')

    # The functions of params.update_params_functions: a site may write them again in params.py
    SITE_FUNCTION = ('def container_engine_of_host(hostname):\n'
                     '    if re.fullmatch("s[0-9]+", hostname):   # the room s\n'
                     '        return "podman"\n'
                     '    return container_engine\n')
    STOCK_FUNCTION = ('def container_engine_of_host(hostname):\n'
                      '    return container_engine\n')
    UPSTREAM_FUNCTION = ('def container_engine_of_host(hostname):\n'
                         '    """The default engine of the host."""\n'
                         '    return container_engine\n')

    @staticmethod
    def params_with(function: str, version: str = '0.9.1') -> str:
        return (f'import re\ncontainer_engine = "kathara"\n\n\n{function}\n\n'
                f'def f(x):\n    return x\n\n\nsre_version = "{version}"\n')

    def test_extract_the_functions_of_the_site(self):
        text = self.params_with(self.SITE_FUNCTION)
        values = upd.extract_params(text)
        assert list(values) == ['container_engine', 'container_engine_of_host', 'sre_version']   # not f
        function = values['container_engine_of_host']
        assert function.function and function.keepable and not values['container_engine'].function
        assert function.source == self.SITE_FUNCTION
        assert function.value_repr.startswith('def container_engine_of_host(hostname):\n    if re.fullmatch(')
        assert '# the room s' not in function.value_repr                # a comment is no change
        assert (function.lineno, function.end_lineno) == (5, 8)
        assert 'container_engine_of_host' not in upd.extract_params(text, functions=())

    def test_a_decorated_function_starts_at_its_decorator(self):
        text = 'a = 1\n@functools.cache\ndef container_engine_of_host(hostname):\n    return "podman"\n'
        function = upd.extract_params(text)['container_engine_of_host']
        assert (function.lineno, function.end_lineno) == (2, 4)
        assert function.source.startswith('@functools.cache\n')
        assert upd.merge_params('a = 2\n' + text[6:].replace('podman', 'kathara'), text,
                                {'container_engine_of_host'}) == 'a = 2\n' + text[6:]

    def test_a_function_changed_by_the_site_is_kept(self, tmp_path):
        installed = self.params_with(self.SITE_FUNCTION)
        upstream = upd.params_values(self.params_with(self.STOCK_FUNCTION))
        new = self.params_with(self.STOCK_FUNCTION, version='0.9.2')
        diff = upd.diff_params(installed, new, follow_new=params.update_params_follow_new, upstream=upstream)
        assert [o.name for o, n in diff.changed] == ['container_engine_of_host']
        assert diff.origin == {'container_engine_of_host': upd.ORIGIN_SITE}
        keep, report = update_cmd._decide_params(diff, yes=False, ask=lambda *a: pytest.fail('asked'))
        assert keep == {'container_engine_of_host'}
        assert report[0] == 'kept     container_engine_of_host()  (customised here, unchanged upstream)'
        merged = upd.merge_params(new, installed, keep)
        assert self.SITE_FUNCTION in merged and 'sre_version = "0.9.2"' in merged
        upd.check_params(merged, tmp_path / 'params.py')
        namespace = {}
        exec(compile(merged, 'params.py', 'exec'), namespace)
        assert namespace['container_engine_of_host']('s12') == 'podman'
        assert namespace['container_engine_of_host']('z01') == 'kathara'

    def test_a_function_changed_upstream_only_is_updated(self):
        installed = self.params_with(self.STOCK_FUNCTION)
        new = self.params_with(self.UPSTREAM_FUNCTION)
        diff = upd.diff_params(installed, new, upstream=upd.params_values(installed))
        assert diff.origin == {'container_engine_of_host': upd.ORIGIN_UPSTREAM}
        keep, report = update_cmd._decide_params(diff, yes=False, ask=lambda *a: pytest.fail('asked'))
        assert keep == set() and report == ['updated  container_engine_of_host()']
        assert upd.merge_params(new, installed, keep) == new

    def test_a_function_changed_on_both_sides_is_asked(self, capsys):
        installed = self.params_with(self.SITE_FUNCTION)
        new = self.params_with(self.UPSTREAM_FUNCTION)
        diff = upd.diff_params(installed, new, upstream=upd.params_values(self.params_with(self.STOCK_FUNCTION)))
        assert diff.origin == {'container_engine_of_host': upd.ORIGIN_CONFLICT}
        questions = []
        keep, report = update_cmd._decide_params(diff, yes=False, ask=lambda q, d: questions.append((q, d)) or d)
        assert questions == [('Keep the installed function?', True)]
        assert keep == {'container_engine_of_host'}
        assert report == ["kept     container_engine_of_host()  (the site's function, not the new one)"]
        shown = capsys.readouterr().out
        assert 'if re.fullmatch("s[0-9]+", hostname):' in shown and '"""The default engine of the host."""' in shown
        keep, report = update_cmd._decide_params(diff, yes=False, ask=lambda q, d: False)
        assert keep == set() and report == ['updated  container_engine_of_host()']

    @pytest.mark.parametrize('installed, kept', [
        ('"kathara"', False),       # never touched: each host then says which engine is its own
        ('"podman"', True),
        ('"kathara-kvm"', True),
    ])
    def test_the_engine_left_to_the_host(self, installed, kept):
        """The update that brings `container_engine = None`: the engine a site wrote is kept, the
        `"kathara"` of before becomes the new line."""
        before = self.params_with(self.STOCK_FUNCTION)
        site = before.replace('container_engine = "kathara"', f'container_engine = {installed}')
        new = before.replace('container_engine = "kathara"', 'container_engine = None   # the host says')
        diff = upd.diff_params(site, new, upstream=upd.params_values(before))
        assert diff.origin == {'container_engine': upd.ORIGIN_CONFLICT if kept else upd.ORIGIN_UPSTREAM}
        keep, _ = update_cmd._decide_params(diff, yes=True)
        assert keep == ({'container_engine'} if kept else set())
        merged = upd.params_values(upd.merge_params(new, site, keep))
        assert merged['container_engine'] == (upd.params_values(site)['container_engine'] if kept else 'None')

    def test_a_new_function_is_added(self):
        diff = upd.diff_params('container_engine = "kathara"\n', self.params_with(self.STOCK_FUNCTION))
        keep, report = update_cmd._decide_params(diff, yes=True)
        assert 'added    container_engine_of_host()' in report

    def test_real_params_file(self):
        """The real params.py: every parameter is found, the merge of the whole file is the identity
        and the result runs."""
        text = (Path(__file__).parent.parent / 'src' / 'SRE' / 'params.py').read_text()
        values = upd.extract_params(text)
        for name in params.update_params_functions:      # the functions a site may write again
            assert values[name].function and values[name].keepable, name
            assert values[name].source.startswith(f'def {name}(hostname'), name
        for name in ('sre_uid', 'main_sre_dir', 'debug_mode', 'execute_commands_on_host', 'authorized_src_dir',
                     'switch_user_commands', 'pdf_font_files', 'terminal_cmd_prefix', 'update_github_repository',
                     'sre_version', 'install_layout', 'sre_user', 'docker_group', 'lab_dir', 'shipped_lab_dir',
                     'fontdir', 'sre_wrapper', 'sre_exe', 'archive_dirs', 'archive_dirs_by_host',
                     'self_update_allowed', 'site_params_file', 'check_project_owner'):
            assert name in values and values[name].keepable, name
        # the derived values of the layout are not parameters: one top-level assignment per name
        assert '_candidate' not in values and '_fhs' not in values and 'SRE' not in values
        assert values['lab_dir'].value_repr == 'None' and values['install_layout'].value_repr == "'checkout'"
        assert upd.merge_params(text, text, set(values)) == text
        upd.check_params(text, Path(params.main_sre_dir) / upd.PARAMS_REL_PATH)


# --- install -----------------------------------------------------------------------------------

class TestInstall:
    def test_apply_plan(self, upstream_tree, installed):
        plan = upd.plan_install(upstream_tree, installed, INSTALLED_MANIFEST)
        assert plan.blocked == []
        written, created = upd.apply_plan(plan, upstream_tree, installed, 'merged = 1\n', give=Given(), **IDS)
        assert written[-1] == 'src/SRE/params.py' and set(written[:-1]) == set(plan.to_install)
        assert created == ['lab/sre/sub']
        assert (installed / 'src' / 'sre.py').read_text() == 'print("new")\n'
        assert (installed / 'src' / 'SRE' / 'params.py').read_text() == 'merged = 1\n'
        assert (installed / 'lab' / 'sre' / 'sub' / 'y.py').read_text() == 'y = 1\n'
        assert (installed / 'sbin' / 'sre').stat().st_mode & 0o111
        for rel in ('lab/em/mine.py', 'lib/local.py', 'venv/bin/python', 'build/exetests/x',
                    'graphics/fonts/DejaVuSans.ttf', 'bin/sre-wrapper', 'src/SRE/params.py.bak.20260101-000000',
                    'lab/sre/old.py', 'lib/dropped.py'):
            assert (installed / rel).read_text() == INSTALLED_FILES[rel]
        assert not (installed / 'lab' / 'other').exists()

    def test_apply_plan_directory_in_the_way(self, upstream_tree, installed):
        (installed / 'README.md').unlink()
        (installed / 'README.md').mkdir()
        plan = upd.plan_install(upstream_tree, installed, None)
        with pytest.raises(upd.UpdateError, match='README.md: a directory is in the way'):
            upd.apply_plan(plan, upstream_tree, installed, '', give=Given(), **IDS)

    def test_delete_files_and_prune(self, installed):
        (installed / 'src' / 'SRE' / 'command' / 'deep' / 'er').mkdir(parents=True)
        (installed / 'src' / 'SRE' / 'command' / 'deep' / 'er' / 'f.py').write_text('')
        removed = upd.delete_files(installed, ['lib/dropped.py', 'src/SRE/command/deep/er/f.py', 'missing.py'])
        assert removed == ['lib/dropped.py', 'src/SRE/command/deep/er/f.py', 'src/SRE/command/deep/er',
                           'src/SRE/command/deep']
        assert (installed / 'src' / 'SRE' / 'command').is_dir() and (installed / 'lib').is_dir()

    def test_clean_pycache(self, installed):
        (installed / 'lab' / 'em' / '__pycache__').mkdir()
        assert upd.clean_pycache(installed) == ['src/SRE/__pycache__']
        assert not (installed / 'src' / 'SRE' / '__pycache__').exists()
        assert (installed / 'lab' / 'em' / '__pycache__').exists()   # not an upstream directory

    @pytest.mark.parametrize('rel, is_dir, executable, expected', [
        ('sbin/sre', False, True, ((0, 0), 0o755)),
        ('src/sre.py', False, False, ((0, 0), 0o644)),
        ('src/new', True, False, ((0, 0), 0o755)),
        ('Makefile', False, False, ((0, 0), 0o644)),
        ('lib/a.py', False, False, ((1100, 1101), 0o640)),
        ('lib/tool', False, True, ((1100, 1101), 0o750)),
        ('lab/sre/x.py', False, False, ((1100, 1101), 0o640)),
        ('lab/sre/sub', True, False, ((1100, 1101), 0o750)),
        ('lab', True, False, ((1100, 1101), 0o750)),
        ('labs/x.py', False, False, ((0, 0), 0o644)),       # a name that only begins like one of the two
        ('library/x.py', False, False, ((0, 0), 0o644)),
    ])
    def test_owner_and_mode(self, rel, is_dir, executable, expected):
        """What `scripts/install.sh` gives: root and readable by all, but lab/ and lib/: the sre
        user, nothing for the others."""
        assert upd.owner_and_mode(rel, is_dir, executable, 1100, 1101) == expected

    def test_what_is_installed_has_its_owner_and_its_mode(self, upstream_tree, installed):
        given = Given()
        plan = upd.plan_install(upstream_tree, installed, INSTALLED_MANIFEST)
        written, created = upd.apply_plan(plan, upstream_tree, installed, 'merged = 1\n', give=given, **IDS)
        for rel in written:
            executable = rel in EXECUTABLE
            owner, mode = upd.owner_and_mode(rel, False, executable, 1100, 1101)
            assert (given.owner(installed / rel), given.mode(installed / rel)) == (owner, mode), rel
            assert stat.S_IMODE(os.lstat(installed / rel).st_mode) == mode, rel
        assert given.owner(installed / 'lib' / 'a.py') == (1100, 1101)
        assert given.owner(installed / 'src' / 'SRE' / 'params.py') == (0, 0)
        assert stat.S_IMODE(os.lstat(installed / 'lab' / 'sre' / 'x.py').st_mode) == 0o640
        assert stat.S_IMODE(os.lstat(installed / 'sbin' / 'sre').st_mode) == 0o755
        # the directory made for a new lab: the sre user's, closed to the others
        assert created == ['lab/sre/sub']
        assert given.owner(installed / 'lab' / 'sre' / 'sub') == (1100, 1101)
        assert stat.S_IMODE(os.lstat(installed / 'lab' / 'sre' / 'sub').st_mode) == 0o750
        # what was there and is not of the new version is given nothing
        for rel in ('lab/em/mine.py', 'lib/local.py', 'lab/sre', 'lib', 'lab', 'src'):
            assert given.owner(installed / rel) is None, rel

    def test_a_directory_made_in_roots_own_trees(self, upstream_tree, installed):
        (upstream_tree / 'scripts' / 'new' / 'deep').mkdir(parents=True)
        (upstream_tree / 'scripts' / 'new' / 'deep' / 'tool.sh').write_text('#!/bin/sh\n')
        given = Given()
        plan = upd.plan_install(upstream_tree, installed, None)
        _, created = upd.apply_plan(plan, upstream_tree, installed, '', give=given, **IDS)
        assert created == ['lab/sre/sub', 'scripts/new', 'scripts/new/deep']
        for rel in ('scripts/new', 'scripts/new/deep'):
            assert given.owner(installed / rel) == (0, 0)
            assert stat.S_IMODE(os.lstat(installed / rel).st_mode) == 0o755

    def test_backup_params(self, installed):
        from datetime import datetime
        backup = upd.backup_params(installed / 'src' / 'SRE' / 'params.py', datetime(2026, 10, 16, 12, 30, 5))
        assert backup.name == 'params.py.bak.20261016-123005' and backup.read_text() == OLD_PARAMS

    def test_compile_check(self, upstream_tree):
        upd.compile_check(upstream_tree / 'src')
        (upstream_tree / 'src' / 'bad.py').write_text('def (\n')
        with pytest.raises(upd.UpdateError, match='does not compile'):
            upd.compile_check(upstream_tree / 'src')

    def test_makefile_venv_blocks(self):
        assert upd.makefile_venv_blocks(OLD_MAKEFILE) == 'venv:\nrm -rf venv\npip install a'
        assert upd.makefile_venv_blocks(OLD_MAKEFILE) != upd.makefile_venv_blocks(NEW_MAKEFILE)
        assert upd.makefile_venv_blocks(OLD_MAKEFILE.replace('# a comment', '# other')) == upd.makefile_venv_blocks(OLD_MAKEFILE)
        text = 'define PKG_RESOURCES_STUB\ndef x(): pass\nendef\nexport X\nvenv: fonts\n\tpip\n'
        assert upd.makefile_venv_blocks(text) == 'define PKG_RESOURCES_STUB\ndef x(): pass\nvenv: fonts\npip'
        real = (Path(__file__).parent.parent / 'Makefile').read_text()
        assert 'kathara @ git+' in upd.makefile_venv_blocks(real) and 'def declare_namespace' in upd.makefile_venv_blocks(real)

    def test_vde_switch_recipe(self):
        """The pinned source, its checksum, the frame size and the commands of the build; not the
        comments nor the messages."""
        real = (Path(__file__).parent.parent / 'scripts' / 'vde-switch-build.sh').read_text()
        recipe = upd.vde_switch_recipe(real)
        lines = recipe.splitlines()
        assert re.fullmatch(r'VDE_COMMIT=[0-9a-f]{40}', lines[0]) and re.fullmatch(r'VDE_SHA256=[0-9a-f]{64}', lines[1])
        assert lines[2] == 'VDE_FRAME_DATA=16384'
        assert any('-DENABLE_CRYPTCAB=OFF' in line for line in lines) and any('--target vde_switch' in line for line in lines)
        assert any('-DENABLE_PCAP=OFF' in line for line in lines) and any('-std=gnu17' in line for line in lines)
        assert not any(line.startswith('#') or 'the build failed' in line for line in lines)
        assert upd.vde_switch_recipe(real.replace('# Build the vde_switch', '# Builds the switch')) == recipe
        assert upd.vde_switch_recipe(real.replace('already built:', 'built already:')) == recipe
        assert upd.vde_switch_recipe(real.replace('VDE_FRAME_DATA:=16384', 'VDE_FRAME_DATA:=9000')) != recipe
        assert upd.vde_switch_recipe(real.replace('-DENABLE_PCAP=OFF', '-DENABLE_PCAP=ON')) != recipe
        assert upd.vde_switch_recipe(real.replace('-std=gnu17', '-std=gnu23')) != recipe
        assert upd.vde_switch_recipe(real.replace('the build failed', 'it failed')) == recipe
        assert upd.vde_switch_recipe(real.replace('# the plugin', '# the same')) == recipe

    def test_vde_switch_recipe_changed(self, tmp_path):
        old, new = tmp_path / 'installed', tmp_path / 'tree'
        script = ': "${VDE_COMMIT:=aaa}"\n: "${VDE_SHA256:=bbb}"\nmkdir "$src/build"\ncmake --build .\nbuilt=x\n'
        for base in (old, new):
            (base / 'scripts').mkdir(parents=True)
            (base / upd.VDE_SWITCH_SCRIPT_REL_PATH).write_text(script)
        assert upd.vde_switch_recipe_changed(old, new) is False      # no program built here: nothing to say
        (old / 'bin').mkdir()
        (old / upd.VDE_SWITCH_REL_PATH).write_text('program')
        assert upd.vde_switch_recipe_changed(old, new) is False
        (new / upd.VDE_SWITCH_SCRIPT_REL_PATH).write_text(script.replace('aaa', 'ccc'))
        assert upd.vde_switch_recipe_changed(old, new) is True
        (old / upd.VDE_SWITCH_SCRIPT_REL_PATH).unlink()                # built by a version that had another script
        assert upd.vde_switch_recipe_changed(old, new) is True

    def test_cable_to_build(self, tmp_path):
        old, new = tmp_path / 'installed', tmp_path / 'tree'
        for base in (old, new):
            (base / 'src' / 'sre-cable').mkdir(parents=True)
        (new / upd.CABLE_SOURCE_REL_PATH).write_text('int new;')
        (old / 'bin').mkdir()
        assert upd.cable_to_build(old, new) is False          # no engine that uses it here: nothing to say
        (old / upd.VDE_SWITCH_REL_PATH).write_text('switch')
        assert upd.cable_to_build(old, new) is True           # a Podman host of before the cables
        (old / upd.CABLE_REL_PATH).write_text('cable')
        (old / upd.CABLE_SOURCE_REL_PATH).write_text('int new;')
        assert upd.cable_to_build(old, new) is False          # built from this source
        (old / upd.CABLE_SOURCE_REL_PATH).write_text('int old;')
        assert upd.cable_to_build(old, new) is True

    def test_going_back_before_the_cables(self, tmp_path):
        old, new = tmp_path / 'installed', tmp_path / 'tree'
        (old / 'bin').mkdir(parents=True)
        new.mkdir()
        (old / upd.VDE_SWITCH_REL_PATH).write_text('switch')
        assert upd.cable_to_build(old, new) is False          # `make sre-cable` does not exist there

    def test_changed_system_templates(self, upstream_tree, installed):
        plan = upd.plan_install(upstream_tree, installed, None)
        assert upd.changed_system_templates(plan) == ['scripts/etc/sudoers.d-sre']

    def test_ask_yes_no(self):
        answers = iter(['', 'Y', 'no', 'maybe', 'n'])
        ask = lambda prompt: next(answers)
        assert upd.ask_yes_no('?', True, input_fn=ask) is True
        assert upd.ask_yes_no('?', False, input_fn=ask) is True
        assert upd.ask_yes_no('?', True, input_fn=ask) is False
        assert upd.ask_yes_no('?', True, input_fn=ask) is False     # 'maybe' asked again, then 'n'

        def eof(prompt):
            raise EOFError
        assert upd.ask_yes_no('?', False, input_fn=eof) is False
        assert upd.ask_yes_no('?', True, input_fn=eof) is True

    def test_lock(self, tmp_path):
        fd = upd.acquire_lock(tmp_path)
        with pytest.raises(upd.UpdateError, match='another sre update is running'):
            upd.acquire_lock(tmp_path)
        upd.release_lock(fd)
        upd.release_lock(upd.acquire_lock(tmp_path))

    def test_stale_tmp_dirs(self, tmp_path):
        (tmp_path / f'{params.update_tmp_prefix}abc' / 'x').mkdir(parents=True)
        (tmp_path / 'keep').mkdir()
        assert upd.remove_stale_tmp_dirs(tmp_path) == [f'{params.update_tmp_prefix}abc']
        assert (tmp_path / 'keep').is_dir() and not (tmp_path / f'{params.update_tmp_prefix}abc').exists()

    def test_tree_is_writable(self, installed):
        assert upd.tree_is_writable(installed)
        assert not upd.tree_is_writable(installed / 'nowhere')


# --- action_update -----------------------------------------------------------------------------

class OsOfRoot:
    """The `os` module as the command module sees it when root runs it.  The shared module is left
    as it is: `os.geteuid` replaced there would be replaced for the code under the command too,
    which asks who made a directory."""

    def __getattr__(self, name):
        return getattr(os, name)

    @staticmethod
    def geteuid():
        return 0


@pytest.fixture
def update_env(monkeypatch, installed, tarball, tmp_pub_dir):
    """`action_update()` with every outside effect recorded: `env.events` (privilege transitions,
    subprocesses), `env.args` (the namespace, change it before the call), `env.answers` (what the
    prompts get), `env.target` (what GitHub returns)."""
    env = SimpleNamespace(events=[], answers=[], prompts=[], chowns=[], root=installed, tarball=tarball,
                          args=SimpleNamespace(user=False, check=False, force=False, yes=True, main=False, ref=None,
                                               venv=False),
                          target=upd.Target(commit=SHA, ref='0.11.0', kind=upd.KIND_RELEASE, date='2026-10-07T00:00:00Z'),
                          wipe_code=0, make_code=0)
    monkeypatch.setattr(params, 'main_sre_dir', str(installed))
    monkeypatch.setattr(params, 'sre_exe', str(installed / 'sbin' / 'sre'))
    monkeypatch.setattr(params, 'docker_socket_path', str(tmp_pub_dir / 'docker.sock'))
    (tmp_pub_dir / 'docker.sock').write_text('')
    monkeypatch.setattr(params.SRE, 'args', env.args)
    monkeypatch.setattr(update_cmd, 'gain_privileges', lambda: env.events.append('gain'))
    monkeypatch.setattr(update_cmd, 'drop_privileges_permanently', lambda: env.events.append('drop'))
    monkeypatch.setattr(update_cmd, 'os', OsOfRoot())
    monkeypatch.setattr(params, 'sre_uid', 1100)        # two numbers: which is the uid, which the gid
    monkeypatch.setattr(params, 'sre_gid', 1101)
    env.given = Given()
    monkeypatch.setattr(upd, '_give', env.given)
    # nothing of the installed tree is named to chown any more: what is, is recorded, and the tests
    # say there is none.  (As root, tarfile gives each member it extracts its owner by its name:
    # in the temporary tree, which is root's alone, and which is not recorded.)
    def chown(path, uid, gid, **kw):
        if f'/{params.update_tmp_prefix}' not in str(path):
            env.chowns.append((str(path), uid, gid))
    monkeypatch.setattr(os, 'chown', chown)
    monkeypatch.setattr(update_cmd.sys, 'stdin', SimpleNamespace(isatty=lambda: False))

    def run(command, **kwargs):
        if command[0] == 'make':
            assert command[1:3] == ['-C', str(installed)]
            env.events.append(' '.join(command[3:]))
            return SimpleNamespace(returncode=env.make_code, stdout='', stderr='')
        assert command == [str(installed / 'sbin' / 'sre'), 'wipe']
        env.events.append('wipe')
        return SimpleNamespace(returncode=env.wipe_code, stdout='', stderr='')
    monkeypatch.setattr(update_cmd.subprocess, 'run', run)
    # the installed tree has a .git directory but no usable git (tests override this)
    monkeypatch.setattr(upd, '_git', lambda main_dir, *args: None)
    monkeypatch.setattr(upd, 'resolve_release', lambda **kw: env.target)
    monkeypatch.setattr(upd, 'resolve_ref', lambda ref, **kw: upd.Target(commit=env.target.commit, ref=ref,
                                                                         kind=kw.get('kind', upd.KIND_REF)))

    def download(url, dest, **kw):
        env.events.append('download ' + url)
        dest.write_bytes(tarball.read_bytes())
        return dest.stat().st_size
    monkeypatch.setattr(upd, 'download_tarball', download)

    def ask(prompt, default, **kw):
        env.prompts.append(prompt)
        return env.answers.pop(0) if env.answers else default
    monkeypatch.setattr(upd, 'ask_yes_no', ask)
    return env


def run_update(env):
    """Returns the exit code (0 when the action returned)."""
    try:
        update_cmd.action_update()
    except SystemExit as e:
        return e.code
    return 0


class TestActionUpdate:
    def test_user_mode_refused_first(self, update_env, capsys):
        update_env.args.user = True
        assert run_update(update_env) == 1
        assert "not allowed" in capsys.readouterr().err and update_env.events == []

    def test_refused_on_a_packaged_install(self, update_env, monkeypatch, capsys):
        """The Debian package sets self_update_allowed to False: apt updates it."""
        monkeypatch.setattr(params, 'self_update_allowed', False)
        assert run_update(update_env) == 1
        assert 'apt' in capsys.readouterr().err and update_env.events == []

    def test_not_root(self, update_env, monkeypatch, capsys):
        monkeypatch.setattr(update_cmd.os, 'geteuid', lambda: 1100)
        assert run_update(update_env) == 1
        assert 'must be run as root' in capsys.readouterr().err
        assert update_env.events == ['gain', 'drop']

    def test_exam_configured(self, update_env, tmp_pub_dir, capsys):
        (tmp_pub_dir / params.exam_json_name).write_text('{}')
        assert run_update(update_env) == 1
        assert "run 'sre del-exam' first" in capsys.readouterr().err

    def test_read_only_tree(self, update_env, monkeypatch, capsys):
        monkeypatch.setattr(upd, 'tree_is_writable', lambda main_dir: False)
        assert run_update(update_env) == 1
        assert 'not writable' in capsys.readouterr().err and 'download' not in ' '.join(update_env.events)

    def test_no_tty_without_yes(self, update_env, capsys):
        update_env.args.yes = False
        assert run_update(update_env) == 1
        assert 'stdin is not a terminal: use --yes' in capsys.readouterr().err
        assert (update_env.root / 'src' / 'sre.py').read_text() == 'print("old")\n'

    def test_check_touches_nothing(self, update_env, capsys):
        update_env.args.check = True
        assert run_update(update_env) == 0
        out = capsys.readouterr().out
        assert 'update available' in out and 'release 0.11.0' in out and OLD_SHA[:10] in out
        assert update_env.events == ['gain', 'drop']
        assert (update_env.root / 'src' / 'sre.py').read_text() == 'print("old")\n'

    def test_check_up_to_date(self, update_env, capsys):
        update_env.args.check = True
        update_env.target.commit = OLD_SHA
        assert run_update(update_env) == 0
        assert 'up to date' in capsys.readouterr().out.splitlines()[-1]

    def test_already_up_to_date(self, update_env, capsys):
        state_of(update_env.root, commit=SHA)
        assert run_update(update_env) == 0
        assert 'already up to date' in capsys.readouterr().out
        assert update_env.events == ['gain', 'drop']

    def test_force(self, update_env):
        state_of(update_env.root, commit=SHA)
        update_env.args.force = True
        assert run_update(update_env) == 0
        assert 'wipe' in update_env.events and (update_env.root / 'src' / 'sre.py').read_text() == 'print("new")\n'

    def test_wipe_failure_aborts_before_any_write(self, update_env, capsys):
        update_env.wipe_code = 1
        assert run_update(update_env) == 1
        assert 'sre wipe failed (exit 1)' in capsys.readouterr().err
        assert update_env.events[-2:] == ['wipe', 'drop']
        assert (update_env.root / 'src' / 'sre.py').read_text() == 'print("old")\n'
        assert not list(update_env.root.glob('src/SRE/params.py.bak.2026101*'))
        assert not list(update_env.root.glob(f'{params.update_tmp_prefix}*'))

    def test_no_docker_skips_the_wipe(self, update_env, tmp_pub_dir, capsys):
        (tmp_pub_dir / 'docker.sock').unlink()
        assert run_update(update_env) == 0
        assert 'wipe' not in update_env.events
        assert "'sre wipe' skipped" in capsys.readouterr().err

    def test_a_podman_host_is_wiped_without_any_docker_socket(self, update_env, tmp_pub_dir, monkeypatch, capsys):
        """The projects of such a host are not Docker's: the files must not be replaced under them."""
        (tmp_pub_dir / 'docker.sock').unlink()
        monkeypatch.setattr(params, 'container_engine', params.container_engine_podman)
        monkeypatch.setattr(params, 'podman_dir', str(tmp_pub_dir))
        assert run_update(update_env) == 0
        assert 'wipe' in update_env.events and "skipped" not in capsys.readouterr().err

    def test_a_host_where_the_podman_engine_is_not_set_up(self, update_env, tmp_pub_dir, monkeypatch, capsys):
        """A file server of a site whose engine is Podman: it runs no project, with or without Docker."""
        monkeypatch.setattr(params, 'container_engine', params.container_engine_podman)
        monkeypatch.setattr(params, 'podman_dir', str(tmp_pub_dir / 'no-podman'))
        assert run_update(update_env) == 0
        assert 'wipe' not in update_env.events
        assert (f"warning: the Podman engine is not set up on this host ({tmp_pub_dir / 'no-podman'} is missing): "
                "'sre wipe' skipped") in capsys.readouterr().err

    def test_one_host_on_podman_in_a_site_on_kathara(self, update_env, tmp_pub_dir, monkeypatch):
        import socket
        (tmp_pub_dir / 'docker.sock').unlink()
        monkeypatch.setattr(params, 'container_engine_by_host', {socket.gethostname(): 'podman'})
        monkeypatch.setattr(params, 'podman_dir', str(tmp_pub_dir))
        assert run_update(update_env) == 0
        assert 'wipe' in update_env.events

    def test_a_host_with_two_engines_is_wiped_when_one_of_them_is_there(self, update_env, tmp_pub_dir, monkeypatch,
                                                                        capsys):
        (tmp_pub_dir / 'docker.sock').unlink()
        monkeypatch.setattr(params, 'container_engines_allowed', ('kathara', 'podman'))
        monkeypatch.setattr(params, 'podman_dir', str(tmp_pub_dir))
        assert run_update(update_env) == 0
        assert 'wipe' in update_env.events and "skipped" not in capsys.readouterr().err

    def test_a_host_of_podman_and_of_the_virtual_machine(self, update_env, tmp_pub_dir, monkeypatch, capsys):
        """The kathara-kvm engine is there when the socket of its virtual machine is: such a host
        is wiped with no Docker at all."""
        (tmp_pub_dir / 'docker.sock').unlink()
        monkeypatch.setattr(params, 'container_engine', 'podman')
        monkeypatch.setattr(params, 'container_engines_allowed', ('podman', 'kathara-kvm'))
        monkeypatch.setattr(params, 'podman_dir', str(tmp_pub_dir / 'no-podman'))
        monkeypatch.setattr(params, 'kvm_docker_socket', str(tmp_pub_dir / 'kvm.sock'))
        (tmp_pub_dir / 'kvm.sock').write_text('')
        assert run_update(update_env) == 0
        assert 'wipe' in update_env.events and "skipped" not in capsys.readouterr().err

    def test_a_host_where_neither_podman_nor_the_virtual_machine_is_set_up(self, update_env, tmp_pub_dir,
                                                                           monkeypatch, capsys):
        monkeypatch.setattr(params, 'container_engine', 'podman')
        monkeypatch.setattr(params, 'container_engines_allowed', ('podman', 'kathara-kvm'))
        monkeypatch.setattr(params, 'podman_dir', str(tmp_pub_dir / 'no-podman'))
        monkeypatch.setattr(params, 'kvm_docker_socket', str(tmp_pub_dir / 'kvm.sock'))
        assert run_update(update_env) == 0
        assert 'wipe' not in update_env.events      # the Docker socket of the host is not asked: no engine uses it
        error = capsys.readouterr().err
        assert f"the kathara-kvm engine is not set up on this host ({tmp_pub_dir / 'kvm.sock'} is missing)" in error
        assert "the Podman engine is not set up on this host" in error and "'sre wipe' skipped" in error

    def test_a_host_with_two_engines_and_neither_of_them_there(self, update_env, tmp_pub_dir, monkeypatch, capsys):
        (tmp_pub_dir / 'docker.sock').unlink()
        monkeypatch.setattr(params, 'container_engines_allowed', ('kathara', 'podman'))
        monkeypatch.setattr(params, 'podman_dir', str(tmp_pub_dir / 'no-podman'))
        assert run_update(update_env) == 0
        assert 'wipe' not in update_env.events
        error = capsys.readouterr().err
        assert "no Docker daemon on this host" in error and "the Podman engine is not set up on this host" in error
        assert "'sre wipe' skipped" in error

    def test_an_engine_that_is_none_stops_the_update(self, update_env, monkeypatch, capsys):
        monkeypatch.setattr(params, 'container_engine', 'lxc')
        assert run_update(update_env) == 1
        assert "not a container engine" in capsys.readouterr().err
        assert 'wipe' not in update_env.events
        assert (update_env.root / 'src' / 'sre.py').read_text() == 'print("old")\n'

    def test_happy_path(self, update_env, capsys):
        state_of(update_env.root)
        root = update_env.root
        assert run_update(update_env) == 0
        out = capsys.readouterr().out
        assert update_env.events == ['gain', f'download https://codeload.github.com/{REPO}/tar.gz/{SHA}',
                                     'wipe', 'fonts sre-wrapper', 'drop']
        # files
        assert (root / 'src' / 'sre.py').read_text() == 'print("new")\n'
        assert (root / 'src' / 'SRE' / 'command' / 'newcmd.py').exists()
        assert not (root / 'src' / 'SRE' / 'command' / 'oldcmd.py').exists()
        assert not (root / 'lab' / 'sre' / 'old.py').exists() and not (root / 'lib' / 'dropped.py').exists()
        assert (root / 'lab' / 'em' / 'mine.py').exists() and (root / 'lib' / 'local.py').exists()
        assert not (root / 'lab' / 'other').exists()
        assert (root / 'venv' / 'bin' / 'python').exists() and (root / 'bin' / 'sre-wrapper').exists()
        assert (root / 'bin' / 'sre-vde-switch').read_text() == 'switch'      # built here: kept
        assert (root / 'bin' / 'sre-cable').read_text() == 'cable'
        assert (root / 'graphics' / 'fonts' / 'DejaVuSans.ttf').exists()
        assert not (root / 'src' / 'SRE' / '__pycache__').exists()
        assert not list(root.glob(f'{params.update_tmp_prefix}*'))
        assert stat.S_IMODE((root / 'sbin' / 'sre').stat().st_mode) == 0o755
        assert update_env.given.owner(root / 'lib' / 'a.py') == (params.sre_uid, params.sre_gid) == (1100, 1101)
        assert update_env.given.owner(root / 'lab' / 'sre' / 'sub') == (params.sre_uid, params.sre_gid)
        assert update_env.given.owner(root / 'src' / 'sre.py') == (0, 0)
        assert update_env.given.owner(root / 'src' / 'SRE' / 'params.py') == (0, 0)
        assert stat.S_IMODE((root / 'lib' / 'a.py').stat().st_mode) == 0o640
        assert stat.S_IMODE((root / 'src' / 'SRE' / 'params.py').stat().st_mode) == 0o644
        assert update_env.chowns == []
        # params.py: three-way merge with --yes (conflicts kept)
        merged = (root / 'src' / 'SRE' / 'params.py').read_text()
        assert 'sre_uid = 1000' in merged and 'debug_mode = True' in merged      # customised here
        assert '= "split"' in merged
        assert 'max_docker_concurrency = 16' in merged                           # conflict, kept with --yes
        assert '"vlan/create"' in merged                                         # upstream change taken
        assert 'sre_version = "0.9.2"' in merged and 'new_param = 7' in merged and 'old_param' not in merged
        backups = sorted(root.glob('src/SRE/params.py.bak.*'))
        assert len(backups) == 2 and backups[-1].read_text() == OLD_PARAMS
        assert update_env.prompts == []
        # state
        state = upd.read_state(root)
        assert state.commit == SHA and state.ref == '0.11.0' and state.previous_commit == OLD_SHA
        assert state.files == sorted(f for f in UPSTREAM_FILES if upd.include_member(f)) + ['src/SRE/params.py'] \
            or set(state.files) == {f for f in UPSTREAM_FILES if upd.include_member(f)} | {'src/SRE/params.py'}
        assert state.params_upstream['sre_uid'] == '1100' and state.params_upstream['max_docker_concurrency'] == '32'
        # report
        assert 'kept     sre_uid = 1000' in out and 'updated  switch_user_commands' in out
        assert 'kept     max_docker_concurrency = 16  (new value: 32)' in out
        assert 'added    new_param = 7' in out and 'dropped  old_param' in out
        assert 'the venv recipe of the Makefile changed' in out
        assert "the recipe of the switch of the Podman engine changed: run 'make vde-switch FORCE=1'" in out
        assert "the cable program of the Podman engine is missing or changed: run 'make sre-cable'" in out
        assert 'scripts/etc/sudoers.d-sre' in out
        assert f'to go back: sre update --ref {OLD_SHA}' in out
        assert 'a .git directory is present' in out

    def test_prompts(self, update_env, monkeypatch):
        state_of(update_env.root)
        update_env.args.yes = False
        monkeypatch.setattr(update_cmd.sys, 'stdin', SimpleNamespace(isatty=lambda: True))
        update_env.answers = [False, True]      # max_docker_concurrency: take the new value; Continue? yes
        assert run_update(update_env) == 0
        assert update_env.prompts == ['Keep the installed value?', 'Continue?']
        merged = (update_env.root / 'src' / 'SRE' / 'params.py').read_text()
        assert 'max_docker_concurrency = 32' in merged and 'sre_uid = 1000' in merged

    def test_every_difference_asked_without_upstream(self, update_env, monkeypatch, capsys):
        """No state file and no usable git: the installed values are kept by default."""
        update_env.args.yes = False
        monkeypatch.setattr(update_cmd.sys, 'stdin', SimpleNamespace(isatty=lambda: True))
        monkeypatch.setattr(upd, '_git', lambda main_dir, *args: None)
        update_env.answers = [True, True, True, True, True, True]
        assert run_update(update_env) == 0
        assert update_env.prompts == ['Keep the installed value?'] * 5 + ['Continue?']
        merged = (update_env.root / 'src' / 'SRE' / 'params.py').read_text()
        assert 'switch_user_commands = ("help", "showinfo")' in merged and 'max_docker_concurrency = 16' in merged
        assert 'manifest: none' in capsys.readouterr().out
        assert (update_env.root / 'src' / 'SRE' / 'command' / 'oldcmd.py').exists()   # nothing deleted

    def test_upstream_from_git_show(self, update_env, monkeypatch):
        """No state file but a git checkout: the pristine params.py of the index tells the
        customisations apart and `git ls-files` gives the manifest."""
        update_env.args.yes = False
        monkeypatch.setattr(update_cmd.sys, 'stdin', SimpleNamespace(isatty=lambda: True))
        pristine = OLD_PARAMS.replace('sre_uid = 1000  # the site\'s uid', 'sre_uid = 1100') \
            .replace('max_docker_concurrency = 16', 'max_docker_concurrency = 8') \
            .replace('= "split"', '= "shell"').replace('debug_mode = True', 'debug_mode = False')

        def git(main_dir, *args):
            if args[0] == 'show':
                return pristine
            return '\0'.join(INSTALLED_MANIFEST) + '\0'
        monkeypatch.setattr(upd, '_git', git)
        update_env.answers = [True, True]
        assert run_update(update_env) == 0
        assert update_env.prompts == ['Keep the installed value?', 'Continue?']
        assert not (update_env.root / 'src' / 'SRE' / 'command' / 'oldcmd.py').exists()

    def test_confirmation_refused(self, update_env, monkeypatch, capsys):
        state_of(update_env.root)
        update_env.args.yes = False
        monkeypatch.setattr(update_cmd.sys, 'stdin', SimpleNamespace(isatty=lambda: True))
        update_env.answers = [True, False]
        assert run_update(update_env) == 1
        assert 'aborted' in capsys.readouterr().err
        assert 'wipe' not in update_env.events
        assert (update_env.root / 'src' / 'sre.py').read_text() == 'print("old")\n'
        assert not list(update_env.root.glob(f'{params.update_tmp_prefix}*'))

    def test_interrupted_at_the_prompt(self, update_env, monkeypatch, capsys):
        update_env.args.yes = False
        monkeypatch.setattr(update_cmd.sys, 'stdin', SimpleNamespace(isatty=lambda: True))

        def interrupt(prompt, default, **kw):
            raise KeyboardInterrupt
        monkeypatch.setattr(upd, 'ask_yes_no', interrupt)
        assert run_update(update_env) == 1
        assert capsys.readouterr().err.strip() == 'sre: interrupted'
        assert update_env.events[-1] == 'drop' and 'wipe' not in update_env.events

    def test_venv_last(self, update_env):
        update_env.args.venv = True
        assert run_update(update_env) == 0
        assert update_env.events[-3:] == ['fonts sre-wrapper', 'venv', 'drop']

    def test_make_failure_is_a_warning(self, update_env, capsys):
        update_env.make_code = 2
        assert run_update(update_env) == 0
        assert "failed (exit 2)" in capsys.readouterr().err
        assert upd.read_state(update_env.root).commit == SHA

    def test_main_and_ref(self, update_env, capsys):
        update_env.args.main = True
        assert run_update(update_env) == 0
        assert upd.read_state(update_env.root).ref == 'main' and 'branch main' in capsys.readouterr().out
        update_env.args.main = False
        update_env.args.ref = OLD_SHA
        update_env.args.force = True
        assert run_update(update_env) == 0
        state = upd.read_state(update_env.root)
        assert state.ref == OLD_SHA and state.previous_commit == SHA

    def test_wrong_archive(self, update_env, monkeypatch, capsys):
        update_env.target = upd.Target(commit='e' * 40, ref='0.12.0', kind=upd.KIND_RELEASE)
        assert run_update(update_env) == 1
        assert 'the archive holds commit ' + SHA in capsys.readouterr().err
        assert 'wipe' not in update_env.events

    def test_stale_tmp_dir_removed(self, update_env, capsys):
        (update_env.root / f'{params.update_tmp_prefix}old').mkdir()
        update_env.args.check = False
        assert run_update(update_env) == 0
        assert f'removed {params.update_tmp_prefix}old' in capsys.readouterr().out


# --- lab/ and lib/, the trees of the sre user ----------------------------------------------------

def put_link(path: Path, target: Path) -> None:
    """What the sre user can do in its trees: what *path* names is set aside, and a link to
    *target* is put under the name."""
    if os.path.lexists(path):
        path.rename(path.with_name(path.name + '.aside'))
    path.symlink_to(target)


def open_descriptors() -> set:
    return set(os.listdir('/dev/fd'))


def content_of(directory: Path) -> list[str]:
    return sorted(p.relative_to(directory).as_posix() for p in directory.rglob('*'))


@pytest.fixture
def outside(tmp_path):
    """A directory that is not in the installed tree: what a link of that tree may name."""
    directory = tmp_path / 'outside'
    directory.mkdir()
    return directory


class TestTheTreesOfTheAccount:
    """`lab/` and `lib/` are the sre user's, and the update is root's: no link is followed there,
    and nothing outside the tree is read, written, given, deleted or emptied."""

    @pytest.mark.parametrize('rel', ['lab/sre/sub', 'lab/sre', 'lab', 'lib'])
    def test_a_link_where_the_new_version_has_a_directory_is_named(self, upstream_tree, installed, outside, rel):
        # what following the link would find: the content of the new version, and files to delete
        write_tree(outside, {'a.py': 'a = 2\n', 'dropped.py': 'd\n', 'old.py': 'o\n', 'x.py': 'x = 2\n',
                             'sre/old.py': 'o\n', 'sre/x.py': 'x = 2\n'})
        put_link(installed / rel, outside)
        plan = upd.plan_install(upstream_tree, installed, INSTALLED_MANIFEST)
        assert plan.blocked == [(rel, upd.A_LINK)]
        below = [r for r in plan.to_install if r.startswith(rel + '/')]
        assert below and all(r in plan.new for r in below)       # nothing is read through the link
        assert not [r for r in plan.to_delete if r.startswith(rel + '/')]

    def test_each_entry_in_the_way_is_named_once(self, upstream_tree, installed, outside):
        (upstream_tree / 'lib' / 'pkg').mkdir()
        for name in ('one.py', 'two.py', 'three.py'):
            (upstream_tree / 'lib' / 'pkg' / name).write_text('')
        put_link(installed / 'lib' / 'pkg', outside)
        put_link(installed / 'lab' / 'sre' / 'sub', outside)
        plan = upd.plan_install(upstream_tree, installed, None)
        assert plan.blocked == [('lab/sre/sub', upd.A_LINK), ('lib/pkg', upd.A_LINK)]

    @pytest.mark.parametrize('make, what', [
        (lambda path: path.write_text('a file'), upd.A_FILE),
        (lambda path: os.mkfifo(path), upd.SOMETHING_ELSE),
        (lambda path: path.symlink_to('nowhere'), upd.A_LINK),      # a link that names nothing
    ])
    def test_what_is_no_directory_where_one_is_expected(self, upstream_tree, installed, make, what):
        make(installed / 'lab' / 'sre' / 'sub')
        assert upd.plan_install(upstream_tree, installed, None).blocked == [('lab/sre/sub', what)]

    def test_a_tree_without_anything_in_the_way(self, upstream_tree, installed):
        assert upd.plan_install(upstream_tree, installed, INSTALLED_MANIFEST).blocked == []

    def test_the_words_of_a_refusal(self):
        text = upd.blocked_message([('lab/sre/sub', upd.A_LINK), ('lib', upd.A_FILE)])
        assert text.splitlines() == [upd.BLOCKED, '  lab/sre/sub: a symbolic link', '  lib: a file', upd.BLOCKED_END]
        assert 'no link under lab/ and lib/' in upd.BLOCKED
        assert 'nothing was stopped, nothing was changed' in upd.BLOCKED_END

    def test_which_paths_are_the_accounts(self):
        assert upd.is_private('lab/sre/x.py') and upd.is_private('lib/a.py') and upd.is_private('lab') and upd.is_private('lib')
        assert not upd.is_private('src/sre.py') and not upd.is_private('labs/x.py') and not upd.is_private('')
        assert not upd.is_private('src/lib/x.py')       # only the two at the top of the tree

    @pytest.mark.parametrize('rel', ['lab/sre/sub', 'lab/sre', 'lab', 'lib'])
    def test_the_command_refuses_before_anything_is_stopped_or_replaced(self, update_env, outside, capsys, rel):
        root = update_env.root
        state_of(root)
        state = (root / params.update_state_file_name).read_text()
        put_link(root / rel, outside)
        names = content_of(root)
        assert run_update(update_env) == 1
        err = capsys.readouterr().err
        assert upd.BLOCKED in err and f'  {rel}: a symbolic link' in err and upd.BLOCKED_END in err
        assert update_env.events == ['gain', f'download https://codeload.github.com/{REPO}/tar.gz/{SHA}', 'drop']
        assert update_env.prompts == []
        assert content_of(outside) == []                         # nothing written where the link points
        # no backup of params.py, no temporary directory, no new file: the lock of the update alone
        assert sorted(set(content_of(root)) - set(names)) == [params.update_lock_file_name]
        assert set(names) <= set(content_of(root))
        assert (root / 'src' / 'sre.py').read_text() == 'print("old")\n'
        assert (root / 'src' / 'SRE' / 'params.py').read_text() == OLD_PARAMS
        assert (root / params.update_state_file_name).read_text() == state
        assert update_env.given.owners == {} and update_env.chowns == []

    def test_the_command_refuses_before_any_question(self, update_env, outside, monkeypatch, capsys):
        update_env.args.yes = False
        monkeypatch.setattr(update_cmd.sys, 'stdin', SimpleNamespace(isatty=lambda: True))
        put_link(update_env.root / 'lab' / 'sre' / 'sub', outside)
        assert run_update(update_env) == 1
        assert upd.BLOCKED in capsys.readouterr().err
        assert update_env.prompts == [] and 'wipe' not in update_env.events

    @pytest.mark.parametrize('rel', ['lab/sre/sub', 'lab/sre', 'lab', 'lib'])
    def test_a_link_put_after_the_plan_ends_the_install(self, upstream_tree, installed, outside, rel):
        """The plan is what the tree was; the sre user may change it before the files move."""
        plan = upd.plan_install(upstream_tree, installed, INSTALLED_MANIFEST)
        assert plan.blocked == []
        put_link(installed / rel, outside)
        given = Given()
        message = f'{rel} is a symbolic link (no link is followed under lab/ and lib/)'
        with pytest.raises(upd.UpdateError, match=re.escape(message)):
            upd.apply_plan(plan, upstream_tree, installed, '', give=given, **IDS)
        assert content_of(outside) == [] and given.owner(outside) is None

    def test_a_file_that_is_a_link_is_replaced_and_what_it_names_is_left(self, upstream_tree, installed, outside):
        victim = outside / 'victim'
        victim.write_text('of somebody else\n')
        victim.chmod(0o600)
        links = {'lib/a.py': 'a = 2\n', 'lab/sre/x.py': 'x = 2\n', 'lib/new.py': 'n = 1\n'}
        sources = {rel: os.stat(upstream_tree / rel).st_ino for rel in links}
        for rel in links:
            # one of them names a directory: it is the link that is in the way of nothing
            put_link(installed / rel, outside if rel == 'lib/new.py' else victim)
        given = Given()
        plan = upd.plan_install(upstream_tree, installed, None)
        assert plan.blocked == [] and set(links) <= set(plan.new)
        upd.apply_plan(plan, upstream_tree, installed, '', give=given, **IDS)
        for rel, content in links.items():
            assert not (installed / rel).is_symlink() and (installed / rel).read_text() == content
            # what was given to the sre user is the file that came, and it is the one in place
            assert os.lstat(installed / rel).st_ino == sources[rel] and given.owner(installed / rel) == (1100, 1101)
        assert victim.read_text() == 'of somebody else\n' and stat.S_IMODE(victim.stat().st_mode) == 0o600
        assert given.owner(victim) is None and given.mode(victim) is None
        assert content_of(outside) == ['victim'] and given.owner(outside) is None

    def test_nothing_is_named_to_be_given_or_to_get_a_mode(self, upstream_tree, installed, monkeypatch):
        """Under lab/ and lib/ a name is the sre user's to change between two calls: owners and
        modes go to descriptors."""
        named = []
        for function in ('chown', 'lchown', 'chmod', 'lchmod'):
            if hasattr(os, function):
                monkeypatch.setattr(os, function, lambda *args, _function=function, **kw: named.append((_function, args)))
        (installed / 'lab' / 'sre' / '__pycache__').mkdir()
        plan = upd.plan_install(upstream_tree, installed, INSTALLED_MANIFEST)
        written, _ = upd.apply_plan(plan, upstream_tree, installed, 'merged = 1\n', give=Given(), **IDS)
        deleted = upd.delete_files(installed, plan.to_delete)
        cleaned = upd.clean_pycache(installed)
        assert written and deleted and cleaned and named == []

    def test_the_real_giving_goes_to_the_descriptor(self, tmp_path, monkeypatch):
        calls = []
        monkeypatch.setattr(os, 'fchown', lambda fd, uid, gid: calls.append(('fchown', os.fstat(fd).st_ino, uid, gid)))
        path = tmp_path / 'file'
        path.write_text('')
        path.chmod(0o600)
        with open(path) as f:
            upd._give(f.fileno(), (1100, 1101), 0o640)
        assert calls == [('fchown', path.stat().st_ino, 1100, 1101)] and stat.S_IMODE(path.stat().st_mode) == 0o640

    def test_the_owner_and_the_mode_are_set_before_the_file_is_in_place(self, upstream_tree, installed):
        """Once a file is under lab/ or lib/ its name is the sre user's: a file that cannot be given
        its owner never gets there."""
        coming = os.stat(upstream_tree / 'lib' / 'a.py').st_ino
        seen = []

        def give(fd, owner, mode):
            if os.fstat(fd).st_ino == coming:
                seen.append((installed / 'lib' / 'a.py').read_text())
                raise PermissionError(errno.EPERM, 'not given')

        plan = upd.plan_install(upstream_tree, installed, None)
        with pytest.raises(upd.UpdateError, match='cannot install lib/a.py: .*not given'):
            upd.apply_plan(plan, upstream_tree, installed, '', give=give, **IDS)
        assert seen == ['a = 1\n']                                       # asked while the old file is in place
        assert (installed / 'lib' / 'a.py').read_text() == 'a = 1\n'    # and the new one did not come
        assert (upstream_tree / 'lib' / 'a.py').read_text() == 'a = 2\n'

    def test_nothing_is_deleted_through_a_link(self, upstream_tree, installed, outside):
        write_tree(outside, {'old.py': 'not of the tree\n', 'deep/f.py': ''})
        put_link(installed / 'lab' / 'sre', outside)
        (installed / 'lib' / 'pkg').symlink_to(outside / 'deep')
        assert 'lab/sre/old.py' not in upd.plan_install(upstream_tree, installed, INSTALLED_MANIFEST).to_delete
        removed = upd.delete_files(installed, ['lab/sre/old.py', 'lab/sre/deep/f.py', 'lib/pkg/f.py', 'lib/dropped.py'])
        assert removed == ['lib/dropped.py']
        assert content_of(outside) == ['deep', 'deep/f.py', 'old.py']

    def test_a_link_is_no_file_to_delete(self, upstream_tree, installed, outside):
        """The manifest of a cloned tree names the links of the repository (labs that are links to
        the lab beside them), which no update installs: they are left, in every tree."""
        (outside / 'target.py').write_text('t = 1\n')
        for rel in ('lab/sre/linked.py', 'lib/linked.py', 'scripts/linked.sh'):
            (installed / rel).symlink_to(outside / 'target.py')
        os.mkfifo(installed / 'lib' / 'fifo.py')
        (installed / 'lib' / 'folder.py').mkdir()
        manifest = ['lab/sre/linked.py', 'lib/linked.py', 'scripts/linked.sh', 'lib/fifo.py', 'lib/folder.py',
                    'lib/dropped.py']
        assert upd.plan_install(upstream_tree, installed, manifest).to_delete == ['lib/dropped.py']

    def test_a_name_that_cannot_be_looked_at_is_a_file_to_replace(self, upstream_tree, installed, monkeypatch):
        real = os.stat

        def refused(path, *args, **kw):
            if path == 'a.py' and kw.get('dir_fd') is not None:
                raise PermissionError(errno.EACCES, 'refused', path)
            return real(path, *args, **kw)
        monkeypatch.setattr(os, 'stat', refused)
        plan = upd.plan_install(upstream_tree, installed, ['lib/a.py'])
        assert 'lib/a.py' in plan.changed and plan.blocked == [] and plan.to_delete == []

    def test_a_pycache_that_could_not_be_removed_is_not_told_as_removed(self, installed, monkeypatch):
        def fails(parent_fd, name, shown, errors):
            errors.append(f'{shown}: not removed')
        monkeypatch.setattr(upd.project_files, 'remove_entry', fails)
        assert upd.clean_pycache(installed) == []
        assert (installed / 'src' / 'SRE' / '__pycache__').is_dir()

    def test_a_link_is_no_empty_directory_to_remove(self, installed, outside):
        (outside / 'empty').mkdir()
        (outside / 'holder' / 'below').mkdir(parents=True)
        (installed / 'lib' / 'gone').symlink_to(outside / 'empty')
        (installed / 'lib' / 'held').symlink_to(outside / 'holder')
        (installed / 'lib' / 'really' / 'empty').mkdir(parents=True)
        with upd._tree(installed) as top:
            assert upd._prune_empty_dirs(top, {'lib/gone', 'lib/really/empty'}) == ['lib/really/empty', 'lib/really']
            assert upd._prune_empty_dirs(top, {'lib/held/below'}) == []
        assert (outside / 'empty').is_dir() and (installed / 'lib' / 'gone').is_symlink()
        assert (outside / 'holder' / 'below').is_dir()

    def test_a_pycache_that_is_a_link_is_removed_and_what_it_names_is_left(self, installed, outside):
        write_tree(outside, {'keep.pyc': 'bytecode of somebody else', 'tree/__pycache__/y.pyc': 'the same'})
        (installed / 'lib' / '__pycache__').symlink_to(outside)
        (installed / 'lab' / 'sre' / '__pycache__').mkdir()
        (installed / 'lab' / 'sre' / '__pycache__' / 'x.cpython-313.pyc').write_text('bytecode')
        (installed / 'lab' / 'sre' / 'linked').symlink_to(outside / 'tree')      # a directory link: not entered
        (installed / 'lib' / 'odd').mkdir()
        (installed / 'lib' / 'odd' / '__pycache__').write_text('a file of that name is nobody\'s cache')
        assert sorted(upd.clean_pycache(installed)) == ['lab/sre/__pycache__', 'lib/__pycache__', 'src/SRE/__pycache__']
        assert not os.path.lexists(installed / 'lib' / '__pycache__')
        assert not (installed / 'lab' / 'sre' / '__pycache__').exists()
        assert content_of(outside) == ['keep.pyc', 'tree', 'tree/__pycache__', 'tree/__pycache__/y.pyc']
        assert (installed / 'lab' / 'sre' / 'linked').is_symlink()
        assert (installed / 'lib' / 'odd' / '__pycache__').is_file()

    def test_no_pycache_is_looked_for_behind_a_link(self, installed, outside):
        write_tree(outside, {'__pycache__/y.pyc': 'bytecode of somebody else', 'sre/__pycache__/z.pyc': 'too'})
        put_link(installed / 'lib', outside)
        put_link(installed / 'lab', outside)
        assert upd.clean_pycache(installed) == ['src/SRE/__pycache__']
        assert content_of(outside) == ['__pycache__', '__pycache__/y.pyc', 'sre', 'sre/__pycache__', 'sre/__pycache__/z.pyc']

    def test_a_fifo_under_the_name_of_a_file_is_replaced(self, upstream_tree, installed):
        (installed / 'lib' / 'a.py').unlink()
        os.mkfifo(installed / 'lib' / 'a.py')
        plan = upd.plan_install(upstream_tree, installed, None)
        assert 'lib/a.py' in plan.changed and plan.blocked == []
        upd.apply_plan(plan, upstream_tree, installed, '', give=Given(), **IDS)
        assert (installed / 'lib' / 'a.py').read_text() == 'a = 2\n'

    def test_what_is_no_longer_a_file_when_it_is_opened_is_not_read(self, upstream_tree, installed, outside):
        """Between the look at a name and its opening the sre user may put something else there:
        a fifo is not waited for, a link is not followed."""
        new = upstream_tree / 'lib' / 'a.py'
        (outside / 'same.py').write_text(new.read_text())
        os.mkfifo(installed / 'lib' / 'fifo.py')
        (installed / 'lib' / 'link.py').symlink_to(outside / 'same.py')
        (installed / 'lib' / 'same.py').write_text(new.read_text())
        with upd._tree(installed / 'lib') as fd:
            assert upd._same_content(fd, 'fifo.py', new) is False       # returns at once
            assert upd._same_content(fd, 'link.py', new) is False
            assert upd._same_content(fd, 'missing.py', new) is False
            assert upd._same_content(fd, 'a.py', new) is False          # the installed one: another content
            assert upd._same_content(fd, 'same.py', new) is True

    def test_a_directory_that_is_not_the_one_just_made_is_refused(self, upstream_tree, installed, monkeypatch):
        """The directory of a new lab is made in a directory the sre user writes in: what is then
        opened under its name must be the empty directory that was made."""
        plan = upd.plan_install(upstream_tree, installed, None)
        real = os.mkdir

        def mkdir(path, mode=0o777, *, dir_fd=None):
            real(path, mode, dir_fd=dir_fd)
            if path == 'sub':       # the sre user is quicker: something of its own is in it already
                fd = os.open(path, os.O_RDONLY, dir_fd=dir_fd)
                try:
                    os.close(os.open('planted', os.O_CREAT | os.O_WRONLY, 0o600, dir_fd=fd))
                finally:
                    os.close(fd)
        monkeypatch.setattr(os, 'mkdir', mkdir)
        given = Given()
        with pytest.raises(upd.UpdateError, match='cannot install lab/sre/sub/y.py: .*not the directory that was just made'):
            upd.apply_plan(plan, upstream_tree, installed, '', give=given, **IDS)
        assert not (installed / 'lab' / 'sre' / 'sub' / 'y.py').exists()
        assert given.owner(installed / 'lab' / 'sre' / 'sub') is None

    def test_a_link_of_roots_own_trees_is_followed_as_before(self, upstream_tree, installed, tmp_path):
        """docs/, src/, scripts/… are root's: a link there is root's own, and the rule of lab/ and
        lib/ is not theirs."""
        elsewhere = tmp_path / 'docs-elsewhere'
        (installed / 'docs' / 'html').rename(elsewhere)
        (installed / 'docs' / 'html').symlink_to(elsewhere)
        (elsewhere / 'gone.html').write_text('dropped upstream\n')
        (upstream_tree / 'docs' / 'html' / 'index.html').write_text('<html>new</html>\n')
        (upstream_tree / 'docs' / 'html' / 'more.html').write_text('more\n')
        plan = upd.plan_install(upstream_tree, installed, ['docs/html/gone.html'])
        assert plan.blocked == [] and 'docs/html/index.html' in plan.changed and 'docs/html/more.html' in plan.new
        assert plan.to_delete == ['docs/html/gone.html']
        upd.apply_plan(plan, upstream_tree, installed, '', give=Given(), **IDS)
        assert upd.delete_files(installed, plan.to_delete) == ['docs/html/gone.html']
        assert (installed / 'docs' / 'html').is_symlink()
        assert content_of(elsewhere) == ['index.html', 'more.html']
        assert (elsewhere / 'index.html').read_text() == '<html>new</html>\n'

    def test_a_file_in_the_way_in_roots_own_trees_ends_the_install_as_before(self, upstream_tree, installed):
        (upstream_tree / 'scripts' / 'new').mkdir()
        (upstream_tree / 'scripts' / 'new' / 'tool.sh').write_text('#!/bin/sh\n')
        (installed / 'scripts' / 'new').write_text('a file')
        plan = upd.plan_install(upstream_tree, installed, None)
        assert plan.blocked == [] and 'scripts/new/tool.sh' in plan.new
        with pytest.raises(upd.UpdateError, match=r'cannot install scripts/new/tool.sh: scripts/new is a file$'):
            upd.apply_plan(plan, upstream_tree, installed, '', give=Given(), **IDS)

    def test_what_is_in_the_way_is_an_error_of_the_system_too(self, installed, outside):
        (installed / 'lib' / 'pkg').symlink_to(outside)
        with upd._tree(installed) as top:
            with pytest.raises(upd.InTheWay) as caught:
                upd._reach(top, 'lib/pkg/deeper')
            assert (caught.value.rel, caught.value.what) == ('lib/pkg', upd.A_LINK)
            assert isinstance(caught.value, OSError) and caught.value.errno == errno.ENOTDIR
            assert 'a symbolic link is in the way' in str(caught.value) and 'lib/pkg' in str(caught.value)
            with pytest.raises(FileNotFoundError):
                upd._reach(top, 'lib/nothing/here')
            os.close(upd._reach(top, 'lib'))
            os.close(upd._reach(top, ''))
            # a path is never followed out of the tree, whoever wrote it (a manifest, an archive)
            for rel in ('..', 'lib/..', 'lib/../..', '/etc', 'src/../../outside', 'lab/sre/../../..'):
                with pytest.raises(OSError) as refused:
                    upd._reach(top, rel)
                assert refused.value.errno == errno.EINVAL, rel

    def test_a_directory_that_cannot_be_opened_is_not_told_as_something_in_the_way(self, upstream_tree, installed,
                                                                                   monkeypatch):
        """What is in the way is a link or a file: a directory that is not opened for another
        reason keeps its own error, and stops no update at the plan."""
        real = os.open

        def refused(path, flags, *args, **kw):
            if path == 'sre' and kw.get('dir_fd') is not None:
                raise PermissionError(errno.EACCES, 'refused', path)
            return real(path, flags, *args, **kw)
        monkeypatch.setattr(os, 'open', refused)
        with upd._tree(installed) as top:
            with pytest.raises(PermissionError) as caught:
                upd._reach(top, 'lab/sre/sub')
            assert not isinstance(caught.value, upd.InTheWay)
        plan = upd.plan_install(upstream_tree, installed, INSTALLED_MANIFEST)
        assert plan.blocked == [] and 'lab/sre/x.py' in plan.new and 'lab/sre/old.py' not in plan.to_delete

    def test_a_made_directory_that_cannot_be_given_is_closed(self, upstream_tree, installed):
        def give(fd, owner, mode):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise PermissionError(errno.EPERM, 'not given')
        plan = upd.plan_install(upstream_tree, installed, None)
        before = open_descriptors()
        with pytest.raises(upd.UpdateError, match='cannot install lab/sre/sub/y.py: .*not given'):
            upd.apply_plan(plan, upstream_tree, installed, '', give=give, **IDS)
        assert open_descriptors() == before
        assert not (installed / 'lab' / 'sre' / 'sub' / 'y.py').exists()

    def test_no_descriptor_is_left_open(self, upstream_tree, installed, outside):
        """An update opens a directory per file: each is closed, also when the install stops."""
        descriptors = open_descriptors
        before = descriptors()
        plan = upd.plan_install(upstream_tree, installed, INSTALLED_MANIFEST)
        put_link(installed / 'lib', outside)
        with pytest.raises(upd.UpdateError):
            upd.apply_plan(plan, upstream_tree, installed, '', give=Given(), **IDS)
        upd.delete_files(installed, plan.to_delete)
        upd.clean_pycache(installed)
        assert descriptors() == before

    @pytest.mark.skipif(sys.platform != 'linux' or os.geteuid() != 0,
                        reason="root on Linux: a file is really given to another user")
    def test_as_root_the_files_are_really_given(self, upstream_tree, installed, outside):
        victim = outside / 'victim'
        victim.write_text('of root alone\n')
        victim.chmod(0o600)
        owner_before = (victim.stat().st_uid, victim.stat().st_gid)
        put_link(installed / 'lab' / 'sre' / 'x.py', victim)
        plan = upd.plan_install(upstream_tree, installed, None)
        upd.apply_plan(plan, upstream_tree, installed, 'merged = 1\n', sre_uid=54321, sre_gid=54322)
        for rel, mode in (('lib/a.py', 0o640), ('lib/new.py', 0o640), ('lab/sre/x.py', 0o640),
                          ('lab/sre/sub/y.py', 0o640), ('lab/sre/sub', 0o750)):
            st = os.lstat(installed / rel)
            assert (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) == (54321, 54322, mode), rel
        for rel, mode in (('src/sre.py', 0o644), ('Makefile', 0o644), ('sbin/sre', 0o755), ('src/SRE/params.py', 0o644)):
            st = os.lstat(installed / rel)
            assert (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) == (0, 0, mode), rel
        st = victim.stat()
        assert (st.st_uid, st.st_gid) == owner_before and stat.S_IMODE(st.st_mode) == 0o600
        assert victim.read_text() == 'of root alone\n'
