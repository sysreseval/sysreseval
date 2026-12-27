"""lib/git_repo.py and lib/git_probe.py: the ids computed in Python are compared with those of a real git, and the
tool of the machines is run for real in a temporary directory (git with a home and a configuration of its own: the
configuration of the user running the tests is never read nor written)."""
import base64
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import git_repo as gr  # noqa: E402
from ssh import generate_ed25519_keypair, public_key_fingerprint  # noqa: E402

pytestmark = pytest.mark.skipif(shutil.which('git') is None, reason='git is not installed')

TOOL = _REPO / 'lib' / 'git_probe.py'
ANN, BOB = gr.Person('Ann Lee', 'ann@example.org'), gr.Person('Bob Öz', 'bob@example.org')
T0 = 1_790_000_000


@pytest.fixture
def env(tmp_path, monkeypatch):
    home = tmp_path / 'home'
    home.mkdir()
    for name in [n for n in os.environ if n.startswith('GIT_')]:
        monkeypatch.delenv(name)
    monkeypatch.setenv('HOME', str(home))
    monkeypatch.setenv('XDG_CONFIG_HOME', str(home / '.config'))
    monkeypatch.setenv('TMPDIR', str(tmp_path))
    (home / '.gitconfig').write_text('[user]\n\tname = Ann Lee\n\temail = ann@example.org\n')
    return tmp_path


def git(path, *args, data=None, check=True):
    result = subprocess.run(['git', '-C', str(path), *args], input=data, capture_output=True, text=True,
                            env=dict(os.environ, GIT_CONFIG_NOSYSTEM='1', LC_ALL='C'))
    assert not check or result.returncode == 0, result.stderr
    return result.stdout.strip() if check else result


def tool(*args):
    return subprocess.run([sys.executable, str(TOOL), *args], capture_output=True, text=True)


def build(tmp_path, *repositories):
    spec = tmp_path / 'spec.json'
    spec.write_text(json.dumps(repositories))
    result = tool('build', str(spec))
    assert result.returncode == 0, result.stderr
    assert not spec.exists()


def read(**requests):
    command = gr.probe_cmd(requests).split()
    assert command[:3] == ['python3', gr.TOOL_PATH, 'read'] and len(command) == 4
    result = tool('read', command[3])
    assert result.returncode == 0, result.stderr
    return gr.parse_probe(result.stdout, requests)


def small_history():
    h = gr.History()
    a = h.commit('First', {'README.md': 'hello\n', 'src/a.py': 'print(1)\n', 'run.sh': (gr.EXECUTABLE, '#!/bin/sh\n')},
                 ANN, T0)
    b = h.commit('Second\n\nWith a body.', {'src/a.py': 'print(2)\n', 'src/deep/é.txt': 'é\n'}, BOB, T0 + 60)
    h.at('topic', b)
    c = h.commit('On the topic', {'topic.txt': 'x\n', 'run.sh': None}, BOB, T0 + 120, branch='topic')
    d = h.commit('Third', {'src-b': 'sorts after src/\n', 'src.c': ''}, ANN, T0 + 180)
    m = h.commit("Merge branch 'topic'", {'topic.txt': 'x\n', 'run.sh': None}, ANN, T0 + 240, parents=[d, c])
    h.tag('light', b)
    h.tag('v1.0', b, 'Release 1.0', ANN, T0 + 300)
    return h, a, b, c, d, m


class TestIds:
    def test_a_blob_and_an_empty_tree(self):
        assert gr.blob_id('hello\n') == 'ce013625030ba8dba906f756967f9e9ca394464a'
        assert gr.tree_id({}) == '4b825dc642cb6eb9a060e54bf8d69288fbee4904'

    def test_git_reads_the_pack_and_agrees_on_every_id(self, env):
        h, *commits = small_history()
        build(env, gr.repository(str(env / 'r'), h))
        assert git(env / 'r', 'fsck', '--strict', '--no-dangling') == ''
        assert git(env / 'r', 'status', '--porcelain') == ''
        for c in commits:
            assert git(env / 'r', 'rev-parse', f'{c.id}^{{tree}}') == c.tree
            assert git(env / 'r', 'log', '-1', '--format=%an <%ae>|%at|%s', c.id) == f'{c.author}|{c.date}|{c.subject}'
        assert git(env / 'r', 'rev-list', '--count', 'main') == '5'
        assert git(env / 'r', 'cat-file', '-t', 'v1.0') == 'tag'
        assert git(env / 'r', 'cat-file', '-t', 'light') == 'commit'
        assert git(env / 'r', 'log', '-1', '--format=%b', commits[1].id) == 'With a body.'

    def test_git_makes_the_same_commit(self, env):
        h = gr.History()
        c = h.commit('One', {'b/x': '1\n', 'b.txt': '2\n', 'b-c': '3\n'}, ANN, T0)
        path = env / 'made'
        path.mkdir()
        git(path, 'init', '-q', '-b', 'main')
        for name, content in c.files.items():
            (path / name).parent.mkdir(exist_ok=True)
            (path / name).write_text(content)
        git(path, 'add', '-A')
        date = f'{T0} +0100'
        subprocess.run(['git', '-C', str(path), '-c', 'commit.gpgsign=false', 'commit', '-qm', 'One'], check=True,
                       env=dict(os.environ, GIT_AUTHOR_DATE=date, GIT_COMMITTER_DATE=date, GIT_CONFIG_NOSYSTEM='1'))
        assert git(path, 'rev-parse', 'HEAD') == c.id

    def test_only_what_the_references_reach_is_sent(self, env):
        h, a, b, c, d, m = small_history()
        build(env, gr.repository(str(env / 'r'), h, refs={'refs/heads/main': d, 'refs/remotes/origin/main': b}))
        assert git(env / 'r', 'cat-file', '-e', c.id, check=False).returncode != 0
        assert git(env / 'r', 'cat-file', '-e', gr.blob_id('x\n'), check=False).returncode != 0
        assert git(env / 'r', 'rev-parse', 'origin/main') == b.id

    def test_find(self):
        h, a, b, c, d, m = small_history()
        assert h.find('main') is h.find(m) is h.find(m.id) and h.find('topic').id == c.id
        assert h.find('v1.0').id == b.id == h.find('light').id == h.find(h.refs['refs/tags/v1.0']).id
        assert set(h.ancestors(c)) == {a.id, b.id, c.id}
        with pytest.raises(KeyError):
            h.find('nothing')


class TestBuild:
    def test_configuration_files_reflog_and_commands(self, env):
        h, a, b, c, d, m = small_history()
        build(env, gr.repository(
            str(env / 'r'), h, refs={'refs/heads/main': a}, config=[('core.hooksPath', '.githooks'), ('x.y', 'z z')],
            reflog=[(a, 'commit (initial): First'), (b, 'commit: Second'), (a, 'reset: moving to HEAD~1')],
            files={'README.md': 'changed\n', 'src/a.py': None, 'new/file': (gr.EXECUTABLE, 'n\n')},
            ops=[['add', 'README.md']], late_files={'README.md': 'changed twice\n'}))
        r = env / 'r'
        assert git(r, 'config', 'x.y') == 'z z'
        assert git(r, 'status', '--porcelain').split('\n') == ['MM README.md', ' D src/a.py', '?? new/']
        assert os.access(r / 'new' / 'file', os.X_OK) and not os.access(r / 'README.md', os.X_OK)
        lines = git(r, 'reflog', '--format=%h %gs').split('\n')
        assert lines == [f'{a.short} reset: moving to HEAD~1', f'{b.short} commit: Second',
                              f'{a.short} commit (initial): First']
        assert git(r, 'show', '-s', '--format=%s', 'HEAD@{1}') == 'Second'

    def test_a_bare_repository_and_an_empty_one(self, env):
        h, *_ = small_history()
        build(env, gr.repository(str(env / 'b.git'), h, bare=True), gr.repository(str(env / 'e'), branch='trunk'))
        assert git(env / 'b.git', 'rev-parse', '--is-bare-repository') == 'true'
        assert git(env / 'e', 'symbolic-ref', 'HEAD') == 'refs/heads/trunk'

    def test_what_was_there_is_replaced(self, env):
        h, *_ = small_history()
        (env / 'r').mkdir()
        (env / 'r' / 'left').write_text('x')
        build(env, gr.repository(str(env / 'r'), h))
        assert not (env / 'r' / 'left').exists()

    def test_a_plain_directory(self, env):
        build(env, gr.plain_directory(str(env / 'p'), {'a/b.txt': 'x\n', 'run': (gr.EXECUTABLE, '#!/bin/sh\n')}))
        assert (env / 'p' / 'a' / 'b.txt').read_text() == 'x\n' and os.access(env / 'p' / 'run', os.X_OK)
        assert not (env / 'p' / '.git').exists()

    def test_restart_exercise(self, env):
        h = gr.History()
        c = h.commit('One', {'a': '1\n'}, ANN, 1_700_000_000)
        ops = SimpleNamespace(files={}, commands=[])
        ns = SimpleNamespace(file=lambda m, path, content, permissions=0o644, step=1: ops.files.update({path: content}),
                             cmd=lambda m, command, step=1, timeout=None: ops.commands.append(command))
        first = gr.repository(str(env / 'first'), h)
        second = dict(gr.plain_directory(str(env / 'second'), {'b': '2\n'}), related=[str(env / 'extra')])
        gr.install_exercises(ns, 'm', [first, second])
        assert ops.commands == [f'python3 {gr.TOOL_PATH} restart {gr.EXERCISES}']
        exercises = env / 'exercises.json'
        exercises.write_text(ops.files[gr.EXERCISES])
        script = env / 'restart-exercise'
        script.write_text(ops.files[gr.RESTART_COMMAND].replace(gr.TOOL_PATH, str(TOOL))
                          .replace(gr.EXERCISES, str(exercises)))

        def restart(*names):
            return subprocess.run(['sh', str(script), *names], capture_output=True, text=True)

        assert tool('restart', str(exercises)).returncode == 0 and exercises.exists()
        assert git(env / 'first', 'rev-parse', 'HEAD') == c.id and (env / 'second' / 'b').exists()
        (env / 'first' / 'a').write_text('mine\n')
        (env / 'extra').mkdir()
        result = restart('first')
        assert result.returncode == 0, result.stderr
        assert (env / 'first' / 'a').read_text() == '1\n' and (env / 'first.1' / 'a').read_text() == 'mine\n'
        assert (env / 'extra').exists()
        assert restart('second').returncode == 0
        assert (env / 'second.1').exists() and (env / 'extra.1').exists() and not (env / 'extra').exists()
        for wrong in ((), ('third',), ('first', 'second')):
            result = restart(*wrong)
            assert result.returncode == 2 and 'first second' in result.stderr
        assert not (env / 'first.2').exists()

    def test_an_exercise_in_two_places(self, env):
        """``first`` runs before the exercise is built again, ``part_of`` is built with it and has no name."""
        h = gr.History()
        h.commit('One', {'a': '1\n'}, ANN, 1_700_000_000)
        ops = SimpleNamespace(files={}, commands=[])
        ns = SimpleNamespace(file=lambda m, path, content, permissions=0o644, step=1: ops.files.update({path: content}),
                             cmd=lambda m, command, step=1, timeout=None: ops.commands.append(command))
        site, server = env / 'site', env / 'srv' / 'site.git'
        gr.install_exercises(ns, 'm', [
            dict(gr.repository(str(site), h), related=[str(server)], first=f'echo asked >> {env}/asked;'),
            dict(gr.repository(str(server), h, bare=True), part_of='site'),
            gr.repository(str(env / 'other'), h)])
        exercises, script = env / 'exercises.json', env / 'restart-exercise'
        exercises.write_text(ops.files[gr.EXERCISES])
        script.write_text(ops.files[gr.RESTART_COMMAND].replace(gr.TOOL_PATH, str(TOOL))
                          .replace(gr.EXERCISES, str(exercises)))

        def restart(name):
            return subprocess.run(['sh', str(script), name], capture_output=True, text=True)

        assert tool('restart', str(exercises)).returncode == 0
        (server / 'hooks').mkdir(exist_ok=True)
        (server / 'hooks' / 'mine').write_text('x')
        assert restart('other').returncode == 0
        assert (server / 'hooks' / 'mine').exists() and not (env / 'asked').exists()
        result = restart('site')
        assert result.returncode == 0, result.stderr
        assert (env / 'asked').read_text() == 'asked\n'
        assert git(server, 'rev-parse', 'main') == git(site, 'rev-parse', 'main')
        assert not (server / 'hooks' / 'mine').exists()
        assert (env / 'srv' / 'site.git.1' / 'hooks' / 'mine').exists()
        result = restart('site.git')
        assert result.returncode == 2 and 'site other' in result.stderr

    def test_a_failure_is_told(self, env):
        h, *_ = small_history()
        spec = env / 'spec.json'
        spec.write_text(json.dumps([gr.repository(str(env / 'r'), h, ops=[['switch', 'nowhere']])]))
        result = tool('build', str(spec))
        assert result.returncode != 0 and 'nowhere' in result.stderr


class TestSignatures:
    def test_git_verifies_them(self, env):
        (private, public), (_, other) = generate_ed25519_keypair('ann'), generate_ed25519_keypair('bob')
        h = gr.History()
        signed = h.commit('Signed', {'a': '1\n'}, ANN, T0, key=private)
        plain = h.commit('Plain', {'a': '2\n'}, ANN, T0 + 1)
        h.tag('v1', signed, 'One', ANN, T0 + 2, key=private)
        build(env, gr.repository(str(env / 'r'), h))
        (env / 'allowed').write_text(f'ann@example.org {" ".join(public.split()[:2])}\n'
                                     f'bob@example.org {" ".join(other.split()[:2])}\n')
        git(env / 'r', 'config', 'gpg.ssh.allowedSignersFile', str(env / 'allowed'))
        assert [line.split() for line in git(env / 'r', 'log', '--format=%G? %GS %GK').split('\n')] == [
            ['N'], ['G', 'ann@example.org', public_key_fingerprint(public)]]
        assert git(env / 'r', 'verify-tag', 'v1', check=False).returncode == 0
        assert git(env / 'r', 'verify-commit', plain.id, check=False).returncode != 0
        repo = gr.Repo(read(r=gr.repo_request(str(env / 'r')))['r'])
        assert repo.commit(signed.id).signed and not repo.commit(plain.id).signed and repo.tag('v1')['signed']


class TestRead:
    @pytest.fixture
    def given(self, env):
        h, a, b, c, d, m = small_history()
        build(env, gr.repository(str(env / 'r'), h, refs={'refs/heads/main': d, 'refs/heads/topic': c},
                                 config=[('branch.main.remote', 'origin'), ('other.key', '1')]))
        return h, a, b, c, d, m, env / 'r'

    def repo(self, h, path, **options):
        return gr.Repo(read(r=gr.repo_request(str(path), h, **options))['r'], h)

    def test_the_repository_as_given(self, given):
        h, a, b, c, d, m, path = given
        repo = self.repo(h, path, known=[d, 'topic'], config=['branch.'])
        assert repo.exists and not repo.bare and repo.clean() and repo.branch == 'main'
        assert repo.facts['commits'] == {} and repo.facts['blobs'] == {}
        assert repo.branches() == ['main', 'topic'] and repo.config == {'branch.main.remote': ['origin']}
        assert repo.commit('main') is h.commits[d.id] and repo.commit('HEAD').id == d.id
        assert repo.contains('main', b) and not repo.contains('main', c)
        assert [x.id for x in repo.line('main', a)] == [b.id, d.id] and repo.line('main', c) is None
        assert repo.holds('main', d.files) and repo.text('topic', 'topic.txt') == 'x\n'

    def test_new_work(self, given):
        h, a, b, c, d, m, path = given
        git(path, 'merge', '-q', '--no-ff', '-m', 'Merged', 'topic')
        (path / 'README.md').write_text('hello  \n\n')
        git(path, 'add', '-A')
        git(path, 'commit', '-qm', 'Work', '-m', 'body')
        git(path, 'tag', '-a', 'v2', '-m', 'Two')
        (path / 'run.sh').write_text('staged\n')
        git(path, 'add', 'run.sh')
        (path / 'run.sh').write_text('later\n')
        (path / 'a file').write_text('x\n')
        git(path, 'mv', 'src.c', 'src.d')
        repo = self.repo(h, path, known=[d, c], files=['run.sh', 'nothing'])
        tip = repo.commit('main')
        assert tip.subject == 'Work' and tip.author == str(ANN) and len(repo.facts['commits']) == 2
        assert repo.commit(tip.parents[0]).parents == (d.id, c.id) and repo.line('main', d) is None
        assert repo.changes('main') == {'README.md': 'hello  \n\n'}
        assert repo.holds('main', dict(m.files))                       # the blanks at the ends are left out
        assert repo.differences('main', dict(m.files, more='1\n')) == {'more'}
        assert repo.points_at('v2', tip) and repo.tag('v2')['message'] == 'Two\n' and repo.tag('v1.0') is None
        assert repo.status() == {'run.sh': 'AM', 'a file': '??', 'src.d': 'R.'} or \
            repo.status() == {'run.sh': 'AM', 'a file': '??', 'src.d': 'A.', 'src.c': 'D.'}
        assert repo.working_text('run.sh') == 'later\n' and repo.working_text('nothing') is None
        assert 'run.sh' in repo.staged() and repo.unstaged() == {'run.sh', 'a file'} and not repo.clean()

    def test_an_operation_in_progress_a_stash_and_a_detached_head(self, given):
        h, a, b, c, d, m, path = given
        (path / 'README.md').write_text('mine\n')
        git(path, 'stash')
        repo = self.repo(h, path)
        assert repo.stash == 1 and repo.clean()
        git(path, 'switch', '-q', '--detach', b.id)
        (path / 'src' / 'a.py').write_text('print(3)\n')
        git(path, 'commit', '-qam', 'Three')
        assert git(path, 'cherry-pick', 'stash@{0}^2', check=False).returncode in (0, 1)
        git(path, 'cherry-pick', '--abort', check=False)
        (path / 'src' / 'a.py').write_text('print(4)\n')
        git(path, 'commit', '-qam', 'Four')
        assert git(path, 'revert', '--no-edit', 'HEAD~1', check=False).returncode == 1
        repo = self.repo(h, path)
        assert repo.branch is None and repo.doing == ['revert'] and repo.status() == {'src/a.py': 'UU'}
        assert not repo.clean()

    def test_the_index_is_not_written(self, given):
        h, *_, path = given
        os.utime(path / 'README.md', (T0, T0))
        before = (path / '.git' / 'index').read_bytes()
        assert self.repo(h, path).clean()
        assert (path / '.git' / 'index').read_bytes() == before

    def test_worktrees(self, given, env):
        h, *_, path = given
        git(path, 'worktree', 'add', '-q', '-b', 'fix', str(env / 'second'), 'main')
        repo = self.repo(h, path)
        assert [(Path(w['path']).name, w['head'], w['there']) for w in repo.worktrees] == [
            ('r', 'refs/heads/main', True), ('second', 'refs/heads/fix', True)]

    def test_what_is_not_there(self, env):
        (env / 'plain').mkdir()
        git(env, 'init', '-q')                                       # a repository above is not the one asked for
        answers = read(a=gr.repo_request(str(env / 'none')), b=gr.repo_request(str(env / 'plain')),
                       c=gr.file_request(str(env / 'none')))
        for name in 'ab':
            repo = gr.Repo(answers[name])
            assert not repo.exists and not repo.clean() and repo.commit('main') is None and repo.changes('main') == {}
            assert repo.line('main', 'x') is None and not repo.holds('main', {}) and repo.branch is None
        assert answers['c'] == {'exists': False}
        assert gr.parse_probe('', ['x']) == {'x': {}} == gr.parse_probe('[1]', ['x'])
        assert not gr.Repo(None).exists

    def test_a_known_commit_that_is_no_longer_there(self, given, env):
        h, a, b, c, d, m, path = given
        shutil.rmtree(path / '.git')
        git(path, 'init', '-q', '-b', 'main')
        git(path, 'add', '-A')
        git(path, 'commit', '-qm', 'Started again')
        repo = self.repo(h, path)
        assert repo.commit('main').subject == 'Started again' and repo.commit('main').parents == ()
        assert not repo.contains('main', d) and repo.holds('main', d.files)

    def test_the_account_and_a_file(self, env):
        answers = read(a=gr.account_request(), f=gr.file_request(os.environ['HOME'] + '/.gitconfig'))
        assert answers['a']['config']['user.name'] == ['Ann Lee'] and 'safe.directory' not in answers['a']['config']
        assert answers['f']['file'] and answers['f']['text'].startswith('[user]')


class TestPlay:
    def test_commands_on_a_copy(self, env):
        h, *_, m = small_history()
        build(env, gr.repository(str(env / 'r'), h))
        hook = env / 'r' / '.git' / 'hooks' / 'commit-msg'
        hook.parent.mkdir(exist_ok=True)
        hook.write_text('#!/bin/sh\ngrep -q "^OK" "$1" || { echo refused; exit 1; }\n')
        hook.chmod(0o755)
        before = gr.Repo(read(r=gr.repo_request(str(env / 'r')))['r'])
        answer = read(p=gr.play_request([
            ['write', 'w/new.txt', 'new\n'], ['git', '-C', 'w', 'add', '-A'], ['git', '-C', 'w', 'commit', '-qm', 'No'],
            ['git', '-C', '{scratch}/w', 'commit', '-qm', 'OK now'], ['fill', 'w/big', 1500], ['mkdir', 'empty'],
            ['mode', 'w/new.txt', '755'], ['remove', 'w/topic.txt'], ['remove', 'w/src'],
            ['input', 'a.log\nb\n', '-C', 'w', 'hash-object', '--stdin']],
            copy={'w': str(env / 'r')}, list_dirs=['w', 'empty']))['p']
        assert gr.played(answer, 2)[0] == 1 and 'refused' in gr.played(answer, 2)[1]
        assert gr.played(answer, 3) == (0, '') and gr.played(answer, 0) == (None, '') == gr.played({}, 3)
        assert gr.played(answer, -1) == (0, gr.blob_id('a.log\nb\n') + '\n')
        assert set(answer['lists']['w']) == {'README.md', 'src-b', 'src.c', 'new.txt', 'big'}
        assert len(answer['lists']['w']['big']) == 1500 and answer['lists']['empty'] == {}
        after = gr.Repo(read(r=gr.repo_request(str(env / 'r')))['r'])
        assert after.facts == before.facts and [p.name for p in env.glob('sre-git-*')] == []

    def test_a_guarded_directory_is_put_back(self, env):
        site = env / 'site'
        site.mkdir()
        (site / 'index.html').write_text('of the student\n')
        answer = read(p=gr.play_request([['write', str(site / 'index.html'), 'probe\n'],
                                         ['write', str(site / 'more'), 'probe\n']], guard=[str(site)]),
                      q=gr.play_request([['git', '--version']], guard=[str(site), str(env / 'none')]))
        assert answer['p']['changed'] == [str(site)] and answer['q']['changed'] == []
        assert {p.name: p.read_text() for p in site.iterdir()} == {'index.html': 'of the student\n'}
        assert [p.name for p in env.glob('sre-git-*')] == []

    def test_ssh(self, env, monkeypatch):
        """A stand-in for ssh, which tells what it was given."""
        (env / 'bin').mkdir()
        (env / 'bin' / 'ssh').write_text('#!/bin/sh\necho "$@"\necho refused >&2\nexit 128\n')
        (env / 'bin' / 'ssh').chmod(0o755)
        monkeypatch.setenv('PATH', f'{env}/bin:{os.environ["PATH"]}')
        trial = gr.Trial()
        trial.add('ssh', '-i', '{scratch}/key', 'git@server', 'ls', name='shell')
        answer = read(t=trial.request())['t']
        status, output = gr.played(answer, 0)
        assert status == 128 and re.fullmatch(r'-i /\S+/key git@server ls\nrefused\n?', output)
        assert trial.refused(answer, 'shell') and '{scratch}' not in output

    def test_trial(self, env):
        h, *_ = small_history()
        build(env, gr.repository(str(env / 'r'), h))
        trial = gr.Trial()
        trial.add('write', 'copy/new.txt', 'x\n')
        trial.add('git', '-C', 'copy', 'add', 'new.txt', name='add')
        trial.add('git', '-C', 'copy', 'switch', 'nowhere', name='switch')
        trial.add('git', '-C', 'copy', 'diff', '--cached', '--name-only', name='names')
        answer = read(t=trial.request(copy={'copy': str(env / 'r')}))['t']
        assert trial.accepted(answer, 'add', 'names') and not trial.accepted(answer, 'add', 'switch')
        assert trial.refused(answer, 'switch') and not trial.refused(answer, 'switch', 'add')
        assert trial.output(answer, 'names') == 'new.txt\n'
        with pytest.raises(ValueError):
            trial.add('git', 'status', name='add')

    def test_a_trial_that_did_not_run_is_neither_accepted_nor_refused(self, env):
        trial = gr.Trial()
        trial.add('git', 'status', name='status')
        for answer in ({}, None, read(t=trial.request(copy={'copy': str(env / 'nothing')}))['t']):
            assert not trial.accepted(answer or {}, 'status') and not trial.refused(answer or {}, 'status')

    def test_a_copy_of_nothing_and_a_wrong_operation(self, env):
        answers = read(a=gr.play_request([['git', '--version']], copy={'w': str(env / 'none')}),
                       b=gr.play_request([['jump', 'x']]))
        assert answers['a'] == {'ops': [], 'missing': str(env / 'none')} and 'unknown op' in answers['b']['error']

    def test_a_command_that_does_not_end(self, env):
        source = (_REPO / 'lib' / 'git_probe.py').read_text()
        assert 'TIMEOUT = 20' in source
        quick = env / 'quick.py'
        quick.write_text(source.replace('TIMEOUT = 20', 'TIMEOUT = 1'))
        request = {'p': gr.play_request([['git', '-c', 'alias.wait=!sleep 60', 'wait'], ['git', '--version']])}
        encoded = base64.b64encode(json.dumps(request).encode()).decode()
        result = subprocess.run([sys.executable, str(quick), 'read', encoded], capture_output=True, text=True,
                                timeout=30)
        answer = json.loads(result.stdout)['p']
        assert answer['ops'][0] == [-1, ''] and answer['ops'][1][0] == 0


class TestTexts:
    def test_ignored_names(self, env):
        build(env, gr.repository(str(env / 'r'), files={'.gitignore': '*.log\n!keep.log\nout/\n'}))
        answer = read(p=gr.play_request([['input', 'a.log\nkeep.log\nb.txt\nx/out/y\n', '-C', str(env / 'r'),
                                          'check-ignore', '--no-index', '-v', '-n', '--stdin']]))['p']
        assert gr.ignored_names(gr.played(answer, 0)[1]) == {'a.log', 'x/out/y'}
        assert gr.ignored_names('') == set() and gr.ignored_names('fatal: not a git repository') is None

    def test_same_text(self):
        assert gr.same_text('a\nb\n', 'a  \nb\n\n') and not gr.same_text('a\n', ' a\n') and not gr.same_text(None, 'a')
        assert not gr.same_text('a\n\nb', 'a\nb')

    def test_changed(self):
        assert gr.changed({'a': '1', 'b': '2'}, {'a': None, 'c': '3'}) == {'b': '2', 'c': '3'}
        with pytest.raises(KeyError):
            gr.changed({}, {'a': None})

    def test_a_submodule_entry(self):
        h = gr.History()
        lib = h.commit('Lib', {'x': '1\n'}, ANN, T0, branch='lib')
        app = h.commit('App', {'vendor/lib': (gr.GITLINK, lib.id), 'a': '1\n'}, ANN, T0)
        repo = gr.Repo(None, h)
        assert repo.files(app)['vendor/lib'] == (gr.GITLINK, lib.id) and repo.holds(app, app.files)
        assert repo.differences(app, dict(app.files, **{'vendor/lib': (gr.GITLINK, 'f' * 40)})) == {'vendor/lib'}
