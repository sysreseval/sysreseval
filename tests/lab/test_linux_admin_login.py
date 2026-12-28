"""The students of the labs of the group "Linux system administration" log in as admin (password admin) and get
the rights of root with sudo: the login shell of every machine, root's password locked, what the first question
says, the directories where admin works, and the hints that name the root shell."""
import re

import pytest

import linux_admin_helpers as h
import sysadmin

LABS = ('linux-shell', 'linux-scripting1', 'linux-scripting2', 'awk1', 'awk2', 'sed1', 'sed2', 'sed3', 'linux-users',
        'linux-processes', 'linux-scheduling', 'linux-packages', 'linux-backup')
# the directories the students write in as admin: (lab, machine or None for every machine, directory)
ADMIN_DIRS = (('awk1', None, '/home/admin/awk'), ('awk2', None, '/home/admin/awk'),
              ('sed1', None, '/home/admin/sed'), ('sed2', None, '/home/admin/sed'), ('sed3', None, '/home/admin/sed'),
              ('linux-scripting1', None, '/home/admin/samples /home/admin/expected'),
              ('linux-scripting2', None, '/home/admin/samples /home/admin/expected'),
              ('linux-scripting2', 'batch', '/srv/export'), ('linux-shell', 'workbench', '/srv/work'))
# the labs whose hints never need root
WITHOUT_ROOT = ('awk1', 'sed1', 'sed2')


@pytest.fixture(params=LABS)
def name(request):
    return request.param


@pytest.fixture
def lab(name):
    return h.load_lab(f'{name}.py')


@pytest.fixture
def ns(lab, name, tmp_pub_dir):
    return h.net_scheme(lab, f'{name}.py', lab.Data.generate())


def questions(lab, name, data):
    return h.run(lab, f'{name}.py', data, {}, lambda m, c: None).get_questions_ordered()


def test_the_login_shell():
    # agetty clears HOME only when login does not keep the environment (-p): without env -u HOME, HOME=/root
    assert sysadmin.LOGIN_SHELL == r"/usr/bin/env -u HOME /sbin/agetty -o '-p -- \u' --noclear - linux"
    assert sysadmin.LOGIN_SHELL.count('\\') == 1


def test_every_machine_asks_for_a_login(ns):
    assert {m: spec.get('shell') for m, spec in ns._machine_specs.items()} \
        == {m: sysadmin.LOGIN_SHELL for m in ns._machine_specs}


def test_the_password_of_root_is_locked(ns, name):
    ops = h.state_ops(ns, 'initial')
    for machine in ns._machine_specs:
        locked = 'passwd -l root' in h.commands(ops, machine=machine)
        assert locked == (name != 'linux-users'), machine      # there, the way back after a broken sudo rule
        # the account itself never expires: cron and at would refuse the jobs of root
        assert not any('usermod' in c and 'root' in c.split() or 'chage' in c and 'root' in c.split()
                       for c in h.commands(ops, machine=machine))


@pytest.mark.parametrize('lang', ['en', 'fr'])
def test_the_first_question_explains_the_login(lab, name, tmp_pub_dir, lang):
    first = h.text(questions(lab, name, lab.Data.generate())[0].description, lang)
    paragraph = first[first.index('**Logging in.**' if lang == 'en' else '**Se connecter.**'):]
    words = ' '.join(paragraph.split())
    for piece in ('type `admin`, then the password `admin`', '`sudo command` runs', '`sudo -i` opens a **root shell**') \
            if lang == 'en' else \
            ('tapez `admin`, puis le mot de passe `admin`', '`sudo commande` lance', '`sudo -i` ouvre un **shell root**'):
        assert piece in words
    locked = 'its password is locked' if lang == 'en' else 'son mot de passe est verrouillé'
    way_back = 'log in as `root`, password `root`' if lang == 'en' else 'connectez-vous en `root`, mot de passe `root`'
    assert (locked in words, way_back in words) == ((False, True) if name == 'linux-users' else (True, False))


def test_nobody_works_as_root_any_more(name):
    text = ' '.join((h.LAB_DIR / f'{name}.py').read_text().split())
    assert 'work as **root**' not in text and 'travaillez en **root**' not in text
    for old in ('/root/sed', '/root/awk', '/root/samples', '/root/expected'):
        # left once, as the directory of the projects and the archives of before (Data.work_dir)
        assert text.count(old) == (1 if old in ('/root/sed', '/root/awk') and old[-3:] == name[:3] else 0), old


@pytest.mark.parametrize('lab_name,machine,directory', ADMIN_DIRS)
def test_the_directories_of_admin(lab_name, machine, directory, tmp_pub_dir):
    lab = h.load_lab(f'{lab_name}.py')
    ops = h.state_ops(h.net_scheme(lab, f'{lab_name}.py', lab.Data.generate()), 'initial')
    for m in (machine,) if machine else lab.MACHINES:
        # the operations of one machine in the order they run
        run = [op for step in sorted({s for s, _ in ops}) for op in ops.get((step, m), [])]
        given = [i for i, op in enumerate(run) if str(op) == f'chown -R admin:admin {directory}']
        assert len(given) == 1, m
        for i, op in enumerate(run):
            if type(op).__name__ == '_FileOp' and op.filename.startswith(tuple(f'{d}/' for d in directory.split())):
                assert i < given[0], op.filename        # written before: given to admin as well


@pytest.mark.parametrize('lab_name', ['awk1', 'awk2', 'sed1', 'sed2', 'sed3'])
def test_the_programs_of_the_solve_states_belong_to_admin(lab_name, tmp_pub_dir):
    lab = h.load_lab(f'{lab_name}.py')
    ns = h.net_scheme(lab, f'{lab_name}.py', lab.Data.generate())
    written = [op for ops in h.state_ops(ns, 'final').values() for op in ops if type(op).__name__ == '_FileOp']
    assert len(written) == len(lab.PROGRAMS)
    for op in written:
        in_home = op.filename.startswith(f'/home/admin/{lab_name[:3]}/')
        assert in_home or op.filename.startswith('/usr/local/bin/')
        assert (op.owner or 'root:root') == ('admin:admin' if in_home else 'root:root'), op.filename


@pytest.mark.parametrize('lab_name', ['awk1', 'awk2', 'sed1', 'sed2', 'sed3'])
def test_a_project_of_before_is_graded_where_its_programs_are(lab_name, tmp_pub_dir):
    """A project started before the change, or its archive, has no work_dir: its programs are in /root."""
    lab, tool = h.load_lab(f'{lab_name}.py'), lab_name[:3]
    data = lab.Data.generate()
    assert data.work_dir == f'/home/admin/{tool}'
    assert lab.Data().work_dir == f'/root/{tool}'        # what from_json() gives a file without the field
    data.work_dir = f'/root/{tool}'
    grade = h.run(lab, f'{lab_name}.py', data, {}, lambda m, c: None)
    sent = [c for cmds in grade.get_tests().values() for c, _ in cmds]
    assert any(f'/root/{tool}/' in c for c in sent) and not any(f'/home/admin/{tool}/' in c for c in sent)


@pytest.mark.parametrize('lab_name', ['awk1', 'awk2', 'sed1', 'sed2', 'sed3'])
@pytest.mark.parametrize('kind', ['untouched', 'final'])
def test_replay_of_a_project_in_the_home_of_admin(lab_name, kind, tmp_pub_dir):
    """Live captures of 2026-12-28 (sysreseval/base13:1.55, the Podman engine), the programs in /home/admin:
    tests/mock_data/<lab>/admin-<kind>.json.  The captures without that prefix are those of projects of before,
    whose programs are in /root."""
    lab, tool = h.load_lab(f'{lab_name}.py'), lab_name[:3]
    grade, data, captured = h.replay_capture(lab, f'{lab_name}.py', f'admin-{kind}')
    assert data.work_dir == f'/home/admin/{tool}'
    elements = grade.get_grade_list()
    maximum = (sum(e.max_grade for e in elements if not e.bonus), sum(e.max_grade for e in elements if e.bonus))
    got, total, bonus = h.totals(grade)
    assert (got, bonus) == (maximum if kind == 'final' else (0, 0)) == tuple(captured['total'])
    assert total == maximum[0] > 0 < maximum[1]
    old = h.replay_capture(lab, f'{lab_name}.py', kind)
    assert old[1].work_dir == f'/root/{tool}' and h.totals(old[0]) == h.totals(grade)


@pytest.mark.parametrize('lang', ['en', 'fr'])
def test_the_hints_name_the_root_shell(lab, name, tmp_pub_dir, lang):
    """Named in the sentence before the commands, never a line of them: pasted together, the next lines would be
    read as the password."""
    said = 'root shell' if lang == 'en' else 'shell root'
    texts = [h.text(q.description, lang) for q in questions(lab, name, lab.Data.generate())[1:]]
    assert any(said in t for t in texts) == (name not in WITHOUT_ROOT)
    for text in texts:
        for block in re.findall(r'```\n(.*?)```', text, re.S):
            assert not re.search(r'^\s*sudo -i\s*$', block, re.M)
            lines = [line for line in block.splitlines() if line.strip()]
            assert not any(line.startswith('sudo ') and ' -l' not in line and ' -u ' not in line for line in lines[:-1])
