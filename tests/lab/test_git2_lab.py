"""lab/sre/_DRAFT_misc/git2.py: its repositories, its servers and its hooks run with the git of the host, in a
temporary directory per machine; ssh, sudo and the accounts are stand-ins (git_helpers.py). The table CASES holds
other right ways and the classic mistakes."""
import re

import pytest

import git_helpers as g
import linux_admin_helpers as h
from SRE.instructor_text import keep_fragments

FILE = 'git2.py'
TOTAL, BONUS = 64, 6
PARTS = ('part1', 'part2', 'part3', 'part4', 'part5', 'bonus')
# the machines the evaluation of a machine needs
WITH = {'dev': ['dev', 'hub'], 'server': ['server', 'colleague'], 'hooks': ['hooks'], 'web': ['web'],
        'signing': ['signing']}
needs_git = pytest.mark.skipif(not g.HAS_GIT, reason='git is not installed')


@pytest.fixture(scope='module')
def lab():
    return h.load_lab(FILE)


@pytest.fixture
def data(lab):
    return lab.Data.generate()


@pytest.fixture
def machines(lab, tmp_path, tmp_pub_dir):
    return g.Machines(lab, FILE, tmp_path / 'machines')


# ---------------------------------------------------------------------------
# the data and the given histories
# ---------------------------------------------------------------------------


class TestData:
    def test_many_draws(self, lab):
        for _ in range(60):
            d = lab.Data.generate()
            assert len({d.outsider, *d.team}) == 5 and d.merged_branch != d.open_branch
            assert len({public for _, public in d.keys.values()}) == len(d.keys) == 8
            again = lab.Data.from_json(d.to_json())
            for _, exercises in lab.EXERCISES_OF.values():
                for exercise in exercises:
                    a, b = exercise(again), exercise(d)
                    assert a.spec == b.spec and getattr(a, 'hub', None) == getattr(b, 'hub', None)

    def test_two_instances_differ(self, lab):
        a, b = lab.Data.generate(), lab.Data.generate()
        for _, exercises in lab.EXERCISES_OF.values():
            for exercise in (*exercises, lab.library):
                assert not set(exercise(a).history.commits) & set(exercise(b).history.commits), exercise.__name__

    def test_the_forged_commit(self, lab):
        places = set()
        for _ in range(60):
            d = lab.Data.generate()
            b = lab.handbook(d)
            commits = list(b.history.commits.values())
            assert len(commits) == 8 and commits[-1].id == b.tip.id
            places.add([c.id for c in commits].index(b.forged.id))
            differ = [c for c in commits if f'<{b.signers[c.id]}>' not in c.author]
            assert differ == [b.forged] and b.forged.author == str(lab.member(d, 0))
            # its author has other commits, and so has the owner of the key
            assert sum(c.author == str(lab.member(d, 0)) for c in commits) == 3
            assert sum(c.author == str(lab.member(d, 1)) for c in commits) >= 2
        assert len(places) >= 4 and places <= set(range(1, 7))

    def test_nothing_shows_the_merged_branch(self, lab):
        """The question names the two branches in alphabetical order: the merged one is either."""
        draws = [lab.Data.generate() for _ in range(60)]
        assert {d.merged_branch < d.open_branch for d in draws} == {True, False}


# ---------------------------------------------------------------------------
# the states
# ---------------------------------------------------------------------------


@needs_git
class TestStates:
    def test_untouched_then_final(self, machines):
        machines.state('initial')
        grade = machines.grade()
        assert h.totals(grade) == (0, TOTAL, 0), g.points(grade)
        machines.state('final')
        grade = machines.grade()
        assert h.totals(grade) == (TOTAL, TOTAL, BONUS), h.missing(grade)

    def test_final_twice(self, machines):
        """The states give the same on repositories and servers already worked on."""
        machines.state('initial')
        machines.state('final')
        machines.state('final')
        grade = machines.grade()
        assert h.totals(grade) == (TOTAL, TOTAL, BONUS), h.missing(grade)

    @pytest.mark.parametrize('part', PARTS)
    def test_each_part_alone(self, machines, part):
        machines.state('initial')
        machines.state(f'solve_{part}')
        grade = machines.grade()
        assert g.points(grade) == g.maxima(grade, part)

    @pytest.mark.parametrize('part', PARTS)
    def test_everything_but_one_part(self, machines, part):
        machines.state('initial')
        for other in PARTS:
            if other != part:
                machines.state(f'solve_{other}')
        grade = machines.grade()
        assert not set(g.points(grade)) & set(g.maxima(grade, part))
        assert sum(g.points(grade).values()) == TOTAL + BONUS - sum(g.maxima(grade, part).values())

    def test_nothing_answers(self, machines):
        assert h.totals(machines.grade(machines=())) == (0, TOTAL, 0)

    def test_repositories_removed(self, lab, machines):
        machines.state('initial')
        for machine, directories in {
                'dev': ('/root/recipes', '/root/budget', '/root/player', '/root/forum', '/root/app'),
                'hooks': ('/root/ledger',), 'web': ('/root/site', '/srv/git', '/var/www/site'),
                'signing': ('/root/handbook', '/root/keys')}.items():
            for directory in directories:
                machines.remove(machine, directory)
        assert h.totals(machines.grade()) == (0, TOTAL, 0)

    def test_the_evaluation_writes_nothing(self, machines):
        machines.state('initial')
        machines.state('final')

        def picture(root):
            return {p: None if p.is_dir() else (p.lstat().st_mtime_ns, p.lstat().st_size)
                    for d in ('root', 'srv', 'var') for p in (root / d).rglob('*')}

        before = {machine: picture(root) for machine, root in machines.roots.items()}
        machines.grade()
        for machine, root in machines.roots.items():
            assert picture(root) == before[machine], machine
            assert not list((root / 'tmp').iterdir()), machine

    def test_restart_exercise_on_dev(self, lab, machines):
        """The repository of hub is put back too."""
        machines.state('initial', WITH['dev'])
        machines.bash('dev', 'cd ~/budget\ngit push --force\ncd ~\nrestart-exercise budget\n')
        assert machines.path('dev', '/root/budget.1').is_dir()
        assert g.points(machines.grade(machines=WITH['dev'])) == {}
        machines.bash('dev', lab.solve_refused(machines.data))
        assert g.points(machines.grade(machines=WITH['dev'])) == {'integrated': 4}

    def test_restart_exercise_of_the_bonus(self, lab, machines):
        machines.state('initial', WITH['dev'])
        machines.bash('dev', lab.solve_submodule(machines.data) + 'cd ~\nrestart-exercise app\n')
        assert g.points(machines.grade(machines=WITH['dev'])) == {}
        machines.bash('dev', lab.solve_submodule(machines.data))
        assert g.points(machines.grade(machines=WITH['dev'])) == {'submodule': 4, 'submodule_moved': 2}

    def test_restart_exercise_on_web(self, lab, machines):
        """The server repository and the directory go with the clone; the hooks of the student are kept beside."""
        machines.state('initial', ['web'])
        solution = lab.solve_pre_receive(machines.data) + lab.solve_post_receive(machines.data)
        machines.bash('web', solution + 'cd ~\nrestart-exercise site\n')
        assert machines.path('web', '/srv/git/site.git.1/hooks/pre-receive').exists()
        assert not machines.path('web', '/srv/git/site.git/hooks/pre-receive').exists()
        assert list(machines.path('web', '/var/www/site').iterdir()) == []
        assert g.points(machines.grade(machines=['web'])) == {}
        machines.bash('web', solution)
        assert sum(g.points(machines.grade(machines=['web'])).values()) == 14

    def test_the_welcome_of_hub(self, machines):
        machines.state('initial', WITH['dev'])
        assert 'Welcome to hub' in machines.shell('dev', 'ssh git@hub')[0]
        output, status = machines.shell('dev', 'ssh git@hub ls')
        assert status != 0 and output == ''

    def test_a_hook_that_writes_elsewhere(self, lab, machines):
        """The directory of the site is put back when a hook has its path written in it."""
        machines.state('initial', ['web'])
        machines.bash('web', lab.solve_post_receive(machines.data).replace('$(git config deploy.directory)',
                                                                           '/var/www/site'))
        root = machines.path('web', '/var/www/site')
        before = {p.name: p.read_text() for p in root.iterdir() if p.is_file()}
        assert 'sale.html' in before and g.points(machines.grade(machines=['web'])) == {}
        assert {p.name: p.read_text() for p in root.iterdir() if p.is_file()} == before


# ---------------------------------------------------------------------------
# other right ways, and the classic mistakes
# ---------------------------------------------------------------------------
SERVER = {'account': 2, 'repository': 2, 'access': 2, 'key_refused': 2, 'no_shell': 2, 'protected': 2}
MESSAGES = {'hooks_shared': 2, 'message_rule': 4}
FILES = {'conflict_marks': 2, 'file_size': 2, 'index_judged': 2}
AUTHORS = {'author_rule': 4, 'every_commit': 2}
DEPLOYED = {'deploy': 2, 'deployed': 2, 'main_only': 2, 'deleted_files': 2}
SIGNED = {'signed_commit': 4, 'signed_tag': 2}
SUBMODULE = {'submodule': 4, 'submodule_moved': 2}


def without(points, *names, **changes):
    return {**{k: v for k, v in points.items() if k not in names}, **changes}


def replaced(name, *pairs, after=''):
    """The solution *name* with some of its text changed."""
    def script(lab, d):
        text = getattr(lab, name)(d)
        for old, new in pairs:
            assert old in text, old
            text = text.replace(old, new)
        return text + after
    return script


def server(*pairs, after=''):
    """The three solutions of part 2, some text changed."""
    def script(lab, d):
        text = lab.solve_account(d) + lab.solve_keys(d) + lab.solve_protection(d)
        for old, new in pairs:
            assert old in text, old
            text = text.replace(old, new)
        return text + after.replace('REPOSITORY', f'/srv/git/{d.server_repo}.git')
    return script


def server_keys(pattern, new):
    """The same, the line that writes the keys changed."""
    return lambda lab, d: re.sub(pattern, new, server()(lab, d), count=1)


def hook(name, text, commit='git commit'):
    """A hook of ~/ledger written by the student, committed."""
    def script(lab, d):
        return (f"cd ~/ledger\nmkdir -p .githooks\ncat > .githooks/{name} <<'END'\n"
                + text.replace('TICKET', d.ticket).replace('LIMIT', str(d.size_limit)) + 'END\n'
                f'chmod +x .githooks/{name}\ngit config core.hooksPath .githooks\ngit add .githooks\n'
                f'{commit} -m "{d.ticket}-31: Add a hook"\n')
    return script


def server_hook(name, text, then=''):
    """A hook of site.git written by the student."""
    def script(lab, d):
        return (f"cat > /srv/git/site.git/hooks/{name} <<'END'\n#!/bin/sh\n" + text.replace('DOMAIN', d.domain)
                + f'END\nchmod +x /srv/git/site.git/hooks/{name}\n' + then)
    return script


def in_directory(directory, text):
    """Commands typed in a repository of dev."""
    def script(lab, d):
        return f'cd ~/{directory}\n' + text.format(
            branch=d.dish, release=d.release, merged=d.merged_branch, open=d.open_branch, library=d.library,
            first=d.library_versions[0], second=d.library_versions[1], url=f'git@hub:{d.library}.git')
    return script


def another_commit(lab, d):
    """The tag on another commit of the same person."""
    b = lab.handbook(d)
    others = [c for c in b.history.commits.values() if c.author == str(lab.member(d, 0)) and c.id != b.forged.id]
    return f'cd ~/handbook\ngit tag forged {others[0].short}\n'


def two_colleagues(lab, d):
    names = ' '.join(f'{lab.first_name(lab.member(d, i)).lower()}.pub' for i in (0, 1))
    return lab.solve_signers(d).replace('*.pub', names)


PUSH_SITE = 'cd ~/site\ngit push\n'
READY = '$(git log --format=%h --grep="Prepare the release")'
ADD = 'git submodule add {url} vendor/{library}\n'
MOVE = 'git -C vendor/{library} checkout {second}\ngit add vendor/{library}\ngit commit -m "Move the library"\n'
SIGNING = ('git config --global gpg.format ssh\ngit config --global user.signingkey ~/.ssh/id_ed25519.pub\n'
           'git config --global commit.gpgsign true\ngit config --global tag.gpgsign true\ncd ~/handbook\n')
NOT_ZERO = 'case "$new" in *[!0]*) ;; *) continue ;; esac\n'

CASES = {
    # part 1
    'pushed without upstream': ('dev', in_directory('recipes', 'git push origin {branch}\n'), {'branch_pushed': 2}),
    'upstream set afterwards': ('dev', in_directory('recipes', 'git push origin {branch}\n'
                                                    'git branch -u origin/{branch} {branch}\n'),
                                {'branch_pushed': 2, 'upstream': 2}),
    'pushed from the branch': ('dev', in_directory('recipes', 'git switch {branch}\ngit push -u origin HEAD\n'),
                               {'branch_pushed': 2, 'upstream': 2}),
    'upstream without the branch': ('dev', in_directory('recipes', 'git config branch.{branch}.remote origin\n'
                                                        'git config branch.{branch}.merge refs/heads/{branch}\n'), {}),
    'joined by a merge': ('dev', in_directory('budget', 'git pull --no-rebase --no-edit\ngit push\n'),
                          {'integrated': 2}),
    'the colleague overwritten': ('dev', in_directory('budget', 'git push --force\n'), {}),
    'rebased but not pushed': ('dev', in_directory('budget', 'git pull --rebase\n'), {}),
    'fetch, then rebase': ('dev', in_directory('budget', 'git fetch\ngit rebase origin/main\ngit push\n'),
                           {'integrated': 4}),
    'the commit copied after the other': ('dev', in_directory('budget', 'mine=$(git rev-parse HEAD)\ngit fetch\n'
                                                              'git reset --hard origin/main\ngit cherry-pick $mine\n'
                                                              'git push\n'), {'integrated': 4}),
    'a lightweight tag': ('dev', in_directory('player', f'git tag v{{release}} {READY}\n'
                                              'git push origin v{release}\n'), {'tag_pushed': 2}),
    'the tag on the last commit': ('dev', in_directory('player', 'git tag -a v{release} -m "Release {release}"\n'
                                                       'git push origin v{release}\n'), {}),
    'the tag not sent': ('dev', in_directory('player', f'git tag -a v{{release}} -m "Release {{release}}" {READY}\n'
                                             'git push\n'), {'tag_made': 2}),
    'every tag sent': ('dev', in_directory('player', f'git tag -a v{{release}} -m "release {{release}}." {READY}\n'
                                           'git push --tags\n'), {'tag_made': 2, 'tag_pushed': 2}),
    'follow-tags': ('dev', in_directory('player', f'git tag -a v{{release}} -m "Release {{release}}" {READY}\n'
                                        'git push --follow-tags\n'), {'tag_made': 2, 'tag_pushed': 2}),
    'the other branch deleted': ('dev', in_directory('forum', 'git push origin --delete {open}\n'), {}),
    'both branches deleted': ('dev', in_directory('forum', 'git push origin --delete {open} {merged}\n'), {}),
    'forgotten in the clone only': ('dev', in_directory('forum', 'git branch -d -r origin/{merged}\n'), {}),
    'an empty source': ('dev', in_directory('forum', 'git push origin :{merged}\n'), {'branch_deleted': 2}),
    # the bonus
    'the version chosen too late': ('dev', in_directory(
        'app', ADD + 'git commit -m "Add the library"\ngit -C vendor/{library} checkout {first}\n'
        'git add vendor/{library}\ngit commit -m "Choose the version"\n' + MOVE), {}),
    'the first commit amended': ('dev', in_directory(
        'app', ADD + 'git commit -m "Add the library"\ngit -C vendor/{library} checkout {first}\n'
        'git add vendor/{library}\ngit commit --amend --no-edit\n' + MOVE), SUBMODULE),
    'the version not added again': ('dev', in_directory(
        'app', ADD + 'git -C vendor/{library} checkout {first}\ngit commit -m "Add the library"\n' + MOVE), {}),
    'the second version only': ('dev', in_directory('app', ADD + MOVE), {}),
    'moved but not committed': ('dev', in_directory(
        'app', ADD + 'git -C vendor/{library} checkout {first}\ngit add vendor/{library}\ngit commit -m "Add it"\n'
        'git -C vendor/{library} checkout {second}\n'), {'submodule': 4}),
    'an absolute address': ('dev', replaced('solve_submodule', ('git@hub:', 'ssh://git@hub/srv/git/')), SUBMODULE),
    'a relative address': ('dev', replaced('solve_submodule', ('git@hub:', '../')), SUBMODULE),
    'the file copied': ('dev', in_directory(
        'app', 'mkdir -p vendor/{library}\necho "VERSION = 1" > vendor/{library}/{library}.py\ngit add vendor\n'
        'git commit -m "Add the library"\n'), {}),
    # part 2
    'a real shell': ('server', server(('/usr/bin/git-shell', '/bin/sh')), without(SERVER, 'account', 'no_shell')),
    'the shell changed afterwards': ('server', server((' -s /usr/bin/git-shell', ''),
                                                      after='usermod -s /usr/bin/git-shell git\n'), SERVER),
    'another home directory': ('server', lambda lab, d: 'mkdir -p /srv/git\n' + server(
        ('-d /srv/git', '-d /srv/people'), ('/srv/git/.ssh', '/srv/people/.ssh'))(lab, d), without(SERVER, 'account')),
    'not a bare repository': ('server', server(('init --bare', 'init')), without(SERVER, 'repository')),
    'the first branch left as it comes': ('server', server((' -b main', '')), without(SERVER, 'repository')),
    'the first branch changed afterwards': ('server', server(
        (' -b main', ''), after='sudo -u git git -C REPOSITORY symbolic-ref HEAD refs/heads/main\n'), SERVER),
    'the three keys': ('server', server_keys(r'cat dev\.pub \S+', 'cat *.pub'), without(SERVER, 'key_refused')),
    'the key of dev only': ('server', server_keys(r'cat dev\.pub \S+', 'cat dev.pub'), without(SERVER, 'access')),
    'the keys restricted': ('server', server_keys(r'cat (dev\.pub \S+)', r"sed 's/^/restrict /' \1"), SERVER),
    'deletion still possible': ('server', server(('receive.denyDeletes true', 'receive.denyDeletes false')),
                                without(SERVER, 'protected')),
    'the settings of the machine': ('server', lambda lab, d: lab.solve_account(d) + lab.solve_keys(d)
                                    + 'git config --system receive.denyNonFastForwards true\n'
                                    'git config --system receive.denyDeletes true\n', SERVER),
    'a repository already used': ('server', server(after='''cd ~
git clone -q REPOSITORY used
cd used
git commit -q --allow-empty -m "A first commit"
git push -q origin HEAD:main HEAD:trial
'''), SERVER),
    'a hook instead of the settings': ('server', lambda lab, d: lab.solve_account(d) + lab.solve_keys(d)
                                       + f"cd /srv/git/{d.server_repo}.git\ncat > hooks/update <<'END'\n#!/bin/sh\n"
                                       'case "$2" in *[!0]*) ;; *) exit 0 ;; esac\n'
                                       'case "$3" in *[!0]*) ;; *) exit 1 ;; esac\n'
                                       'git merge-base --is-ancestor "$2" "$3"\nEND\nchmod +x hooks/update\n', SERVER),
    # part 3
    'the message checked in Python': ('hooks', hook(
        'commit-msg', '#!/usr/bin/env python3\nimport re, sys\nfirst = open(sys.argv[1]).readline()\n'
        "sys.exit(0 if re.match(r'TICKET-\\d+: \\S', first) else 'no ticket')\n"), MESSAGES),
    'a pattern tied to nothing': ('hooks', hook(
        'commit-msg', '#!/bin/sh\nhead -n 1 "$1" | grep -Eq "TICKET-[0-9]+: .+"\n'),
        without(MESSAGES, message_rule=2)),
    'the whole message searched': ('hooks', hook(
        'commit-msg', '#!/bin/sh\ngrep -Eq "^TICKET-[0-9]+: .+" "$1"\n'), without(MESSAGES, message_rule=2)),
    'small letters accepted': ('hooks', hook(
        'commit-msg', '#!/bin/sh\nhead -n 1 "$1" | grep -Eiq "^TICKET-[0-9]+: .+"\n'),
        without(MESSAGES, message_rule=2)),
    'a hook that is not executable': ('hooks', replaced('solve_commit_msg', ('chmod +x', 'chmod -x')), {}),
    'a hook of the clone': ('hooks', replaced(
        'solve_commit_msg', ('git config core.hooksPath .githooks\n', 'cp .githooks/commit-msg .git/hooks/\n')),
        {'message_rule': 4}),
    'a hook never committed': ('hooks', lambda lab, d: lab.solve_commit_msg(d).split('git add')[0],
                               {'message_rule': 4}),
    'an absolute path to the hooks': ('hooks', replaced(
        'solve_commit_msg', ('hooksPath .githooks', 'hooksPath ~/ledger/.githooks')), MESSAGES),
    'every message refused': ('hooks', hook('commit-msg', '#!/bin/sh\nexit 1\n', 'git commit --no-verify'),
                              {'hooks_shared': 2}),
    'the working tree read': ('hooks', replaced(
        'solve_pre_commit', ('git show ":$file" | grep -Eq \'^(<<<<<<<|>>>>>>>) \'',
                             'grep -Eq \'^(<<<<<<<|>>>>>>>) \' "$file"'),
        ('$(git cat-file -s ":$file")', '$(wc -c < "$file")')), without(FILES, 'index_judged')),
    'git diff --check': ('hooks', hook('pre-commit', '#!/bin/sh\nexec git diff --cached --check\n'), {}),
    'names cut at the blanks': ('hooks', hook(
        'pre-commit', '#!/bin/sh\nfor file in $(git diff --cached --name-only --diff-filter=ACM); do\n'
        "    git show \":$file\" | grep -Eq '^(<<<<<<<|>>>>>>>) ' && exit 1\n"
        '    [ "$(git cat-file -s ":$file")" -gt LIMIT ] && exit 1\ndone\nexit 0\n'), {'file_size': 2}),
    'names read by line': ('hooks', hook(
        'pre-commit', "#!/bin/bash\ngit diff --cached --name-only --diff-filter=AM | while read -r file; do\n"
        "    git show \":$file\" | grep -Eq '^(<<<<<<<|>>>>>>>) ' && exit 1\n"
        '    [ "$(git cat-file -s ":$file")" -gt LIMIT ] && exit 1\n    true\ndone\n'), FILES),
    'one byte too strict': ('hooks', replaced('solve_pre_commit', ('-gt', '-ge')), without(FILES, 'file_size')),
    'a deletion refused': ('hooks', replaced(
        'solve_pre_commit', (' --diff-filter=ACMR', ''),
        ('do\n    if git show', 'do\n    git show ":$file" > /dev/null || status=1\n    if git show')),
        without(FILES, 'index_judged')),
    'every file of the index searched': ('hooks', hook(
        'pre-commit', "#!/bin/sh\n! git grep --cached -Eq '^(<<<<<<<|>>>>>>>) '\n"), without(FILES, 'file_size')),
    # part 4
    'the last commit only': ('web', server_hook(
        'pre-receive', 'while read -r old new ref; do\n    ' + NOT_ZERO
        + '    case "$(git log -1 --format=%ae "$new")" in *@DOMAIN) ;; *) exit 1 ;; esac\ndone\n'),
        {'author_rule': 4}),
    'from the old commit to the new one': ('web', replaced(
        'solve_pre_receive', ('"$new" --not --all', '"$old..$new"')), without(AUTHORS, author_rule=2)),
    'the whole history of the branch': ('web', replaced('solve_pre_receive', (' --not --all', '')), {}),
    'the committer': ('web', replaced('solve_pre_receive', ('%ae', '%ce')), {}),
    'a domain tied to nothing': ('web', server_hook(
        'pre-receive', 'while read -r old new ref; do\n    ' + NOT_ZERO
        + '    git log --format=%ae "$new" --not --all | grep -v "@DOMAIN" && exit 1\ndone\nexit 0\n'),
        without(AUTHORS, author_rule=2)),
    'the list searched at once': ('web', server_hook(
        'pre-receive', 'while read -r old new ref; do\n    ' + NOT_ZERO
        + '    git log --format=%ae "$new" --not --all | grep -v "@DOMAIN$" && exit 1\ndone\nexit 0\n'), AUTHORS),
    'an update hook': ('web', server_hook(
        'update', 'case "$3" in *[!0]*) ;; *) exit 0 ;; esac\n'
        '! git log --format=%ae "$3" --not --all | grep -v "@DOMAIN$"\n'), AUTHORS),
    'files never removed': ('web', replaced('solve_post_receive', (
        'git --work-tree="$directory" checkout -f main', 'git archive main | tar -x -C "$directory"')),
        without(DEPLOYED, 'deleted_files')),
    'the path written in the hook': ('web', replaced('solve_post_receive', (
        '$(git config deploy.directory)', '/var/www/site')), {}),
    'every branch deployed': ('web', server_hook(
        'post-receive', 'while read -r old new ref; do\n'
        '    git --work-tree="$(git config deploy.directory)" checkout -f "$new"\ndone\n', PUSH_SITE),
        without(DEPLOYED, 'main_only')),
    'main deployed at each push': ('web', server_hook(
        'post-receive', 'git --work-tree="$(git config deploy.directory)" checkout -f main\n', PUSH_SITE), DEPLOYED),
    'the commit not pushed': ('web', lambda lab, d: lab.solve_post_receive(d).split('cd ~/site')[0],
                              without(DEPLOYED, 'deployed')),
    'deployed by hand': ('web', lambda lab, d: PUSH_SITE + 'git -C /srv/git/site.git --work-tree=/var/www/site '
                         'checkout -f main\n', {}),
    # part 5
    'everything signed by the settings': ('signing', lambda lab, d: SIGNING + (
        f'git commit -m "{lab.HANDBOOK_MESSAGE}"\ngit tag -a v{d.handbook_release} -m "Release"\n'), SIGNED),
    'the commit without signature': ('signing', replaced('solve_signature', ('commit -S', 'commit')),
                                     {'signed_tag': 2}),
    'the tag without signature': ('signing', replaced('solve_signature', ('tag -s', 'tag -a')), {'signed_commit': 4}),
    'signed after the tag': ('signing', replaced('solve_signature', ('commit -S', 'commit'),
                                                 after='git commit --amend -S --no-edit\n'), {'signed_commit': 4}),
    'signed again, tag moved': ('signing', lambda lab, d: replaced(
        'solve_signature', ('commit -S', 'commit'), after='git commit --amend -S --no-edit\n'
        f'git tag -f -s v{d.handbook_release} -m again\n')(lab, d), SIGNED),
    'another message': ('signing', lambda lab, d: lab.solve_signature(d).replace(lab.HANDBOOK_MESSAGE, 'Expenses'), {}),
    'the private key given': ('signing', replaced('solve_signature', ('id_ed25519.pub', 'id_ed25519')), SIGNED),
    'the order of the public keys': ('signing', replaced('solve_signers', (
        '$address $type $key', '$type $key $address')), {}),
    'names for addresses': ('signing', replaced('solve_signers', ('$address $type', '${file%.pub} $type')), {}),
    'one colleague forgotten': ('signing', two_colleagues, {}),
    'the signers for git only': ('signing', replaced('solve_signers', (
        '$address $type', '$address namespaces=\\"git\\" $type')), {'known_signers': 2}),
    'the setting of the repository': ('signing', replaced('solve_signers', (
        'git config --global', 'git -C ~/handbook config')), {'known_signers': 2}),
    'another commit of the same author': ('signing', another_commit, {}),
}

# worked on by hand on a real project (TestReplay): every question another way, then with a mistake
VARIANTS = ['upstream set afterwards', 'fetch, then rebase', 'every tag sent', 'an empty source', 'a relative address',
            'a hook instead of the settings', 'the message checked in Python', 'names read by line', 'an update hook',
            'main deployed at each push', 'everything signed by the settings', 'the signers for git only']
MISTAKES = ['pushed without upstream', 'joined by a merge', 'a lightweight tag', 'the other branch deleted',
            'moved but not committed', 'the three keys', 'the whole message searched', 'the working tree read',
            'the last commit only', 'files never removed', 'signed after the tag', 'one colleague forgotten',
            'another commit of the same author']


@needs_git
class TestOtherWays:
    @pytest.mark.parametrize('case', CASES)
    def test_case(self, lab, machines, case):
        machine, script, expected = CASES[case]
        machines.state('initial', WITH[machine])
        machines.bash(machine, script(lab, machines.data))
        assert g.points(machines.grade(machines=WITH[machine])) == expected


# ---------------------------------------------------------------------------
# the texts
# ---------------------------------------------------------------------------


def questions(lab, data, instructor=False):
    """The questions after the session sheet, in the order of the solutions."""
    grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=instructor)
    return [h.text(q.description) for q in grade.get_questions_ordered()][1:]


def solutions(lab):
    return [f for part in PARTS for f in lab.SOLUTIONS[part]]


def as_typed(lab, d, name, blocks):
    """The commands of a level 3 hint as a student types them: the names it says to look for, the hooks written in
    an editor and what the sentence after them says to do."""
    script = '\n'.join(blocks)
    hooks = {'solve_commit_msg': '~/ledger/.githooks/commit-msg', 'solve_pre_commit': '~/ledger/.githooks/pre-commit',
             'solve_pre_receive': '/srv/git/site.git/hooks/pre-receive',
             'solve_post_receive': '/srv/git/site.git/hooks/post-receive'}
    if name in hooks:
        file = hooks[name]
        after = {'solve_commit_msg': 'cd ~/ledger\ngit config core.hooksPath .githooks\ngit add .githooks/commit-msg\n'
                                     f'git commit -m "{d.ticket}-1: Add the hook"\n',
                 'solve_post_receive': PUSH_SITE}.get(name, '')
        return f"mkdir -p {file.rsplit('/', 1)[0]}\ncat > {file} <<'END'\n{script}END\nchmod +x {file}\n{after}"
    victim = lab.member(d, 0).email
    found = {'solve_release': ('ID', '$(git log --oneline | grep "Prepare the release" | cut -d " " -f 1)'),
             'solve_cleanup': ('BRANCH', '$(git branch -r --merged origin/main | grep -v main | cut -d / -f 2)'),
             'solve_forged': ('ID', f"$(git log --author={victim} --format='%h %ae %GS' | "
                                    "awk '$2 != $3 {print $1}')")}
    if name in found:
        word, value = found[name]
        assert re.search(rf'\b{word}\b', script)
        script = re.sub(rf'\b{word}\b', lambda m: value, script)
    return script


class TestTexts:
    def test_texts(self, lab, data, tmp_pub_dir):
        ns = h.net_scheme(lab, FILE, data)
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        assert h.text_problems(grade, ns) == []

    def test_hashes(self, lab):
        hashes = h.pinned_hashes(FILE)
        assert len(hashes) == 16 == len(set(hashes)) and all(re.fullmatch('[0-9a-f]{16}', x) for x in hashes)
        assert not set(hashes) & set(h.pinned_hashes('git1.py'))

    def test_the_course_is_the_same_for_every_instance(self, lab, tmp_pub_dir):
        a, b = (h.text(h.net_scheme(lab, FILE, lab.Data.generate()).informations) for _ in range(2))
        assert a == b

    def test_the_solutions_shown_are_those_of_the_states(self, lab, data, tmp_pub_dir):
        shown = questions(lab, data, instructor=True)
        assert len(shown) == len(solutions(lab)) == 15
        for text, solution in zip(shown, solutions(lab)):
            assert solution(data) in g.fences(text), solution.__name__

    def test_three_hints_per_question(self, lab, data, tmp_pub_dir):
        for text in questions(lab, data):
            levels = [set(re.findall(r'\*\*Hint (\d)\.\*\*', keep_fragments(text, instructor=False, hints=n)))
                      for n in range(4)]
            assert levels == [set(), {'1'}, {'1', '2'}, {'1', '2', '3'}]

    def test_no_text_of_the_students_gives_what_is_to_be_found(self, lab, data, tmp_pub_dir):
        text = '\n'.join(keep_fragments(t, instructor=False, hints=3) for t in questions(lab, data))
        assert lab.handbook(data).forged.short not in text and lab.player(data).ready.short not in text
        assert lab.handbook(data).forged.subject not in text and f'--delete {data.merged_branch}' not in text

    def test_hub_is_not_a_solution_of_the_server(self, lab):
        """No terminal on the machine that shows a finished server."""
        specs = lab.NetScheme._machine_specs
        assert not specs['hub'].get('allow_connection', True) and specs['colleague']['hidden']

    @needs_git
    def test_the_last_hints_are_enough(self, lab, machines, tmp_pub_dir):
        machines.state('initial')
        texts = [keep_fragments(t, instructor=False, hints=3) for t in questions(lab, machines.data)]
        machine_of = {f: lab.EXERCISES_OF[part][0] for part in PARTS for f in lab.SOLUTIONS[part]}
        for text, solution in zip(texts, solutions(lab)):
            last = text[text.index('**Hint 3.**'):]
            machines.bash(machine_of[solution], as_typed(lab, machines.data, solution.__name__, g.fences(last)))
        grade = machines.grade()
        assert h.totals(grade) == (TOTAL, TOTAL, BONUS), h.missing(grade)


# ---------------------------------------------------------------------------
# what real projects answered
# ---------------------------------------------------------------------------


class TestReplay:
    """Live captures (2026-12-27, sysreseval/base13:1.38, git 2.47.3): the states under the Podman engine, variants
    and mistakes with Kathara on Docker (the states gave the same there): tests/mock_data/git2/<kind>.json.

    variants.json: a project worked on with the scripts of VARIANTS, an exercise started again and the server tried
    from dev, which gets every point; mistakes.json: one with the scripts of MISTAKES."""

    @pytest.mark.parametrize('kind', ['untouched', 'final', 'variants', 'mistakes', *(f'solve_{p}' for p in PARTS)])
    def test_replay(self, lab, kind, tmp_pub_dir):
        grade, _, captured = h.replay_capture(lab, FILE, kind)
        if kind == 'untouched':
            expected = {}
        elif kind == 'mistakes':
            expected = {k: v for c in MISTAKES for k, v in CASES[c][2].items()}
        else:
            expected = g.maxima(grade, kind[6:] if kind.startswith('solve_') else None)
        assert g.points(grade) == expected
        assert sum(captured['total']) == sum(expected.values())
