"""lab/sre/_DRAFT_misc/git1.py: its repositories are built, worked on and evaluated with the git of the host, in a
temporary directory per machine (git_helpers.py). The table CASES holds other right ways and the classic mistakes."""
import json
import re
import shlex

import pytest

import git_helpers as g
import linux_admin_helpers as h
from SRE.instructor_text import keep_fragments

FILE = 'git1.py'
PARTS = ('part1', 'part2', 'part3', 'part4', 'part5', 'bonus')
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


def cheat(ms, state='final'):
    return ms.grade(machines=()).get_cheat_answers(state) or {}


def part_points(lab, ms, part):
    return g.maxima(ms.grade(machines=()), part)


# ---------------------------------------------------------------------------
# the data and the given histories
# ---------------------------------------------------------------------------


class TestData:
    def test_many_draws(self, lab):
        for _ in range(60):
            d = lab.Data.generate()
            assert len({d.person_name, *d.team}) == 5 and d.counted_author in d.team
            assert len(set(d.releases)) == 3 and d.releases == sorted(d.releases)
            assert sorted(d.index_roles) == sorted(lab.INDEX_FILES)
            again = lab.Data.from_json(d.to_json())
            for _, exercises in lab.EXERCISES_OF.values():
                for exercise in exercises:
                    assert exercise(again).spec == exercise(d).spec

    def test_two_instances_differ(self, lab):
        a, b = lab.Data.generate(), lab.Data.generate()
        for exercise in (lab.inventory, lab.letters, lab.shop, lab.thesis, lab.site, lab.blog, lab.service, lab.library,
                         lab.garden, lab.atlas, lab.parser, lab.converter):
            assert not set(exercise(a).history.commits) & set(exercise(b).history.commits), exercise.__name__

    def test_the_inventory(self, lab):
        for _ in range(60):
            d = lab.Data.generate()
            i = lab.inventory(d)
            place = {c.id: n for n, c in enumerate(i.commits)}
            good, guilty, broken = place[i.good.id], place[i.guilty.id], [place[c.id] for c in i.broken]
            assert good < broken[0] and broken[-1] + 4 < guilty < len(i.commits) - 1
            # the commit git tests first is one of those that do not run
            assert good + (len(i.commits) - 1 - good) // 2 in broken
            line = f'{d.setting_key} = {d.setting_value}'
            assert [line in c.files['settings.ini'] for c in i.commits] == [n >= place[i.setting.id]
                                                                            for n in range(len(i.commits))]
            assert place[i.setting.id] < good < place[i.moved.id] < broken[0]
            before = i.commits[place[i.removal.id] - 1]
            assert d.code_word in before.files[lab.DELETED_FILE] and lab.DELETED_FILE not in i.removal.files
            assert d.code_word not in i.old_words and 3 <= i.count <= 6
            assert all(a.tree != b.tree for a, b in zip(i.commits, i.commits[1:]))

    def test_every_bug_changes_the_total(self, lab, tmp_path):
        """A project holds one of the bugs: each gives a wrong total, two of them the same one when
        the first and the last article are as many."""
        def total(bug):
            scope = {'__name__': 'stock', 'open': lambda name: open(tmp_path / name)}
            exec(compile(lab.stock_program('x', ['names'], bug=bug), 'stock.py', 'exec'), scope)
            return scope['total']()
        for _ in range(60):
            i = lab.inventory(lab.Data.generate())
            (tmp_path / 'stock.csv').write_text(i.commits[0].files['stock.csv'])
            assert total(None) == i.total
            assert i.total not in [total(bug) for bug in range(len(lab.BUGS))]


# ---------------------------------------------------------------------------
# the states
# ---------------------------------------------------------------------------


@needs_git
class TestStates:
    def test_untouched_then_final(self, lab, machines):
        machines.state('initial')
        grade = machines.grade()
        assert h.totals(grade) == (0, 66, 0), g.points(grade)
        machines.state('final')
        grade = machines.grade(cheat(machines))
        assert h.totals(grade) == (66, 66, 4), h.missing(grade)
        # the state gives the same on repositories already worked on
        machines.state('final')
        assert h.totals(machines.grade(cheat(machines))) == (66, 66, 4)

    @pytest.mark.parametrize('part', PARTS)
    def test_each_part_alone(self, lab, machines, part):
        machines.state('initial')
        machines.state(f'solve_{part}')
        grade = machines.grade(cheat(machines, f'solve_{part}'))
        assert g.points(grade) == g.maxima(grade, part)

    @pytest.mark.parametrize('part', PARTS)
    def test_everything_but_one_part(self, lab, machines, part):
        machines.state('initial')
        for other in PARTS:
            if other != part:
                machines.state(f'solve_{other}')
        grade = machines.grade({} if part == 'part2' else cheat(machines))
        assert not set(g.points(grade)) & set(g.maxima(grade, part))
        assert sum(g.points(grade).values()) == 70 - sum(g.maxima(grade, part).values())

    def test_nothing_answers(self, machines):
        assert h.totals(machines.grade(machines=())) == (0, 66, 0)

    def test_repositories_removed(self, lab, machines):
        machines.state('initial')
        for machine, exercises in lab.EXERCISES_OF.values():
            for exercise in exercises:
                machines.remove(machine, exercise(machines.data).spec['path'])
        assert h.totals(machines.grade()) == (0, 66, 0)

    def test_the_evaluation_writes_nothing(self, lab, machines):
        machines.state('initial')

        def picture(root):
            return {p: (p.lstat().st_mtime_ns, p.lstat().st_size) for p in (root / 'root').rglob('*')}

        for machine, root in machines.roots.items():
            before = picture(root)
            machines.grade(machines=[machine])
            assert picture(root) == before, machine
            assert not list((root / 'tmp').iterdir()), machine

    def test_restart_exercise(self, lab, machines):
        machines.state('initial', ['merge'])
        machines.bash('merge', lab.solve_garden(machines.data) + 'cd ~\nrestart-exercise garden\n')
        assert machines.path('merge', '/root/garden.1').is_dir()
        assert machines.path('merge', '/root/garden-hotfix.1').is_dir()
        machines.bash('merge', lab.solve_garden(machines.data))
        assert g.points(machines.grade(machines=['merge'])) == {'second_tree': 2, 'second_tree_fix': 2}


# ---------------------------------------------------------------------------
# other right ways, and the classic mistakes
# ---------------------------------------------------------------------------
RULES = "cat > .gitignore <<'END'\n{rules}END\n"
TWO_COMMITS = ("git add .gitignore README.md station.py\ngit commit -m 'Add the station program'\n"
               "git add -f settings.ini {ref}\ngit commit -m 'Add the settings and the reference sample'\n")


def station(rules, commits=TWO_COMMITS):
    def script(lab, d):
        words = {'ext': d.ignored_ext, 'out': d.output_dir, 'ref': lab.reference_sample(d)}
        return 'cd ~/station\ngit init -b trunk\n' + RULES.format(rules=rules.format(**words)) + commits.format(**words)
    return script


GOOD_RULES = '*.{ext}\n!{ref}\n{out}/\n'
ALL_STATION = {'ignore_rules': 2, 'ignore_exception': 2, 'first_commit': 2, 'second_commit': 2}


def without(points, *names, **changes):
    return {**{k: v for k, v in points.items() if k not in names}, **changes}


def fix_site(d, lab):
    return (f"sed -i 's/{lab.site(d).wrong}/{d.phone}/' contact.html\n")


def resolve(lab, d, conf=None, changes=None):
    s = lab.service(d)
    conf = s.resolved['service.conf'] if conf is None else conf
    changes = s.resolved['CHANGES.md'] if changes is None else changes
    return (f"cat > service.conf <<'END'\n{conf}END\ncat > CHANGES.md <<'END'\n{changes}END\n"
            "git add service.conf CHANGES.md\n")


def todo(lab, d, lines, last=''):
    p = lab.parser(d)
    names = {f'c{n}': c.short for n, c in enumerate(p.topic, 1)}
    return ("cd ~/parser\ncat > ~/todo <<'END'\n" + lines.format(**names) + "END\n"
            'GIT_SEQUENCE_EDITOR="cp $HOME/todo" git rebase -i main\n' + last)


def by_hand(lab, d, order=(0, 1, 2)):
    """The three commits made again from the final files."""
    p = lab.parser(d)
    add = ['parser.py', 'README.md', 'tests']
    return ('cd ~/parser\ngit reset -q --soft main\ngit reset -q\n'
            + ''.join(f'git add {add[n]}\ngit commit -m {shlex.quote(p.expected[n][0])}\n' for n in order))


CASES = {
    # part 1
    'settings of the system': ('laptop', lambda lab, d: lab.solve_identity(d).replace('--global', '--system'),
                               {'identity': 1, 'default_branch': 1}),
    'settings of one repository': ('laptop', lambda lab, d: 'cd ~/converter\n' + lab.solve_identity(d).replace(
        '--global', '--local'), {}),
    'another address': ('laptop', lambda lab, d: lab.solve_identity(d) + 'git config --global user.email me@lab.example',
                        {'default_branch': 1}),
    'rules written another way': ('laptop', station('# produced files\n**/{out}/\n**/*.{ext}\n\n!/{ref}\n'), ALL_STATION),
    'rules in two files': ('laptop', station('*.{ext}\n{out}/\n', "echo '!reference.{ext}' > samples/.gitignore\n"
                                             + TWO_COMMITS + "git add samples/.gitignore\ngit commit -m 'More rules'\n"), ALL_STATION),
    'exception before the rule': ('laptop', station('!{ref}\n*.{ext}\n{out}/\n'), without(ALL_STATION, 'ignore_exception')),
    'directory at the top only': ('laptop', station('*.{ext}\n!{ref}\n/{out}/\n'), without(ALL_STATION, 'ignore_rules')),
    'pattern without its dot': ('laptop', station('*{ext}\n!{ref}\n{out}/\n'), without(ALL_STATION, 'ignore_rules')),
    'every sample let through': ('laptop', station('*.{ext}\n!samples/*.{ext}\n{out}/\n'),
                                 without(ALL_STATION, 'ignore_exception')),
    'rules never committed': ('laptop', station(GOOD_RULES, "git add README.md station.py\n"
                                                "git commit -m 'Add the station program'\n"), {}),
    'everything in one commit': ('laptop', station(GOOD_RULES, "git add .\ngit commit -m 'Add the station program'\n"),
                                 without(ALL_STATION, 'first_commit', 'second_commit')),
    'a file too many, then amended': ('laptop', station(GOOD_RULES, "git add .gitignore README.md station.py settings.ini\n"
                                                        "git commit -m 'add the station program.'\n"
                                                        "git rm -q --cached settings.ini\ngit commit --amend --no-edit\n"
                                                        "git add .\n"
                                                        "git commit -m 'Add the settings and the reference sample'\n"),
                                      ALL_STATION),
    'the fix committed from a copy': ('laptop', lambda lab, d: "cd ~/converter\ncp convert.py ../mine\ngit restore .\n"
                                      f"sed -i 's/{d.constant[1]}/{d.constant[2]}/' convert.py\n"
                                      "git commit -am 'Fix the conversion factor'\ncp ../mine convert.py\n",
                                      {'one_change': 2}),
    'the two changes committed': ('laptop', lambda lab, d: "cd ~/converter\ngit commit -am 'Fix the conversion factor'\n", {}),
    'the function lost': ('laptop', lambda lab, d: lab.solve_converter(d) + 'git restore convert.py\n', {}),
    # part 2
    'annotated tags': ('history', lambda lab, d: lab.solve_tags(d).replace('git tag', 'git tag -m x -a'),
                       {'found_setting': 2, 'found_removal': 2}),
    'the commit git blame names': ('history', lambda lab, d: f"cd ~/inventory\ngit tag found-setting $(git blame -l -s "
                                   f"settings.ini | grep '{d.setting_key} = ' | cut -d ' ' -f 1)\n", {}),
    'the commit before the removal': ('history', lambda lab, d: "cd ~/inventory\ngit tag found-removal "
                                      f"{lab.inventory(d).removal.id}~1\n", {}),
    'a script without 125': ('history', lambda lab, d: lab.solve_bisect(d).replace('exit 125', 'exit 1'), {'found_bug': 2}),
    'the search not ended': ('history', lambda lab, d: lab.solve_bisect(d).replace('git bisect reset\n', ''),
                             {'found_bug': 6}),
    'the commit after the bug': ('history', lambda lab, d: "cd ~/inventory\ngit tag found-bug " + next(
        c.id for c in lab.inventory(d).commits if c.parents == (lab.inventory(d).guilty.id,)), {}),
    # part 3
    'reset --soft and a new commit': ('undo', lambda lab, d: "cd ~/letters\ngit reset --soft HEAD~1\ngit add .\ngit commit "
                                      f"-m '{lab.letters(d).message}'\n", {'amended_message': 1, 'amended_files': 1}),
    'the message only': ('undo', lambda lab, d: f"cd ~/letters\ngit commit --amend -m '{lab.letters(d).message}'\n",
                         {'amended_message': 1}),
    'the file only': ('undo', lambda lab, d: "cd ~/letters\ngit add .\ngit commit --amend --no-edit\n", {'amended_files': 1}),
    'a second commit': ('undo', lambda lab, d: f"cd ~/letters\ngit add .\ngit commit -m '{lab.letters(d).message}'\n", {}),
    'the older commands': ('undo', lambda lab, d: f"cd ~/config\ngit reset -q HEAD {d.index_roles[1]}\n"
                           f"git checkout HEAD -- {d.index_roles[2]}\n", {'index_sorted': 1, 'file_restored': 1}),
    'the index emptied': ('undo', lambda lab, d: "cd ~/config\ngit restore --staged .\n"
                          f"git restore {d.index_roles[2]}\n", {'file_restored': 1}),
    'restore from the index': ('undo', lambda lab, d: f"cd ~/config\ngit restore --staged {d.index_roles[1]}\n"
                               f"git restore {d.index_roles[2]}\n", {'index_sorted': 1}),
    'every change thrown away': ('undo', lambda lab, d: "cd ~/config\ngit reset -q --hard\n", {}),
    'the changes committed': ('undo', lambda lab, d: "cd ~/config\ngit commit -m x\n", {}),
    'the files corrected by hand': ('undo', lambda lab, d: "cd ~/shop\ngit restore --source=main~3 delivery.txt\n"
                                    "sed -i 's/^vat = 2$/vat = 20/' rates.ini\ngit add .\ngit commit -m 'Repair'\n",
                                    {'reverted': 4}),
    'the faulty commit dropped': ('undo', lambda lab, d: f"cd ~/shop\ngit rebase --onto {lab.shop(d).bad.id}~1 "
                                  f"{lab.shop(d).bad.id} main\n", {}),
    'back before the faulty commit': ('undo', lambda lab, d: f"cd ~/shop\ngit reset --hard {lab.shop(d).bad.id}~1\n", {}),
    'the good commits cancelled too': ('undo', lambda lab, d: f"cd ~/shop\ngit restore --source={lab.shop(d).bad.id}~1 "
                                       "--staged --worktree .\ngit commit -m 'Back'\n", {}),
    'found with the reflog': ('undo', lambda lab, d: "cd ~/thesis\ngit branch rescued 'HEAD@{2}'\n", {'rescued': 4}),
    'main moved': ('undo', lambda lab, d: "cd ~/thesis\ngit reset --hard 'HEAD@{2}'\ngit branch rescued\n", {'rescued': 2}),
    'one chapter missing': ('undo', lambda lab, d: "cd ~/thesis\ngit branch rescued 'HEAD@{3}'\n", {}),
    'a second working tree for the site': ('undo', lambda lab, d: "cd ~/site\ngit worktree add ../urgent main\ncd ../urgent\n"
                                           + fix_site(d, lab) + "git commit -am 'Fix the phone number'\n",
                                           {'urgent_fix': 1, 'work_found_back': 1}),
    'untracked file left out of the stash': ('undo', lambda lab, d: lab.solve_site(d).replace('stash -u', 'stash').replace(
        'commit -am', 'add .\ngit commit -m'), {}),
    'the work committed on its branch': ('undo', lambda lab, d: "cd ~/site\ngit add .\ngit commit -m wip\ngit switch main\n"
                                         + fix_site(d, lab) + "git commit -am 'Fix the phone number'\n"
                                         f"git switch {d.topic}\n", {'urgent_fix': 1}),
    'the stash forgotten': ('undo', lambda lab, d: lab.solve_site(d).replace('git stash pop\n', ''), {'urgent_fix': 1}),
    'the stash applied, not dropped': ('undo', lambda lab, d: lab.solve_site(d).replace('stash pop', 'stash apply'),
                                       {'urgent_fix': 1}),
    # part 4
    'a fast-forward': ('merge', lambda lab, d: lab.solve_blog(d).replace('--no-ff ', ''), {}),
    'the branch kept': ('merge', lambda lab, d: lab.solve_blog(d).split('git branch')[0], {'merge_commit': 3}),
    'a squash': ('merge', lambda lab, d: f"cd ~/blog\ngit merge --squash {d.blog_branch}\ngit commit -m Merge\n"
                 f"git branch -D {d.blog_branch}\n", {}),
    'the lines in the other order': ('merge', lambda lab, d: f"cd ~/service\ngit merge {d.service_branch} || true\n" + resolve(
        lab, d, changes='# Changes\n\n- first version\n' + lab.service(d).theirs + lab.service(d).ours)
        + "git commit --no-edit\n", {'conflict_merge': 2, 'conflict_settings': 2, 'conflict_changes': 2}),
    'main merged into the branch first': ('merge', lambda lab, d: f"cd ~/service\ngit switch {d.service_branch}\n"
                                          "git merge main || true\n" + resolve(lab, d) + "git commit --no-edit\n"
                                          f"git switch main\ngit merge {d.service_branch}\n",
                                          {'conflict_merge': 2, 'conflict_settings': 2, 'conflict_changes': 2}),
    'markers committed, then corrected': ('merge', lambda lab, d: f"cd ~/service\ngit merge {d.service_branch} || true\n"
                                          "git add .\ngit commit --no-edit\n" + resolve(lab, d) + "git commit -m 'Correct'\n",
                                          {'conflict_merge': 2, 'conflict_settings': 2, 'conflict_changes': 2}),
    'markers committed': ('merge', lambda lab, d: f"cd ~/service\ngit merge {d.service_branch} || true\ngit add .\n"
                          "git commit --no-edit\n", {}),
    'one side taken whole': ('merge', lambda lab, d: f"cd ~/service\ngit merge -X theirs --no-edit {d.service_branch}\n",
                             {'conflict_merge': 2}),
    'the merge not finished': ('merge', lambda lab, d: f"cd ~/service\ngit merge {d.service_branch} || true\n"
                               + resolve(lab, d), {}),
    'cherry-pick without -x': ('merge', lambda lab, d: lab.solve_library(d).replace(' -x', ''), {'picked': 2}),
    'main merged into the release': ('merge', lambda lab, d: f"cd ~/library\ngit switch {d.release_branch}\n"
                                     "git merge --no-edit main\n", {}),
    'the fix copied by a patch': ('merge', lambda lab, d: f"cd ~/library\ngit switch {d.release_branch}\n"
                                  f"git format-patch -1 --stdout {lab.library(d).fix.id} | git am\n", {'picked': 2}),
    # part 5
    'commits copied one by one': ('rewrite', lambda lab, d: "cd ~/atlas\ngit switch -c copy main\n"
                                  f"git cherry-pick main..{d.rewrite_branch}\ngit branch -f {d.rewrite_branch}\n",
                                  {'rebased': 4}),
    'main merged into the branch': ('rewrite', lambda lab, d: "cd ~/atlas\ngit merge --no-edit main\n", {}),
    'main rebased on the branch': ('rewrite', lambda lab, d: f"cd ~/atlas\ngit rebase {d.rewrite_branch} main\n", {}),
    'the three commits by hand': ('rewrite', by_hand, {'series_messages': 4, 'series_contents': 4}),
    'another order': ('rewrite', lambda lab, d: by_hand(lab, d, (0, 2, 1)), {'series_messages': 2}),
    'the spelling mistake kept': ('rewrite', lambda lab, d: todo(lab, d, 'pick {c1}\nfixup {c3}\nfixup {c7}\npick {c5}\n'
                                                                 'pick {c2}\n'), {'series_contents': 4}),
    'the last fix dropped': ('rewrite', lambda lab, d: todo(lab, d, 'pick {c1}\nfixup {c3}\npick {c5}\npick {c2}\n',
                                                            "git commit --amend -m '" + lab.parser(d).expected[2][0] + "'\n"),
                             {}),
    'the debug commits left': ('rewrite', lambda lab, d: todo(lab, d, 'pick {c1}\nfixup {c3}\nfixup {c4}\nfixup {c6}\n'
                                                              'fixup {c7}\npick {c5}\npick {c2}\n',
                                                              "git commit --amend -m '" + lab.parser(d).expected[2][0]
                                                              + "'\n"), {'series_messages': 4, 'series_contents': 4}),
    'everything in one commit on option': ('rewrite', lambda lab, d: "cd ~/parser\ngit reset --soft main\ngit commit -m '"
                                           + lab.parser(d).expected[0][0] + "'\n", {}),
    # bonus
    'the branch made first': ('merge', lambda lab, d: lab.solve_garden(d).replace(
        'git worktree add -b hotfix ~/garden-hotfix main', 'git branch hotfix main\ngit worktree add ../garden-hotfix hotfix'),
        {'second_tree': 2, 'second_tree_fix': 2}),
    'a clone': ('merge', lambda lab, d: lab.solve_garden(d).replace(
        'git worktree add -b hotfix ~/garden-hotfix main', 'git clone -q . ../garden-hotfix\ncd ../garden-hotfix\n'
        'git switch -c hotfix origin/main'), {}),
    'from the current branch': ('merge', lambda lab, d: lab.solve_garden(d).replace('garden-hotfix main', 'garden-hotfix'),
                                {'second_tree': 2}),
    'the work in progress put aside': ('merge', lambda lab, d: "cd ~/garden\ngit stash -u\n" + lab.solve_garden(d),
                                       {'second_tree_fix': 2}),
}


@needs_git
class TestOtherWays:
    @pytest.mark.parametrize('case', CASES)
    def test_case(self, lab, machines, case):
        machine, script, expected = CASES[case]
        machines.state('initial', [machine])
        machines.bash(machine, script(lab, machines.data))
        assert g.points(machines.grade(machines=[machine])) == expected

    def test_typed_answers(self, lab, machines):
        (question, right), = ((q, json.loads(a)) for q, a in cheat(machines).items())

        def typed(**answers):
            return g.points(machines.grade({question: json.dumps({**right, **answers})}, machines=()))

        assert typed() == {'answer_count': 2, 'answer_word': 2}
        assert typed(count=f" {right['count']} ", word=right['word'].upper()) == {'answer_count': 2, 'answer_word': 2}
        assert typed(count=str(int(right['count']) + 1)) == {'answer_word': 2}
        assert typed(word=lab.inventory(machines.data).old_words[1]) == {'answer_count': 2}
        assert typed(count='', word='') == {}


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
    """The commands of a level 3 hint as a student types them: the ids it says to look for, the answers of
    ``git add -p`` and the lists written in an editor."""
    script = '\n'.join(blocks)
    if name == 'solve_station':
        return f"cd ~/station\ncat > .gitignore <<'END'\n{blocks[0]}END\n{blocks[1]}"
    if name == 'solve_converter':
        return "cd ~/converter\nprintf 'y\\nn\\n' | " + script
    if name == 'solve_tags':
        first, second = script.splitlines()
        return (f'cd ~/inventory\ngit tag {lab.TAG_SETTING} $({first} | cut -d " " -f 1)\n'
                f'git tag {lab.TAG_REMOVAL} $({second} | cut -d " " -f 1)\n')
    if name == 'solve_questions':
        _, second, third = script.splitlines()
        return 'cd ~/inventory\n' + third.replace('ID', f'$({second} | cut -d " " -f 1)')
    if name == 'solve_bisect':
        return f"cat > ~/check-total <<'END'\n{blocks[0]}END\ncd ~/inventory\n{blocks[1]}"
    if name == 'solve_service':
        return (f"cd ~/service\ngit merge {d.service_branch} || true\ncat > service.conf <<'END'\n{blocks[0]}END\n"
                f"cat > CHANGES.md <<'END'\n{blocks[1]}END\n{blocks[2]}")
    if name == 'solve_parser':
        lines = blocks[0].replace('reword', 'pick')
        return todo(lab, d, lines, f"git commit --amend -m '{lab.parser(d).expected[2][0]}'\n")
    directory = {'solve_shop': 'shop', 'solve_thesis': 'thesis', 'solve_library': 'library', 'solve_letters': 'letters',
                 'solve_config': 'config', 'solve_site': 'site', 'solve_blog': 'blog', 'solve_atlas': 'atlas'}.get(name)
    ids = {'solve_shop': '$(git log --oneline | grep "Clean up the rates" | cut -d " " -f 1)',
           'solve_thesis': '$(git reflog | grep -A 1 "reset: moving to" | tail -n 1 | cut -d " " -f 1)',
           'solve_library': '$(git log --oneline main | grep "Fix the length of the loans" | cut -d " " -f 1)'}
    script = re.sub(r'\bID\b', lambda m: ids[name], script)
    return (f'cd ~/{directory}\n' if directory else '') + script


class TestTexts:
    def test_texts(self, lab, data, tmp_pub_dir):
        ns = h.net_scheme(lab, FILE, data)
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        assert h.text_problems(grade, ns) == []

    def test_hashes(self, lab):
        hashes = h.pinned_hashes(FILE)
        assert len(hashes) == 18 == len(set(hashes)) and all(re.fullmatch('[0-9a-f]{16}', x) for x in hashes)

    def test_the_course_is_the_same_for_every_instance(self, lab, tmp_pub_dir):
        a, b = (h.text(h.net_scheme(lab, FILE, lab.Data.generate()).informations) for _ in range(2))
        assert a == b

    def test_the_solutions_shown_are_those_of_the_states(self, lab, data, tmp_pub_dir):
        shown = questions(lab, data, instructor=True)
        assert len(shown) == len(solutions(lab)) == 17
        for text, solution in zip(shown, solutions(lab)):
            assert solution(data) in g.fences(text), solution.__name__

    def test_three_hints_per_question(self, lab, data, tmp_pub_dir):
        for text in questions(lab, data):
            levels = [set(re.findall(r'\*\*Hint (\d)\.\*\*', keep_fragments(text, instructor=False, hints=n)))
                      for n in range(4)]
            assert levels == [set(), {'1'}, {'1', '2'}, {'1', '2', '3'}]

    def test_no_text_of_the_students_gives_what_is_to_be_found(self, lab, data, tmp_pub_dir):
        i = lab.inventory(data)
        searched = [i.setting, i.removal, i.guilty, i.broken[0], lab.shop(data).bad, lab.thesis(data).lost,
                    lab.library(data).fix]
        text = '\n'.join(keep_fragments(t, instructor=False, hints=3) for t in questions(lab, data))
        assert not [c.subject for c in searched if c.short in text]
        assert data.code_word not in text

    @needs_git
    def test_the_last_hints_are_enough(self, lab, machines, tmp_pub_dir):
        machines.state('initial')
        texts = [keep_fragments(t, instructor=False, hints=3) for t in questions(lab, machines.data)]
        machine_of = {f: lab.EXERCISES_OF[part][0] for part in PARTS for f in lab.SOLUTIONS[part]}
        for text, solution in zip(texts, solutions(lab)):
            last = text[text.index('**Hint 3.**'):]
            output = machines.bash(machine_of[solution], as_typed(lab, machines.data, solution.__name__, g.fences(last)))
            if solution.__name__ == 'solve_questions':
                assert machines.data.code_word in output
        grade = machines.grade(cheat(machines))
        assert h.totals(grade) == (66, 66, 4), h.missing(grade)


# ---------------------------------------------------------------------------
# live captures
# ---------------------------------------------------------------------------
VARIANTS = ('settings of the system', 'rules written another way', 'the fix committed from a copy', 'annotated tags',
            'the search not ended', 'reset --soft and a new commit', 'the older commands', 'the files corrected by hand',
            'found with the reflog', 'a second working tree for the site', 'main merged into the branch first',
            'commits copied one by one', 'the three commits by hand', 'the branch made first')
MISTAKES = ('another address', 'exception before the rule', 'the two changes committed', 'the commit git blame names',
            'a script without 125', 'the message only', 'restore from the index', 'the faulty commit dropped',
            'main moved', 'the stash forgotten', 'the branch kept', 'one side taken whole', 'cherry-pick without -x',
            'main merged into the branch', 'another order', 'from the current branch')


class TestReplay:
    """Live captures (2026-12-27, sysreseval/base13:1.38, git 2.47.3): the states under the Podman engine, variants
    and mistakes with Kathara on Docker (the states gave the same there): tests/mock_data/git1/<kind>.json.

    variants.json: a project worked on with the scripts of VARIANTS, which gets every point; mistakes.json: one with
    the scripts of MISTAKES, and a wrong count typed."""

    @pytest.mark.parametrize('kind', ['untouched', 'final', 'variants', 'mistakes', *(f'solve_{p}' for p in PARTS)])
    def test_replay(self, lab, kind, tmp_pub_dir):
        grade, _, captured = h.replay_capture(lab, FILE, kind)
        if kind == 'untouched':
            expected = {}
        elif kind == 'mistakes':
            expected = {'answer_word': 2, **{k: v for c in MISTAKES for k, v in CASES[c][2].items()}}
        else:
            expected = g.maxima(grade, kind[6:] if kind.startswith('solve_') else None)
        assert g.points(grade) == expected
        assert sum(captured['total']) == sum(expected.values())
