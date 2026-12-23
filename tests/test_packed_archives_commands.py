"""The commands of `sre` that read archives (cat, sheet, outline, watch, re-eval, check-eval,
start -d), once the archives of closed projects were replaced by their packs
(SRE/archive_pack.py, sbin/sre-archives): the same results as before, under the same
paths; a pack given as an argument stands for the archives it holds."""
import json
import os
import types
from datetime import datetime
from pathlib import Path

import pytest

from SRE import archive_pack, params
from SRE.command import cat, outline, sheet, watch
from SRE.command.check_eval import action_check_eval
from SRE.command.re_eval import action_re_eval
from SRE.utils import archives_named, archives_of_directory, collect_archive_paths

from archive_helpers import (archive_bytes, archive_name, pack_archives, rln, run_packing_tool, write_archive,
                             write_two_instances)
from test_cat import args_for
from test_cat import write_archive as write_whole_archive
from test_check_eval import _DEFAULT_TESTS, _LAB_PATH
from test_check_eval import _make_archive as make_graded_archive
from test_check_eval import lab_module                                              # noqa: F401  (a fixture)
from test_re_eval import _AUTO_EVAL_COUNT_SRELAB, _make_archive, _read_archive
from test_re_eval import module, srelab                                             # noqa: F401  (fixtures)
from test_start_data import archives, data_of, evaluate, machines, not_started, start       # noqa: F401
from test_titles_settings_commands import env, tree                                 # noqa: F401  (fixtures)
from test_functional import functional_env                                          # noqa: F401  (a fixture)
from test_titles_settings_commands import BIG_MACHINES
from test_watch import _populate, clean_watch_globals                              # noqa: F401  (a fixture)

ALICE = rln('20260910100000', 'sre@wireshark.py', 'alice')
BOB = rln('20260910110000', 'sre@wireshark.py', 'bob')
OLD = 1_700_000_000


@pytest.fixture(autouse=True)
def nothing_kept():
    archive_pack.forget()
    yield
    archive_pack.forget()


def names_under(directory):
    return sorted(str(p.relative_to(directory)) for p in Path(directory).rglob('*') if p.is_file())


def session(root):
    """The archives of two students in *root* and of two more in ``root/sub``, at 10:00, 12:00
    and 14:00; ``{relative path: mtime}``."""
    times = {}
    for where, users in (('', ('alice', 'bob')), ('sub', ('carol', 'dave'))):
        for i, user in enumerate(users):
            project = rln(f'202609100{i}0000', 'lab@x.py', user)
            for hour in (10, 12, 14):
                path = write_archive(root / where / archive_name(project, f'20260910{hour}00{i:02d}'), hostname=f'h{user}',
                                     login=user, running_lab_name=project, eval_date=f'2026-09-10T{hour}:00:{i:02d}',
                                     grade=float(hour + i), max_grade=20.0, mtime=OLD + 100 * hour + i)
                times[os.path.relpath(path, root)] = OLD + 100 * hour + i
    return times


# -- the paths a command is given -------------------------------------------------------------------

class TestThePathsOfACommand:
    def test_a_directory_gives_the_archives_of_its_packs(self, tmp_path):
        times = session(tmp_path)
        flat = [tmp_path / name for name in sorted(times) if '/' not in name]
        everything = sorted(tmp_path / name for name in times)
        assert archives_of_directory(tmp_path) == flat and archives_of_directory(tmp_path, recursive=True) == everything
        bounds = (datetime(2026, 9, 10, 11), datetime(2026, 9, 10, 13))
        bounded = collect_archive_paths([str(tmp_path)], True, *bounds)
        assert len(bounded) == 4
        for keep in (True, False):                              # beside their files, then alone
            pack_archives(tmp_path, recursive=True, keep=keep)
            assert archives_of_directory(tmp_path) == flat
            assert archives_of_directory(tmp_path, recursive=True) == everything
            assert collect_archive_paths([str(tmp_path)], False) == flat
            assert collect_archive_paths([str(tmp_path)], True, *bounds) == bounded     # the date is in the name
        assert len(names_under(tmp_path)) == 4

    def test_a_pack_stands_for_the_archives_it_holds(self, tmp_path):
        times = session(tmp_path)
        alice = sorted(tmp_path / name for name in times if 'alice' in name)
        packs = pack_archives(tmp_path)
        pack = next(p for p in packs if 'alice' in p)
        assert archives_named(pack) == alice == collect_archive_paths([pack], False)
        assert archives_named(alice[0]) == [alice[0]]           # a packed archive is named by its path
        assert collect_archive_paths([pack, str(alice[1])], False) == [*alice, alice[1]]     # argument by argument
        assert collect_archive_paths([pack], False, datetime(2026, 9, 10, 11), None) == alice[1:]

    def test_a_pack_that_cannot_be_read_is_given_to_the_reader(self, tmp_path, capsys):
        """Which says so: the archives of that project are not left out silently."""
        session(tmp_path)
        packs = pack_archives(tmp_path)
        bad = Path(next(p for p in packs if 'alice' in p))
        bad.write_bytes(b'damaged')
        assert bad in archives_of_directory(tmp_path) and archives_named(bad) == [bad]
        records = sheet._collect_archives(types.SimpleNamespace(files=[str(tmp_path)], recursive=False))
        assert sorted(r['login'] for r in records) == ['bob'] * 3
        assert str(bad) in capsys.readouterr().err


# -- sre sheet, sre outline ---------------------------------------------------------------------------

@pytest.mark.parametrize('command', [sheet, outline], ids=['sheet', 'outline'])
class TestSheetAndOutline:
    def collect(self, command, *files, recursive=False, **bounds):
        args = types.SimpleNamespace(files=[str(f) for f in files], recursive=recursive)
        return command._collect_archives(args, **bounds)

    def test_the_same_records_once_packed(self, tmp_path, command):
        session(tmp_path)
        write_two_instances(tmp_path / 'sub')
        bounds = {'start': datetime(2026, 9, 10, 11), 'finish': datetime(2026, 9, 10, 13)}
        before = [self.collect(command, tmp_path), self.collect(command, tmp_path, recursive=True),
                  self.collect(command, tmp_path, recursive=True, **bounds), self.collect(command, tmp_path / 'sub')]
        assert [len(records) for records in before] == [6, 16, 6, 10]
        for keep in (True, False):
            pack_archives(tmp_path, recursive=True, keep=keep)
            archive_pack.forget()
            after = [self.collect(command, tmp_path), self.collect(command, tmp_path, recursive=True),
                     self.collect(command, tmp_path, recursive=True, **bounds), self.collect(command, tmp_path / 'sub')]
            assert after == before
        assert not list(tmp_path.rglob('*.zst'))

    def test_a_pack_or_a_packed_archive_as_argument(self, tmp_path, command):
        times = session(tmp_path)
        alice = sorted(str(tmp_path / name) for name in times if 'alice' in name)
        before = self.collect(command, *alice)
        packs = pack_archives(tmp_path)
        assert self.collect(command, next(p for p in packs if 'alice' in p)) == before
        assert self.collect(command, *alice) == before
        assert self.collect(command, alice[1]) == before[1:2]


# -- sre watch ----------------------------------------------------------------------------------------

@pytest.mark.usefixtures('clean_watch_globals')
class TestWatch:
    def test_the_same_rows_once_packed(self, tmp_path, monkeypatch):
        """One row per instance, from its newest archive, with the time its file had."""
        files = _populate(tmp_path, n_instances=3, n_files=5)
        before, errors = watch._scan([str(tmp_path)])
        assert errors == [] and len(before) == 3
        pack_archives(tmp_path, recursive=True)
        watch._CACHE.clear()
        watch._INDEX.clear()
        read, original = [], watch._read_archive
        monkeypatch.setattr(watch, '_read_archive', lambda path: (read.append(path), original(path))[1])
        after, errors = watch._scan([str(tmp_path)])
        assert errors == [] and after == before
        assert sorted(read) == sorted(paths[-1] for paths in files.values())     # the newest of each alone
        assert {record.file_mtime for record in after.values()} == {record.file_mtime for record in before.values()}
        again, _errors = watch._scan([str(tmp_path)])
        assert again == before and len(read) == 3                                # then from its own cache


# -- sre cat ------------------------------------------------------------------------------------------

class TestCat:
    @pytest.fixture
    def evaluations(self, tmp_path):
        directory = tmp_path / 'archives'
        directory.mkdir()
        paths = [write_whole_archive(directory / archive_name(ALICE, f'202609101{minute}00'),
                                     **{params.running_lab_name_keyword: ALICE, 'total_grade': minute})
                 for minute in (10, 20, 30)]
        return directory, paths

    def printed(self, monkeypatch, capsys, files, **flags):
        monkeypatch.setattr(params.SRE, 'args', args_for([str(f) for f in files], **flags))
        cat.action_cat()
        return capsys.readouterr().out

    def test_a_packed_archive_is_printed_as_before(self, evaluations, monkeypatch, capsys):
        directory, paths = evaluations
        flags = [{'json': True}, {'grades': True}, {'tests': True, 'answers': True}, {'show_files': True}, {}]
        before = {(path, i): self.printed(monkeypatch, capsys, [path], **f) for path in paths for i, f in enumerate(flags)}
        several = self.printed(monkeypatch, capsys, paths, grades=True)
        (pack,) = pack_archives(directory)
        assert names_under(directory) == [os.path.basename(pack)]
        for (path, i), text in before.items():
            assert self.printed(monkeypatch, capsys, [path], **flags[i]) == text
        assert self.printed(monkeypatch, capsys, paths, grades=True) == several
        # the pack itself: every evaluation it holds, each under the path it had
        assert self.printed(monkeypatch, capsys, [pack], grades=True) == several
        assert several.count(paths[1]) == 1

    def test_the_files_of_a_packed_archive_are_extracted(self, evaluations, monkeypatch, tmp_path):
        directory, paths = evaluations
        pack_archives(directory)
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(params.SRE, 'args', args_for([paths[0]], extract_files=True))
        cat.action_cat()
        assert (tmp_path / 'capture.pcap').read_bytes() == b'\xd4\xc3\x00\xff'


# -- sre re-eval, sre check-eval ----------------------------------------------------------------------

class TestReEval:
    def regraded(self, mock_sre_args, out_dir, srelab_file, *files, recursive=False) -> dict:
        """``{name of the new archive: (grade, the count its answers keep)}``."""
        out_dir.mkdir()
        mock_sre_args.srelab, mock_sre_args.files = str(srelab_file), [str(f) for f in files]
        mock_sre_args.output_dir, mock_sre_args.prefix, mock_sre_args.recursive = str(out_dir), 'reeval_', recursive
        action_re_eval()
        return {path.name: (_read_archive(path)['total_grade_exo_eval'],
                            _read_archive(path)['answers'][params.auto_eval_count_keyword])
                for path in sorted(out_dir.iterdir())}

    def test_the_archives_of_a_pack_are_regraded(self, mock_sre_args, tmp_path, module, srelab):      # noqa: F811
        project = '20260101000000@@@auto_eval_count_lab@@@user'
        directory = tmp_path / 'archives' / 'day'
        directory.mkdir(parents=True)
        paths = []
        for count in (2, 4, 7):
            paths.append(directory / archive_name(project, f'2026010100{count:02d}00'))
            _make_archive(paths[-1], module, archived_count=count, stored_grade=0, current_srelab_file=str(srelab))
        before = self.regraded(mock_sre_args, tmp_path / 'before', srelab, tmp_path / 'archives', recursive=True)
        assert before == {f'reeval_{path.name}': (count, count) for path, count in zip(paths, (2, 4, 7))}
        (pack,) = pack_archives(directory)
        assert names_under(tmp_path / 'archives') == [os.path.relpath(pack, tmp_path / 'archives')]
        assert self.regraded(mock_sre_args, tmp_path / 'directory', srelab, tmp_path / 'archives', recursive=True) == before
        assert self.regraded(mock_sre_args, tmp_path / 'pack', srelab, pack) == before
        assert self.regraded(mock_sre_args, tmp_path / 'one', srelab, paths[1]) == {
            f'reeval_{paths[1].name}': (4, 4)}


class TestCheckEval:
    def test_a_packed_archive_and_its_pack(self, mock_sre_args, tmp_path, lab_module, capsys):       # noqa: F811
        project = '20260101000000@@@test_lab@@@user'
        paths = [tmp_path / archive_name(project, f'202601010{minute}00') for minute in (10, 20)]
        for path in paths:
            make_graded_archive(path, lab_module, _DEFAULT_TESTS, current_srelab_file=str(_LAB_PATH))
        mock_sre_args.srelab = str(_LAB_PATH)
        mock_sre_args.files = [str(path) for path in paths]
        action_check_eval()
        before = capsys.readouterr().out
        assert before.count('identical') == 2
        (pack,) = pack_archives(tmp_path)
        action_check_eval()
        assert capsys.readouterr().out == before
        mock_sre_args.files = [pack]
        action_check_eval()
        assert capsys.readouterr().out == before


# -- sre start -d -------------------------------------------------------------------------------------

class TestStartWithTheDataOfAPackedArchive:
    def test_the_archive_of_an_evaluation_once_packed(self, tree):                  # noqa: F811
        """The path it had is still the one to give."""
        first = start('shipped/flavors.py', flavor_name='big')
        evaluate(first)
        (archive,) = archives(first)
        (pack,) = pack_archives(archive.parent)
        assert not archive.exists()
        second = start('shipped/flavors.py', data_file=str(archive))
        assert data_of(second) == data_of(first) and machines(second) == BIG_MACHINES

    def test_a_pack_is_not_the_archive_of_an_evaluation(self, tree, capsys):        # noqa: F811
        first = start('shipped/flavors.py')
        evaluate(first)
        (archive,) = archives(first)
        (pack,) = pack_archives(archive.parent)
        code, err = not_started(capsys, 'shipped/flavors.py', data_file=pack)
        assert code == 1 and err.startswith(f"sre: --data: cannot read '{pack}': not an archive of an evaluation (")
        assert 'name one of the archives it holds' in err

    def test_an_archive_that_is_in_no_pack(self, tree, capsys):                     # noqa: F811
        first = start('shipped/flavors.py')
        evaluate(first)
        (archive,) = archives(first)
        pack_archives(archive.parent)
        missing = archive.with_name('20200101000000' + archive.name[14:])
        code, err = not_started(capsys, 'shipped/flavors.py', data_file=str(missing))
        assert (code, err) == (1, f"sre: --data: cannot read '{missing}': {os.strerror(2)}\n")


# -- the tool and the commands together ---------------------------------------------------------------

def test_the_tool_then_the_commands(tmp_path, monkeypatch, capsys):
    """What sbin/sre-archives leaves is what the commands read: the spreadsheet rows and
    the printed evaluations of a tree are the same before and after it ran, and after --unpack."""
    session(tmp_path)

    def results():
        archive_pack.forget()
        records = sheet._collect_archives(types.SimpleNamespace(files=[str(tmp_path)], recursive=True))
        monkeypatch.setattr(params.SRE, 'args', args_for([str(p) for p in archives_of_directory(tmp_path, recursive=True)],
                                                         json=True, grades=True))
        cat.action_cat()
        return records, capsys.readouterr().out
    before = results()
    assert len(before[0]) == 12
    assert run_packing_tool(tmp_path, '-r') == 0
    assert len(names_under(tmp_path)) == 4 and results() == before
    printed = [json.loads(line)['grades'] for line in before[1].splitlines()]
    assert sorted(grades['total_grade_exo_eval'] for grades in printed) == [10.0, 10.0, 11.0, 11.0, 12.0, 12.0,
                                                                            13.0, 13.0, 14.0, 14.0, 15.0, 15.0]
    assert run_packing_tool(tmp_path) == 0 and len(names_under(tmp_path)) == 4
    tool = __import__('archive_helpers').packing_tool()
    assert tool.main(['--unpack', '-r', '-q', str(tmp_path)]) == 0
    assert len(names_under(tmp_path)) == 12 and results() == before


@pytest.mark.parametrize('suffix', ['@@@start', '@@@day@@@start', '@@@daystart@@@start'])
def test_the_directories_of_the_projects_replaced_then_the_commands(tmp_path, monkeypatch, capsys, suffix):
    """``sre-archives --replace-directories``: the pack of each closed project is where the
    directory of that project was.  The commands given the tree read the same evaluations; an
    archive is printed under the path it had in that directory (a list of files kept from
    before) as under the one it has now, a level above; a project evaluated again has both; and
    ``--unpack`` gives the tree of before."""
    base = tmp_path / 'archives'
    entry = str(base) + suffix
    projects = [rln(f'202609100{i}0000', 'lab@x.py', user) for i, user in enumerate(('alice', 'bob'))]

    def evaluation(project, stamp, grade, mtime) -> str:
        where = Path(params.archive_write_dir(entry, params.string_to_datetime(stamp), project))
        return write_archive(where / archive_name(project, stamp), hostname='h', login=project.rsplit('@@@', 1)[1],
                             running_lab_name=project, eval_date=params.string_to_datetime(stamp).isoformat(),
                             grade=grade, max_grade=20.0, mtime=mtime)
    paths = [evaluation(project, f'202609{day}{hour}00{i:02d}', float(hour + i), OLD + 100 * hour + i)
             for i, project in enumerate(projects) for day, hour in ((10, 10), (10, 12), (11, 14))]
    tree = {name: (os.stat(base / name).st_mtime, (base / name).read_bytes()) for name in names_under(base)}
    assert len(tree) == 6 and all(Path(name).parent.name in projects for name in tree)

    def printed(files, **flags) -> str:
        archive_pack.forget()
        monkeypatch.setattr(params.SRE, 'args', args_for([str(f) for f in files], **flags))
        cat.action_cat()
        out, err = capsys.readouterr()
        assert err == ''
        return out

    def results() -> tuple:
        """What the commands given the tree find, and each evaluation they print from it (in the
        order of the dates: the paths of a directory are read in their own order, which is no
        longer project by project once the archives are a level above)."""
        archive_pack.forget()
        args = types.SimpleNamespace(files=[str(base)], recursive=True)
        found = archives_of_directory(base, recursive=True)
        by_date = lambda record: (record['eval_date'], record['login'])      # noqa: E731
        return (sorted(sheet._collect_archives(args), key=by_date), sorted(outline._collect_archives(args), key=by_date),
                sorted(printed(found, json=True).splitlines()), sorted(path.name for path in found))
    before = results()
    assert len(before[0]) == 6 == len(before[3])
    by_the_paths_of_before = [printed(paths, json=True), printed(paths, grades=True), printed(paths[4:5])]

    assert run_packing_tool('--replace-directories', base) == 0
    # one pack per directory a project had: with a directory per day of evaluation, two each (the
    # one evaluation of the second day is packed too, alone in the directory of its project)
    assert {Path(name).name for name in names_under(base)} == set(map(archive_pack.pack_name, projects))
    assert len(names_under(base)) == (4 if suffix == '@@@day@@@start' else 2)
    assert not [p for p in base.rglob('*') if p.name in projects]
    assert results() == before
    assert [printed(paths, json=True), printed(paths, grades=True), printed(paths[4:5])] == by_the_paths_of_before
    assert archive_pack.packed(paths[0]) and archives_named(paths[0]) == [Path(paths[0])]
    # the path it has now: the directory of its pack
    now = [path for path in archives_of_directory(base, recursive=True) if path.name == os.path.basename(paths[4])]
    assert len(now) == 1 and now[0].parent.name not in projects and printed(now) == by_the_paths_of_before[2]

    # evaluated again: the directory of the project is back with that archive, beside the pack above
    later = evaluation(projects[0], '20260911160000', 19.0, OLD + 2000)
    again = results()
    assert len(again[0]) == 7 and again[3] == sorted([*before[3], os.path.basename(later)])
    assert [printed(paths, json=True), printed(paths, grades=True), printed(paths[4:5])] == by_the_paths_of_before
    assert not archive_pack.packed(later) and json.loads(printed([later], json=True, grades=True))['grades'][
        'total_grade_exo_eval'] == 19.0
    assert run_packing_tool('--replace-directories', base) == 0
    assert not [p for p in base.rglob('*') if p.name in projects] and results() == again
    assert archive_pack.packed(later) and printed([*paths, later], json=True).startswith(by_the_paths_of_before[0])

    tool = __import__('archive_helpers').packing_tool()
    assert tool.main(['--unpack', '-r', '-q', str(base)]) == 0
    assert results() == again
    unpacked = {name: (os.stat(base / name).st_mtime, archive_bytes(base / name)) for name in names_under(base)}
    expected = {name: (mtime, zstd_bytes(content)) for name, (mtime, content) in tree.items()}
    expected[os.path.relpath(later, base)] = (OLD + 2000, unpacked[os.path.relpath(later, base)][1])
    assert unpacked == expected


def zstd_bytes(content: bytes) -> bytes:
    """*content*, the bytes of an archive file, once decompressed."""
    import zstandard
    return zstandard.ZstdDecompressor().decompressobj().decompress(content)
