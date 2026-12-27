"""The sources of a lab (its file and the files of ``lib/`` it uses, each named by the id git
gives its content: `SRE/source_ids.py`) through the commands: `sre start` and `sre restore`
write them in the project (``.private/sources.json``), an evaluation in its archive
(``sources``, with ``start_sources``, the digest of those the project was started with),
`sre re-eval` adds its own (``re_eval_sources``) and tells what changed, `sre check-eval`
names what changed under its verdict, `sre check` prints them.

The lab is the hints lab of the tests with two lines more: it imports a library, which imports
another one, and names a program it would copy into a machine.  The library directory is one
of the test.
"""
import json
import os
import stat
import sys
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from SRE import params, source_ids, utils
from SRE.command import check as check_cmd
from SRE.command import eval as eval_cmd
from SRE.command import re_eval as re_eval_cmd
from SRE.command.check_eval import action_check_eval
from SRE.command.eval_all import action_eval_all
from SRE.command.re_eval import action_re_eval
from SRE.command.restore import do_action_restore
from SRE.command.save import do_action_save
from SRE.lib_sre import Grade0
from SRE.params import SRE
from test_adjust_parameters_commands import keys_at_any_depth, last_archive, start_as, write_back
from test_functional import (_fake_run_tests_on_machine, _read_archive, functional_env,  # noqa: F401  (fixtures)
                             save_restore_env)
from test_titles_settings_commands import (HINTS_LAB, LONG_AGO, archives, env, evaluate, info, older,   # noqa: F401
                                           project, settings, start, tree)

SOURCES = params.archive_sources_keyword
AGAIN = params.archive_re_eval_sources_keyword
STARTED = params.archive_start_sources_keyword
LAB = params.sources_lab_keyword
LIB = params.sources_lib_keyword
ID = params.sources_id_keyword
FILE = params.sources_file_keyword
VERSION = params.sources_version_keyword
DIGEST = params.sources_digest_keyword
ATTRIBUTES = params.sources_attributes_keyword

HELPER, BASE, PROBE, UNUSED = ('sources_fixture_helper.py', 'sources_fixture_base.py', 'sources_fixture_probe.py',
                               'sources_fixture_unused.py')
USED = [BASE, HELPER, PROBE]                # in the order of their names
#: what the lab file has more than the hints lab of the tests
USES = f'''

import {HELPER[:-3]}                         # a library of lib/, which imports another one
PROBE = {PROBE!r}                            # a program copied into a machine: named, never imported
'''


@pytest.fixture
def host(tree, tmp_path, monkeypatch):      # noqa: F811
    """The lab directory of `tree`, whose hints lab uses the library directory made here;
    ``plain.py`` is the same lab without the two lines: it uses no file of the library."""
    lib = tmp_path / 'lib'
    lib.mkdir()
    (lib / HELPER).write_text(f'import {BASE[:-3]}\n')
    (lib / BASE).write_text('VALUE = 1\n')
    (lib / PROBE).write_text('print("probe")\n')
    (lib / UNUSED).write_text('print("no lab uses it")\n')
    monkeypatch.setattr(params, 'lib_dir', str(lib))
    lab = tree.shipped / 'hints.py'
    lab.write_text(lab.read_text() + USES)
    (tree.shipped / 'plain.py').write_text(HINTS_LAB.read_text())
    (tree.course / 'plain.py').symlink_to(tree.shipped / 'plain.py')
    for path in (lab, tree.shipped / 'plain.py', tree.shipped, tree.course):
        older(path, LONG_AGO)
    yield SimpleNamespace(root=tree.root, shipped=tree.shipped, course=tree.course, lib=lib, lab=lab)
    # what the imports of the lab left in this process
    for name in (HELPER, BASE):
        sys.modules.pop(name[:-3], None)
    sys.path[:] = [entry for entry in sys.path if entry != str(lib.resolve())]


def now(host, **more) -> dict:              # noqa: F811
    """The sources of the hints lab as its files are now."""
    return source_ids.sources_of(host.lab, host.lib, lab_dir=host.root, **more)


def changed(path: Path) -> None:
    """One line more in *path*: another content, the same behaviour."""
    path.write_text(path.read_text() + '# changed\n')


def sources_file(rln) -> Path:
    return project(rln) / '.private' / params.sources_json_name


def recorded(rln) -> dict:
    """What the project recorded when it started."""
    return json.loads(sources_file(rln).read_text())


def plain(value):
    """What an archive gives back (tuples for its arrays), as JSON gives it."""
    return json.loads(json.dumps(value))


def re_eval(paths, lab, tmp_path, capsys) -> tuple:
    """Grade the archives *paths* again with *lab*: ``([the new archives that were written],
    stderr)``."""
    out = tmp_path / f'out{len(list(tmp_path.glob("out*")))}'
    out.mkdir()
    args = SRE.args
    args.srelab, args.files, args.output_dir = str(lab), [str(path) for path in paths], str(out)
    args.prefix, args.recursive, args.update_web = 're_', False, False
    capsys.readouterr()
    action_re_eval()
    graded = [out / f're_{Path(path).name}' for path in paths if (out / f're_{Path(path).name}').exists()]
    return graded, capsys.readouterr().err


def check_eval(path, capsys, lab=None) -> str:
    """`sre check-eval [-s lab] path`: its stdout."""
    SRE.args.srelab, SRE.args.files = (str(lab) if lab is not None else None), [str(path)]
    capsys.readouterr()
    action_check_eval()
    return capsys.readouterr().out


def without(archive: dict, *keys) -> dict:
    return {key: value for key, value in archive.items() if key not in keys}


# -- a project started -----------------------------------------------------------------------------

class TestAProjectStarted:
    def test_its_sources_are_written_in_the_project(self, host):
        rln = start('course/hints.py', user=True)
        block = recorded(rln)
        assert block == now(host)
        assert block[LAB] == {FILE: 'shipped/hints.py', ID: source_ids.blob_id(host.lab.read_bytes())}
        assert list(block[LIB]) == USED
        assert block[LIB][BASE] == source_ids.blob_id(b'VALUE = 1\n')
        assert source_ids.is_digest(block[DIGEST])

    def test_the_file_is_for_the_account_alone(self, host):
        rln = start('course/hints.py', user=True)
        assert stat.S_IMODE(sources_file(rln).stat().st_mode) == 0o600
        assert stat.S_IMODE(sources_file(rln).parent.stat().st_mode) == 0o700

    def test_nothing_of_it_where_a_student_reads(self, host):
        rln = start('course/hints.py', user=True)
        assert not keys_at_any_depth(info(rln)) & {SOURCES, AGAIN, STARTED, DIGEST}
        assert recorded(rln)[DIGEST] not in (project(rln) / 'info.json').read_text()

    def test_the_version_the_lab_says(self, host):
        host.lab.write_text(host.lab.read_text() + f'{params.lab_version_attribute} = "2026-12 a"\n')
        block = recorded(start('course/hints.py', user=True))
        assert block[LAB][VERSION] == '2026-12 a' and block == now(host, version='2026-12 a')

    def test_what_the_directory_overwrites_in_the_lab(self, host):
        plain_digest = now(host)[DIGEST]
        settings(host.course, attributes={'hints.py': {'no_hints': True, 'maximum_mark': 10}})
        block = recorded(start('course/hints.py', user=True))
        assert block[ATTRIBUTES] == {'no_hints': True, 'maximum_mark': 10}
        assert block == now(host, attributes={'no_hints': True, 'maximum_mark': 10})
        assert block[DIGEST] != plain_digest

    def test_the_same_lab_named_in_a_directory_that_overwrites_nothing(self, host):
        settings(host.course, attributes={'hints.py': {'no_hints': True}})
        assert recorded(start('shipped/hints.py', user=True)) == now(host)

    def test_a_directory_that_overwrites_nothing_for_this_lab(self, host):
        settings(host.course, attributes={'flavors.py': {'no_hints': True}})
        assert recorded(start('course/hints.py', user=True)) == now(host)

    @pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file")
    def test_a_file_that_cannot_be_read_does_not_keep_a_project_from_starting(self, host):
        (host.lib / PROBE).chmod(0)
        rln = start('course/hints.py', user=True)
        assert not sources_file(rln).exists() and info(rln)['machines']

    def test_a_record_that_cannot_be_written_does_not_keep_a_project_from_starting(self, host, capsys):
        """A privileged caller is told; a student is told nothing, as for every such fault."""
        for user, told in ((False, True), (True, False)):
            capsys.readouterr()
            with patch.object(source_ids, 'write', side_effect=OSError(28, 'No space left on device')):
                rln = start('course/hints.py', user=user)
            assert not sources_file(rln).exists() and info(rln)['machines']
            err = capsys.readouterr().err
            assert (f"cannot write {sources_file(rln)}: [Errno 28] No space left on device\n" in err) is told
            assert (params.sources_json_name in err) is told

    def test_a_restored_project_records_the_sources_of_the_day(self, host, save_restore_env, tmp_path):   # noqa: F811
        """The restore runs the code of the day: it is what the new project records."""
        rln = start('course/hints.py', user=True)
        before = recorded(rln)
        changed(host.lib / BASE)
        out = tmp_path / 'p.sre'
        do_action_save(rln, output=str(out))
        with open(out, 'rb') as f:
            new = do_action_restore(f)
        assert new != rln and recorded(rln) == before
        assert recorded(new) == now(host) and recorded(new)[DIGEST] != before[DIGEST]
        assert {name for name in USED if recorded(new)[LIB][name] != before[LIB][name]} == {BASE}


# -- an evaluation ---------------------------------------------------------------------------------

class TestAnEvaluation:
    def test_its_archive_tells_the_sources(self, host):
        rln = start('course/hints.py', user=True)
        evaluate(rln)
        archive = last_archive(rln)
        assert plain(archive[SOURCES]) == now(host)
        assert archive[STARTED] == now(host)[DIGEST]
        assert AGAIN not in archive

    def test_a_library_changed_since_the_start(self, host):
        rln = start('course/hints.py', user=True)
        before = now(host)
        changed(host.lib / BASE)
        evaluate(rln)
        archive = last_archive(rln)
        told = plain(archive[SOURCES])
        assert told == now(host) and told[DIGEST] != before[DIGEST]
        assert source_ids.changes(before, told) == [f'lib/{BASE}']
        assert archive[STARTED] == before[DIGEST]
        assert recorded(rln) == before                  # the record of the start is not written again

    def test_the_lab_file_changed_since_the_start(self, host):
        rln = start('course/hints.py', user=True)
        before = now(host)
        changed(host.lab)
        evaluate(rln)
        archive = last_archive(rln)
        assert source_ids.changes(before, plain(archive[SOURCES])) == [source_ids.LAB_FILE]
        assert archive[STARTED] == before[DIGEST] != archive[SOURCES][DIGEST]

    def test_a_file_no_lab_uses_changes_nothing(self, host):
        rln = start('course/hints.py', user=True)
        changed(host.lib / UNUSED)
        (host.lib / 'new_library.py').write_text('x = 1\n')
        evaluate(rln)
        assert plain(last_archive(rln)[SOURCES]) == recorded(rln)

    def test_what_the_directory_overwrites_since_the_start(self, host):
        """A running project follows the titles.json of its directory: its sources tell it."""
        rln = start('course/hints.py', user=True)
        settings(host.course, attributes={'hints.py': {'no_hints': True}})
        evaluate(rln)
        archive = last_archive(rln)
        assert archive[SOURCES][ATTRIBUTES] == {'no_hints': True}
        assert source_ids.changes(recorded(rln), plain(archive[SOURCES])) == [source_ids.TITLES_ATTRIBUTES]
        assert archive[STARTED] == recorded(rln)[DIGEST] != archive[SOURCES][DIGEST]

    def test_a_project_started_before_the_sources_were_recorded(self, host):
        rln = start('course/hints.py', user=True)
        sources_file(rln).unlink()
        evaluate(rln)
        archive = last_archive(rln)
        assert plain(archive[SOURCES]) == now(host) and STARTED not in archive

    @pytest.mark.parametrize('content', ['', 'not json', '{"lab": {}}'])
    def test_a_record_of_the_start_that_is_none(self, host, content):
        rln = start('course/hints.py', user=True)
        os.chmod(sources_file(rln), 0o600)
        sources_file(rln).write_text(content)
        evaluate(rln)
        archive = last_archive(rln)
        assert plain(archive[SOURCES]) == now(host) and STARTED not in archive

    def test_the_rest_of_the_archive_is_what_it_was(self, host):
        """The same evaluation saved by a library that knows nothing of the sources: the same
        archive, key for key and value for value, less the two keys."""
        rln = start('course/hints.py', user=True)
        evaluate(rln)
        with_them = last_archive(rln)
        archives(rln)[-1].unlink()
        with patch.object(Grade0, 'load_sources', lambda self: None):
            evaluate(rln)
        before = last_archive(rln)
        assert set(with_them) - set(before) == {SOURCES, STARTED} and not set(before) - set(with_them)
        assert without(with_them, SOURCES, STARTED, params.eval_date_keyword) == \
            without(before, params.eval_date_keyword)

    def test_sources_that_cannot_be_told_stop_no_evaluation(self, host):
        """The library directory gone since the lab was imported: an archive of before."""
        rln = start('course/hints.py', user=True)
        with patch.object(source_ids, 'sources_of', side_effect=OSError(5, 'Input/output error')):
            result = evaluate(rln)
        archive = last_archive(rln)
        assert result['grades'] and SOURCES not in archive and AGAIN not in archive
        assert archive[STARTED] == recorded(rln)[DIGEST]

    def test_a_student_is_told_nothing_of_them(self, host):
        rln = start('course/hints.py', user=True)
        result = evaluate(rln, user=True, auto_eval=True)
        digest = last_archive(rln)[SOURCES][DIGEST]
        assert not keys_at_any_depth(result) & {SOURCES, AGAIN, STARTED, DIGEST}
        assert digest not in json.dumps(result) and digest not in (project(rln) / 'info.json').read_text()

    def test_two_labs_evaluated_at_once_have_each_their_own(self, host, mock_sre_args, monkeypatch):
        """`sre eval-all` imports the labs of several projects in the threads of one process:
        what each uses is read from its files, not from what the process has imported.  (Two
        labs with the same Data: the class a project is loaded with is the one of the lab
        imported last, whatever its thread.)"""
        alice, bob = start_as('alice', 'course/hints.py'), start_as('bob', 'course/plain.py')
        both_started = threading.Barrier(2, timeout=20)
        threads = set()

        def wait_for_the_other_evaluation(username):
            threads.add(threading.get_ident())
            both_started.wait()
        monkeypatch.setattr(eval_cmd, 'set_sudo_uid_for_username', wait_for_the_other_evaluation)
        mock_sre_args.display_grades = False
        with patch.object(Grade0, 'run_tests_on_machine', side_effect=_fake_run_tests_on_machine):
            action_eval_all()
        assert len(threads) == 2 and not both_started.broken
        hints, other = plain(last_archive(alice)[SOURCES]), plain(last_archive(bob)[SOURCES])
        assert hints == now(host) and list(hints[LIB]) == USED
        assert other == source_ids.sources_of(host.shipped / 'plain.py', host.lib, lab_dir=host.root)
        assert other[LIB] == {} and other[LAB][FILE] == 'shipped/plain.py'
        assert hints[DIGEST] != other[DIGEST]
        assert last_archive(alice)[STARTED] == hints[DIGEST] and last_archive(bob)[STARTED] == other[DIGEST]


# -- sre check-eval --------------------------------------------------------------------------------

class TestCheckEval:
    @pytest.fixture
    def archive(self, host):
        rln = start('course/hints.py', user=True)
        evaluate(rln)
        return archives(rln)[-1]

    def test_nothing_is_said_of_sources_that_did_not_change(self, host, archive, capsys):
        out = check_eval(archive, capsys)
        assert 'identical' in out and '  sources:' not in out

    def test_a_library_changed_since(self, host, archive, capsys):
        before = now(host)[DIGEST]
        changed(host.lib / BASE)
        lines = check_eval(archive, capsys).splitlines()
        assert 'identical' in lines[0]
        assert lines[1:] == [f"  sources: {before} → {now(host)[DIGEST]} (lib/{BASE})"]

    def test_the_lab_file_and_a_library_changed_since(self, host, archive, capsys):
        before = now(host)[DIGEST]
        changed(host.lab)
        changed(host.lib / PROBE)
        assert check_eval(archive, capsys).splitlines()[-1] == \
            f"  sources: {before} → {now(host)[DIGEST]} ({source_ids.LAB_FILE}, lib/{PROBE})"

    def test_with_a_lab_given(self, host, archive, tmp_path, capsys):
        """`-s`: the sources of that file, wherever it is."""
        other = tmp_path / 'corrected.py'
        other.write_text(host.lab.read_text() + '# corrected\n')
        expected = source_ids.sources_of(other, host.lib)
        assert check_eval(archive, capsys, lab=other).splitlines()[-1] == \
            f"  sources: {now(host)[DIGEST]} → {expected[DIGEST]} ({source_ids.LAB_FILE})"

    def test_grades_that_differ_with_the_same_sources(self, host, archive, capsys):
        """The difference then comes from elsewhere (the version of sre, an archive changed)."""
        stored = _read_archive(archive)
        elements = [dict(element) for element in stored['grade_list']]
        elements[0]['grade'] = elements[0]['grade'] + 1
        write_back(archive, {**stored, 'grade_list': elements})
        lines = check_eval(archive, capsys).splitlines()
        assert 'DIFFERS' in lines[0]
        assert lines[-1] == f"  sources: the same as those that gave the stored grade ({now(host)[DIGEST]})"

    def test_an_archive_of_before_has_the_output_of_before(self, host, archive, capsys):
        """It records no sources: nothing is said, whatever changed."""
        write_back(archive, without(_read_archive(archive), SOURCES, STARTED))
        same = check_eval(archive, capsys)
        changed(host.lab)
        changed(host.lib / BASE)
        assert check_eval(archive, capsys) == same and '  sources:' not in same

    def test_sources_that_cannot_be_told_now(self, host, archive, capsys):
        with patch.object(source_ids, 'sources_of', side_effect=OSError(5, 'Input/output error')):
            out = check_eval(archive, capsys)
        assert 'identical' in out and '  sources:' not in out

    def test_an_archive_graded_again_is_compared_with_its_last_grading(self, host, archive, tmp_path, capsys):
        changed(host.lib / BASE)
        (again,), _ = re_eval([archive], host.course / 'hints.py', tmp_path, capsys)
        out = check_eval(again, capsys, lab=host.course / 'hints.py')
        assert 'identical' in out and '  sources:' not in out
        before = now(host)[DIGEST]
        changed(host.lib / HELPER)
        assert check_eval(again, capsys, lab=host.course / 'hints.py').splitlines()[-1] == \
            f"  sources: {before} → {now(host)[DIGEST]} (lib/{HELPER})"


# -- sre re-eval -----------------------------------------------------------------------------------

class TestReEval:
    @pytest.fixture
    def archive(self, host):
        rln = start('course/hints.py', user=True)
        evaluate(rln)
        return archives(rln)[-1]

    def test_the_sources_of_the_evaluation_are_kept_and_its_own_added(self, host, archive, tmp_path, capsys):
        first = now(host)
        changed(host.lib / BASE)
        (path,), _ = re_eval([archive], host.course / 'hints.py', tmp_path, capsys)
        graded = _read_archive(path)
        assert plain(graded[SOURCES]) == first and graded[STARTED] == first[DIGEST]
        assert plain(graded[AGAIN]) == [now(host)] and graded[AGAIN][0][DIGEST] != first[DIGEST]

    def test_each_successive_re_evaluation_adds_its_own(self, host, archive, tmp_path, capsys):
        first = now(host)
        changed(host.lib / BASE)
        second = now(host)
        (path,), _ = re_eval([archive], host.course / 'hints.py', tmp_path, capsys)
        changed(host.lab)
        (path,), err = re_eval([path], host.course / 'hints.py', tmp_path, capsys)
        graded = _read_archive(path)
        assert plain(graded[SOURCES]) == first and graded[STARTED] == first[DIGEST]
        assert plain(graded[AGAIN]) == [second, now(host)]
        # what changed is told against the last grading, not against the evaluation
        assert err.splitlines() == [
            f"sources of this re-evaluation: {now(host)[DIGEST]}",
            f"  1 archive(s) graded before with {second[DIGEST]}: {source_ids.LAB_FILE} changed since"]

    def test_the_same_sources(self, host, archive, tmp_path, capsys):
        _, err = re_eval([archive], host.course / 'hints.py', tmp_path, capsys)
        assert err == (f"sources of this re-evaluation: {now(host)[DIGEST]}\n"
                       f"  1 archive(s) graded before with {now(host)[DIGEST]}: the same sources\n")

    def test_the_version_of_the_lab_beside_the_digest(self, host, archive, tmp_path, capsys):
        before = now(host)[DIGEST]
        host.lab.write_text(host.lab.read_text() + f'{params.lab_version_attribute} = 4\n')
        (path,), err = re_eval([archive], host.course / 'hints.py', tmp_path, capsys)
        digest = now(host)[DIGEST]
        assert err.splitlines() == [
            f"sources of this re-evaluation: 4 ({digest})",
            f"  1 archive(s) graded before with {before}: {source_ids.LAB_FILE}, "
            f"{params.lab_version_attribute} none → 4 changed since"]

    def test_the_archives_counted_by_the_sources_that_graded_them(self, host, tmp_path, capsys):
        """Three evaluations before a fix of a library, two after it, and one archive of
        before the sources were recorded."""
        projects = [start_as(name, 'course/hints.py') for name in ('ann', 'bob', 'cid', 'dan', 'eve', 'old')]
        first = now(host)[DIGEST]
        for rln in projects[:3] + projects[5:]:
            evaluate(rln)
        changed(host.lib / BASE)
        second = now(host)[DIGEST]
        for rln in projects[3:5]:
            evaluate(rln)
        paths = [archives(rln)[-1] for rln in projects[:5]]
        old = archives(projects[5])[-1]
        write_back(old, without(_read_archive(old), SOURCES, STARTED))
        changed(host.lab)
        graded, err = re_eval(paths + [old], host.course / 'hints.py', tmp_path, capsys)
        assert len(graded) == 6
        assert err.splitlines() == [
            f"sources of this re-evaluation: {now(host)[DIGEST]}",
            f"  3 archive(s) graded before with {first}: {source_ids.LAB_FILE}, lib/{BASE} changed since",
            f"  2 archive(s) graded before with {second}: {source_ids.LAB_FILE} changed since",
            "  1 archive(s) without recorded sources"]

    def test_what_the_directory_overwrites_now(self, host, archive, tmp_path, capsys):
        settings(host.course, attributes={'hints.py': {'no_hints': True}})
        (path,), err = re_eval([archive], host.course / 'hints.py', tmp_path, capsys)
        assert _read_archive(path)[AGAIN][0][ATTRIBUTES] == {'no_hints': True}
        assert err.splitlines()[-1].endswith(f": {source_ids.TITLES_ATTRIBUTES} changed since")
        # the same file named in the directory that sets nothing: the sources of the evaluation
        (path,), err = re_eval([archive], host.shipped / 'hints.py', tmp_path, capsys)
        assert ATTRIBUTES not in _read_archive(path)[AGAIN][0] and err.endswith(': the same sources\n')

    def test_archives_of_before_alone_have_the_output_of_before(self, host, archive, tmp_path, capsys):
        """Nothing is said of the sources; the new archive tells those that graded it now."""
        write_back(archive, without(_read_archive(archive), SOURCES, STARTED))
        changed(host.lib / BASE)
        (path,), err = re_eval([archive], host.course / 'hints.py', tmp_path, capsys)
        graded = _read_archive(path)
        assert err == ''
        assert SOURCES not in graded and STARTED not in graded and plain(graded[AGAIN]) == [now(host)]

    def test_sources_that_cannot_be_told_now(self, host, archive, tmp_path, capsys):
        """The archive keeps what it recorded and gets no entry; nothing is said."""
        stored = _read_archive(archive)
        with patch.object(re_eval_cmd, 'sources_of_lab', return_value=None):
            (path,), err = re_eval([archive], host.course / 'hints.py', tmp_path, capsys)
        graded = _read_archive(path)
        assert err == '' and AGAIN not in graded
        assert graded[SOURCES] == stored[SOURCES] and graded[STARTED] == stored[STARTED]

    @pytest.mark.parametrize('junk', ['text', 7, {'lab': {}}, [{'digest': 'x'}]])
    def test_what_is_no_block_in_an_archive_is_not_written_again(self, host, archive, tmp_path, capsys, junk):
        write_back(archive, {**_read_archive(archive), SOURCES: junk, STARTED: junk, AGAIN: junk})
        (path,), err = re_eval([archive], host.course / 'hints.py', tmp_path, capsys)
        graded = _read_archive(path)
        assert SOURCES not in graded and STARTED not in graded and plain(graded[AGAIN]) == [now(host)]
        assert err == ''

    def test_the_grades_are_those_of_a_re_evaluation_of_before(self, host, archive, tmp_path, capsys):
        """The same archive without the keys, graded again: the same new archive, the keys of
        the sources apart."""
        (with_them,), _ = re_eval([archive], host.course / 'hints.py', tmp_path, capsys)
        write_back(archive, without(_read_archive(archive), SOURCES, STARTED))
        with patch.object(re_eval_cmd, 'sources_of_lab', return_value=None):
            (before,), _ = re_eval([archive], host.course / 'hints.py', tmp_path, capsys)
        assert without(_read_archive(with_them), SOURCES, STARTED, AGAIN, params.re_eval_date_keyword) == \
            without(_read_archive(before), params.re_eval_date_keyword)


# -- sre check -------------------------------------------------------------------------------------

class TestCheck:
    def check(self, lab, capsys, mock_sre_args) -> str:
        mock_sre_args.path, mock_sre_args.state, mock_sre_args.user = str(lab), None, False
        capsys.readouterr()
        check_cmd.action_check()
        return capsys.readouterr().out

    def test_the_sources_of_the_lab(self, host, capsys, mock_sre_args):
        out = self.check(host.course / 'hints.py', capsys, mock_sre_args)
        block = now(host)
        assert (f"  ok  sources: {block[DIGEST]} (lab file {block[LAB][ID]}, 3 file(s) of lib/: "
                f"{BASE}, {HELPER}, {PROBE})\n") in out
        assert params.lab_version_attribute not in out

    def test_what_a_project_started_now_records(self, host, capsys, mock_sre_args):
        """With what the directory overwrites: the digest of the check is the one of a start."""
        settings(host.course, attributes={'hints.py': {'no_hints': True}})
        out = self.check(host.course / 'hints.py', capsys, mock_sre_args)
        digest = recorded(start('course/hints.py', user=True))[DIGEST]
        assert f"  ok  sources: {digest} (lab file " in out and digest != now(host)[DIGEST]

    def test_a_lab_that_uses_no_library(self, host, capsys, mock_sre_args):
        out = self.check(host.course / 'flavors.py', capsys, mock_sre_args)
        block = source_ids.sources_of(host.shipped / 'flavors.py', host.lib)
        assert f"  ok  sources: {block[DIGEST]} (lab file {block[LAB][ID]}, 0 file(s) of lib/)\n" in out

    def test_the_version_the_lab_says(self, host, capsys, mock_sre_args):
        host.lab.write_text(host.lab.read_text() + f'{params.lab_version_attribute} = "2026-12 a"\n')
        out = self.check(host.course / 'hints.py', capsys, mock_sre_args)
        assert f"  ok  {params.lab_version_attribute}: 2026-12 a (a label: " in out

    @pytest.mark.parametrize('value', ['1.5', '""', '["3"]', 'True', '"a\\nb"'])
    def test_a_version_that_is_none_fails_the_check(self, host, capsys, mock_sre_args, value):
        host.lab.write_text(host.lab.read_text() + f'{params.lab_version_attribute} = {value}\n')
        with pytest.raises(SystemExit) as e:
            self.check(host.course / 'hints.py', capsys, mock_sre_args)
        captured = capsys.readouterr()
        assert e.value.code != 0
        assert f"  FAIL  {params.lab_version_attribute} = " in captured.out
        assert f"the {params.lab_version_attribute} attribute of the lab is not a version" in captured.err

    def test_sources_that_cannot_be_told(self, host, capsys, mock_sre_args):
        with patch.object(source_ids, 'sources_of', side_effect=OSError(13, 'Permission denied')):
            out = self.check(host.course / 'hints.py', capsys, mock_sre_args)
        assert "  --  sources: they cannot be told" in out and "ok  sources" not in out


class TestTheNamesOfTheKeys:
    """What the archives and the projects of every host hold: these names do not change."""

    def test_the_keys_of_an_archive(self):
        assert (SOURCES, AGAIN, STARTED) == ('sources', 're_eval_sources', 'start_sources')

    def test_the_keys_of_a_block(self):
        assert (LAB, LIB, ATTRIBUTES, DIGEST, FILE, ID, VERSION) == \
            ('lab', 'lib', 'attributes', 'digest', 'file', 'id', 'version')
        assert params.sources_digest_length == 12

    def test_the_file_of_a_project(self):
        assert params.sources_json_name == 'sources.json'
        assert params.sources_filename('rln') == os.path.join(params.sre_projects_dir, 'rln', '.private',
                                                             'sources.json')

    def test_the_attribute_of_a_lab(self):
        assert params.lab_version_attribute == 'lab_version'
        assert utils.lab_version(SimpleNamespace(lab_version=3)) == ('3', None)
