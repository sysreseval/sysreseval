"""The files of the projects as the web agent reads and writes them (``sreweb/agent/projectfiles.py``).

The agent is root; the projects directory and everything in it belong to the ``sre`` account,
whose rights the code of a lab has.  The audit of 2026-12-03 found the agent reaching those files
by their paths: a link at the name of ``operations.log`` made it send any file of the host to the
browser of a student, a link at ``answers/`` made it write there, and a fifo or a JSON nested
too deep at one of those names stopped it for every user of the host.

These tests plant such things where the account can, and look at what the agent does: through
the registry on hand-made projects, and through the HTTP routes of the real agent on the fake
``sre``.  What is planted is a link, a fifo, a directory or another name of a file, never a file
made unreadable with ``chmod`` (root reads everything).
"""
import asyncio
import errno
import json
import logging
import os
import shutil
import stat
import threading
import time

import pytest

pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it")

from SRE import params  # noqa: E402
from sreweb.agent import app as agent_app, hostexam, projectfiles, registry as registry_module  # noqa: E402
from sreweb.agent.answers import AnswersStore  # noqa: E402
from sreweb.agent.projectfiles import ProjectFiles, project_names, read_host_exam  # noqa: E402
from sreweb.agent.registry import EVENT_LOG, EVENT_REMOVED  # noqa: E402
from test_agent_api import Harness, headers, events_of, PROF, PROF_NOVIEW, TEXT_HASH  # noqa: E402
from test_agent_registry import make_project, registry, run, ALICE, RLN  # noqa: E402
from mock_sre import STUB_DATA, STUB_DATA_TYPE, STUB_DATA_SECRET  # noqa: E402

OTHER = '20260910100500@@@sre@dhcp.py@@@bob'
PRIVATE = params.private_dir_name
WAIT = 3.0      # s: after that long, what waits on a fifo of a test is freed (and the test has failed)


@pytest.fixture
def freed():
    """``freed(fifo)``: whoever waits for a writer of *fifo* gets one every ``WAIT`` seconds, so
    that a reader that waits (the agent of before, for ever) ends the test instead of hanging
    it; ``elapsed()`` then tells that it waited."""
    over, started = threading.Event(), time.monotonic()

    def open_and_close(fifo):
        while not over.wait(WAIT):
            try:
                os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
            except OSError:
                pass            # nobody waits: what is expected

    def free(fifo):
        threading.Thread(target=open_and_close, args=[str(fifo)], daemon=True).start()

    free.elapsed = lambda: time.monotonic() - started
    yield free
    over.set()


def files_of(pub, rln=RLN) -> ProjectFiles:
    return ProjectFiles(str(pub / 'projects'), rln)


def open_descriptors() -> set:
    return set(os.listdir('/dev/fd'))


def outside(tmp_path, name='outside', text='NOT OF THE PROJECT\n'):
    """A file of the host that is none of the project's."""
    path = tmp_path / name
    path.write_text(text)
    return path


class TestAFileOfAProject:
    def test_a_regular_file(self, tmp_pub_dir):
        path = make_project(tmp_pub_dir)
        (path / PRIVATE / 'x.json').write_text('{"a": 1}')
        files = files_of(tmp_pub_dir)
        content, st = files.read(PRIVATE, 'x.json', limit=100)
        assert content == b'{"a": 1}' and st.st_size == 8 and stat.S_ISREG(st.st_mode)
        assert files.read_json(PRIVATE, 'x.json', limit=100)[0] == {'a': 1}
        assert files.is_file(PRIVATE, 'x.json') and not files.is_file(PRIVATE, 'none')
        assert files.stat(PRIVATE, 'x.json').st_ino == st.st_ino
        assert files.read(params.info_json_name, limit=1 << 20)[0] == (path / params.info_json_name).read_bytes()
        with files.open(PRIVATE, 'x.json') as (f, st):
            f.seek(5)
            assert f.read() == b' 1}'

    @pytest.mark.parametrize('where', ['the file', 'its directory', 'the project', 'the projects directory'])
    def test_no_link_is_followed(self, tmp_pub_dir, tmp_path, where):
        path = make_project(tmp_pub_dir)
        (path / PRIVATE / 'x.json').write_text('{"a": 1}')
        elsewhere = tmp_path / 'elsewhere'
        if where == 'the file':
            (path / PRIVATE / 'x.json').unlink()
            (path / PRIVATE / 'x.json').symlink_to(outside(tmp_path, text='{"a": 2}'))
        elif where == 'its directory':
            (path / PRIVATE).rename(elsewhere)
            (path / PRIVATE).symlink_to(elsewhere)
        elif where == 'the project':
            path.rename(elsewhere)
            path.symlink_to(elsewhere)
        else:
            (tmp_pub_dir / 'projects').rename(elsewhere)
            (tmp_pub_dir / 'projects').symlink_to(elsewhere)
        assert json.loads((path / PRIVATE / 'x.json').read_text())      # by its path, the file is there
        files, before = files_of(tmp_pub_dir), open_descriptors()
        with pytest.raises(OSError):
            files.read(PRIVATE, 'x.json', limit=100)
        with pytest.raises(OSError):
            files.read_json(PRIVATE, 'x.json', limit=100)
        with pytest.raises(OSError):
            with files.open(PRIVATE, 'x.json'):
                pass
        assert not files.is_file(PRIVATE, 'x.json')
        if where == 'the file':
            assert stat.S_ISLNK(files.stat(PRIVATE, 'x.json').st_mode)      # the entry itself
        else:
            with pytest.raises(OSError):
                files.stat(PRIVATE, 'x.json')
            with pytest.raises(OSError):
                with files.directory(PRIVATE):
                    pass
        assert open_descriptors() == before

    def test_a_fifo_is_not_waited_for(self, tmp_pub_dir, freed):
        path = make_project(tmp_pub_dir)
        os.mkfifo(path / PRIVATE / 'x.json')
        freed(path / PRIVATE / 'x.json')
        files, before = files_of(tmp_pub_dir), open_descriptors()
        with pytest.raises(OSError):
            files.read(PRIVATE, 'x.json', limit=100)
        assert not files.is_file(PRIVATE, 'x.json')
        assert freed.elapsed() < WAIT / 2 and open_descriptors() == before

    def test_a_directory(self, tmp_pub_dir):
        path = make_project(tmp_pub_dir)
        (path / PRIVATE / 'x.json').mkdir()
        files, before = files_of(tmp_pub_dir), open_descriptors()
        with pytest.raises(OSError):
            files.read(PRIVATE, 'x.json', limit=100)
        assert not files.is_file(PRIVATE, 'x.json') and open_descriptors() == before

    def test_no_more_than_the_bound(self, tmp_pub_dir):
        path = make_project(tmp_pub_dir)
        (path / PRIVATE / 'x').write_bytes(b'x' * 100)
        files = files_of(tmp_pub_dir)
        assert len(files.read(PRIVATE, 'x', limit=100)[0]) == 100
        with pytest.raises(OSError) as refused:
            files.read(PRIVATE, 'x', limit=99)
        assert refused.value.errno == errno.EFBIG
        with open(path / PRIVATE / 'endless', 'wb') as f:      # a file without end, as far as a reader goes
            f.truncate(1 << 40)
        with pytest.raises(OSError):
            files.read(PRIVATE, 'endless', limit=4096)

    def test_a_file_that_has_another_name(self, tmp_pub_dir, tmp_path):
        """Where the system lets a user make a hard link to a file that is not theirs, a file
        of the project may be any file of the host: what goes to a browser as it is must have
        one name."""
        path = make_project(tmp_pub_dir)
        os.link(outside(tmp_path), path / params.operations_log_name)
        files = files_of(tmp_pub_dir)
        with pytest.raises(OSError) as refused:
            files.read(params.operations_log_name, limit=100, single_name=True)
        assert refused.value.errno == errno.EMLINK
        with pytest.raises(OSError):
            with files.open(params.operations_log_name, single_name=True):
                pass
        assert files.read(params.operations_log_name, limit=100)[0] == b'NOT OF THE PROJECT\n'    # not asked: read

    def test_json_nested_too_deep_is_json_that_does_not_read(self, tmp_pub_dir):
        path = make_project(tmp_pub_dir)
        (path / PRIVATE / 'x.json').write_text('[' * 200000)
        with pytest.raises(ValueError):
            files_of(tmp_pub_dir).read_json(PRIVATE, 'x.json', limit=1 << 20)
        with pytest.raises(ValueError):
            projectfiles.parse_json(b'\xff\xfe{}')


class TestTheProjectsOfTheDirectory:
    def test_real_directories_with_a_regular_info_file(self, tmp_pub_dir, tmp_path):
        make_project(tmp_pub_dir)
        real = make_project(tmp_path / 'elsewhere', rln=OTHER, managed=False)
        projects = tmp_pub_dir / 'projects'
        (projects / OTHER).symlink_to(real)                                             # a link to a project
        (projects / 'no-project').mkdir()
        (projects / '1@@@x@@@nothing').mkdir()                                          # no info.json
        (projects / '2@@@x@@@link').mkdir()
        (projects / '2@@@x@@@link' / params.info_json_name).symlink_to(real / params.info_json_name)
        (projects / '3@@@x@@@fifo').mkdir()
        os.mkfifo(projects / '3@@@x@@@fifo' / params.info_json_name)
        (projects / '4@@@x@@@file').write_text('')
        before = open_descriptors()
        assert project_names(str(projects)) == [RLN]
        assert open_descriptors() == before

    def test_no_directory_is_not_a_directory_that_does_not_list(self, tmp_pub_dir, tmp_path):
        with pytest.raises(FileNotFoundError):
            project_names(str(tmp_pub_dir / 'projects'))
        make_project(tmp_path / 'elsewhere')
        (tmp_pub_dir / 'projects').symlink_to(tmp_path / 'elsewhere' / 'projects')
        with pytest.raises(OSError) as refused:
            project_names(str(tmp_pub_dir / 'projects'))
        assert not isinstance(refused.value, FileNotFoundError)


class TestTheRegistry:
    @pytest.mark.parametrize('content', ['[' * 200000, json.dumps({'lab_name': ['a', 'list']}), '[1]', '{not json'],
                             ids=['nested too deep', 'a lab name that is no text', 'no object', 'no JSON'])
    def test_a_project_that_does_not_read_leaves_the_others(self, tmp_pub_dir, caplog, content):
        make_project(tmp_pub_dir)
        bad = make_project(tmp_pub_dir, rln=OTHER, managed=False)
        (bad / params.info_json_name).write_text(content)
        reg = registry()
        with caplog.at_level(logging.WARNING, logger='sreweb.agent'):
            for _ in range(3):
                run(reg.tick())
        listed = sorted(reg.projects)
        if content.startswith('{"lab_name"'):
            # the name of the lab then comes from the name of the directory
            assert listed == [RLN, OTHER] and reg.get(OTHER).lab_name == 'sre@dhcp.py'
            assert caplog.records == []
        else:
            assert listed == [RLN]
            assert len([r for r in caplog.records if r.message.startswith(f'ignoring {bad}')]) == 1    # said once
        # ... and it is found once it reads
        (bad / params.info_json_name).write_text((tmp_pub_dir / 'projects' / RLN / params.info_json_name).read_text())
        run(reg.tick())
        assert sorted(reg.projects) == [RLN, OTHER]

    def test_a_link_to_a_project_is_no_project(self, tmp_pub_dir, tmp_path):
        real = make_project(tmp_path / 'elsewhere', rln=OTHER, managed=False)
        (tmp_pub_dir / 'projects').mkdir()
        (tmp_pub_dir / 'projects' / OTHER).symlink_to(real)
        reg = registry()
        run(reg.tick())
        assert reg.projects == {}

    def test_a_scan_that_fails_forgets_nothing(self, tmp_pub_dir, monkeypatch, caplog):
        """Every project used to be taken for gone, and a project gone loses its state file:
        the exam of an exam project, the idle clock, the display."""
        make_project(tmp_pub_dir)
        reg, state = registry(), tmp_pub_dir / 'web-agent' / f'{RLN}.json'
        run(reg.tick())
        events = []
        reg.subscribe(reg.get(RLN), lambda e: _collect(events, e), ALICE)

        def cannot_list(projects_dir):
            raise OSError(errno.EIO, os.strerror(errno.EIO), projects_dir)
        monkeypatch.setattr(registry_module, 'project_names', cannot_list)
        with caplog.at_level(logging.WARNING, logger='sreweb.agent'):
            for _ in range(3):
                run(reg.tick())
        assert list(reg.projects) == [RLN] and state.exists() and events == []
        assert len([r for r in caplog.records if r.message.startswith('cannot list the projects')]) == 1
        monkeypatch.undo()
        run(reg.tick())
        assert list(reg.projects) == [RLN] and state.exists() and events == []

    def test_a_projects_directory_that_became_a_link_is_not_an_empty_one(self, tmp_pub_dir, tmp_path):
        make_project(tmp_pub_dir)
        reg, state = registry(), tmp_pub_dir / 'web-agent' / f'{RLN}.json'
        run(reg.tick())
        (tmp_pub_dir / 'projects').rename(tmp_pub_dir / 'moved')
        (tmp_path / 'empty').mkdir()
        (tmp_pub_dir / 'projects').symlink_to(tmp_path / 'empty')
        run(reg.tick())
        assert list(reg.projects) == [RLN] and state.exists()
        # no directory at all: no project
        (tmp_pub_dir / 'projects').unlink()
        run(reg.tick())
        assert reg.projects == {} and not state.exists()

    def test_an_info_file_that_became_a_link(self, tmp_pub_dir, tmp_path):
        """The file is not read through the link; a project without a file of its own is one
        whose file is gone."""
        path = make_project(tmp_pub_dir)
        reg = registry()
        run(reg.tick())
        p = reg.get(RLN)
        title = p.info['title']
        events = []
        reg.subscribe(p, lambda e: _collect(events, e), ALICE)
        other = outside(tmp_path, 'info.json', json.dumps({**p.info, 'title': 'another', 'debug_project': True}))
        (path / params.info_json_name).unlink()
        (path / params.info_json_name).symlink_to(other)
        assert reg.refresh_info(p) is False and p.info['title'] == title and 'debug_project' not in p.to_dict()['title']
        run(reg.tick())
        assert reg.get(RLN) is None and events == [{'t': EVENT_REMOVED}]

    def test_the_markers_and_the_engine(self, tmp_pub_dir, tmp_path):
        path = make_project(tmp_pub_dir)
        private = path / PRIVATE
        (private / params.debug_project_marker_name).symlink_to(outside(tmp_path))
        (private / params.instructor_mode_marker_name).mkdir()
        (private / params.origin_json_name).symlink_to(
            outside(tmp_path, 'origin.json', json.dumps({params.origin_engine_keyword: params.container_engine_podman})))
        reg = registry()
        run(reg.tick())
        p = reg.get(RLN)
        assert (p.debug, p.instructor, p.engine) == (False, False, '')
        for name in (params.debug_project_marker_name, params.origin_json_name):
            (private / name).unlink()
        (private / params.instructor_mode_marker_name).rmdir()
        (private / params.debug_project_marker_name).write_text('')
        (private / params.instructor_mode_marker_name).write_text('')
        (private / params.origin_json_name).write_text(json.dumps({params.origin_keyword: params.origin_web,
                                                                   params.origin_user_keyword: 'alice',
                                                                   params.origin_engine_keyword: params.container_engine_podman}))
        p.read_markers()
        assert (p.debug, p.instructor, p.engine) == (True, True, params.container_engine_podman)
        (private / params.origin_json_name).write_text('[' * 200000)
        p.read_markers()
        assert p.engine == ''

    @pytest.mark.parametrize('planted', ['a link', 'another name of a file', 'a fifo', 'a directory'])
    def test_the_log_sent_to_the_pages_is_the_one_of_the_project(self, tmp_pub_dir, tmp_path, freed, planted):
        path = make_project(tmp_pub_dir, debug_project=True)
        (path / PRIVATE / params.debug_project_marker_name).write_text('')
        log = path / params.operations_log_name
        if planted == 'a link':
            log.symlink_to(outside(tmp_path))
        elif planted == 'another name of a file':
            os.link(outside(tmp_path), log)
        elif planted == 'a fifo':
            os.mkfifo(log)
            freed(log)
        else:
            log.mkdir()
        reg = registry()
        run(reg.tick())
        p, events = reg.get(RLN), []
        reg.subscribe(p, lambda e: _collect(events, e), PROF)
        before = open_descriptors()
        run(reg.tick())
        assert reg.read_log(p) == ('', False) and p.log_offset == 0
        assert events == [] and open_descriptors() == before and freed.elapsed() < WAIT / 2
        # the log of the project, once there is one
        if planted == 'a directory':
            log.rmdir()
        else:
            log.unlink()
        log.write_text('state initial\n')
        run(reg.tick())
        assert events == [{'t': EVENT_LOG, 'data': 'state initial\n', 'reset': False}]

    @pytest.mark.parametrize('planted', ['a link', 'a fifo', 'a directory', 'a file without end'])
    def test_the_count_of_self_evaluations(self, tmp_pub_dir, tmp_path, freed, planted):
        path = make_project(tmp_pub_dir)
        log = path / PRIVATE / params.auto_eval_log_name
        if planted == 'a link':
            log.symlink_to(outside(tmp_path, text='one\ntwo\n'))
        elif planted == 'a fifo':
            os.mkfifo(log)
            freed(log)
        elif planted == 'a directory':
            log.mkdir()
        else:
            with open(log, 'wb') as f:
                f.truncate(1 << 40)
        reg = registry()
        run(reg.tick())
        p, before = reg.get(RLN), open_descriptors()
        assert p.self_eval_count() == 0 and p.self_eval_count() == 0
        assert open_descriptors() == before and freed.elapsed() < WAIT / 2
        shutil.rmtree(log) if planted == 'a directory' else log.unlink()
        log.write_text('2026-11-09T10:00:00\n2026-11-09T10:05:00\n')
        assert p.self_eval_count() == 2


class TestTheAnswers:
    """``answers/`` is a directory every user of the host writes in, and the agent writes the
    answers file there as root."""

    def store(self, tmp_pub_dir):
        reg = registry()
        return reg, AnswersStore(reg, hostname='pool1', pub_dir=str(tmp_pub_dir), owner=None)

    def test_nothing_is_written_through_a_link_at_the_directory(self, tmp_pub_dir, tmp_path):
        path = make_project(tmp_pub_dir)
        elsewhere = tmp_path / 'elsewhere'
        elsewhere.mkdir()
        (path / params.answer_dir_name).rmdir()
        (path / params.answer_dir_name).symlink_to(elsewhere)
        (elsewhere / params.answer_file_name).write_text(json.dumps({'k': 'planted'}))
        (elsewhere / params.cheat_file_name).write_text(json.dumps({'k': 'cheat'}))
        reg, store = self.store(tmp_pub_dir)
        run(reg.tick())
        p = reg.get(RLN)
        text_hash = p.info['questions'][0]['question_hash']
        assert store.read(p) == {} and store.signature(p) is None
        with pytest.raises(OSError):
            run(store.put(p, {text_hash: 'mine'}, ALICE))
        with pytest.raises(OSError):
            run(store.rewrite(p, ALICE))
        assert run(store.consume_cheat(p)) is None
        run(reg.tick())
        assert sorted(f.name for f in elsewhere.iterdir()) == [params.answer_file_name, params.cheat_file_name]
        assert json.loads((elsewhere / params.answer_file_name).read_text()) == {'k': 'planted'}
        assert json.loads((elsewhere / params.cheat_file_name).read_text()) == {'k': 'cheat'}

    def test_a_link_at_the_file_is_replaced_and_never_followed(self, tmp_pub_dir, tmp_path):
        path = make_project(tmp_pub_dir)
        reg, store = self.store(tmp_pub_dir)
        run(reg.tick())
        p = reg.get(RLN)
        text_hash = p.info['questions'][0]['question_hash']
        target = outside(tmp_path, 'target.json', json.dumps({text_hash: 'planted'}))
        (path / params.answer_dir_name / params.answer_file_name).symlink_to(target)
        assert store.read(p) == {}
        run(store.put(p, {text_hash: 'mine'}, ALICE))
        assert json.loads(target.read_text()) == {text_hash: 'planted'}
        answers_file = path / params.answer_dir_name / params.answer_file_name
        assert not answers_file.is_symlink() and store.read(p)[text_hash] == 'mine'
        assert sorted(f.name for f in answers_file.parent.iterdir()) == [params.answer_file_name]

    def test_a_fifo_at_the_file_is_not_waited_for(self, tmp_pub_dir, freed):
        path = make_project(tmp_pub_dir)
        reg, store = self.store(tmp_pub_dir)
        run(reg.tick())
        p = reg.get(RLN)
        text_hash = p.info['questions'][0]['question_hash']
        answers_file = path / params.answer_dir_name / params.answer_file_name
        os.mkfifo(answers_file)
        freed(answers_file)
        events = []
        reg.subscribe(p, lambda e: _collect(events, e), ALICE)
        assert store.read(p) == {}
        run(reg.tick())                                         # the watch of the file, with a page open
        run(store.put(p, {text_hash: 'mine'}, ALICE))
        assert freed.elapsed() < WAIT / 2
        assert stat.S_ISREG(os.lstat(answers_file).st_mode) and store.read(p)[text_hash] == 'mine'

    def test_no_more_than_the_bound_is_read(self, tmp_pub_dir, monkeypatch):
        path = make_project(tmp_pub_dir)
        reg, store = self.store(tmp_pub_dir)
        run(reg.tick())
        p = reg.get(RLN)
        answers_file = path / params.answer_dir_name / params.answer_file_name
        answers_file.write_text(json.dumps({'k': 'x' * 2000}))
        assert store.read(p) == {'k': 'x' * 2000}
        monkeypatch.setattr('sreweb.agent.answers.ANSWERS_LIMIT', 1000)
        assert store.read(p) == {}
        answers_file.write_text('[' * 200000)
        monkeypatch.undo()
        assert store.read(p) == {}

    def test_a_directory_that_is_missing_is_made_as_a_start_makes_it(self, tmp_pub_dir):
        path = make_project(tmp_pub_dir)
        (path / params.answer_dir_name).rmdir()
        reg, store = self.store(tmp_pub_dir)
        run(reg.tick())
        p = reg.get(RLN)
        assert run(store.consume_cheat(p)) is None and not (path / params.answer_dir_name).exists()
        run(store.put(p, {p.info['questions'][0]['question_hash']: 'mine'}, ALICE))
        assert stat.S_IMODE((path / params.answer_dir_name).stat().st_mode) == 0o777
        assert store.read(p)[p.info['questions'][0]['question_hash']] == 'mine'

    def test_the_signature_is_the_one_a_write_returns(self, tmp_pub_dir):
        make_project(tmp_pub_dir)
        reg, store = self.store(tmp_pub_dir)
        run(reg.tick())
        p = reg.get(RLN)
        assert p.answers_sig is None
        run(store.put(p, {p.info['questions'][0]['question_hash']: 'mine'}, ALICE))
        st = os.stat(p.answers_path)
        assert p.answers_sig == store.signature(p) == (st.st_ino, st.st_mtime_ns, st.st_size)


class TestTheExamFileOfTheHost:
    def test_a_link_is_not_the_exam_of_the_host(self, tmp_pub_dir, tmp_path):
        exam = {params.exam_labs: ['sre/dhcp.py'], params.exam_web: {params.exam_web_id: 'e1'}}
        (tmp_pub_dir / params.exam_json_name).symlink_to(outside(tmp_path, 'exam.json', json.dumps(exam)))
        assert hostexam.read(str(tmp_pub_dir)) == (hostexam.UNREADABLE, None)
        assert read_host_exam(str(tmp_pub_dir)) is None
        (tmp_pub_dir / params.exam_json_name).unlink()
        assert hostexam.read(str(tmp_pub_dir)) == (hostexam.ABSENT, None)
        (tmp_pub_dir / params.exam_json_name).write_text(json.dumps(exam))
        assert hostexam.read(str(tmp_pub_dir)) == (hostexam.WEB, exam) and read_host_exam(str(tmp_pub_dir)) == exam

    def test_a_fifo_is_not_waited_for(self, tmp_pub_dir, freed):
        os.mkfifo(tmp_pub_dir / params.exam_json_name)
        freed(tmp_pub_dir / params.exam_json_name)
        assert hostexam.read(str(tmp_pub_dir)) == (hostexam.UNREADABLE, None)
        assert read_host_exam(str(tmp_pub_dir)) is None
        with pytest.raises(hostexam.AccessError) as refused:
            hostexam.write(str(tmp_pub_dir), {})
        assert refused.value.status == 503 and freed.elapsed() < WAIT / 2

    @pytest.mark.parametrize('content', ['[' * 200000, '{"a": "' + 'x' * (2 << 20) + '"}'],
                             ids=['nested too deep', 'beyond the bound'])
    def test_what_is_no_exam_file(self, tmp_pub_dir, content):
        (tmp_pub_dir / params.exam_json_name).write_text(content)
        assert hostexam.read(str(tmp_pub_dir)) == (hostexam.UNREADABLE, None)
        assert hostexam.classify(content.encode()) == (hostexam.UNREADABLE, None)
        assert read_host_exam(str(tmp_pub_dir)) is None


async def until(condition, timeout=5.0):
    async with asyncio.timeout(timeout):
        while not condition():
            await asyncio.sleep(0.02)


def rewrite_info(project_dir, **changes):
    """What the code of a lab can do to the description of its project: the file is its own."""
    info = json.loads((project_dir / params.info_json_name).read_text())
    info.update(changes)
    temporary = project_dir / '.info.json.new'
    temporary.write_text(json.dumps(info))
    os.replace(temporary, project_dir / params.info_json_name)


class TestThroughTheRoutes:
    """The same, asked of the real agent as a browser asks."""

    @pytest.mark.parametrize('planted', ['a link', 'another name of a file'])
    def test_the_log_of_a_project_is_never_another_file(self, tmp_path, planted):
        """A student owns the project; the code of its lab says it is a debug project and puts
        a file of the host at the name of the log: the page of the student got that file."""
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()
                project_dir = h.pub / 'projects' / rln
                secret = outside(tmp_path, 'secret', 'ONLY ROOT READS THIS\n')
                rewrite_info(project_dir, debug_project=True)
                (project_dir / PRIVATE / params.debug_project_marker_name).write_text('')
                log = project_dir / params.operations_log_name
                log.unlink(missing_ok=True)
                log.symlink_to(secret) if planted == 'a link' else os.link(secret, log)
                project = h.agent.registry.get(rln)
                await until(lambda: project.info.get('debug_project') is True and project.debug)
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers())
                resp = await h.client.get(f'/v1/projects/{rln}/log', headers=headers())
                assert resp.status == 200 and await resp.json() == {'data': '', 'offset': 0, 'end': 0}
                with open(secret, 'a') as f:
                    f.write('AND THIS\n')
                assert [e for e in await events_of(ws, 0.5) if e.get('t') == EVENT_LOG] == []
                await ws.close()
                # the log the project writes itself is still read
                log.unlink()
                log.write_text('state initial\n')
                resp = await h.client.get(f'/v1/projects/{rln}/log', headers=headers())
                assert await resp.json() == {'data': 'state initial\n', 'offset': 0, 'end': 14}
        run(go())

    def test_the_end_of_a_log_larger_than_an_answer(self, tmp_path, monkeypatch):
        monkeypatch.setattr(agent_app, 'LOG_ANSWER_LIMIT', 100)

        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started(PROF_NOVIEW, debug_project=True)
                log = h.pub / 'projects' / rln / params.operations_log_name
                text = ''.join(f'{n:09d}\n' for n in range(100))            # 1000 bytes
                log.write_text(text)
                url = f'/v1/projects/{rln}/log'
                answer = await (await h.client.get(url, headers=headers(PROF_NOVIEW))).json()
                assert answer == {'data': text[900:], 'offset': 900, 'end': 1000}
                answer = await (await h.client.get(url, headers=headers(PROF_NOVIEW), params={'offset': '950'})).json()
                assert answer == {'data': text[950:], 'offset': 950, 'end': 1000}
                answer = await (await h.client.get(url, headers=headers(PROF_NOVIEW), params={'offset': '2000'})).json()
                assert answer == {'data': '', 'offset': 2000, 'end': 2000}
                log.write_text(text[:50])
                answer = await (await h.client.get(url, headers=headers(PROF_NOVIEW))).json()
                assert answer == {'data': text[:50], 'offset': 0, 'end': 50}
        run(go())

    @pytest.mark.parametrize('planted', ['a link', 'another name of a file', 'a fifo', 'a directory', 'nothing',
                                         'too large', 'not JSON', 'not UTF-8', 'not an object', 'nested too deep'])
    def test_the_data_of_a_project_is_never_another_file(self, tmp_path, freed, monkeypatch, planted):
        """An instructor asks for the Data of a debug project (the Data tab) and the code of the
        lab put something else at the name of ``data.json``.  A file of the host is never sent,
        be it JSON of the very form expected; a fifo is not waited for; and whatever does not
        read as the JSON object of a regular file with one name, within the bound, is a 404."""
        monkeypatch.setattr(agent_app, 'DATA_LIMIT', 1 << 20)

        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started(PROF_NOVIEW, debug_project=True)
                data = h.pub / 'projects' / rln / PRIVATE / params.data_json_name
                url = f'/v1/projects/{rln}/data'
                good = data.read_text()
                assert (await h.client.get(url, headers=headers(PROF_NOVIEW))).status == 200
                secret = outside(tmp_path, 'secret', json.dumps({params.data_json_type_key: 'srelab.Data',
                                                                 params.data_json_data_key: {'k': 'ONLY ROOT READS THIS'}}))
                data.unlink()
                if planted == 'a link':
                    data.symlink_to(secret)
                elif planted == 'another name of a file':
                    os.link(secret, data)
                elif planted == 'a fifo':
                    os.mkfifo(data)
                    freed(data)
                elif planted == 'a directory':
                    data.mkdir()
                elif planted == 'too large':
                    data.write_text(json.dumps({params.data_json_data_key: {'k': 'x' * (1 << 20)}}))
                elif planted == 'not JSON':
                    data.write_text('{"data": {"k": ')
                elif planted == 'not UTF-8':
                    data.write_bytes(b'{"data": {"k": "\xff\xfe"}}')
                elif planted == 'not an object':
                    data.write_text('["ONLY", "A", "LIST"]')
                elif planted == 'nested too deep':
                    data.write_text('{"data": ' + '[' * 200000 + ']' * 200000 + '}')
                resp = await h.client.get(url, headers=headers(PROF_NOVIEW))
                text = await resp.text()
                assert resp.status == 404 and 'ONLY ROOT' not in text and STUB_DATA_SECRET not in text
                assert json.loads(text)['error'] == "the data of this project cannot be read"
                assert freed.elapsed() < WAIT / 2
                # the file the project writes itself is read again
                if data.is_dir() and not data.is_symlink():
                    data.rmdir()
                else:
                    data.unlink(missing_ok=True)
                data.write_text(good)
                resp = await h.client.get(url, headers=headers(PROF_NOVIEW))
                assert resp.status == 200 and await resp.json() == {'type': STUB_DATA_TYPE, 'data': STUB_DATA}
        run(go())

    def test_data_that_is_no_envelope_is_shown_as_it_is(self, tmp_path):
        """A ``data.json`` that is an object without the envelope of ``Data0.to_json()`` (as
        `sre cat --data` does for an archive): the object itself, and no type."""
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started(PROF_NOVIEW, debug_project=True)
                data = h.pub / 'projects' / rln / PRIVATE / params.data_json_name
                data.write_text(json.dumps({'k': 1, params.data_json_type_key: ['not', 'a', 'name']}))
                resp = await h.client.get(f'/v1/projects/{rln}/data', headers=headers(PROF_NOVIEW))
                assert resp.status == 200
                assert await resp.json() == {'type': '', 'data': {'k': 1, params.data_json_type_key: ['not', 'a', 'name']}}
        run(go())

    def test_a_student_is_never_sent_the_data_whatever_the_files_of_the_project_say(self, tmp_path):
        """What the code of a lab can do to the project of a student: write ``debug_project`` in
        its info.json and make the marker file.  The log then opens to its owner, who is only
        shown bytes of their own project; the Data never does: it is sent to an instructor."""
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()                 # a student's project
                project_dir = h.pub / 'projects' / rln
                rewrite_info(project_dir, debug_project=True)
                (project_dir / PRIVATE / params.debug_project_marker_name).write_text('')
                project = h.agent.registry.get(rln)
                await until(lambda: project.info.get('debug_project') is True and project.debug)
                page = await (await h.client.get(f'/v1/projects/{rln}', headers=headers())).json()
                assert 'log' in page['project']['tabs'] and 'data' not in page['project']['tabs']
                assert STUB_DATA_SECRET not in json.dumps(page)
                resp = await h.client.get(f'/v1/projects/{rln}/data', headers=headers())
                assert resp.status == 403 and STUB_DATA_SECRET not in await resp.text()
        run(go())

    def test_the_answers_are_never_written_elsewhere(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()
                answers_dir = h.pub / 'projects' / rln / params.answer_dir_name
                elsewhere = tmp_path / 'elsewhere'
                elsewhere.mkdir()
                (elsewhere / params.answer_file_name).write_text(json.dumps({TEXT_HASH: 'planted'}))
                shutil.rmtree(answers_dir)
                answers_dir.symlink_to(elsewhere)
                resp = await h.client.put(f'/v1/projects/{rln}/answers', json={'answers': {TEXT_HASH: 'web'}},
                                          headers=headers())
                assert resp.status == 500 and (await resp.json())['error'] == "the answers could not be written"
                page = await h.client.get(f'/v1/projects/{rln}', headers=headers())
                assert page.status == 200 and (await page.json())['answers'] == {}
                await asyncio.sleep(0.2)                                    # some ticks: the cheat file, the watch
                assert [f.name for f in elsewhere.iterdir()] == [params.answer_file_name]
                assert json.loads((elsewhere / params.answer_file_name).read_text()) == {TEXT_HASH: 'planted'}
                # a directory again: the answers are written
                answers_dir.unlink()
                answers_dir.mkdir()
                resp = await h.client.put(f'/v1/projects/{rln}/answers', json={'answers': {TEXT_HASH: 'web'}},
                                          headers=headers())
                assert resp.status == 200 and json.loads((answers_dir / params.answer_file_name).read_text())[TEXT_HASH] == 'web'
        run(go())

    @pytest.mark.parametrize('name', ['the answers', 'the count of self-evaluations', 'the lock of an evaluation'])
    def test_a_fifo_in_a_project_does_not_stop_the_agent(self, tmp_path, freed, name):
        """Whoever opens a fifo waits for its other end: the agent waited, and nobody of the
        host was served any more."""
        async def go():
            async with Harness(tmp_path) as h:
                rln = await h.started()
                project_dir = h.pub / 'projects' / rln
                fifo = {'the answers': project_dir / params.answer_dir_name / params.answer_file_name,
                        'the count of self-evaluations': project_dir / PRIVATE / params.auto_eval_log_name,
                        'the lock of an evaluation': project_dir / PRIVATE / params.eval_in_progress_name}[name]
                fifo.unlink(missing_ok=True)
                os.mkfifo(fifo)
                freed(fifo)
                ws = await h.client.ws_connect(f'/v1/projects/{rln}/events', headers=headers())
                page = await h.client.get(f'/v1/projects/{rln}', headers=headers())
                assert page.status == 200 and (await page.json())['answers'] == {}
                watch = await h.client.get('/v1/projects', params={'all': '1'}, headers=headers(PROF))
                assert watch.status == 200 and [p['running_lab_name'] for p in await watch.json()] == [rln]
                await h.agent._evaluation_over(h.agent.registry.get(rln))
                await asyncio.sleep(0.2)                                    # some ticks
                other = await h.started(PROF)                               # somebody else is served
                assert sorted(h.agent.registry.projects) == sorted([rln, other])
                assert freed.elapsed() < WAIT / 2
                await ws.close()
        run(go())

    def test_a_project_that_does_not_read_leaves_the_host_working(self, tmp_path):
        async def go():
            async with Harness(tmp_path) as h:
                bad = h.pub / 'projects' / OTHER
                bad.mkdir()
                (bad / params.info_json_name).write_text('[' * 200000)
                rln = await h.started()
                listed = await (await h.client.get('/v1/projects', headers=headers())).json()
                assert [p['running_lab_name'] for p in listed] == [rln]
                assert (await h.client.get(f'/v1/projects/{rln}', headers=headers())).status == 200
        run(go())


async def _collect(events, event):
    events.append(event)
