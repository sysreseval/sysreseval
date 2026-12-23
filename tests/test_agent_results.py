"""Tests of sreweb.agent.results.ArchiveIndex (the last archived evaluation of each project, the
Watch page and the Evaluation tab of the instructors) on hand-written archives, without the agent."""
import asyncio
import logging
import os
import random
from datetime import datetime
from pathlib import Path

import pytest

from SRE import archive_pack, params
from sreweb.agent.results import ArchiveIndex
from archive_helpers import pack_archives, run_packing_tool
from test_archive_summary import RLN, archive_dict, write_archive

NAME = f'20261025100102_{RLN}.zst'


def run(coro):
    return asyncio.run(coro)


class TestArchiveIndex:
    def test_scan_kept_until_invalidated(self, tmp_path):
        write_archive(tmp_path, NAME, archive_dict())
        idx = ArchiveIndex([str(tmp_path), str(tmp_path / 'missing')], ttl=60)

        async def go():
            await idx.refresh()
            assert idx.scans == 1 and idx.summary(RLN).grade == 1.0
            await idx.refresh()
            assert idx.scans == 1
            idx.invalidate()
            await idx.refresh()
            assert idx.scans == 2
            summary, raw = await idx.archive(RLN)
            assert summary.grade == 1.0 and raw['tests'] and idx.summary('nope') is None
            assert await idx.archive('nope') is None
        run(go())

    def test_rewritten_archive_is_read_again(self, tmp_path):
        """A new evaluation is a new file, but an archive written again at the same path (two
        evaluations in the same second, sre re-eval -p '') must not keep its old summary."""
        path = write_archive(tmp_path, NAME, archive_dict())
        idx = ArchiveIndex([str(tmp_path)], ttl=60)

        async def go():
            await idx.refresh()
            assert (await idx.archive(RLN))[0].grade == 1.0
            write_archive(tmp_path, NAME, archive_dict(total_grade_exo_eval=2.5, errors=[]))
            later = os.stat(path).st_mtime_ns + 1_000_000
            os.utime(path, ns=(later, later))
            idx.invalidate()
            await idx.refresh()
            assert idx.summary(RLN).grade == 2.5
            summary, raw = await idx.archive(RLN)
            assert summary.grade == 2.5 and raw['errors'] == ()
        run(go())

    def test_fresh_scan_still_summarises_a_wanted_project(self, tmp_path):
        """The Evaluation tab refreshes for one project: a Watch poll within the ttl must not
        show "never" for the others, whose archives that scan did not summarise."""
        other = RLN.replace('alice', 'bob')
        write_archive(tmp_path, NAME, archive_dict())
        write_archive(tmp_path, f'20261025100102_{other}.zst', archive_dict(**{params.running_lab_name_keyword: other}))
        idx = ArchiveIndex([str(tmp_path)], ttl=60)

        async def go():
            await idx.refresh({RLN})
            assert idx.scans == 1 and idx.summary(RLN) is not None and idx.summary(other) is None
            await idx.refresh({other})
            assert idx.scans == 1 and idx.summary(other).running_lab_name == other
        run(go())

    def test_unreadable_archive_logged_once(self, tmp_path, caplog):
        path = tmp_path / NAME
        path.write_bytes(b'not an archive')
        idx = ArchiveIndex([str(tmp_path)], ttl=60)

        async def go():
            with caplog.at_level(logging.WARNING, logger='sreweb.agent'):
                for _ in range(3):
                    await idx.refresh(force=True)
                assert idx.summary(RLN) is None and await idx.archive(RLN) is None
                # the file replaced by a readable one: read
                write_archive(tmp_path, NAME, archive_dict())
                await idx.refresh(force=True)
                assert idx.summary(RLN).grade == 1.0
            messages = [r.message for r in caplog.records if r.message.startswith('cannot read the archive')]
            assert len(messages) == 1 and str(path) in messages[0]
        run(go())


class TestADirectoryByDay:
    """An archive directory with one subdirectory per day (an entry ending with
    ``params.archive_dir_by_day_suffix``): the index lists the days from the one it is given."""

    OLD = '20261001100000@@@sre@dhcp.py@@@carol'       # a project started on the 1st
    DAYS = {RLN: ('2026-10-25', NAME), OLD: ('2026-10-01', f'20261001100500_{OLD}.zst')}

    def tree(self, tmp_path) -> str:
        base = tmp_path / 'archives'
        for rln, (day, name) in self.DAYS.items():
            (base / day).mkdir(parents=True)
            write_archive(base / day, name, archive_dict(**{params.running_lab_name_keyword: rln}))
        return str(base) + params.archive_dir_by_day_suffix

    @pytest.fixture
    def listed(self, monkeypatch):
        """The directories the scans list, by their last name."""
        from SRE import archive_summary
        listed, scandir = [], os.scandir
        monkeypatch.setattr(archive_summary.os, 'scandir',
                            lambda d: (listed.append(os.path.basename(d)), scandir(d))[1])
        return listed

    def test_every_day_without_a_first_day(self, tmp_path, listed):
        idx = ArchiveIndex([self.tree(tmp_path)], ttl=60)

        async def go():
            await idx.refresh()
            assert idx.summary(RLN).running_lab_name == RLN and idx.summary(self.OLD).running_lab_name == self.OLD
            summary, raw = await idx.archive(self.OLD)
            assert summary.grade == 1.0 and raw['tests']
        run(go())
        assert listed == ['archives', '2026-10-01', '2026-10-25'] and idx.scans == 1

    def test_the_days_before_the_first_one_are_not_listed(self, tmp_path, listed):
        since = ['2026-10-24']
        idx = ArchiveIndex([self.tree(tmp_path)], ttl=60, since=lambda: since[0])

        async def go():
            await idx.refresh({RLN})
            assert idx.summary(RLN) is not None and idx.summary(self.OLD) is None
            assert listed == ['archives', '2026-10-25'] and idx.scans == 1
            # the same day, or a later one, within the ttl: the scan is kept
            await idx.refresh({RLN})
            since[0] = '2026-10-25'
            await idx.refresh({RLN})
            assert idx.scans == 1
            # an earlier one (an older project appeared): that scan says nothing of those days
            since[0] = '2026-09-30'
            del listed[:]
            await idx.refresh({RLN, self.OLD})
            assert idx.scans == 2 and listed == ['archives', '2026-10-01', '2026-10-25']
            assert idx.summary(self.OLD).running_lab_name == self.OLD and idx.summary(RLN) is not None
            assert (await idx.archive(self.OLD))[0].grade == 1.0 and idx.scans == 2
        run(go())

    def test_every_day_once_asked_covers_any_day(self, tmp_path, listed):
        """``None`` from the function is every day: a scan of every day is fresh for any day."""
        since = [None]
        idx = ArchiveIndex([self.tree(tmp_path)], ttl=60, since=lambda: since[0])

        async def go():
            await idx.refresh()
            assert idx.scans == 1 and idx.summary(self.OLD) is not None
            since[0] = '2026-10-25'
            await idx.refresh()
            assert idx.scans == 1
            # and a scan from one day is not one of every day
            idx.invalidate()
            await idx.refresh()
            since[0] = None
            await idx.refresh()
            assert idx.scans == 3 and idx.summary(self.OLD) is not None
        run(go())

    def test_a_plain_directory_does_not_follow_the_first_day(self, tmp_path):
        """The first day spares listings in the directories that are by day only."""
        write_archive(tmp_path, self.DAYS[self.OLD][1], archive_dict(**{params.running_lab_name_keyword: self.OLD}))
        idx = ArchiveIndex([str(tmp_path)], ttl=60, since=lambda: '2026-12-31')

        async def go():
            await idx.refresh()
            assert idx.summary(self.OLD).running_lab_name == self.OLD
        run(go())


class TestADirectoryPerProject:
    """An archive directory with one subdirectory per project (an entry with
    ``params.archive_dir_by_project_suffix``, alone or under a day): the index lists the
    directories of the projects it is given."""

    OTHER = '20261025090000@@@sre@dhcp.py@@@bob'
    GONE = '20261025080000@@@sre@dhcp.py@@@carol'       # closed: no longer among the projects of the host

    def tree(self, tmp_path, suffix: str, flat: bool = False) -> str:
        """An archive of each project where an entry with *suffix* writes it (directly in the
        directory with *flat*)."""
        base = tmp_path / 'archives'
        for rln in (RLN, self.OTHER, self.GONE):
            where = base if flat else Path(params.archive_write_dir(str(base) + suffix, datetime(2026, 10, 26, 8), rln))
            where.mkdir(parents=True, exist_ok=True)
            write_archive(where, f'20261026080000_{rln}.zst', archive_dict(**{params.running_lab_name_keyword: rln}))
        return str(base) + suffix

    @pytest.fixture
    def listed(self, monkeypatch, tmp_path):
        """The directories the scans list, under the archive directory (``.``: itself)."""
        from SRE import archive_summary
        listed, scandir = [], os.scandir
        base = tmp_path / 'archives'
        monkeypatch.setattr(archive_summary.os, 'scandir',
                            lambda d: (listed.append(os.path.relpath(d, base)), scandir(d))[1])
        return listed

    @pytest.mark.parametrize('suffix, day', [('@@@start', ''), ('@@@day@@@start', '2026-10-26/'),
                                             ('@@@daystart@@@start', '2026-10-25/'), ('@@@start@@@day', '2026-10-26/')])
    def test_the_projects_asked_for_alone_are_listed(self, tmp_path, listed, suffix, day):
        projects = [{RLN}]
        idx = ArchiveIndex([self.tree(tmp_path, suffix)], ttl=60, projects=lambda: projects[0])
        above = ['.', day.rstrip('/')] if day else ['.']

        async def go():
            await idx.refresh()
            assert idx.summary(RLN).running_lab_name == RLN
            assert idx.summary(self.OTHER) is None and idx.summary(self.GONE) is None
            assert listed == [*above, day + RLN] and idx.scans == 1
            summary, raw = await idx.archive(RLN)
            assert summary.grade == 1.0 and raw['tests'] and idx.scans == 1
            # the same projects, or fewer (one was closed), within the ttl: the scan is kept
            await idx.refresh({RLN})
            projects[0] = set()
            await idx.refresh()
            assert idx.scans == 1
            # one more (a project started): that scan says nothing of its directory
            projects[0] = {RLN, self.OTHER}
            del listed[:]
            await idx.refresh()
            assert idx.scans == 2 and sorted(listed) == sorted([*above, day + RLN, day + self.OTHER])
            assert idx.summary(self.OTHER).running_lab_name == self.OTHER and idx.summary(RLN) is not None
            assert idx.summary(self.GONE) is None
            # and back to one of them: kept again
            projects[0] = [self.OTHER]
            await idx.refresh()
            assert idx.scans == 2
        run(go())

    def test_every_project_without_the_function_or_when_it_says_so(self, tmp_path, listed):
        entry = self.tree(tmp_path, '@@@start')
        everything = sorted(['.', RLN, self.OTHER, self.GONE])
        idx = ArchiveIndex([entry], ttl=60)

        async def go():
            await idx.refresh()
            assert sorted(listed) == everything and idx.summary(self.GONE) is not None
            # ``None`` from the function is every project: a scan of every project is fresh for any
            projects = [None]
            told = ArchiveIndex([entry], ttl=60, projects=lambda: projects[0])
            del listed[:]
            await told.refresh()
            assert sorted(listed) == everything and told.scans == 1
            projects[0] = {RLN, 'a project that has no archive yet'}
            await told.refresh()
            assert told.scans == 1 and told.summary(self.GONE) is not None
            # and a scan of some projects is not one of every project
            told.invalidate()
            await told.refresh()
            projects[0] = None
            await told.refresh()
            assert told.scans == 3 and told.summary(self.GONE) is not None
        run(go())

    def test_with_the_first_day(self, tmp_path, listed):
        """Both at once: the days from the first one on, the projects asked for in them."""
        entry = self.tree(tmp_path, '@@@day@@@start')
        old = tmp_path / 'archives' / '2026-10-01' / RLN
        old.mkdir(parents=True)
        write_archive(old, f'20261001080000_{RLN}.zst', archive_dict())
        idx = ArchiveIndex([entry], ttl=60, since=lambda: '2026-10-24', projects=lambda: {RLN, self.OTHER})

        async def go():
            await idx.refresh()
            assert sorted(listed) == sorted(['.', '2026-10-26', f'2026-10-26/{RLN}', f'2026-10-26/{self.OTHER}'])
            assert os.path.basename(idx.summary(RLN).path) == f'20261026080000_{RLN}.zst'
            assert idx.summary(self.GONE) is None
        run(go())

    def test_plain_directories_list_the_archives_of_every_project(self, tmp_path):
        """The projects spare the subdirectories of the others, and their packs: the archives
        that are files of a plain directory are all listed, whatever the projects."""
        asked = []
        plain = self.tree(tmp_path, '', flat=True)
        idx = ArchiveIndex([plain, str(tmp_path / 'other')], ttl=60, projects=lambda: asked.append(1) or {RLN})

        async def go():
            await idx.refresh()
            await idx.refresh({self.OTHER})
            assert idx.scans == 1 and asked == [1, 1]
            assert idx.summary(self.OTHER) is not None and idx.summary(self.GONE) is not None
        run(go())

    def test_a_directory_by_day_reads_the_projects_found_in_it(self, tmp_path, listed):
        """What `@@@day@@@start` wrote is read by `@@@day` too (the suffix of the entry changed)."""
        self.tree(tmp_path, '@@@day@@@start')
        idx = ArchiveIndex([str(tmp_path / 'archives') + '@@@day'], ttl=60, projects=lambda: {self.OTHER})

        async def go():
            await idx.refresh()
            assert listed == ['.', '2026-10-26', f'2026-10-26/{self.OTHER}']
            assert idx.summary(self.OTHER) is not None and idx.summary(RLN) is None
        run(go())


class TestPackedArchives:
    """The archives of a project replaced by its pack (SRE.archive_pack): the index reads the
    newest one from the pack, under the path it had, and never opens the pack of a project
    nobody asks for."""

    OTHER = RLN.replace('alice', 'bob')

    @pytest.fixture(autouse=True)
    def nothing_kept(self):
        archive_pack.forget()
        yield
        archive_pack.forget()

    def packed(self, tmp_path) -> Path:
        """Two evaluations of each of two projects (grades 1.0 then 2.5), packed."""
        base = tmp_path / 'archives'
        base.mkdir()
        for rln in (RLN, self.OTHER):
            write_archive(base, f'20261025100102_{rln}.zst', archive_dict(**{params.running_lab_name_keyword: rln}))
            write_archive(base, f'20261025100300_{rln}.zst',
                          archive_dict(total_grade_exo_eval=2.5, **{params.running_lab_name_keyword: rln}))
        assert len(pack_archives(base)) == 2 and len(list(base.iterdir())) == 2
        return base

    def test_the_newest_archive_of_a_pack(self, tmp_path):
        base = self.packed(tmp_path)
        idx = ArchiveIndex([str(base)], ttl=60)

        async def go():
            await idx.refresh()
            assert idx.summary(RLN).grade == 2.5 == idx.summary(self.OTHER).grade
            summary, raw = await idx.archive(RLN)
            assert summary.grade == 2.5 and raw['tests'] and raw[params.running_lab_name_keyword] == RLN
            assert summary.to_json()['archive'] == f'20261025100300_{RLN}.zst'
            # an evaluation after the pack was made is a file again, and the newest
            write_archive(base, f'20261025100500_{RLN}.zst', archive_dict(total_grade_exo_eval=3.0))
            idx.invalidate()
            await idx.refresh()
            assert idx.summary(RLN).grade == 3.0 and idx.summary(self.OTHER).grade == 2.5
            # packed in its turn: the pack is another file, read again
            pack_archives(base)
            assert len(list(base.iterdir())) == 2
            idx.invalidate()
            assert (await idx.archive(RLN))[0].grade == 3.0
        run(go())

    def test_the_pack_of_a_project_nobody_asks_for_is_not_opened(self, tmp_path, monkeypatch):
        """In a plain directory too: the packs of the closed projects of a host, thousands
        after a term, cost the Watch page nothing."""
        base = self.packed(tmp_path)
        opened, original = [], archive_pack._open

        def spy(path):
            opened.append(os.path.basename(path))
            return original(path)
        monkeypatch.setattr(archive_pack, '_open', spy)
        wanted = {RLN}
        idx = ArchiveIndex([str(base)], ttl=60, projects=lambda: wanted)

        async def go():
            await idx.refresh()
            assert idx.summary(RLN).grade == 2.5 and idx.summary(self.OTHER) is None
            assert set(opened) == {archive_pack.pack_name(RLN)}
            del opened[:]
            await idx.refresh({self.OTHER})                     # not one of the projects: not looked for
            assert idx.summary(self.OTHER) is None and opened == [] and idx.scans == 1
            wanted.add(self.OTHER)                              # started again, say
            await idx.refresh()
            assert idx.summary(self.OTHER).grade == 2.5 and idx.scans == 2
        run(go())

    @pytest.mark.parametrize('suffix', ['@@@start', '@@@day@@@start', '@@@daystart@@@start'])
    def test_a_project_whose_directory_was_replaced_by_its_pack(self, tmp_path, monkeypatch, suffix):
        """``sre-archives --replace-directories``: the pack is in the directory above the one the
        evaluations were written in.  The index finds the newest one there, then in the directory
        a later evaluation made again, and never opens the pack of a project nobody asks for."""
        base = tmp_path / 'archives'
        entry = str(base) + suffix

        def write(rln, stamp, grade):
            where = Path(params.archive_write_dir(entry, params.string_to_datetime(stamp), rln))
            where.mkdir(parents=True, exist_ok=True)
            write_archive(where, f'{stamp}_{rln}.zst',
                          archive_dict(total_grade_exo_eval=grade, **{params.running_lab_name_keyword: rln}))
        for rln in (RLN, self.OTHER):
            write(rln, '20261025100102', 1.0)
            write(rln, '20261025100300', 2.5)
        assert run_packing_tool('--replace-directories', base) == 0
        assert not [p for p in base.rglob('*') if p.name in (RLN, self.OTHER)]
        opened, original = [], archive_pack._open

        def spy(path):
            opened.append(os.path.basename(path))
            return original(path)
        monkeypatch.setattr(archive_pack, '_open', spy)
        wanted = {RLN}
        idx = ArchiveIndex([entry], ttl=60, projects=lambda: wanted)

        async def go():
            await idx.refresh()
            assert idx.summary(RLN).grade == 2.5 and idx.summary(self.OTHER) is None
            summary, raw = await idx.archive(RLN)
            assert summary.to_json()['archive'] == f'20261025100300_{RLN}.zst'
            assert raw['tests'] and raw[params.running_lab_name_keyword] == RLN
            # evaluated again: its directory is back, with a file, the newest
            write(RLN, '20261025100500', 3.0)
            idx.invalidate()
            await idx.refresh()
            assert idx.summary(RLN).grade == 3.0
            assert set(opened) == {archive_pack.pack_name(RLN)}
            # which joins the pack above at the next run
            assert run_packing_tool('--replace-directories', base) == 0
            assert not [p for p in base.rglob('*') if p.name in (RLN, self.OTHER)]
            idx.invalidate()
            summary, _raw = await idx.archive(RLN)
            assert summary.grade == 3.0 and summary.to_json()['archive'] == f'20261025100500_{RLN}.zst'
        run(go())

    def test_a_pack_that_cannot_be_read(self, tmp_path, caplog):
        """Cut after its manifest: its archives are listed and not read, which is said once
        until the file changes; the other project is read."""
        base = tmp_path / 'archives'
        base.mkdir()
        noise = random.Random(1).randbytes(300_000)             # more than one block of the compressor
        for name, grade in ((f'20261025100102_{RLN}.zst', 1.0), (f'20261025100300_{RLN}.zst', 2.5)):
            write_archive(base, name, archive_dict(total_grade_exo_eval=grade, files={'capture': noise}))
        write_archive(base, f'20261025100300_{self.OTHER}.zst',
                      archive_dict(total_grade_exo_eval=2.5, **{params.running_lab_name_keyword: self.OTHER}))
        pack_archives(base)
        pack = base / archive_pack.pack_name(RLN)
        whole = pack.read_bytes()
        assert 300_000 < len(whole) < 320_000                   # the second evaluation costs next to nothing
        stamp = os.stat(pack).st_mtime_ns
        pack.write_bytes(whole[:len(whole) * 2 // 3])
        os.utime(pack, ns=(stamp, stamp))
        idx = ArchiveIndex([str(base)], ttl=60)

        async def go():
            with caplog.at_level(logging.WARNING, logger='sreweb.agent'):
                for _ in range(3):
                    await idx.refresh(force=True)
                assert idx.summary(RLN) is None and await idx.archive(RLN) is None
                assert idx.summary(self.OTHER).grade == 2.5
                pack.write_bytes(whole)
                await idx.refresh(force=True)
                assert idx.summary(RLN).grade == 2.5
            messages = [r.message for r in caplog.records if r.message.startswith('cannot read the archive')]
            assert len(messages) == 1 and str(pack) in messages[0]
        run(go())

    def test_a_pack_that_is_no_pack_gives_nothing(self, tmp_path):
        """Not even the names of its archives can be read: the project has no evaluation here
        (`sre-archives --check` is what reports such a file)."""
        base = self.packed(tmp_path)
        (base / archive_pack.pack_name(RLN)).write_bytes(b'damaged')
        idx = ArchiveIndex([str(base)], ttl=60)

        async def go():
            await idx.refresh()
            assert idx.summary(RLN) is None and await idx.archive(RLN) is None
            assert idx.summary(self.OTHER).grade == 2.5
        run(go())
