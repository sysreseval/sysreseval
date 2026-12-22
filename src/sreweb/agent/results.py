"""The last evaluation of each project of the host, read from the archives of
``params.archive_dirs`` (``SRE.archive_summary``): what the Watch page of the instructors shows
and what the Evaluation tab of an instructor opens on.

On demand only: a refresh scans the directories once (one ``scandir`` per directory, the newest
archive per running lab name by its 14-digit prefix, one ``stat`` per project) and parses the
newest archive of the projects asked for, in a thread; the scan is kept for ``ttl`` seconds (the
Watch page polls every 5 s), a summary as long as its file is the newest one.  Nothing is read
while nobody watches.  A summary is keyed by the path **and the stamp** (mtime, size) of its
file: a new evaluation is a new file, and an archive written again at the same path (two
evaluations in the same second, ``sre re-eval -p ''``) is read again.  An unreadable archive is
logged once and left alone until its file changes.  ``invalidate()`` forces the next scan (after
an evaluation the agent ran).

A directory with suffixes (an entry of ``archive_dirs`` ending with some of
``params.archive_dir_suffixes``) keeps the archives in subdirectories: one per day, one per
project, or both.  The index is then told from which day on archives are wanted (*since*: the
agent gives the day its oldest project started, less one), and the earlier day subdirectories are
not listed at all; and it is told the projects whose archives are wanted (*projects*: the agent
gives those of its registry), the subdirectories of the others not being listed either.

The archives of a closed project may have been replaced by one file, its pack (``SRE.archive_pack``,
``scripts/archives-pack.py``), in any directory: ``scan_archive_dirs`` gives the paths its archives
had and ``read_archive`` reads them there.  A pack is opened to be listed, so *projects* spares
the packs of the other projects too, in a plain directory as well; the stamp of a packed archive
is the one of its pack.
"""
import asyncio
import logging
import time

from SRE import archive_pack, params
from SRE.archive_summary import (ArchiveSummary, newest_by_running_lab_name, read_archive, scan_archive_dirs,
                                 summarize)

log = logging.getLogger('sreweb.agent')

Stamp = tuple[int, int]        # (st_mtime_ns, st_size) of an archive
Key = tuple[str, Stamp]        # (path, stamp): the identity of an archive's content


class ArchiveIndex:
    def __init__(self, dirs=None, *, ttl: float = 5.0, since=None, projects=None):
        """*dirs*: the archive directories (``params.archive_dirs`` when ``None``).  *since*: a
        function without argument giving the first day whose archives are wanted, as
        ``params.archive_day`` names it, or ``None`` for every day (without the function:
        every day); asked at each refresh, it only spares listings in the directories that are
        by day.  *projects*: a function without argument giving the running lab names of the
        projects whose archives are wanted, or ``None`` for every project (without the
        function: every project); asked at each refresh, it spares the listing of the
        subdirectories of the other projects, and the opening of their packs (in a plain
        directory too, whose own archives are all listed whatever the projects)."""
        self.dirs = list(dirs) if dirs is not None else None
        self.ttl = ttl
        self.since = since
        self.projects = projects
        self._scanned_since: str | None = None       # the *since* of the last scan (None: every day)
        self._scanned_projects: frozenset | None = None   # its *projects* (None: every project)
        self._newest: dict[str, Key] = {}            # running lab name -> its newest archive
        self._summaries: dict[Key, ArchiveSummary] = {}
        self._raw: dict[Key, dict] = {}              # the archives read in full (the Evaluation tab)
        self._failed: dict[str, Stamp] = {}          # the archives that could not be read, by path
        self._scanned_at: float | None = None
        self._lock = asyncio.Lock()
        self.scans = 0

    def directories(self) -> list:
        """The archive directories scanned (those given, else ``params.archive_dirs``)."""
        return self.dirs if self.dirs is not None else list(params.archive_dirs)

    def _fresh(self, since: str | None = None, projects: frozenset | None = None) -> bool:
        """Whether the last scan is young enough, listed the days from *since* on (a scan
        from a later day says nothing of the days before it) and the directories of *projects*
        (a scan made for other projects says nothing of one that was not among them)."""
        if self._scanned_at is None or time.monotonic() - self._scanned_at >= self.ttl:
            return False
        if self._scanned_projects is not None and (projects is None or not projects <= self._scanned_projects):
            return False
        return self._scanned_since is None or (since is not None and self._scanned_since <= since)

    def invalidate(self):
        self._scanned_at = None

    def _unreadable(self, key: Key) -> bool:
        return self._failed.get(key[0]) == key[1]

    async def refresh(self, rlns=None, *, force: bool = False):
        """Scan the directories unless the last scan is younger than *ttl* (or *force*), then
        summarise the newest archive of the projects of *rlns* (every one when ``None``) that
        has no summary yet (a fresh scan may hold archives summarised for nobody so far)."""
        async with self._lock:
            since = self.since() if self.since is not None else None
            projects = self.projects() if self.projects is not None else None
            projects = frozenset(projects) if projects is not None else None
            if force or not self._fresh(since, projects):
                self._newest = await asyncio.to_thread(self._scan, since, projects)
                self._scanned_since = since
                self._scanned_projects = projects
                keep = set(self._newest.values())
                self._summaries = {k: s for k, s in self._summaries.items() if k in keep}
                self._raw = {k: r for k, r in self._raw.items() if k in keep}
                self._failed = {p: st for p, st in self._failed.items() if (p, st) in keep}
                self._scanned_at = time.monotonic()
                self.scans += 1
            wanted = set(rlns) if rlns is not None else set(self._newest)
            todo = [key for r in wanted if (key := self._newest.get(r)) is not None
                    and key not in self._summaries and not self._unreadable(key)]
            if todo:
                summaries, failed = await asyncio.to_thread(self._summarize, todo)
                self._summaries.update(summaries)
                self._failed.update(failed)

    def _scan(self, since: str | None = None, projects: frozenset | None = None) -> dict:
        newest = {}
        paths = scan_archive_dirs(self.directories(), since=since, projects=projects)
        for rln, path in newest_by_running_lab_name(paths).items():
            try:
                # of the file, or of the pack that holds it (an archive of a closed project)
                newest[rln] = (path, archive_pack.stamp(path))
            except (OSError, ValueError):
                continue
        return newest

    @staticmethod
    def _summarize(keys) -> tuple[dict, dict]:
        """``(summaries, failed)`` of the archives of *keys*: a truncated or foreign file must
        not hide the others, and is not read again until it changes."""
        summaries, failed = {}, {}
        for path, stamp in keys:
            try:
                summaries[(path, stamp)] = summarize(read_archive(path), path)
            except Exception as e:
                log.warning("cannot read the archive %s: %s", path, e)
                failed[path] = stamp
        return summaries, failed

    def summary(self, rln: str) -> ArchiveSummary | None:
        """The summary of the newest archive of *rln* known to the last refresh."""
        key = self._newest.get(rln)
        return self._summaries.get(key) if key else None

    async def archive(self, rln: str) -> tuple | None:
        """``(summary, archive dict)`` of the newest archive of *rln* (refreshing first), or
        ``None`` (no archive, or an unreadable one)."""
        await self.refresh({rln})
        key = self._newest.get(rln)
        if key is None or self._unreadable(key):
            return None
        if key not in self._raw:
            try:
                self._raw[key] = await asyncio.to_thread(read_archive, key[0])
            except Exception as e:
                log.warning("cannot read the archive %s: %s", key[0], e)
                self._failed[key[0]] = key[1]
                return None
        raw = self._raw[key]
        summary = self._summaries.get(key)
        if summary is None:
            summary = self._summaries[key] = summarize(raw, key[0])
        return summary, raw
