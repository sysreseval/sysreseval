"""Helpers for tests that need real .zst evaluation archives on disk."""
import os
from pathlib import Path

import msgpack
import zstandard as zstd

from SRE import params

LAB = 'lab@x.py'


def rln(start_ts='20260516100000', lab=LAB, user='etudiant') -> str:
    """Build a running_lab_name as params.get_running_lab_name does."""
    return f"{start_ts}@@@{lab}@@@{user}"


def archive_name(running_lab_name: str, eval_date: str) -> str:
    """Archive basename for an eval at *eval_date* (YYYYmmddHHMMSS)."""
    return params.get_archive_name(running_lab_name, params.string_to_datetime(eval_date))


def write_archive(path, *, hostname, login, running_lab_name,
                  eval_date='20260516120000', grade=10.0, max_grade=10.0,
                  errors=(), grade_list=(), grade_parts=(), mtime=None, extra=None) -> str:
    """Write a real zstd+msgpack archive laid out like Grade0.save_tests_on_file.
    *extra*: more keys of the archive, as they are (the optional ones: the marks, the hints
    taken, the totals without hints...).  Returns the path as a string."""
    archive = {
        params.running_lab_name_keyword: running_lab_name,
        params.eval_date_keyword: eval_date,
        'answers': {params.hostname_keyword: hostname, params.login_keyword: login},
        'errors': list(errors),
        'grade_list': list(grade_list),
        'grade_parts': list(grade_parts),
        'total_grade_exo_eval': grade,
        'total_max_exo_eval': max_grade,
        **(extra or {}),
    }
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, 'wb') as f:
        with zstd.ZstdCompressor().stream_writer(f) as compressor:
            compressor.write(msgpack.packb(archive, use_bin_type=True))
    if mtime is not None:
        os.utime(path, (mtime, mtime))
    return str(path)


# A rubric with a part holding a normal element and a bonus one: total 5 / 4
# (the bonus maximum is not counted), part subtotal 5 / 4 as well.
BONUS_PARTS = [{'title': 'p1', 'description': 'Part one'}]
BONUS_GRADE_LIST = [
    {'title': 'plain', 'description': 'Plain element', 'grade': 3, 'max_grade': 4, 'grade_part': 'p1'},
    {'title': 'extra', 'description': 'Extra element', 'grade': 2, 'max_grade': 2, 'grade_part': 'p1',
     'bonus': True},
]


def write_bonus_archive(root, *, lab=LAB, login='bob', hostname='hb') -> str:
    """One archive of BONUS_GRADE_LIST / BONUS_PARTS under *root*."""
    r = rln(start_ts='20260910100000', lab=lab, user=login)
    return write_archive(Path(root) / archive_name(r, '20260910100500'), hostname=hostname, login=login,
                         running_lab_name=r, eval_date='2026-09-10T10:05:00', grade=5.0, max_grade=4.0,
                         grade_list=BONUS_GRADE_LIST, grade_parts=BONUS_PARTS)


# One student ('bob' on host 'hb') who opened LAB twice on 2026-09-10, at
# 10:00 and 11:00, two evaluations each; eval dates are ISO like real archives.
# Best grade overall: 9.0, in the second instance.
TWO_INSTANCES = [
    ('20260910100000', '2026-09-10T10:05:00', 3.0),
    ('20260910100000', '2026-09-10T10:20:00', 5.0),
    ('20260910110000', '2026-09-10T11:05:00', 4.0),
    ('20260910110000', '2026-09-10T11:20:00', 9.0),
]


def write_two_instances(root, *, lab=LAB, login='bob', hostname='hb', hostnames=None) -> None:
    """Write the TWO_INSTANCES archives under *root*.  *hostnames* (one per instance, in the
    order of their start) puts each instance on its own host, as the web portal does when it
    places the projects of a student on the hosts of its pool; else both on *hostname*."""
    starts = sorted({start_ts for start_ts, _, _ in TWO_INSTANCES})
    host_of = dict(zip(starts, hostnames)) if hostnames else {}
    for start_ts, eval_iso, grade in TWO_INSTANCES:
        r = rln(start_ts=start_ts, lab=lab, user=login)
        compact = eval_iso.replace('-', '').replace(':', '').replace('T', '')
        write_archive(Path(root) / archive_name(r, compact), hostname=host_of.get(start_ts, hostname), login=login,
                      running_lab_name=r, eval_date=eval_iso, grade=grade, max_grade=10.0)


#: The hosts of TWO_INSTANCES for write_two_instances(hostnames=): the best evaluation is on 'hc'.
TWO_HOSTS = ('hb', 'hc')


def archive_bytes(path) -> bytes:
    """The bytes of the archive file *path* once decompressed."""
    with open(path, 'rb') as f:
        with zstd.ZstdDecompressor().stream_reader(f) as reader:
            return reader.read()


def pack_archives(directory, *, keep=False, recursive=False, level=3) -> list:
    """Replace the archives found directly in *directory* (with *recursive*: in every directory
    under it too) by one pack per project, what sbin/sre-archives leaves: the same file,
    made with the library alone (no age rule, no pack already there).  With *keep* the archives
    stay beside their pack.  The paths of the packs."""
    from SRE import archive_pack
    directory = Path(directory)
    packs = []
    if recursive:
        for sub in sorted(p for p in directory.iterdir() if p.is_dir() and not p.is_symlink()):
            packs += pack_archives(sub, keep=keep, recursive=True, level=level)
    by_project = {}
    for path in sorted(directory.iterdir()):
        project = archive_pack.project_of_archive(path.name) if path.is_file() and not path.is_symlink() else None
        if project is not None:
            by_project.setdefault(project, []).append(path)
    for project, paths in by_project.items():
        data = {path.name: archive_bytes(path) for path in paths}
        entries = [archive_pack.entry_of(path.name, data[path.name], path.stat().st_mtime) for path in paths]
        pack = directory / archive_pack.pack_name(project)
        with open(pack, 'wb') as f:
            archive_pack.write(f, project, entries, lambda entry: data[entry.name], level=level)
        newest = max(entry.mtime for entry in entries)
        os.utime(pack, (newest, newest))
        os.chmod(pack, 0o600)
        if not keep:
            for path in paths:
                path.unlink()
        packs.append(str(pack))
    return packs


_packing_tool = None


def packing_tool():
    """sbin/sre-archives as a module: ``packing_tool().main([...])`` is the command."""
    global _packing_tool
    if _packing_tool is None:
        import importlib.machinery
        import importlib.util
        loader = importlib.machinery.SourceFileLoader(      # a program without .py
            'sre_archives', str(Path(__file__).resolve().parent.parent / 'sbin' / 'sre-archives'))
        _packing_tool = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
        loader.exec_module(_packing_tool)
    return _packing_tool


def run_packing_tool(*args) -> int:
    """Run the command on closed projects of any age, quietly; its exit status."""
    return packing_tool().main(['--older-than', '0', '-q', *map(str, args)])
