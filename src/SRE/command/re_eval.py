import datetime
import importlib.util
import os
import sys
from pathlib import Path


from .. import adjust_parameters, archive_pack, archive_summary, params, source_ids, web_updates
from .. import hints as hints_log
from ..lib_sre import Data0
from ..params import SRE
from ..utils import (user_not_allowed, error_quit, set_hint_settings, apply_lab_attributes, lab_entry,
                     collect_archive_paths, sources_of_lab)


# the labs whose attributes overwritten by a titles.json were already told (one line per lab)
_attributes_told: set = set()


def _load_srelab(srelab_arg: str):
    """Load srelab.py from a file path or a directory containing srelab.py.

    The lab is the one of the path as it is given, links not resolved: the attributes that the
    ``titles.json`` of that directory overwrites for it are set on the module (as every command
    of a running project does: ``utils.apply_lab_attributes``) and told on stderr, since an
    archive graded again with them may get another grade than with the lab file alone."""
    p = Path(srelab_arg)
    if p.is_dir():
        p = p / params.srelab_py_name
    if not p.is_file():
        error_quit(f"srelab file not found: {p}")

    lib_path = Path(params.lib_dir).resolve()
    sys.path.insert(0, str(lib_path))
    spec = importlib.util.spec_from_file_location(params.srelab_py_name.removesuffix(".py"), str(p))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    lab_name = params.get_lab_name_from_cli_arg(str(p), is_path=True)
    changes = apply_lab_attributes(module, lab_name)
    if changes and lab_name not in _attributes_told:
        _attributes_told.add(lab_name)
        _, local_name, directory = lab_entry(lab_name)
        told = ', '.join(f"{name} = {value!r}" for name, (_, value) in changes.items())
        print(f"{local_name}: graded with what {os.path.join(directory, params.titles_file_name)} "
              f"overwrites in the lab file: {told}", file=sys.stderr)
    return module, str(p.parent)


def _read_archive(path) -> dict:
    """The dict of the archive *path*: its file, or, once the archives of its project were
    packed, the member of the pack beside it (archive_pack.load, the one reader of archives:
    arrays as tuples, the keys of the tests being tuples)."""
    return archive_pack.load(path)


def _running_lab_name_from_filename(path: str) -> str:
    """Extract running_lab_name from archive filename: {14-char-date}_{running_lab_name}.zst"""
    return Path(path).stem[15:]   # skip "YYYYMMDDHHMMSS_"


def _queue_web_update(archive_path, archive: dict, running_lab_name: str, output_path: str) -> str | None:
    """Queue the results of the re-graded archive *output_path* for the web portal
    (``--update-web``), under the name of the archive it was made from, *archive_path*: the
    portal knows an evaluation by that name.  The reason nothing was queued, ``None`` when
    the update is in the spool (``web_updates``)."""
    if not web_updates.is_archive_name(Path(archive_path).name):
        return "its file name is not the one the archive was written under, which the portal knows it by"
    stored = archive.get(params.running_lab_name_keyword)
    if not stored:
        return "the archive does not name its project"
    if stored != running_lab_name:
        # a renamed file: its update would replace the evaluation of another project
        return f"the archive is the one of the project {stored!r}, not of the one its file name gives"
    record = archive_summary.archive_record(archive_summary.read_archive(output_path), str(archive_path))
    web_updates.queue_update(record, params.web_updates_dir)
    return None


class _SourcesTold:
    """What a re-evaluation tells of the sources at its end: the archives it graded, counted by
    the sources that gave the grade they had, against its own (*now*)."""

    def __init__(self, now: dict | None):
        self.now = now
        self.counts = {}        # {digest of before: [archives, what changed since]}
        self.unrecorded = 0     # the archives that record no sources

    def graded(self, archive: dict) -> None:
        before = source_ids.graded_with(archive)
        if before is None:
            self.unrecorded += 1
            return
        entry = self.counts.setdefault(before[params.sources_digest_keyword],
                                       [0, source_ids.changes(before, self.now) if self.now else []])
        entry[0] += 1

    def lines(self) -> list:
        """Nothing when no archive recorded its sources (the output of before), or when those
        of this re-evaluation could not be told."""
        if self.now is None or not self.counts:
            return []
        told = [f"sources of this re-evaluation: {source_ids.as_text(self.now)}"]
        for digest, (count, changed) in self.counts.items():
            what = f"{', '.join(changed)} changed since" if changed else "the same sources"
            told.append(f"  {count} archive(s) graded before with {digest}: {what}")
        if self.unrecorded:
            told.append(f"  {self.unrecorded} archive(s) without recorded sources")
        return told


def action_re_eval():
    user_not_allowed()
    args = SRE.args

    output_dir = Path(args.output_dir) if args.output_dir else Path.cwd()
    if not output_dir.is_dir():
        error_quit(f"output directory does not exist: {output_dir}")

    update_web = bool(args.update_web)
    queued = 0
    if update_web:
        problem = web_updates.prepare(params.web_updates_dir)
        if problem is not None:
            error_quit(f"--update-web: {problem} (to be run as root on a pool host)")
        if not os.path.exists(params.agent_config_file):
            print(f"warning: no web agent is configured on this host ({params.agent_config_file}): "
                  f"nothing will hand the updates to the portal", file=sys.stderr)
        left = web_updates.expire(params.web_updates_dir)
        if left:
            print(f"warning: {len(left)} update(s) queued more than {params.web_updates_max_age // 3600} h ago "
                  f"were never taken by the portal: dropped", file=sys.stderr)

    try:
        module_rvlab, srelab_dir = _load_srelab(args.srelab)
    except SystemExit:
        raise
    except Exception as e:
        error_quit(f"cannot load srelab '{args.srelab}': {e}")

    # One module grades every archive: the parameters the script of the lab adjusted for the
    # project of an archive (its key adjusted_parameters) are set on it for that archive alone
    # (set() first puts the module back as it was before the record of the archive before).
    adjusted = adjust_parameters.Applied(module_rvlab)
    graded_adjusted = 0
    # the sources every archive is graded with here: the lab file given and the files of lib/
    # it uses (None when they cannot be told: the archives then keep what they recorded)
    sources_now = sources_of_lab(module_rvlab)
    sources_told = _SourcesTold(sources_now)

    # a directory gives its archives, those of its packs included; a pack, the archives it holds
    for archive_path in collect_archive_paths(args.files, args.recursive):
        try:
            archive = _read_archive(archive_path)
        except Exception as e:
            print(f"error: cannot read {archive_path}: {e}", file=sys.stderr)
            continue

        try:
            kept = adjust_parameters.of_archive(archive)
        except adjust_parameters.AdjustError as e:
            # graded with other parameters than its project had, it would get another grade
            print(f"error: {archive_path}: {e}", file=sys.stderr)
            continue
        adjusted.set(kept)

        running_lab_name = _running_lab_name_from_filename(archive_path)

        try:
            data = Data0.from_json(archive['data_json'])
        except Exception as e:
            print(f"error: cannot reconstruct data from {archive_path}: {e}", file=sys.stderr)
            continue

        try:
            net_scheme = module_rvlab.NetScheme(
                data=data,
                running_lab_name=running_lab_name,
            )
            grade = module_rvlab.Grade(net_scheme=net_scheme)
            grade._default_language = getattr(module_rvlab, 'default_language', 'en')
            # a lab that ignores its hints now counts none of those the archive recorded, and the
            # penalties of the hints are those the lab declares now
            set_hint_settings(grade, module_rvlab)
            grade._use_numerical_marks = getattr(module_rvlab, 'use_numerical_marks', params.use_numerical_marks_by_default)
            grade._maximum_mark = getattr(module_rvlab, 'maximum_mark', params.default_maximum_mark)
        except Exception as e:
            print(f"error: cannot instantiate lab objects for {archive_path}: {e}", file=sys.stderr)
            continue

        # Load answers, errors and saved files from archive
        grade._answers = dict(archive.get('answers', {}))
        grade._errors = list(archive.get('errors', []))
        grade._archived_files = dict(archive.get('files') or {})
        grade.auto_eval_count = grade._answers.get(params.auto_eval_count_keyword, 0)
        grade._exam_json = archive.get(params.exam_json_keyword)
        grade._container_engine = archive.get(params.archive_engine_keyword)    # the engine of the evaluation itself
        grade._sre_version = archive.get(params.archive_sre_version_keyword)    # the version of the evaluation itself
        grade._adjusted_parameters = kept    # written back as it was (no key for an archive without it)
        # the hints the student had taken at that evaluation: what hints_used() counts, and the
        # list written back (none for an archive without the key)
        grade._hints = hints_log.clean_entries(archive.get(params.archive_hints_keyword))
        grade._archive_hints = list(grade._hints) if params.archive_hints_keyword in archive else None

        # Load test results from archive
        cached_tests = archive.get('tests', {})
        if cached_tests:
            grade.max_step = max(step for (_, step) in cached_tests.keys())

        # Re-run grade() with the archived test results already in place.
        # We do not call run_tests() because it would re-execute tests on containers
        # (which may no longer be running) and would discard the loaded results via
        # reset_before_grade(). Instead we replicate only the grading part:
        grade.reset_before_grade()
        for (machine, step), cmd_results in cached_tests.items():
            grade._tests[(machine, step)] = dict(cmd_results)

        grade.grade()
        grade.compute_total()
        grade._mark_self_eval = grade.mark_self_eval()
        grade._mark_exo_eval = grade.mark_exo_eval()
        grade._eval_date = archive.get(params.eval_date_keyword)
        grade._re_eval_date = datetime.datetime.now().isoformat()
        # one more entry for each successive re-evaluation (the archive given may itself be the
        # output of a re-eval; read_archive gives a stored list as a tuple)
        previous = archive.get(params.archive_re_eval_sre_version_keyword)
        grade._re_eval_sre_versions = [*(previous if isinstance(previous, (list, tuple)) else ()),
                                       params.sre_version]
        # the sources of the evaluation itself and the digest of those its project was started
        # with are kept; those of this re-evaluation are one more entry, as for the versions
        grade._sources = source_ids.clean(archive.get(params.archive_sources_keyword))
        started_with = archive.get(params.archive_start_sources_keyword)
        grade._start_sources = started_with if source_ids.is_digest(started_with) else None
        again = source_ids.clean_list(archive.get(params.archive_re_eval_sources_keyword))
        if sources_now is not None:
            again.append(sources_now)
        grade._re_eval_sources = again or None

        out_name = args.prefix + Path(archive_path).name
        output_path = str(output_dir / out_name)
        try:
            grade.save_tests_on_file(output_path)
        except Exception as e:
            print(f"error: cannot save {output_path}: {e}", file=sys.stderr)
            continue

        print(f"saved: {output_path}")
        sources_told.graded(archive)
        if kept is not None:
            graded_adjusted += 1

        if update_web:
            try:
                reason = _queue_web_update(archive_path, archive, running_lab_name, output_path)
            except Exception as e:
                reason = str(e) or type(e).__name__
            if reason is None:
                queued += 1
            else:
                print(f"error: {archive_path} not queued for the web portal: {reason}", file=sys.stderr)

    for line in sources_told.lines():
        print(line, file=sys.stderr)

    if graded_adjusted:
        print(f"{graded_adjusted} archive(s) graded with the parameters adjusted at the start of their "
              f"project ({params.archive_adjusted_parameters_keyword})", file=sys.stderr)

    if update_web:
        print(f"queued for the web portal: {queued} evaluation(s) in {params.web_updates_dir}")
