import json
import sys

from .. import params
from .. import adjust_parameters
from .. import hint_penalties
from .. import hints as hints_log
from .. import source_ids
from ..common import GradeElement
from ..lib_sre import Data0
from ..params import SRE
from ..utils import user_not_allowed, set_hint_settings, archives_named, sources_of_lab
from .re_eval import _load_srelab, _read_archive, _running_lab_name_from_filename


def _compare_and_print(archive_path, old_list, new_list, old_total, new_total, old_max, new_max):
    old_by_title = {e.title: e for e in old_list}
    new_by_title = {e.title: e for e in new_list}

    differences = []

    for title in old_by_title:
        if title not in new_by_title:
            differences.append(f"  - grade element removed: '{title}'")

    for title in new_by_title:
        if title not in old_by_title:
            differences.append(f"  - grade element added: '{title}'")

    for title in old_by_title:
        if title not in new_by_title:
            continue
        old_e = old_by_title[title]
        new_e = new_by_title[title]
        if old_e.grade != new_e.grade:
            differences.append(f"  - '{title}': grade {old_e.grade} → {new_e.grade}")
        if old_e.max_grade != new_e.max_grade:
            differences.append(f"  - '{title}': max_grade {old_e.max_grade} → {new_e.max_grade}")
        if old_e.bonus != new_e.bonus:
            differences.append(f"  - '{title}': bonus {old_e.bonus} → {new_e.bonus}")
        # what the hints removed from the grade (exo-eval, as the totals compared below)
        old_removed = hint_penalties.removed(old_e.hint_penalty, params.EXO_EVAL_SCOPE)
        new_removed = hint_penalties.removed(new_e.hint_penalty, params.EXO_EVAL_SCOPE)
        if old_removed != new_removed:
            differences.append(f"  - '{title}': hint penalty {old_removed} → {new_removed}")

    if old_total != new_total:
        differences.append(f"  - total_grade: {old_total} → {new_total}")
    if old_max != new_max:
        differences.append(f"  - total_max: {old_max} → {new_max}")

    if differences:
        print(f"{archive_path}: DIFFERS")
        for d in differences:
            print(d)
    else:
        print(f"{archive_path}: identical")
    return bool(differences)


def _sources_line(then: dict | None, now: dict | None, differs: bool) -> str | None:
    """What to tell of the sources under the verdict of an archive: those that gave the grade
    it stores (*then*) against those it was just graded with (*now*).  A line when they are
    not the same, naming what changed, and when they are the same while the grades differ
    (the difference then comes from elsewhere); ``None`` when there is nothing to tell, and
    for an archive that records no sources."""
    if then is None or now is None:
        return None
    changed = source_ids.changes(then, now)
    if changed:
        return (f"  sources: {then[params.sources_digest_keyword]} → {now[params.sources_digest_keyword]} "
                f"({', '.join(changed)})")
    if differs:
        return f"  sources: the same as those that gave the stored grade ({now[params.sources_digest_keyword]})"
    return None


def action_check_eval():
    user_not_allowed()
    args = SRE.args

    # a pack (the archives of a closed project in one file) stands for every archive it holds
    for archive_path in (str(path) for arg in args.files for path in archives_named(arg)):
        try:
            archive = _read_archive(archive_path)
        except Exception as e:
            print(f"error: cannot read {archive_path}: {e}", file=sys.stderr)
            continue

        # Determine srelab path before importing the module.
        # Data0.from_json requires the srelab module to be loaded first (registry lookup),
        # so extract __current_srelab_file directly from the raw JSON when -s is not given.
        if args.srelab:
            srelab_path = args.srelab
        else:
            try:
                raw = json.loads(archive['data_json'])
            except Exception as e:
                print(f"error: cannot parse data_json from {archive_path}: {e}", file=sys.stderr)
                continue
            srelab_path = raw.get('data', {}).get('__current_srelab_file')
            if not srelab_path:
                print(f"error: no srelab path in archive and -s not given: {archive_path}", file=sys.stderr)
                continue

        try:
            module_rvlab, _ = _load_srelab(srelab_path)
        except SystemExit:
            raise
        except Exception as e:
            print(f"error: cannot load srelab '{srelab_path}': {e}", file=sys.stderr)
            continue

        # the parameters the script of the lab adjusted for the project of the archive: the
        # module, loaded for this archive alone, grades with them, as the evaluation did
        try:
            adjust_parameters.apply(module_rvlab, adjust_parameters.of_archive(archive))
        except adjust_parameters.AdjustError as e:
            print(f"error: {archive_path}: {e}", file=sys.stderr)
            continue

        try:
            data = Data0.from_json(archive['data_json'])
        except Exception as e:
            print(f"error: cannot reconstruct data from {archive_path}: {e}", file=sys.stderr)
            continue

        running_lab_name = _running_lab_name_from_filename(archive_path)

        try:
            net_scheme = module_rvlab.NetScheme(data=data, running_lab_name=running_lab_name)
            grade = module_rvlab.Grade(net_scheme=net_scheme)
            grade._default_language = getattr(module_rvlab, 'default_language', 'en')
            set_hint_settings(grade, module_rvlab)
        except Exception as e:
            print(f"error: cannot instantiate lab objects for {archive_path}: {e}", file=sys.stderr)
            continue

        grade._answers = dict(archive.get('answers', {}))
        grade._errors = list(archive.get('errors', []))
        grade._archived_files = dict(archive.get('files') or {})
        grade.auto_eval_count = grade._answers.get(params.auto_eval_count_keyword, 0)
        grade._hints = hints_log.clean_entries(archive.get(params.archive_hints_keyword))

        cached_tests = archive.get('tests', {})
        grade.reset_before_grade()
        if cached_tests:
            grade.max_step = max(step for (_, step) in cached_tests.keys())
        for (machine, step), cmd_results in cached_tests.items():
            grade._tests[(machine, step)] = dict(cmd_results)

        try:
            grade.grade()
            grade.compute_total()
        except Exception as e:
            print(f"error: grading failed for {archive_path}: {e}", file=sys.stderr)
            continue

        old_list = [GradeElement.from_dict(dict(e)) for e in archive.get('grade_list', [])]
        new_list = grade._grade_list
        old_total = archive.get('total_grade_exo_eval', archive.get('total_grade', 0))
        old_max = archive.get('total_max_exo_eval', archive.get('total_max', 0))
        new_total = grade._total_grade_exo_eval
        new_max = grade._total_max_exo_eval

        differs = _compare_and_print(archive_path, old_list, new_list, old_total, new_total, old_max, new_max)
        line = _sources_line(source_ids.graded_with(archive), sources_of_lab(module_rvlab), differs)
        if line is not None:
            print(line)
