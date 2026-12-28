import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from .. import params
from ..params import SRE
from ..utils import log_error, user_not_allowed
from .eval import do_eval, evaluation_groups, evaluations_without_root


def action_eval_all():
    user_not_allowed()
    projects_dir = Path(params.sre_projects_dir)
    if not projects_dir.exists():
        return

    display_grades = SRE.args.display_grades

    running_lab_names = [
        d.name
        for d in sorted(projects_dir.iterdir())
        if d.is_dir() and '@@@' in d.name and (d / params.info_json_name).exists()
    ]

    # (on a host whose engines need no root: root is given up here, in the main thread)
    running_lab_names = evaluations_without_root(running_lab_names)
    # An evaluation that fails is told, the other projects are evaluated all the same, and the
    # command ends with status 1.  One that ended the command itself (`error_quit`, which has
    # printed its reason) is a failed one like another: it stops neither its group nor the next.
    failed = False
    for group in evaluation_groups(running_lab_names):
        with ThreadPoolExecutor() as executor:
            futures = {
                executor.submit(do_eval, name, multiples_evals=True, print_result=display_grades): name
                for name in group
            }
            for future in as_completed(futures):
                try:
                    future.result()
                except Exception as e:
                    failed = True
                    log_error(f"{futures[future]}: evaluation failed: {type(e).__name__}: {e}")
                except SystemExit as e:
                    if e.code not in (None, 0):
                        failed = True
                        log_error(f"{futures[future]}: evaluation failed: ended with status {e.code}")
    if failed:
        sys.exit(1)
