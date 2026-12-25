import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path

from .. import exam_file, params
from ..utils import error_quit, user_not_allowed_before_the_end
from .pre_start_exam import projects_of_the_caller
from .eval import do_eval, evaluation_groups, evaluations_without_root
from .save_records import save_exam_records_for_project


def action_end_exam():
    exam_path = Path(params.sre_pub_dir) / params.exam_json_name
    if not exam_path.exists():
        error_quit("exam.json not found; run 'sre set-exam' first")

    try:
        exam = json.loads(exam_path.read_text())
    except (OSError, ValueError) as e:
        error_quit(f"Failed to read exam.json: {e}")
    # A student who types the command before the end would record the end of the exam, which
    # the web agent of a machine takes as its final evaluation done: refused before anything is
    # written or evaluated.
    user_not_allowed_before_the_end(exam)

    def stamp(current: dict) -> dict:
        current[params.exam_ended_at] = datetime.now().isoformat()
        return current

    try:
        if exam_file.update(stamp) is None:
            error_quit("exam.json not found; run 'sre set-exam' first")
    except exam_file.ExamFileError as e:
        error_quit(str(e))

    # (in user mode: the projects of the caller; those of the other users are evaluated by
    # their own GUI, or by a privileged call)
    running_lab_names = projects_of_the_caller()

    # (the projects left by an engine the host gave up are named and left out)
    running_lab_names = evaluations_without_root(running_lab_names)
    for group in evaluation_groups(running_lab_names):
        with ThreadPoolExecutor() as executor:
            futures = {
                executor.submit(do_eval, running_lab_name, False): running_lab_name
                for running_lab_name in group
            }
            for future in as_completed(futures):
                future.result()
                save_exam_records_for_project(futures[future], force=True)
