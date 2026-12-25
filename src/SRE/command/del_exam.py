from .. import exam_file
from ..utils import error_quit, user_not_allowed
from ..wipe import wipe


def action_del_exam():
    user_not_allowed()
    # removed under the lock of its writers: a command of the GUI that is recording a time in
    # the file does not write it back
    try:
        if not exam_file.remove():
            return
    except exam_file.ExamFileError as e:
        error_quit(str(e))
    wipe()
