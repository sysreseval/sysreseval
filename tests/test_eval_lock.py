"""The lock of the evaluations of a project (`SRE/command/eval.py`): one evaluation at a time,
whatever the number of those that wait for it.  The limit of self-evaluations in an exam counts
on it: what is read under the lock does not change before the lock is released."""
import threading
import time

from SRE.command import eval as eval_cmd


def test_never_two_at_once(tmp_path):
    """Many callers, each letting the next one in as it leaves: the file of the lock is removed
    at the end of each, and who waited for the removed file must not go in with who made the
    new one."""
    path = tmp_path / 'eval_in_progress'
    inside, most, guard = 0, 0, threading.Lock()

    def evaluate():
        nonlocal inside, most
        for _ in range(60):
            fd = eval_cmd._acquire_eval_lock(path)
            try:
                with guard:
                    inside += 1
                    most = max(most, inside)
                time.sleep(0.0003)
                with guard:
                    inside -= 1
            finally:
                eval_cmd._release_eval_lock(fd, path)

    threads = [threading.Thread(target=evaluate) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert most == 1
    assert not path.exists()


def test_the_lock_says_who_holds_it(tmp_path):
    """The pid in the file: what the web agent reads to find the evaluation that runs."""
    import os
    path = tmp_path / 'eval_in_progress'
    path.write_text('123456789 of a process that is gone')
    fd = eval_cmd._acquire_eval_lock(path)
    assert path.read_text() == str(os.getpid())
    eval_cmd._release_eval_lock(fd, path)
    assert not path.exists()
