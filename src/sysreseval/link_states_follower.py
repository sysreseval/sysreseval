"""The states of the links of one project while its Networks tab is on the screen: what
``sre-wrapper links --follow --json`` prints, line after line."""
import json
import os
import subprocess

from PySide6.QtCore import QObject, QSocketNotifier, QTimer, Signal

from SRE import params
from sysreseval import util

GRACE_MS = 10_000           # the command goes on for this long after the tab was left
RETRY_MS = 10_000           # a command that ended by itself is run again, later each time
RETRY_MAX_MS = 300_000


class _Command:
    """The process that runs, apart from the follower: it is closed when that one is destroyed."""

    def __init__(self):
        self.process: subprocess.Popen | None = None

    def close(self, *_args):
        """Close both ends of the command, which ends on it."""
        process, self.process = self.process, None
        if process is not None:
            process.stdin.close()
            process.stdout.close()
            process.poll()      # one still ending is waited for by the next Popen of this program


class LinkStatesFollower(QObject):
    """``changed`` gives ``{machine: {interface: state} | None}`` at each change, ``None`` when the
    states are no longer followed.

    One command runs between ``start()`` and ``release()`` (``GRACE_MS`` later) or ``stop()``.  It is
    a process of root a student cannot signal: closing its standard input ends it, and so does the
    death of the GUI.  That is also why it is no ``QProcess``: one destroyed while its program runs
    kills it and waits for its end, up to thirty seconds."""

    changed = Signal(object)

    def __init__(self, running_lab_name: str, parent=None):
        super().__init__(parent)
        self._running_lab_name = running_lab_name
        self._command = _Command()
        self.destroyed.connect(self._command.close)
        self._notifier: QSocketNotifier | None = None
        self._buffer = b""
        self._failures = 0
        self._grace = self._timer(self.stop)
        self._retry = self._timer(self._launch)

    def _timer(self, slot) -> QTimer:
        timer = QTimer(self)
        timer.setSingleShot(True)
        timer.timeout.connect(slot)
        return timer

    def start(self):
        self._grace.stop()
        if self._command.process is None and not self._retry.isActive():
            self._failures = 0
            self._launch()

    def release(self):
        self._grace.start(GRACE_MS)

    def stop(self):
        self._grace.stop()
        self._retry.stop()
        if self._command.process is not None:
            self._forget()
            self.changed.emit(None)

    def _launch(self):
        cmd = [params.sre_wrapper, "links", "--follow", "--json", self._running_lab_name]
        util.log_wrapper_cmd(cmd)
        self._buffer = b""
        try:
            process = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       stderr=subprocess.DEVNULL)
        except OSError:
            self._run_again_later()
            return
        self._command.process = process
        os.set_blocking(process.stdout.fileno(), False)
        self._notifier = QSocketNotifier(process.stdout.fileno(), QSocketNotifier.Type.Read, self)
        self._notifier.activated.connect(self._on_output)

    def _forget(self):
        notifier, self._notifier = self._notifier, None
        notifier.setEnabled(False)
        notifier.deleteLater()
        self._command.close()

    def _run_again_later(self):
        self._retry.start(min(RETRY_MS * 2 ** self._failures, RETRY_MAX_MS))
        self._failures += 1

    def _on_output(self):
        process = self._command.process
        if process is None:
            return
        try:
            data = os.read(process.stdout.fileno(), 65536)
        except BlockingIOError:
            return
        except OSError:
            data = b""
        if not data:        # it ended by itself: refused, or the engine does not answer
            self._forget()
            self.changed.emit(None)
            self._run_again_later()
            return
        *lines, self._buffer = (self._buffer + data).split(b"\n")
        for line in lines[-1:]:     # only the last one counts
            try:
                states = json.loads(line)[params.link_states_keyword]
            except (ValueError, KeyError, TypeError):
                continue
            if isinstance(states, dict):
                self._failures = 0
                self.changed.emit(states)
