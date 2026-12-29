"""What a lab does in the guest of a machine (lib/uml.py), read by the tests as if it were done on the machine itself:
the commands and the files of the states, the commands of the grader."""
import base64
import re
import shlex
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'lib'))

import uml  # noqa: E402

_SCRIPT_RE = re.compile(rf'echo (\S+) \| {re.escape(uml.TOOL_PATH)} run ')
_WRITE_RE = re.compile(r'mkdir -p \S+\necho (\S*) \| base64 -d > (\S+)\nchmod (\d+) \2\nchown (\S+) \2\n')


def script(command):
    """The bash script a command of the machine runs in its guest, or None."""
    found = _SCRIPT_RE.match(command)
    return base64.b64decode(found[1]).decode() if found else None


def plain(command):
    """The shell command a command of the machine runs in its guest; *command* itself when it is for the machine."""
    words = shlex.split(command) if command.startswith(f'{uml.TOOL_PATH} run ') else []
    return words[2] if len(words) == 3 else command


def graded(command):
    """The command of the grader as the lab wrote it (``podman_helpers.host_test()`` goes to / first)."""
    return plain(command).removeprefix('cd /; ')


def done(ops):
    """(the commands, the files {path: (content, mode, owner)}) of these operations of one machine, in their order; of a
    script, the lines that write no file."""
    commands, files = [], {}
    for op in ops:
        if hasattr(op, 'filename'):
            files[op.filename] = (op.content.decode(), op.permissions, op.owner)
            continue
        text = script(op)
        if text is None:
            commands.append(plain(op))
            continue
        for found in _WRITE_RE.finditer(text):
            files[found[2]] = (base64.b64decode(found[1]).decode(), int(found[3], 8), found[4])
        commands += [line for line in _WRITE_RE.sub('', text).splitlines() if line]
    return commands, files
