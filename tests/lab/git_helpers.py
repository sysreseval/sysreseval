"""The git labs run for real in a temporary directory: one directory per machine, the operations of their states and
the commands of their evaluation with the paths of the machine moved under it, the git and the python3 of the host.
Not a test module: imported by the test_git*_lab.py files of this directory."""
import base64
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from linux_admin_helpers import run, state_ops, net_scheme

HAS_GIT = shutil.which('git') is not None
PATHS_RE = re.compile(r'(?<![\w.~/-])/(root|usr/local|var/tmp|var/www|etc|srv)(?![\w-])')
BASE64_RE = re.compile(r'(?<![\w+/=])[A-Za-z0-9+/]{16,}={0,2}(?![\w+/=])')
# what sets up the network or the daemons of a real machine
SKIPPED_RE = re.compile(r'/proc/sys|/run/systemd|^\s*(ip|ifup|ifdown|ifquery|sysctl|systemctl|service)\b')
# a machine the evaluation asks after another one, in the order of its steps
VISITS = {'colleague': 'server'}
# a recursive removal and its arguments
REMOVAL_RE = re.compile(r'\brm\s+-\w*[rR]\w*\s+([^;&|\n]*)')
# the commands of a machine that need its accounts, for all of them: the accounts are the lines of its /etc/passwd, the
# owners are not kept, and ssh runs the command in the directory of the other machine, with the shell of the account
ACCOUNTS = r'''
import os, re, shutil, subprocess, sys
from pathlib import Path
BASE, ME, GIT_SHELL = Path(@base), Path(@root), @git_shell
name, args = Path(sys.argv[0]).name, sys.argv[1:]


def accounts(root):
    file = root / 'etc/passwd'
    return dict((l.split(':')[0], l.split(':')) for l in (file.read_text() if file.exists() else '').splitlines())


def save(entries):
    (ME / 'etc/passwd').write_text(''.join(':'.join(e) + '\n' for e in entries.values()))


if name in ('chown', 'chgrp'):
    sys.exit(0)
if name == 'getent':
    entry = accounts(ME).get(args[1])
    if entry:
        print(':'.join([*entry[:5], entry[5].replace(str(ME), ''), entry[6]]))
    sys.exit(0 if entry else 2)
if name in ('useradd', 'usermod'):
    entries, login = accounts(ME), args[-1]
    if (name == 'useradd') == (login in entries):
        sys.exit(9)
    entry = entries.setdefault(login, [login, 'x', '1001', '1001', '', f'{ME}/home/{login}', '/bin/sh'])
    for option, place in (('-d', 5), ('-s', 6)):
        if option in args:
            entry[place] = args[args.index(option) + 1]
    if '-m' in args:
        Path(entry[5]).mkdir(parents=True, exist_ok=True)
    save(entries)
if name == 'userdel':
    entries = accounts(ME)
    entries.pop(args[-1], None)
    save(entries)
if name == 'sudo':
    entry = accounts(ME)[args[args.index('-u') + 1]]
    os.execvpe(args[2], args[2:], dict(os.environ, HOME=entry[5], USER=entry[0]))
if name == 'ssh':
    key, words = Path(os.environ['HOME'], '.ssh/id_ed25519'), []
    while args:
        word = args.pop(0)
        if word in ('-i', '-o', '-F', '-p'):
            value = args.pop(0)
            key = Path(value) if word == '-i' else key
        else:
            words.append(word)
    login, host = words[0].split('@')
    entry = accounts(BASE / host).get(login)
    allowed = Path(entry[5], '.ssh/authorized_keys') if entry else None
    public = Path(f'{key}.pub').read_text().split()[1]
    if not entry or not allowed.exists() or public not in allowed.read_text().split():
        sys.exit(f'{words[0]}: Permission denied (publickey).')
    command = re.sub(rf'{re.escape(str(BASE))}/\w+/', f'{BASE / host}/', ' '.join(words[1:]))
    command = command.replace("'/srv/", f"'{BASE / host}/srv/")
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    env.update(HOME=entry[5], USER=login, PATH=os.environ['PATH'].replace(str(ME), str(BASE / host)),
               GIT_CONFIG_SYSTEM=f'{BASE / host}/etc/gitconfig')
    shell = GIT_SHELL if entry[6].endswith('git-shell') else entry[6]
    sys.exit(subprocess.run([shell, *(['-c', command] if command else [])], env=env, cwd=entry[5]).returncode)
'''


class Machines:
    """The machines of one project.  ``state(name)`` applies a state, ``bash(machine, script)`` types a script,
    ``grade(answers)`` evaluates."""

    def __init__(self, lab, file_name, tmp_path, data=None):
        self.lab, self.file_name, self.base = lab, file_name, Path(tmp_path).resolve()
        self.data = data or lab.Data.generate()
        self.roots = {}
        for machine in lab.MACHINES:
            root = self.base / machine
            for directory in ('root', 'usr/local/sbin', 'usr/local/bin', 'usr/local/share', 'var/tmp', 'var/www',
                              'etc/ssh', 'srv', 'tmp', 'bin'):
                (root / directory).mkdir(parents=True)
            self.roots[machine] = root
            git = shutil.which('git')
            self._program(root / 'bin' / 'git', f'export GIT_CONFIG_SYSTEM={root}/etc/gitconfig\nexec {git} "$@"\n')
            self._program(root / 'bin' / 'python3', f'exec {sys.executable} "$@"\n')
            git_shell = shutil.which('git-shell') or os.path.join(
                subprocess.run([git, '--exec-path'], capture_output=True, text=True).stdout.strip(), 'git-shell')
            source = ACCOUNTS.replace('@base', repr(str(self.base))).replace('@root', repr(str(root))).replace(
                '@git_shell', repr(git_shell))
            for name in ('chown', 'chgrp', 'getent', 'useradd', 'usermod', 'userdel', 'sudo', 'ssh'):
                (root / 'bin' / name).write_text(f'#!{sys.executable} -IS\n{source}')
                (root / 'bin' / name).chmod(0o755)
            # ssh-keygen -A makes the keys of the host it runs on
            self._program(root / 'bin' / 'ssh-keygen', '[ "$1" != -A ] || exit 0\n'
                                                       f'exec {shutil.which("ssh-keygen")} "$@"\n')
            if sys.platform == 'darwin':        # sed -i of the BSDs wants a suffix
                self._program(root / 'bin' / 'sed', 'if [ "$1" = -i ]; then shift; exec /usr/bin/sed -i "" "$@"; fi\n'
                                                    'exec /usr/bin/sed "$@"\n')

    @staticmethod
    def _program(path, text):
        path.write_text('#!/bin/sh\n' + text)
        path.chmod(0o755)

    def moved(self, machine, text):
        """*text* with the paths of the machine under its directory, inside its base64 words too."""
        root = str(self.roots[machine])

        def inside(match):
            try:
                plain = base64.b64decode(match[0], validate=True).decode()
            except ValueError:
                return match[0]
            return base64.b64encode(PATHS_RE.sub(rf'{root}/\1', plain).encode()).decode()

        return PATHS_RE.sub(rf'{root}/\1', BASE64_RE.sub(inside, text))

    def environment(self, machine):
        root = self.roots[machine]
        # EMAIL: the address git makes up by itself on a machine of a lab, which it refuses to do on some hosts
        return {'EMAIL': 'root@localhost', 'HOME': f'{root}/root',
                'PATH': f'{root}/bin:{root}/usr/local/bin:{os.environ["PATH"]}', 'LC_ALL': 'C.UTF-8',
                'TMPDIR': f'{root}/tmp', 'USER': 'root', 'GIT_CEILING_DIRECTORIES': str(self.base)}

    def checked(self, machine, command):
        """The command as it is run, refused when a recursive removal names anything but a path of the machine."""
        command = self.moved(machine, command)
        plain = [command]
        for word in BASE64_RE.findall(command):
            try:
                plain.append(base64.b64decode(word, validate=True).decode())
            except ValueError:
                pass
        for text in plain:
            for arguments in REMOVAL_RE.findall(text):
                for word in arguments.split():
                    assert word.startswith(f'{self.roots[machine]}/') and '..' not in word, f'{machine}: rm {arguments}'
        return command

    def shell(self, machine, command, program='sh'):
        """(output, status) of a command typed on a machine."""
        result = subprocess.run([program, '-c', self.checked(machine, command)], env=self.environment(machine),
                                cwd=self.roots[machine] / 'root', stdin=subprocess.DEVNULL, capture_output=True,
                                text=True, timeout=120)
        self.stderr = result.stderr
        return result.stdout, result.returncode

    def bash(self, machine, script):
        """Types a script, which must succeed line after line."""
        output, status = self.shell(machine, 'set -e\n' + script, 'bash')
        assert status == 0, f'{machine}: status {status}\n{script}\n{output}\n{self.stderr}'
        return output

    def _apply(self, machine, ops):
        root = self.roots[machine]
        for op in ops:
            if type(op).__name__ == '_FileOp':
                path = Path(str(root) + op.filename)
                path.parent.mkdir(parents=True, exist_ok=True)
                content = op.content if isinstance(op.content, str) else op.content.decode()
                if not op.filename.endswith('.py'):
                    # the owner of a repository is an account of the machine
                    content = re.sub(r'"owner": "\w+:\w+"', '"owner": null', PATHS_RE.sub(rf'{root}/\1', content))
                path.write_text(content)
                path.chmod(op.permissions)
            elif not SKIPPED_RE.search(str(op)):
                output, status = self.shell(machine, str(op))
                assert status == 0, f'{machine}: {op}\n{output}\n{self.stderr}'

    def state(self, name, machines=None):
        ns = net_scheme(self.lab, self.file_name, self.data)
        steps = {}
        for (step, machine), ops in state_ops(ns, name).items():
            if machines is None or machine in machines:
                steps.setdefault(step, {})[machine] = ops
        for step in sorted(steps):
            with ThreadPoolExecutor(4) as pool:
                list(pool.map(lambda item: self._apply(*item), steps[step].items()))

    def grade(self, answers=None, machines=None):
        """The evaluation; *answers* = {question hash: answer}, *machines*: the others do not answer.  The machines are
        asked at the same time, as sre does, but those the evaluation visits one after the other (VISITS)."""
        asked, seen = {}, {}

        def note(machine, command):
            asked.setdefault(VISITS.get(machine, machine), {})[(machine, command)] = None

        def ask(commands):
            for machine, command in commands:
                if machines is None or machine in machines:
                    output, status = self.shell(machine, command)
                    output = output.replace(str(self.roots[machine]) + '/', '/')
                    # the owner of the files is whoever runs the tests: the one the machine would have
                    owner = 'git' if machine in ('hub', 'server') else 'root'
                    seen[(machine, command)] = re.sub(r'"owner": "[^"]*"', f'"owner": "{owner}"', output), status

        run(self.lab, self.file_name, self.data, answers or {}, note)
        with ThreadPoolExecutor(4) as pool:
            list(pool.map(ask, asked.values()))
        return run(self.lab, self.file_name, self.data, answers or {},
                   lambda machine, command: seen.get((machine, command), ('', 1)))

    def path(self, machine, name):
        return Path(str(self.roots[machine]) + name)

    def remove(self, machine, name):
        """Removes one directory of a machine: in Python, on a path checked to be in the temporary directory, so that
        no test types a recursive removal in a shell of the host."""
        path = self.path(machine, name).resolve()
        assert name.strip('/') and self.roots[machine] in path.parents, path
        shutil.rmtree(path)


def points(grade):
    """{element: points}, the elements that got nothing left out."""
    return {str(e.title): e.grade for e in grade.get_grade_list() if e.grade}


def fences(text):
    """The contents of the fenced blocks of a text."""
    return re.findall(r'^```[a-z]*\n(.*?)^```$', text, flags=re.S | re.M)


def maxima(grade, part=None):
    return {str(e.title): e.max_grade for e in grade.get_grade_list() if part in (None, str(e.grade_part))}
