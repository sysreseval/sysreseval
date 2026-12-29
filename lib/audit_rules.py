"""The Linux audit: what a set of rules records, and logs written as the kernel writes them.

Two halves, both without a machine:

- **reading rules**: :func:`parse_rules` takes the text of ``auditctl -l`` or of the files of ``/etc/audit/rules.d`` and gives
  a :class:`RuleSet`; :meth:`RuleSet.keys` says under which keys the kernel would record an :class:`Event`, and
  :meth:`RuleSet.records` whether it would.  A lab grades **what is recorded**, not the text of the rules: there are many
  right ways to write one::

      rules = parse_rules(output_of_auditctl_l)
      human = Event("openat", path="/srv/pay/may.csv", perm="r", auid=1003, uid=1003)
      daemon = Event("openat", path="/srv/pay/may.csv", perm="r", auid=UNSET, uid=998)
      ok = "pay" in rules.keys(human) and not rules.records(daemon)

  :func:`rules_cmd` prints the rules in the kernel, those of the files and the settings of auditd in one go
  (:func:`parse_auditd_conf` reads the last).

- **writing a log**: :class:`AuditLog` makes the raw records of ``/var/log/audit/audit.log`` (logins, failed logins, ``sudo``,
  programs run, files opened) that ``ausearch -if`` and ``aureport -if`` read: the evidence of a night that never was.

Facts measured with audit 4.0.2 and a 6.12 kernel (Debian 13): ``auditctl -l`` prints ``unset`` as ``-1``, spells a watch
``-w PATH -p wa -k KEY`` as it was typed and adds ``-S`` with the list of the system calls to a rule with ``perm=``; the
first rule that matches decides, a ``never`` included; ``auid`` stays the account that logged in through ``sudo`` and ``su``;
``augenrules`` writes ``-D``, ``-b`` and ``-f`` first and ``-e`` last, whatever the file they are in.
"""
import re
import shlex
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

UNSET = 4294967295                      # the auid of what no login started: the services
ARCH_64 = "c000003e"
STATE_FILE = "/run/auditd.state"        # what "auditctl --signal state" has auditd write

# ---------------------------------------------------------------------------
# rules
# ---------------------------------------------------------------------------

_COMPARISON = re.compile(r"^([a-z0-9_]+?)(!=|>=|<=|&=|=|>|<|&)(.*)$")
_IDS = {"auid", "loginuid", "uid", "euid", "suid", "fsuid", "gid", "egid", "sgid", "fsgid", "obj_uid", "obj_gid"}
_LISTS = {"exit", "entry", "task", "user", "exclude", "filesystem", "io_uring"}


@dataclass(frozen=True)
class Event:
    """One system call, as the rules see it: *perm* is what it does to *path* among ``r``, ``w``, ``x``, ``a`` (attributes);
    *euid* is *uid* when it is not given; *exe* the program that makes the call (the new one for an ``execve``)."""
    syscall: str
    path: str = ""
    perm: str = ""
    auid: int = UNSET
    uid: int = 0
    euid: Optional[int] = None
    exe: str = ""
    success: bool = True

    def value(self, name: str):
        """The value of a field of a rule, or None when this event has none that we know."""
        euid = self.uid if self.euid is None else self.euid
        return {"auid": self.auid, "loginuid": self.auid, "uid": self.uid, "euid": euid, "suid": euid, "fsuid": euid,
                "exe": self.exe or None, "success": int(self.success)}.get(name)


@dataclass
class Rule:
    """One rule: ``-w`` is read as the rule of the list *exit* that it stands for."""
    action: str                                             # always, never
    filter: str                                             # exit, task...
    syscalls: Optional[frozenset] = None                    # None: every one
    fields: List[Tuple[str, str, str]] = field(default_factory=list)
    keys: Tuple[str, ...] = ()
    text: str = ""

    def matches(self, event: Event, ids: Dict[str, int]) -> bool:
        if self.filter not in ("exit", "entry") or (self.syscalls is not None and event.syscall not in self.syscalls):
            return False
        return all(_field_matches(event, name, comparison, value, ids) for name, comparison, value in self.fields)


def _number(value: str, name: str, ids: Dict[str, int]) -> Optional[int]:
    if value in ("unset", "-1"):
        return UNSET
    if name in _IDS and value in ids:
        return ids[value]
    if name in ("success",):
        return {"yes": 1, "no": 0, "1": 1, "0": 0}.get(value)
    try:
        return int(value, 0)
    except ValueError:
        return None


def _field_matches(event: Event, name: str, comparison: str, value: str, ids: Dict[str, int]) -> bool:
    if name == "arch":
        same = value in ("b64", "x86_64", ARCH_64, "0x" + ARCH_64)
        return same if comparison == "=" else not same
    if name == "perm":
        return bool(set(value) & set(event.perm))
    if name in ("path", "dir", "watch"):
        inside = event.path == value or (name != "path" and event.path.startswith(value.rstrip("/") + "/"))
        return inside if comparison == "=" else not inside
    if name == "-C":                                        # two fields compared with each other
        first, second = value.split(" ")
        pair = event.value(first), event.value(second)
        return None not in pair and ((pair[0] == pair[1]) == (comparison == "="))
    own = event.value(name)
    if name == "exe":
        return own is not None and ((own == value) == (comparison == "="))
    other = _number(value, name, ids)
    if own is None or other is None:                        # a field that we do not model: never taken for granted
        return False
    return {"=": own == other, "!=": own != other, ">": own > other, "<": own < other, ">=": own >= other,
            "<=": own <= other, "&": bool(own & other), "&=": (own & other) == other}[comparison]


@dataclass
class RuleSet:
    """Rules in their order, with ``-e`` (*enabled*: 2 = locked until the next boot) when it was given."""
    rules: List[Rule] = field(default_factory=list)
    enabled: Optional[int] = None
    bad_lines: List[str] = field(default_factory=list)
    ids: Dict[str, int] = field(default_factory=dict)

    def match(self, event: Event) -> Optional[Rule]:
        """The rule that decides for this event: the first one that matches; None when there is none."""
        if any(rule.filter == "task" and rule.action == "never" and not rule.fields for rule in self.rules):
            return None                                     # "-a never,task": no process is followed at all
        return next((rule for rule in self.rules if rule.matches(event, self.ids)), None)

    def records(self, event: Event) -> bool:
        rule = self.match(event)
        return rule is not None and rule.action == "always"

    def keys(self, event: Event) -> Tuple[str, ...]:
        """The keys under which the event is recorded; nothing when it is not."""
        rule = self.match(event)
        return rule.keys if rule is not None and rule.action == "always" else ()


def _parse_rule(words: List[str], text: str) -> Optional[Rule]:
    """The rule of one line; None for a line that is no rule; ValueError when auditctl would refuse it."""
    action = where = None
    syscalls, fields, keys, watch, perms = set(), [], [], None, None
    every = False
    i = 0
    while i < len(words):
        word = words[i]
        if word not in ("-a", "-A", "-S", "-F", "-C", "-w", "-p", "-k"):
            raise ValueError(f"unknown option {word}")
        if i + 1 >= len(words):
            raise ValueError(f"{word} without a value")
        value = words[i + 1]
        i += 2
        if word in ("-a", "-A"):
            parts = value.split(",")
            if len(parts) != 2:
                raise ValueError(f"bad list {value}")
            action = next((p for p in parts if p in ("always", "never")), None)
            where = next((p for p in parts if p in _LISTS), None)
            if action is None or where is None:
                raise ValueError(f"bad list {value}")
        elif word == "-S":
            names = value.split(",")
            every = every or "all" in names
            syscalls.update(names)
        elif word in ("-F", "-C"):
            found = _COMPARISON.match(value)
            if not found:
                raise ValueError(f"bad field {value}")
            name, comparison, other = found.groups()
            if word == "-C":
                fields.append(("-C", comparison, f"{name} {other}"))
            elif name == "key":
                keys.append(other)
            else:
                fields.append((name, comparison, other))
        elif word == "-w":
            watch = value
        elif word == "-p":
            perms = value
        else:
            keys.append(value)
    if watch is not None:
        fields = [("watch", "=", watch.rstrip("/") or "/"), ("perm", "=", perms or "rwxa"), *fields]
        action, where = "always", "exit"
    if action is None:
        return None
    return Rule(action, where, None if every or not syscalls else frozenset(syscalls), fields, tuple(keys), text)


def parse_rules(text: Optional[str], ids: Optional[Dict[str, int]] = None, merged: bool = False) -> RuleSet:
    """The rules of ``auditctl -l`` or of a file of rules, in the order in which the kernel tries them (``-A`` puts one first,
    ``-D`` throws away those before it).  *merged*: the files of ``/etc/audit/rules.d`` one after another, as ``augenrules``
    puts them together: ``-D`` goes to the beginning wherever it was.  *ids* gives the numbers of the accounts that the rules
    may name."""
    result = RuleSet(ids={"root": 0, **(ids or {})})
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line == "No rules":
            continue
        try:
            words = shlex.split(line)
        except ValueError:
            result.bad_lines.append(line)
            continue
        if words[0] == "-D":
            if not merged:
                result.rules.clear()
        elif words[0] == "-e" and len(words) == 2 and words[1].isdigit():
            result.enabled = int(words[1])
        elif words[0] in ("-a", "-A", "-w", "-S", "-F", "-k", "-p", "-C"):
            try:
                rule = _parse_rule(words, line)
            except ValueError:
                rule = None
            if rule is None:
                result.bad_lines.append(line)
            elif "-A" in words:
                result.rules.insert(0, rule)
            else:
                result.rules.append(rule)
        # the rest (-b, -f, -r, --backlog_wait_time...) sets the kernel up and records nothing
    return result


def rules_cmds() -> Dict[str, str]:
    """The commands (for ``sysadmin.marked_cmd()``) that show the rules in the kernel (``loaded``), whether they are locked
    (``status``), the files in the order of ``augenrules`` (``files``) and the settings of auditd, in its file (``conf``)
    and in its memory (``live``)."""
    return {
        "loaded": "auditctl -l",
        "status": "auditctl -s",
        "files": "for f in $(ls -1v /etc/audit/rules.d 2>/dev/null | grep '\\.rules$'); do cat /etc/audit/rules.d/$f; echo; done",
        "conf": "cat /etc/audit/auditd.conf",
        "live": f"rm -f {STATE_FILE}; auditctl --signal state > /dev/null 2>&1; "
                f"for i in 1 2 3 4 5 6 7 8 9 10; do [ -s {STATE_FILE} ] && break; sleep 0.1; done; cat {STATE_FILE}",
    }


def parse_auditd_conf(text: Optional[str]) -> Dict[str, str]:
    """``auditd.conf`` as ``{name: value}``, both in lower case; the last line of a name counts."""
    result = {}
    for line in (text or "").splitlines():
        name, equal, value = line.partition("=")
        if equal and not line.lstrip().startswith("#"):
            result[name.strip().lower()] = value.strip().lower()
    return result


def parse_status(text: Optional[str]) -> Dict[str, str]:
    """The first value of each line of ``auditctl -s`` (``enabled 2``) or of the state of auditd (``max log size = 8192 KB``)."""
    result = {}
    for line in (text or "").splitlines():
        name, equal, value = line.partition("=") if "=" in line else line.strip().partition(" ")
        if name.strip() and value.split():
            result.setdefault(name.strip(), value.split()[0])
    return result


# ---------------------------------------------------------------------------
# a log
# ---------------------------------------------------------------------------

SYSCALLS = {"openat": 257, "execve": 59, "rename": 82, "unlinkat": 263, "fchmodat": 268, "chmod": 90}
SSHD = "/usr/lib/openssh/sshd-session"
_O_WRITE, _O_APPEND = 0x241, 0x441       # O_WRONLY|O_CREAT, and O_TRUNC or O_APPEND


def _text(value: str) -> str:
    """A string of a record: quoted, or in hexadecimal when it holds a blank, a quote or a control character."""
    if re.fullmatch(r"[\x21\x23-\x7e]+", value):
        return f'"{value}"'
    return value.encode().hex().upper()


@dataclass
class Session:
    """A login of the log: what its commands carry."""
    account: str
    auid: int
    number: int
    address: str
    terminal: str
    shell_pid: int


class AuditLog:
    """The records of a machine, in the order of their times.  *ids* gives the number of each account; *rng* the pids and the
    addresses in memory (the same generator state gives the same log).  Each method takes the time in seconds and returns
    the time after it, so that a story reads from top to bottom."""

    def __init__(self, ids: Dict[str, int], rng, serial: int = 100, pid: int = 700):
        self.ids = {"root": 0, **ids}
        self.rng = rng
        self._first = serial
        self._pid = pid
        self._session = rng.randint(3, 9)
        self._terminal = 0
        self._events: List[Tuple[float, int, List[Tuple[str, str]]]] = []

    # -- pieces ---------------------------------------------------------------

    def _new_pid(self) -> int:
        self._pid += self.rng.randint(1, 9)
        return self._pid

    def _event(self, when: float, records: Sequence[Tuple[str, str]]) -> None:
        self._events.append((round(when, 3), len(self._events), list(records)))

    def _user_message(self, when: float, kind: str, pid: int, uid: int, auid: int, session: int, what: str) -> None:
        self._event(when, [(kind, f"pid={pid} uid={uid} auid={auid} ses={session} subj=unconfined msg='{what}'")])

    # -- what happens -----------------------------------------------------------

    def failed_login(self, when: float, account: str, address: str) -> float:
        """A wrong password over ssh; the account may not exist."""
        pid = self._new_pid()
        name = "acct=" + _text(account if account in self.ids else "(invalid user)")
        rest = f'exe="{SSHD}" hostname={address} addr={address} terminal=ssh res=failed'
        self._user_message(when, "USER_AUTH", pid, 0, UNSET, UNSET, f"op=PAM:authentication grantors=? {name} {rest}")
        self._user_message(when + 1.8, "USER_LOGIN", pid, 0, UNSET, UNSET, f"op=login {name} {rest}")
        return when + 2.2

    def login(self, when: float, account: str, address: str) -> Tuple[float, Session]:
        """A login over ssh that succeeds, with its terminal."""
        pid, auid = self._new_pid(), self.ids[account]
        self._session += 1
        session = Session(account, auid, self._session, address, f"pts/{self._terminal % 4}", 0)
        self._terminal += 1
        rest = f'exe="{SSHD}" hostname={address} addr={address} terminal=ssh res=success'
        self._user_message(when, "USER_AUTH", pid, 0, UNSET, UNSET,
                           f'op=PAM:authentication grantors=pam_unix acct="{account}" {rest}')
        self._user_message(when + .01, "USER_ACCT", pid, 0, UNSET, UNSET,
                           f'op=PAM:accounting grantors=pam_permit acct="{account}" {rest}')
        self._user_message(when + .02, "CRED_ACQ", pid, 0, UNSET, UNSET,
                           f'op=PAM:setcred grantors=pam_permit acct="{account}" {rest}')
        self._event(when + .03, [("LOGIN", f"pid={pid} uid=0 subj=unconfined old-auid={UNSET} auid={auid} tty=(none) "
                                           f"old-ses={UNSET} ses={session.number} res=1")])
        self._user_message(when + .06, "USER_START", pid, 0, auid, session.number,
                           f'op=PAM:session_open grantors=pam_loginuid,pam_permit,pam_unix acct="{account}" {rest}')
        self._user_message(when + .08, "USER_LOGIN", pid, 0, auid, session.number,
                           f'op=login id={auid} exe="{SSHD}" hostname={address} addr={address} '
                           f'terminal=/dev/{session.terminal} res=success')
        session.shell_pid = self._new_pid()
        return when + .5, session

    def logout(self, when: float, session: Session) -> float:
        self._user_message(when, "USER_END", session.shell_pid - 1, 0, session.auid, session.number,
                           f'op=PAM:session_close grantors=pam_loginuid,pam_permit,pam_unix acct="{session.account}" '
                           f'exe="{SSHD}" hostname={session.address} addr={session.address} terminal=ssh res=success')
        return when + .2

    def _syscall(self, when: float, session: Session, syscall: str, exe: str, comm: str, euid: int, key: str, uid: int,
                 success: bool, result: int, a2: int, paths: Sequence[Tuple[str, str]], command: Sequence[str],
                 cwd: str, pid: int, parent: int) -> None:
        a = [f"{self.rng.getrandbits(36) | 1 << 38:x}" for _ in range(3)]
        first, last = ("ffffffffffffff9c", "1b6") if syscall.endswith("at") else (a[0], "8")
        ids = f"auid={session.auid} uid={uid} gid={uid} euid={euid} suid={euid} fsuid={euid} egid={uid} sgid={uid} fsgid={uid}"
        records = [("SYSCALL", f"arch={ARCH_64} syscall={SYSCALLS[syscall]} success={'yes' if success else 'no'} exit={result} "
                               f"a0={first} a1={a[1]} a2={a2:x} a3={last} items={len(paths)} ppid={parent} pid={pid} {ids} "
                               f"tty={session.terminal.replace('/', '')} ses={session.number} comm={_text(comm[:15])} "
                               f"exe={_text(exe)} subj=unconfined key={_text(key)}")]
        if syscall == "execve":
            words = " ".join(f"a{i}={_text(word)}" for i, word in enumerate(command))
            records.append(("EXECVE", f"argc={len(command)} {words}"))
        records.append(("CWD", f"cwd={_text(cwd)}"))
        for item, (path, kind) in enumerate(paths):
            mode = "040755" if kind == "PARENT" else "0100755" if syscall == "execve" else "0100644"
            mode = "0104755" if syscall == "execve" and item == 0 and uid != euid else mode
            records.append(("PATH", f"item={item} name={_text(path)} inode={self.rng.randint(4000, 90000)} dev=fe:01 mode={mode} "
                                    f"ouid=0 ogid=0 rdev=00:00 nametype={kind} cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0"))
        records.append(("PROCTITLE", "proctitle=" + ("\0".join(command)[:128].encode().hex().upper() if len(command) > 1
                                                     else _text(command[0]))))
        self._event(when, records)

    def run(self, when: float, session: Session, exe: str, command: Sequence[str], root: bool = False, key: str = "programs",
            setuid: bool = False, cwd: str = "", writes: Iterable[str] = (), write_key: str = "files") -> float:
        """A program that runs: the account's own, or root's (*root*: after ``sudo``; *setuid*: the program itself gives the
        rights of root).  *writes*: the files that it then opens to write, each with the key *write_key*."""
        pid = self._new_pid()
        uid = 0 if root and not setuid else session.auid
        euid = 0 if root or setuid else session.auid
        cwd = cwd or f"/home/{session.account}"
        comm = exe.rsplit("/", 1)[-1]
        self._syscall(when, session, "execve", exe, comm, euid, key, uid, True, 0, self.rng.getrandbits(36) | 1 << 38,
                      [(exe, "NORMAL"), ("/lib64/ld-linux-x86-64.so.2", "NORMAL")], command, cwd, pid, session.shell_pid)
        for path in writes:
            when += .02
            self._syscall(when, session, "openat", exe, comm, euid, write_key, uid, True, 3, _O_APPEND if "-a" in command else _O_WRITE,
                          [(path.rsplit("/", 1)[0] + "/", "PARENT"), (path, "CREATE")], command, cwd, pid, session.shell_pid)
        return when + .3

    def sudo(self, when: float, session: Session, exe: str, command: Sequence[str], key: str = "programs", cwd: str = "",
             writes: Iterable[str] = (), write_key: str = "files") -> float:
        """``sudo COMMAND``: sudo itself, its message, the session it opens, then the program as root."""
        cwd = cwd or f"/home/{session.account}"
        when = self.run(when, session, "/usr/bin/sudo", ["sudo", *command], setuid=True, key=key, cwd=cwd)
        pid = self._pid
        rest = f'exe="/usr/bin/sudo" hostname=? addr=? terminal=/dev/{session.terminal} res=success'
        self._user_message(when, "USER_CMD", pid, session.auid, session.auid, session.number,
                           f"cwd={_text(cwd)} cmd={_text(' '.join([exe, *command[1:]]))} exe=\"/usr/bin/sudo\" "
                           f"terminal={session.terminal} res=success")
        self._user_message(when + .01, "USER_START", pid, session.auid, session.auid, session.number,
                           f'op=PAM:session_open grantors=pam_limits,pam_permit,pam_unix acct="root" {rest}')
        return self.run(when + .03, session, exe, command, root=True, key=key, cwd=cwd, writes=writes, write_key=write_key)

    def text(self) -> str:
        """The log: the events by their time, numbered in that order as the kernel does."""
        lines = []
        for number, (when, _, records) in enumerate(sorted(self._events, key=lambda event: event[:2]), self._first):
            lines.extend(f"type={kind} msg=audit({when:.3f}:{number}): {body}" for kind, body in records)
        return "\n".join(lines) + "\n"
