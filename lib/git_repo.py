"""Git repositories described in Python, for the states and the grading of the git labs.

A :class:`History` holds commits, branches and tags, and computes the ids git gives them: the lab file knows
the id of every commit of a machine without running git, and a state sends the objects as one pack.  Commits
and tags may carry an SSH signature made here (:func:`ssh_signature`), so the private key of the person who
"signed" is never on a machine.

State side: :func:`install_git_tool` copies ``lib/git_probe.py``, :func:`repository` describes a repository
(its history, its configuration, what is modified in its working tree) and :func:`install_repositories` builds
the repositories of a machine with one file and one command; :func:`install_exercises` also leaves the students
a command that puts one back as it was given.

Grade side: a request per thing to read (:func:`repo_request`, :func:`account_request`, :func:`file_request`,
:func:`play_request`), all of a machine sent by one command (:func:`probe_cmd`, or :func:`read_machine` from
``grade()``); :class:`Repo` reads the answer about a repository beside its given :class:`History`.
"""
import base64
import hashlib
import json
import re
import struct
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, NamedTuple, Optional, Sequence, Tuple, Union

TOOL_PATH = "/usr/local/sbin/sre_git_probe.py"
SPEC_DIR = "/var/tmp"
EXERCISES = "/usr/local/share/git-exercises.json"
RESTART_COMMAND = "/usr/local/bin/restart-exercise"
FILE, EXECUTABLE, GITLINK = "100644", "100755", "160000"


class Person(NamedTuple):
    name: str
    email: str

    def __str__(self):
        return f"{self.name} <{self.email}>"


#: the content of a file: its text (mode 100644), or (mode, text); for a submodule (GITLINK, commit id)
Content = Union[str, bytes, Tuple[str, Union[str, bytes]]]


def _bytes(content) -> bytes:
    return content.encode() if isinstance(content, str) else content


def _entry(content: Content) -> Tuple[str, bytes]:
    if isinstance(content, tuple):
        return content[0], _bytes(content[1])
    return FILE, _bytes(content)


def object_id(kind: str, content: bytes) -> str:
    """The id git gives to an object."""
    return hashlib.sha1(b"%s %d\0" % (kind.encode(), len(content)) + content).hexdigest()


def blob_id(content: Union[str, bytes]) -> str:
    return object_id("blob", _bytes(content))


def _tree_objects(files: Dict[str, Content]) -> Tuple[str, Dict[str, Tuple[str, bytes]]]:
    """(the id of the tree holding *files*, every object of it)."""
    objects: Dict[str, Tuple[str, bytes]] = {}

    def store(kind, content):
        key = object_id(kind, content)
        objects[key] = (kind, content)
        return key

    def tree(level: Dict[str, Content]) -> str:
        entries, directories = [], {}
        for path, content in level.items():
            first, _, rest = path.partition("/")
            if rest:
                directories.setdefault(first, {})[rest] = content
                continue
            mode, data = _entry(content)
            entries.append((first.encode(), mode, data.decode() if mode == GITLINK else store("blob", data)))
        for name, below in directories.items():
            entries.append((name.encode() + b"/", "40000", tree(below)))
        lines = b"".join(b"%s %s\0" % (mode.encode(), name.rstrip(b"/")) + bytes.fromhex(key)
                         for name, mode, key in sorted(entries))
        return store("tree", lines)

    return tree(files), objects


def tree_id(files: Dict[str, Content]) -> str:
    """The id of the tree that holds exactly *files* (path → content)."""
    return _tree_objects(files)[0]


def changed(files: Dict[str, Content], changes: Dict[str, Optional[Content]]) -> Dict[str, Content]:
    """*files* with *changes* applied (``None`` deletes a path)."""
    result = dict(files)
    for path, content in changes.items():
        if content is None:
            del result[path]
        else:
            result[path] = content
    return result


# ---------------------------------------------------------------------------------------------------------------
# SSH signatures
# ---------------------------------------------------------------------------------------------------------------


def ssh_signature(private_key: str, message: bytes, namespace: str = "git") -> str:
    """The signature ``ssh-keygen -Y sign`` makes of *message* with an Ed25519 key in the OpenSSH format
    (``lib/ssh.py: generate_ed25519_keypair``): the armored block git puts in a commit or a tag."""
    from cryptography.hazmat.primitives import serialization

    def string(data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + data

    key = serialization.load_ssh_private_key(private_key.encode(), password=None)
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    head = string(namespace.encode()) + string(b"") + string(b"sha512")
    signed = key.sign(b"SSHSIG" + head + string(hashlib.sha512(message).digest()))
    kind = string(b"ssh-ed25519")
    blob = (b"SSHSIG" + struct.pack(">I", 1) + string(kind + string(public)) + head + string(kind + string(signed)))
    text = base64.b64encode(blob).decode()
    lines = [text[i:i + 70] for i in range(0, len(text), 70)]
    return "\n".join(["-----BEGIN SSH SIGNATURE-----", *lines, "-----END SSH SIGNATURE-----"]) + "\n"


# ---------------------------------------------------------------------------------------------------------------
# a history
# ---------------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Commit:
    """A commit: of a :class:`History`, or read on a machine (its files then hold blob ids, see :class:`Repo`)."""
    id: str
    tree: str
    parents: Tuple[str, ...]
    author: str                         # "Name <email>"
    date: int
    message: str
    committer: str = ""
    signed: bool = False
    files: Optional[Dict[str, Content]] = field(default=None, compare=False, repr=False)

    @property
    def subject(self) -> str:
        return self.message.strip().split("\n", 1)[0].strip()

    @property
    def short(self) -> str:
        return self.id[:7]


class History:
    """Commits, branches and tags, with the ids git gives them.

    ``commit()`` adds a commit on a branch (the first one creates it) and moves the branch; ``at()`` creates or
    moves a branch; ``tag()`` makes a lightweight tag, or an annotated one when it is given a message.
    """

    def __init__(self, timezone: str = "+0100"):
        self.timezone = timezone
        self.objects: Dict[str, Tuple[str, bytes]] = {}
        self.commits: Dict[str, Commit] = {}
        self.refs: Dict[str, str] = {}

    # -- writing --

    def commit(self, message: str, changes: Dict[str, Optional[Content]], author: Person, date: int, *,
               branch: str = "main", parents: Optional[Sequence[Union[Commit, str]]] = None,
               committer: Optional[Person] = None, commit_date: Optional[int] = None,
               key: Optional[str] = None) -> Commit:
        """A commit on *branch*: the files of its first parent with *changes* applied (``None`` deletes).

        *parents* defaults to the tip of the branch; *key* (a private key) signs the commit."""
        ref = f"refs/heads/{branch}"
        if parents is None:
            parents = [self.refs[ref]] if ref in self.refs else []
        ids = tuple(self.find(p).id for p in parents)
        files = changed(self.commits[ids[0]].files if ids else {}, changes)
        tree, objects = _tree_objects(files)
        self.objects.update(objects)
        message = message.rstrip("\n") + "\n"
        committer = committer or author
        head = "".join([f"tree {tree}\n", *(f"parent {i}\n" for i in ids),
                        f"author {author} {date} {self.timezone}\n",
                        f"committer {committer} {commit_date or date} {self.timezone}\n"])
        content = f"{head}\n{message}"
        if key:
            signature = ssh_signature(key, content.encode()).rstrip("\n").replace("\n", "\n ")
            content = f"{head}gpgsig {signature}\n\n{message}"
        commit = Commit(self._store("commit", content), tree, ids, str(author), date, message, str(committer),
                        bool(key), files)
        self.commits[commit.id] = commit
        self.refs[ref] = commit.id
        return commit

    def at(self, branch: str, revision: Union[Commit, str]) -> None:
        """Create or move *branch*."""
        self.refs[f"refs/heads/{branch}"] = self.find(revision).id

    def tag(self, name: str, revision: Union[Commit, str], message: Optional[str] = None,
            tagger: Optional[Person] = None, date: int = 0, key: Optional[str] = None) -> str:
        """A tag; annotated when *message* is given.  Returns the id its reference holds."""
        target = self.find(revision).id
        if message is not None:
            content = (f"object {target}\ntype commit\ntag {name}\ntagger {tagger} {date} {self.timezone}\n\n"
                       + message.rstrip("\n") + "\n")
            target = self._store("tag", content + (ssh_signature(key, content.encode()) if key else ""))
        self.refs[f"refs/tags/{name}"] = target
        return target

    def _store(self, kind: str, content: str) -> str:
        key = object_id(kind, content.encode())
        self.objects[key] = (kind, content.encode())
        return key

    # -- reading --

    def find(self, revision: Union[Commit, str]) -> Commit:
        """The commit of a :class:`Commit`, an id, a branch or a tag."""
        if isinstance(revision, Commit):
            return self.commits[revision.id]
        for key in (revision, self.refs.get(f"refs/heads/{revision}"), self.refs.get(f"refs/tags/{revision}")):
            if key in self.commits:
                return self.commits[key]
            if key in self.objects:
                return self.commits[self.objects[key][1].split(b"\n", 1)[0].split()[1].decode()]
        raise KeyError(revision)

    def ancestors(self, *revisions: Union[Commit, str]) -> Dict[str, Commit]:
        """The commits reachable from *revisions*, themselves included."""
        found, todo = {}, [self.find(r).id for r in revisions]
        while todo:
            key = todo.pop()
            if key not in found:
                found[key] = self.commits[key]
                todo.extend(self.commits[key].parents)
        return found

    def pack(self, ids: Iterable[str]) -> bytes:
        """A pack of the objects reachable from *ids* (commits or annotated tags) and nothing else."""
        wanted, commits = {}, []
        for key in ids:
            if self.objects[key][0] == "tag":
                wanted[key] = self.objects[key]
                key = self.find(key).id
            commits.append(key)
        for commit in self.ancestors(*commits).values():
            wanted[commit.id] = self.objects[commit.id]
            wanted.update(_tree_objects(commit.files)[1])
        kinds = {"commit": 1, "tree": 2, "blob": 3, "tag": 4}
        out = [b"PACK" + struct.pack(">II", 2, len(wanted))]
        for kind, content in wanted.values():
            size = len(content)
            byte, size = (kinds[kind] << 4) | (size & 15), size >> 4
            header = bytearray()
            while size:
                header.append(byte | 0x80)
                byte, size = size & 0x7f, size >> 7
            header.append(byte)
            out.append(bytes(header) + zlib.compress(content))
        body = b"".join(out)
        return body + hashlib.sha1(body).digest()


# ---------------------------------------------------------------------------------------------------------------
# state side
# ---------------------------------------------------------------------------------------------------------------


def tool_source() -> str:
    """The source of ``lib/git_probe.py``."""
    return (Path(__file__).resolve().parent / "git_probe.py").read_text()


def install_git_tool(net_scheme, machine: str, step: int = 1) -> None:
    """Copy the git tool of the labs to *machine*."""
    net_scheme.file(machine, TOOL_PATH, tool_source(), permissions=0o755, step=step)


def _files_of(files: Dict[str, Optional[Content]]) -> List[list]:
    rows = []
    for path, content in files.items():
        if content is None:
            rows.append([path, None, 0])
        else:
            mode, data = _entry(content)
            rows.append([path, base64.b64encode(data).decode(), 0o755 if mode == EXECUTABLE else 0o644])
    return rows


class Writer:
    """Writes a :class:`History` by several people, at growing dates (the first one in January or February 2026)."""

    def __init__(self, rnd, people: Sequence[Person]):
        self.rnd, self.people = rnd, list(people)
        self.history = History()
        self.date = 1_767_600_000 + rnd.randrange(0, 60 * 86400)

    def commit(self, message, changes, branch="main", author=None, **options) -> Commit:
        """:meth:`History.commit` by *author*, one of the people by default, some hours after the last one."""
        self.date += self.rnd.randint(2 * 3600, 40 * 3600)
        return self.history.commit(message, changes, author or self.rnd.choice(self.people), self.date, branch=branch,
                                   **options)


def _target(history: History, value: Union[Commit, str]) -> str:
    """The id a reference holds: of a commit, of a tag object, or of a branch or tag of the history."""
    if isinstance(value, Commit):
        return value.id
    if value in history.objects:
        return value
    return history.refs.get(f"refs/heads/{value}") or history.refs[f"refs/tags/{value}"]


def repository(path: str, history: Optional[History] = None, *, refs: Optional[Dict[str, Union[Commit, str]]] = None,
               branch: str = "main", bare: bool = False, config: Sequence[Tuple[str, str]] = (),
               reflog: Sequence[Tuple[Union[Commit, str], str]] = (), files: Dict[str, Optional[Content]] = None,
               ops: Sequence[Sequence[str]] = (), late_files: Dict[str, Optional[Content]] = None,
               owner: Optional[str] = None, identity: Optional[Person] = None) -> dict:
    """The description of a repository to build at *path* with :func:`install_repositories`.

    *refs* are its references (``refs/heads/main`` → a commit or a tag of the history, every reference of the
    history by default) and *branch* the one its ``HEAD`` names.  *reflog* lists (commit, message) pairs the
    current branch goes through first, so that ``git reflog`` shows them.  *files* are written in the working tree
    once it is checked out (``None`` deletes), *ops* are git commands run after that (``["add", "-A"]``), and
    *late_files* are written last.  Only the objects reachable from the references and the reflog are sent.
    """
    history = history or History()
    chosen = dict(history.refs) if refs is None else {ref: _target(history, value) for ref, value in refs.items()}
    steps, last = [], 0
    for revision, message in reflog:
        commit = history.find(revision)
        last = max(last, commit.date)
        steps.append([f"refs/heads/{branch}", commit.id, message, f"@{commit.date} {history.timezone}"])
    for ref, key in chosen.items():
        if not steps or steps[-1][:2] != [ref, key]:
            commit = history.find(key)
            message = f"commit: {commit.subject}" if ref.startswith("refs/heads/") else "fetch origin: storing head"
            steps.append([ref, key, message, f"@{max(last, commit.date)} {history.timezone}"])
    env = {}
    if identity:
        env = {"GIT_AUTHOR_NAME": identity.name, "GIT_AUTHOR_EMAIL": identity.email,
               "GIT_COMMITTER_NAME": identity.name, "GIT_COMMITTER_EMAIL": identity.email}
    ids = [step[1] for step in steps]
    return {"path": path, "branch": branch, "bare": bare, "config": [list(c) for c in config], "refs": steps,
            "pack": base64.b64encode(history.pack(ids)).decode() if ids else "", "files": _files_of(files or {}),
            "ops": [list(o) for o in ops], "late_files": _files_of(late_files or {}), "owner": owner, "env": env}


def plain_directory(path: str, files: Dict[str, Content]) -> dict:
    """The description of a directory that is no repository yet, for :func:`install_repositories`."""
    return {"path": path, "plain": True, "files": _files_of(files)}


def install_repositories(net_scheme, machine: str, repositories: Sequence[dict], step: int = 1,
                         name: str = "repositories") -> None:
    """Build the :func:`repository` descriptions on *machine* (:func:`install_git_tool` first).  What was at
    their paths is replaced; the specification is removed by the build."""
    spec = f"{SPEC_DIR}/.sre-git-{name}.json"
    net_scheme.file(machine, spec, json.dumps(list(repositories)), permissions=0o600, step=step)
    net_scheme.cmd(machine, f"python3 {TOOL_PATH} build {spec}", step=step, timeout=60)


RESTART_SCRIPT = """#!/bin/sh
# restart-exercise NAME: puts ~/NAME back as it was given. What is there now is kept beside it, as NAME.1, NAME.2...
case "$#:$1" in
{cases}
*) echo "usage: restart-exercise NAME, where NAME is one of: {names}" >&2; exit 2 ;;
esac
for dir in $dirs; do
    [ -e "$dir" ] || continue
    n=1
    while [ -e "$dir.$n" ]; do n=$((n + 1)); done
    mv "$dir" "$dir.$n" && echo "your version of $dir is now $dir.$n"
done
python3 {tool} restart {file} "$1" && echo "$1 is as it was given; type cd again to enter it"
"""


def install_exercises(net_scheme, machine: str, repositories: Sequence[dict], step: int = 1) -> None:
    """Build the repositories of *machine* (:func:`install_git_tool` first) and leave there the command
    ``restart-exercise NAME``, which puts one back as it was given.  The key ``related`` of a description lists the
    other directories an exercise makes: they go with it; ``first`` is a command to run before (to put the repository
    of a server back too).  A description with a key ``part_of`` (the name of an exercise listed before it) is built
    again with that exercise and has no name of its own."""
    exercises = [r for r in repositories if "part_of" not in r]
    cases = "\n".join(f'1:{Path(r["path"]).name}) dirs="{" ".join([r["path"], *r.get("related", [])])}"; '
                      f'{r.get("first", "")} ;;'.replace("; ;;", " ;;") for r in exercises)
    script = RESTART_SCRIPT.format(cases=cases, names=" ".join(Path(r["path"]).name for r in exercises),
                                   tool=TOOL_PATH, file=EXERCISES)
    net_scheme.file(machine, EXERCISES, json.dumps(list(repositories)), step=step)
    net_scheme.file(machine, RESTART_COMMAND, script, permissions=0o755, step=step)
    restart_exercises(net_scheme, machine, step=step)


def restart_exercises(net_scheme, machine: str, names: Sequence[str] = (), step: int = 1) -> None:
    """Build again the exercises of these names (all by default), what was done in them being lost."""
    net_scheme.cmd(machine, " ".join(["python3", TOOL_PATH, "restart", EXERCISES, *names]), step=step, timeout=60)


# ---------------------------------------------------------------------------------------------------------------
# grade side: the requests
# ---------------------------------------------------------------------------------------------------------------


def repo_request(path: str, history: Optional[History] = None, known: Sequence[Union[Commit, str]] = (),
                 files: Sequence[str] = (), config: Sequence[str] = ()) -> dict:
    """What a repository holds.  The commits of *history* reachable from *known* (every reference of the history
    by default) are not sent back; *files* are read in the working tree; *config* are prefixes of keys."""
    if history is not None and not known:
        known = list(history.refs)
    ids = sorted({history.commits[history.find(_short_ref(k)).id].id for k in known}) if history else []
    return {"kind": "repo", "path": path, "known": ids, "files": list(files), "config": list(config)}


def _short_ref(revision):
    if isinstance(revision, str):
        return re.sub(r"^refs/(heads|tags)/", "", revision)
    return revision


def account_request() -> dict:
    return {"kind": "account"}


def file_request(path: str) -> dict:
    return {"kind": "file", "path": path}


def play_request(ops: Sequence[Sequence], copy: Dict[str, str] = None, list_dirs: Sequence[str] = (),
                 env: Dict[str, str] = None, guard: Sequence[str] = ()) -> dict:
    """Commands played in a scratch directory of the machine (``lib/git_probe.py`` lists the operations)."""
    return {"kind": "play", "ops": [list(o) for o in ops], "copy": dict(copy or {}), "list": list(list_dirs),
            "env": dict(env or {}), "guard": list(guard)}


def probe_cmd(requests: Dict[str, dict]) -> str:
    """The command that answers *requests* (name → request) on a machine that has the tool."""
    encoded = base64.b64encode(json.dumps(requests, sort_keys=True).encode()).decode()
    return f"python3 {TOOL_PATH} read {encoded}"


def parse_probe(output: Optional[str], requests: Iterable[str]) -> Dict[str, dict]:
    """The answers by name; ``{}`` for each request when the machine gave none."""
    try:
        answers = json.loads(output or "")
    except ValueError:
        answers = {}
    if not isinstance(answers, dict):
        answers = {}
    return {name: answers.get(name) or {} for name in requests}


def read_machine(grade, machine: str, requests: Dict[str, dict], step: int = 1, timeout: int = 60) -> Dict[str, dict]:
    """The answers of *machine* to *requests*, by one test."""
    output, _ = grade.test(machine, probe_cmd(requests), step=step, timeout=timeout, allow_error=True)
    return parse_probe(output, requests)


# ---------------------------------------------------------------------------------------------------------------
# grade side: reading a repository
# ---------------------------------------------------------------------------------------------------------------


def same_text(left: Optional[str], right: Optional[str]) -> bool:
    """The same lines, the blanks at the end of a line and the empty lines at the end left out."""
    if left is None or right is None:
        return False
    return [x.rstrip() for x in left.rstrip().split("\n")] == [x.rstrip() for x in right.rstrip().split("\n")]


_IDENT_RE = re.compile(r"^(.*>) (-?\d+) [+-]\d{4}$")


class Repo:
    """The state of a repository read on a machine, beside the :class:`History` it was built from.

    A revision is a branch, a tag, an id or a :class:`Commit`; every method answers for a repository or a
    revision that does not exist (``None``, ``False`` or an empty collection)."""

    def __init__(self, facts: Optional[dict], history: Optional[History] = None):
        facts = facts or {}
        self.facts = facts
        self.exists = bool(facts.get("exists"))
        self.bare = bool(facts.get("bare"))
        self.refs: Dict[str, str] = facts.get("refs") or {}
        self.tags: Dict[str, dict] = facts.get("tags") or {}
        self.head_id: Optional[str] = facts.get("head_id")
        self.doing: List[str] = facts.get("doing") or []
        self.stash: int = facts.get("stash") or 0
        self.config: Dict[str, List[str]] = facts.get("config") or {}
        self.hooks: Dict[str, bool] = facts.get("hooks") or {}
        self.worktrees: List[dict] = facts.get("worktrees") or []
        self._trees = facts.get("trees") or {}
        self._blobs = facts.get("blobs") or {}
        self._commits: Dict[str, Commit] = {}
        self._known_text: Dict[str, str] = {}
        if history is not None:
            self._commits.update(history.commits)
            self._known_text = {key: content.decode("utf-8", "replace")
                                for key, (kind, content) in history.objects.items() if kind == "blob"}
        for key, raw in (facts.get("commits") or {}).items():
            author, date = self._ident(raw["author"])
            committer, _ = self._ident(raw["committer"])
            self._commits.setdefault(key, Commit(key, raw["tree"], tuple(raw["parents"]), author, date,
                                                 raw["message"], committer, bool(raw["signed"])))
        self._status = self._read_status(facts.get("status") or [])

    @staticmethod
    def _ident(text: str) -> Tuple[str, int]:
        m = _IDENT_RE.match(text)
        return (m[1], int(m[2])) if m else (text, 0)

    # -- references --

    @property
    def branch(self) -> Optional[str]:
        """The current branch, ``None`` when ``HEAD`` is detached."""
        head = self.facts.get("head") or ""
        return head[len("refs/heads/"):] if head.startswith("refs/heads/") else None

    def branches(self) -> List[str]:
        return sorted(r[len("refs/heads/"):] for r in self.refs if r.startswith("refs/heads/"))

    def commit(self, revision: Union[Commit, str, None]) -> Optional[Commit]:
        """The commit *revision* names (an annotated tag gives the commit it points at)."""
        if revision is None:
            return None
        if isinstance(revision, Commit):
            return self._commits.get(revision.id)
        if revision == "HEAD":
            return self._commits.get(self.head_id or "")
        for ref in (f"refs/heads/{revision}", f"refs/tags/{revision}", f"refs/remotes/{revision}", revision):
            if ref in self.tags:
                return self._commits.get(self.tags[ref]["object"])
            if ref in self.refs:
                return self._commits.get(self.refs[ref])
        return self._commits.get(revision)

    def tag(self, name: str) -> Optional[dict]:
        """The object of an annotated tag (``object``, ``message``, ``tagger``, ``signed``)."""
        return self.tags.get(f"refs/tags/{name}")

    def points_at(self, name: str, commit: Union[Commit, str]) -> bool:
        """Whether the branch or tag *name* is on *commit*."""
        found = self.commit(name)
        return found is not None and found.id == (commit.id if isinstance(commit, Commit) else commit)

    # -- the graph --

    def ancestors(self, revision) -> Dict[str, Commit]:
        found: Dict[str, Commit] = {}
        start = self.commit(revision)
        todo = [start.id] if start else []
        while todo:
            key = todo.pop()
            if key not in found and key in self._commits:
                found[key] = self._commits[key]
                todo.extend(self._commits[key].parents)
        return found

    def contains(self, revision, commit: Union[Commit, str]) -> bool:
        """Whether *commit* is *revision* or one of its ancestors."""
        return (commit.id if isinstance(commit, Commit) else commit) in self.ancestors(revision)

    def line(self, revision, since) -> Optional[List[Commit]]:
        """The commits from *since* (left out) to *revision*, the oldest first, when they form one line without a
        merge; ``None`` otherwise."""
        end = since.id if isinstance(since, Commit) else since
        found, commit = [], self.commit(revision)
        while commit is not None and commit.id != end:
            if len(commit.parents) != 1:
                return None
            found.append(commit)
            commit = self._commits.get(commit.parents[0])
        return found[::-1] if commit is not None else None

    # -- the files --

    def files(self, revision) -> Dict[str, Tuple[str, str]]:
        """{path: (mode, blob id)} of a commit."""
        commit = self.commit(revision)
        if commit is None:
            return {}
        if commit.files is not None:
            return {path: ((_entry(c)[0], _entry(c)[1].decode()) if _entry(c)[0] == GITLINK
                           else (_entry(c)[0], blob_id(_entry(c)[1]))) for path, c in commit.files.items()}
        return {path: tuple(entry) for path, entry in (self._trees.get(commit.tree) or {}).items()}

    def text(self, revision, path: str) -> Optional[str]:
        """The text of a file in a commit."""
        entry = self.files(revision).get(path)
        if entry is None:
            return None
        return self._blobs.get(entry[1], self._known_text.get(entry[1]))

    def holds(self, revision, files: Dict[str, Content]) -> bool:
        """Whether a commit has exactly *files*, the blanks at the end of the lines left out."""
        return self.commit(revision) is not None and self.differences(revision, files) == set()

    def differences(self, revision, files: Dict[str, Content]) -> set:
        """The paths whose content in a commit is not the one of *files*."""
        found = self.files(revision)
        wrong = set(found) ^ set(files)
        for path in set(found) & set(files):
            mode, content = _entry(files[path])
            if mode == GITLINK or found[path][0] == GITLINK:
                if found[path] != (mode, content.decode()):
                    wrong.add(path)
            elif found[path][1] != blob_id(content) and not same_text(self.text(revision, path), content.decode()):
                wrong.add(path)
        return wrong

    def changes(self, commit) -> Dict[str, Optional[str]]:
        """{path: text} a commit changes against its first parent (``None`` = deleted; an unreadable text is '')."""
        commit = self.commit(commit)
        if commit is None:
            return {}
        before = self.files(commit.parents[0]) if commit.parents else {}
        after = self.files(commit)
        return {path: (self.text(commit, path) or "") if path in after else None
                for path in sorted(set(before) | set(after)) if before.get(path) != after.get(path)}

    # -- the working tree --

    @staticmethod
    def _read_status(entries: Sequence[str]) -> Dict[str, str]:
        found, skip = {}, False
        for entry in entries:
            if skip or not entry:
                skip = False
            elif entry.startswith("? "):
                found[entry[2:]] = "??"
            elif entry.startswith("1 "):
                found[entry.split(" ", 8)[8]] = entry[2:4]
            elif entry.startswith("2 "):
                found[entry.split(" ", 9)[9]] = entry[2:4]
                skip = True                     # the former name is an entry of its own
            elif entry.startswith("u "):
                found[entry.split(" ", 10)[10]] = "UU"
        return found

    def status(self) -> Dict[str, str]:
        """{path: the two letters of ``git status``}, ``.`` for unchanged, ``??`` for untracked."""
        return dict(self._status)

    def clean(self) -> bool:
        return self.exists and not self._status and not self.doing

    def staged(self) -> set:
        return {p for p, xy in self._status.items() if xy[0] not in ".?"}

    def unstaged(self) -> set:
        """The files whose working copy differs from the index (the untracked ones included)."""
        return {p for p, xy in self._status.items() if xy[1] != "."}

    def working_text(self, path: str) -> Optional[str]:
        """The text of a file of the working tree given in the ``files`` of the request."""
        return ((self.facts.get("files") or {}).get(path) or {}).get("text")


def ignored_names(output: str) -> Optional[set]:
    """The names ``git check-ignore --no-index -v -n --stdin`` tells as ignored (a rule that starts with ``!`` keeps
    its name); ``None`` when the text is not an answer of that command."""
    found = set()
    for line in output.splitlines():
        rule, tab, name = line.partition("\t")
        parts = rule.split(":", 2)
        if not tab or len(parts) != 3:
            return None
        if parts[2] and not parts[2].startswith("!"):
            found.add(name)
    return found


def played(answer: dict, position: int) -> Tuple[Optional[int], str]:
    """(status, output) of the operation at *position* of a play; ``(None, '')`` when it did not run."""
    ops = (answer or {}).get("ops") or []
    result = ops[position] if -len(ops) <= position < len(ops) else None
    return (result[0], result[1]) if result else (None, "")


class Trial:
    """The operations of a play, those whose result matters having a name::

        trial = Trial()
        trial.add("git", "-C", "copy", "commit", "-m", "no ticket", name="no ticket")
        answer = read_machine(grade, machine, {"trial": trial.request(copy={"copy": path})})["trial"]
        trial.refused(answer, "no ticket")
    """

    def __init__(self):
        self.ops: List[list] = []
        self.places: Dict[str, int] = {}

    def add(self, *op, name: Optional[str] = None) -> None:
        if name is not None:
            if name in self.places:
                raise ValueError(f"{name!r} is already an operation of this play")
            self.places[name] = len(self.ops)
        self.ops.append(list(op))

    def request(self, **options) -> dict:
        """The :func:`play_request` of these operations."""
        return play_request(self.ops, **options)

    def output(self, answer: dict, name: str) -> str:
        return played(answer, self.places[name])[1]

    def accepted(self, answer: dict, *names: str) -> bool:
        """Whether every operation of these names ran and ended with status 0."""
        return all(played(answer, self.places[name])[0] == 0 for name in names)

    def refused(self, answer: dict, *names: str) -> bool:
        """Whether every operation of these names ended by itself with another status."""
        return all(played(answer, self.places[name])[0] not in (0, None, -1) for name in names)
