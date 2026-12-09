"""``answers/answers.json`` of a project, written by the agent on behalf of a browser user.

The Qt GUI writes the file itself on every keystroke, with the identity of the desktop session;
here the browser sends the changed answers (``PUT``) and the agent merges them under the
project's answers lock, adds the metadata from the identity the portal relayed
(``SRE.answers.with_metadata``: login, full name, e-mail, student group, language...), the
hostname of the pool host and its own name as the client (``params.client_web``; the Qt GUI
writes ``params.client_local``), and writes the file atomically, readable by the ``sre`` user that
evaluates (``Grade0.load_answers``).  The metadata alone is written as soon as a project is
created (``rewrite``), so the Watch page names the owner before the first answer, and again
when the owner opens the project page and the file lacks it or holds other values
(``refresh``: the project of an older agent or of the Qt GUI gets its full name and group
then); an empty full name or group never replaces a stored one.  An instructor helping a
student writes in the student's file too (``put`` by a non-owner): the stored metadata is kept
as it is (``_kept_metadata``: the student's login, full name, e-mail, group, language and
client, never the instructor's), only the update time and the exam fields are new.  Every ``put`` is pushed to
the open pages of the project (the ``answers`` event), so the student's page shows what the
instructor types and the instructor's page what the student types.  ``cheat.json`` written by
``sre state`` is merged the same way at the next tick and pushed too; the agent reads it as
root in a world-writable directory, so ``SRE.answers.consume_cheat_file`` takes a regular file
of a trusted owner only and removes anything else planted at that name (a symbolic link...),
warned about once (``Project.cheat_warning``).

The Qt GUI of the same student, logged in on the host, may write the file too (a project
started there and opened in a browser, or the other way round).  The file it created keeps its
owner, so that it goes on writing it (``_owner_of``: an agent writing ``sre:docker`` over the
student's file left the GUI unable to save, every answer typed there afterwards was lost, until
2026-11-03), and what it wrote is pushed to the open pages: ``watch_file``, a tick hook, compares
the file's signature with the one of the agent's last write or read (``Project.answers_sig``).
Every read-merge-write here is done under the advisory lock on the ``answers/`` directory the
GUI takes too (``SRE.answers.AnswersLock``, waited for without blocking the loop: ``_locked``),
so that a write of the GUI at the same moment is not undone.

The agent is root and ``answers/`` is a directory everybody writes in, in a project of the
``sre`` account: nothing here is done by a path.  The directory is reached without following a
link (``projectfiles.py``) and one descriptor of it serves a whole operation: it is what is
locked (the same directory as the GUI locks, so the same lock), where the file is read (a
regular file, up to a bound) and where it is written (``save_answers(dir_fd=)``).
"""
import asyncio
import contextlib
import fcntl
import json
import logging
import os
import socket
import stat
import time

from SRE import params, project_files
from SRE import answers as A
from SRE.common import QuestionType
from SRE.form_spec import parse_form_description, placeholder_label, coerce_answers

from .access import AccessError
from .exam import exam_json_data
from .projectfiles import ANSWERS_LIMIT, parse_json, read_host_exam
from .registry import Project, Registry, EVENT_ANSWERS
from ..identity import Identity

log = logging.getLogger('sreweb.agent')

LOCK_TIMEOUT = 2.0   # s: the GUI holds the file lock for a millisecond; a stopped one must not block the agent
ANSWERS_DIR_MODE = 0o777    # of an ``answers/`` the agent has to make (as ``sre start`` makes it)


class AnswersStore:
    def __init__(self, registry: Registry, *, hostname: str | None = None, pub_dir: str | None = None,
                 owner: tuple[int, int] | None = None, mode: int = 0o644):
        self.registry = registry
        self.hostname = hostname or socket.gethostname()
        self.pub_dir = pub_dir or params.sre_pub_dir
        self.owner = owner if owner is not None else (params.sre_uid, params.host_account_gid())
        self.mode = mode
        registry.on_added.append(self.note_signature)
        registry.tick_hooks.append(self.consume_cheat)
        registry.tick_hooks.append(self.watch_file)

    @staticmethod
    def path(project: Project):
        """The path of the file, for a message: the agent itself never opens it."""
        return project.answers_path

    def _directory(self, project: Project, make: bool = False) -> int:
        """A descriptor of the ``answers/`` directory of *project*, reached without following a
        link; with *make*, made when missing, as ``sre start`` makes it.  ``OSError`` when
        there is none (something else is at that name); the caller closes it."""
        files = project.files
        try:
            return files.open_directory(params.answer_dir_name)
        except FileNotFoundError:
            if not make:
                raise
        with files.directory() as top:
            try:
                fd = project_files.make_directory(top, params.answer_dir_name, ANSWERS_DIR_MODE)
            except FileExistsError:
                return project_files.open_subdirectory(top, params.answer_dir_name)
        try:
            if os.geteuid() == 0:
                os.fchown(fd, *self.owner)
        except BaseException:
            os.close(fd)
            raise
        return fd

    def read(self, project: Project, dir_fd: int | None = None) -> dict:
        """The answers of *project*: ``{}`` when the file is missing, is not a regular file (a
        link is not followed, a fifo not waited for), is beyond ``ANSWERS_LIMIT`` bytes or
        holds no JSON object.  *dir_fd*: the descriptor of ``answers/`` the caller holds."""
        try:
            if dir_fd is None:
                content, _ = project.files.read(params.answer_dir_name, params.answer_file_name, limit=ANSWERS_LIMIT)
            else:
                with os.fdopen(project_files.open_file(params.answer_file_name, dir_fd), 'rb') as f:
                    content = f.read(ANSWERS_LIMIT + 1)
                if len(content) > ANSWERS_LIMIT:
                    return {}
            answers = parse_json(content)
        except (OSError, ValueError):
            return {}
        return answers if isinstance(answers, dict) else {}

    @staticmethod
    def signature(project: Project) -> tuple | None:
        """``(inode, mtime in ns, size)`` of the entry ``answers/answers.json`` itself (what
        ``SRE.answers.file_signature`` gives of a regular file), ``None`` without one."""
        try:
            st = project.files.stat(params.answer_dir_name, params.answer_file_name)
        except OSError:
            return None
        return (st.st_ino, st.st_mtime_ns, st.st_size)

    @staticmethod
    def _questions_by_hash(project: Project) -> dict:
        return {q.get('question_hash'): q for q in project.info.get('questions', []) or []}

    def normalize(self, project: Project, patch: dict) -> dict:
        """The answers of a ``PUT`` as they are stored: text answers as strings, form answers as
        the JSON-encoded string of their ``{field: value}`` dict (what the Qt GUI writes);
        unknown question hashes are refused."""
        questions = self._questions_by_hash(project)
        default_language = project.info.get('default_language', 'en') or 'en'
        result = {}
        for q_hash, value in patch.items():
            q = questions.get(q_hash)
            # a hash is whatever the lab gives it (``hash=``): only the questions of the project count
            if not isinstance(q_hash, str) or q is None:
                raise AccessError(400, f"unknown question {q_hash!r}")
            if q.get('question_type') == QuestionType.FORM.value:
                if isinstance(value, str):
                    try:
                        value = json.loads(value)
                    except ValueError:
                        raise AccessError(400, f"bad form answer for {q_hash}")
                if not isinstance(value, dict):
                    raise AccessError(400, f"bad form answer for {q_hash}")
                description = q.get('description', '')
                label = placeholder_label(description, [default_language])
                if isinstance(description, dict):
                    description = description.get(default_language) or next(iter(description.values()), '')
                # parsed as the page draws it: the placeholder '' of a dropdown is kept, not turned into
                # its first option
                chunks = parse_form_description(description or '', placeholder=label)
                result[q_hash] = json.dumps(coerce_answers(chunks, value), ensure_ascii=False)
            else:
                if not isinstance(value, str):
                    raise AccessError(400, f"bad answer for {q_hash}")
                result[q_hash] = value
        return result

    @staticmethod
    def _stored(answers: dict, key: str) -> str:
        return str(answers.get(key, '') or '')

    def _exam_data(self, project: Project) -> dict | None:
        """The ``exam.json``-shaped dict of the exam fields: the host's ``exam.json`` when it
        exists (the host-wide exam mode), else the exam of the project (``exam.py``), else
        ``None`` (no exam)."""
        data = read_host_exam(self.pub_dir)
        if data is not None:
            return data
        return exam_json_data(project.exam) if project.exam is not None else None

    def _with_metadata(self, project: Project, answers: dict, identity: Identity) -> dict:
        """*answers* with the metadata of *identity*: its full name and group when it gives
        them, else the stored ones (a request without the header must not erase what an
        earlier one wrote), like the e-mail."""
        return A.with_metadata(answers, hostname=self.hostname, login=identity.login,
                               fullname=identity.fullname or self._stored(answers, params.fullname_keyword),
                               email=identity.email or None, language=identity.language,
                               exam_data=self._exam_data(project),
                               group=identity.group or self._stored(answers, params.group_keyword),
                               client=params.client_web)

    def _kept_metadata(self, project: Project, answers: dict, identity: Identity | None) -> dict:
        """*answers* with the stored metadata written again: the file of a student written by
        an instructor (*identity*) keeps the student's login (the owner of the project when the
        file has none), full name, e-mail, group and language (the writer's language when the
        file has none, the lab's without a writer) and the student's client (``local`` for a
        student in the Qt GUI; no key when the file has none); the update time and the exam
        fields are new."""
        fallback_language = identity.language if identity is not None \
            else (project.info.get('default_language') or 'en')
        return A.with_metadata(answers, hostname=self.hostname,
                               login=self._stored(answers, params.login_keyword) or project.owner,
                               fullname=self._stored(answers, params.fullname_keyword),
                               email=self._stored(answers, params.email_keyword) or None,
                               language=self._stored(answers, params.language_keyword) or fallback_language,
                               exam_data=self._exam_data(project),
                               group=self._stored(answers, params.group_keyword),
                               client=self._stored(answers, params.client_keyword) or None)

    def metadata_stale(self, answers: dict, identity: Identity) -> bool:
        """The file lacks the metadata a current agent writes (``login``, ``group``: the file of
        the Qt GUI or of an older agent), or *identity* gives a full name or a group other than
        the stored one (an empty value does not count).  The login is never compared: the Qt GUI
        may write the Unix login of the same person."""
        if params.login_keyword not in answers or params.group_keyword not in answers:
            return True
        return bool(identity.fullname and identity.fullname != self._stored(answers, params.fullname_keyword)
                    or identity.group and identity.group != self._stored(answers, params.group_keyword))

    def _owner_of(self, dir_fd: int) -> tuple[int, int]:
        """The owner to give the file: the one of the existing regular file (the Qt GUI of the
        student created it and must go on writing it), else ``sre:docker``."""
        try:
            st = os.stat(params.answer_file_name, dir_fd=dir_fd, follow_symlinks=False)
        except OSError:
            return self.owner
        return (st.st_uid, st.st_gid) if stat.S_ISREG(st.st_mode) else self.owner

    def _save(self, project: Project, data: dict, dir_fd: int):
        project.answers_sig = A.save_answers(self.path(project), data, atomic=True, owner=self._owner_of(dir_fd),
                                             mode=self.mode, dir_fd=dir_fd)

    @staticmethod
    async def _lock(project: Project, dir_fd: int):
        """Take the lock the writers of the answers file share (``SRE.answers.AnswersLock``: an
        advisory ``flock`` on the ``answers/`` directory) on the descriptor *dir_fd* of that
        directory, waiting with the loop running; given up after ``LOCK_TIMEOUT`` with a
        warning, the write done anyway.  Closing the descriptor releases it."""
        deadline = time.monotonic() + LOCK_TIMEOUT
        while True:
            try:
                fcntl.flock(dir_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return
            except BlockingIOError:
                pass
            except OSError:
                return                  # no lock to take here: nothing to share
            if time.monotonic() >= deadline:
                log.warning("answers of %s: the file lock was not obtained in %.0f s, writing anyway",
                            project.rln, LOCK_TIMEOUT)
                return
            await asyncio.sleep(A.AnswersLock.POLL)

    @contextlib.asynccontextmanager
    async def _locked(self, project: Project):
        """``async with self._locked(project) as dir_fd``: a descriptor of the ``answers/``
        directory of *project* (made when missing), holding the lock shared with the Qt GUI
        (:meth:`_lock`), around a read-merge-write done through it.  ``OSError`` when the
        project has no such directory and none can be made."""
        dir_fd = self._directory(project, make=True)
        try:
            await self._lock(project, dir_fd)
            yield dir_fd
        finally:
            os.close(dir_fd)

    def note_signature(self, project: Project):
        """``on_added`` hook: the file as it is when the project is found."""
        project.answers_sig = self.signature(project)

    async def watch_file(self, project: Project):
        """Tick hook: when another program replaced or rewrote the file (the Qt GUI of the
        student on this host), push its answers to the open pages of the project."""
        async with project.answers_lock:
            sig = self.signature(project)
            if sig == project.answers_sig:
                return
            if sig is None or not project.subscribers:
                project.answers_sig = sig
                return
            answers = self.read(project)
            if not answers and sig[2] > 0:
                return              # unreadable, or being replaced: again at the next tick
            project.answers_sig = sig
        await self.registry.broadcast(project, {'t': EVENT_ANSWERS, 'answers': self.public(answers, project)})

    async def put(self, project: Project, patch: dict, identity: Identity) -> dict:
        """Merge *patch* (``{question_hash: answer}``) into the file, push the new answers to
        the open pages of the project and return the file's new content.  The owner's metadata
        comes from *identity*; a non-owner (an instructor helping) leaves the stored one alone."""
        normalized = self.normalize(project, patch)
        async with project.answers_lock, self._locked(project) as dir_fd:
            answers = self.read(project, dir_fd)
            answers.update(normalized)
            if identity.login == project.owner:
                data = self._with_metadata(project, answers, identity)
            else:
                data = self._kept_metadata(project, answers, identity)
            self._save(project, data, dir_fd)
        project.touch()
        await self.registry.broadcast(project, {'t': EVENT_ANSWERS, 'answers': self.public(data, project)})
        return data

    async def rewrite(self, project: Project, identity: Identity) -> dict:
        """Write the file again with the current metadata: at the creation of the project (the
        file then holds the metadata alone), or for a new language, the exam fields..."""
        async with project.answers_lock, self._locked(project) as dir_fd:
            data = self._with_metadata(project, self.read(project, dir_fd), identity)
            self._save(project, data, dir_fd)
        return data

    async def rewrite_kept(self, project: Project) -> dict:
        """Write the file again with its stored metadata and fresh exam fields: the exam of
        the project changed (``PUT`` / ``DELETE …/exam``, its end), whoever asked."""
        async with project.answers_lock, self._locked(project) as dir_fd:
            data = self._kept_metadata(project, self.read(project, dir_fd), None)
            self._save(project, data, dir_fd)
        return data

    async def refresh(self, project: Project, identity: Identity) -> dict:
        """The content of the file, written again first when its metadata is stale
        (:meth:`metadata_stale`): the owner opening the project page."""
        answers = self.read(project)
        if not self.metadata_stale(answers, identity):
            return answers
        return await self.rewrite(project, identity)

    async def consume_cheat(self, project: Project) -> dict | None:
        """Tick hook: merge ``cheat.json`` (written by ``sre state``) into the answers, delete it
        and push the new answers to the open pages."""
        cheat_path = project.cheat_path     # for the messages: the file is the one of the descriptor
        async with project.answers_lock:
            try:
                dir_fd = self._directory(project)
            except FileNotFoundError:
                project.cheat_warning = ''
                return None
            except OSError as e:
                self._warn_cheat(project, f"cannot read {cheat_path}: {e}")
                return None
            try:
                try:
                    cheat = A.consume_cheat_file(cheat_path, dir_fd=dir_fd)
                except A.CheatFileRefused as e:
                    self._warn_cheat(project, f"cheat file refused: {e}")
                    return None
                except (OSError, ValueError) as e:
                    self._warn_cheat(project, f"cannot read {cheat_path}: {e}")
                    return None
                project.cheat_warning = ''
                if cheat is None:
                    return None
                await self._lock(project, dir_fd)
                answers = A.merge_cheat(self.read(project, dir_fd), cheat)
                try:
                    self._save(project, answers, dir_fd)
                except OSError as e:
                    log.warning("cannot write the answers of %s: %s", project.rln, e)
                    return None
            finally:
                os.close(dir_fd)
        await self.registry.broadcast(project, {'t': EVENT_ANSWERS, 'answers': self.public(answers, project)})
        return answers

    @staticmethod
    def _warn_cheat(project: Project, message: str):
        """One warning per problem with the cheat file of *project*: the hook runs every second
        and an entry that cannot be removed (a non-empty directory) stays."""
        if message != project.cheat_warning:
            project.cheat_warning = message
            log.warning("%s", message)

    @staticmethod
    def public(answers: dict, project: Project) -> dict:
        """The answers sent to the browser: the question entries only (the metadata stays)."""
        hashes = {q.get('question_hash') for q in project.info.get('questions', []) or []}
        return {k: v for k, v in answers.items() if k in hashes}
