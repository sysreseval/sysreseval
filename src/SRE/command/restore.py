"""``sre restore <save_file>``: restore a save file produced by ``sre save`` as a **new**
running project (fresh timestamp, current user).  ``-`` reads the file from stdin, the only
form accepted in user mode (the GUI, running as the student, opens the file itself).
``--store ID`` restores one of the saved projects of the web site instead (``save_store.py``).
"""
import contextlib
import datetime
import os
import pwd
import shutil
import stat
import sys
import tempfile
from pathlib import Path

from .save import NO_LOCAL_RESTORE, ensure_save_tmp_dir, get_save_key
from .saves import labs_of_the_caller, owner_of_the_call, the_store, why_not_restorable
from .start import ProjectSetup, check_grade_class, create_project_directories, engine_of_new_project, \
    finalize_project, images_from_other_stores, quit_if_no_switch_modes, requested_engine, reserve_room, \
    rollback_project, set_cables, user_public_dir_of_lab
from .. import hints as hints_log
from .. import params, project_files, save_store
from ..engine import ENGINES_THAT_NEED_ROOT, EngineError, allowed_engine_names, docker_store, get_engine, \
    save_format
from ..engine.base import MachineIds
from ..files_transfert import deploy_exetests
from ..params import SRE
from ..progress import register_progress_handlers, emit_project_created
from ..save_archive import DecryptingReader, SavedEntry, derive_key, extract_payload, header_aad, \
    lab_cli_arg_from_lab_name, read_header
from ..utils import NO_LOCAL_RUN, adjust_new_project, called_by_web_agent, error_quit, in_user_mode, \
    local_run_disabled, \
    local_save_restore_allowed, log_error, set_lab_dir_and_import_module, sources_of_lab, \
    student_at_the_host, \
    user_not_allowed_in_exam_mode
from ..utils_privileges import drop_privileges_permanently_if_not_needed, drop_privileges_temporarily, \
    gain_privileges, gain_privileges_if_needed, lab_part, lab_part_is_apart, set_sudo_uid_for_username
from ..wipe import remove_lab_leftovers

# what the part of the restore that touches the lab and the command say to each other
_STEP, _EXTRACTED, _NAME, _HAND_OVER = 'step', 'extracted', 'name', 'hand_over'
_RUNNING_LAB_NAME, _USER_PUBLIC_DIR = 'running_lab_name', 'user_public_dir'
_SAVED, _UIDS, _GIDS = 'saved', 'uids', 'gids'

_SUBUID, _SUBGID = '/etc/subuid', '/etc/subgid'

# The archive an engine restores the machines from: written by the restore from what it read in
# the one of the save file.  A name the payload of a save file cannot bring.
_CHECKED_MACHINES = 'machines.checked.tar'

WHOLE_IMAGES_NEED_PRIVILEGES = "this save file holds whole images: restoring it requires privileges"
WHOLE_IMAGES_NEED_THE_OPTION = ("this save file holds whole images: restoring it puts them in the image store of "
                                "this host, under the names the file gives them (add --full-images to do so)")


def action_restore():
    engine = requested_engine()
    instructor_mode = bool(getattr(SRE.args, 'instructor_mode', False))
    if instructor_mode and in_user_mode():
        error_quit("--instructor-mode is not available in user mode")
    full_images = bool(getattr(SRE.args, 'full_images', False))
    if full_images and in_user_mode():
        error_quit("--full-images is only available to privileged users")
    user_not_allowed_in_exam_mode()
    save_file = SRE.args.save_file
    store_id = getattr(SRE.args, 'store', None)
    if store_id:
        if save_file is not None:
            error_quit("--store names the saved project: no save file with it")
        if full_images:
            error_quit("--full-images goes with a save file: a saved project of the web site holds no whole image")
        running_lab_name = restore_from_store(store_id, instructor_mode, engine)
        if not in_user_mode():
            print(running_lab_name)
        return
    if getattr(SRE.args, 'owner', None):
        error_quit("--owner goes with --store")
    if save_file is None:
        error_quit(f"which save file? ('{params.save_stdio_arg}' reads it from stdin; --store ID for a saved project)")
    if save_file == params.save_stdio_arg:
        source = sys.stdin.buffer
    else:
        if in_user_mode():
            error_quit(f"in user mode the save file is read from stdin (use '{params.save_stdio_arg}')")
        gain_privileges()
        try:
            source = open(save_file, 'rb')
        except OSError as e:
            error_quit(f"cannot open '{save_file}': {e}")
        finally:
            drop_privileges_temporarily()
    # what the web agent restores comes from the saved projects, never from a file of the user
    running_lab_name = do_action_restore(source, register_progress=True, instructor_mode=instructor_mode,
                                         engine=engine,
                                         from_a_file_of_the_user=in_user_mode() and not called_by_web_agent(),
                                         by_a_student_at_the_host=student_at_the_host(), full_images=full_images)
    if not in_user_mode():
        print(running_lab_name)


def restore_from_store(save_id: str, instructor_mode: bool = False, engine: str | None = None) -> str:
    """``sre restore --store ID``: one of the saved projects of the caller (of ``--owner``, or
    whoever has that id, for a privileged caller) restored as a new project, under the rules
    of the web agent (``save_restore``); the new running lab name."""
    store = the_store()
    try:
        if in_user_mode() or getattr(SRE.args, 'owner', None):
            owner = owner_of_the_call(store)
        else:
            if not store.keys.valid_id(save_id):
                raise save_store.StoreRefused(save_store.UNKNOWN)
            owners = [entry[store.keys.KEY_OWNER] for entry in store.list()[save_store.ANSWER_SAVES]
                      if entry[store.keys.KEY_ID] == save_id]
            if len(owners) != 1:
                raise save_store.StoreRefused(save_store.UNKNOWN)
            owner = owners[0]
        entry = store.get(owner, save_id)
        why_not = why_not_restorable(store, entry, labs_of_the_caller())
        if why_not:
            error_quit(f"this saved project cannot be restored here: {why_not}")
        reader = store.reader(owner, save_id)
        try:
            return do_action_restore(reader, register_progress=True, instructor_mode=instructor_mode,
                                     engine=engine, by_a_student_at_the_host=student_at_the_host())
        except BaseException:
            # a save the store refuses to give whole (damaged, removed meanwhile) reaches the
            # restore cut short: what the store says is the reason to tell, after the other
            refusal = reader.refusal()
            if refusal is not None:
                raise refusal from None
            raise
        finally:
            reader.close()
    except save_store.StoreRefused as e:
        error_quit(e.message)


class _MadeDirectories:
    """The two directories of a new project when the command itself makes them: on a host
    where root is given up before the code of a lab, the part of the restore that touches the
    lab is a process without root, and the command, which works in these directories as root
    afterwards (the hand-over, the removal after a failure), only does in directories of its own
    making, held by their descriptors.  ``projects/`` and the user public dir are the account's:
    a name there may be made to name something else at any time."""

    def __init__(self):
        self.running_lab_name = None
        self.user_public_dir = None
        self._projects = self._project = self._public_parent = self._public = None

    @property
    def project(self) -> int:
        return self._project

    @property
    def public(self) -> int:
        return self._public

    def make(self, lab_name: str):
        """Choose the name of the new project and make its directory, then its user public dir,
        as `sre start` names and makes them, with the rights of the account."""
        os.makedirs(params.sre_projects_dir, mode=0o755, exist_ok=True)
        os.makedirs(params.sre_user_public_dir, exist_ok=True)
        self._projects = project_files.open_directory(params.sre_projects_dir)
        now = datetime.datetime.now()
        while self._project is None:
            running_lab_name = params.get_running_lab_name(lab_name=lab_name, instance_start_date=now)
            try:
                self._project = project_files.make_directory(self._projects, running_lab_name, 0o755)
                self.running_lab_name = running_lab_name
            except FileExistsError:
                # same-second collision with another instance of the same lab
                now += datetime.timedelta(seconds=1)
        self._public_parent = project_files.open_directory(params.sre_user_public_dir)
        base = os.path.basename(user_public_dir_of_lab(self.running_lab_name))
        name, counter = base, 1
        while self._public is None:
            try:
                self._public = project_files.make_directory(self._public_parent, name, 0o755)
                self.user_public_dir = os.path.join(params.sre_user_public_dir, name)
            except FileExistsError:
                name = f"{base}_{counter}"
                counter += 1

    def remove(self):
        """After a failure: what the lab part left in the two directories, and the directories.
        As root: a machine may have written there before it was removed."""
        errors: list[str] = []
        gain_privileges()
        try:
            if self._public is not None:
                project_files.remove_made_directory(self._public_parent, os.path.basename(self.user_public_dir),
                                                    self._public, self.user_public_dir, errors)
            if self._project is not None:
                project_files.remove_made_directory(self._projects, self.running_lab_name, self._project,
                                                    params.public_lab_dir(self.running_lab_name), errors)
        finally:
            drop_privileges_temporarily()
        for error in errors:
            log_error(f"rollback: cannot remove {error}")

    def close(self):
        for fd in (self._public, self._public_parent, self._project, self._projects):
            if fd is not None:
                with contextlib.suppress(OSError):
                    os.close(fd)
        self._projects = self._project = self._public_parent = self._public = None


def _remove_machines_left(running_lab_name: str):
    """After a lab part that ran apart and failed: the machines it may have left.  It removes
    its own when it can (`rollback_project`); one that was killed could not, and the directories
    of the project are about to go, after which no command but a wipe would find those
    machines.  Asked of every engine of the host, by the name the command gave the project (the
    hash of a project is its name's), with the rights of the account: on such a host no engine
    needs root.  Nothing to remove is the ordinary case."""
    for engine_name in allowed_engine_names():
        if engine_name in ENGINES_THAT_NEED_ROOT:
            continue
        errors: list[str] = []
        try:
            engine = get_engine(engine_name)
            lab_hash = engine.lab_hash(running_lab_name)
            engine.undeploy(lab_hash)
            remove_lab_leftovers(lab_hash, errors, engine)
        except Exception as e:      # what the command reports is the failure of the restore
            errors.append(str(e) or type(e).__name__)
        for error in errors:
            log_error(f"rollback: cannot remove {error}")


def _machines_of_the_file(archive: str, full_images: bool) -> dict | None:
    """What the archive of the machines of a save file says of them (machine name →
    `save_format.SavedMachine`), read by SRE's own reader: nothing of a save file reaches an
    engine unread.  ``None`` for a file that holds whole images, which only a privileged caller
    who asks for it (*full_images*) restores: the engine then loads them into the image store of
    the host under the names the file gives them, and such a name may be one the site uses."""
    try:
        mode, machines = save_format.read_archive(archive)
    except EngineError as e:
        error_quit(str(e))
    if mode == save_format.MODE_DIFF:
        return machines
    if in_user_mode():
        error_quit(WHOLE_IMAGES_NEED_PRIVILEGES)
    if not full_images:
        error_quit(WHOLE_IMAGES_NEED_THE_OPTION)
    return None


def _machines_to_restore(machines: dict, images: dict) -> dict:
    """Of the *machines* a save file holds, those the lab has (*images*: the image the lab gives
    each of its machines).  In user mode each must have been saved from an image of the
    repository of the lab's: the version is the file's (a project saved before the image of its
    lab changed, or on another host, restores on the image it was saved from), the repository is
    not: a file a student wrote would have the host fetch and run an image of their choice."""
    kept = {name: saved for name, saved in machines.items() if name in images}
    if in_user_mode():
        for name in sorted(kept):
            if save_format.repository_of(kept[name].image) != save_format.repository_of(str(images[name])):
                error_quit(f"this save file was made with another image than the one of the lab for machine '{name}' "
                           f"({kept[name].image}, the lab has {images[name]}): restoring it requires privileges")
    return kept


def _archive_for_the_engine(archive: str, tmp: str, lab_hash: str, machines: dict) -> str:
    """The archive the engine restores *machines* from, written in *tmp* from what was read in
    *archive*, which is removed: the manifest is SRE's and, of the file, only the diff of each
    of these machines is copied."""
    checked = os.path.join(tmp, _CHECKED_MACHINES)
    try:
        save_format.write_checked(archive, checked, lab_hash, machines)
    except EngineError as e:
        error_quit(str(e))
    with contextlib.suppress(OSError):
        os.unlink(archive)
    return checked


def do_action_restore(source, register_progress: bool = False, instructor_mode: bool = False,
                      engine: str | None = None, from_a_file_of_the_user: bool = False,
                      by_a_student_at_the_host: bool = False, full_images: bool = False) -> str:
    """Restore the save file read from the binary stream *source*; return the new running lab name.
    *instructor_mode* puts the new project in instructor mode (a save file does not carry it).
    *engine*: the container engine a privileged caller asks for; without one the new project
    gets the first engine of the host that its lab accepts, whatever engine made the save.
    *from_a_file_of_the_user*: the stream is a file a student gives (a user-mode restore from
    stdin that is not the web agent's), which a lab may refuse (``allow_local_save_restore =
    False``).  *by_a_student_at_the_host*: the restore is asked by a student at the host itself
    (`utils.student_at_the_host`), for whom a lab that sets ``disable_local_run`` is refused,
    and a hidden lab (``params.exam_only_affix``) is a lab that does not exist: the new project
    would be one started here.  *full_images*: a privileged caller accepts a
    file that holds whole images (``--full-images``).  A *source* with a ``drain()`` (a saved
    project of the store) is read to its end and checked before anything is started.

    Everything that imports the lab or runs its code is in `steps` below
    (`utils_privileges.lab_part`): on a host where root is given up before the code of a lab,
    a process without root, which asks this command for the three things that are not its
    own to do: hearing the store out, the name of the new project, the hand-over of the
    restored files to their owners."""
    meta, header_json = read_header(source)

    lab_cli_arg, is_path = lab_cli_arg_from_lab_name(meta.lab_name)
    if is_path and in_user_mode():
        error_quit("this save file refers to a lab outside the lab directory; restoring it requires privileges")
    lab_path = Path(lab_cli_arg).resolve() if is_path else None
    debug_project = bool(meta.debug_project) and not in_user_mode()
    apart = lab_part_is_apart()
    made = _MadeDirectories()
    chosen = {}     # the name the command gave the new project

    # The temp dir is made by the command, before the part that touches the lab: owned by sre,
    # and removed whatever becomes of that part.
    ensure_save_tmp_dir()
    with tempfile.TemporaryDirectory(dir=params.save_tmp_dir, prefix='restore-') as tmp:

        def steps():
            if is_path:
                module_rvlab, lab_name, _, current_srelab_file = set_lab_dir_and_import_module(
                    start_projet=True, lab_cli_arg=None, path=lab_path)
            else:
                module_rvlab, lab_name, _, current_srelab_file = set_lab_dir_and_import_module(
                    start_projet=True, lab_cli_arg=lab_cli_arg, path=None,
                    for_a_student_at_the_host=by_a_student_at_the_host)
            # the sources this project is restored with, read with the rights of the import
            sources = sources_of_lab(module_rvlab)
            if not getattr(module_rvlab, 'allow_save_restore', False):
                error_quit("save/restore is not allowed for this lab (set allow_save_restore = True in the lab file)")
            if from_a_file_of_the_user and not local_save_restore_allowed(module_rvlab):
                error_quit(NO_LOCAL_RESTORE)
            # The script of the lab runs again, as at a start: a save file is the student's to
            # write, so the parameters of the saved project are not taken from it.  The flavor
            # is the one of the saved data.
            adjustment = adjust_new_project(module_rvlab, lab_name, current_srelab_file,
                                            debug_project=debug_project, instructor_mode=instructor_mode,
                                            restore=True)
            if by_a_student_at_the_host and local_run_disabled(module_rvlab):
                error_quit(NO_LOCAL_RUN)
            engine_name = engine_of_new_project(module_rvlab, engine)
            get_engine(engine_name).require_save_restore()
            check_grade_class(module_rvlab, current_srelab_file)

            stream = source
            save_key = get_save_key(module_rvlab)
            if meta.encrypted:
                if save_key is None:
                    error_quit("this save file is encrypted but the lab defines no save_key")
                try:
                    salt = bytes.fromhex(meta.kdf_salt)
                except ValueError:
                    error_quit("invalid save file header: bad kdf_salt")
                stream = DecryptingReader(source, derive_key(save_key, salt, int(meta.kdf_iterations)),
                                          header_aad(header_json))
            elif save_key is not None:
                if in_user_mode():
                    error_quit("this lab only accepts encrypted save files")
                log_error("warning: restoring a cleartext save file although the lab defines save_key")

            saved = extract_payload(stream, tmp)
            if isinstance(stream, DecryptingReader):
                stream.finish()
            # a saved project the store found damaged ends here, nothing started
            yield {_STEP: _EXTRACTED}

            # read before the new project has a name, and long before an engine
            saved_machines = os.path.join(tmp, params.save_kathara_name)
            machines_of_the_file = _machines_of_the_file(saved_machines, full_images)

            data = module_rvlab.Data.load_from_json_file(os.path.join(tmp, params.data_json_name))

            named = yield {_STEP: _NAME}
            running_lab_name = named[_RUNNING_LAB_NAME]

            setup = ProjectSetup(running_lab_name=running_lab_name, engine_name=engine_name)
            try:
                # answers/ and shared/ stay closed until the saved files are there with their owners:
                # in directories open to everybody, a link planted meanwhile would send the copy, or
                # the change of owner made as root, somewhere else
                create_project_directories(setup, module_rvlab, current_srelab_file, debug_project=debug_project,
                                           instructor_mode=instructor_mode, open_to_the_student=False,
                                           made_user_public_dir=named.get(_USER_PUBLIC_DIR),
                                           adjusted=(adjustment.record(with_flavor=False)
                                                     if adjustment is not None else None),
                                           sources=sources)
                _copy_saved_project_files(tmp, setup)

                net_scheme = module_rvlab.NetScheme(data=data, running_lab_name=running_lab_name)
                net_scheme.engine_name = engine_name
                setup.net_scheme = net_scheme
                if machines_of_the_file is not None:
                    # the engine is given an archive of SRE's own writing, never the one of the file
                    saved_machines = _archive_for_the_engine(
                        saved_machines, tmp, net_scheme.engine.lab_hash(running_lab_name),
                        _machines_to_restore(machines_of_the_file, net_scheme.get_images()))
                # the ids the users of the new machines will have on the host: the files the saved
                # machines owned go to the same users of the new ones
                machine_ids = net_scheme.engine.reserve_machine_ids()
                yield {_STEP: _HAND_OVER,
                       _SAVED: {member: [entry.mode, list(entry.machine_ids) if entry.machine_ids is not None else None]
                                for member, entry in saved.items()},
                       _UIDS: machine_ids.uids if machine_ids is not None else None,
                       _GIDS: machine_ids.gids if machine_ids is not None else None}
                drop_privileges_permanently_if_not_needed(net_scheme)

                lab = net_scheme.get_new_lab_from_scheme()
                if setup.shared_dir is not None:
                    lab.shared_path = setup.shared_dir

                if register_progress:
                    register_progress_handlers(net_scheme.engine)

                set_sudo_uid_for_username(SRE.username)
                gain_privileges_if_needed(net_scheme)
                reserve_room(module_rvlab, net_scheme)
                images_from_other_stores(net_scheme, save_archive=saved_machines, report=register_progress)
                set_cables(module_rvlab, net_scheme, lab)
                # The engine prepares the devices (their image, their saved files) and deploys in
                # one go: flag the lab as deployed beforehand so that a failure half-way through still
                # undeploys what was created (undeploying a hash with no container is a no-op).
                setup.lab_deployed = True
                net_scheme.engine.restore(saved_machines, lab, temp_dir=tmp)

                # deploy_exetests: refresh exetests.py in the containers (lib may have changed since the save)
                finalize_project(setup, module_rvlab, net_scheme, lab, data,
                                 state=params.restore_state_name, pre_state=deploy_exetests)
                emit_project_created(running_lab_name)
            except BaseException as e:
                rollback_project(setup)
                quit_if_no_switch_modes(setup.net_scheme, e)
                raise
            return running_lab_name

        def of_the_command(request):
            """What the lab part asks of the command.  When it runs apart, what it says comes
            from a process that runs the code of a lab: checked, never believed."""
            step = request.get(_STEP) if isinstance(request, dict) else None
            if step == _EXTRACTED:
                drain = getattr(source, 'drain', None)
                if drain is not None:
                    drain()
                return None
            if step == _NAME and not chosen:
                lab_name = params.get_lab_name_from_cli_arg(lab_path if is_path else lab_cli_arg, is_path=is_path)
                if apart:
                    made.make(lab_name)
                    chosen[_RUNNING_LAB_NAME] = made.running_lab_name
                    return {_RUNNING_LAB_NAME: made.running_lab_name, _USER_PUBLIC_DIR: made.user_public_dir}
                now = datetime.datetime.now()
                running_lab_name = params.get_running_lab_name(lab_name=lab_name, instance_start_date=now)
                while os.path.exists(params.public_lab_dir(running_lab_name)):
                    # same-second collision with another instance of the same lab
                    now += datetime.timedelta(seconds=1)
                    running_lab_name = params.get_running_lab_name(lab_name=lab_name, instance_start_date=now)
                chosen[_RUNNING_LAB_NAME] = running_lab_name
                return {_RUNNING_LAB_NAME: running_lab_name, _USER_PUBLIC_DIR: None}
            if step == _HAND_OVER and chosen:
                saved, machine_ids = _what_the_lab_part_says(request, apart)
                try:
                    with contextlib.ExitStack() as opened:
                        if apart:
                            project, public = made.project, made.public
                        else:
                            project = project_files.open_directory(params.public_lab_dir(chosen[_RUNNING_LAB_NAME]))
                            opened.callback(os.close, project)
                            public = project_files.open_public_directory(chosen[_RUNNING_LAB_NAME])
                            if public is not None:
                                opened.callback(os.close, public)
                        _hand_over_restored_files(project, public, saved, machine_ids)
                except OSError as e:
                    # a directory of the new project that is not what was made (a link in its place)
                    error_quit(f"restore: cannot give the restored files to their owners: {e.strerror or e}")
                return None
            error_quit("restore: the part that runs the lab asks for what it may not")

        try:
            keep = (source.fileno(),)
        except (AttributeError, OSError, ValueError):
            keep = ()
        keep += docker_store.descriptors()      # the lab part asks the Docker store of the host for the images
        try:
            running_lab_name = lab_part(steps, of_the_command, keep_fds=keep)
            if apart:
                if not chosen:
                    error_quit("restore: the part that runs the lab ended without a project")
                running_lab_name = chosen[_RUNNING_LAB_NAME]    # the name the command gave, whatever it says
        except BaseException:
            if apart:
                # the lab part undid its machines if it could; the directories are the command's
                if chosen:
                    _remove_machines_left(chosen[_RUNNING_LAB_NAME])
                made.remove()
            raise
        finally:
            made.close()
    return running_lab_name


def _what_the_lab_part_says(request: dict, apart: bool):
    """``(saved, machine_ids)`` of a hand-over request: what the save file says of the files of
    ``user_public/`` and ``mnt/`` (``{member: SavedEntry}``), and the ids on the host of the users
    of the new machines (``MachineIds``, ``None`` when the engine cannot tell).

    From a lab part that runs apart, nothing more than this is accepted: permission bits (no
    set-user-id, set-group-id nor sticky bit), and for the machines only ids of the host that
    belong to the accounts that run machines on such a host (their ranges of ``/etc/subuid``
    and ``/etc/subgid``): root gives files to nobody else on the word of that process.  The
    student is who the command knows, never who the lab part says."""
    def an_id(value, most: int = 2 ** 32 - 1):
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= most:
            raise ValueError(value)
        return value

    try:
        saved = {}
        for member, (mode, ids) in request[_SAVED].items():
            if not isinstance(member, str):
                raise ValueError(member)
            saved[member] = SavedEntry(an_id(mode) & 0o777, None if ids is None else (an_id(ids[0]), an_id(ids[1])))
        if request[_UIDS] is None or request[_GIDS] is None:
            return saved, None
        segments = []
        for name, subordinate in ((_UIDS, _SUBUID), (_GIDS, _SUBGID)):
            ranges = project_files.subordinate_ranges(subordinate, (params.sre_user, params.kvm_user)) if apart else None
            checked = []
            for in_the_machines, on_the_host, count in request[name]:
                segment = (an_id(in_the_machines), an_id(on_the_host), an_id(count, most=2 ** 32))
                if ranges is not None and not project_files.within_ranges(ranges, segment[1], segment[2]):
                    raise ValueError(segment)
                checked.append(segment)
            segments.append(checked)
        return saved, MachineIds(*segments)
    except (LookupError, TypeError, ValueError, AttributeError):
        error_quit("restore: what the part that runs the lab says of the restored files cannot be used")


def _copy_saved_project_files(tmp: str, setup: ProjectSetup):
    """Copy the extracted files into the directories of the new project, which nobody else can
    write in yet (`create_project_directories(open_to_the_student=False)`)."""
    running_lab_name = setup.running_lab_name
    for member, dest in ((params.answer_dir_name, params.answers_dir(running_lab_name)),
                         (params.files_dir_name, params.files_dir(running_lab_name)),
                         (params.save_user_public_member, setup.user_public_dir),
                         (params.private_mount_dir_name, params.private_mount_dir(running_lab_name))):
        src = os.path.join(tmp, member)
        if dest and os.path.isdir(src):
            shutil.copytree(src, dest, symlinks=True, dirs_exist_ok=True)
    # copytree gives a directory the mode of the one it copies: closed again until the hand-over
    for closed in (params.answers_dir(running_lab_name), setup.shared_dir):
        if closed and os.path.isdir(closed):
            os.chmod(closed, 0o700)
    # The hints the student took in the saved project: the new one shows them, and counts them.
    # A save file is the student's to write: its entries are read one by one and the log of the
    # new project is written from them, never copied.
    hints_taken = hints_log.read_log(os.path.join(tmp, params.hints_log_name))
    if hints_taken:
        hints_log.write_log(params.hints_log_filename(running_lab_name), hints_taken)


def _hand_over_restored_files(project: int, public: int | None, saved: dict, machine_ids,
                              links_protected: bool | None = None):
    """Give the restored files their owners and modes, then open the project to the student.
    *project*, *public*: descriptors of the directory of the new project and of its user public
    dir (``None`` without one); *saved*: what the save file says (``extract_payload``).

    The extraction (tarfile data filter) dropped owners, directory modes and group/other write
    bits, and the files were copied as the sre account.  When running as root:

    - ``answers/`` and the user public dir (``shared/``, the volumes) go to the student;
    - with *machine_ids* (the ids on the host of the users of the machines about to be made:
      the same ids with Docker, those of the uid range of the new project with Podman), a file
      or directory of ``shared/`` or of a volume that the save recorded as a machine's goes to
      the same user of the new machines, and every entry the save describes gets its saved mode
      back.  Otherwise a user of a machine reads its own file again only if anybody may: with
      Podman its root is nobody special on the host, with Docker any user but root.

    Last of all the modes `sre start` uses: ``answers/`` 0o777 with 0o666 files, ``shared/`` and
    the volume directories 0o777.  Until then nobody but sre and root could enter them.

    The directories are the account's, and may be the work of a process that runs the code of
    a lab: every owner and mode is set through a descriptor, in trees walked by descriptors
    (``project_files``), and nothing is done by a path."""
    student = None
    if os.getuid() == 0 and SRE.username:
        try:
            pw = pwd.getpwnam(SRE.username)
            student = (pw.pw_uid, pw.pw_gid)
        except KeyError:
            student = None
    as_root = os.getuid() == 0

    def of_the_machines(member: str):
        """(the owner on the host, the mode) the save file asks for *member*, each None when it
        says nothing a machine with ids of its own would need."""
        entry = saved.get(member) if machine_ids is not None else None
        if entry is None:
            return None, None
        owner = machine_ids.to_host(*entry.machine_ids) if as_root and entry.machine_ids is not None else None
        return owner, entry.mode

    def in_answers(relative: str, st: os.stat_result):
        return student, (0o666 if os.sep not in relative and stat.S_ISREG(st.st_mode) else None)

    def in_user_public(relative: str, st: os.stat_result):
        if os.sep not in relative:      # shared/, a volume: the student's, opened at the end
            return student, None
        owner, mode = of_the_machines(os.path.join(params.save_user_public_member, relative))
        return owner or student, mode

    def in_mnt(relative: str, st: os.stat_result):
        if os.sep not in relative:
            return None, None
        return of_the_machines(os.path.join(params.private_mount_dir_name, relative))

    def cannot(top: str):
        def told(error: OSError):
            log_error(f"restore: cannot set the owner or the mode of '{os.path.join(top, error.filename or '')}': "
                      f"{error.strerror or error}")
        return told

    gain_privileges()
    try:
        with contextlib.ExitStack() as opened:
            answers = project_files.open_subdirectory(project, params.answer_dir_name)
            opened.callback(os.close, answers)
            try:
                mnt = project_files.open_subdirectory(project, params.private_dir_name, params.private_mount_dir_name)
                opened.callback(os.close, mnt)
            except OSError:
                mnt = None      # a lab without volume
            tops = ((answers, in_answers, params.answer_dir_name),
                    (public, in_user_public, params.save_user_public_member),
                    (mnt, in_mnt, params.private_mount_dir_name))
            for top, choose, name in tops:
                if top is not None:
                    project_files.set_owners_and_modes(top, choose, cannot(name), links_protected)
            # opened last
            for top, _, name in tops[1:]:
                if top is not None:
                    project_files.set_mode_of_directories(top, 0o777, cannot(name))
            if public is not None:
                project_files.set_directory(public, mode=0o755)
            project_files.set_directory(answers, mode=0o777)
    finally:
        drop_privileges_temporarily()
