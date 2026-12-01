"""``sre save <running_lab>``: save a running project (device filesystems captured by the
engine, with the patched Kathara ``save_lab``, + the project files) into a single save file.

In user mode the file is written to stdout (the GUI, running as the student, redirects it
to the file chosen in the dialog); privileged users may use ``-o FILE``.  ``--store`` sends
it to the saved projects of the web site instead (``save_store.py``), where the user finds it
on every host and on the web site, and which a lab may be restricted to
(``allow_local_save_restore = False``: no file of the student).
"""
import datetime
import json
import os
import pwd
import secrets
import sys
import tempfile
from pathlib import Path

from .saves import check_limit, labs_of_the_caller, owner_of_the_call, the_store
from .state import do_action_state
from .. import params, save_store
from ..params import SRE
from ..save_archive import (SaveMeta, EncryptingWriter, derive_key, header_aad, lab_cli_arg_from_lab_name,
                            write_header, write_payload)
from ..utils import called_by_web_agent, error_quit, in_user_mode, local_save_restore_allowed, \
    resolve_running_lab_name, set_all_variables_for_action, user_not_allowed_in_exam_mode
from ..utils_privileges import drop_privileges_temporarily, gain_privileges, set_sudo_uid_for_username


#: what a student is told for a lab that sets allow_local_save_restore = False
NO_LOCAL_SAVE = "this lab is not saved to a file: only into your saved projects"
NO_LOCAL_RESTORE = "this lab is not restored from a file: only from your saved projects"


def action_save():
    user_not_allowed_in_exam_mode()
    output = getattr(SRE.args, 'output', None)
    full_images = bool(getattr(SRE.args, 'full_images', False))
    to_store = bool(getattr(SRE.args, 'store', False))
    comment = getattr(SRE.args, 'comment', None)
    if in_user_mode():
        if output is not None:
            error_quit("-o/--output is not available in user mode (the save file is written to stdout)")
        if full_images:
            error_quit("--full-images is only available to privileged users")
    if to_store and (output is not None or full_images):
        error_quit("--store goes with neither -o/--output nor --full-images")
    if not to_store and (comment is not None or getattr(SRE.args, 'owner', None)):
        error_quit("--comment and --owner go with --store")
    # The ownership check is in resolve_running_lab_name (user mode: the caller's own projects
    # and those started by root, `sre start -p ...`, which stay savable from the GUI).
    running_lab_name = resolve_running_lab_name(SRE.args.running_lab)
    # a project of an exam of the web site (the mark of the web agent of the host): its owner
    # does not save it, to a file or to the saved projects, as on a host in exam mode
    if in_user_mode() and running_lab_name in save_store.host.exam_projects:
        error_quit("an exam project cannot be saved")
    if to_store:
        save_to_store(running_lab_name, comment or '')
        return
    # what the web agent saves goes to the saved projects, never to a file of the user
    do_action_save(running_lab_name=running_lab_name, output=output, full_images=full_images,
                   to_a_file_of_the_user=in_user_mode() and not called_by_web_agent())


def save_to_store(running_lab_name: str, comment: str):
    """``sre save --store``: the project saved as a new saved project of the caller (of
    ``--owner``, else of the owner of the project, for a privileged caller), under the rules
    of the web agent (``project_save``): a lab of the list of the labs — a project started
    from a path would not be restored —, the limit of the user, room in the store.  Prints
    the entry of the save, one line of JSON."""
    store = the_store()
    project_owner = params.get_username_from_running_lab_name(running_lab_name)
    owner = owner_of_the_call(store, default=project_owner)
    lab, is_path = lab_cli_arg_from_lab_name(params.get_lab_name_from_running_lab_name(running_lab_name))
    if is_path or lab not in labs_of_the_caller():
        error_quit("this project cannot go to the saved projects: its lab is not in the list of the labs")
    keys = store.keys
    sidecar = {keys.KEY_FULLNAME: save_store.fullname_of(owner), keys.KEY_GROUP: '',
               keys.KEY_PROJECT: running_lab_name, keys.KEY_PROJECT_OWNER: project_owner,
               keys.KEY_COMMENT: comment, keys.KEY_EXAM: running_lab_name in store.exam_projects,
               keys.KEY_INSTRUCTOR_MODE: os.path.exists(params.instructor_mode_marker_filename(running_lab_name))}
    try:
        listing = store.list(owner)
        check_limit(store, owner, listing)
        store.check_space(listing)
        entry = store.save(owner, lambda stream: do_action_save(running_lab_name, out_fileobj=stream), sidecar)
    except save_store.StoreRefused as e:
        error_quit(e.message)
    print(json.dumps(entry, ensure_ascii=False))


def ensure_save_tmp_dir():
    """Create ``params.save_tmp_dir`` (owned by sre, mode 0o700).  When the parent is not
    writable by sre (root-owned ``/var/lib/sre``), create it as root and hand it to sre."""
    try:
        os.makedirs(params.save_tmp_dir, mode=0o700, exist_ok=True)
        return
    except PermissionError:
        if os.getuid() != 0:
            error_quit(f"cannot create '{params.save_tmp_dir}'")
    gain_privileges()
    try:
        os.makedirs(params.save_tmp_dir, mode=0o700, exist_ok=True)
        os.chown(params.save_tmp_dir, params.sre_uid, params.docker_gid)
    except OSError as e:
        error_quit(f"cannot create '{params.save_tmp_dir}': {e}")
    finally:
        drop_privileges_temporarily()


def get_save_key(module_rvlab):
    """Return the lab's ``save_key`` (None when the lab does not define one)."""
    save_key = getattr(module_rvlab, 'save_key', None)
    if save_key is None:
        return None
    if not isinstance(save_key, str) or not save_key:
        error_quit("save_key must be a non-empty string")
    return save_key


def do_action_save(running_lab_name: str, output: str | None = None, full_images: bool = False,
                   out_fileobj=None, to_a_file_of_the_user: bool = False):
    """Save *running_lab_name* to ``output`` (a path), to ``out_fileobj`` (a binary stream)
    or, when both are None, to stdout.  *to_a_file_of_the_user*: the save file will be a
    student's (a user-mode save to stdout that is not the web agent's), which a lab may refuse
    (``allow_local_save_restore = False``)."""
    module_rvlab, net_scheme = set_all_variables_for_action(running_lab_name=running_lab_name)
    if not getattr(module_rvlab, 'allow_save_restore', False):
        error_quit("save/restore is not allowed for this lab (set allow_save_restore = True in the lab file)")
    if to_a_file_of_the_user and not local_save_restore_allowed(module_rvlab):
        error_quit(NO_LOCAL_SAVE)
    engine = net_scheme.engine
    engine.require_save_restore(full_images=full_images)
    save_key = get_save_key(module_rvlab)
    owner = params.get_username_from_running_lab_name(running_lab_name)

    # The temp dir is created before any privilege change so that it is owned by sre.
    ensure_save_tmp_dir()
    with tempfile.TemporaryDirectory(dir=params.save_tmp_dir, prefix='save-') as tmp:
        kathara_tar = os.path.join(tmp, params.save_kathara_name)

        # Owner alignment (same reason as in state.py): privileged labs are labelled with the
        # owner's uid (Kathara reads SUDO_UID when the real uid is 0), non-privileged ones with
        # sre.  The real uid stays 0 and the effective uid is raised so that root can read the
        # files the containers wrote into shared/ and mnt/ (root's, or with an engine that needs
        # no root those of the uids of the machines).  With such an engine root is only raised
        # for the files: to open the output, then to read the project, and neither the `save`
        # state of the lab nor the engine runs with it.
        set_sudo_uid_for_username(owner if net_scheme.has_privileged_machines() else params.sre_user)
        root_throughout = engine.needs_root
        gain_privileges()
        out = None
        try:
            out = _open_output(output, out_fileobj)
            if not root_throughout:
                drop_privileges_temporarily()
            lab = net_scheme.get_lab_from_kathara()
            if not lab.machines:
                error_quit("no running machine found for this project")
            do_action_state(lab=lab, state=params.save_state_name, net_scheme=net_scheme,
                            project_has_directory=params.project_has_directory(running_lab_name))

            # the engine's own temporary files (the filesystem diffs of the devices) go to tmp too
            engine.save(kathara_tar, lab_hash=net_scheme.get_lab_hash(),
                        filesystem_diff=not full_images, temp_dir=tmp)
            machine_owner = _machine_owner(engine.machine_ids(net_scheme.get_lab_hash()), owner)
            if not root_throughout:
                gain_privileges()

            meta = SaveMeta(
                lab_name=params.get_lab_name_from_running_lab_name(running_lab_name),
                running_lab_name=running_lab_name,
                srelab_file=str(Path(params.srelab_link_filename(running_lab_name)).resolve()),
                username=owner,
                saved_at=datetime.datetime.now().isoformat(timespec='seconds'),
                debug_project=os.path.exists(params.debug_project_marker_filename(running_lab_name)),
                full_images=full_images,
                shared_path=bool(getattr(module_rvlab, 'shared_path', False)),
                encrypted=save_key is not None,
                kdf_salt=secrets.token_hex(16) if save_key is not None else '',
                kdf_iterations=params.save_kdf_iterations,
            )
            header_json = write_header(out, meta)
            writer = out
            if save_key is not None:
                key = derive_key(save_key, bytes.fromhex(meta.kdf_salt), meta.kdf_iterations)
                writer = EncryptingWriter(out, key, header_aad(header_json))
            write_payload(writer,
                          data_json_path=params.data_filename(running_lab_name),
                          kathara_tar_path=kathara_tar,
                          answers_dir=params.answers_dir(running_lab_name),
                          files_dir=params.files_dir(running_lab_name),
                          user_public_dir=_user_public_dir(running_lab_name),
                          mnt_dir=params.private_mount_dir(running_lab_name),
                          machine_owner=machine_owner)
            if writer is not out:
                writer.close()
            out.flush()
        finally:
            if out is not None and output is not None:
                out.close()
            drop_privileges_temporarily()


def _machine_owner(machine_ids, owner: str):
    """What a save asks for each file of shared/ and of the volumes: its owner as the machines
    of the project see it (*machine_ids*, the engine's), or ``None`` for a file that is not a
    machine's.  The files of the student and of the sre account are theirs on the host whatever
    the engine, also where the machines have the ids of the host.  Not root's: where the
    machines have the ids of the host, a file of root in shared/ is one their root wrote,
    whoever the project belongs to (elsewhere the engine says it is no machine's)."""
    not_of_the_machines = {params.sre_uid}
    try:
        not_of_the_machines.add(pwd.getpwnam(owner).pw_uid)
    except KeyError:
        pass
    not_of_the_machines.discard(0)

    def machine_owner(uid: int, gid: int):
        return None if uid in not_of_the_machines else machine_ids.to_machine(uid, gid)
    return machine_owner


def _open_output(output: str | None, out_fileobj):
    if out_fileobj is not None:
        return out_fileobj
    if output is None:
        return sys.stdout.buffer
    try:
        return open(output, 'wb')
    except OSError as e:
        error_quit(f"cannot write '{output}': {e}")


def _user_public_dir(running_lab_name: str) -> str | None:
    link = Path(params.link_to_user_public_dir(running_lab_name))
    if link.is_symlink() or link.is_dir():
        return os.path.realpath(link)
    return None
