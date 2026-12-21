from .. import params, project_files
from ..engine import engine_of_project
from ..utils import set_all_variables_for_action, user_not_allowed_in_exam_mode, resolve_running_lab_name, \
    error_quit, cannot_remove_message
from ..params import SRE
from ..utils_privileges import gain_privileges, drop_privileges_permanently, drop_privileges_temporarily, \
    root_only_at_entry, set_sudo_uid_for_username
from ..wipe import remove_lab_leftovers


def action_stop():
    user_not_allowed_in_exam_mode()
    errors = stop_running_lab(running_lab_name=resolve_running_lab_name(SRE.args.running_lab))
    if errors:
        error_quit(cannot_remove_message(errors))


def undeploy_users(running_lab_name: str, privileged: bool | None) -> list[str]:
    """Users whose Kathara `user` label may carry the containers of *running_lab_name*.

    Kathara only undeploys the containers whose `user` label matches the calling user
    (`SUDO_UID` when the real uid is 0, see tests/test_state_privileges.py).  Non-privileged
    labs are deployed after a permanent drop to sre, so their containers are labelled with
    sre; privileged labs are deployed as root with `SUDO_UID` = owner, so they are labelled
    with the owner.  When the kind of lab is unknown (`privileged is None`), both labels are
    tried: undeploying a label that carries no container is a no-op.
    """
    owner = params.get_username_from_running_lab_name(running_lab_name)
    if privileged is None:
        return list(dict.fromkeys([params.sre_user, owner]))
    return [owner if privileged else params.sre_user]


def remove_project_directories(running_lab_name: str, errors: list[str]) -> None:
    """Remove the user public dir (`/home/sre/<abbr>`) and the project dir of *running_lab_name*.

    Must run as root: the machines leave in `shared/` and in the volume dirs files the sre user
    cannot delete (root's with Docker, those of the uids of the machines with the other engines),
    and so does a student.  Both directories are the account's, and their names nothing root can
    rely on: they are reached and emptied by descriptors, no link followed (`project_files`),
    and the public directory is the one the link of the project names only when it is one
    `sre start` makes (`project_files.public_directory_of`).  Each entry that cannot be removed
    is appended to *errors* (the rest is removed anyway) so that the caller can drop its
    privileges before reporting them.
    """
    user_public_dir = project_files.public_directory_of(running_lab_name)
    if user_public_dir is not None:
        project_files.remove_tree(user_public_dir, errors)
    project_files.remove_tree(params.public_lab_dir(running_lab_name), errors)


def stop_running_lab(running_lab_name: str, lab_hash: str = None, multi_project: bool = False) -> list[str]:
    """Undeploy the containers of *running_lab_name*, force-remove whatever still carries its lab
    hash (see `wipe.remove_lab_leftovers`), then remove its directories as root (see
    `remove_project_directories`).  Privileges are dropped in every case: temporarily when
    *multi_project* (the caller goes on with other projects), permanently otherwise.
    Returns the entries that could not be removed (empty on success).

    *lab_hash* not ``None``: the lab is not imported (a caller that stops several projects, or
    one whose lab file may no longer load).  Its value is not used: the hash is the one the
    engine gives the name of the project, never one read in a file of the project, which the
    account of the engine writes while the engine removes by that hash as root.

    On a host where root is given up before the code of a lab (`root_only_at_entry`), the lab is
    never imported here, and an engine that needs no root is called with the effective uid of
    the account: root is raised for the directories alone."""
    privileged = None
    engine = engine_of_project(running_lab_name)    # read before the directories go
    only_at_entry = root_only_at_entry()
    if lab_hash is None and not only_at_entry:
        # the lab as its file says: what the titles.json of its directory overwrites is not
        # asked, so a faulty entry there does not keep the project from being closed
        module_rvlab, net_scheme = set_all_variables_for_action(running_lab_name=running_lab_name,
                                                                lab_settings=False)
        privileged = net_scheme.has_privileged_machines()
    lab_hash = engine.lab_hash(running_lab_name)
    errors: list[str] = []
    root_for_the_engine = engine.needs_root or not only_at_entry
    if root_for_the_engine:
        gain_privileges()
    try:
        for user in undeploy_users(running_lab_name, privileged):
            set_sudo_uid_for_username(user)
            engine.undeploy(lab_hash)
        remove_lab_leftovers(lab_hash, errors, engine)
        if not root_for_the_engine:
            gain_privileges()
        remove_project_directories(running_lab_name, errors)
    finally:
        if multi_project:
            drop_privileges_temporarily()
        else:
            drop_privileges_permanently()
    return errors
