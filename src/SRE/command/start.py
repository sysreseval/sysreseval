import dataclasses
import datetime
import inspect
import json as _json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

from .state import do_action_state
from .. import access, adjust_parameters, archive_pack, params, source_ids
from ..archive_summary import read_archive
from ..engine import EngineError, get_engine, allowed_engine_names, images_of_save, take_from_other_stores
from ..engine.choice import EngineChoiceError, choose_engine, lab_engines
from ..origin import project_origin, write_origin
from ..params import SRE
from ..progress import register_progress_handlers, emit_cables_as_hubs, emit_project_created, emit_pull

from ..utils import NO_LOCAL_RUN, adjust_new_project, cables_required, called_by_web_agent, \
    declared_lab_weight, error_quit, \
    in_user_mode, lab_flavor, local_run_disabled, log_error, set_lab_dir_and_import_module, \
    should_record_sessions, sources_of_lab, student_at_the_host, user_not_allowed_in_exam_mode
from ..utils_privileges import drop_privileges_permanently, gain_privileges_if_needed, \
    drop_privileges_permanently_if_not_needed, set_sudo_uid_for_username, drop_privileges_temporarily, \
    gain_privileges
from ..wipe import remove_lab_leftovers


def _read_xauth_cookie_from_file(path):
    """Return the first cookie's hex from an Xauthority file at *path*, or None.

    The file is typically mode 0600 owned by the calling student, and we run
    with euid dropped to sre_uid — so briefly regain root euid to read it
    (real uid is still 0 here, since drop_privileges_temporarily only changed
    euid/egid).  Parses the binary format directly to avoid invoking xauth
    (which takes a write lock on the auth file).

    Xauthority record:  uint16 family + (uint16 len + bytes) * 4 fields
    (address, display, name, data).  We return the first record's data hex.
    """
    try:
        gain_privileges()
        try:
            with open(path, 'rb') as f:
                blob = f.read()
        finally:
            drop_privileges_temporarily()
    except OSError:
        return None
    i = 0
    try:
        while i < len(blob):
            i += 2  # family
            for _ in range(3):
                (n,) = struct.unpack_from('>H', blob, i)
                i += 2 + n
            (n,) = struct.unpack_from('>H', blob, i)
            i += 2
            data = blob[i:i + n]
            i += n
            if data:
                return data.hex()
    except struct.error:
        return None
    return None


#: what a student is told who gives a flavor to a lab whose directory already gives it one
FLAVOR_ALREADY_SET = "the flavor of this lab is set: it cannot be started with another one"


def engine_of_new_project(module_rvlab, requested: str | None = None) -> str:
    """The container engine a project of the lab *module_rvlab* is created with
    (`engine/choice.py`): the one *requested* by a privileged caller, else the first engine of
    the host, its default first, that the lab accepts.  Quits when there is none: a privileged
    caller reads which engines the host allows and the lab accepts, a student only that the lab
    cannot be started here (nothing names the engine to a student)."""
    try:
        return choose_engine(requested, allowed_engine_names(), lab_engines(module_rvlab))
    except (EngineChoiceError, ValueError) as e:
        error_quit("this lab cannot be started on this host" if in_user_mode() else str(e))


# how a zstandard file begins: the file `sre start -d` is given is then an archive of an evaluation
_ZSTD_MAGIC = b'\x28\xb5\x2f\xfd'


def _read_given_data(path) -> dict:
    """The file `sre start -d` names, as the object a ``data.json`` holds (``{type, data}``):
    such a file itself, or the data an archive of an evaluation recorded.  An archive that was
    packed keeps its path (archive_pack): it is then read from the pack of its project beside
    it.  `ValueError` for anything else."""
    limit = params.archive_max_size
    try:
        f = open(path, 'rb')
    except FileNotFoundError:
        if not archive_pack.packed(path):
            raise
        content = _ZSTD_MAGIC           # no file: an archive in the pack of its project
    else:
        with f:
            content = f.read(limit + 1)
    if len(content) > limit:
        raise ValueError(f"a file bigger than {limit} bytes")
    if content.startswith(_ZSTD_MAGIC):
        try:
            archive = read_archive(path)
        except Exception as e:     # zstandard and msgpack have errors of their own
            raise ValueError(f"not an archive of an evaluation ({e})")
        text = archive.get(params.archive_data_json_keyword) if isinstance(archive, dict) else None
        if not isinstance(text, str):
            raise ValueError("an archive without the data of its project")
    else:
        text = content.decode('utf-8')
    try:
        given = _json.loads(text)
    except RecursionError:
        raise ValueError("no data file: nested too deep")
    except ValueError as e:
        raise ValueError(f"neither a data file nor an archive of an evaluation ({e})")
    if (not isinstance(given, dict) or not isinstance(given.get(params.data_json_type_key), str)
            or not isinstance(given.get(params.data_json_data_key), dict)):
        raise ValueError("no data file: its type and its data are expected")
    return given


def given_data(path) -> dict:
    """What `sre start -d` is given (`_read_given_data`), read with the rights of the caller, a
    privileged one, and before the lab is imported: on a host whose engines need no root, root
    is given up for good there, and the file may be one root alone reads."""
    gain_privileges()
    try:
        return _read_given_data(path)
    except (OSError, ValueError) as e:
        reason = e.strerror if isinstance(e, OSError) and e.strerror else str(e)
        error_quit(f"--data: cannot read '{path}': {reason}")
    finally:
        drop_privileges_temporarily()


def data_of_given(module, given: dict, path):
    """The ``Data`` of the lab *module* built from what `given_data()` read.  The data of another
    lab, or of the lab when its ``Data`` class had other fields, are refused: every lab file is
    imported under one module name, so the type alone does not tell them apart, the fields do."""
    data_cls = module.Data
    mine = getattr(data_cls, '_type_key', None)
    if given[params.data_json_type_key] != mine:
        reason = f"data of the type {given[params.data_json_type_key]!r}, {mine!r} is expected"
    else:
        try:
            return data_cls.from_dict(given[params.data_json_data_key])
        except Exception as e:     # whatever the class of the lab says of fields that are not its own
            reason = str(e)
    error_quit(f"--data: '{path}' does not hold the data of this lab: {reason}")


def requested_engine() -> str | None:
    """The engine named on the command line (`--engine`), which only a privileged caller may
    give; `None` without one."""
    engine = getattr(SRE.args, 'engine', None)
    if engine is not None and in_user_mode():
        error_quit("--engine is not available in user mode")
    return engine


def action_start():
    engine = requested_engine()
    if SRE.args.data_version is not None:
        if SRE.args.data is not None:
            error_quit("--data and data_version are mutually exclusive")
        if in_user_mode():
            error_quit("data_version argument is only available to privileged users")
    if getattr(SRE.args, 'set_flavor_name', None) is not None and in_user_mode():
        error_quit("--set-flavor-name is not available in user mode")
    # the data of another project carry its flavor, which nobody checked for a student
    if SRE.args.data is not None and in_user_mode():
        error_quit("--data is only available to privileged users")
    debug_project = bool(getattr(SRE.args, 'debug_project', False))
    debug_web_project = bool(getattr(SRE.args, 'debug_web_project', False))
    if debug_project and in_user_mode():
        error_quit("--debug-project is not available in user mode")
    if debug_web_project and in_user_mode():
        error_quit("--debug-web-project is not available in user mode")
    # --debug-web-project: the same debug project, the lab given by its name as for a normal start
    # (what the web agent runs); --debug-project reads the lab argument as a path
    if debug_web_project and (debug_project or (hasattr(SRE.args, 'path') and SRE.args.path)):
        error_quit("--debug-web-project and --path/--debug-project are mutually exclusive")
    instructor_mode = bool(getattr(SRE.args, 'instructor_mode', False))
    if instructor_mode and in_user_mode():
        error_quit("--instructor-mode is not available in user mode")
    xauth_file = getattr(SRE.args, 'xauth_file', None)
    if xauth_file is not None:
        if in_user_mode():
            error_quit("--xauth-file is only available to privileged users")
        cookie = _read_xauth_cookie_from_file(xauth_file)
        if not cookie:
            error_quit(f"--xauth-file: could not read a valid X11 cookie from '{xauth_file}'")
        # Override whatever sre-wrapper put in the env so the existing
        # SRE_XAUTH_COOKIE pipeline (lib_sre._resolve_xauth_cookie) picks it up.
        os.environ[params.sre_xauth_cookie_env_variable] = cookie
    user_not_allowed_in_exam_mode()
    # asked before the lab is imported: a lab may be one students start from the web site only
    by_a_student = student_at_the_host()
    treat_as_path = (hasattr(SRE.args, 'path') and SRE.args.path) or debug_project
    if treat_as_path:
        if SRE.args.user is True:
            error_quit("--user and --path options are mutually exclusive")
        do_action_start(lab_cli_arg=SRE.args.lab, lab_cli_arg_is_path=True, data_file=SRE.args.data,
                        register_progress=True, instructor_mode=instructor_mode, engine=engine,
                        by_a_student_at_the_host=by_a_student)
    else:
        do_action_start(lab_cli_arg=SRE.args.lab, lab_cli_arg_is_path=False, data_file=SRE.args.data,
                        register_progress=True, instructor_mode=instructor_mode, engine=engine,
                        by_a_student_at_the_host=by_a_student)


def do_action_start(lab_cli_arg, lab_cli_arg_is_path=False,
                    data_file=None, register_progress=False, flavor_name=None,
                    multi_project : bool = False, skip_flavor_form_at_startup: bool = False,
                    instructor_mode: bool = False, engine: str | None = None,
                    by_a_student_at_the_host: bool = False):
    """*engine*: the container engine a privileged caller asks for (`--engine`); without one
    the project gets the first engine of the host that its lab accepts.
    *by_a_student_at_the_host*: the start is asked by a student at the host itself
    (`utils.student_at_the_host`, what `sre start` passes), for whom a lab that sets
    ``disable_local_run`` is refused, and a hidden lab (``params.exam_only_affix``) is a lab
    that does not exist.  The labs of an exam are started without it (`sre pre-start-exam`):
    whoever set the exam chose them.
    *data_file*: the ``data.json`` of a project, or an archive of an evaluation (`sre start
    -d`): the new project gets those data, with their flavor, in place of drawn ones."""
    # read first: root may be given up for good when the lab is imported
    given = given_data(data_file) if data_file is not None else None
    if lab_cli_arg_is_path:
        module_rvlab, lab_name, _, current_srelab_file = set_lab_dir_and_import_module(start_projet=True,
                                                                                       lab_cli_arg=None,
                                                                                       path=Path(lab_cli_arg).resolve())
    else:
        module_rvlab, lab_name, _, current_srelab_file = set_lab_dir_and_import_module(
            start_projet=True, lab_cli_arg=lab_cli_arg, path=None,
            for_a_student_at_the_host=by_a_student_at_the_host)
    # the sources this project starts with (the lab file and the files of lib/ it uses), read
    # here, with the rights the lab was just imported with
    sources = sources_of_lab(module_rvlab)
    debug_project = bool(getattr(SRE.args, 'debug_project', False)
                         or getattr(SRE.args, 'debug_web_project', False))
    # What the script of the lab adjusts for this project (its attribute adjust_parameters), set
    # on the module before anything reads it; a script that cannot be used ends the start here,
    # nothing created.
    adjustment = adjust_new_project(module_rvlab, lab_name, current_srelab_file,
                                    debug_project=debug_project, instructor_mode=instructor_mode)
    # before anything is asked or created: a lab students start from the web site only, and a
    # lab no engine of this host can run, are refused here
    if by_a_student_at_the_host and local_run_disabled(module_rvlab):
        error_quit(NO_LOCAL_RUN)
    engine = engine_of_new_project(module_rvlab, engine)

    # --- Flavor handling ---
    # What decides, in this order: a preset named by a privileged caller or by an exam; the
    # values a caller gives (a student none, for a lab that is given a flavor); a data file or a
    # data version, which carry theirs; the flavor the lab is given (no form then): the one of
    # its script, else the one of the titles.json of its directory; the form of the lab; its
    # default Flavor().
    flavor = None
    flavor_json = getattr(SRE.args, 'flavor_json', None)
    flavor_kv   = getattr(SRE.args, 'flavor', None)    # list of "key:value" strings
    set_flavor_name = flavor_name if flavor_name is not None else getattr(SRE.args, 'set_flavor_name', None)
    # read whatever decides in the end: a faulty entry of the file stops every start of the lab
    given_by_its_directory = lab_flavor(module_rvlab, lab_name)
    given_by_its_script = adjustment.flavor if adjustment is not None else None
    given_flavor = given_by_its_script if given_by_its_script is not None else given_by_its_directory
    started_with_the_flavor_of_its_script = False

    if set_flavor_name is not None:
        if getattr(SRE.args, 'data_version', None) is not None:
            error_quit("--set-flavor and data_version are mutually exclusive")
        if data_file is not None:
            error_quit("--set-flavor-name and --data are mutually exclusive")
        if not hasattr(module_rvlab, 'Flavor'):
            error_quit("this lab does not define a Flavor class")
        flavor_cls = module_rvlab.Flavor
        preset = getattr(flavor_cls, set_flavor_name, None)
        if not isinstance(preset, flavor_cls):
            error_quit(f"Flavor has no preset named '{set_flavor_name}'")
        flavor = preset
    elif flavor_kv is not None or flavor_json is not None:
        if given_flavor is not None and in_user_mode():
            error_quit(FLAVOR_ALREADY_SET)
        if getattr(SRE.args, 'data_version', None) is not None:
            error_quit("--flavor/--flavor-json and data_version are mutually exclusive")
        if data_file is not None:
            error_quit("--flavor/--flavor-json and --data are mutually exclusive")
        if not hasattr(module_rvlab, 'Flavor'):
            error_quit("this lab does not define a Flavor class")
        if flavor_kv is not None:
            flavor_fields = {f.name for f in dataclasses.fields(module_rvlab.Flavor)}
            flavor_dict = {}
            for item in flavor_kv:
                if ':' not in item:
                    error_quit(f"--flavor: expected key:value, got '{item}'")
                k, v = item.split(':', 1)
                if k not in flavor_fields:
                    error_quit(f"--flavor: '{k}' is not a field of this lab's Flavor class (valid: {', '.join(sorted(flavor_fields))})")
                flavor_dict[k] = v
        else:
            flavor_dict = _json.loads(flavor_json)
        flavor = module_rvlab.Flavor.from_form_dict(flavor_dict)
        allowed, reason = flavor.allowed_by_user()
        if not allowed:
            print(_json.dumps({
                "phase": "flavor_error",
                "message": reason,
            }), file=sys.stderr, flush=True)
            sys.exit(params.exit_code_flavor_not_allowed)
    elif (given_flavor is not None and data_file is None
            and getattr(SRE.args, 'data_version', None) is None):
        # the choice of who wrote the file or the script, like a preset: allowed_by_user() is not asked
        flavor, set_flavor_name = given_flavor
        started_with_the_flavor_of_its_script = given_by_its_script is not None
    elif (in_user_mode() and not skip_flavor_form_at_startup
            and getattr(module_rvlab, 'flavor_form_at_startup', False)):
        flavor_cls = getattr(module_rvlab, 'Flavor', None)
        if flavor_cls is not None and hasattr(flavor_cls, 'flavor_form'):
            msg = {
                "phase": "flavor_form",
                "status": "needed",
                "form": flavor_cls.flavor_form,
            }
            if hasattr(flavor_cls, 'form_size'):
                msg["form_size"] = list(flavor_cls.form_size)
            print(_json.dumps(msg), file=sys.stderr, flush=True)
            sys.exit(params.exit_code_flavor_form_needed)

    if data_file is not None:
        data = data_of_given(module_rvlab, given, data_file)
        # fields that fit do not make the data those of this lab: the caller is told where they
        # come from (the same lab in another tree, under another name, or another lab)
        drawn_for = getattr(data, '__current_srelab_file', None)
        if drawn_for is not None and str(drawn_for) != str(current_srelab_file):
            print(f"sre: --data: these data were drawn for {drawn_for}", file=sys.stderr)
        type(data).compute_pre_generate(data.flavor)
    elif getattr(SRE.args, 'data_version', None) is not None:
        sig = inspect.signature(module_rvlab.Data.generate)
        if 'data_version' not in sig.parameters:
            error_quit(f"this lab's Data.generate() does not accept a data_version argument")
        # the version is no flavor: the lab draws with its default one
        module_rvlab.Data.compute_pre_generate(None)
        data = module_rvlab.Data.generate(data_version=SRE.args.data_version)
    else:
        sig = inspect.signature(module_rvlab.Data.generate)
        if flavor is not None and 'flavor' in sig.parameters:
            module_rvlab.Data.compute_pre_generate(flavor)
            data = module_rvlab.Data.generate(flavor=flavor)
        else:
            module_rvlab.Data.compute_pre_generate(None)
            data = module_rvlab.Data.generate()
    data.compute_post_generate()

    if data.flavor is None:
        if flavor is not None:
            object.__setattr__(data, 'flavor', flavor)
        else:
            flavor_cls = getattr(module_rvlab, 'Flavor', None)
            if flavor_cls is not None:
                object.__setattr__(data, 'flavor', flavor_cls())
    if data_file is None:        # given data keep the name of the preset they were drawn with
        object.__setattr__(data, '__flavor_name', set_flavor_name)
    object.__setattr__(data, '__current_srelab_file', str(current_srelab_file))
    now = datetime.datetime.now()
    running_lab_name = params.get_running_lab_name(lab_name=lab_name, instance_start_date=now)
    check_grade_class(module_rvlab, current_srelab_file)

    setup = ProjectSetup(running_lab_name=running_lab_name, engine_name=engine)
    try:
        create_project_directories(setup, module_rvlab, current_srelab_file,
                                   debug_project=debug_project,
                                   instructor_mode=instructor_mode,
                                   adjusted=(adjustment.record(with_flavor=started_with_the_flavor_of_its_script)
                                             if adjustment is not None else None),
                                   sources=sources)

        net_scheme = module_rvlab.NetScheme(data=data, running_lab_name=running_lab_name)
        net_scheme.engine_name = engine
        setup.net_scheme = net_scheme
        drop_privileges_permanently_if_not_needed(net_scheme)

        lab = net_scheme.get_new_lab_from_scheme()
        if setup.shared_dir is not None:
            lab.shared_path = setup.shared_dir

        register_progress_handlers(net_scheme.engine)

        set_sudo_uid_for_username(SRE.username)
        gain_privileges_if_needed(net_scheme)
        reserve_room(module_rvlab, net_scheme)
        images_from_other_stores(net_scheme)
        set_cables(module_rvlab, net_scheme, lab)
        net_scheme.engine.deploy(lab)
        setup.lab_deployed = True

        finalize_project(setup, module_rvlab, net_scheme, lab, data,
                         state=params.initial_state_name, multi_project=multi_project)
        emit_project_created(running_lab_name)

    except BaseException as e:
        rollback_project(setup, multi_project=multi_project)
        quit_if_no_switch_modes(setup.net_scheme, e)
        raise


def reserve_room(module_rvlab, net_scheme):
    """Ask the engine of the new project whether it has room for it, before any machine is
    made (``Engine.reserve_room``: an ``EngineFull`` when it has none, which ends the command
    with ``params.exit_code_host_full`` once what was created is removed).  What the engine
    is told: the weight the lab declares, else the one of its machines, and how many
    machines it has, the hidden ones included."""
    try:
        weight = declared_lab_weight(module_rvlab)
    except ValueError:
        weight = None
    if weight is None:
        weight = net_scheme.get_weight()
    machines = {id(machine) for machine in net_scheme.get_machines()}
    net_scheme.engine.reserve_room(weight, len(machines))


def images_from_other_stores(net_scheme, save_archive: str | None = None, report: bool = True):
    """With ``params.images_from_other_stores``: before the engine of a new project makes its
    machines, each image its store lacks is copied from the store of another engine of this
    host that has it (``engine.take_from_other_stores``).  What no store has, and what could
    not be copied, is left to the engine, which downloads what it lacks as it does without the
    parameter: nothing here stops a start.  Without the parameter no store is asked anything.

    *save_archive* (a restore): the archive of the saved machines, each of which runs again
    with the image it was saved from, not the one the lab gives it today.  *report*: the copy
    is told like a download that says no progress (``progress.emit_pull``), and before it each
    image that is looked for: nothing names an engine to who waits.  With ``--debug``, a
    privileged caller reads on stderr each copy, and the stores that could not be asked."""
    if params.images_from_other_stores is not True:
        return
    images = net_scheme.get_images()
    if save_archive is not None:
        images.update({name: image for name, image in images_of_save(save_archive).items() if name in images})
    told = []
    unreachable = {}        # the stores that were not looked into, and why

    def before_search(image):
        if report:
            emit_pull("search", image=image)

    def before_first_copy():
        told.append(True)
        if report:
            emit_pull("start")

    try:
        tried = take_from_other_stores(list(dict.fromkeys(images.values())), net_scheme.get_engine_name(),
                                       before_first_copy=before_first_copy, before_search=before_search,
                                       unreachable=unreachable)
    finally:
        if told and report:
            emit_pull("end")
    if getattr(SRE.args, 'debug', False) is True and not in_user_mode():
        for image, source, error in tried:
            where = f"the store of {source}" if source else "another store"
            print(f"image {image}: copied from {where}" if not error
                  else f"image {image}: not copied from {where}: {error}", file=sys.stderr, flush=True)
        for source, reason in unreachable.items():
            print(f"the store of {source} was not looked into: {reason}", file=sys.stderr, flush=True)


def set_cables(module_rvlab, net_scheme, lab):
    """Make the 'cable' networks of *lab* cables, when the engine of the project can on this host
    (``Engine.why_no_cable``).  Where it cannot, they are left hubs: the machines reach each other
    all the same, and an interface no longer tells that the other end is down.  A lab that sets
    ``cables_required = True`` is not started there (an ``EngineError``: what was created is
    removed).

    The engine is asked here, right before the deployment, because not every engine can answer
    earlier: the daemon of Kathara is asked with the privileges of the deployment.

    Who hears of it: a privileged caller reads which networks are concerned, why, and what to do;
    the web agent gets the same in one event for its log; a student gets an event that names no
    engine, which their interface ignores."""
    cables = [net.name for net in net_scheme.get_networks() if net.has_link_state() and net.net_adapters]
    if not cables:
        return
    engine = net_scheme.engine
    reason = engine.why_no_cable()
    if reason is None:
        for name in cables:
            engine.set_network_mode(lab, name, params.network_mode_cable)
        return
    if cables_required(module_rvlab):
        raise EngineError("this lab cannot be started on this host" if in_user_mode()
                          else f"this lab needs cables, which this host does not make. {reason}")
    if called_by_web_agent():
        emit_cables_as_hubs(cables, reason)
        return
    emit_cables_as_hubs(cables)
    if not in_user_mode():
        print(f"This host makes no cable: {', '.join(cables)} {'is a hub' if len(cables) == 1 else 'are hubs'}, "
              f"where a machine does not see the interface at the other end go down. {reason}",
              file=sys.stderr, flush=True)


@dataclasses.dataclass
class ProjectSetup:
    """Bookkeeping of a project being created (by ``sre start`` or ``sre restore``)
    so that :func:`rollback_project` undoes exactly what was done so far."""
    running_lab_name: str
    engine_name: str | None = None      # the container engine of the project (None: the default one of the host)
    public_lab_dir_created: bool = False
    user_public_dir: str | None = None
    shared_dir: str | None = None
    net_scheme: object = None
    lab_deployed: bool = False


def check_grade_class(module_rvlab, current_srelab_file):
    if not hasattr(module_rvlab, 'Grade'):
        error_quit(f"'{current_srelab_file}' must define a Grade class (inheriting from Grade0)")
    if not hasattr(module_rvlab.Grade, 'grade'):
        error_quit(f"'{current_srelab_file}': Grade class must define a grade() method")


def user_public_dir_of_lab(running_lab_name: str) -> str:
    """The user public dir of the first project of the lab of *running_lab_name*; the next
    ones add ``_1``, ``_2``… to it (`project_files.public_directory_of` knows these names)."""
    return f"{params.sre_user_public_dir}/{params.get_abbreviated_lab_name_from_running_lab_name(running_lab_name)}"


def create_project_directories(setup: ProjectSetup, module_rvlab, current_srelab_file, debug_project: bool,
                               instructor_mode: bool = False, open_to_the_student: bool = True,
                               made_user_public_dir: str | None = None, adjusted: dict | None = None,
                               sources: dict | None = None):
    """Create the on-disk layout of a new project (public/private dirs, answers, files,
    srelab symlink, user public dir, shared dir, debug / instructor-mode markers, the origin
    file read by ``sre status``, which also records the engine of the project:
    ``setup.engine_name``).  Fills ``setup`` as it goes.

    *adjusted*: what the script of the lab adjusted for this project (the record of
    ``utils.Adjustment``), kept in its private directory for every later command; ``None``: the
    lab names no script, or the script adjusted nothing.

    *sources*: the sources the project starts with (``utils.sources_of_lab``, read by the caller
    when it imported the lab), kept in its private directory: each evaluation tells their
    digest in its archive.  ``None``: they could not be told, and the project has no such file.

    *open_to_the_student*: ``answers/`` and ``shared/`` are made writable by everybody, as a
    running project has them.  A restore asks for closed ones (0o700) and opens them itself once
    the saved files are in place with their owners: nobody else may write there meanwhile.

    *made_user_public_dir*: the project directory and this user public dir exist already, both
    empty: the caller's command made them (a restore whose command keeps root and works in
    them as root afterwards: only in directories of its own making)."""
    student_mode = 0o777 if open_to_the_student else 0o700
    running_lab_name = setup.running_lab_name
    os.makedirs(params.sre_projects_dir, mode=0o755, exist_ok=True)

    public_lab_dir = params.public_lab_dir(running_lab_name)
    if made_user_public_dir is not None:
        setup.public_lab_dir_created = True
        setup.user_public_dir = made_user_public_dir
    else:
        try:
            os.mkdir(public_lab_dir)
            setup.public_lab_dir_created = True
        except FileExistsError:
            error_quit(f"cannot create directory '{public_lab_dir}'")
    try:
        os.mkdir(params.private_lab_dir(running_lab_name))
    except FileExistsError:
        error_quit(f"cannot create directory '{params.private_lab_dir(running_lab_name)}'")
    os.chmod(params.private_lab_dir(running_lab_name), 0o700)

    if should_record_sessions(module_rvlab):
        os.mkdir(params.records_dir(running_lab_name), mode=0o700)

    if debug_project:
        Path(params.debug_project_marker_filename(running_lab_name)).touch(mode=0o600)
    if instructor_mode:
        Path(params.instructor_mode_marker_filename(running_lab_name)).touch(mode=0o600)
    # local or web (the web agent says so in the environment of the sre it runs), for whom, and
    # the engine every later command of the project will ask
    write_origin(params.origin_filename(running_lab_name),
                 project_origin(os.environ, by_sudo=access.launched_by_sudo(os.environ, params.sre_exe)),
                 SRE.username or '', engine=setup.engine_name)
    if adjusted is not None:
        adjust_parameters.write(params.adjusted_parameters_filename(running_lab_name), adjusted)
    if sources is not None:
        try:
            source_ids.write(params.sources_filename(running_lab_name), sources)
        except OSError as e:
            # the project starts without the file: its evaluations tell no start digest
            log_error(f"cannot write {params.sources_filename(running_lab_name)}: {e}")

    files_dir = params.files_dir(running_lab_name)
    try:
        os.makedirs(files_dir)
    except FileExistsError:
        error_quit(f"cannot create directory '{files_dir}'")

    try:
        os.mkdir(params.answers_dir(running_lab_name))
    except FileExistsError:
        error_quit(f"cannot create directory '{params.answers_dir(running_lab_name)}'")
    os.chmod(params.answers_dir(running_lab_name), student_mode)

    os.symlink(current_srelab_file, params.srelab_link_filename(running_lab_name))

    if made_user_public_dir is not None:
        user_public_dir = made_user_public_dir
    else:
        user_public_dir_base = user_public_dir_of_lab(running_lab_name)
        user_public_dir = user_public_dir_base
        counter = 1
        while os.path.exists(user_public_dir):
            user_public_dir = f"{user_public_dir_base}_{counter}"
            counter += 1
        os.makedirs(user_public_dir)
        setup.user_public_dir = user_public_dir
        os.chmod(user_public_dir, 0o755)
    os.symlink(user_public_dir, params.link_to_user_public_dir(running_lab_name))

    if getattr(module_rvlab, 'shared_path', False):
        shared_dir = f"{user_public_dir}/{params.shared_dir_name}"
        os.makedirs(shared_dir)
        os.chmod(shared_dir, student_mode)
        setup.shared_dir = shared_dir


def finalize_project(setup: ProjectSetup, module_rvlab, net_scheme, lab, data, state: str,
                     multi_project: bool = False, pre_state=None):
    """Steps common to ``sre start`` and ``sre restore`` once the containers are up:
    drop privileges, optionally run ``pre_state(lab)``, apply the lifecycle ``state``,
    save ``data.json`` and write ``info.json``."""
    if multi_project:
        drop_privileges_temporarily()
    else:
        drop_privileges_permanently()

    if pre_state is not None:
        pre_state(lab)

    do_action_state(lab=lab, state=state, net_scheme=net_scheme,
                    project_has_directory=params.project_has_directory(running_lab_name=setup.running_lab_name))

    # we save data only after executing the lifecycle state to allow it to modify the data object
    data.save_to_json_file(params.data_filename(setup.running_lab_name))

    grade = module_rvlab.Grade(net_scheme=net_scheme)
    grade.save_lab_info()


def quit_if_no_switch_modes(net_scheme, error):
    """A deployment failed and was rolled back: when Kathara's network plugin is the cause and
    the lab has networks that are not hubs, quit with what is missing and how to get it instead
    of Kathara's traceback (the stock plugin only knows hubs).  Returns otherwise."""
    if net_scheme is None or not net_scheme.engine.is_network_plugin_error(error):
        return
    switches = [net.name for net in net_scheme.get_networks()
                if net.net_adapters and not net.is_hub() and not net.has_link_state()]
    if not switches:
        return
    error_quit(f"{error}\n"
               f"This lab has networks that are not hubs ({', '.join(switches)}): they need the Kathara "
               f"network plugin with the switch types.\n"
               f"{params.network_plugin_hint}")


def rollback_project(setup: ProjectSetup, multi_project: bool = False):
    """Undo a failed project creation: undeploy the containers if they were started, then
    remove the user public dir and the project dir while still root (the containers may already
    have left root-owned files in shared/ or the volume dirs) before dropping privileges."""
    def engine():
        # asked inside each `try`: an engine that cannot even be loaded must not keep the
        # directories from being removed
        return get_engine(setup.engine_name)

    if setup.lab_deployed:
        lab_hash = setup.net_scheme.get_lab_hash()
        try:
            gain_privileges_if_needed(setup.net_scheme)
            engine().undeploy(lab_hash)
        except Exception:
            pass
        # Kathara's undeploy only sees the containers labelled with the current user: after the
        # permanent drop of finalize_project(), those of a privileged lab (labelled with the owner)
        # would stay running.  Force-remove whatever still carries the lab hash.
        leftover_errors: list[str] = []
        try:
            remove_lab_leftovers(lab_hash, leftover_errors, engine())
        except Exception as e:
            leftover_errors.append(str(e))
        for error in leftover_errors:
            log_error(f"rollback: cannot remove {error}")
    # Root may be gone for good by now (a lab the engine needs no root for): what the machines
    # left is removed by the engine, which can do it without root when its machines are not root.
    try:
        engine().remove_files_of_machines(
            [str(path) for path in (setup.user_public_dir,
                                    params.public_lab_dir(setup.running_lab_name) if setup.public_lab_dir_created
                                    else None) if path is not None])
    except Exception as e:
        log_error(f"rollback: {e}")
    gain_privileges()
    try:
        if setup.user_public_dir is not None:
            shutil.rmtree(setup.user_public_dir, ignore_errors=True)
        if setup.public_lab_dir_created:
            shutil.rmtree(params.public_lab_dir(setup.running_lab_name), ignore_errors=True)
    finally:
        if multi_project:
            drop_privileges_temporarily()
        else:
            drop_privileges_permanently()
