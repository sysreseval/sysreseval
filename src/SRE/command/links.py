"""``sre links``: the state of the link of each machine of a project (up, no carrier, down), once or,
with ``--follow``, again at each change.  What the Networks tab of the GUI and of the web site shows.

The file of the lab is never imported: ``info.json`` names the machines and their interfaces.  With
the Kathara engine the machines are read by root, and this command keeps root for as long as it
runs, lowered but while it reads them: no code of a lab runs in it."""
import json
import os
import select
import sys
import time

from .. import link_states, params
from ..engine import engine_of_project
from ..params import SRE
from ..utils import error_quit, in_user_mode, resolve_running_lab_name
from ..utils_privileges import drop_privileges_permanently, drop_privileges_temporarily, gain_privileges


def _read_info(running_lab_name: str) -> dict:
    try:
        with open(params.info_filename(running_lab_name), encoding='utf-8') as f:
            info = json.load(f)
    except (OSError, ValueError) as e:
        error_quit(f"cannot read the description of the project: {e}")
    if not isinstance(info, dict):
        error_quit("cannot read the description of the project")
    # whether a student sees everything is told by the mark of the project, as everywhere else
    info['debug_project'] = os.path.exists(params.debug_project_marker_filename(running_lab_name))
    return info


def _as_root_if_needed(engine, call, *args):
    """*call* with the privileges *engine* needs, lowered again afterwards."""
    if not engine.needs_root:
        return call(*args)
    gain_privileges()
    try:
        return call(*args)
    finally:
        drop_privileges_temporarily()


def _print_table(machines: list[dict], states: dict):
    rows = [(machine["name"], interface["interface_name"], interface["network"],
             (states[machine["name"]] or {}).get(interface["interface_name"], "-"))
            for machine in machines for interface in machine.get("interfaces") or []]
    widths = [max((len(row[column]) for row in rows), default=0) for column in range(3)]
    for row in rows:
        print("  ".join([text.ljust(width) for text, width in zip(row, widths)] + [row[3]]))


def _input_closed(seconds: float) -> bool:
    """Wait *seconds*; whether the standard input of this command was closed meanwhile: how who
    started it ends it (a student cannot signal a process of root), and what happens by itself when
    they die.  What is written there is ignored."""
    end = time.monotonic() + seconds
    try:
        while (left := end - time.monotonic()) > 0:
            if select.select([sys.stdin], [], [], left)[0] and not os.read(sys.stdin.fileno(), 4096):
                return True
        return False
    except (OSError, ValueError, TypeError):    # TypeError: started without a standard input at all
        return True


def action_links():
    running_lab_name = resolve_running_lab_name(SRE.args.running_lab)
    student = in_user_mode()
    follow = SRE.args.follow
    if params.link_states_interval <= 0 and (student or follow):
        error_quit("the state of the links is not shown on this host (link_states_interval of params.py)")
    engine = engine_of_project(running_lab_name)
    if not engine.needs_root:
        drop_privileges_permanently()
    info = _read_info(running_lab_name)
    if student and not link_states.told_to_students(info):
        error_quit("this lab does not show the state of the links")
    machines = link_states.machines_told(info, student=student)
    names = [machine["name"] for machine in machines if machine.get("interfaces")]

    reader = _as_root_if_needed(engine, engine.link_reader, engine.lab_hash(running_lab_name))
    pause = max(params.link_states_interval, reader.seconds_per_machine * len(names))
    project_dir = params.public_lab_dir(running_lab_name)
    told = None
    try:
        while True:
            states = link_states.states_of(machines, _as_root_if_needed(engine, reader.read, names))
            if states != told:
                if SRE.args.json:
                    print(json.dumps({params.link_states_keyword: states}), flush=True)
                else:
                    if told is not None:
                        print()
                    _print_table(machines, states)
                    sys.stdout.flush()
                told = states
            if not follow or _input_closed(pause) or not os.path.isdir(project_dir):
                return
    except KeyboardInterrupt:
        return
    except BrokenPipeError:
        # who read the states is gone: nothing more to write, not even when Python ends
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
