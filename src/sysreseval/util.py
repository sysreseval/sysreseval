import json
import os
import pwd
import subprocess
import sys
from datetime import datetime
from pathlib import Path

import pathlib

from SRE import params
from SRE.common import project_accessible

_debug = False


def style_content_document(browser):
    """Apply params.content_style_sheet to the document of a QTextBrowser drawing lab markdown
    (Informations, Questions, form questions); to call before the first setHtml()."""
    browser.document().setDefaultStyleSheet(params.content_style_sheet)


def log_wrapper_cmd(cmd: list):
    if not _debug:
        return
    data = {
        "time": datetime.now().strftime("%H:%M:%S.%f")[:-3],
        "event": "wrapper_cmd",
        "cmd": " ".join(str(a) for a in cmd),
    }
    print(json.dumps(data), file=sys.stderr, flush=True)


class ExternalTerminals:
    """External terminal windows opened on the devices of one project (*Connect* buttons of the
    Machines and Networks tabs): each one runs ``sre-wrapper connect <project> <device>``."""

    def __init__(self, project_name: str):
        self._project_name = project_name
        self._procs: list[subprocess.Popen] = []

    def launch(self, device_name: str):
        self._procs = [p for p in self._procs if p.poll() is None]
        abb_lab_name = params.get_abbreviated_lab_name_from_running_lab_name(self._project_name)
        title = f"{abb_lab_name} {device_name}"
        cmd = (
            params.terminal_cmd_prefix[:-1]
            + [params.terminal_title_opt, title]
            + params.terminal_cmd_prefix[-1:]
            + [params.sre_wrapper, "connect", self._project_name, device_name]
        )
        log_wrapper_cmd(cmd)
        self._procs.append(subprocess.Popen(cmd))

    def kill(self):
        for proc in self._procs:
            if proc.poll() is None:
                proc.kill()
        self._procs.clear()


def load_projects():
    projects = []
    sre_pub_dir = pathlib.Path(params.sre_projects_dir)

    if not sre_pub_dir.exists():
        return projects

    for d in sorted(sre_pub_dir.iterdir()):
        if not d.is_dir():
            continue
        if "@@@" not in d.name:
            continue
        info = d / params.info_json_name
        if info.exists():
            projects.append(d)
    return projects


def local_username() -> str:
    """The login sre-wrapper puts in USER_USERNAME (getpwuid(getuid())) and sudo in SUDO_USER:
    the owner field of the projects started from this session ('' for an unknown uid)."""
    try:
        return pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        return ''


def visible_projects(username: str) -> list[Path]:
    """load_projects() restricted to the projects *username* may act on through sre-wrapper
    (SRE.common.project_accessible: their own and those of root or the sre user; every project
    when params.check_project_owner is off).  load_projects() itself stays unfiltered.  (The
    web agent, which lists every project of the host as root, has a reader of its own:
    sreweb/agent/projectfiles.py.)"""
    return [d for d in load_projects() if project_accessible(d.name, username)]


def load_info(project_dir: Path) -> dict:
    with open(project_dir / params.info_json_name) as f:
        return json.load(f)
