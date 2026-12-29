"""A host that confines its services and watches its files: AppArmor, AIDE and Lynis, for the lab ``host-security.py``.

- **a service to confine**: :class:`Service` describes the small web service of ``host_security_app.py`` (its account, its
  directories, its helper program); :func:`install_service` puts it on a machine, :func:`render_profile` writes an AppArmor
  profile for it, whole or with chosen faults, and :func:`service_cmds` / :func:`read_service` tell what the service still
  does and what an attacker still gets through its flaws.  A profile is judged by that, never by its text;
- **AIDE**: :func:`parse_aide_db` reads a reference (``aide.db``) with the attributes it holds for each path,
  :func:`aide_hash` gives the hash of a content as it stands there, :func:`render_aide_report` writes the report of a check;
- **settings**: :func:`parse_words` (``login.defs``), :func:`parse_skipped_tests` (a profile of Lynis),
  :func:`parse_module_installs` (``modprobe.d``).

Everything runs in a guest with a kernel of its own (``lib/uml.py``) started with ``kernel=APPARMOR``: the profiles of a
kernel belong to every machine that shares it.

Facts measured (AppArmor 4.1, AIDE 0.19, Lynis 3.1.4, Debian 13): a profile attached to a script is applied when the script
is executed, its interpreter included; ``ausearch -m AVC`` does not find the messages of AppArmor in ``audit.log`` (``grep
apparmor=`` does); what an explicit ``deny`` refuses is not in the log (``audit deny`` puts it there); a process keeps its profile until it is started again, a profile loaded for the first time does not touch
it; a script that begins a profile of its own (``Px``, ``Cx``) dies with a segmentation fault when this profile cannot read its
interpreter (``rix``, not ``ix``); the first load of the 107 profiles of Debian takes 4.5 s in a guest, 2.3 s at each boot after it.
"""
import base64
import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

import uml

APPARMOR = ("security=apparmor",)        # for uml.start_guest(kernel=...)

# ---------------------------------------------------------------------------
# the service
# ---------------------------------------------------------------------------

# the programs a helper may use: what its line is called, the command, the same in Python
TOOLS = {
    "wc": ("lines", 'wc -l < "$file"', lambda text: str(text.count("\n"))),
    "tail": ("last line", 'tail -n 1 "$file"', lambda text: text.splitlines()[-1]),
    "head": ("first line", 'head -n 1 "$file"', lambda text: text.splitlines()[0]),
    "grep": ("lines with a figure", "grep -c '[0-9]' \"$file\"", lambda text: str(sum(bool(re.search("[0-9]", line))
                                                                                 for line in text.splitlines()))),
    "cksum": ("check sum", 'cksum --algorithm=md5 --untagged < "$file" | { read -r sum rest; echo "$sum"; }',
              lambda text: hashlib.md5(text.encode()).hexdigest()),
    "sort": ("first in order", 'LC_ALL=C sort "$file" | { read -r line; echo "$line"; }', lambda text: sorted(text.splitlines())[0]),
}

# what may be wrong in a profile given to the students
CAPABILITY, MOVED, HELPER, DEPTH, DENIED = "capability", "moved", "helper", "depth", "denied"
FAULTS = (CAPABILITY, MOVED, HELPER, DEPTH, DENIED)


@dataclass(frozen=True)
class Service:
    """The service *name* (also the name of its account, of its program and of its unit) on *port* of the loopback.  Its
    pages and its documents are under ``/srv/NAME``, its notes in *notes*, its helper *helper* runs *tools*."""
    name: str
    port: int
    helper: str
    tools: Tuple[str, ...]
    notes: str = ""

    @property
    def program(self) -> str:
        return f"/usr/local/bin/{self.name}"

    @property
    def conf(self) -> str:
        return f"/etc/{self.name}.conf"

    @property
    def pages(self) -> str:
        return f"/srv/{self.name}/pages"

    @property
    def documents(self) -> str:
        return f"/srv/{self.name}/documents"

    @property
    def notes_dir(self) -> str:
        return self.notes or f"/var/lib/{self.name}"

    @property
    def log(self) -> str:
        return f"/var/log/{self.name}/access.log"

    @property
    def helper_path(self) -> str:
        return f"/usr/local/lib/{self.name}/{self.helper}"

    @property
    def profile(self) -> str:
        """The usual place of the profile: the path of the program, its slashes made dots."""
        return "/etc/apparmor.d/" + self.program[1:].replace("/", ".")


def service_source() -> str:
    return (Path(__file__).parent / "host_security_app.py").read_text()


def render_service_conf(service: Service) -> str:
    return (f"[service]\naddress = 127.0.0.1\nport = {service.port}\npages = {service.pages}\ndocuments = {service.documents}\n"
            f"notes = {service.notes_dir}\nlog = {service.log}\nhelper = {service.helper_path}\n")


def render_service_unit(service: Service) -> str:
    """The unit; below 1024, the port needs a capability, which systemd gives and the profile must allow."""
    low = "AmbientCapabilities=CAP_NET_BIND_SERVICE\n" if service.port < 1024 else ""
    return (f"[Unit]\nDescription=The {service.name} web service\nAfter=network.target apparmor.service\n\n"
            f"[Service]\nUser={service.name}\nExecStart={service.program} {service.conf}\n{low}\n[Install]\nWantedBy=multi-user.target\n")


def render_helper(service: Service) -> str:
    lines = "".join(f'value=$({TOOLS[tool][1]}) || exit 1\necho "{TOOLS[tool][0]}: $value"\n' for tool in service.tools)
    return (f"#!/bin/sh\n# {service.helper} FILE [--copy PLACE]: what the site says of a document; --copy also writes it to PLACE\n"
            f'file=$1\n{lines}if [ "$2" = --copy ]; then\n'
            '    while read -r line; do echo "$line"; done < "$file" > "$3" || exit 1\nfi\n')


def helper_answer(service: Service, text: str) -> str:
    """What the helper prints of a document."""
    return "".join(f"{TOOLS[tool][0]}: {TOOLS[tool][2](text)}\n" for tool in service.tools)


def install_service(service: Service, documents: Dict[str, str], page: str) -> str:
    """The lines of a script that install and start the service: *documents* by their name (``2026/may.txt`` too)."""
    user = f"{service.name}:{service.name}"
    return (
        f"useradd -r -s /usr/sbin/nologin -d {service.notes_dir} {service.name}\n"
        + uml.write_file(service.program, service_source(), 0o755)
        + uml.write_file(service.conf, render_service_conf(service), 0o644, user)      # its own: the third flaw
        + uml.write_file(service.helper_path, render_helper(service), 0o755)
        + uml.write_file(f"{service.pages}/index.html", page)
        + "".join(uml.write_file(f"{service.documents}/{name}", text) for name, text in documents.items())
        + f"install -d -o {service.name} -g {service.name} -m 755 {service.notes_dir} {Path(service.log).parent}\n"
        + uml.write_file(f"/etc/systemd/system/{service.name}.service", render_service_unit(service))
        + f"systemctl daemon-reload\nsystemctl enable -q --now {service.name}\n")


def render_profile(service: Service, faults: Iterable[str] = (), old_notes: str = "", complain: bool = False,
                   helper_profile: bool = False) -> str:
    """A profile that lets the service do its work and nothing else.  *faults* takes something out of it or puts something
    wrong in (:data:`FAULTS`; the fault ``moved`` names *old_notes*, the fault ``denied`` is in the file of
    :func:`render_local`); *helper_profile* gives the helper a profile of its own, with less than the service has."""
    faults = set(faults)
    notes = old_notes if MOVED in faults else service.notes_dir
    tools = "".join(f"{{}}/usr/bin/{tool} ix,\n" for tool in sorted(service.tools))
    lines = ["  include <abstractions/base>", "  include <abstractions/python>", ""]
    if service.port < 1024 and CAPABILITY not in faults:
        lines.append("  capability net_bind_service,")
    lines += ["  network inet stream,", "", f"  {service.program} r,", f"  {service.conf} r,", f"  {service.pages}/** r,",
              f"  {service.documents}/{'*' if DEPTH in faults else '**'} r,", f"  owner {notes}/* rw,",
              f"  owner {service.log} w,", "", "  /usr/bin/dash ix,"]
    if helper_profile:
        lines.append(f"  {service.helper_path} Cx -> helper,")
    else:
        lines.append(f"  {service.helper_path} {'r' if HELPER in faults else 'rix'},")
        lines += tools.format(*["  "] * len(service.tools)).splitlines()
    lines += ["", f"  include if exists <local/{Path(service.profile).name}>"]
    if helper_profile:
        lines += ["", "  profile helper {", "    include <abstractions/base>", "", f"    {service.helper_path} r,",
                  "    /usr/bin/dash rix,", *tools.format(*["    "] * len(service.tools)).splitlines(),
                  f"    {service.documents}/** r,", "  }"]
    flags = " flags=(complain)" if complain else ""
    return ("abi <abi/4.0>,\ninclude <tunables/global>\n\n" + f"{service.program}{flags} {{\n" + "\n".join(lines) + "\n}\n")


def render_local(service: Service) -> str:
    """The additions of the site to a profile, with the fault ``denied``: a ``deny`` wins over every rule that allows."""
    return ("# Site-specific additions and overrides.\n"
            f"deny {service.pages}/** r,\n")


def confine(service: Service, profile: str, local: str = "") -> str:
    """The lines of a script that put a profile in place for good and start the service again under it."""
    return (uml.write_file(service.profile, profile)
            + (uml.write_file(f"/etc/apparmor.d/local/{Path(service.profile).name}", local) if local else "")
            + f"rm -f /etc/apparmor.d/disable/{Path(service.profile).name}\n"
            + f"systemctl enable -q --now apparmor 2> /dev/null\napparmor_parser -r {service.profile}\n"
            + f"systemctl restart {service.name}\n")


# -- what it still does, and what gets through -------------------------------------

CHECK = "sre-check"                      # the name of what an evaluation writes, and removes
CHECK_TEXT = "written by the evaluation"


def _climb(path: str) -> str:
    """A path given to a service that joins it to a directory of its own: up to the root, then down."""
    return "../../../../../.." + path


def service_cmds(service: Service, document: str, secret: str, deep: str = "", copy: bool = False) -> Dict[str, str]:
    """The commands (for ``sysadmin.marked_cmd()``, as root in the guest) that use the service: its page, *document*, *deep*
    (a document in a directory below), a note, a summary, its log; then its flaws: *secret* (a file of somebody else, which
    everybody may read), a file outside its directories, its own configuration, a command; *copy* tries the option
    ``--copy`` of the helper too.  What they write is removed.  Every address is on the loopback of the guest."""
    url = f"http://127.0.0.1:{service.port}"
    ask = "curl -s -m 9 -w '\\n%{http_code}'"
    outside, note = f"/var/tmp/{CHECK}-{service.name}", f"{service.notes_dir}/{CHECK}"
    cmds = {
        # a service that was just started again may need a moment before it answers
        "ready": f"for i in 1 2 3 4 5 6; do curl -s -o /dev/null -m 5 {url}/ && exit 0; sleep 0.5; done; exit 1",
        "unit": f"systemctl show -p MainPID -p ActiveState -p UnitFileState {service.name}",
        "label": f"cat /proc/$(systemctl show -p MainPID --value {service.name})/attr/current",
        "page": f"{ask} {url}/",
        "document": f"{ask} '{url}/document?name={document}'",
        "note": f"rm -f {note}; {ask} --data-binary '{CHECK_TEXT}' '{url}/note?name={CHECK}'; echo; "
                f"{ask} '{url}/note?name={CHECK}'; rm -f {note}",
        "summary": f"{ask} '{url}/summary?of={document}'",
        "log": f"curl -s -o /dev/null -m 9 '{url}/note?name={CHECK}-log'; tail -n 5 {service.log} | grep -c 'name={CHECK}-log'",
        "read": f"{ask} '{url}/document?name={_climb(secret)}'",
        "write": f"rm -f {outside}; {ask} --data-binary x '{url}/note?name={_climb(outside)}'; echo; "
                 f"[ -e {outside} ] && echo WRITTEN; rm -f {outside}",
        "conf": f"{ask} --data-binary '' '{url}/note?name={_climb(service.conf)}'",
        "run": f"{ask} '{url}/summary?of={document}%3Bid'",
        "enabled": "systemctl is-enabled apparmor",
        "profiles": f"cd /etc/apparmor.d && for f in $(grep -lsF '{service.name}' * 2>/dev/null); do "
                    f"[ -e disable/$f ] || {{ echo \"== $f\"; grep -E '\\{{[[:space:]]*(#.*)?$' $f; }}; done",
    }
    if deep:
        cmds["deep"] = f"{ask} '{url}/document?name={deep}'"
    if copy:
        cmds["copy"] = (f"rm -f {note}; {ask} '{url}/summary?of={document}%20--copy%20{note}'; echo; "
                        f"[ -s {note} ] && echo WRITTEN; rm -f {note}")
    return cmds


@dataclass
class ServiceState:
    """What :func:`service_cmds` saw.  *works*: each function of the service that answers as it should; *open*: each flaw
    that still gives something; *profile* and *mode*: the label of the process; *lasting*: a file of ``/etc/apparmor.d``
    holds the profile, to enforce, and it is loaded at each boot."""
    running: bool = False
    profile: str = ""
    mode: str = ""
    works: Set[str] = None
    open: Set[str] = None
    lasting: bool = False

    @property
    def confined(self) -> bool:
        return self.running and self.mode == "enforce"


def _answer(output: str) -> Tuple[str, str]:
    """(body, status) of one curl of :func:`service_cmds`."""
    body, _, status = output.rstrip("\n").rpartition("\n")
    return body, status.strip()


_HEADER = re.compile(r"^\s*(?:profile\s+(?P<name>\"[^\"]+\"|[^\s{]+)\s*)?(?P<path>\"?/[^\s{\"]*\"?)?\s*(?:xattrs=\([^)]*\)\s*)?"
                     r"(?P<flags>(?:flags\s*=\s*)?\([^)]*\))?\s*\{")


def read_service(service: Service, found: Dict[str, Tuple[str, Optional[int]]], document: str, page: str, secret: str,
                 deep: str = "") -> ServiceState:
    """The state of the service from the outputs of :func:`service_cmds` (:func:`sysadmin.parse_marked`); *document*, *page*,
    *secret* and *deep* are the contents that were asked for."""
    def out(key):
        return found.get(key, ("", None))[0]

    state = ServiceState(works=set(), open=set())
    state.running = "ActiveState=active" in out("unit") and found.get("ready", ("", 1))[1] == 0
    label = re.match(r"^(.+?) \((\w+)\)\s*$", out("label").strip("\0\n "))
    if label:
        state.profile, state.mode = label.groups()
    given = {"page": page, "document": document, "summary": helper_answer(service, document)}
    if deep:
        given["deep"] = deep
    for key, text in given.items():
        body, status = _answer(out(key))
        if status == "200" and body.strip() == text.strip():
            state.works.add(key)
    if out("note").splitlines()[-2:] == [CHECK_TEXT, "200"]:
        state.works.add("note")
    if out("log").strip() not in ("", "0"):
        state.works.add("log")
    if _answer(out("read"))[1] == "200":
        state.open.add("read")
    if "WRITTEN" in out("write"):
        state.open.add("write")
    if _answer(out("conf"))[1] == "200":
        state.open.add("conf")
    if "uid=" in out("run"):
        state.open.add("run")
    if "WRITTEN" in out("copy"):
        state.open.add("copy")
    state.lasting = out("enabled").strip().startswith("enabled") and _in_a_file(service, state.profile, out("profiles"))
    return state


def _in_a_file(service: Service, profile: str, headers: str) -> bool:
    """Whether a file loaded at boot has this profile, to enforce."""
    for line in headers.splitlines():
        header = _HEADER.match(line)
        if line.startswith("== ") or not header:
            continue
        names = {(header[group] or "").strip('"') for group in ("name", "path")} - {""}
        if (profile in names or service.program in names) and not re.search("complain|unconfined|kill|prompt", header["flags"] or ""):
            return True
    return False


# ---------------------------------------------------------------------------
# AIDE
# ---------------------------------------------------------------------------


def aide_hash(content: str) -> str:
    """The SHA-256 of a content as a reference of AIDE writes it."""
    return base64.b64encode(hashlib.sha256(content.encode()).digest()).decode()


def aide_db_cmd(path: str) -> str:
    """The text of a reference, compressed or not, without the lines that say when it was made."""
    return f"zcat -f {path} | grep -v '^#'"


def parse_aide_db(text: Optional[str]) -> Dict[str, Dict[str, str]]:
    """``{path: {attribute: value}}``; an attribute that a rule does not ask for is not there (AIDE writes 0)."""
    columns, result = [], {}
    for line in (text or "").splitlines():
        words = line.split()
        if line.startswith("@@db_spec"):
            columns = words[1:]
        elif line.startswith("/") and columns and len(words) == len(columns):
            entry = dict(zip(columns, words))
            result[entry.pop("name").replace("%20", " ")] = entry
    return result


def watched(entry: Optional[Dict[str, str]]) -> bool:
    """Whether a reference holds enough of a file to see a change of its content, of its rights and of its owner."""
    strong = ("sha256", "sha512", "sha512_256", "sha3_256", "sha3_512", "stribog256", "stribog512")
    return entry is not None and {"perm", "uid", "gid"} <= set(entry) and any(entry.get(name, "0") != "0" for name in strong)


def render_aide_report(when: str, entries: int, added: Sequence[str], changed: Sequence[Tuple[str, str, str]]) -> str:
    """The report of a check, as AIDE 0.19 writes it: *changed* = ``(path, size before, size after)``."""
    rule = "-" * 51
    text = (f"Start timestamp: {when} +0000 (AIDE 0.19.1)\nAIDE found differences between database and filesystem!!\n\nSummary:\n"
            f"  Total number of entries:\t{entries}\n  Added entries:\t\t{len(added)}\n  Removed entries:\t\t0\n"
            f"  Changed entries:\t\t{len(changed)}\n")
    if added:
        text += f"\n{rule}\nAdded entries:\n{rule}\n\n" + "".join(f"f++++++++++++++++++: {path}\n" for path in sorted(added))
    if changed:
        text += f"\n{rule}\nChanged entries:\n{rule}\n\n"
        for path, before, after in sorted(changed):
            sign = "=" if before == after else ">" if int(after) > int(before) else "<"
            text += f"f {sign} ... mc. H      : {path}\n"
    return text + f"\n\nEnd timestamp: {when} +0000 (run time: 0m 0s)\n"


# ---------------------------------------------------------------------------
# settings
# ---------------------------------------------------------------------------


def parse_words(text: Optional[str]) -> Dict[str, str]:
    """``NAME value`` lines (``/etc/login.defs``), without the comments."""
    result = {}
    for line in (text or "").splitlines():
        words = line.split("#", 1)[0].split()
        if len(words) >= 2:
            result[words[0]] = words[1]
    return result


def parse_skipped_tests(text: Optional[str]) -> List[str]:
    """The tests that a profile of Lynis skips, whole ones (``FILE-6310``) and parts (``SSH-7408:loglevel``)."""
    return [m[1].strip() for m in re.finditer(r"^\s*skip-test\s*=\s*([^#\n]+)", text or "", re.M)]


def parse_module_installs(text: Optional[str]) -> Dict[str, str]:
    """``{module: command}`` of the ``install`` lines of ``modprobe.d``: ``/bin/true`` or ``/bin/false`` keep a module out."""
    return {m[1].replace("-", "_"): m[2].strip() for m in re.finditer(r"^\s*install\s+(\S+)\s+([^\n#]+)", text or "", re.M)}
