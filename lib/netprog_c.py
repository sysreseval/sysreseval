"""Network programs that students write in C, graded as those of ``netprog.py``.

Helpers of the lab of sockets in C (``lab/sre/_DRAFT_misc/sockets-c.py``).  The protocols, the plan of a project, the
commands and most verdicts are those of ``netprog.py``; the sources are built and run on the hidden machine by
``netprog_c_probe.py``, copied there beside ``netprog_probe.py``.  What this module adds:

- the plan (:func:`make_plan`): the faults of part 7 are those of C programs;
- the commands: the sources (``*.c``, ``*.h``) read on the machines of the students, the two files of the tool;
- :class:`Report`: the verdicts on what C leaves to the programmer (the buffers, the descriptors, SIGPIPE).
"""
import hashlib
import random
from pathlib import Path
from typing import Mapping, Optional

import netprog
from netprog import ACCOUNT_CMD, PLAN_PATH, STUDENT, at
from netprog_c_probe import DONE, SHORT, awkward_payloads, longest_talk
from netprog_probe import digest_of

DIRECTORY = "/root/sockets-c"                           # the sources, on the machine of the students
PROBE_PATH = "/usr/local/sbin/netprog_c_probe.py"
FAULTS = {"upload": ("text", "block", "end"), "status": ("order", "open", "wait"),
          "sensors": ("length", "old", "short")}

JUDGE_CMD = f"python3 -W ignore {PROBE_PATH} judge {PLAN_PATH} {STUDENT}"
START_HUB_CMD = f"setsid -f python3 {PROBE_PATH} hub {PLAN_PATH} > {netprog.HUB_LOG} 2>&1 < /dev/null"
__all__ = ["ACCOUNT_CMD", "DIRECTORY", "FAULTS", "JUDGE_CMD", "Report", "START_HUB_CMD", "make_plan", "probe_files",
           "sources_cmd"]


def make_plan(address: str = "", prod: str = "", faults: Optional[Mapping[str, str]] = None) -> dict:
    """:func:`netprog.make_plan` with the faults of the C programs."""
    return netprog.make_plan(address, prod, faults or {name: random.choice(kinds) for name, kinds in FAULTS.items()})


def probe_files() -> dict:
    """``{path on the machine: text}``: the tool, which imports the one of the Python programs."""
    here = Path(__file__).resolve().parent
    return {netprog.PROBE_PATH: (here / "netprog_probe.py").read_text(),
            PROBE_PATH: (here / "netprog_c_probe.py").read_text()}


def sources_cmd(directory: str = DIRECTORY, depth: int = 2) -> str:
    """The sources of a directory, as an archive in base64 (:func:`netprog.programs_cmd`)."""
    return netprog.programs_cmd(directory, depth, ("*.c", "*.h"))


class Report(netprog.Report):
    """What the facts say of each program.  A check of the memory wants the right answers **and** a program that no
    checker stopped: a program that does nothing has made no mistake, and gets nothing."""

    def _clean(self, *path) -> bool:
        facts = self._at(*path)
        return isinstance(facts, dict) and not facts.get("report") and not facts.get("died")

    def fetch_memory(self) -> bool:
        """False answers are refused and nothing is printed; bytes that follow a document are not a part of it."""
        refused = all(self._at("fetch_memory", name, "status") == netprog.BROKEN
                      and self._at("fetch_memory", name, "size") == 0 and self._clean("fetch_memory", name)
                      for name in ("endless", "negative", "huge"))
        return (refused and self._clean("fetch_memory", "extra") and self._at("fetch_memory", "extra", "status") == 0
                and self._at("fetch_memory", "extra", "sha256") == hashlib.sha256(SHORT).hexdigest())

    def fetch_cut(self) -> bool:
        """An error, and nothing of the document on the standard output."""
        return super().fetch_cut() and all(self._at(check, "size") == 0 for check in ("fetch_cut", "fetch_gone"))

    def calc_remote(self) -> bool:
        """Lines cut in pieces, lines sent together."""
        return super().calc_remote() and self._calc("calc_together")

    def calc_reset(self) -> bool:
        """A client that leaves with a reset, and one that leaves without reading (SIGPIPE)."""
        return super().calc_reset() and self._calc("calc_pipe")

    def calc_memory(self) -> bool:
        return self._calc("calc_memory") and self._at("calc_memory", "closed") is True and self._clean("calc_memory")

    def calc_descriptors(self) -> bool:
        return self._calc("calc_many")

    def room_moves(self) -> bool:
        """Members that come and go; one that takes the descriptor of the last one receives each message once."""
        said = [self._says("ana", text) for text in ("one", "two")]
        return super().room_moves() and self._list("room_again", "got") == [said, said]

    def room_memory(self) -> bool:
        said = self._says(*longest_talk())
        return (self._list("room_memory", "closed") == [True, True] and self._list("room_memory", "got") == [said, said]
                and self._at("room_memory", "after") == self._says("ana", "still here?") and self._clean("room_memory"))

    def digest_memory(self) -> bool:
        p = self.plan["digest"]
        wanted = [[p["answer"], digest_of(self.plan, payload).hex()] for payload in awkward_payloads(self.plan)]
        return (self._list("digest_memory", "refused") == [[p["error"], ""]] * 3
                and self._list("digest_memory", "got") == wanted and self._clean("digest_memory"))

    def ask_memory(self) -> bool:
        return all(self._at("ask_memory", run, "status") == 0 and bool(self._at("ask_memory", run, "value"))
                   and (self._at("ask_memory", run, "out") or "").strip() == self._at("ask_memory", run, "value")
                   and self._clean("ask_memory", run) for run in ("longest", "short"))

    def stock_memory(self) -> bool:
        last = self._list("stock_memory", "last")
        return (self._list("stock_memory", "got") == ["none"] and self._at("stock_memory", "many") == DONE + 50
                and len(last) == 2 and last[0] == last[1] and str(last[0]).isdigit() and self._clean("stock_memory"))

    def udp_memory(self) -> bool:
        return self.ask_memory() and self.stock_memory()

    def said(self, program: str) -> str:
        """What the compiler said of a program that could not be built; ``""`` otherwise."""
        facts = at(self.document, "build", "programs", program, default={})
        return facts.get("said", "") if isinstance(facts, dict) and facts.get("built") is False else ""
