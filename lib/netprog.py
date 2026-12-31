"""Network programs written by students, graded by a partner that is slow, cuts its messages and leaves in the middle.

Helpers of the sockets lab (``lab/sre/_DRAFT_misc/sockets.py``).  The students write clients and servers in Python; the
evaluation copies them to a hidden machine and runs each one against ``netprog_probe.py``, which prints one JSON
document of facts.  This module holds what surrounds that tool:

- the plan (:func:`make_plan`, :func:`make_tls`): the words of the protocols, the sizes, the delays, the ports and the
  faults of one project, plain JSON data, a field of the ``Data``;
- the commands of the evaluation: the programs read on the machines of the students (:func:`programs_cmd`), written on
  the hidden one (:func:`install_programs_cmd`), run there (:data:`JUDGE_CMD`); the units and the journal of the
  service (:func:`units_cmd`, :func:`journal_cmd`);
- :class:`Report`, the verdicts: one method per thing graded, False when a fact is missing.
"""
import json
import random
import re
import shlex
from pathlib import Path
from typing import Mapping, Optional, Sequence

from netprog_probe import (ACCOUNT, CROWD, LINE, MANY, calc_answer, digest_of, digest_payloads, documents, report_text,
                           sensor_answer, tls_answer, upload_files)
from sysadmin import marked_cmd, parse_marked, parse_systemctl_show, systemctl_show_cmd

DIRECTORY = "/root/sockets"                             # the programs, on the machine of the students
STUDENT = "/srv/student"                                # their copy on the hidden machine
PROBE_PATH = "/usr/local/sbin/netprog_probe.py"
PLAN_PATH = "/root/plan.json"
TRY_PATH = "/usr/local/bin/try-server"
HUB_LOG = "/var/log/hub.log"
MAX_PROGRAMS = 60000                                    # characters of a copy (one argument of a command: 128 KiB)
REFUSED, BROKEN = 3, 4                                  # exit statuses: 1 is a Python error, 2 a wrong usage
SILENCE = 2                                             # seconds: a server that says nothing is given up

CALC_WORDS = {"add": ("ADD", "PLUS", "SUM"), "sub": ("SUB", "MINUS", "LESS"), "mul": ("MUL", "TIMES", "BY"),
              "max": ("MAX", "BIGGEST", "TOP"), "min": ("MIN", "SMALLEST", "LOW")}
LAYOUTS = (("!BI", ("kind", "size")), ("!HI", ("kind", "size")), ("!IB", ("size", "kind")), ("!IH", ("size", "kind")))
MOVES = (("joins", "leaves"), ("comes in", "goes out"), ("arrives", "departs"), ("enters", "exits"))
SAYS = ("{name}: {text}", "{name}> {text}", "{name} says: {text}", "{name} | {text}")
ITEMS = ("bolts", "nails", "hinges", "brushes", "ropes", "buckets", "ladders", "candles")
SERVICES = ("tides", "meteo", "trains", "buses", "stars", "rivers")
ACTIVATED = ("quotes", "proverbs", "riddles", "colors", "facts")
FAULTS = {"upload": ("partial", "end", "text"), "status": ("local", "open", "wait"),
          "sensors": ("short", "first", "port")}
HUB_SERVERS = ("control", "documents", "stock", "deaf", "mixed", "mute", "upload", "tls", "tls_name", "tls_stranger")


# ---------------------------------------------------------------------------
# the plan of a project
# ---------------------------------------------------------------------------


def make_plan(address: str = "", prod: str = "", faults: Optional[Mapping[str, str]] = None) -> dict:
    """What a project draws, as plain JSON data.  *address*: of the hidden machine, *prod*: of the machine of the
    services; *faults*: chosen ones instead of drawn ones (the tests)."""
    pick = random.choice
    layout, fields = pick(LAYOUTS)
    kinds = random.sample(range(16, 250), 3)
    operations = sorted(random.sample(sorted(CALC_WORDS), 3))
    came, left = pick(MOVES)
    service, activated = pick(SERVICES), pick(ACTIVATED)
    base = random.randrange(6000, 6900, 20)
    lines, pause = 4, 0.4
    return {
        "seed": random.randrange(1, 10 ** 9), "address": address, "prod": prod,
        "fetch": {"get": pick(("GET", "READ", "SEND", "GIVE")), "list": pick(("LIST", "NAMES", "INDEX", "CATALOG")),
                  "ok": pick(("SIZE", "LENGTH", "BYTES", "FOUND")), "no": pick(("NO", "SORRY", "ERROR", "DENIED")),
                  "reason": pick(("no such document", "unknown document", "this document does not exist")),
                  "silence": SILENCE},
        "calc": {"words": {name: pick(CALC_WORDS[name]) for name in operations},
                 "reply": pick(("RESULT", "ANSWER", "VALUE", "IS"))},
        "room": {"mark": pick(("*", "#", "=", "~")), "came": came, "left": left, "says": pick(SAYS)},
        "digest": {"layout": layout, "fields": list(fields), "ask": kinds[0], "answer": kinds[1], "error": kinds[2],
                   "hash": pick(("md5", "sha1", "sha256", "sha384")), "limit": random.randrange(200, 600, 10) * 1000},
        "udp": {"verb": pick(("TAKE", "ORDER", "RESERVE", "PICK")), "delay": pick((0.6, 0.7, 0.8, 0.9)),
                "tries": pick((3, 4)),
                "stock": {item: random.randint(20, 90) for item in random.sample(ITEMS, 4)}},
        "service": {"name": service, "file": f"service/{service}.py", "port": random.randrange(7100, 7500),
                    "account": pick((f"{service}d", f"svc-{service}", f"run-{service}")), "lines": lines,
                    "pause": pause, "seconds": lines * pause},
        "activation": {"name": activated, "port": random.randrange(7500, 7900)},
        "repair": dict(faults) if faults else {name: pick(kinds) for name, kinds in FAULTS.items()},
        "tls": {"reply": pick(("ECHO", "MIRROR", "BACK")), "authorities": {}, "certificates": {}},
        "hub": {name: base + number for number, name in enumerate(HUB_SERVERS)},
    }


def make_tls() -> dict:
    """Two authorities and three servers: ``dev`` and ``hub``, signed by the authority of the lab, ``localhost`` by the
    one of the evaluation.  Their private keys are ``dev_key``..."""
    from tls import generate_ca_pem, generate_server_cert_pem
    lab, judge = generate_ca_pem("Sockets lab authority"), generate_ca_pem("Another authority")
    certificates = {}
    for name, authority in (("dev", lab), ("hub", lab), ("localhost", judge)):
        certificates[name], certificates[f"{name}_key"] = generate_server_cert_pem(*authority, name)
    return {"authorities": {"lab": lab[0], "judge": judge[0]}, "certificates": certificates}


def plan_text(plan: Mapping) -> str:
    return json.dumps(plan, indent=1, sort_keys=True) + "\n"


def probe_source() -> str:
    return (Path(__file__).resolve().parent / "netprog_probe.py").read_text()


def try_server_script(plan: Mapping) -> str:
    """The command ``try-server`` of the students: it asks ``hub`` to play its clients, and holds none of their code."""
    from netprog_probe import SCENES
    kinds = " ".join(SCENES)
    return f"""#!/bin/sh
# try-server KIND PORT -- the machine hub plays difficult clients against a server that runs here
case " {kinds} " in *" $1 "*) ;; *) set -- ;; esac
if [ $# -ne 2 ]; then
  echo "usage: try-server KIND PORT" >&2
  echo "KIND: {kinds}" >&2
  exit 2
fi
exec curl -sSN --max-time 90 "http://hub:{plan['hub']['control']}/$1/$2"
"""


# ---------------------------------------------------------------------------
# the commands
# ---------------------------------------------------------------------------


def programs_cmd(directory: str = DIRECTORY, depth: int = 2, patterns: Sequence[str] = ("*.py",)) -> str:
    """The programs of a directory, as an archive in base64; not the copies of the given files (``given/``).  A
    directory that is gone gives an empty archive: the programs of the others are still run.  *patterns*: the names of
    the files to take."""
    names = " -o ".join(f"-name {shlex.quote(pattern)}" for pattern in patterns)
    names = names if len(patterns) == 1 else f"\\( {names} \\)"
    return (f"D={shlex.quote(directory)}; [ -d \"$D\" ] || D=$(mktemp -d); cd \"$D\" && "
            f"find . -maxdepth {depth} -type f {names} -size -64k ! -path './given/*' -print0 | sort -z | "
            "tar --null -T - --owner=0 --group=0 -czf - | base64 -w0 | "
            f"head -c {MAX_PROGRAMS + 1}")


def programs_archive(out: Optional[str]) -> str:
    """The output of :func:`programs_cmd` when it can be given to a command: base64, not too long; else ``""``."""
    text = (out or "").strip()
    return text if 0 < len(text) <= MAX_PROGRAMS and re.fullmatch(r"[A-Za-z0-9+/]+=*", text) else ""


def install_programs_cmd(archive: str, sub: str = "") -> str:
    """Writes the programs of an archive (:func:`programs_archive`) on the hidden machine, in place of those of the last
    evaluation; *sub*: in this sub-directory of the copy, the rest of which stays."""
    if not programs_archive(archive):
        raise ValueError("not the archive of the programs")
    path = f"{STUDENT}/{sub}" if sub else STUDENT
    return (f"rm -rf {path} && mkdir -p {path} && echo {archive} | base64 -d | tar -xzf - -C {path} --no-same-owner && "
            f"chmod -R u=rwX,go=rX {STUDENT}")


JUDGE_CMD = f"python3 -W ignore {PROBE_PATH} judge {PLAN_PATH} {STUDENT}"
ACCOUNT_CMD = f"id {ACCOUNT} >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin {ACCOUNT}"
START_HUB_CMD = f"setsid -f python3 {PROBE_PATH} hub {PLAN_PATH} > {HUB_LOG} 2>&1 < /dev/null"

UNIT_PROPERTIES = ("ActiveState", "SubState", "UnitFileState", "Restart", "User", "Listen", "Triggers")


def units_cmd(plan: Mapping) -> str:
    """The units of the machine of the services, and the account the service really runs under."""
    service, activated = plan["service"]["name"], plan["activation"]["name"]
    units = (f"{service}.service", f"{activated}.socket", f"{activated}.service")
    return marked_cmd({"units": systemctl_show_cmd(units, UNIT_PROPERTIES),
                       "account": f"stat -c %U /proc/$(systemctl show -p MainPID --value {service}.service)"})


def journal_cmd(plan: Mapping) -> str:
    return f"journalctl -u {plan['service']['name']}.service -o cat --no-pager -n 200"


def parse_judge(out: Optional[str]) -> dict:
    """The document the tool printed (``{}`` for anything else)."""
    for found in re.finditer(r"^\{", out or "", re.M):
        try:
            document, _ = json.JSONDecoder().raw_decode((out or "")[found.start():])
        except ValueError:
            continue
        return document if isinstance(document, dict) else {}
    return {}


def at(document, *path, default=None):
    """The value at *path* in nested objects, *default* when a step is missing."""
    for key in path:
        if not isinstance(document, dict) or key not in document:
            return default
        document = document[key]
    return document


# ---------------------------------------------------------------------------
# the verdicts
# ---------------------------------------------------------------------------


class Report:
    """What the facts say of each program.  Every method answers False when a fact is missing."""

    def __init__(self, document: Mapping, plan: Mapping, units: Optional[str] = None, journal: Optional[str] = None):
        self.document, self.plan = document if isinstance(document, dict) else {}, plan
        marked = parse_marked(units)
        self.units = parse_systemctl_show(marked.get("units", ("", None))[0])
        self.account = marked.get("account", ("", None))[0].strip()
        self.journal = journal or ""

    def _at(self, *path, default=None):
        return at(self.document, *path, default=default)

    def _list(self, *path) -> list:
        found = self._at(*path)
        return found if isinstance(found, list) else []

    # -- part 1: fetch.py

    def _requested(self, check: str, verb: str, name: str = "") -> bool:
        """The server got the right request, whole."""
        wanted = f"{self.plan['fetch'][verb]} {name}".strip()
        return any(request.rstrip("\r\n") == wanted and request.endswith("\n")
                   for request in self._list(check, "requests"))

    def _document_name(self) -> str:
        return next(iter(documents(self.plan)))

    def fetch_document(self) -> bool:
        """A document sent in pieces by a server that then keeps the connection open."""
        import hashlib
        data = documents(self.plan)[self._document_name()]
        return (self._at("fetch_whole", "status") == 0
                and self._at("fetch_whole", "sha256") == hashlib.sha256(data).hexdigest())

    def fetch_list(self) -> bool:
        return (self._at("fetch_list", "status") == 0 and
                (self._at("fetch_list", "out") or "").split() == ["atlas.txt", "bridge.txt", "coast.bin", "dune.txt"])

    def fetch_refused(self) -> bool:
        return (self._at("fetch_refused", "status") == REFUSED and self._at("fetch_refused", "size") == 0
                and self.plan["fetch"]["reason"] in (self._at("fetch_refused", "err") or ""))

    def fetch_cut(self) -> bool:
        """A document that stops before its end, a server that leaves without a word: both are errors."""
        return all(self._at(check, "status") == BROKEN and self._requested(check, "get", self._document_name())
                   for check in ("fetch_cut", "fetch_gone"))

    def fetch_silent(self) -> bool:
        return (self._at("fetch_mute", "status") == BROKEN and self._at("fetch_absent", "status") == BROKEN
                and self._at("fetch_mute", "seconds", default=99) <= SILENCE + 3
                and self._requested("fetch_mute", "get", self._document_name()))

    # -- part 2: calc.py

    def _calc(self, check: str) -> bool:
        asked = self._list(check, "asked")
        return bool(asked) and self._list(check, "got") == [calc_answer(self.plan, line) for line in asked]

    def calc_remote(self) -> bool:
        return self._calc("calc_basic")

    def calc_next(self) -> bool:
        return self._calc("calc_next")

    def calc_reset(self) -> bool:
        return self._calc("calc_reset")

    def calc_restart(self) -> bool:
        return self._calc("calc_restart")

    def calc_busy(self) -> bool:
        """The port is taken: one line that names it, no Python traceback, the status asked for."""
        err = self._at("calc_busy", "err") or ""
        return (self._at("calc_busy", "status") == BROKEN and "Traceback" not in err
                and str(self._at("calc_busy", "port")) in err)

    # -- part 3: room.py

    def _says(self, name: str, text: str) -> str:
        return self.plan["room"]["says"].format(name=name, text=text)

    def _announced(self, line, name: str, move: str) -> bool:
        room = self.plan["room"]
        return line == f"{room['mark']} {name} {room[move]}"

    def room_relay(self) -> bool:
        first, second = self._says("ana", "good morning"), self._says("bob", "hello ana")
        return self._at("room_relay", "got") == {"ana": [second], "bob": [first], "cleo": [first, second]}

    def room_silent(self) -> bool:
        return self._at("room_silent", "got") == self._says("ana", "is anybody here?")

    def room_moves(self) -> bool:
        left = self._list("room_moves", "left")
        return (self._announced(self._at("room_moves", "came"), "cleo", "came") and len(left) == 3
                and all(self._announced(line, name, "left") for line, name in zip(left, ("cleo", "cleo", "bob")))
                and self._at("room_moves", "after") == self._says("ana", "who is left?"))

    def room_crowd(self) -> bool:
        return self._at("room_crowd", "received") == CROWD - 1

    def room_stuck(self) -> bool:
        sent = self._at("room_stuck", "sent", default=0)
        return sent * LINE > 10000 and self._at("room_stuck", "received") == sent

    # -- part 4: digest.py

    def _digests(self, check: str, facts: str = "got") -> bool:
        kind = self.plan["digest"]["answer"]
        wanted = [[kind, digest_of(self.plan, payload).hex()] for payload in digest_payloads(self.plan)[check]]
        return self._list(f"digest_{check}", facts) == wanted

    def digest_one(self) -> bool:
        return self._digests("one")

    def digest_cut(self) -> bool:
        return self._digests("cut")

    def digest_together(self) -> bool:
        return self._digests("together")

    def digest_sizes(self) -> bool:
        return self._digests("sizes")

    def digest_left(self) -> bool:
        return self._digests("left")

    def digest_limit(self) -> bool:
        return (self._list("digest_limit", "got") == [[self.plan["digest"]["error"], ""]]
                and self._at("digest_limit", "closed") is True and self._digests("limit", "after"))

    # -- part 5: ask.py, stock.py

    def _printed(self, check: str) -> bool:
        """The program printed the right answer, and that alone."""
        return (self._at(check, "status") == 0 and bool(self._at(check, "value"))
                and (self._at(check, "out") or "").strip() == self._at(check, "value"))

    def _requests(self, check: str) -> list:
        """The datagrams of a run when all of them are one request, sent from one socket; else ``[]``."""
        seen, p = self._list(check, "seen"), self.plan["udp"]
        wanted = rf"\d+ {p['verb']} {re.escape(str(self._at(check, 'item')))}\n?"
        right = [re.fullmatch(wanted, text) for *_, text in seen]
        return seen if seen and all(right) and len({(port, text) for _, port, text in seen}) == 1 else []

    def _spaced(self, check: str, number: int) -> bool:
        """So many datagrams, the right delay between them."""
        times, delay = [seen[0] for seen in self._requests(check)], self.plan["udp"]["delay"]
        return len(times) == number and all(delay - 0.15 <= b - a <= delay + 1.5 for a, b in zip(times, times[1:]))

    def ask_answer(self) -> bool:
        """An answer that comes at once: one request."""
        return self._printed("ask_answer") and len(self._requests("ask_answer")) == 1

    def ask_again(self) -> bool:
        return self._printed("ask_again") and self._spaced("ask_again", self.plan["udp"]["tries"])

    def ask_foreign(self) -> bool:
        return self._printed("ask_foreign")

    def ask_gives_up(self) -> bool:
        return (self._at("ask_mute", "status") == BROKEN and self._at("ask_mute", "size") == 0
                and self._at("ask_mute", "count") == self.plan["udp"]["tries"])

    def _left(self, check: str, *steps) -> bool:
        """The numbers received go down as they should; the first one may be anything."""
        got = self._list(check, "got")[:len(steps)]
        if len(got) < len(steps) or not all(re.fullmatch(r"\d+", value or "") for value in got):
            return False
        return [int(value) - int(got[0]) for value in got] == list(steps)

    def stock_answers(self) -> bool:
        return self._left("stock_basic", 0, -1) and self._list("stock_basic", "got")[2:] == ["none"]

    def stock_once(self) -> bool:
        return self._left("stock_once", 0, 0, -1, 0, -2)

    def stock_two(self) -> bool:
        return self._left("stock_two", 0, -1)

    # -- part 6: the service

    def _unit(self, name: str) -> dict:
        return self.units.get(name, {})

    def _service(self) -> dict:
        return self._unit(f"{self.plan['service']['name']}.service")

    def service_active(self) -> bool:
        unit = self._service()
        return (unit.get("ActiveState") == "active" and unit.get("SubState") == "running"
                and unit.get("UnitFileState") == "enabled" and self._at("service", "closed") is True
                and self._at("service", "text") == report_text(self.plan))

    def service_account(self) -> bool:
        return self._service().get("ActiveState") == "active" and self.account == self.plan["service"]["account"]

    def _stopped(self, check: str) -> bool:
        """SIGTERM: the report went on to its end, then the program ended with status 0."""
        limit = 3 + (self.plan["service"]["seconds"] if check == "service_busy" else 0)
        return (self._at(check, "status") == 0 and self._at(check, "text") == report_text(self.plan)
                and self._at(check, "after", default=99) <= limit)

    def service_stops_busy(self) -> bool:
        return self._stopped("service_busy")

    def service_stops_idle(self) -> bool:
        return self._stopped("service_idle")

    def service_journal(self) -> bool:
        """The line of the client of this very evaluation is in the journal already."""
        address, port = self._at("service", "address"), self._at("service", "port")
        return bool(address and port) and any(line.split()[-2:] == [address, str(port)]
                                              for line in self.journal.splitlines())

    def service_crash(self) -> bool:
        return self._service().get("Restart") in ("always", "on-failure")

    # -- part 7: the programs to repair

    def upload(self) -> bool:
        import hashlib
        files = upload_files(self.plan)
        return all(self._at("upload", name, "status") == 0
                   and self._at("upload", name, "received") == [len(data), hashlib.sha256(data).hexdigest(), True]
                   and str(len(data)) in (self._at("upload", name, "out") or "") for name, data in files.items())

    def status(self) -> bool:
        got = self._list("status", "got")
        return len(got) == 2 and all(at(one, "closed") is True and at(one, "text", default="").startswith("host ")
                                     and len(at(one, "text", default="").splitlines()) == 3 for one in got)

    def sensors(self) -> bool:
        asked = self._list("sensors", "asked")
        return bool(asked) and self._list("sensors", "got") == [sensor_answer(self.plan, text) for text in asked]

    # -- the bonuses

    def _tls(self, check: str) -> bool:
        asked = self._at(check, "asked")
        return bool(asked) and self._at(check, "got") == tls_answer(self.plan, asked)

    def tls_server(self) -> bool:
        return self._tls("tls_basic")

    def tls_failed(self) -> bool:
        return self._tls("tls_failed")

    def tls_client(self) -> bool:
        """The right server is answered; the two others are refused before anything is sent."""
        right = (self._at("tls_client", "right", "status") == 0 and
                 (self._at("tls_client", "right", "out") or "").strip() == tls_answer(self.plan, "a word"))
        return right and all(self._at("tls_client", case, "status") == BROKEN
                             and self._at("tls_client", case, "size") == 0
                             and self._at("tls_client", case, "seen") == [] for case in ("name", "stranger"))

    def loop_crowd(self) -> bool:
        """Everybody is answered, by a program that has a few threads at most and no other process."""
        process = self._at("loop_crowd", "process")
        return (self._at("loop_crowd", "answered") == MANY and isinstance(process, list)
                and 1 <= process[0] <= 8 and process[1] == 0)

    def loop_cut(self) -> bool:
        return (self._list("loop_cut", "got") == ["peach peach peach", "fig fig"]
                and self._at("loop_cut", "between") == "plum plum")

    def loop_lazy(self) -> bool:
        return self._list("loop_lazy", "others") == ["kiwi kiwi"] * 2 and self._at("loop_lazy", "right") is True

    def _socket(self) -> dict:
        return self._unit(f"{self.plan['activation']['name']}.socket")

    def activation_socket(self) -> bool:
        """systemd holds the port, at the next boot too; the program is not started by itself."""
        name, unit = self.plan["activation"]["name"], self._socket()
        return (unit.get("ActiveState") == "active" and unit.get("UnitFileState") == "enabled"
                and re.search(rf":{self.plan['activation']['port']} \(Stream\)", unit.get("Listen", "")) is not None
                and f"{name}.service" in unit.get("Triggers", "").split()
                and self._unit(f"{name}.service").get("UnitFileState") in ("static", "disabled"))

    def activation_reply(self) -> bool:
        return (self._socket().get("ActiveState") == "active"
                and self._at("activation", "got") == activation_text(self.plan))


def activation_text(plan: Mapping) -> str:
    """The line that the given program of the bonus sends."""
    return f"{plan['activation']['name']} number {plan['seed'] % 900 + 100}"
