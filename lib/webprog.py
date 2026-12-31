"""Grading helpers for the HTTP lab (``lab/sre/_DRAFT_misc/http.py``).

The students write requests, shell scripts and small Python servers on one machine; the evaluation runs a copy of them
on a hidden one, with ``webprog_probe.py``: a partner that comes back with an old copy of a page, belongs to a page of
another site, is busy or loses its answers.  This module holds the plan of a project (:func:`make_plan`: the addresses,
the accounts, the names a student must follow), the commands of the evaluation, and :class:`Report`, one method per
grade element.

The programs are run once per evaluation (some tens of runs, about ten seconds) and only read afterwards: a
re-evaluation of an archive needs no machine.  The runs themselves come from ``netprog`` (the sockets lab).
"""

import base64
import hashlib
import json
import random
import re
from pathlib import Path
from typing import Mapping, Optional

import netprog
from netprog import ACCOUNT_CMD, STUDENT, at, parse_judge, plan_text, programs_archive  # noqa: F401 - for the lab
from webprog_probe import (CONTROL_PORT, FORM, JSON, NEWS, REDIRECTED, SCENES, SILENCE, cache_policy,
                           notify_reply, range_content, record_names, reply_of, speak_cases, sync_lists, www_files)

DIRECTORY = "/root/web"                                 # the files of the students
PATTERNS = ("*.py", "*.sh", "*.http")
PROBE_PATH = "/usr/local/sbin/webprog_probe.py"         # beside netprog_probe.py
WEB_PATH = "/usr/local/share/webprog/web.py"            # the given module, on the hidden machine
PLAN_PATH = "/root/plan.json"
TRY_PATH = "/usr/local/bin/try-server"
SITE_LOG = "/var/log/site.log"
STATE_PATH = "/var/lib/webprog/api.json"                # what the API of part 2 holds
GIVEN_UP, REFUSED = 3, 4                                # exit statuses: 1 is a Python error, 2 a wrong usage
FIRST_DELAY = 0.5                                       # seconds, before the second try; twice as long each time

THEMES = (
    {"name": "boats", "one": "boat", "words": ["Kestrel", "Dorado", "Marlin", "Petrel", "Osprey"],
     "places": ["north quay", "south quay", "dry dock"]},
    {"name": "vans", "one": "van", "words": ["Badger", "Bison", "Heron", "Lynx", "Marten"],
     "places": ["east yard", "west yard", "workshop"]},
    {"name": "sleds", "one": "sled", "words": ["Aurora", "Blizzard", "Comet", "Glacier", "Tundra"],
     "places": ["upper hut", "lower hut", "barn"]},
    {"name": "gondolas", "one": "gondola", "words": ["Alba", "Corvo", "Falco", "Luna", "Stella"],
     "places": ["old bridge", "market", "boathouse"]},
)
DOMAINS = ("harbour", "meadow", "lantern", "juniper", "saffron", "willow", "pebble", "clover")
STATES = ("ready", "away", "broken")
TOWNS = ("Orléans", "Besançon", "Köln", "Málaga", "Göteborg", "Montréal")
PAIRS = ("bread & butter", "salt & pepper", "rock & roll", "black & white", "tea & coffee")
SIGNERS = ("Zoë Müller", "José Peña", "Chloé Lefèvre", "Björn Öberg", "Anaïs Gärtner")
MESSAGES = ("1 + 1 = 2", "50% + 5€", "a + b = c?", "100% déjà vu + 1")
PEOPLE = (("ana", "Ana Lindqvist"), ("bruno", "Bruno Castel"), ("chiara", "Chiara Vogel"), ("dario", "Dario Moreau"),
          ("elena", "Elena Winter"), ("farid", "Farid Nolan"))
WORDS = ("amber", "basil", "cedar", "delta", "ember", "fjord", "grove", "hazel", "ivory", "jasper", "koala", "lemon",
         "maple", "nectar", "olive", "pearl", "quartz", "raven", "sorrel", "tulip", "umber", "velvet", "walnut",
         "zephyr")
GOODS = ("bolts", "nails", "hinges", "brushes", "ropes", "buckets", "ladders", "candles")
GREETINGS = {"en": "Good morning", "fr": "Bonjour à tous", "de": "Schönen guten Tag", "es": "Buenos días, señoras",
             "it": "Buongiorno a tutti", "pt": "Bom dia, amanhã também"}
TYPES = ("text/csv", "text/tab-separated-values", "text/calendar", "application/x-ndjson")
FAULTS = {"guestbook": ("twice", "robot", "length"), "files": ("soft", "type", "head"),
          "notify": ("method", "charset", "status")}


# ---------------------------------------------------------------------------
# the plan of a project
# ---------------------------------------------------------------------------


def _password() -> str:
    return "".join(random.choice("abcdefghjkmnpqrstuvwxyz23456789") for _ in range(8))


def _item(theme: Mapping, name: str) -> dict:
    return {"name": name, "seats": random.randint(2, 12), "place": random.choice(theme["places"]),
            "state": random.choice(STATES)}


def _api(theme: Mapping) -> dict:
    """The objects of the API and what to do with them."""
    names = [f"{word} {number}" for word in theme["words"] for number in (1, 5, 9)]
    names = random.sample(names, 9)
    codes = random.sample([f"{a}{b}{n}" for a in "kmnprst" for b in "aeiou" for n in range(10, 99)], 7)
    items = [{"code": code, **_item(theme, name)} for code, name in zip(codes, names)]
    replaced, patched, deleted = items[:3]
    patched["state"] = random.choice(("ready", "away"))
    return {"items": sorted(items, key=lambda item: item["code"]), "create": _item(theme, names[8]),
            "put": [replaced["code"], _item(theme, names[7])],
            "patch": [patched["code"], {"state": "broken", "place": None}], "delete": deleted["code"]}


def make_plan(address: str = "", faults: Optional[Mapping[str, str]] = None) -> dict:
    """What a project draws, as plain JSON data.  *address*: of the hidden machine; *faults*: chosen ones instead of
    drawn ones (the tests).  What has an order is a list: that of the keys of an object is not kept everywhere."""
    pick, sample = random.choice, random.sample
    theme, domain = pick(THEMES), f"{pick(DOMAINS)}.example"
    signer, people = pick(SIGNERS), sample(PEOPLE, 6)
    allowed, words = sample(("shop", "admin", "office", "desk", "partner"), 2), sample(WORDS, 12)
    languages = sample(sorted(GREETINGS), 3)
    items = sample(GOODS, 4)
    return {
        "seed": random.randrange(1, 10 ** 9), "address": address, "domain": domain, "theme": dict(theme),
        "page": {"path": pick(("/search", "/find", "/look")), "fields": {"q": pick(PAIRS), "town": pick(TOWNS)}},
        "form": {"path": pick(("/contact", "/guests", "/write")),
                 "fields": {"name": signer, "message": pick(MESSAGES)}},
        "two": {"head": pick(("/map.jpg", "/plan.jpg", "/photo.jpg")), "get": pick(("/hours", "/opening", "/today"))},
        "trail": {"start": f"/{words[0]}", "door": f"/{words[1]}", "room": f"/{words[2]}/{random.randint(100, 999)}",
                  "header": pick(("X-Word", "X-Password", "X-Secret-Word")), "type": pick(TYPES),
                  "words": [f"{words[3]}-{words[4]}", f"{words[5]}-{words[6]}"]},
        "api": _api(theme),
        "members": {"accounts": [[login, _password(), name] for login, name in people[:3]],
                    "cookie": pick(("session", "sid", "member", "visit")),
                    "life": pick((1800, 2700, 3600, 5400, 7200))},
        "gate": {"accounts": [[people[3][0], _password()], [people[4][0], f"{_password()[:4]}:{_password()[:4]}"],
                              [people[5][0], _password()]],
                 "realm": pick(("reports", "accounts", "archives", "backstage")), "life": pick((300, 600, 900, 1200)),
                 "report": f"{pick(('Income', 'Visits', 'Sales'))} of the month: {random.randint(1000, 9999)}"},
        "cached": {"script": f"/app.{random.randrange(16 ** 6):06x}.js", "private": "/me"},
        "cors": {"allowed": [f"http://{name}.{domain}:8000" for name in allowed], "other": f"http://blog.{domain}:8000",
                 "item": items[0], "stock": {item: random.randint(50, 99) for item in items[:3]},
                 "token": pick(("X-Stock-Token", "X-Request-Token", "X-Edit-Token")),
                 "exposed": pick(("X-Total", "X-Count", "X-Items"))},
        "harvest": {"tries": pick((3, 4)), "wait": pick((2, 3)), "items": items},
        "repair": dict(faults) if faults else {name: pick(kinds) for name, kinds in FAULTS.items()},
        "ws": {"word": pick(("mirror:", "echo:", "reversed:"))},
        "speak": {"languages": languages, "texts": {language: GREETINGS[language] for language in languages}},
    }


def source(name: str) -> str:
    """The text of a file of this directory: ``webprog_probe.py``, ``netprog_probe.py``, ``webprog_server.py``."""
    return (Path(__file__).resolve().parent / name).read_text()


def try_server_script(site: str = "site") -> str:
    """The command ``try-server`` of the students: it asks the machine *site* to play its clients, and holds none of
    their code."""
    kinds = " ".join(SCENES)
    return f"""#!/bin/sh
# try-server KIND PORT -- the machine {site} plays difficult clients against a server that runs here
case " {kinds} " in *" $1 "*) ;; *) set -- ;; esac
if [ $# -ne 2 ]; then
  echo "usage: try-server KIND PORT" >&2
  echo "KIND: {kinds}" >&2
  exit 2
fi
exec curl -sSN --max-time 90 "http://{site}:{CONTROL_PORT}/$1/$2"
"""


def wanted_list(plan: Mapping) -> str:
    """The file that the students give to ``sync.sh`` themselves: another list than the one of the evaluation."""
    return json.dumps(sync_lists({**plan, "seed": plan["seed"] + 50})[0], ensure_ascii=False, indent=2) + "\n"


# ---------------------------------------------------------------------------
# the commands of the evaluation
# ---------------------------------------------------------------------------

PROGRAMS_CMD = netprog.programs_cmd(DIRECTORY, 2, PATTERNS)
JUDGE_CMD = f"python3 -W ignore {PROBE_PATH} judge {PLAN_PATH} {STUDENT}"
STATE_CMD = f"cat {STATE_PATH}"
START_SITE_CMD = f"setsid -f python3 {PROBE_PATH} site {PLAN_PATH} > {SITE_LOG} 2>&1 < /dev/null"


def install_programs_cmd(archive: str) -> str:
    """Writes the files of the students on the hidden machine; ``web.py`` is always the given one."""
    return f"{netprog.install_programs_cmd(archive)} && install -m 644 {WEB_PATH} {STUDENT}/web.py"


# ---------------------------------------------------------------------------
# the verdicts
# ---------------------------------------------------------------------------


def _object(text: Optional[str]) -> dict:
    try:
        found = json.loads(text or "")
    except ValueError:
        return {}
    return found if isinstance(found, dict) else {}


def _guessable(values, login: str) -> bool:
    """Whether the identifiers of three sessions look like one another, are short, or tell who the person is."""
    if len(set(values)) < 3 or any(len(value) < 20 for value in values):
        return True
    for value in values:
        texts = [value.lower()]
        for decode in (base64.urlsafe_b64decode, bytes.fromhex):
            try:
                texts.append(decode(value + "=" * (-len(value) % 4) if decode is base64.urlsafe_b64decode else value)
                             .decode("latin-1").lower())
            except ValueError:
                pass
        if any(login.lower() in text for text in texts):
            return True
    pairs = ((a, b) for index, a in enumerate(values) for b in values[index + 1:])
    return any(sum(x != y for x, y in zip(a, b)) < 12 for a, b in pairs)


class Report:
    """What the facts say of each file.  Every method answers False when a fact is missing."""

    def __init__(self, document: Mapping, plan: Mapping, state: Optional[str] = None):
        self.document, self.plan, self.state = document if isinstance(document, dict) else {}, plan, _object(state)

    def _at(self, *path, default=None):
        return at(self.document, *path, default=default)

    def _list(self, *path) -> list:
        found = self._at(*path)
        return found if isinstance(found, list) else []

    def _status(self, *path):
        return self._at(*path, "status")

    def _head(self, *path) -> dict:
        """The headers of an answer, ``{name in lower case: value}``."""
        return self._at(*path, "headers", default={}) or {}

    def _body(self, *path) -> str:
        return self._at(*path, "body", default="") or ""

    # -- part 1: the requests written by hand

    def _requests(self, name: str, number: int) -> list:
        """The requests of a file, when a strict server reads exactly this number and nothing is wrong with them."""
        found = self._list(name, "requests")
        host = f"www.{self.plan['domain']}"
        right = len(found) == number and all(
            request["problem"] is None and request["version"] == "HTTP/1.1"
            and self._header(request, "Host").lower() in (host, f"{host}:80") for request in found)
        return found if right else []

    @staticmethod
    def _header(request: Mapping, name: str) -> str:
        return ", ".join(value for key, value in request["headers"] if key.lower() == name.lower())

    @staticmethod
    def _address(request: Mapping) -> tuple:
        from urllib.parse import parse_qsl, urlsplit
        place = urlsplit(request["target"])
        return place.path, dict(parse_qsl(place.query, keep_blank_values=True))

    def _closes(self, request: Mapping) -> bool:
        return "close" in self._header(request, "Connection").lower()

    def page(self) -> bool:
        page = self.plan["page"]
        return any(request["method"] == "GET" and self._address(request) == (page["path"], page["fields"])
                   and self._closes(request) for request in self._requests("page", 1))

    def form(self) -> bool:
        from urllib.parse import parse_qsl
        form = self.plan["form"]
        return any(request["method"] == "POST" and self._address(request)[0] == form["path"]
                   and self._header(request, "Content-Type").partition(";")[0].strip().lower() == FORM
                   and dict(parse_qsl(request["body"], keep_blank_values=True)) == form["fields"]
                   and self._closes(request) for request in self._requests("form", 1))

    def two(self) -> bool:
        found, two = self._requests("two", 2), self.plan["two"]
        return bool(found) and ([(request["method"], self._address(request)[0]) for request in found]
                                == [("HEAD", two["head"]), ("GET", two["get"])]
                                and [self._closes(request) for request in found] == [False, True])

    # -- part 2: the API by hand

    def _api_items(self) -> dict:
        """What the API held at the beginning."""
        return {item["code"]: {key: value for key, value in item.items() if key != "code"}
                for item in self.plan["api"]["items"]}

    def _wrote(self, method: str, code: str = "", status=(200, 201, 204)) -> bool:
        path = f"/{self.plan['theme']['name']}" + (f"/{code}" if code else "")
        return any(write[0] == method and write[1].rstrip("/") == path and write[2] in status
                   for write in self.state.get("writes") or [])

    def _items_now(self) -> dict:
        found = self.state.get("items")
        return found if isinstance(found, dict) else {}

    def api_created(self) -> bool:
        first = self._api_items()
        new = [item for code, item in self._items_now().items() if code not in first]
        return new.count(self.plan["api"]["create"]) == 1 and self._wrote("POST")

    def api_replaced(self) -> bool:
        code, fields = self.plan["api"]["put"]
        return self._items_now().get(code) == fields and self._wrote("PUT", code)

    def api_patched(self) -> bool:
        code, changes = self.plan["api"]["patch"]
        wanted = {key: value for key, value in (self._api_items()[code] | changes).items() if value is not None}
        return self._items_now().get(code) == wanted and self._wrote("PATCH", code)

    def api_deleted(self) -> bool:
        code = self.plan["api"]["delete"]
        return bool(self._items_now()) and code not in self._items_now() and self._wrote("DELETE", code)

    def api_others(self) -> bool:
        """The rest is as it was; worth something once the API was changed."""
        api, now, first = self.plan["api"], self._items_now(), self._api_items()
        touched = {api["put"][0], api["patch"][0], api["delete"]}
        done = self.api_created() or self.api_replaced() or self.api_patched() or self.api_deleted()
        return done and len(set(now) - set(first)) <= 1 and all(now.get(code) == item for code, item in first.items()
                                                                if code not in touched)

    # -- part 2: sync.sh

    def _sync(self) -> tuple:
        """The list of the file and what the server held, ``{code: fields}``."""
        file, server = sync_lists(self.plan)
        return tuple({item["code"]: {key: value for key, value in item.items() if key != "code"} for item in items}
                     for items in (file, server))

    def _written(self, run: str) -> set:
        """The codes that a run of the script wrote, or tried to."""
        return {write[1].rstrip("/").rpartition("/")[2] for write in self._list("sync", run, "writes")}

    def sync_creates(self) -> bool:
        file, server = self._sync()
        now = self._at("sync", "first", "items", default={})
        return all(now.get(code) == file[code] for code in set(file) - set(server))

    def sync_updates(self) -> bool:
        """What differs is right, and what was right was not written again."""
        file, server = self._sync()
        now, both = self._at("sync", "first", "items", default={}), set(file) & set(server)
        same = {code for code in both if file[code] == server[code]}
        return all(now.get(code) == file[code] for code in both) and not same & self._written("first")

    def sync_deletes(self) -> bool:
        file, server = self._sync()
        now = self._at("sync", "first", "items", default={})
        return bool(now) and not (set(server) - set(file)) & set(now) and set(file) & set(server) <= set(now)

    def sync_again(self) -> bool:
        return (self._at("sync", "first", "items") == self._sync()[0] == self._at("sync", "second", "items")
                and self._list("sync", "first", "writes") != [] and self._at("sync", "second", "writes") == []
                and self._status("sync", "first") == 0 and self._status("sync", "second") == 0)

    def sync_fails(self) -> bool:
        """The list cannot be read: nothing is written; a change is refused: the script says it.  A script that always
        fails proves nothing."""
        return (self._status("sync", "first") == 0 and self._list("sync", "first", "writes") != []
                and self._status("sync", "unreadable") not in (0, None)
                and self._at("sync", "unreadable", "writes") == []
                and self._status("sync", "read_only") not in (0, None))

    # -- part 3: members.py

    def _to_login(self, *path) -> bool:
        return self._status(*path) == 303 and self._head(*path).get("location", "").endswith("/login")

    def _session_cookies(self) -> list:
        name = self.plan["members"]["cookie"]
        return [cookie for cookie in self._list("members_cookies", "cookies") if cookie["name"] == name]

    def members_session(self) -> bool:
        first, second = (account[2] for account in self.plan["members"]["accounts"][:2])
        name, scene = f"{self.plan['members']['cookie']}=", "members_session"
        return (self._to_login(scene, "stranger") and self._to_login(scene, "unknown")
                and self._status(scene, "wrong") in (401, 403) and not self._list(scene, "wrong", "cookies")
                and all(self._status(scene, login) == 303 and any(cookie.startswith(name) for cookie in
                                                                  self._list(scene, login, "cookies"))
                        for login in ("login", "login2"))
                and all(self._status(scene, who) == 200 and mine in self._body(scene, who)
                        and other not in self._body(scene, who)
                        for who, mine, other in (("first", first, second), ("second", second, first))))

    def members_cookie(self) -> bool:
        cookies, life = self._session_cookies(), self.plan["members"]["life"]
        return len(cookies) == 3 and all(
            "httponly" in cookie["attributes"] and cookie["attributes"].get("samesite", "").lower() in ("lax", "strict")
            and cookie["attributes"].get("path") == "/" and "secure" not in cookie["attributes"]
            and abs((cookie["life"] or 0) - life) <= 5 for cookie in cookies)

    def members_secret(self) -> bool:
        values = [cookie["value"] for cookie in self._session_cookies()]
        return len(values) == 3 and not _guessable(values, self._at("members_cookies", "login", default="?"))

    def members_logout(self) -> bool:
        """The session is over on the server: a copy of the cookie is worth nothing any more; the other device stays."""
        name, scene = self.plan["members"]["accounts"][1][2], "members_logout"
        return (self._status(scene, "before") == 200 and name in self._body(scene, "before")
                and self._to_login(scene, "copy") and self._status(scene, "laptop") == 200
                and name in self._body(scene, "laptop") and self._at(scene, "jar") == [])

    # -- part 3: gate.py

    def _challenge(self, scheme: str, *path) -> bool:
        return (self._status(*path) == 401
                and self._head(*path).get("www-authenticate", "").lower().startswith(scheme.lower()))

    def gate_basic(self) -> bool:
        report, scene = self.plan["gate"]["report"], "gate_basic"
        return (all(self._status(scene, case) == 200 and report in self._body(scene, case)
                    for case in ("plain", "colon"))
                and all(self._challenge("Basic realm=", scene, case) and report not in self._body(scene, case)
                        for case in ("none", "wrong", "unknown", "nonsense", "word", "scheme")))

    def gate_token(self) -> bool:
        scene, given = "gate_token", _object(self._body("gate_token", "given"))
        tokens = self._list(scene, "tokens")
        return (str(given.get("token_type")).lower() == "bearer"
                and given.get("expires_in") == self.plan["gate"]["life"]
                and len(tokens) == 2 and all(isinstance(token, str) and len(token) >= 20 for token in tokens)
                and tokens[0] != tokens[1] and self._status(scene, "read") == 200
                and all(self._challenge("Bearer", scene, case) for case in ("none", "unknown", "anonymous"))
                and self._status(scene, "refused") == 403 and self._status(scene, "done") in (200, 204)
                and self._status("gate_expiry", "first") == 200 and self._at("gate_expiry", "told") == 2
                and self._challenge("Bearer", "gate_expiry", "late"))

    # -- part 4: fresh.sh

    def _fresh(self, case: str) -> dict:
        return next((run for run in self._list("fresh", "runs") if run["case"] == case), {})

    def _fresh_right(self, *cases) -> bool:
        return all(self._fresh(case).get("right") and self._fresh(case).get("status") == 0 for case in cases)

    def fresh_same(self) -> bool:
        """The second run asks with the version it has, and the file stays right."""
        known = self._fresh("same").get("known") or []
        return self._fresh_right("new", "same") and len(known) == 1 and known[0] is True

    def fresh_changed(self) -> bool:
        """A new version replaces the file; an error does not, and is told; a file that is gone comes back."""
        error = self._fresh("error")
        return (self._fresh_right("new", "changed", "after", "gone") and error.get("right") is True
                and error.get("status") not in (0, None))

    # -- part 4: cached.py

    def _tag(self, *path) -> str:
        tag = self._head(*path).get("etag", "")
        return tag if re.fullmatch(r'(W/)?"[^"]*"', tag) else ""

    def cached_etag(self) -> bool:
        scene = "cached_tags"
        first = self._tag(scene, "first")
        return (first != "" and self._status(scene, "first") == 200 and self._tag(scene, "again") == first
                and self._tag(scene, "changed") not in ("", first)
                and self._body(scene, "changed") == self._at(scene, "changed_body"))

    def cached_304(self) -> bool:
        scene = "cached_tags"
        return (all(self._status(scene, case) == 304 and self._at(scene, case, "size") == 0
                    and self._tag(scene, case) == self._tag(scene, "first") != ""
                    for case in ("same", "weak", "list", "star"))
                and self._status(scene, "other") == 200 and self._status(scene, "old") == 200
                and self._body(scene, "old") == self._at(scene, "changed_body"))

    def _policy(self, name: str) -> Optional[dict]:
        found = self._status("cached_policies", name) == 200
        return cache_policy(self._head("cached_policies", name)) if found else None

    def cached_script(self) -> bool:
        policy = self._policy("script")
        return policy is not None and policy["shared"] and policy["fresh"] >= 31_000_000

    def cached_page(self) -> bool:
        policy = self._policy("page")
        return policy is not None and policy["told"] and policy["private"] and policy["fresh"] == 0

    def cached_private(self) -> bool:
        policy = self._policy("me")
        return policy is not None and not policy["shared"]

    def cached_match(self) -> bool:
        scene = "cached_update"
        return (self._status(scene, "right") in (200, 204) and self._body(scene, "after") == "<p>by ana</p>\n"
                and self._status(scene, "lost") == 412 and self._status(scene, "blind") == 428
                and self._body(scene, "end") == "<p>by ana</p>\n")

    # -- part 5: cors.py

    def cors_allowed(self) -> bool:
        """Both origins read the stock, and the errors too."""
        return self._status("cors_read", "plain") == 200 and all(
            self._at("cors_read", f"{case}{number}", "read") is True
            and self._status("cors_read", f"{case}{number}", "answer") == status
            for number in (0, 1) for case, status in (("stock", 200), ("missing", 404)))

    def cors_others(self) -> bool:
        reads = self._list("cors_others", "reads")
        return self.cors_allowed() and len(reads) >= 5 and all(
            facts["read"] is False and at(facts, "answer", "status") is not None for _, facts in reads)

    def cors_preflight(self) -> bool:
        scene = "cors_preflight"

        def left(case):
            return _object(self._body(scene, case)).get("left")

        return (self._at(scene, "put", "read") is True and left("after") == 41 == left("end")
                and all(self._at(scene, case, "preflight", "status") is not None
                        and self._at(scene, case, "sent") is False for case in ("delete", "other")))

    def cors_cookies(self) -> bool:
        scene = "cors_cookies"
        return (self._at(scene, "me", "read") is True and "Zoe" in self._body(scene, "me", "answer")
                and self._at(scene, "put", "read") is True and self._at(scene, "other", "read") is False
                and self._status(scene, "other", "answer") is not None)

    def cors_vary(self) -> bool:
        """Whoever asks, a cache learns that the answer depends on the origin."""
        answers = [self._head("cors_read", "plain"), self._head("cors_read", "stock0", "answer"),
                   *(at(facts, "answer", "headers", default={}) for _, facts in self._list("cors_others", "reads"))]
        return self.cors_allowed() and len(answers) > 2 and all(
            {name.strip().lower() for name in head.get("vary", "").split(",")} & {"origin", "*"} for head in answers)

    def cors_exposed(self) -> bool:
        return all(self.plan["cors"]["exposed"].lower() in self._list("cors_read", f"stock{number}", "names")
                   for number in (0, 1))

    # -- part 6: harvest.py, order.py

    def _harvested(self, check: str, requests: int) -> bool:
        """Every record once, in order, with the number of requests it takes."""
        names = [name for page in record_names(self.plan) for name in page]
        return (self._status(check) == 0 and (self._at(check, "out") or "").splitlines() == names
                and len(self._list(check, "requests")) == requests)

    def _gaps(self, check: str) -> list:
        times = [request[0] for request in self._list(check, "requests")]
        return [after - before for before, after in zip(times, times[1:])]

    def harvest_pages(self) -> bool:
        return self._harvested("harvest_pages", 3)

    def harvest_wait(self) -> bool:
        gaps, wait = self._gaps("harvest_wait"), self.plan["harvest"]["wait"] - 0.05
        return self._harvested("harvest_wait", 5) and gaps[0] >= wait and gaps[3] >= wait

    def harvest_again(self) -> bool:
        """Troubles that end, the third request being the one that gets no answer; then one that does not: a number of
        tries, longer and longer delays."""
        tries = self.plan["harvest"]["tries"]
        gaps = self._gaps("harvest_down")[1:]
        return (self._harvested("harvest_again", 5 + tries) and self._gaps("harvest_again")[2] < SILENCE + 7
                and self._status("harvest_down") == GIVEN_UP
                and len(self._list("harvest_down", "requests")) == 1 + tries
                and gaps[0] >= FIRST_DELAY * 0.6 and all(b >= a * 1.4 for a, b in zip(gaps, gaps[1:])))

    def harvest_gone(self) -> bool:
        return self._status("harvest_gone") == REFUSED and len(self._list("harvest_gone", "requests")) == 1

    def order(self) -> bool:
        """One order however many times it is sent, another one at the next run."""
        keys = [[request[2] for request in self._list(check, "requests")] for check in ("order_plain", "order_lost")]
        return (all(self._status(check) == 0 and len(self._list(check, "orders")) == 1
                    and (self._at(check, "out") or "").strip() == str(self._list(check, "orders")[0]["number"])
                    for check in ("order_plain", "order_lost"))
                and len(keys[0]) == 1 and len(keys[1]) == 3 and len(set(keys[1])) == 1
                and all(isinstance(key, str) and len(key) >= 8 for key in (keys[0][0], keys[1][0]))
                and keys[0][0] != keys[1][0] and self._status("order_refused") == REFUSED
                and len(self._list("order_refused", "requests")) == 1)

    # -- part 7: the tickets

    def repair_guestbook(self) -> bool:
        deleted = self._list("guestbook", "deleted")
        return (self._at("guestbook", "signed") == [1, 1] == self._at("guestbook", "crawled")
                and self._at("guestbook", "whole") is True and sorted(deleted) == [0, 1])

    def repair_files(self) -> bool:
        types = {"index.html": "text/html; charset=utf-8", "notes.txt": "text/plain; charset=utf-8",
                 "style.css": "text/css", "logo.png": "image/png"}

        def right(facts, name):
            got = re.sub(r"[\s\"]", "", str(at(facts, "headers", "content-type"))).lower()
            wanted = types[name].replace(" ", "")
            return (at(facts, "status") == 200 and (got == wanted or name == "style.css" and got.startswith(wanted))
                    and at(facts, "sha256") == hashlib.sha256(www_files(self.plan)[name]).hexdigest())

        return (all(right(self._at("files", "files", name), name) for name in types)
                and self._status("files", "missing") == 404 and self._status("files", "head") == 200
                and right(self._at("files", "next"), "notes.txt"))

    def repair_notify(self) -> bool:
        wanted = [["POST", path, JSON, {"text": "déjà vu"}] for path in ("/hooks/1", REDIRECTED)]
        return (self._status("notify") == 0 and (self._at("notify", "out") or "").strip() == notify_reply(self.plan)
                and self._list("notify", "requests") == wanted and self._status("notify_broken") not in (0, None))

    # -- the bonuses

    def ws_handshake(self) -> bool:
        head = self._head("ws_open", "answer")
        return (self._status("ws_open", "answer") == 101 and head.get("upgrade", "").lower() == "websocket"
                and "upgrade" in head.get("connection", "").lower()
                and head.get("sec-websocket-accept") == self._at("ws_open", "accept"))

    def ws_messages(self) -> bool:
        asked = self._list("ws_messages", "asked")
        return bool(asked) and self._list("ws_messages", "got") == [[1, True, False, reply_of(self.plan, text)]
                                                                    for text in asked]

    def ws_control(self) -> bool:
        scene = "ws_control"
        return (self._at(scene, "pong") == [10, True, False, "are you there"]
                and self._at(scene, "after") == [1, True, False, reply_of(self.plan, "after")]
                and self._at(scene, "end") == 8 and self._at(scene, "closed") is True)

    def _part(self, scene: str, case: str, first: int, last: int) -> bool:
        data = range_content()
        return (self._status(scene, case) == 206
                and self._head(scene, case).get("content-range") == f"bytes {first}-{last}/{len(data)}"
                and self._at(scene, case, "sha256") == hashlib.sha256(data[first:last + 1]).hexdigest())

    def _whole(self, scene: str, case: str) -> bool:
        return (self._status(scene, case) == 200
                and self._at(scene, case, "sha256") == hashlib.sha256(range_content()).hexdigest())

    def ranges_parts(self) -> bool:
        end = len(range_content()) - 1
        return self._whole("ranges_parts", "whole") and all(
            self._part("ranges_parts", case, *places) for case, places in
            {"start": (0, 99), "middle": (500, 1249), "open": (end - 299, end), "last": (end - 69, end),
             "beyond": (end - 49, end)}.items())

    def ranges_refused(self) -> bool:
        return (self._status("ranges_refused", "after") == 416 and self._head("ranges_refused", "after")
                .get("content-range") == f"bytes */{len(range_content())}")

    def ranges_changed(self) -> bool:
        return (self._part("ranges_changed", "same", 1000, len(range_content()) - 1)
                and self._whole("ranges_changed", "old"))

    def _events(self, case: str, texts) -> bool:
        return [at(event, "data") for event in self._list("events_stream", case)] == list(texts)

    def events_live(self) -> bool:
        head = self._list("events_stream", "head")
        return any(line.startswith("content-type:") and "text/event-stream" in line for line in head) and \
            self._events("live", NEWS[:2])

    def events_back(self) -> bool:
        return self.events_live() and self._events("back", NEWS[2:])

    def speak_languages(self) -> bool:
        texts, cases = self.plan["speak"]["texts"], speak_cases(self.plan)
        got = self._list("speak_languages", "got")
        return [asked for asked, _ in got] == list(cases) and all(
            at(facts, "status") == 200 and texts[cases[asked]] in at(facts, "body", default="")
            and at(facts, "headers", "content-language") == cases[asked] for asked, facts in got)

    def speak_encodings(self) -> bool:
        text = self.plan["speak"]["texts"][self.plan["speak"]["languages"][0]]
        return (all(self._head("speak_encodings", case).get("content-encoding") == "gzip"
                    and text in (self._at("speak_encodings", case, "opened") or "") for case in ("gzip", "low"))
                and all(self._head("speak_encodings", case).get("content-encoding", "identity") == "identity"
                        and text in self._body("speak_encodings", case) for case in ("none", "refused", "other")))

    def speak_vary(self) -> bool:
        heads = [self._head("speak_encodings", case) for case in ("none", "gzip", "refused")]
        return self._status("speak_encodings", "none") == 200 and all(
            {"accept-language", "accept-encoding"} <= {name.strip().lower() for name in head.get("vary", "").split(",")}
            for head in heads)
