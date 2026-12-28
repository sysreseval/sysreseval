#!/usr/bin/env python3
"""The grader's client of the MongoDB lab (``lab/sre/_DRAFT_misc/mongodb.py``).

Usage: mongodb_probe.py SPECIFICATION       (a JSON object in base64: ``{part: {its settings}}``)

Copied by the ``initial`` state to the hidden machine ``probe`` (most parts) and to ``desk`` (``programs`` and
``streams``, which run the student's programs), and run there by ``grade()`` through ``lib/mongodb.py``
(``probe_cmd()`` / ``parse_probe()``).  The parts asked for run at the same time, one thread each.  It prints one
JSON object, ``{part: facts}``: what the servers answered, never a judgement.  A step that fails leaves its fact out
and its reason in ``errors``.

What it leaves behind: nothing.  A marked document is removed at once; a document that must be refused is tried in a
transaction that is given up; the views and the programs work on databases of the tool, dropped at the end.  No
server is ever stopped, no index and no account of the student is touched.
"""
import base64
import contextlib
import hashlib
import itertools
import json
import os
import pathlib
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from decimal import Decimal
from urllib.parse import quote

from bson import json_util
from pymongo import MongoClient, ReadPreference, WriteConcern
from pymongo.errors import OperationFailure, PyMongoError

PORT = 27017
TIMEOUT = 4000                                              # milliseconds to find a server
OK, REFUSED, SIGN_IN = "ok", "refused", "sign-in"           # the outcomes of :func:`outcome`; else "failed: ..."
NOT_ALLOWED, WRONG_ACCOUNT, NO_SUCH_ACCOUNT = 13, 18, 11     # codes of the server
WRITES = (b"insert", b"update", b"delete", b"findAndModify", b"bulkWrite")
MAX_ROWS = 300


# ---------------------------------------------------------------------------
# talking to a server
# ---------------------------------------------------------------------------


@contextlib.contextmanager
def server(host, account=None, port=PORT, database="admin", **options):
    """A connection to this server and no other, closed at the end.  *account*: ``[user, password]``."""
    if account:
        options = {"username": account[0], "password": account[1], "authSource": database, **options}
    options = {"directConnection": True, "serverSelectionTimeoutMS": TIMEOUT, "connectTimeoutMS": TIMEOUT,
               "socketTimeoutMS": 30000, **options}
    client = MongoClient(host, port, **options)
    try:
        yield client
    finally:
        client.close()


def code_of(error):
    """The code of the server in *error*, that of the first document of a write (None: not an answer of a server)."""
    return error.code if isinstance(error, OperationFailure) else None


def reason(error):
    """The words of the server, without the long document that pymongo adds."""
    if isinstance(error, OperationFailure) and isinstance(error.details, dict) and error.details.get("errmsg"):
        return str(error.details["errmsg"])
    return (str(error) or type(error).__name__).split(", full error:")[0].split(" (configured timeouts:")[0]


def outcome(action):
    """Runs *action*: ``ok``, ``refused`` (the account may not), ``sign-in`` (the account is not known, or its
    password is wrong) or ``failed: ...``."""
    try:
        action()
        return OK
    except (PyMongoError, OSError) as error:
        code = code_of(error)
        if code == NOT_ALLOWED:
            return REFUSED
        return SIGN_IN if code in (WRONG_ACCOUNT, NO_SUCH_ACCOUNT) else f"failed: {reason(error)[:200]}"


def open_to_all(host, port=PORT, **options):
    """What somebody without an account gets: ``refused`` on a server that asks for one."""
    def action():
        with server(host, port=port, **options) as client:
            client.admin.command("listDatabases")
    return outcome(action)


def new_mark():
    return f"eval-{os.urandom(8).hex()}"


class Facts(dict):
    """The facts of a part, and the steps that failed."""

    def step(self, name, action):
        """Keeps what *action* returns under *name*; its error under ``errors``."""
        try:
            self[name] = action()
        except (PyMongoError, OSError, ValueError, KeyError, TypeError, IndexError) as error:
            self.setdefault("errors", {})[name] = f"{type(error).__name__}: {reason(error)[:300]}"
        return self.get(name)


def together(actions):
    """Runs the functions of ``{name: function}`` at the same time: ``{name: result}``."""
    results = {}

    def run(name, action):
        try:
            results[name] = action()
        except Exception as error:                          # one part never hides the others
            results[name] = {"errors": {"part": f"{type(error).__name__}: {reason(error)[:300]}"}}

    threads = [threading.Thread(target=run, args=item) for item in actions.items()]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return {name: results[name] for name in actions}


# ---------------------------------------------------------------------------
# reading documents
# ---------------------------------------------------------------------------


def extended(value):
    """*value* as canonical extended JSON (Python objects, not a text)."""
    return json.loads(json_util.dumps(value, json_options=json_util.CANONICAL_JSON_OPTIONS))


def normal(value):
    """The same function as in ``lib/mongodb.py``."""
    if isinstance(value, list):
        return [normal(v) for v in value]
    if isinstance(value, dict):
        if set(value) == {"$numberDecimal"}:
            number = Decimal(value["$numberDecimal"])
            return {"$numberDecimal": format(number.normalize(), "f") if number.is_finite() else str(number)}
        if set(value) == {"$numberInt"}:
            return {"$numberLong": value["$numberInt"]}
        return {k: normal(v) for k, v in value.items()}
    return value


def digest(rows):
    lines = sorted(json.dumps(normal(extended(row)), sort_keys=True) for row in rows)
    return hashlib.md5("\n".join(lines).encode()).hexdigest()


def field_digests(documents, key, names):
    return {name: digest([d.get(key), d[name]] for d in documents if name in d) for name in names}


def index_facts(collection):
    """The indexes of a collection, with what makes one different from another."""
    kept = ("name", "unique", "hidden", "expireAfterSeconds", "partialFilterExpression", "sparse")
    return [{"key": [[field, direction] for field, direction in index["key"].items()],
             "strength": (index.get("collation") or {}).get("strength"),
             "locale": (index.get("collation") or {}).get("locale"),
             **{k: extended(index[k]) if k == "partialFilterExpression" else index[k] for k in kept if k in index}}
            for index in collection.list_indexes()]


def walk(plan):
    """The stages of a plan, from the top."""
    if not isinstance(plan, dict):
        return
    if "stage" in plan:
        yield plan
    for key in ("queryPlan", "inputStage", "outerStage", "innerStage", "thenStage", "elseStage", "winningPlan"):
        yield from walk(plan.get(key))
    for key in ("inputStages", "shards"):
        for inner in plan.get(key) or []:
            yield from walk(inner)


def plan_facts(database, collection, query):
    """What the server does for a query: ``explain`` with its execution."""
    find = {"find": collection, "filter": query["filter"], **{k: query[k] for k in ("sort", "limit", "collation")
                                                              if k in query}}
    answer = database.command({"explain": find, "verbosity": "executionStats"})
    stages = list(walk(answer["queryPlanner"]["winningPlan"]))
    run = answer["executionStats"]
    return {"stages": [s["stage"] for s in stages], "indexes": [s["indexName"] for s in stages if "indexName" in s],
            "partial": any(s.get("isPartial") for s in stages), "multikey": any(s.get("isMultiKey") for s in stages),
            "returned": run["nReturned"], "keys": run["totalKeysExamined"], "docs": run["totalDocsExamined"]}


def options_of(client):
    """The options in force of the configuration file and of the command line."""
    parsed = client.admin.command("getCmdLineOpts")["parsed"]
    return {"cache": parsed.get("storage", {}).get("wiredTiger", {}).get("engineConfig", {}).get("cacheSizeGB"),
            "profiling": parsed.get("operationProfiling"), "security": parsed.get("security"), "net": parsed.get("net")}


# ---------------------------------------------------------------------------
# part 1: a server and its accounts
# ---------------------------------------------------------------------------


def part_server(s):
    facts, mark = Facts(), new_mark()
    host, port, database = s["host"], s["port"], s["database"]

    def answers():
        with server(host, port=port) as client:
            return bool(client.admin.command("hello").get("ok"))

    def as_admin(client):
        facts["admin_accounts"] = outcome(lambda: client.admin.command("usersInfo", {"forAllDBs": True}))
        facts["options"] = options_of(client)
        return OK

    def admin():
        with server(host, s["admin"], port) as client:
            return as_admin(client)

    def signed(who, action):
        """*action* on the database of the part, as one of its accounts."""
        def run():
            with server(host, s[who], port, database) as client:
                action(client)
        return outcome(run)

    if facts.step("answers", answers):
        facts["open"] = open_to_all(host, port)
        facts.step("admin", admin)
        collection, other = s["collection"], s["other"]
        facts["app_writes"] = signed("app", lambda c: c[database][collection].insert_one({"_id": mark}))
        facts["app_elsewhere"] = signed("app", lambda c: c[f"{database}2"][collection].insert_one({"_id": mark}))
        facts["app_accounts"] = signed("app", lambda c: c[database].command("createUser", mark, pwd=mark, roles=[]))

        def read():
            with server(host, s["reader"], port, database) as client:
                return client[database][collection].count_documents({"_id": mark})
        facts.step("reader_reads", read)
        facts["reader_writes"] = signed("reader", lambda c: c[database][collection].insert_one({"_id": mark + "r"}))
        facts["reader_other"] = signed("reader", lambda c: c[database][other].find_one())
        signed("app", lambda c: c[database][collection].delete_many({"_id": {"$in": [mark, mark + "r"]}}))
        if facts["app_elsewhere"] == OK:                    # an account that may do too much: its traces removed
            signed("app", lambda c: c[f"{database}2"].drop_collection(collection))
        if facts["app_accounts"] == OK:
            signed("app", lambda c: c[database].command("dropUser", mark))
    return facts


# ---------------------------------------------------------------------------
# part 2: documents
# ---------------------------------------------------------------------------


def try_insert(client, collection, document):
    """Is this document accepted?  Tried in a transaction that is given up: ``ok``, or the code of the refusal."""
    with client.start_session() as session:
        session.start_transaction()
        try:
            collection.insert_one(document, session=session)
            return OK
        except OperationFailure as error:
            return error.code
        finally:
            with contextlib.suppress(PyMongoError):
                session.abort_transaction()


def part_documents(s):
    facts = Facts()
    with server(s["host"], s["account"]) as client:
        database = client[s["database"]]
        for name, wanted in s["collections"].items():
            def read(name=name, wanted=wanted):
                documents = list(database[name].find().limit(MAX_ROWS))
                return {"count": len(documents), "fields": field_digests(documents, wanted["key"], wanted["fields"]),
                        "names": sorted({k for d in documents for k in d})}
            facts.step(name, read)
        collection = database[s["target"]]
        facts.step("trials", lambda: {name: try_insert(client, collection, json_util.loads(json.dumps(document)))
                                      for name, document in s["trials"].items()})
    return facts


# ---------------------------------------------------------------------------
# part 3: views, on data that the student has not seen
# ---------------------------------------------------------------------------


def part_aggregation(s):
    facts, scratch = Facts(), f"trial_views_{os.urandom(4).hex()}"
    hidden = json_util.loads(pathlib.Path(s["hidden"]).read_text())
    with server(s["host"], s["account"]) as client:
        source, trial = client[s["database"]], client[scratch]
        kinds = {c["name"]: c for c in source.list_collections()}
        facts["kinds"] = {name: kinds[name]["type"] if name in kinds else None for name in s["views"]}
        try:
            for name, documents in hidden.items():
                trial[name].insert_many(documents)
            for name, c in kinds.items():
                if c["type"] == "view" and name not in hidden and not name.startswith("system."):
                    with contextlib.suppress(PyMongoError):
                        trial.create_collection(name, viewOn=c["options"]["viewOn"], pipeline=c["options"]["pipeline"])
            for name in s["views"]:
                if facts["kinds"][name] == "view":
                    facts.step(name, lambda name=name: extended(list(trial[name].find().limit(MAX_ROWS))))
        finally:
            client.drop_database(scratch)
    return facts


# ---------------------------------------------------------------------------
# part 4: indexes
# ---------------------------------------------------------------------------


def part_indexes(s):
    facts = Facts()
    with server(s["host"], s["account"]) as client:
        database = client[s["database"]]
        facts["plans"] = Facts()
        for name, query in s["queries"].items():
            facts["plans"].step(name, lambda query=query: plan_facts(
                database, s["collection"], json_util.loads(json.dumps(query))))
        facts["indexes"] = Facts()
        for name in s["listed"]:
            facts["indexes"].step(name, lambda name=name: index_facts(database[name]))
    return facts


# ---------------------------------------------------------------------------
# a link that is slow, or that is cut
# ---------------------------------------------------------------------------


class Link:
    """A relay between a program and the server, on this machine.

    *delay*: seconds each request of the program waits: a program that reads, then writes, leaves the others the time
    to write in between.  *writes*: the link is cut once this number of writes was answered, whatever the program had
    still to do."""

    def __init__(self, host, delay=0.0, writes=None):
        self.host, self.delay, self.writes, self.done = host, delay, writes, 0
        self.down, self.lock, self.sockets = threading.Event(), threading.Lock(), []
        self.listener = socket.create_server(("127.0.0.1", 0), backlog=64)
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while not self.down.is_set():
            try:
                near, _ = self.listener.accept()
                far = socket.create_connection((self.host, PORT), timeout=TIMEOUT / 1000)
            except OSError:
                return
            far.settimeout(None)
            with self.lock:
                self.sockets += [near, far]
            threading.Thread(target=self._requests, args=(near, far), daemon=True).start()
            threading.Thread(target=self._answers, args=(near, far), daemon=True).start()

    @staticmethod
    def _message(near):
        """One message of the program, whole (None: it left)."""
        def exactly(size):
            data = b""
            while len(data) < size:
                piece = near.recv(size - len(data))
                if not piece:
                    return None
                data += piece
            return data
        head = exactly(16)
        rest = exactly(struct.unpack("<i", head[:4])[0] - 16) if head else None
        return head + rest if rest is not None else None

    @staticmethod
    def command(message):
        """The name of the command in a message OP_MSG: the first field of its document."""
        if struct.unpack("<i", message[12:16])[0] != 2013 or message[20] != 0:
            return b""
        return message[26:].split(b"\0", 1)[0]

    def _requests(self, near, far):
        with contextlib.suppress(OSError):
            while (message := self._message(near)) is not None:
                if self.delay:
                    time.sleep(self.delay)
                if self.down.is_set():
                    return
                far.sendall(message)
                if self.command(message) in WRITES:
                    with self.lock:
                        self.done += 1
                    if self.writes and self.done >= self.writes:
                        time.sleep(0.3)                     # the time of the answer
                        self.cut()
        with contextlib.suppress(OSError):
            far.shutdown(socket.SHUT_WR)

    def _answers(self, near, far):
        with contextlib.suppress(OSError):
            while data := far.recv(65536):
                near.sendall(data)
            near.shutdown(socket.SHUT_WR)

    def cut(self):
        """Nothing goes through any more, what was waiting is lost."""
        self.down.set()
        with self.lock:
            sockets, self.sockets = self.sockets, []
        for s in (self.listener, *sockets):
            with contextlib.suppress(OSError):
                s.shutdown(socket.SHUT_RDWR)
            s.close()


class Programs:
    """The student's programs, copied beside the given module, with an address of our own."""

    def __init__(self, s):
        self.settings, self.running, self.lock = s, [], threading.Lock()
        self.directory = pathlib.Path(tempfile.mkdtemp(prefix="trial-"))

    def place(self, link=None):
        """A directory where a program finds everything; its server is reached through *link*."""
        s = self.settings
        place = pathlib.Path(tempfile.mkdtemp(dir=self.directory))
        for source in pathlib.Path(s["directory"]).glob("*.py"):
            shutil.copy(source, place)
        shutil.copy(s["module"], place)
        user, password = (quote(text, safe="") for text in s["account"])
        address = f"127.0.0.1:{link.port}" if link else s["host"]
        (place / "shop.ini").write_text(
            f"[mongodb]\nuri = mongodb://{user}:{password}@{address}/{s['database']}?directConnection=true&authSource=admin\n"
            f"database = {s['database']}\n")
        return place

    def start(self, place, program, *arguments):
        output = tempfile.TemporaryFile(dir=self.directory)
        process = subprocess.Popen(["python3", program, *map(str, arguments)], cwd=place, stdin=subprocess.DEVNULL,
                                   stdout=output, stderr=output, start_new_session=True)
        process.output = output
        with self.lock:
            self.running.append(process)
        return process

    @staticmethod
    def kill(process):
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
        process.wait()

    def status(self, process, patience=25):
        """The exit status of a program (None: it did not end in time)."""
        try:
            return process.wait(timeout=patience)
        except subprocess.TimeoutExpired:
            self.kill(process)
            return None

    @staticmethod
    def said(process):
        """The last line it wrote."""
        process.output.seek(0)
        lines = process.output.read().decode(errors="replace").strip().splitlines()
        return lines[-1][:200] if lines else ""

    def run(self, program, *arguments, link=None):
        process = self.start(self.place(link), program, *arguments)
        return {"status": self.status(process), "said": self.said(process)}

    def crowd(self, link, program, *all_arguments):
        """Several copies at the same time: how many ended with the status 0, 1, another one or none."""
        places = [self.place(link) for _ in all_arguments]
        processes = [self.start(place, program, *arguments) for place, arguments in zip(places, all_arguments)]
        statuses = [self.status(process, 40) for process in processes]
        return {"done": statuses.count(0), "refused": statuses.count(1),
                "failed": len(statuses) - statuses.count(0) - statuses.count(1)}

    def close(self):
        for process in self.running:
            if process.poll() is None:
                self.kill(process)
        shutil.rmtree(self.directory, ignore_errors=True)


# ---------------------------------------------------------------------------
# part 5: the programs
# ---------------------------------------------------------------------------


def check_reserve(s, programs, database):
    """One sale, one that the room cannot hold, many at the same time.  Each on an event of its own."""
    events = database["events"]

    def state(key):
        event = events.find_one({"_id": key}) or {}
        bookings = event.get("bookings") or []
        return {"left": event.get("left"), "seats": sum(b.get("seats", 0) for b in bookings), "bookings": len(bookings),
                "customers": sorted(str(b.get("customer")) for b in bookings)[:3]}

    def one():
        return {**programs.run("reserve.py", "one", "ana", 3), **state("one")}

    def full():
        return {**programs.run("reserve.py", "full", "ben", 3), **state("full")}

    def race():
        link = Link(s["host"], delay=0.2)
        try:
            return {**programs.crowd(link, "reserve.py", *(("race", f"customer-{i}", 2) for i in range(12))), **state("race")}
        finally:
            link.cut()

    events.insert_many([{"_id": key, "title": key, "left": left, "bookings": []}
                        for key, left in (("one", 10), ("full", 2), ("race", 11))])
    return together({"one": one, "full": full, "race": race})


def check_transfer(s, programs, database):
    """A transfer, three that must change nothing, one that is cut in the middle, several at the same time."""
    accounts, movements = database["accounts"], database["movements"]
    most = s["most"]

    def state(name):
        found = {a["_id"]: a["points"] for a in accounts.find({"_id": {"$in": [f"{name}-a", f"{name}-b"]}})}
        rows = list(movements.find({"from": f"{name}-a"}).limit(MAX_ROWS))
        return {"points": [found.get(f"{name}-a"), found.get(f"{name}-b")], "movements": len(rows),
                "moved": sum(m.get("amount", 0) for m in rows),
                "to": sorted({str(m.get("to")) for m in rows})}

    def simple(name, amount, to=None):
        return lambda: {**programs.run("transfer.py", f"{name}-a", to or f"{name}-b", amount), **state(name)}

    def killed():
        link = Link(s["host"], writes=2)
        place = programs.place(link)
        process = programs.start(place, "transfer.py", "killed-a", "killed-b", 10)
        end = time.monotonic() + 15
        while process.poll() is None and not link.down.is_set() and time.monotonic() < end:
            time.sleep(0.05)
        programs.kill(process)
        link.cut()
        return {"writes": link.done, "said": programs.said(process), **state("killed")}

    def race():
        link = Link(s["host"], delay=0.1)
        try:
            return {**programs.crowd(link, "transfer.py", *(("race-a", "race-b", 10) for _ in range(6))), **state("race")}
        finally:
            link.cut()

    database.create_collection("movements", validator={"amount": {"$lte": most}})
    accounts.insert_many([{"_id": f"{name}-{side}", "points": points} for name, points in (
        ("done", 100), ("poor", 100), ("unknown", 100), ("refused", 5 * most), ("killed", 100), ("race", 100))
        for side in "ab"])
    return together({"done": simple("done", 40), "poor": simple("poor", 101),
                     "unknown": simple("unknown", 10, "nobody"), "refused": simple("refused", most + 1),
                     "killed": killed, "race": race})


def part_programs(s):
    programs = Programs(s)
    with server(s["host"], s["account"]) as client:
        try:
            client.drop_database(s["database"])
            return together({"reserve": lambda: check_reserve(s, programs, client[s["database"]]),
                             "transfer": lambda: check_transfer(s, programs, client[s["database"]])})
        finally:
            programs.close()
            # the transaction of the program that was killed keeps its locks for a minute: they are taken from it
            with contextlib.suppress(PyMongoError):
                client.admin.command("killAllSessions", [{"user": s["account"][0], "db": "admin"}])
            with server(s["host"], s["account"]) as other:
                other.drop_database(s["database"])


# ---------------------------------------------------------------------------
# bonus: a program that follows a collection
# ---------------------------------------------------------------------------


def part_streams(s):
    """Orders arrive while the program runs, while it is stopped, while it is killed at work; then it starts again from
    the place it had reached a moment before."""
    facts, programs = Facts(), Programs(s)
    with server(s["host"], s["account"]) as client:
        database = client[s["database"]]
        orders, journal = database["orders"], database["journal"]
        sent, numbers = [], itertools.count(1)

        def send(count):
            new = [{"_id": i, "customer": f"customer-{i}", "amount": 5 + i % 90} for i in itertools.islice(numbers, count)]
            orders.insert_many(new)
            sent.extend(new)

        def wait_for(count, patience):
            end = time.monotonic() + patience
            while journal.estimated_document_count() < count and time.monotonic() < end:
                time.sleep(0.1)
            return journal.estimated_document_count()

        def check():
            rows = {r["_id"]: r for r in journal.find().limit(2 * MAX_ROWS)}
            wanted = {o["_id"]: o for o in sent}
            return {"lost": len(set(wanted) - set(rows)), "more": len(set(rows) - set(wanted)),
                    "wrong": sum(1 for k, r in rows.items() if k in wanted and any(
                        r.get(f) != wanted[k][f] for f in ("customer", "amount")))}

        def launch(place):
            return programs.start(place, "follow.py", "follow.token")

        def scenario():
            place, token = programs.place(), None
            process = launch(place)
            end = time.monotonic() + 10
            while journal.estimated_document_count() == 0 and time.monotonic() < end and process.poll() is None:
                send(1)                                     # until the program listens
                time.sleep(0.4)
            first = min((r["_id"] for r in journal.find({}, {"_id": 1})), default=None)
            if first is None:
                facts["said"] = programs.said(process)
                return {"follows": False}
            del sent[:first - 1]                            # what came before it listened is not its work
            send(3)
            facts["live"] = {"seen": wait_for(len(sent), 5) == len(sent), "running": process.poll() is None}
            time.sleep(0.3)
            token = (place / "follow.token").read_bytes() if (place / "follow.token").exists() else None
            programs.kill(process)

            # stopped, then at work through a slow link that is cut under it
            send(4)
            link = Link(s["host"], delay=0.03)
            slow = programs.place(link)
            if token is not None:
                (slow / "follow.token").write_bytes(token)
            process = launch(slow)
            before = len(sent)
            wait_for(before, 8)
            facts["stopped"] = check()
            send(40)
            wait_for(before + 8, 8)
            link.cut()
            programs.kill(process)

            place = programs.place()
            if (slow / "follow.token").exists():
                shutil.copy(slow / "follow.token", place)
            process = launch(place)
            wait_for(len(sent), 6)
            facts["killed"] = check()
            programs.kill(process)

            # an older place: the same orders come a second time
            if token is not None:
                (place / "follow.token").write_bytes(token)
            process = launch(place)
            send(2)
            wait_for(len(sent), 6)
            time.sleep(0.5)
            facts["again"] = {**check(), "running": process.poll() is None, "said": programs.said(process)}
            programs.kill(process)
            return {"follows": True}

        try:
            client.drop_database(s["database"])
            database.create_collection("orders")
            facts.step("scenario", scenario)
        finally:
            programs.close()
            client.drop_database(s["database"])
    return facts


# ---------------------------------------------------------------------------
# part 6: a recovery
# ---------------------------------------------------------------------------


def part_recovery(s):
    facts = Facts()
    with server(s["host"], s["account"]) as client:
        database = client[s["database"]]
        for name in s["collections"]:
            def read(name=name):
                documents = list(database[name].find().limit(2 * MAX_ROWS))
                steady = [d for d in documents if d.get("_id") in s["steady"]]
                return {"count": len(documents), "digest": digest(documents), "steady": digest(steady),
                        "indexes": [i["key"] for i in index_facts(database[name])] if documents else []}
            facts.step(name, read)
    return facts


# ---------------------------------------------------------------------------
# part 7: a replica set
# ---------------------------------------------------------------------------


def set_facts(client):
    """The members of a set: what its configuration says, and in which state they are."""
    config = client.admin.command("replSetGetConfig")["config"]
    status = client.admin.command("replSetGetStatus")
    states = {m["name"]: m["stateStr"] for m in status["members"]}
    return {"name": config["_id"], "members": {m["host"]: {
        "state": states.get(m["host"]), "priority": m.get("priority"), "votes": m.get("votes"),
        "hidden": m.get("hidden"), "delay": m.get("secondaryDelaySecs")} for m in config["members"]}}


def part_replica(s):
    facts, mark = Facts(), new_mark()
    hosts, database = s["hosts"], s["app"][0]
    account = s["app"][1:]

    def machine(host):
        own = Facts()

        def signed():
            with server(host, s["account"]) as client:
                own["options"] = options_of(client)["security"]
                own["set"] = set_facts(client)
            return OK
        together({"open": lambda: own.step("open", lambda: open_to_all(host)),
                  "signed": lambda: own.step("signed", signed)})
        return own

    facts["machines"] = together({host: lambda host=host: machine(host) for host in hosts})

    def write():
        client = MongoClient(hosts, replicaSet=s["name"], username=account[0], password=account[1], authSource=database,
                             serverSelectionTimeoutMS=TIMEOUT)
        try:
            collection = client[database]["trials"]
            collection.with_options(write_concern=WriteConcern(w=len(hosts), wtimeout=5000)).insert_one({"_id": mark})
            seen = {}
            for host in hosts:
                with server(host, account, database=database) as one:
                    seen[host] = one[database].get_collection(
                        "trials", read_preference=ReadPreference.SECONDARY_PREFERRED).count_documents({"_id": mark})
            return seen
        finally:
            with contextlib.suppress(PyMongoError):
                client[database]["trials"].delete_one({"_id": mark})
            client.close()

    if any(m.get("signed") == OK for m in facts["machines"].values()):
        facts.step("seen", write)
    return facts


# ---------------------------------------------------------------------------
# part 8: the tickets
# ---------------------------------------------------------------------------


def ticket_start(s):
    def count():
        with server(s["host"], s["account"], s["port"]) as client:
            return client[s["database"]][s["collection"]].count_documents({})

    facts = Facts()
    together({"open": lambda: facts.step("open", lambda: open_to_all(s["host"], s["port"])),
              "count": lambda: facts.step("count", count)})
    return facts


def ticket_access(s):
    mark = new_mark()

    def signed(database, action):
        def run():
            with server(s["host"], s["app"][1:], database=s["app"][0]) as client:
                action(client[database])
        return outcome(run)

    own, other = s["app"][0], s["other"]
    facts = Facts(
        writes=signed(own, lambda d: d["trials"].insert_one({"_id": mark})),
        reads_elsewhere=signed(other, lambda d: d[s["private"]].find_one()),
        writes_elsewhere=signed(other, lambda d: d["trials"].insert_one({"_id": mark})))
    with contextlib.suppress(PyMongoError), server(s["host"], s["operator"]) as client:
        for name in (own, other):
            client[name]["trials"].drop()
    return facts


def ticket_slow(s):
    facts = Facts()
    with server(s["host"], s["account"]) as client:
        database = client[s["database"]]
        facts.step("plan", lambda: plan_facts(database, s["collection"], s["query"]))
        facts.step("count", database[s["collection"]].estimated_document_count)
    return facts


def ticket_follow(s):
    """A document written on the first server, and the time until the second one has it."""
    facts, mark = Facts(), new_mark()

    def arrives():
        with server(s["host"], s["account"]) as first, server(s["member"], s["account"]) as second:
            source = first[s["database"]].get_collection("trials", write_concern=WriteConcern(w=1))
            copy = second[s["database"]].get_collection("trials", read_preference=ReadPreference.SECONDARY_PREFERRED)
            source.insert_one({"_id": mark})
            try:
                end = time.monotonic() + 6
                while not (found := copy.count_documents({"_id": mark})) and time.monotonic() < end:
                    time.sleep(0.2)
                return bool(found)
            finally:
                source.delete_one({"_id": mark})

    def member():
        with server(s["host"], s["account"]) as client:
            return set_facts(client)["members"].get(f"{s['member']}:{PORT}")

    def security():
        with server(s["member"], s["account"]) as client:
            return options_of(client)["security"]

    steps = {"open": lambda: open_to_all(s["member"]), "arrives": arrives, "member": member, "security": security}
    together({name: lambda name=name, action=action: facts.step(name, action) for name, action in steps.items()})
    return facts


def part_tickets(s):
    return together({name: (lambda function=function, name=name: function(s[name])) for name, function in (
        ("start", ticket_start), ("access", ticket_access), ("slow", ticket_slow), ("follow", ticket_follow))})


# ---------------------------------------------------------------------------
# the bonuses on servers of their own
# ---------------------------------------------------------------------------


def part_sharding(s):
    facts, name = Facts(), f"{s['database']}.{s['collection']}"
    with server(s["host"], s["account"]) as client:
        shards = {d["_id"]: d["host"] for d in client.admin.command("listShards")["shards"]}
        facts["shards"] = shards
        config = client["config"]
        entry = config["collections"].find_one({"_id": name}) or {}
        facts["key"] = [[k, v] for k, v in (entry.get("key") or {}).items()]
        zones = {d["_id"]: d.get("tags") or [] for d in config["shards"].find()}
        facts["zones"] = [{"zone": t["tag"], "min": extended(t["min"]), "max": extended(t["max"]),
                           "shards": sorted(shards[i] for i, tags in zones.items() if t["tag"] in tags)}
                          for t in config["tags"].find({"ns": name})]

        def sent_to(query):
            plan = client[s["database"]].command({"explain": {"find": s["collection"], "filter": query},
                                                  "verbosity": "executionStats"})
            top = plan["queryPlanner"]["winningPlan"]
            ran = plan["executionStats"]["executionStages"].get("shards") or []
            # "shards": those that were asked; "holders": those that had documents of the answer (the range of a
            # whole region also touches the chunk behind it)
            return {"stage": top.get("stage"), "returned": plan["executionStats"]["nReturned"],
                    "shards": sorted(shards.get(p["shardName"], p["shardName"]) for p in top.get("shards") or []),
                    "holders": sorted(shards.get(p["shardName"], p["shardName"]) for p in ran if p.get("nReturned"))}
        facts["sent"] = Facts()
        for query, condition in s["queries"].items():
            facts["sent"].step(query, lambda condition=condition: sent_to(condition))
    return facts


def part_tls(s):
    facts, directory, mark = Facts(), s["directory"], new_mark()
    host, database, collection = s["host"], s["database"], s["collection"]
    secure = {"tls": True, "tlsCAFile": f"{directory}/ca.crt"}

    def certificate(name):
        return {**secure, "tlsCertificateKeyFile": f"{directory}/{name}.pem", "authMechanism": "MONGODB-X509",
                "authSource": "$external"}

    def signed(action, account=None, **options):
        def run():
            with server(host, account, **options) as client:
                action(client[database][collection])
        return outcome(run)

    # all at the same time: each attempt on a server that does not speak TLS lasts until the time limit
    facts.update(together({
        "clear": lambda: open_to_all(host),
        "password": lambda: signed(lambda c: c.find_one(), s["account"], **secure),
        "open": lambda: open_to_all(host, **secure),
        "certificate_reads": lambda: signed(lambda c: c.find_one(), **certificate("client")),
        "certificate_writes": lambda: signed(lambda c: c.insert_one({"_id": mark}), **certificate("client")),
        "other_certificate": lambda: signed(lambda c: c.find_one(), **certificate("other")),
    }))
    if facts["certificate_writes"] == OK:
        signed(lambda c: c.delete_one({"_id": mark}), s["account"], **secure)
    return facts


def part_delayed(s):
    facts = Facts()
    with server(s["host"], s["account"]) as client:
        facts.step("set", lambda: set_facts(client))

        def read():
            documents = list(client[s["database"]][s["collection"]].find().limit(2 * MAX_ROWS))
            return {"count": len(documents), "digest": digest(documents)}
        facts.step("documents", read)
    return facts


PARTS = {"server": part_server, "documents": part_documents, "aggregation": part_aggregation, "indexes": part_indexes,
         "programs": part_programs, "recovery": part_recovery, "replica": part_replica, "tickets": part_tickets,
         "sharding": part_sharding, "tls": part_tls, "streams": part_streams, "delayed": part_delayed}


def main(argv):
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    specification = json.loads(base64.b64decode(argv[1]))
    unknown = set(specification) - set(PARTS)
    if unknown:
        print(f"unknown parts: {', '.join(sorted(unknown))}", file=sys.stderr)
        return 2
    print(json.dumps(together({name: (lambda name=name: PARTS[name](specification[name])) for name in specification}),
                     sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
