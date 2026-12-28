"""MongoDB 9.0 helpers: configuration files, documents, the oplog, the commands of the grader, the readers of their
outputs.

Used by ``lab/sre/_DRAFT_misc/mongodb.py`` with the image ``mongo13`` (Debian 13: MongoDB 9.0, mongosh, the database
tools, pymongo).  Four files work together:

- this module, on the host: it renders what a state writes and reads what a test printed;
- ``lib/mongodb_setup.py``, copied to the given servers by a state: accounts, documents and indexes from one file
  (:class:`Setup`, :func:`setup_cmd`);
- ``lib/mongodb_probe.py``, copied to a hidden machine and to the workstation: the grader's client
  (:func:`probe_cmd`, :func:`parse_probe`);
- ``lib/mongodb_app.py``, copied to the machines of the students: small applications.

The host has no ``bson``: a document is written with the types of Python (``str``, ``int``, ``float``, ``bool``,
``Decimal``, ``datetime``, :class:`Timestamp`) and goes to a machine as *extended JSON* (:func:`ejson`).
"""
import base64
import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from typing import Iterable, List, Mapping, NamedTuple, Optional, Sequence, Tuple
from urllib.parse import quote, urlencode

from rabbitmq import at, parse_json                     # the readers of a JSON document of facts

LIB = Path(__file__).resolve().parent

CONFIG_FILE = "/etc/mongod.conf"
DATA_DIR = "/var/lib/mongodb"
LOG_FILE = "/var/log/mongodb/mongod.log"
KEY_FILE = "/etc/mongodb.key"
TOOLS_DIR = "/usr/local/lib/lab"
PROBE_PATH = f"{TOOLS_DIR}/mongodb_probe.py"
SETUP_PATH = f"{TOOLS_DIR}/mongodb_setup.py"
APP_PATH = f"{TOOLS_DIR}/mongodb_app.py"
APP_STATUS_DIR = "/run/lab-apps"
PORT = 27017
PROBE_PARTS = ("server", "documents", "aggregation", "indexes", "programs", "recovery", "replica", "tickets", "sharding",
               "tls", "streams", "delayed")

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# configuration files and addresses
# ---------------------------------------------------------------------------


def yaml_text(options: Mapping, indent: int = 0) -> str:
    """Nested options as the YAML of ``mongod.conf`` (two spaces a level; values that need no quotes)."""
    lines = []
    for key, value in options.items():
        if isinstance(value, Mapping):
            lines.append(f"{' ' * indent}{key}:\n{yaml_text(value, indent + 2)}")
        else:
            value = {True: "true", False: "false"}.get(value, value) if isinstance(value, bool) else value
            lines.append(f"{' ' * indent}{key}: {value}\n")
    return "".join(lines)


def merged(options: Mapping, more: Mapping) -> dict:
    """*options* completed or overwritten by *more*, section by section."""
    result = dict(options)
    for key, value in more.items():
        result[key] = merged(result[key], value) if isinstance(value, Mapping) and isinstance(result.get(key), Mapping) \
            else value
    return result


def mongod_options(host: str, port: int = PORT, cache: float = 0.25, data: str = DATA_DIR, log: str = LOG_FILE,
                   more: Optional[Mapping] = None) -> dict:
    """The options of a server that listens on *host* and on the machine itself."""
    return merged({
        "storage": {"dbPath": data, "wiredTiger": {"engineConfig": {"cacheSizeGB": cache}}},
        "systemLog": {"destination": "file", "logAppend": True, "path": log},
        "net": {"port": port, "bindIp": f"localhost,{host}"},
        "processManagement": {"timeZoneInfo": "/usr/share/zoneinfo"},
    }, more or {})


def replica_options(name: str, key_file: str = KEY_FILE) -> dict:
    """What a member of a replica set adds.  A key file turns the authorization on."""
    return {"security": {"keyFile": key_file}, "replication": {"replSetName": name}}


def mongo_uri(host: str, user: str = '', password: str = '', database: str = '', **options) -> str:
    """``mongodb://user:password@host/database?options``.  Without ``authSource`` the account is looked for in
    *database*, and in ``admin`` when there is none."""
    account = f"{quote(user, safe='')}:{quote(password, safe='')}@" if user else ""
    query = urlencode({k: {True: "true", False: "false"}.get(v, v) if isinstance(v, bool) else v
                       for k, v in options.items()}, safe="$/,")
    return f"mongodb://{account}{host}/{database}{'?' + query if query else ''}"


# ---------------------------------------------------------------------------
# documents
# ---------------------------------------------------------------------------


class Timestamp(NamedTuple):
    """The time of an entry of the oplog: seconds, then the rank in that second."""
    time: int
    inc: int

    def __str__(self) -> str:
        return f"{self.time}:{self.inc}"


def ejson(value):
    """*value* in canonical extended JSON (what ``bson.json_util.loads`` of a machine reads back)."""
    if isinstance(value, Timestamp):                    # a tuple too: before the lists
        return {"$timestamp": {"t": value.time, "i": value.inc}}
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, int):
        return {"$numberInt": str(value)} if -2 ** 31 <= value < 2 ** 31 else {"$numberLong": str(value)}
    if isinstance(value, float):
        return {"$numberDouble": repr(value)}
    if isinstance(value, Decimal):
        return {"$numberDecimal": str(value)}
    if isinstance(value, datetime):
        moment = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return {"$date": {"$numberLong": str((moment - EPOCH) // timedelta(milliseconds=1))}}
    if isinstance(value, Mapping):
        return {str(k): ejson(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [ejson(v) for v in value]
    raise TypeError(f"no extended JSON for {type(value).__name__}")


def js(value, width: int = 110, indent: int = 0) -> str:
    """*value* as one types it in ``mongosh``: ``{ ref: "a", price: Decimal128("1.50") }``, on several lines when it is
    wider than *width*."""
    if isinstance(value, Timestamp):
        return f"Timestamp({value.time}, {value.inc})"
    if value is None or isinstance(value, (bool, str)):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, Decimal):
        return f'Decimal128("{value}")'
    if isinstance(value, datetime):
        return f'ISODate("{value:%Y-%m-%dT%H:%M:%SZ}")'
    if isinstance(value, Mapping):
        items = [(f"{k if re.fullmatch(r'[$A-Za-z_][$A-Za-z0-9_]*', k) else json.dumps(k)}: ", v) for k, v in value.items()]
        opening, closing = "{ ", " }"
    elif isinstance(value, (list, tuple)):
        items, opening, closing = [("", v) for v in value], "[", "]"
    else:
        raise TypeError(f"mongosh has no {type(value).__name__}")
    if not items:
        return "{}" if opening == "{ " else "[]"
    line = opening + ", ".join(k + js(v, 10 ** 6) for k, v in items) + closing
    if indent + len(line) <= width:
        return line
    inside = " " * (indent + 2)
    body = ",\n".join(inside + k + js(v, width, indent + 2) for k, v in items)
    return f"{opening.strip()}\n{body}\n{' ' * indent}{closing.strip()}"


def plain(value):
    """The Python value of extended JSON, canonical or relaxed (the reverse of :func:`ejson`; dates in UTC, without
    a zone)."""
    if isinstance(value, list):
        return [plain(v) for v in value]
    if not isinstance(value, dict):
        return value
    if len(value) == 1:
        (key, inner), = value.items()
        if key in ("$numberInt", "$numberLong"):
            return int(inner)
        if key == "$numberDouble":
            return float(inner)
        if key == "$numberDecimal":
            return Decimal(inner)
        if key == "$oid":
            return str(inner)
        if key == "$timestamp":
            return Timestamp(inner["t"], inner["i"])
        if key == "$date":
            if isinstance(inner, str):
                return datetime.fromisoformat(inner.replace("Z", "+00:00")).astimezone(timezone.utc).replace(tzinfo=None)
            return (EPOCH + timedelta(milliseconds=plain(inner))).replace(tzinfo=None)
    return {k: plain(v) for k, v in value.items()}


def normal(value):
    """*value* (extended JSON) with one way to write each number: ``12.50`` and ``12.5`` are the same decimal, an
    integer is the same on 32 and on 64 bits.  A double stays a double.  ``lib/mongodb_probe.py`` holds the same
    function: the digests of both sides must agree."""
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


def digest(rows: Iterable) -> str:
    """The MD5 of *rows* (extended JSON), in any order."""
    lines = sorted(json.dumps(normal(row), sort_keys=True) for row in rows)
    return hashlib.md5("\n".join(lines).encode()).hexdigest()


def field_digest(documents: Sequence[Mapping], key: str, name: str) -> str:
    """The digest of one field: ``[value of *key*, value of *name*]`` for each document that has it."""
    return digest([ejson([d[key], d[name]]) for d in documents if name in d])


def documents_digest(documents: Sequence[Mapping]) -> str:
    return digest([ejson(d) for d in documents])


def jsonl(documents: Iterable) -> str:
    """One extended JSON document a line."""
    return "".join(json.dumps(ejson(d)) + "\n" for d in documents)


# ---------------------------------------------------------------------------
# the oplog
# ---------------------------------------------------------------------------


def oplog_entry(moment: Timestamp, op: str, namespace: str, o: Mapping, o2: Optional[Mapping] = None) -> dict:
    """An entry of the oplog as MongoDB 9.0 writes it (without the ids of the session and of the collection, which
    ``mongorestore`` does not need).  *op*: ``i`` insert, ``u`` update, ``d`` delete, ``c`` command."""
    entry = {"op": op, "ns": namespace, "o": dict(o)}
    if o2 is not None:
        entry["o2"] = dict(o2)
    return {**entry, "ts": moment, "t": 1, "v": 2, "wall": datetime.fromtimestamp(moment.time, timezone.utc)}


def inserted(moment: Timestamp, namespace: str, document: Mapping) -> dict:
    return oplog_entry(moment, "i", namespace, document, {"_id": document["_id"]})


def updated(moment: Timestamp, namespace: str, key, fields: Mapping) -> dict:
    """*fields* set in the document *key* (the *diff* form, version 2, of the updates)."""
    return oplog_entry(moment, "u", namespace, {"$v": 2, "diff": {"u": dict(fields)}}, {"_id": key})


def deleted(moment: Timestamp, namespace: str, key) -> dict:
    return oplog_entry(moment, "d", namespace, {"_id": key})


def dropped(moment: Timestamp, database: str, collection: str) -> dict:
    return oplog_entry(moment, "c", f"{database}.$cmd", {"drop": collection})


def collection_metadata(collection: str, indexes: Sequence[Mapping[str, int]] = ()) -> str:
    """The file ``COLLECTION.metadata.json`` of a dump, with these indexes besides the one of ``_id``."""
    described = [{"v": 2, "key": dict(key), "name": "_".join(f"{k}_{v}" for k, v in key.items())} for key in indexes]
    return json.dumps({"indexes": [{"v": 2, "key": {"_id": 1}, "name": "_id_"}, *described], "collectionName": collection,
                       "type": "collection", "options": {}}) + "\n"


# ---------------------------------------------------------------------------
# what a state gives to a server
# ---------------------------------------------------------------------------


class Setup:
    """The steps of ``lib/mongodb_setup.py``, in their order; :meth:`text` is its file."""

    def __init__(self, uri: str = "mongodb://localhost/"):
        self.uri, self.steps = uri, []

    def _add(self, action: str, **values) -> "Setup":
        self.steps.append({"do": action, **values})
        return self

    def initiate(self, name: str, *members, **settings) -> "Setup":
        """Starts a replica set: *members* are host names, or member documents without their ``_id``."""
        documents = [{"_id": i, **({"host": m} if isinstance(m, str) else m)} for i, m in enumerate(members)]
        return self._add("initiate", config={"_id": name, **settings, "members": documents})

    def first_account(self, user: str, password: str) -> "Setup":
        """The first administrator, by the localhost exception; the next steps are done in its name."""
        return self._add("first_account", user=user, password=password)

    def sign_in(self, user: str, password: str) -> "Setup":
        return self._add("sign_in", user=user, password=password)

    def command(self, database: str, command: Mapping) -> "Setup":
        """Any command, the first key being its name."""
        return self._add("command", db=database, command=command)

    def account(self, database: str, user: str, password: str, roles: Sequence) -> "Setup":
        """An account kept in *database*; a role is a name (of this database) or ``(role, database)``."""
        return self.command(database, {"createUser": user, "pwd": password, "roles": [
            {"role": r, "db": database} if isinstance(r, str) else {"role": r[0], "db": r[1]} for r in roles]})

    def insert(self, database: str, collection: str, documents: Sequence[Mapping]) -> "Setup":
        return self._add("insert", db=database, collection=collection, documents=list(documents))

    def generate(self, database: str, collection: str, count: int, fields: Mapping) -> "Setup":
        """*count* documents computed by the server itself: *fields* are expressions of ``$i``, their number."""
        return self.command(database, {"aggregate": 1, "cursor": {}, "allowDiskUse": True, "pipeline": [
            {"$documents": [{"i": {"$range": [0, count]}}]}, {"$unwind": "$i"},
            {"$project": {"_id": "$i", **fields}}, {"$out": collection}]})

    def index(self, database: str, collection: str, key: Mapping, **options) -> "Setup":
        name = "_".join(f"{k}_{v}" for k, v in key.items())
        return self.command(database, {"createIndexes": collection, "indexes": [{"key": dict(key), "name": name,
                                                                                 **options}]})

    def wait_member(self, host: str) -> "Setup":
        """Until this member of the set follows."""
        return self._add("wait_member", host=host)

    def write_bson(self, path: str, documents: Sequence[Mapping]) -> "Setup":
        """A file of a dump, or a copy of the oplog."""
        return self._add("bson", path=path, documents=list(documents))

    def text(self) -> str:
        return json.dumps(ejson({"uri": self.uri, "steps": self.steps})) + "\n"


def setup_cmd(path: str) -> str:
    """Runs the steps of the file *path*, then removes it: it holds passwords."""
    return f"python3 {SETUP_PATH} {path}; status=$?; rm -f {path}; exit $status"


def _source(name: str) -> str:
    return (LIB / name).read_text()


def probe_source() -> str:
    return _source("mongodb_probe.py")


def setup_source() -> str:
    return _source("mongodb_setup.py")


def app_source() -> str:
    return _source("mongodb_app.py")


def app_config(settings: Mapping) -> str:
    """The configuration file of an application of ``lib/mongodb_app.py``."""
    return "[app]\n" + "".join(f"{key} = {value}\n" for key, value in settings.items())


# ---------------------------------------------------------------------------
# the commands of the grader and their readers
# ---------------------------------------------------------------------------


def probe_cmd(specification: Mapping[str, dict]) -> str:
    """The command that asks the tool for some parts, on the machine where it was copied."""
    unknown = set(specification) - set(PROBE_PARTS)
    if unknown or not specification:
        raise ValueError(f"not parts of the tool: {sorted(unknown)}")
    encoded = base64.b64encode(json.dumps(specification, sort_keys=True).encode()).decode()
    return f"python3 {PROBE_PATH} {encoded}"


def parse_probe(out: Optional[str]) -> dict:
    """The document the tool printed (``{}`` for anything else)."""
    document = parse_json(out)
    return document if isinstance(document, dict) else {}


def service_cmd(unit: str = "mongod") -> str:
    """Is the unit enabled, is it active, and who runs the servers of this machine."""
    return f"systemctl is-enabled {unit}; systemctl is-active {unit}; ps -C mongod -o user="


def parse_service(out: Optional[str]) -> Tuple[bool, bool, List[str]]:
    """``(enabled, active, users)`` of :func:`service_cmd`."""
    words = (out or "").split()
    enabled, active = (words + ["", ""])[:2]
    return enabled == "enabled", active == "active", sorted(set(words[2:]))


# an application tries every two seconds: a repair made just before the evaluation counts
APPS_CMD = f"sleep 3; date +%s; cat {APP_STATUS_DIR}/*.json"


def parse_apps(out: Optional[str], fresh: int = 15) -> dict:
    """``{application: its last status}`` of :data:`APPS_CMD`; a status older than *fresh* seconds is left out."""
    lines = (out or "").splitlines()
    if not lines or not lines[0].strip().isdigit():
        return {}
    now, statuses = int(lines[0]), {}
    for line in lines[1:]:
        try:
            status = json.loads(line)
        except ValueError:
            continue
        if isinstance(status, dict) and isinstance(status.get("at"), (int, float)) and now - status["at"] <= fresh:
            statuses[str(status.get("name"))] = status
    return statuses


def uses_index(facts: Optional[Mapping]) -> bool:
    """The plan of a query (a document of the tool) reads an index, no whole collection, and sorts nothing."""
    stages = at(facts, "stages", default=[])
    return "IXSCAN" in stages and not {"COLLSCAN", "SORT"} & set(stages)


def exact_documents(facts: Optional[Mapping]) -> bool:
    """The query returned something, and read no document that it did not return."""
    returned = at(facts, "returned", default=0)
    return bool(returned) and at(facts, "docs") == returned
