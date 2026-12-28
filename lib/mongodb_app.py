#!/usr/bin/env python3
"""The small company applications of the MongoDB lab (``lab/sre/_DRAFT_misc/mongodb.py``).

Usage: mongodb_app.py CONFIGURATION       (an INI file, one section ``[app]``)

Copied to the machines of the students by the ``initial`` state.  The ``role`` says what the program does:

- ``till``: every ``every`` seconds, reads the document ``settings`` of its collection and writes the document
  ``last-visit``: it needs to read **and** to write;
- ``search``: every ``every`` seconds, asks for the latest documents of one shop, and gives up after ``limit_ms``
  milliseconds, as an application that somebody waits for;
- ``accident``: deletes the documents of one shop, then goes on working (new documents); runs once and ends.  It
  refuses to start as long as the set has no delayed member that follows.

The first two run for ever, as the unit ``lab-app@NAME``: they write what happens on their standard output, one line when
it changes (the students read it with ``journalctl -u lab-app@NAME``), and their last result in
``/run/lab-apps/NAME.json`` (the grader reads it).

The settings: ``uri`` (the address, with the account), ``database``, ``collection``, then those of the role.
"""
import collections
import configparser
import json
import pathlib
import re
import sys
import time

from bson import json_util
from pymongo import MongoClient
from pymongo.errors import ConfigurationError, OperationFailure, PyMongoError

STATUS_DIR = pathlib.Path("/run/lab-apps")
PATIENCE_MS = 3000


def read_settings(path):
    parser = configparser.ConfigParser(interpolation=None)
    with open(path) as f:
        parser.read_file(f)
    return {"name": pathlib.Path(path).stem, **parser["app"]}


def reason(error):
    """The words of the server, without the long document that pymongo adds."""
    if isinstance(error, OperationFailure) and (error.details or {}).get("errmsg"):
        # of a command that is refused, only its name: the rest changes at each attempt
        return re.sub(r"( to execute command \{ \w+: [^,]+),.*", r"\1, ... }", str(error.details["errmsg"]), flags=re.DOTALL)
    return str(error).split(", full error:")[0].split(" (configured timeouts:")[0]


def report(settings, good, message, **more):
    """The status file, replaced in one go."""
    STATUS_DIR.mkdir(parents=True, exist_ok=True)
    path = STATUS_DIR / f"{settings['name']}.json"
    draft = path.with_suffix(".new")
    draft.write_text(json.dumps({"name": settings["name"], "at": round(time.time(), 1), "ok": good, "message": message,
                                 **more}) + "\n")
    draft.replace(path)


def till(settings, collection):
    if collection.find_one({"_id": "settings"}) is None:
        raise LookupError(f"no document 'settings' in {collection.full_name}")
    collection.replace_one({"_id": "last-visit"}, {"by": settings["name"], "at": time.time()}, upsert=True)
    return "read and written"


def search(settings, collection):
    start = time.monotonic()
    found = list(collection.find({"shop": settings["shop"]}, max_time_ms=int(settings["limit_ms"]))
                 .sort("day", -1).limit(20))
    if not found:
        raise LookupError(f"nothing for the shop {settings['shop']}")
    settings["took"] = round(1000 * (time.monotonic() - start), 1)
    return "the latest documents found in time"


def follow(settings, action):
    """Runs *action* for ever; one line of log when the result changes.  The status file says ``ok`` when one of the last
    three attempts succeeded: a busy moment of the machine is not a fault."""
    client, before, recent = None, None, collections.deque(maxlen=3)
    while True:
        try:
            if client is None:
                client = MongoClient(settings["uri"], serverSelectionTimeoutMS=PATIENCE_MS, appname=settings["name"])
            good, message = True, action(settings, client[settings["database"]][settings["collection"]])
        except (PyMongoError, ConfigurationError, LookupError) as error:
            good, message = False, reason(error)
        more = {k: settings[k] for k in ("took",) if k in settings}
        if "limit_ms" in settings:
            more["limit_ms"] = int(settings["limit_ms"])
        recent.append(good)
        report(settings, any(recent), message, **more)
        if message != before:
            print(f"{'ok' if good else 'ERROR'}: {message}", flush=True)
            before = message
        time.sleep(float(settings.get("every", 3)))


def delayed_members(client):
    """The members of the set that are late on purpose and follow."""
    config = client.admin.command("replSetGetConfig")["config"]
    late = {m["host"] for m in config["members"] if m.get("secondaryDelaySecs")}
    status = client.admin.command("replSetGetStatus")["members"]
    return [m["name"] for m in status if m["name"] in late and m["stateStr"] == "SECONDARY"]


def accident(settings):
    client = MongoClient(settings["uri"], serverSelectionTimeoutMS=PATIENCE_MS)
    try:
        if not delayed_members(client):
            return "no delayed member follows this set: the accident would be for ever.  Nothing was done."
        collection = client[settings["database"]][settings["collection"]]
        gone = collection.delete_many({"shop": settings["shop"]}).deleted_count
        later = json_util.loads(pathlib.Path(settings["later"]).read_text())
        for document in later:
            collection.replace_one({"_id": document["_id"]}, document, upsert=True)
    except PyMongoError as error:
        return f"the accident did not happen: {reason(error)}"
    print(f"{time.strftime('%H:%M:%S')}: somebody typed deleteMany({{shop: \"{settings['shop']}\"}}) in "
          f"{collection.full_name}: {gone} documents deleted.\nThe work went on: {len(later)} new documents since.")
    return None


def main(argv):
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    settings = read_settings(argv[1])
    if settings["role"] == "accident":
        return accident(settings)                       # a text: the status is 1, the text on the standard error
    follow(settings, {"till": till, "search": search}[settings["role"]])


if __name__ == "__main__":
    sys.exit(main(sys.argv))
