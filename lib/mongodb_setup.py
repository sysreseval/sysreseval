#!/usr/bin/env python3
"""Prepares a given server of the MongoDB lab (``lab/sre/_DRAFT_misc/mongodb.py``).

Usage: mongodb_setup.py FILE       (extended JSON: ``{"uri": ..., "steps": [{"do": ..., ...}, ...]}``)

Copied to the given servers by the ``initial`` state and run there with a file written by the class ``Setup`` of
``lib/mongodb.py``.  The steps run in their order, the first one that fails ends the program (status 1, the reason
on the standard error):

- ``initiate``: starts a replica set (``config``) and waits until this server is its primary;
- ``first_account``: creates the first administrator through the localhost exception, then signs in with it;
- ``sign_in``: signs in with an account that exists;
- ``command``: any command (``command``, whose first key is its name) in the database ``db``;
- ``insert``: adds ``documents`` to a collection;
- ``wait_member``: waits until the member ``host`` of the set is a secondary;
- ``bson``: writes ``documents`` into the file ``path``, in the format of ``mongodump``.  The only step that needs no
  server.
"""
import pathlib
import sys
import time

import bson
from bson import json_util
from pymongo import MongoClient
from pymongo.errors import PyMongoError

PATIENCE = 60                   # seconds
BATCH = 5000


class Server:
    """The connection to the server, opened by the first step that needs it."""

    def __init__(self, uri):
        self.uri, self.account, self._client = uri, {}, None

    @property
    def client(self):
        if self._client is None:
            self._client = MongoClient(self.uri, directConnection=True, serverSelectionTimeoutMS=PATIENCE * 1000,
                                       **self.account)
        return self._client

    def sign_in(self, user, password):
        self.account, self._client = {"username": user, "password": password, "authSource": "admin"}, None
        self.client.admin.command("ping")


def wait(what, condition):
    end = time.monotonic() + PATIENCE
    while not condition():
        if time.monotonic() > end:
            raise TimeoutError(f"{what}: not after {PATIENCE} seconds")
        time.sleep(0.1)


def initiate(server, step):
    server.client.admin.command("replSetInitiate", step["config"])
    wait("a primary", lambda: server.client.admin.command("hello").get("isWritablePrimary"))


def first_account(server, step):
    server.client.admin.command("createUser", step["user"], pwd=step["password"],
                                roles=[{"role": "root", "db": "admin"}])
    server.sign_in(step["user"], step["password"])


def sign_in(server, step):
    server.sign_in(step["user"], step["password"])


def command(server, step):
    server.client[step["db"]].command(step["command"])


def insert(server, step):
    collection, documents = server.client[step["db"]][step["collection"]], step["documents"]
    for start in range(0, len(documents), BATCH):
        collection.insert_many(documents[start:start + BATCH])


def wait_member(server, step):
    def follows():
        members = server.client.admin.command("replSetGetStatus")["members"]
        return any(m["name"] == step["host"] and m["stateStr"] == "SECONDARY" for m in members)
    wait(f"{step['host']} as a secondary", follows)


def write_bson(_server, step):
    path = pathlib.Path(step["path"])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"".join(bson.encode(document) for document in step["documents"]))


ACTIONS = {"initiate": initiate, "first_account": first_account, "sign_in": sign_in, "command": command,
           "insert": insert, "wait_member": wait_member, "bson": write_bson}


def main(argv):
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    document = json_util.loads(pathlib.Path(argv[1]).read_text())
    server = Server(document["uri"])
    for number, step in enumerate(document["steps"], 1):
        try:
            ACTIONS[step["do"]](server, step)
        except (PyMongoError, OSError) as error:            # TimeoutError is an OSError
            print(f"step {number} ({step['do']}): {type(error).__name__}: {str(error)[:400]}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
