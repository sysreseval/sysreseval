"""MongoDB: servers, documents, aggregation, indexes, programs, recovery, replication.

What it teaches: how to run a document database and how to use it: a server put in service with accounts that may do
little; documents imported with the right types, repaired and kept clean by a validation rule; aggregation pipelines
kept as views; indexes read in an explain plan; programs that stay right when many run at once (conditional update,
transaction); a recovery up to the moment before an accident (dump and oplog); a replica set of three members; the
usual breakdowns.  Bonuses: a sharded collection with zones, TLS and sign-in by certificate, a program that follows a
collection (change streams), a delayed member.

Machines, one network ``lan`` (a switch, a /24 drawn in 172.16.0.0/12), image ``sysreseval/mongo13`` 1.56 (MongoDB 9.0,
mongosh, the database tools, pymongo); every name is in ``/etc/hosts``:

- ``desk``: the student's workstation (``mongosh``, the tools, Python): parts 2, 3, 4, 5 and the bonus ``streams``;
- ``hub``: the company's server, given, **no terminal** (its configuration and its accounts would show the answer of
  parts 1 and 7), a replica set of one member, one database and one account for each part done from ``desk``;
- ``db1``: MongoDB installed and not configured (part 1); ``rs1``, ``rs2``, ``rs3``: the same (part 7);
- ``vault``: an empty server, a dump and a copy of the oplog (part 6);
- ``ops1``, ``ops2``: a set of two members with small applications (``lib/mongodb_app.py``, units ``lab-app@NAME``) and, on
  ``ops2``, a second server, ``mongod-archive``: one fault per ticket (part 8);
- ``router``, ``shard1``, ``shard2``: a sharded cluster whose second shard waits outside (bonus); ``shard1`` also holds
  the configuration of the cluster;
- ``tls1`` (bonus); ``arc1`` and ``late``: a set of one member and the server to add to it (bonus);
- ``probe``: hidden, the client of the evaluation (``lib/mongodb_probe.py``).

Parts (115 + 20), each with its own machine or its own database: 1 ``server`` 12 · 2 ``documents`` 14 ·
3 ``aggregation`` 15 · 4 ``indexes`` 13 · 5 ``programs`` 16 · 6 ``recovery`` 14 · 7 ``replica`` 15 · 8 ``tickets`` four faults, each
drawn among three 16 · bonuses ``sharding`` 6, ``tls`` 5, ``streams`` 5, ``delayed`` 4.  One typed answer, the time of the
accident of part 6; every other point is what the servers and the programs do.

States: ``initial`` starts the given servers and fills them (``lib/mongodb_setup.py``, the steps written by the class
``Setup``), then breaks what the tickets describe.  Each ``solve_partN`` applies its part (a shell script, the same text
as the solution and the last hint of the question), each ``solve_bonus_…`` its bonus, ``final`` all of them.

Grading: ``probe`` signs in with the accounts, all parts at the same time.  Data sets are compared with Python
references: the documents of part 2 and the recovery of part 6 by digests, the views of part 3 on documents that the
student has not seen.  A plan (part 4) is the server's own ``explain``, with other values than those of the question.  The
same tool on ``desk`` runs the student's programs on databases of its own, many copies at once, through a relay that
slows the link or cuts it between two writes.  No server is ever stopped.  A refusal gives points only when the access
it protects works.
"""
import csv
import io
import json
import random
import string
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from decimal import Decimal
from ipaddress import IPv4Interface, IPv4Network
from types import SimpleNamespace

from SRE.common import TranslatedText
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks
from mongodb import (
    APPS_CMD, APP_PATH, CONFIG_FILE, DATA_DIR, KEY_FILE, PORT, PROBE_PATH, SETUP_PATH, Setup, Timestamp, app_config,
    app_source, at, collection_metadata, deleted, documents_digest, dropped, ejson, exact_documents, field_digest,
    inserted, js, jsonl, merged, mongo_uri, mongod_options, oplog_entry, parse_apps, parse_probe, parse_service, plain,
    probe_cmd, probe_source, replica_options, service_cmd, setup_cmd, setup_source, updated, uses_index, yaml_text,
)
from net_config import set_net_config_entry
from state_helpers import WAIT_FOR_SYSTEMD_CMD
from tls import generate_ca_pem, generate_client_cert_pem, generate_server_cert_pem

default_language = "en"
tr = make_tr(default_language)

title = tr("MongoDB: servers, documents, aggregation, indexes, programs, recovery, replication",
           fr="MongoDB : serveurs, documents, agrégation, index, programmes, restauration, réplication")
lab_version = "1.0"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 180
eval_before_exit = True

# ---------------------------------------------------------------------------
# constants
# ---------------------------------------------------------------------------

IMAGE = sre_docker_image("mongo13")
INIT = {"image": IMAGE, "privileged": True, "entrypoint": "/sbin/init"}
# the machines and the host part of their address
MACHINES = {"desk": 10, "hub": 20, "db1": 31, "vault": 36, "rs1": 41, "rs2": 42, "rs3": 43, "ops1": 51, "ops2": 52,
            "router": 60, "shard1": 61, "shard2": 62, "tls1": 70, "arc1": 81, "late": 82, "probe": 200}
OLD_ADDRESS = 151                                       # of a server that is gone: the fault `address`
# one unit = 3.9 MiB, measured in a finished project
WEIGHTS = {"desk": 10, "hub": 55, "db1": 35, "vault": 36, "rs1": 42, "rs2": 42, "rs3": 42, "ops1": 85, "ops2": 112,
           "router": 30, "shard1": 50, "shard2": 46, "tls1": 42, "arc1": 48, "late": 42, "probe": 5}
MEMBERS = ("rs1", "rs2", "rs3")
GIVEN = ("hub", "vault", "ops1", "ops2", "shard1", "shard2", "tls1", "arc1", "late")    # running at the start
SOLVE_DIR = "/root/.solve"
SETUP_FILE = "/root/.setup.json"

DOCUMENTS_DIR, PROGRAMS_DIR, STREAMS_DIR = "/root/documents", "/root/programs", "/root/streams"
MODULE_COPY = "/usr/local/lib/lab/shop.py"              # the given module as it was, for the evaluation
BACKUP_DIR = "/backup"
GIVEN_TLS, CLIENTS_DIR, PROBE_TLS = "/root/tls", "/root/clients", "/root/tls"
HIDDEN_FILE = "/root/hidden.json"
APPS_DIR = "/etc/lab-apps"
APP_UNIT = "lab-app@"
ARCHIVE_UNIT, ARCHIVE_CONFIG = "mongod-archive", "/etc/mongod-archive.conf"
ARCHIVE_DIR, ARCHIVE_LOG, ARCHIVE_PORT = "/var/lib/mongodb-archive", "/var/log/mongodb/archive.log", 27018
ACCIDENT = "/usr/local/bin/accident"

TICKETS = ("start", "access", "slow", "follow")
# one fault per ticket, drawn among three
FAULTS = {
    "start": ("owner", "address", "cache"),
    "access": ("password", "source", "role"),
    "slow": ("missing", "hidden", "collation"),
    "follow": ("key", "bind", "delay"),
}
ACCIDENTS = ("dropped", "emptied", "overwritten")
CASELESS = {"locale": "en", "strength": 2}

WORDS = ("amber", "basil", "cedar", "delta", "ember", "flint", "garnet", "hazel", "indigo", "jasper", "kestrel",
         "laurel", "maple", "nectar", "onyx", "poplar", "quartz", "raven", "saffron", "topaz", "umber", "velvet")
PEOPLE = ("alice", "bruno", "chloe", "dario", "elena", "farid", "greta", "hugo", "irene", "jonas", "karim", "lucie",
          "marta", "nadia", "oscar", "paula", "quentin", "rosa", "samir", "tessa")
FAMILIES = ("Adler", "Bianchi", "Costa", "Dubois", "Eriksen", "Fischer", "Garcia", "Haddad", "Ivanov", "Jansen", "Keller",
            "Lopez", "Moreau", "Novak", "Olsen", "Petrov", "Quinn", "Rossi", "Santos", "Tanaka")
DATABASES = ("retail", "wholesale", "catalog", "logistics", "support", "finance", "returns", "loyalty", "delivery",
             "billing", "press", "events", "travel", "library", "museum", "garage", "clinic", "school", "marina", "bakery")
BRANDS = ("Norda", "Kelvo", "Tamarin", "Altiva", "Bergo", "Solano")
THINGS = ("tent", "stove", "rope", "lantern", "backpack", "sleeping bag", "bottle", "compass", "hammock", "tarp", "axe",
          "mattress", "helmet", "poncho", "cooler", "map case")
KINDS = ("light", "trail", "winter", "family", "compact", "classic")
TAGS = ("outdoor", "winter", "sale", "new", "light", "family", "pro", "repair")
CATEGORIES = ("camping", "cooking", "climbing", "lighting", "clothing")
STORES = ("lyon", "lille", "nantes", "brest", "metz", "dijon", "tours", "rouen")
STATUSES = ("paid", "open", "cancelled", "refunded")
SUBJECTS = ("printer", "network", "password", "laptop", "phone", "mail", "badge", "screen", "backup", "license", "travel")
PLACES = ("north", "south", "annex", "tower", "campus", "harbor", "station", "depot", "remote")
REGIONS = ("alps", "coast", "delta", "forest", "islands", "plains", "valley")
QUEUE = 20000                                           # documents of the collection of part 4
SALES = 300000                                          # documents of the slow application of part 8
READINGS = 3000

UNIT_TEXT = f"""[Unit]
Description=Company application %i
After=network.target mongod.service
StartLimitIntervalSec=0

[Service]
ExecStart=/usr/bin/python3 {APP_PATH} {APPS_DIR}/%i.ini
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
"""


def _server_unit(description: str, command: str) -> str:
    return f"""[Unit]
Description={description}
After=network.target

[Service]
User=mongodb
Group=mongodb
Environment="GLIBC_TUNABLES=glibc.pthread.rseq=0"
ExecStart={command}
LimitNOFILE=64000

[Install]
WantedBy=multi-user.target
"""


# -- part 5 and the bonus: what is given, and the three programs ------------------------------------------

SHOP_MODULE = '''"""Given: the connection to the server, and two small tools.  Nothing to change here."""
import configparser
import pathlib

from bson import json_util
from pymongo import MongoClient

HERE = pathlib.Path(__file__).resolve().parent


def connect():
    """(client, database), as shop.ini says."""
    parser = configparser.ConfigParser(interpolation=None)
    parser.read(HERE / "shop.ini")
    client = MongoClient(parser["mongodb"]["uri"], serverSelectionTimeoutMS=5000)
    return client, client[parser["mongodb"]["database"]]


def load_token(path):
    """The place kept in this file, None when there is no file."""
    try:
        return json_util.loads(pathlib.Path(path).read_text())
    except FileNotFoundError:
        return None


def save_token(path, token):
    """Keeps a place in this file, replaced in one go."""
    new = pathlib.Path(f"{path}.new")
    new.write_text(json_util.dumps(token))
    new.replace(path)
'''

RESERVE_SKELETON = '''#!/usr/bin/env python3
# reserve.py EVENT CUSTOMER SEATS
#
# Books SEATS seats of an event for a customer.  Exit status 0: booked.  Exit status 1: not enough seats, or no such
# event; nothing has changed.
import sys

from shop import connect

event, customer, seats = sys.argv[1], sys.argv[2], int(sys.argv[3])
client, database = connect()

# A document of "events": {"_id": "...", "title": "...", "left": 12, "bookings": [{"customer": "...", "seats": 2}, ...]}
# Take the seats from "left" and add the booking to "bookings".  Many copies of this program run at the same time.

sys.exit("reserve.py: to be written")
'''

TRANSFER_SKELETON = '''#!/usr/bin/env python3
# transfer.py FROM TO POINTS
#
# Moves points from an account to another and writes the movement.  Exit status 0: done.  Exit status 1: not enough
# points, or no such account.  Any failure, whenever it comes, leaves the accounts and the movements as they were.
import sys

from shop import connect

source, target, points = sys.argv[1], sys.argv[2], int(sys.argv[3])
client, database = connect()

# A document of "accounts":  {"_id": "...", "points": 250}
# A document of "movements": {"from": "...", "to": "...", "amount": 40}
# The server refuses some movements (a validation rule).  Many copies of this program run at the same time.

sys.exit("transfer.py: to be written")
'''

FOLLOW_SKELETON = '''#!/usr/bin/env python3
# follow.py FILE
#
# Follows the collection "orders": each new order gives one document in "journal", with the same "_id", "customer" and
# "amount".  Never ends.  FILE keeps the place reached: started again, the program goes on from there.
import sys

from shop import connect, load_token, save_token

file = sys.argv[1]
client, database = connect()

# 1. open the stream of the insertions of "orders", from the place kept in FILE when there is one
# 2. for each event: write the document in "journal", then keep the new place

sys.exit("follow.py: to be written")
'''

RESERVE_SOLUTION = '''#!/usr/bin/env python3
import sys

from shop import connect

event, customer, seats = sys.argv[1], sys.argv[2], int(sys.argv[3])
client, database = connect()
result = database.events.update_one(
    {"_id": event, "left": {"$gte": seats}},
    {"$inc": {"left": -seats}, "$push": {"bookings": {"customer": customer, "seats": seats}}})
if result.modified_count == 0:
    sys.exit("not booked: not enough seats, or no such event")
print("booked")
'''

TRANSFER_SOLUTION = '''#!/usr/bin/env python3
import sys

from shop import connect

source, target, points = sys.argv[1], sys.argv[2], int(sys.argv[3])
client, database = connect()


class Refused(Exception):
    pass


def move(session):
    taken = database.accounts.update_one({"_id": source, "points": {"$gte": points}}, {"$inc": {"points": -points}},
                                         session=session)
    if taken.modified_count == 0:
        raise Refused(f"not enough points in {source}, or no such account")
    given = database.accounts.update_one({"_id": target}, {"$inc": {"points": points}}, session=session)
    if given.modified_count == 0:
        raise Refused(f"no account {target}")
    database.movements.insert_one({"from": source, "to": target, "amount": points}, session=session)


try:
    with client.start_session() as session:
        session.with_transaction(move)
except Refused as error:
    sys.exit(f"nothing moved: {error}")
print("done")
'''

FOLLOW_SOLUTION = '''#!/usr/bin/env python3
import sys

from shop import connect, load_token, save_token

file = sys.argv[1]
client, database = connect()
with database.orders.watch([{"$match": {"operationType": "insert"}}], resume_after=load_token(file)) as stream:
    for event in stream:
        order = event["fullDocument"]
        entry = {"customer": order["customer"], "amount": order["amount"]}
        database.journal.replace_one({"_id": order["_id"]}, entry, upsert=True)
        save_token(file, event["_id"])
'''


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    domain: str = ''
    seed: str = ''                                      # of the documents, the same at each call
    operator: str = ''                                  # the administrator account of the given servers
    operator_password: str = ''
    grader_password: str = ''                           # the administrator of hub, never shown
    trial_password: str = ''                            # an account of hub for the trials of the programs
    keys: dict = field(default_factory=dict)            # {set: the content of its key file}
    ca_cert: str = ''
    server: list = field(default_factory=list)          # [certificate, key] of tls1
    clients: dict = field(default_factory=dict)         # {client, other: [certificate, key]}
    # what each part imposes: {part: {name: value}}, read through part()
    names: dict = field(default_factory=dict)
    faults: dict = field(default_factory=dict)          # {ticket: fault}

    @classmethod
    def generate(cls):
        rng = random.SystemRandom()
        alphabet = string.ascii_letters + string.digits

        def password(length=12):
            return ''.join(rng.choice(alphabet) for _ in range(length))

        word, robot, stranger = rng.sample(WORDS, 3)
        people = rng.sample(PEOPLE, 8)
        databases = rng.sample(DATABASES, 14)
        prefix = ''.join(rng.sample("BCDFGHKLMNPRSTVWXZ", 2))
        work, office = rng.choice((("work", "office"), ("cell", "mobile"), ("home", "private")))
        redundant, second = rng.choice((("duration", "priority"), ("priority", "duration")))
        preferred, never = rng.sample(MEMBERS, 2)
        zoned = rng.sample(REGIONS, 3)
        night = datetime(2026, rng.randint(9, 11), rng.randint(2, 27), 2, 0)
        names = {
            "server": dict(
                port=rng.randrange(27110, 27990, 10), cache=rng.choice((0.3, 0.35, 0.4, 0.45, 0.5)),
                slow=rng.randrange(25, 95, 5), database=databases[0], admin=people[0], admin_password=password(),
                app=rng.choice(("website", "checkout", "terminal")), app_password=password(),
                reader=rng.choice(("printer", "mailer", "auditor")), reader_password=password(),
                role=rng.choice(("readLabels", "seeLabels", "labelsOnly")),
                collection=rng.choice(("labels", "notices", "addresses")), other=rng.choice(("customers", "invoices"))),
            "documents": dict(
                database=databases[1], user=people[1], password=password(), prefix=prefix,
                most=rng.randrange(400, 960, 50), wrong_kind=work, right_kind=office),
            "aggregation": dict(
                database=databases[2], user=people[2], password=password(),
                status=rng.choice(("paid", "refunded")), least=f"{rng.randrange(150, 260, 10)}.00",
                days=rng.randint(4, 8), customers=rng.choice(("good_customers", "best_customers", "top_customers")),
                categories=rng.choice(("sales_by_category", "category_sales", "categories_sold")),
                running=rng.choice(("takings_so_far", "takings_followed", "takings_trend"))),
            "indexes": dict(
                database=databases[3], user=people[3], password=password(),
                collection=rng.choice(("requests", "calls", "cases")), sessions=rng.choice(("sessions", "logins")),
                priority=rng.choice((3, 4)), days=rng.randint(3, 12), redundant=redundant, second=second,
                agents=rng.sample(range(40), 2), subjects=rng.sample(SUBJECTS, 2),
                mails=[[rng.randrange(20), rng.randrange(20)] for _ in range(2)]),
            "programs": dict(database=databases[4], user=people[4], password=password(), most=rng.randrange(300, 700, 50)),
            "recovery": dict(
                database=databases[5], collection=rng.choice(("contracts", "members", "policies")),
                second=rng.choice(("visits", "payments", "letters")), accident=rng.choice(ACCIDENTS),
                night=int((night - datetime(1970, 1, 1)).total_seconds())),
            "replica": dict(
                name=f"set-{word}", preferred=preferred, never=never, database=databases[6], app=rng.choice(
                    ("planner", "scheduler", "dispatcher")), app_password=password()),
            "tickets": dict(
                archive=databases[7], archive_collection=rng.choice(("deeds", "scans", "minutes")),
                archive_count=rng.randrange(120, 390),
                access=rng.choice(("till", "kiosk", "desk-app")), access_database=databases[8], access_password=password(),
                wrong_password=password(), private_database=databases[9], private=rng.choice(("salaries", "bonuses")),
                slow=rng.choice(("finder", "lookup", "dashboard")), slow_database=databases[10], slow_password=password(),
                sales=rng.choice(("sales", "receipts", "tickets")), shops=rng.sample(range(500), 2),
                limit_ms=rng.choice((8, 10, 12))),
            "sharding": dict(
                database=databases[11], collection=rng.choice(("readings", "measures", "samples")), regions=zoned,
                shard=f"{zoned[1]}-data", devices=rng.sample(range(100, 400), 2)),
            "tls": dict(database=databases[12], collection=rng.choice(("parcels", "pallets", "crates")),
                        client=f"robot-{robot}", other=f"robot-{stranger}"),
            "streams": dict(database=f"{databases[4]}2", user=people[5], password=password()),
            "delayed": dict(
                database=databases[13], collection=rng.choice(("orders", "bookings", "repairs")),
                hours=rng.randint(2, 6), shop=rng.choice(STORES)),
        }
        data = cls(
            domain=f"{word}.example", seed=password(8), operator=people[6], operator_password=password(),
            grader_password=password(20), trial_password=password(20), names=names,
            keys={name: password(48) for name in ("hub", "replica", "ops", "other", "cluster", "archive")},
            faults={ticket: rng.choice(FAULTS[ticket]) for ticket in TICKETS},
        )
        data.nets.lan = random_ipv4networks(24, from_network=IPv4Network("172.16.0.0/12"),
                                            exclude=[IPv4Network("172.17.0.0/16")])[0]
        hosts = list(data.nets.lan.hosts())
        for name, index in MACHINES.items():
            setattr(data.ips, name, IPv4Interface(f"{hosts[index - 1]}/{data.nets.lan.prefixlen}"))
        data.ca_cert, ca_key = generate_ca_pem(f"{data.domain} internal CA")
        data.server = list(generate_server_cert_pem(data.ca_cert, ca_key, f"tls1.{data.domain}", days=3650,
                                                    extra_names=("tls1",)))
        data.clients = {who: list(generate_client_cert_pem(data.ca_cert, ca_key, names["tls"][who], days=3650))
                        for who in ("client", "other")}
        return data

    def ip(self, machine: str) -> str:
        return str(getattr(self.ips, machine).ip)

    def part(self, name: str) -> SimpleNamespace:
        """What a part imposes, as attributes."""
        return SimpleNamespace(**self.names[name])

    @property
    def account(self) -> list:
        return [self.operator, self.operator_password]

    @property
    def old_address(self) -> str:
        return str(list(self.nets.lan.hosts())[OLD_ADDRESS - 1])

    def rng(self, what: str) -> random.Random:
        """The draws of one data set: the same at each call."""
        return random.Random(f"{self.seed} {what}")

    def hub_uri(self, part: str) -> str:
        """The address of the student's account of a part done from ``desk``."""
        p = self.part(part)
        return mongo_uri("hub", p.user, p.password, p.database)

    def operator_uri(self, host: str, **options) -> str:
        return mongo_uri(host, *self.account, **options)


# ---------------------------------------------------------------------------
# the documents, and what must become of them
# ---------------------------------------------------------------------------


def _person(rng) -> tuple:
    return rng.choice(PEOPLE).capitalize(), rng.choice(FAMILIES)


def money(rng, low: int, high: int) -> Decimal:
    return Decimal(rng.randrange(low * 100, high * 100)) / 100


def products_wanted(d: Data) -> list:
    """The products of part 2, as they must be in the database."""
    p, rng = d.part("documents"), d.rng("products")
    products = []
    for number in sorted(rng.sample(range(100, 8900), 48)):
        product = {"ref": f"{p.prefix}-{number:04d}",
                   "name": f"{rng.choice(KINDS)} {rng.choice(THINGS)}" + rng.choice(("", "", f", {rng.randint(2, 6)} places")),
                   "brand": rng.choice(BRANDS), "price": money(rng, 4, 290).quantize(Decimal("0.01")),
                   "stock": rng.randrange(0, 380), "added": datetime(2026, 1, 1) + timedelta(days=rng.randrange(240)),
                   "tags": rng.sample(TAGS, rng.randint(1, 3))}
        products.append(product)
    for product in rng.sample(products, 6):
        del product["stock"]
    for product in rng.sample(products, 7):
        del product["tags"]
    return products


def products_csv(d: Data) -> str:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    columns = ("ref", "name", "brand", "price", "stock", "added", "tags")
    writer.writerow(columns)
    for product in products_wanted(d):
        row = {**product, "added": f"{product['added']:%Y-%m-%d}", "tags": ";".join(product.get("tags", []))}
        writer.writerow([row.get(c, "") for c in columns])
    return out.getvalue()


def customers(d: Data) -> tuple:
    """``(as the file gives them, as they must be)``."""
    p, rng = d.part("documents"), d.rng("customers")
    kinds, given, wanted = (p.wrong_kind, "fax", "reception"), [], []
    for number in sorted(rng.sample(range(1000, 9999), 26)):
        first, family = _person(rng)
        mail = f"{first}.{family}@Example.{rng.choice(('org', 'ORG', 'com'))}"
        day = datetime(2019, 1, 1) + timedelta(days=rng.randrange(2500))
        phones = [{"kind": kind, "number": f"+49 151 555{rng.randrange(1000, 9999)}"}
                  for kind in rng.sample(kinds, rng.randint(1, 3))]
        base = {"code": f"C-{number}", "name": f"{first} {family}"}
        given.append({**base, "mail": mail, "since": f"{day:%Y-%m-%d}", "phones": phones})
        wanted.append({**base, "email": mail.lower(), "since": day, "phones": [
            {**phone, "kind": p.right_kind if phone["kind"] == p.wrong_kind else phone["kind"]} for phone in phones]})
    return given, wanted


def product_schema(p) -> dict:
    return {"$jsonSchema": {
        "bsonType": "object", "required": ["ref", "name", "price"],
        "properties": {
            "ref": {"bsonType": "string", "pattern": f"^{p.prefix}-[0-9]{{4}}$"},
            "price": {"bsonType": "decimal", "minimum": 0},
            "stock": {"bsonType": "int", "minimum": 0, "maximum": p.most},
            "tags": {"bsonType": "array", "items": {"bsonType": "string"}},
        }}}


def product_trials(d: Data) -> dict:
    """The documents the evaluation tries to insert: ``good`` and ``bare`` are accepted, the others refused."""
    p = d.part("documents")
    good = {"ref": f"{p.prefix}-9001", "name": "trial lamp", "price": Decimal("12.50"), "stock": p.most, "tags": ["new"],
            "color": "red"}

    def without(name):
        return {k: v for k, v in good.items() if k != name}

    return {"good": good, "bare": {k: good[k] for k in ("ref", "name", "price")},
            "no_price": without("price"), "no_name": without("name"),
            "double_price": {**good, "price": 12.5}, "negative_price": {**good, "price": Decimal("-1")},
            "stock_high": {**good, "stock": p.most + 1}, "stock_negative": {**good, "stock": -1},
            "bad_ref": {**good, "ref": f"{p.prefix}9001"}, "tags_text": {**good, "tags": "new"},
            "twice": {**good, "ref": products_wanted(d)[0]["ref"]}}


ACCEPTED, TWICE = ("good", "bare"), "twice"


def shop_data(d: Data, hidden: bool = False) -> dict:
    """The three collections of part 3: those of the student, or the hidden ones of the evaluation."""
    p, rng = d.part("aggregation"), d.rng(f"shop {hidden}")
    least, day0 = Decimal(p.least), datetime(2026, 2 if hidden else 5, 1)
    products = [{"_id": i, "ref": f"P{i:03d}", "name": f"{rng.choice(KINDS)} {rng.choice(THINGS)}",
                 "category": rng.choice(CATEGORIES)} for i in range(1, 13 if hidden else 41)]
    people = [f"{a} {b}" for a, b in (_person(rng) for _ in range(9 if hidden else 60))]
    orders = []

    def order(customer, status, amount):
        lines = [{"ref": product["ref"], "qty": rng.randint(1, 5), "price": money(rng, 3, 60)}
                 for product in rng.sample(products, rng.randint(1, 3))]
        orders.append({"_id": len(orders) + 1, "customer": customer, "day": day0 + timedelta(days=rng.randrange(60)),
                       "status": status, "amount": amount, "lines": lines})

    for _ in range(36 if hidden else 400):
        order(rng.choice(people), rng.choice(STATUSES), money(rng, 5, 190))
    other = next(s for s in STATUSES if s != p.status)
    # some customers over the limit whatever is drawn, by two orders of which none reaches it alone
    for name in rng.sample(sorted(set(people)), 4):
        first = money(rng, 30, 70)
        order(name, p.status, first)
        order(name, p.status, least - first + money(rng, 1, 25))
    # exactly the limit, one cent less, and a big customer with another status only
    order("Exact Limit", p.status, least - 20)
    order("Exact Limit", p.status, Decimal(20))
    order("Just Under", p.status, least - Decimal("0.01"))
    order("Other Status", other, least * 3)
    takings = []
    for store in rng.sample(STORES, 2 if hidden else 4):
        for offset in sorted(rng.sample(range(22 if hidden else 70), 12 if hidden else 45)):
            takings.append({"_id": len(takings) + 1, "store": store, "day": day0 + timedelta(days=offset),
                            "amount": rng.randrange(80, 990)})
    rng.shuffle(takings)
    return {"orders": orders, "products": products, "takings": takings}


def customers_view(p, shop: dict) -> dict:
    """``{customer: (orders, total)}``."""
    result = {}
    for o in shop["orders"]:
        if o["status"] == p.status:
            count, total = result.get(o["customer"], (0, Decimal(0)))
            result[o["customer"]] = (count + 1, total + o["amount"])
    return {k: v for k, v in result.items() if v[1] >= Decimal(p.least)}


def categories_view(p, shop: dict) -> dict:
    """``{category: (quantity, revenue)}``."""
    category, result = {q["ref"]: q["category"] for q in shop["products"]}, {}
    for o in shop["orders"]:
        if o["status"] == p.status:
            for line in o["lines"]:
                quantity, revenue = result.get(category[line["ref"]], (0, Decimal(0)))
                result[category[line["ref"]]] = (quantity + line["qty"], revenue + line["qty"] * line["price"])
    return result


def running_view(p, shop: dict) -> dict:
    """``{(store, day): (amount, total since the first day, average of the last days)}``."""
    result = {}
    for t in shop["takings"]:
        same = [o for o in shop["takings"] if o["store"] == t["store"] and o["day"] <= t["day"]]
        last = [o["amount"] for o in same if t["day"] - o["day"] < timedelta(days=p.days)]
        result[t["store"], t["day"]] = (t["amount"], sum(o["amount"] for o in same), sum(last) / len(last))
    return result


def queue_fields() -> dict:
    """The documents of part 4, computed by the server from their number: two shuffles of the numbers give fields
    that do not depend on one another."""
    p = {"$mod": [{"$multiply": ["$i", 7919]}, 20011]}
    q = {"$mod": [{"$multiply": ["$i", 104729]}, 20021]}
    mail = {"$concat": [{"$arrayElemAt": [list(PEOPLE), {"$mod": ["$i", 20]}]}, ".",
                        {"$arrayElemAt": [[f.lower() for f in FAMILIES], {"$mod": [p, 20]}]}, "@example.org"]}
    return {
        "agent": {"$concat": ["agent-", {"$toString": {"$mod": [{"$floor": {"$divide": ["$i", 3]}}, 40]}}]},
        "priority": {"$add": [{"$mod": [q, 5]}, 1]},
        "state": {"$cond": [{"$eq": [{"$mod": [p, 37]}, 0]}, "open", "closed"]},
        "opened": {"$add": [datetime(2026, 1, 5), {"$multiply": [p, 20 * 60000]}]},
        "duration": {"$mod": [q, 180]},
        "tags": [{"$arrayElemAt": [list(SUBJECTS), {"$mod": [p, 11]}]}, {"$arrayElemAt": [list(PLACES), {"$mod": [q, 9]}]}],
        "mail": {"$cond": [{"$eq": [{"$mod": [q, 3]}, 0]}, {"$toUpper": mail}, mail]},
    }


def queue_queries(p, example: bool = False) -> dict:
    """The four slow queries: with the values of the question (*example*), or those of the evaluation."""
    n = 0 if example else 1
    first, family = p.mails[n]
    return {
        "agent": {"filter": {"agent": f"agent-{p.agents[n]}", "priority": {"$gte": p.priority}}, "sort": {"opened": -1},
                  "limit": 20},
        "open": {"filter": {"state": "open"}, "sort": {"opened": -1}, "limit": 50},
        "subject": {"filter": {"tags": p.subjects[n], "opened": {"$gte": datetime(2026, 9, 15 - n)}}},
        "mail": {"filter": {"mail": f"{PEOPLE[first]}.{FAMILIES[family].lower()}@example.org"}, "collation": CASELESS},
    }


# ---------------------------------------------------------------------------
# part 6: the story told by the oplog
# ---------------------------------------------------------------------------


def recovery_story(d: Data) -> SimpleNamespace:
    """``dump`` the collections of the night, ``entries`` the oplog of the day, ``accident`` its time, ``final`` the
    collections just before it, ``steady`` the documents that nobody touched before it."""
    p, rng = d.part("recovery"), d.rng("recovery")
    main, second = f"{p.database}.{p.collection}", f"{p.database}.{p.second}"

    def member(number):
        return {"_id": number, "name": " ".join(_person(rng)), "fee": money(rng, 20, 180), "state": "active"}

    def visit(number, moment):
        return {"_id": number, "member": rng.randint(1, 40), "at": datetime(1970, 1, 1) + timedelta(seconds=moment)}

    dump = {p.collection: [member(i) for i in range(1, 41)],
            p.second: [visit(i, p.night - rng.randrange(1000, 90000)) for i in range(1, 16)]}
    now = {name: {doc["_id"]: dict(doc) for doc in documents} for name, documents in dump.items()}
    moment, entries, touched = p.night + rng.randrange(20000, 24000), [], set()
    work = ["insert"] * 6 + ["update"] * 8 + ["delete"] * 3 + ["visit"] * 6 + ["noop"] * 3
    rng.shuffle(work)

    def add_visit(ts):
        new = visit(len(now[p.second]) + 1, ts.time)
        now[p.second][new["_id"]] = new
        entries.append(inserted(ts, second, new))

    def noop(ts):
        entries.append(oplog_entry(ts, "n", "", {"msg": "periodic noop"}))

    noop(Timestamp(p.night + 3, 1))
    for action in work:
        moment += rng.randrange(40, 900)
        ts = Timestamp(moment, 1)
        if action == "insert":
            new = member(max(now[p.collection]) + 1)
            now[p.collection][new["_id"]] = new
            entries.append(inserted(ts, main, new))
        elif action in ("update", "delete"):
            key = rng.choice(sorted(set(range(1, 41)) - touched))
            touched.add(key)
            if action == "delete":
                del now[p.collection][key]
                entries.append(deleted(ts, main, key))
            else:
                fields = rng.choice(({"fee": money(rng, 20, 180)}, {"state": "suspended"}))
                now[p.collection][key].update(fields)
                entries.append(updated(ts, main, key, fields))
        elif action == "visit":
            add_visit(ts)
        else:
            noop(ts)
    # the accident comes in the same second as the work of somebody else
    moment, before = moment + rng.randrange(200, 1500), rng.randint(1, 3)
    for rank in range(1, before + 1):
        add_visit(Timestamp(moment, rank))
    final = {name: list(documents.values()) for name, documents in now.items()}
    accident = Timestamp(moment, before + 1)
    left = sorted(now[p.collection])
    if p.accident == "dropped":
        entries.append(dropped(accident, p.database, p.collection))
    elif p.accident == "emptied":
        entries.append(oplog_entry(accident, "c", "admin.$cmd", {"applyOps": [
            {"op": "d", "ns": main, "o": {"_id": key}} for key in left]}))
    else:
        entries += [updated(Timestamp(moment, accident.inc + i), main, key, {"state": "cancelled"})
                    for i, key in enumerate(left)]
    for _ in range(4):
        moment += rng.randrange(60, 600)
        add_visit(Timestamp(moment, 1))
    return SimpleNamespace(dump=dump, entries=entries, accident=accident, final=final,
                           steady=sorted(set(range(1, 41)) - touched))


# ---------------------------------------------------------------------------
# the bonus `delayed`
# ---------------------------------------------------------------------------


def repairs(d: Data) -> tuple:
    """``(documents of the start, documents that come after the accident)``."""
    p, rng = d.part("delayed"), d.rng("delayed")
    shops = [p.shop, *rng.sample([s for s in STORES if s != p.shop], 3)]

    def one(number, shop):
        return {"_id": number, "shop": shop, "customer": " ".join(_person(rng)), "amount": money(rng, 5, 300),
                "day": datetime(2026, 10, 1) + timedelta(days=rng.randrange(25))}

    before = [one(i, shops[i % 4]) for i in range(1, 81)]
    return before, [one(i, shops[1 + i % 3]) for i in range(81, 88)]


# ---------------------------------------------------------------------------
# the given servers
# ---------------------------------------------------------------------------


def sharding_options(role: str, name: str) -> dict:
    return merged(replica_options(name), {"sharding": {"clusterRole": role}})


def given_options(d: Data) -> dict:
    """``{machine: the options of its server}`` for the machines of :data:`GIVEN`."""
    replica = {"hub": "hub", "ops1": "ops", "ops2": "ops", "arc1": "archive", "late": "archive"}
    options = {m: mongod_options(m, more=replica_options(name)) for m, name in replica.items()}
    options["shard1"] = mongod_options("shard1", more=sharding_options("configsvr", "config"))
    options["shard2"] = mongod_options("shard2", more=sharding_options("shardsvr", d.part("sharding").shard))
    for m in ("vault", "tls1"):
        options[m] = mongod_options(m, more={"security": {"authorization": "enabled"}})
    return options


KEY_OF = {"hub": "hub", "ops1": "ops", "ops2": "ops", "arc1": "archive", "late": "archive", "shard1": "cluster",
          "shard2": "cluster", "router": "cluster"}


def archive_options(d: Data, fault: str = '') -> dict:
    options = mongod_options("ops2", port=ARCHIVE_PORT, data=ARCHIVE_DIR, log=ARCHIVE_LOG,
                             cache=0.1 if fault == "cache" else 0.25, more={"security": {"authorization": "enabled"}})
    if fault == "address":
        options["net"]["bindIp"] += f",{d.old_address}"
    return options


def ops2_options(d: Data, fault: str = '') -> dict:
    options = given_options(d)["ops2"]
    if fault == "bind":
        options["net"]["bindIp"] = "localhost"
    return options


ROUTER_OPTIONS = {
    "sharding": {"configDB": f"config/shard1:{PORT}"},
    "systemLog": {"destination": "file", "logAppend": True, "path": "/var/log/mongodb/mongos.log"},
    "net": {"port": PORT, "bindIp": "localhost,router"}, "security": {"keyFile": KEY_FILE},
}


def hub_setup(d: Data) -> Setup:
    """The database of the company: the accounts of the parts, the documents of parts 3, 4 and 5."""
    setup = Setup().initiate("hub", f"hub:{PORT}").first_account("grader", d.grader_password)
    for part in ("documents", "aggregation", "indexes", "programs", "streams"):
        p = d.part(part)
        setup.account(p.database, p.user, p.password, ["readWrite", "dbAdmin"])
    # the trials of the programs, run from desk: a database each, and for those of part 5 the right to end a transaction
    # left open.  It ends every session of the account: the program of the bonus, at work at the same time, has another
    setup.command("admin", {"createRole": "endSessions", "roles": [], "privileges": [
        {"resource": {"cluster": True}, "actions": ["killAnySession"]}]})
    setup.account("admin", "trial-programs", d.trial_password, ["endSessions", ("dbOwner", "trial_programs")])
    setup.account("admin", "trial-streams", d.trial_password, [("dbOwner", "trial_streams")])
    a, i, g, s = d.part("aggregation"), d.part("indexes"), d.part("programs"), d.part("streams")
    for name, documents in shop_data(d).items():
        setup.insert(a.database, name, documents)
    setup.generate(i.database, i.collection, QUEUE, queue_fields())
    setup.index(i.database, i.collection, {i.redundant: 1}).index(i.database, i.collection, {i.redundant: 1, i.second: -1})
    setup.generate(i.database, i.sessions, 2000, {"user": {"$concat": ["user-", {"$toString": {"$mod": ["$i", 90]}}]},
                                                  "seen": {"$subtract": ["$$NOW", {"$multiply": ["$i", 25 * 60000]}]}})
    setup.insert(g.database, "events", [{"_id": key, "title": text, "left": left, "bookings": []} for key, text, left in (
        ("concert", "Concert on the square", 12), ("theater", "An evening at the theater", 40), ("tour", "Night tour", 3))])
    setup.insert(g.database, "accounts", [{"_id": name, "points": points} for name, points in (
        ("ana", 250), ("ben", 40), ("company", 5000))])
    setup.command(g.database, {"create": "movements", "validator": {"amount": {"$lte": g.most}}})
    setup.command(s.database, {"create": "orders"})
    return setup


def sales_index(fault: str = '') -> dict:
    return {"key": {"shop": 1, "day": -1}, "name": "shop_1_day_-1", **({"collation": CASELESS} if fault == "collation" else {})}


def ops_setup(d: Data) -> Setup:
    """The set of the tickets, in order: the faults come after (:func:`fault_setup`)."""
    t = d.part("tickets")
    setup = (Setup().initiate("ops", {"host": f"ops1:{PORT}"}, {"host": f"ops2:{PORT}", "priority": 0, "votes": 0})
             .first_account(*d.account))
    setup.account(t.access_database, t.access, t.access_password, ["readWrite"])
    setup.account(t.slow_database, t.slow, t.slow_password, ["read"])
    setup.insert(t.access_database, "counters", [{"_id": "settings", "opens": "08:00", "closes": "19:00"}])
    setup.insert(t.private_database, t.private, [{"_id": name, "amount": 2100 + 37 * i} for i, name in enumerate(PEOPLE[:6])])
    p = {"$mod": [{"$multiply": ["$i", 7919]}, 300007]}
    setup.generate(t.slow_database, t.sales, SALES, {
        "shop": {"$concat": ["shop-", {"$toString": {"$mod": ["$i", 500]}}]},
        "day": {"$add": [datetime(2025, 1, 1), {"$multiply": [p, 2 * 60000]}]}, "amount": {"$mod": [p, 97]}})
    if d.faults["slow"] != "missing":
        setup.command(t.slow_database, {"createIndexes": t.sales, "indexes": [sales_index(d.faults["slow"])]})
    if d.faults["slow"] == "hidden":
        setup.command(t.slow_database, {"collMod": t.sales, "index": {"name": "shop_1_day_-1", "hidden": True}})
    return setup.wait_member(f"ops2:{PORT}")


def fault_setup(d: Data) -> Setup:
    """The faults that are in the servers, not in a file."""
    t, setup = d.part("tickets"), Setup().sign_in(*d.account)
    if d.faults["access"] == "password":
        setup.command(t.access_database, {"updateUser": t.access, "pwd": t.wrong_password})
    if d.faults["access"] == "role":
        setup.command(t.access_database, {"updateUser": t.access, "roles": [{"role": "read", "db": t.access_database}]})
    if d.faults["follow"] == "delay":
        setup.command("admin", {"replSetReconfig": {"_id": "ops", "version": 2, "members": [
            {"_id": 0, "host": f"ops1:{PORT}"},
            {"_id": 1, "host": f"ops2:{PORT}", "priority": 0, "votes": 0, "secondaryDelaySecs": 36000}]}, "force": True})
    return setup


def access_uri(d: Data, fault: str = '') -> str:
    t = d.part("tickets")
    source = {"authSource": "admin"} if fault == "source" else {}
    return mongo_uri("ops1", t.access, t.access_password, t.access_database, directConnection=True, **source)


def given_apps(d: Data) -> dict:
    """``{application: its settings}``, on ``ops1``."""
    t = d.part("tickets")
    return {
        t.access: {"role": "till", "uri": access_uri(d, d.faults["access"]), "database": t.access_database,
                   "collection": "counters", "every": 2},
        t.slow: {"role": "search", "uri": mongo_uri("ops1", t.slow, t.slow_password, t.slow_database, directConnection=True),
                 "database": t.slow_database, "collection": t.sales, "shop": f"shop-{t.shops[0]}",
                 "limit_ms": t.limit_ms, "every": 2},
    }


# ---------------------------------------------------------------------------
# the reference solutions: the text of the last hint, of the solution and of the state
# ---------------------------------------------------------------------------


def _heredoc(command: str, text: str) -> list:
    return [f"{command} <<'EOF'"] + text.rstrip("\n").split("\n") + ["EOF"]


def shell(uri: str, *statements: str) -> list:
    """``mongosh`` on *uri*, the statements on its standard input."""
    return _heredoc(f"mongosh --quiet '{uri}'", "\n".join(statements))


def until(condition: str) -> str:
    return f"until {condition} >/dev/null 2>&1; do sleep 1; done"


def create_account(user: str, password: str, *roles) -> str:
    return f"db.createUser({js({'user': user, 'pwd': password, 'roles': list(roles)})})"


def write_config(options: dict, path: str = CONFIG_FILE) -> list:
    return _heredoc(f"cat > {path}", yaml_text(options))


def server_options(p) -> dict:
    return mongod_options("db1", port=p.port, cache=p.cache, more={
        "security": {"authorization": "enabled"}, "operationProfiling": {"slowOpThresholdMs": p.slow}})


def sol_server(d: Data) -> list:
    p = d.part("server")
    role = {"role": p.role, "privileges": [{"resource": {"db": p.database, "collection": p.collection},
                                            "actions": ["find"]}], "roles": []}
    return [
        *write_config(server_options(p)),
        "systemctl enable --now mongod",
        until(f"mongosh --quiet --port {p.port} --eval 1"),
        *shell(f"mongodb://localhost:{p.port}/admin", create_account(p.admin, p.admin_password, "root")),
        *shell(mongo_uri(f"localhost:{p.port}", p.admin, p.admin_password, p.database, authSource="admin"),
               create_account(p.app, p.app_password, "readWrite"),
               f"db.createRole({js(role)})",
               create_account(p.reader, p.reader_password, p.role)),
    ]


IMPORT_FIELDS = ("ref.string(),name.string(),brand.string(),price.decimal(),stock.int32(),added.date(2006-01-02),"
                 "tags.string()")


def sol_documents(d: Data) -> list:
    p = d.part("documents")
    uri = d.hub_uri("documents")
    return [
        f"cd {DOCUMENTS_DIR}",
        f"uri='{uri}'",
        "tail -n +2 products.csv | mongoimport --uri \"$uri\" --collection products --type csv \\",
        "  --columnsHaveTypes --ignoreBlanks \\",
        f"  --fields '{IMPORT_FIELDS}'",
        "mongoimport --uri \"$uri\" --collection customers --jsonArray customers.json",
        *_heredoc("mongosh --quiet \"$uri\"", "\n".join([
            'db.products.updateMany({ tags: { $type: "string" } }, [{ $set: { tags: { $split: ["$tags", ";"] } } }])',
            "db.customers.updateMany({}, [",
            '  { $set: { since: { $dateFromString: { dateString: "$since" } }, email: { $toLower: "$mail" } } },',
            '  { $unset: "mail" }',
            "])",
            f'db.customers.updateMany({{}}, {{ $set: {{ "phones.$[p].kind": "{p.right_kind}" }} }},',
            f'  {{ arrayFilters: [{{ "p.kind": "{p.wrong_kind}" }}] }})',
            "db.products.createIndex({ ref: 1 }, { unique: true })",
            f"db.runCommand({js({'collMod': 'products', 'validator': product_schema(p)})})",
        ])),
    ]


def view_pipelines(p) -> dict:
    """``{view: (collection, pipeline)}``."""
    return {
        p.customers: ("orders", [
            {"$match": {"status": p.status}},
            {"$group": {"_id": "$customer", "orders": {"$sum": 1}, "total": {"$sum": "$amount"}}},
            {"$match": {"total": {"$gte": Decimal(p.least)}}}]),
        p.categories: ("orders", [
            {"$match": {"status": p.status}},
            {"$unwind": "$lines"},
            {"$lookup": {"from": "products", "localField": "lines.ref", "foreignField": "ref", "as": "product"}},
            {"$unwind": "$product"},
            {"$group": {"_id": "$product.category", "quantity": {"$sum": "$lines.qty"},
                        "revenue": {"$sum": {"$multiply": ["$lines.qty", "$lines.price"]}}}}]),
        p.running: ("takings", [
            {"$setWindowFields": {"partitionBy": "$store", "sortBy": {"day": 1}, "output": {
                "total": {"$sum": "$amount", "window": {"documents": ["unbounded", "current"]}},
                "average": {"$avg": "$amount", "window": {"range": [-(p.days - 1), 0], "unit": "day"}}}}}]),
    }


def sol_aggregation(d: Data) -> list:
    p = d.part("aggregation")
    return shell(d.hub_uri("aggregation"), *(
        f'db.createView("{view}", "{collection}", {js(pipeline)})'
        for view, (collection, pipeline) in view_pipelines(p).items()))


def sol_indexes(d: Data) -> list:
    p = d.part("indexes")
    c, s = p.collection, p.sessions
    return shell(
        d.hub_uri("indexes"),
        f"db.{c}.createIndex({{ agent: 1, opened: -1, priority: 1 }})",
        f'db.{c}.createIndex({{ opened: -1 }}, {{ partialFilterExpression: {{ state: "open" }} }})',
        f"db.{c}.createIndex({{ tags: 1, opened: 1 }})",
        f"db.{c}.createIndex({{ mail: 1 }}, {{ collation: {js(CASELESS)} }})",
        f"db.{s}.createIndex({{ seen: 1 }}, {{ expireAfterSeconds: {p.days} * 86400 }})",
        f'db.{c}.dropIndex("{p.redundant}_1")')


def sol_recovery(d: Data, limit: str = '') -> list:
    limit = limit or str(recovery_story(d).accident)
    return [
        f"cp -r {BACKUP_DIR}/dump /root/restore",
        f"cp {BACKUP_DIR}/oplog.rs.bson /root/restore/oplog.bson",
        f"mongorestore --uri '{d.operator_uri('localhost')}' --oplogReplay \\",
        f"  --oplogLimit {limit} /root/restore",
    ]


def replica_config(p) -> dict:
    return {"_id": p.name, "members": [
        {"_id": i, "host": f"{m}:{PORT}", **({"priority": 2} if m == p.preferred else {"priority": 0} if m == p.never else {})}
        for i, m in enumerate(MEMBERS)]}


def sol_replica(d: Data) -> list:
    """``[(machine, lines)]``, in this order: the preferred member last, it starts the set."""
    p = d.part("replica")
    parts = []
    for m in sorted(MEMBERS, key=lambda m: m == p.preferred):
        parts.append((m, [
            f"echo '{d.keys['replica']}' > {KEY_FILE}",
            f"chown mongodb:mongodb {KEY_FILE}",
            f"chmod 400 {KEY_FILE}",
            *write_config(mongod_options(m, more=replica_options(p.name))),
            "systemctl enable --now mongod",
        ]))
    parts.append((p.preferred, [
        *(until(f"mongosh --quiet mongodb://{m}/ --eval 1") for m in MEMBERS),
        *shell("mongodb://localhost/admin",
               f"rs.initiate({js(replica_config(p))})",
               "while (!db.hello().isWritablePrimary) sleep(500)",
               create_account(d.operator, d.operator_password, "root")),
        *shell(mongo_uri("localhost", *d.account, p.database, authSource="admin"),
               create_account(p.app, p.app_password, "readWrite")),
    ]))
    return parts


def ticket_fix(d: Data, ticket: str) -> tuple:
    """``(machine, commands)`` that repair one ticket."""
    t, fault = d.part("tickets"), d.faults[ticket]
    restart = f"systemctl restart {ARCHIVE_UNIT}"
    index = f'db.{t.sales}.createIndex({{ shop: 1, day: -1 }})'
    app = f"systemctl restart {APP_UNIT}{t.access}"

    def on_ops1(database, *statements):
        return shell(d.operator_uri("localhost") if database is None else
                     mongo_uri("localhost", *d.account, database, authSource="admin"), *statements)

    return {
        "owner": ("ops2", [f"chown -R mongodb:mongodb {ARCHIVE_DIR}", restart]),
        "address": ("ops2", [f"sed -i 's/,{d.old_address}//' {ARCHIVE_CONFIG}", restart]),
        "cache": ("ops2", [f"sed -i 's/cacheSizeGB: 0.1/cacheSizeGB: 0.25/' {ARCHIVE_CONFIG}", restart]),
        "password": ("ops1", on_ops1(t.access_database, f'db.changeUserPassword("{t.access}", "{t.access_password}")')),
        "source": ("ops1", [f"sed -i 's/&authSource=admin//' {APPS_DIR}/{t.access}.ini", app]),
        "role": ("ops1", on_ops1(t.access_database, f'db.grantRolesToUser("{t.access}", ["readWrite"])')),
        "missing": ("ops1", on_ops1(t.slow_database, index)),
        "hidden": ("ops1", on_ops1(t.slow_database, f'db.{t.sales}.unhideIndex("shop_1_day_-1")')),
        "collation": ("ops1", on_ops1(t.slow_database, f'db.{t.sales}.dropIndex("shop_1_day_-1")', index)),
        "key": ("ops2", [f"echo '{d.keys['ops']}' > {KEY_FILE}", "systemctl restart mongod"]),
        "bind": ("ops2", [f"sed -i 's/bindIp: localhost$/bindIp: localhost,ops2/' {CONFIG_FILE}", "systemctl restart mongod"]),
        "delay": ("ops1", on_ops1(None, "const c = rs.conf()", "c.members[1].secondaryDelaySecs = 0", "rs.reconfig(c)")),
    }[fault]


def sol_tickets(d: Data, machine: str) -> list:
    return [line for ticket in TICKETS for m, lines in [ticket_fix(d, ticket)] if m == machine for line in lines]


def sharded_name(p) -> str:
    return f"{p.database}.{p.collection}"


def sol_sharding(d: Data) -> list:
    p = d.part("sharding")
    name, (first, second, _) = sharded_name(p), p.regions
    statements = [
        f'sh.addShard("{p.shard}/shard2:{PORT}")',
        f'sh.addShardToZone("config", "{first}")',
        f'sh.addShardToZone("{p.shard}", "{second}")',
        *(f'sh.updateZoneKeyRange("{name}", {{ region: "{r}", device: MinKey() }}, {{ region: "{r}", device: MaxKey() }}, "{r}")'
          for r in (first, second)),
        f'db.getSiblingDB("{p.database}").{p.collection}.createIndex({{ region: 1, device: 1 }})',
        f'sh.shardCollection("{name}", {{ region: 1, device: 1 }})',
    ]
    return [*shell(d.operator_uri("localhost"), *statements)]


def sol_tls(d: Data) -> list:
    p = d.part("tls")
    options = merged(given_options(d)["tls1"], {"net": {"tls": {
        "mode": "requireTLS", "certificateKeyFile": "/etc/mongod.pem", "CAFile": "/etc/mongod-ca.crt",
        "allowConnectionsWithoutCertificates": True}}})
    return [
        *shell(d.operator_uri("localhost"),
               'db.getSiblingDB("$external").runCommand(' + js({
                   "createUser": f"CN={p.client}", "roles": [{"role": "read", "db": p.database}]}) + ")"),
        f"cat {GIVEN_TLS}/server.crt {GIVEN_TLS}/server.key > /etc/mongod.pem",
        f"cp {GIVEN_TLS}/ca.crt /etc/mongod-ca.crt",
        "chown mongodb:mongodb /etc/mongod.pem",
        "chmod 400 /etc/mongod.pem",
        *write_config(options),
        "systemctl restart mongod",
    ]


def sol_delayed(d: Data) -> list:
    p = d.part("delayed")
    member = {"host": f"late:{PORT}", "priority": 0, "votes": 0, "hidden": True, "secondaryDelaySecs": p.hours * 3600}
    late = d.operator_uri("late", authSource="admin", directConnection=True)
    return [
        *shell(d.operator_uri("localhost"), f"rs.add({js(member)})",
               'while (!rs.status().members.some(m => m.name.startsWith("late") && m.stateStr == "SECONDARY")) sleep(500)'),
        "accident",
        f"mongoexport --uri '{late}' --db {p.database} --collection {p.collection} \\",
        f"  --query '{{ \"shop\": \"{p.shop}\" }}' --jsonFormat canonical --out /root/back.json",
        f"mongoimport --uri '{d.operator_uri('localhost', authSource='admin')}' --db {p.database} \\",
        f"  --collection {p.collection} /root/back.json",
    ]


def _script(lines) -> str:
    return "\n".join(lines)


def _code(lines, lang: str = '') -> str:
    text = _script(lines) if isinstance(lines, (list, tuple)) else lines
    return f"\n```{lang}\n{text.rstrip(chr(10))}\n```\n"


def _after_connection(program: str) -> str:
    """A program without its first lines, those of the skeleton."""
    return program.split("client, database = connect()\n", 1)[1].strip("\n")


def _queue_calls(p, queries: dict) -> str:
    """The four queries of part 4, as one types them."""
    lines = []
    for number, query in enumerate(queries.values(), 1):
        call = f"db.{p.collection}.find({js(query['filter'])})"
        for name in ("sort", "limit", "collation"):
            if name in query:
                call += f".{name}({js(query[name])})"
        lines += [f"// {number}", call]
    return "\n".join(lines)


def _by_machine(parts) -> TranslatedText:
    """One code block per machine, in the order of *parts*: ``[(machine, lines)]`` (for ``_by_language()``)."""
    return TranslatedText({lang: "\n".join(f"`{machine}`{colon}\n{_code(lines)}" for machine, lines in parts)
                           for lang, colon in (("en", ":"), ("fr", " :"))})


# ---------------------------------------------------------------------------
# what the evaluation asks its client
# ---------------------------------------------------------------------------


PRODUCT_FIELDS = ("name", "brand", "price", "stock", "added", "tags")
CUSTOMER_FIELDS = ("name", "email", "since", "phones")


def sharding_queries(p) -> dict:
    first, second, _ = p.regions
    return {"device": {"region": second, "device": f"dev-{p.devices[1]:04d}"}, "first": {"region": first},
            "second": {"region": second}}


def probe_specification(d: Data) -> dict:
    """Every part but the programs that run on ``desk`` (:func:`desk_specification`)."""
    s, c, a, i, r, m, t, h, x, y = (d.part(n) for n in (
        "server", "documents", "aggregation", "indexes", "recovery", "replica", "tickets", "sharding", "tls", "delayed"))
    hub = {"host": "hub", "account": ["grader", d.grader_password]}
    return {
        "server": {"host": "db1", "port": s.port, "database": s.database, "collection": s.collection, "other": s.other,
                   "admin": [s.admin, s.admin_password], "app": [s.app, s.app_password],
                   "reader": [s.reader, s.reader_password]},
        "documents": {**hub, "database": c.database, "target": "products", "collections": {
            "products": {"key": "ref", "fields": list(PRODUCT_FIELDS)},
            "customers": {"key": "code", "fields": list(CUSTOMER_FIELDS)}},
            "trials": {name: ejson(document) for name, document in product_trials(d).items()}},
        "aggregation": {**hub, "database": a.database, "hidden": HIDDEN_FILE, "views": [a.customers, a.categories, a.running]},
        "indexes": {**hub, "database": i.database, "collection": i.collection, "listed": [i.collection, i.sessions],
                    "queries": ejson(queue_queries(i))},
        "recovery": {"host": "vault", "account": d.account, "database": r.database, "collections": [r.collection, r.second],
                     "steady": recovery_story(d).steady},
        "replica": {"name": m.name, "hosts": list(MEMBERS), "account": d.account, "app": [m.database, m.app, m.app_password]},
        "tickets": {
            "start": {"host": "ops2", "port": ARCHIVE_PORT, "account": d.account, "database": t.archive,
                      "collection": t.archive_collection},
            "access": {"host": "ops1", "app": [t.access_database, t.access, t.access_password], "operator": d.account,
                       "other": t.private_database, "private": t.private},
            "slow": {"host": "ops1", "account": d.account, "database": t.slow_database, "collection": t.sales,
                     "query": {"filter": {"shop": f"shop-{t.shops[1]}"}, "sort": {"day": -1}, "limit": 20}},
            "follow": {"host": "ops1", "member": "ops2", "account": d.account, "database": t.slow_database}},
        "sharding": {"host": "router", "account": d.account, "database": h.database, "collection": h.collection,
                     "queries": sharding_queries(h)},
        "tls": {"host": "tls1", "account": d.account, "database": x.database, "collection": x.collection,
                "directory": PROBE_TLS},
        "delayed": {"host": "arc1", "account": d.account, "database": y.database, "collection": y.collection},
    }


def desk_specification(d: Data) -> dict:
    def trial(part, directory):
        return {"host": "hub", "account": [f"trial-{part}", d.trial_password], "module": MODULE_COPY,
                "directory": directory, "database": f"trial_{part}"}
    return {"programs": {**trial("programs", PROGRAMS_DIR), "most": d.part("programs").most},
            "streams": trial("streams", STREAMS_DIR)}


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "desk": {"image": IMAGE, "color": "lightblue"},
        "hub": {**INIT, "color": "orange", "allow_connection": False},
        "db1": {**INIT, "color": "lightgreen"},
        "vault": {**INIT, "color": "lightgreen"},
        "rs1": {**INIT, "color": "lightyellow"},
        "rs2": {**INIT, "color": "lightyellow"},
        "rs3": {**INIT, "color": "lightyellow"},
        "ops1": {**INIT, "color": "lightgreen"},
        "ops2": {**INIT, "color": "lightgreen"},
        "router": {**INIT, "color": "lightgrey"},
        "shard1": {**INIT, "color": "lightgrey"},
        "shard2": {**INIT, "color": "lightgrey"},
        "tls1": {**INIT, "color": "lightgrey"},
        "arc1": {**INIT, "color": "lightgrey"},
        "late": {**INIT, "color": "lightgrey"},
        "probe": {"image": IMAGE, "hidden": True, "allow_connection": False},
    }
    _machine_specs = {name: {**spec, "weight": WEIGHTS[name]} for name, spec in _machine_specs.items()}
    _network_specs = {"lan": {"mode": "switch", "color": "lightblue"}}
    _topology = {"lan": {m: 0 for m in MACHINES}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        self.net_config = {m: [([getattr(d.ips, m)], [])] for m in MACHINES}
        self.informations = self._informations()

    # -- the course ----------------------------------------------------------------------------

    def _informations(self):
        return (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("Documents instead of rows"), tag="why")
            + tr("""
A cinema keeps its films. In a relational database a film with three actors and two prizes is spread over four or five tables, and
each page of the site joins them again. A **document database** keeps the film in one piece:

```
{
  _id: ObjectId("66f0c0ffee0000000000a001"),
  title: "The Long Quay",
  year: 1987,
  actors: ["Mina Roth", "Paul Ader"],
  prizes: [ { name: "Silver Reel", year: 1988 }, { name: "Best Score", year: 1988 } ]
}
```

| relational | MongoDB |
|---|---|
| database | database |
| table | **collection** |
| row | **document**: fields, whose values may be lists and documents |
| column | field; two documents of a collection may have different fields |
| primary key | the field `_id`, unique, given by the server when you do not give it |
| join | documents nested in one another; else `$lookup` |
| table definition | none at first; a validation rule if you want one (section @@ref:rules@@) |

**What goes together is kept together.** The bookings of a screening are read with the screening: put them in it. The actors are shared by
hundreds of films and change by themselves: a collection of their own, and their `_id` in the film. A document is limited to 16 MB: a list
that grows for ever needs its own collection.

A change to **one** document is atomic: another program sees it before or after, never in the middle. This is the main reason for a good choice
of documents.

This course is about MongoDB 9.0. Its programs:

| program | role |
|---|---|
| `mongod` | the server |
| `mongos` | the router of a cluster (section @@ref:sharding@@) |
| `mongosh` | the shell: JavaScript, for people |
| `mongoimport`, `mongoexport` | CSV and JSON files |
| `mongodump`, `mongorestore`, `bsondump` | backups |
""")
            + info_subtitle(tr("The server and its shell"), tag="server")
            + tr("""
The configuration is `/etc/mongod.conf`, in YAML: levels are made with **two spaces**, never with tabs.

```
storage:
  dbPath: /var/lib/mongodb
  wiredTiger:
    engineConfig:
      cacheSizeGB: 1
systemLog:
  destination: file
  path: /var/log/mongodb/mongod.log
  logAppend: true
net:
  port: 27017
  bindIp: localhost,db.example.org
security:
  authorization: enabled
operationProfiling:
  slowOpThresholdMs: 200
```

- `bindIp`: the addresses, or names, where the server listens. The default is `localhost` only. An address the machine does not have stops the
  server.
- `cacheSizeGB`: the memory for the documents in use, at least 0.25. The default is half of the memory of the machine: too much when the
  machine does something else.
- `authorization`: **disabled by default**. Everybody who reaches the port may then do everything.
- `slowOpThresholdMs`: an operation that takes longer is written in the log, with its plan.

```
systemctl start mongod         # now
systemctl enable mongod        # at each start of the machine
systemctl status mongod
journalctl -u mongod
tail /var/log/mongodb/mongod.log
```

`systemctl start` comes back **before** the server is ready, and says nothing when it stops a second later: look at `status`. An error in the file
is told in the journal. What happens later is in the log, one JSON document per line; `"s"` is the severity (`I` information, `W` warning, `E`
error, `F` fatal):

```
grep -E '"s":"(E|F)"' /var/log/mongodb/mongod.log | tail -5
```

The files of `dbPath` belong to the account `mongodb`. A server started once by hand, as root, leaves files that the service cannot read any
more.

**The shell.** `mongosh` takes an address:

```
mongosh                                                     # localhost, port 27017
mongosh --port 27099
mongosh 'mongodb://mia:herPassword@db.example.org:27017/cinema'
```

Put the address between quotes: `&`, `?` and `$` mean something else to the shell of the system. In `mongosh`:

```
show dbs
use cinema                     // the database of the next commands; it is made by the first insertion
show collections
db.films.findOne()
db.getSiblingDB("other").news.countDocuments()
exit
```

A script goes on the standard input, or in `--eval`:

```
mongosh --quiet 'mongodb://db.example.org/cinema' --eval 'db.films.countDocuments()'
```
""")
            + info_subtitle(tr("Accounts and roles"), tag="accounts")
            + tr("""
**The first account.** With `authorization: enabled` and no account yet, a client on the machine itself, through `localhost`, may create **one**
account (the *localhost exception*). Make it an administrator:

```
use admin
db.createUser({ user: "root1", pwd: "aPassword", roles: ["root"] })
```

The door is then closed: sign in for the next ones.

**An account belongs to a database**, the one where it was created. This database is given again at each sign-in:

```
use cinema
db.createUser({ user: "mia", pwd: "herPassword", roles: ["readWrite"] })
```

| address | the account is looked for in |
|---|---|
| `mongodb://mia:herPassword@db/cinema` | `cinema`: the database of the address |
| `mongodb://root1:aPassword@db/` | `admin`: no database in the address |
| `mongodb://root1:aPassword@db/cinema?authSource=admin` | `admin`; and `db` is `cinema` |

A wrong password, a wrong account and a wrong database give the same answer: `Authentication failed.`

**The roles** say what an account may do. A role is given for a database: `"readWrite"` is the one of the current database, `{ role: "read", db:
"archive" }` another one.

| role | allows |
|---|---|
| `read` | to read all the collections of the database |
| `readWrite` | and to change the documents, to create collections and indexes |
| `dbAdmin` | indexes, validation rules, statistics; not the documents |
| `userAdmin` | the accounts of the database |
| `readAnyDatabase`, `readWriteAnyDatabase`, `clusterAdmin`, `root` | everywhere; in `admin` only |

**A role of your own** when these allow too much: a list of *privileges*, each one a resource (a database, a collection; an empty name means all of
them) and actions:

```
use cinema
db.createRole({
  role: "seePrices",
  privileges: [ { resource: { db: "cinema", collection: "prices" }, actions: ["find"] } ],
  roles: []
})
db.createUser({ user: "display", pwd: "itsPassword", roles: ["seePrices"] })
```

Other actions: `insert`, `update`, `remove`, `createIndex`, `listCollections`. Then:

```
db.getUsers()
db.getUser("mia")
db.changeUserPassword("mia", "anotherPassword")
db.grantRolesToUser("mia", [{ role: "read", db: "archive" }])
db.revokeRolesFromUser("mia", ["readWrite"])
db.dropUser("mia")
```

What an account may not do is answered with `not authorized on cinema to execute command`.
""")
            + info_subtitle(tr("Values have types"), tag="types")
            + tr("""
A document is stored in **BSON**, a binary JSON with more types. The type counts: `"12"`, `12` and `12.0` are not the same thing, a text is never
equal to a number, and dates kept as texts cannot be subtracted.

| type | name | in `mongosh` |
|---|---|---|
| text | `string` | `"abc"` |
| 32-bit integer | `int` | `12`, `Int32(12)` |
| 64-bit integer | `long` | `Long("12")` |
| floating point | `double` | `12.5`, `Double(12)` |
| decimal | `decimal` | `Decimal128("12.50")` |
| date | `date` | `ISODate("1999-12-31")`: an instant, in UTC |
| array, document | `array`, `object` | `[1, 2]`, `{ a: 1 }` |
| boolean, nothing | `bool`, `null` | `true`, `null` |

**An amount of money is a decimal.** In floating point, 0.1 + 0.2 is not 0.3.

To see and to look for types:

```
db.films.aggregate([ { $group: { _id: { $type: "$year" }, n: { $sum: 1 } } } ])
db.films.find({ year: { $type: "string" } })
```

A field that is absent and a field that is `null` are two things. `{ prizes: null }` finds both; `{ prizes: { $exists: false } }` only the first.
""")
            + info_subtitle(tr("Files: import and export"), tag="import")
            + tr("""
```
mongoimport --uri 'mongodb://mia:herPassword@db/cinema' --collection films --jsonArray films.json
```

`--jsonArray` is for a file that is one list; without it, one document per line. JSON knows neither dates nor decimals: they arrive as texts and as
doubles, unless the file is in *extended JSON*, `{ "$date": "1999-12-31T00:00:00Z" }`, `{ "$numberDecimal": "12.50" }`.

**A CSV file** has no types at all. With `--headerline`, `mongoimport` takes the names from the first line and guesses: what looks like a number
becomes one, a date stays a text, an empty cell gives an empty text. To decide yourself, name the fields **with their types**:

```
tail -n +2 halls.csv | mongoimport --uri 'mongodb://mia:herPassword@db/cinema' --collection halls \\
  --type csv --columnsHaveTypes --ignoreBlanks \\
  --fields 'name.string(),seats.int32(),rent.decimal(),opened.date(2006-01-02)'
```

- `tail -n +2` leaves the first line out: the names are now in `--fields`.
- `date(…)` shows the layout with a fixed day, the 2nd of January 2006, 15:04:05: `2006-01-02` is year-month-day, `02/01/2006` day/month/year.
- `--ignoreBlanks`: no field for an empty cell.
- A cell that is not of its type stops the import; `--parseGrace skipRow` goes on without it.
- `--drop` empties the collection first.

The other way, `mongoexport`; canonical JSON keeps every type:

```
mongoexport --uri 'mongodb://mia:herPassword@db/cinema' --collection halls \\
  --query '{ "seats": { "$gte": 200 } }' --jsonFormat canonical --out halls.json
```

In `--query` the names are between double quotes: it is JSON, not JavaScript.

The database is in the address, or in `--db`, not in both. An administrator, whose account is in `admin`, writes
`'mongodb://root1:aPassword@db/?authSource=admin' --db cinema`.
""")
            + info_subtitle(tr("Queries"), tag="queries")
            + tr("""
```
db.films.find({ year: 1987 })
db.films.find({ year: { $gte: 1980, $lt: 1990 }, actors: "Mina Roth" })
db.films.find({ "prizes.name": "Silver Reel" }, { title: 1, year: 1, _id: 0 })
db.films.find().sort({ year: -1, title: 1 }).limit(5)
db.films.countDocuments({ year: 1987 })
```

- Several conditions: all of them must hold. `$or: [ …, … ]` for one of them, `$in: [ … ]` for one of several values.
- `actors: "Mina Roth"` finds the films whose **list** holds this value.
- `"prizes.name"`, between quotes, goes into nested documents, those of a list too. When two conditions must hold for the **same** element, use
  `prizes: { $elemMatch: { name: "Silver Reel", year: 1988 } }`.
- The second argument chooses the fields.
""")
            + info_subtitle(tr("Changing documents"), tag="updates")
            + tr("""
```
db.films.insertOne({ title: "Salt", year: 2003 })
db.films.updateOne({ title: "Salt" }, { $set: { year: 2004 } })
db.films.updateMany({ year: { $lt: 1930 } }, { $set: { silent: true }, $unset: { rating: "" } })
db.films.replaceOne({ title: "Salt" }, { title: "Salt", year: 2004 }, { upsert: true })
db.films.deleteOne({ title: "Salt" })
```

`updateMany` answers with `matchedCount`, the documents found, and `modifiedCount`, those that changed. `upsert: true` inserts the document when
none is found.

| operator | does |
|---|---|
| `$set`, `$unset`, `$rename` | gives, takes away, renames a field |
| `$inc` | adds a number (negative too) |
| `$push`, `$addToSet`, `$pull` | adds to a list; adds if it is not there; takes out |

**An update that computes.** In these operators a value is fixed: `$set: { title: "$old" }` writes the text `$old`, dollar included. With a
**list** as second argument, the update is a small pipeline, and `"$old"` is the value of the field:

```
db.films.updateMany({}, [
  { $set: { key: { $toUpper: "$title" }, decade: { $subtract: ["$year", { $mod: ["$year", 10] }] } } },
  { $unset: "rating" }
])
```

Useful there: `$toLower`, `$toUpper`, `$concat`, `$split: ["$text", ","]` (a text cut into a list), `$dateFromString: { dateString: "$text" }`,
`$toDecimal`, `$toInt`, `$round`, `$ifNull`, `$cond`. A value that cannot be converted stops the update.

**The elements of a list.** `$[]` is every element; `$[name]` those that satisfy the filter of this name:

```
db.films.updateMany({}, { $set: { "prizes.$[p].country": "France" } },
  { arrayFilters: [ { "p.name": "Silver Reel" } ] })
```
""")
            + info_subtitle(tr("Rules on the documents"), tag="rules")
            + tr("""
A **validation rule** makes the server refuse the documents that do not follow it, whatever the program that writes them. It is written in *JSON
Schema*:

```
db.runCommand({ collMod: "halls", validator: { $jsonSchema: {
  bsonType: "object",
  required: ["name", "seats"],
  properties: {
    name:   { bsonType: "string", pattern: "^Hall [A-Z]$" },
    seats:  { bsonType: "int", minimum: 20, maximum: 1500 },
    rent:   { bsonType: ["decimal", "null"] },
    doors:  { bsonType: "array", items: { bsonType: "string" }, minItems: 1 }
  }
} } })
```

`collMod` is for a collection that exists; for a new one, `db.createCollection("halls", { validator: … })`.

- A field described in `properties` may be **absent**: only `required` asks for it.
- The other fields are accepted, unless `additionalProperties: false` (then describe `_id` too).
- `pattern` is a regular expression that may match in the middle of the text: `^` and `$` hold both ends.
- `minimum` and `maximum` are accepted values.

A refusal says `Document failed validation`, and `mongosh` shows which rule. The documents that were there **before** the rule are not checked.
They stay, and their next change is refused if they do not follow it. To find them:

```
db.halls.find({ $nor: [ { $jsonSchema: … } ] })
```

A rule looks at one document at a time. That a value is **not there twice** is the work of a unique index:

```
db.halls.createIndex({ name: 1 }, { unique: true })
```

Its refusal is `E11000 duplicate key error`. It cannot be created while there are duplicates.
""")
            + info_subtitle(tr("Aggregation"), tag="aggregation")
            + tr("""
A **pipeline** is a list of stages. The documents of the collection enter the first one; each stage gives its documents to the next.

```
db.tickets.aggregate([
  { $match: { kind: "evening" } },
  { $group: { _id: "$film", sold: { $sum: 1 }, income: { $sum: "$price" }, dearest: { $max: "$price" } } },
  { $match: { sold: { $gt: 1000 } } },
  { $sort: { income: -1 } }
])
```

`"$film"`, with a dollar, is the value of the field. A name on the left of `:` has none.

| stage | does |
|---|---|
| `$match` | keeps the documents that satisfy a query |
| `$group` | one document per value of `_id`; the other fields are computed: `$sum`, `$avg`, `$min`, `$max`, `$push`, `$addToSet` |
| `$project`, `$set`, `$unset` | chooses, computes, takes away fields |
| `$unwind` | one document per element of a list |
| `$lookup` | adds the documents of another collection |
| `$setWindowFields` | computes over the neighbours of a document |
| `$sort`, `$limit`, `$count` | |

`$sum: 1` counts, `$sum: "$price"` adds, `$sum: { $multiply: ["$price", "$seats"] }` adds a computed value. A `$match` **before** `$group` chooses the
documents that are counted, a `$match` **after** it chooses among the groups.

**`$unwind`.** A film with three actors gives three documents, the same ones except for `actors`:

```
db.films.aggregate([ { $unwind: "$actors" }, { $group: { _id: "$actors", films: { $sum: 1 } } } ])
```

**`$lookup`** is the join:

```
{ $lookup: { from: "halls", localField: "hall", foreignField: "name", as: "place" } }
```

`place` is a **list**: empty when nothing matches. `{ $unwind: "$place" }` makes it a document; then `"$place.seats"` is a value.

**Windows.** `$group` replaces the documents, `$setWindowFields` keeps them all and adds fields computed over a window:

```
{ $setWindowFields: {
    partitionBy: "$sensor",                 // each sensor by itself
    sortBy: { at: 1 },
    output: {
      count: { $sum: 1, window: { documents: ["unbounded", "current"] } },
      warmest: { $max: "$degrees", window: { range: [-23, 0], unit: "hour" } }
} } }
```

`documents` counts documents: `["unbounded", "current"]` goes from the first one to this one, `[-1, 1]` takes the neighbours. `range` with a `unit`
measures time on the field of `sortBy`: `[-23, 0]` goes from 23 hours before to now, whether there are two measures or fifty in it. When
measures are missing, only the second form is right.
""")
            + info_subtitle(tr("Views"), tag="views")
            + tr("""
A pipeline that has a name and is read like a collection:

```
db.createView("popular", "tickets", [
  { $group: { _id: "$film", sold: { $sum: 1 } } },
  { $match: { sold: { $gt: 1000 } } }
])
db.popular.find().sort({ sold: -1 })
```

Nothing is stored: the pipeline runs at each reading, on the documents of that moment. `db.getCollectionInfos({ name: "popular" })` shows it,
`db.popular.drop()` removes the view and no document. To change it, drop it and create it again.
""")
            + info_subtitle(tr("Indexes"), tag="indexes")
            + tr("""
Without an index the server reads the whole collection for each query. An **index** is a sorted list of the values of some fields, with the place of
each document. There is always one on `_id`.

```
db.tickets.createIndex({ film: 1, sold: -1, price: 1 })
db.tickets.getIndexes()
db.tickets.dropIndex("film_1_sold_-1_price_1")
```

`1` is ascending, `-1` descending. The name is made of the fields.

**The order of the fields.** Think of a phone book, sorted by name, then by first name: good for a name, good for a name and a first name, useless
for a first name alone. An index on `(a, b, c)` therefore serves queries on `a`, on `a, b` and on `a, b, c`; an index on `a` alone next to it brings
nothing, and each insertion pays for it.

For a query with several conditions and a sort, the usual order is **E, S, R**:

1. **E**quality: the fields compared with one value;
2. **S**ort: the fields of the sort, in its directions (or all reversed);
3. **R**ange: the fields compared with `$gt`, `$lte`, `$ne`…

Behind the equality the entries are already in the order of the sort: the server reads them one after another and stops at the limit. With the range
before the sort, it must collect everything and sort it in memory. The range at the end still helps: the entries that do not match are thrown away
without reading their documents.

**An index on a list** (*multikey*) has one entry per element. Nothing special to write: `createIndex({ actors: 1, year: 1 })`.

**A partial index** holds only some documents: smaller, and cheaper to keep.

```
db.tickets.createIndex({ sold: 1 }, { partialFilterExpression: { refund: "asked" } })
```

A query uses it only when it asks for `refund: "asked"` itself: else the index might miss documents.

**A collation** says how texts are compared. With `strength: 2`, upper and lower case are equal:

```
db.people.createIndex({ city: 1 }, { collation: { locale: "en", strength: 2 } })
db.people.find({ city: "OSLO" }).collation({ locale: "en", strength: 2 })
```

The index and the query must have the **same** collation. A query without it does not use this index for a text.

**An index that deletes** (*TTL*), on a date: a document goes away when the date is older than the delay.

```
db.visits.createIndex({ at: 1 }, { expireAfterSeconds: 30 * 86400 })
```

A task of the server looks once a minute. The field must be a date: with a text, nothing ever goes away. To change the delay, use `collMod`; the
same index with another delay is refused.

**A hidden index** is kept up to date and never used: `db.tickets.hideIndex(NAME)` shows what would happen without it, `unhideIndex(NAME)` brings it
back at once.
""")
            + info_subtitle(tr("What the server does with a query"), tag="explain")
            + tr("""
```
db.tickets.find({ film: "Salt", price: { $gte: 9 } }).sort({ sold: -1 }).limit(10).explain("executionStats")
```

In `queryPlanner.winningPlan`, the stages, from the outside to the inside (`inputStage`):

| stage | means |
|---|---|
| `COLLSCAN` | reads the whole collection |
| `IXSCAN` | reads a part of an index: `indexName`, `indexBounds` |
| `FETCH` | takes the documents of these entries; `filter` is what is still checked on them |
| `SORT` | sorts in memory |
| `LIMIT`, `PROJECTION_…` | |

A very simple search by one value may show `EXPRESS_IXSCAN`: an index too.

In `executionStats`, three numbers to compare:

| number | |
|---|---|
| `nReturned` | the documents of the answer |
| `totalKeysExamined` | the entries of indexes that were read |
| `totalDocsExamined` | the documents that were read |

A good index gives three close numbers. 20 returned for 30,000 examined: the index does not help, or a condition is not in it. On a small
collection everything is fast: look at these numbers, not at the time.
""")
            + info_subtitle(tr("Python, and many programs at once"), tag="python")
            + tr("""
The driver is `pymongo`. The same words as in `mongosh`, spelled the Python way:

```
from pymongo import MongoClient
from pymongo.errors import DuplicateKeyError

client = MongoClient("mongodb://mia:herPassword@db/cinema")
database = client["cinema"]

film = database.films.find_one({"title": "Salt"})            # a dict, or None
for film in database.films.find({"year": {"$gte": 2000}}).sort("year", -1).limit(5):
    print(film["title"])

result = database.films.update_one({"_id": 12}, {"$inc": {"seen": 1}})
print(result.matched_count, result.modified_count)
```

**Reading, then writing, is a trap.** A hall has one free locker. Two programs read "1 free" at the same instant; both answer yes, and both write
"0 free". No error appears anywhere.

The remedy: **one** operation, that holds its own condition.

```
result = database.halls.update_one(
    {"_id": "A", "lockers": {"$gte": 1}},
    {"$inc": {"lockers": -1}, "$push": {"users": "mia"}})
if result.modified_count == 0:
    print("no locker left")
```

The server changes a document for one client at a time and checks the condition at that moment. The second program finds no document that
satisfies it: `modified_count` is 0, and nothing has changed. This works for everything that is in one document.
""")
            + info_subtitle(tr("Transactions"), tag="transactions")
            + tr("""
When several documents must change together, open a **transaction**: all its writes appear at once, or none. It needs a replica set, even one of a
single member.

```
def close_hall(session):
    database.halls.update_one({"_id": "A"}, {"$set": {"open": False}}, session=session)
    database.screenings.update_many({"hall": "A"}, {"$set": {"hall": "B"}}, session=session)
    if database.screenings.count_documents({"hall": "B"}, session=session) > 5:
        raise ValueError("too many screenings in hall B")

with client.start_session() as session:
    session.with_transaction(close_hall)
```

- **Every** operation has `session=session`. The one that has not is outside: done at once, and never undone.
- The function ends normally: the transaction is confirmed (*commit*). An exception comes out of it: everything is given up (*abort*), and the
  exception comes out of `with_transaction` too.
- A program that is killed, or a link that is cut, before the commit: the server gives the transaction up by itself.
- Two transactions change the same document: the second one gets `WriteConflict` at once. `with_transaction` then **calls your function again**.
  So the function does nothing else than its operations: no message, no counter of its own.

With `session.start_transaction()` alone you must do this loop yourself.

**What is a write worth?** The *write concern* says when the server answers: `w: 1`, the primary has it; `w: "majority"`, most of the members have it,
and it survives the loss of the primary (section @@ref:replica@@). `majority` is the default.
""")
            + info_subtitle(tr("Backups"), tag="backup")
            + tr("""
```
mongodump --uri 'mongodb://root1:aPassword@db/' --out /backup/monday
mongorestore --uri 'mongodb://root1:aPassword@db/' /backup/monday
```

A dump is one directory per database. In it, each collection has `NAME.bson`, its documents, and `NAME.metadata.json`, its options and its
**indexes**, built again by `mongorestore`. `bsondump FILE.bson` prints the documents, one per line.

- `mongorestore` **adds**: a document whose `_id` is already there is not replaced, and is told as a duplicate. `--drop` drops each collection of the
  dump first.
- `--nsInclude 'cinema.*'` for a part of the dump.
- With a database in the address, the account is looked for in it: add `?authSource=admin` for an administrator.

On a big database a dump lasts, and the documents change meanwhile. `--oplog` also records these changes, in a file `oplog.bson` at the top of the
dump; `mongorestore --oplogReplay` plays them at the end, and the result is the database as it was at the end of the dump.
""")
            + info_subtitle(tr("The oplog: back to a chosen moment"), tag="oplog")
            + tr("""
Each member of a replica set writes every change in a special collection, `oplog.rs` of the database `local`. The other members read it to do the
same. It has a fixed size: the oldest entries go away.

| field | content |
|---|---|
| `ts` | the *timestamp*: the seconds since 1970, and the rank `i` of the entry in that second |
| `op` | `i` insertion, `u` update, `d` deletion, `c` command, `n` nothing (a heartbeat) |
| `ns` | the database and the collection, `cinema.films`; `cinema.$cmd` for a command |
| `o` | the document, the change, or the command: `{ drop: "films" }` |
| `o2` | for an update, the `_id` of the document |

A command that changes many documents at once does not leave **one** entry with its text: it leaves the changes, document by document. A big deletion
is often packed in a command `applyOps`, a list of deletions; a big update gives a run of entries.

A dump **and** a copy of the oplog since that dump bring the database back to any moment between the two. `mongorestore` plays the oplog and stops
**before** a timestamp:

```
bsondump --quiet oplog.rs.bson | jq -c 'select(.op != "n") | [.ts, .op, .ns, .o]' | less

mongorestore --uri 'mongodb://root1:aPassword@db/' --oplogReplay --oplogLimit 1000000000:3 /backup/monday
```

Here the entries up to `1000000000:2` are played; `1000000000:3` and what follows are not. The replayed oplog is the file `oplog.bson` at the top of
the dump. `date -u -d @1000000000` says the hour of a number of seconds.

An entry says the **result** (`left` is now 7) and not the operation (`left` minus 1). It can be played twice without harm: a replay may start before the
end of the dump.
""")
            + info_subtitle(tr("Replica sets"), tag="replica")
            + tr("""
Several servers with the same documents. One is the **primary**: it takes the writes. The others, the **secondaries**, copy its oplog.

```
  programs ---- writes ----> [ PRIMARY ] ---- oplog ----> [ SECONDARY ]
                                  \\
                                   +--------- oplog ----> [ SECONDARY ]
```

When the primary disappears, the others elect a new one within about ten seconds. An election needs **more than half of the votes**: two out of
three. With two members, the one that stays alone cannot be elected; hence three.

On each member:

```
replication:
  replSetName: cinema-set
security:
  authorization: enabled
  keyFile: /etc/mongodb.key
```

The **key file** holds a secret, the same on all the members, by which they recognize each other (`openssl rand -base64 48` makes one). Only `mongodb` may
read it: owner `mongodb`, mode 400. Accounts in a replica set need a key file: `security.keyFile is required when authorization is enabled with replica
sets`.

Start all the servers. They wait. Then, on **one** of them, through `localhost`:

```
rs.initiate({ _id: "cinema-set", members: [
  { _id: 0, host: "m1.example.org:27017" },
  { _id: 1, host: "m2.example.org:27017" },
  { _id: 2, host: "m3.example.org:27017" }
] })
```

- `_id` is the name of the configuration file. The hosts are the names by which the **members and the programs** reach each other: never
  `localhost`.
- Only this member may already have documents: the others must be empty, they copy everything.
- After some seconds one of them is the primary. Create the first account there: like all the rest, it is copied.

```
rs.status()          // the state of each member, the last operation it has
rs.conf()            // the configuration
rs.printSecondaryReplicationInfo()
```

A program gives several members and the name of the set, and finds the primary by itself:
`mongodb://mia:herPassword@m1,m2,m3/cinema?replicaSet=cinema-set`. With `directConnection=true` it talks to the machine named and to no other: this is how
to look **at** a secondary, which refuses the writes (`not primary`).
""")
            + info_subtitle(tr("The role of each member"), tag="members")
            + tr("""
Options of a member, in `rs.initiate()`, `rs.add()` or `rs.reconfig()`:

| option | default | |
|---|---|---|
| `priority` | 1 | the member with the highest one becomes the primary as soon as it can; **0: never** |
| `votes` | 1 | 0 or 1. Without a vote, the priority must be 0 |
| `hidden` | false | the programs do not see it; priority 0 |
| `secondaryDelaySecs` | 0 | late on purpose (section @@ref:delayed@@); priority 0 |

To change them, on the primary:

```
c = rs.conf()
c.members[2].priority = 0.5
rs.reconfig(c)
rs.add({ host: "m4.example.org:27017", priority: 0, votes: 0 })
rs.remove("m4.example.org:27017")
```

A member with priority 0 and a vote still counts: it copies, it elects, it makes the majority of a write. This is good for a slow machine, or for one in
another town.
""")
            + info_subtitle(tr("When something does not work"), tag="diagnosis")
            + tr("""
**The server does not start.** `systemctl status`, then the last lines of its log, then the journal.

| message | cause |
|---|---|
| `Unrecognized option` | a misspelt name in the configuration file, or no space after a colon (journal) |
| `illegal map value`, `end of map not found` | a tab, or a line that does not start in the right column (journal) |
| `cacheSizeGB must be greater than or equal to 0.25` | a value it refuses (journal) |
| `Permission denied` on a file of `dbPath` | the owner of the files |
| `Cannot assign requested address` | an address of `bindIp` that this machine does not have |
| `Address already in use` | another server on this port |
| `permissions on … are too open` | the key file |

**An account is refused.** Two very different refusals:

- `Authentication failed.`: the account, the password, or the **database** where it is looked for. The log of the server says more: `UserNotFound`, and in
  which database, or `storedKey mismatch`, a wrong password.
- `not authorized on …`: the account is recognized, and has no right to do this. `db.getUser(NAME)` shows its roles.

**An application is slow.** Its query, then `explain()` (section @@ref:explain@@), then `getIndexes()`. An index may be there and not be used: it is
hidden, partial, has another collation, or its fields are in another order. The slow operations are in the log:

```
grep '"Slow query"' /var/log/mongodb/mongod.log | tail -1 | jq .attr
```

**A member does not follow.** `rs.status()` on the primary:

| what you see | look at |
|---|---|
| `(not reachable/healthy)`, and `Connection refused` in `lastHeartbeatMessage` | the server is stopped, or does not listen on this address |
| `(not reachable/healthy)`, and `Authentication failed` in the log | the key file; it is read when the server starts |
| `SECONDARY`, but an old `optimeDate` | the configuration of the member: `rs.conf()` |
| `RECOVERING` for ever | it was away longer than the oplog lasts: it must copy everything again |

Change **one** thing, look again. Turning `authorization` off or giving `root` to an application makes the message go away, and leaves the door open.
""")
            + info_subtitle(tr("Sharding: a collection on several servers"), tag="sharding")
            + tr("""
When a collection is too big, or written too much, for one server, it is **cut** into parts that several servers keep. Each part of the cluster, a
**shard**, is a replica set. Programs talk to a router, `mongos`, as they would to a server; it asks the shards concerned. The *configuration servers*
know what is where; one of the shards may do this work too.

```
                          +--> [ shard A ]   films from "A" to "K"
  program ---> [ mongos ]-+
                          +--> [ shard B ]   films from "K" to "Z"
```

```
sh.status()
sh.addShard("shard-b/m5.example.org:27017")            // SET/HOST:PORT
db.getSiblingDB("cinema").tickets.createIndex({ town: 1, buyer: 1 })
sh.shardCollection("cinema.tickets", { town: 1, buyer: 1 })
db.getSiblingDB("cinema").tickets.getShardDistribution()
```

The **shard key** says in which part a document goes. The collection is cut into *chunks*, ranges of the key, and a chunk is never cut inside **one** value
of the key. A good key:

- is in the queries that count: `{ town: "Oslo", buyer: "mia" }` or `{ town: "Oslo" }` then goes to the shards that have it; a query without the first field
  goes to **all** of them;
- has many values. With `{ kind: 1 }` and three kinds there are at most three chunks, and one may become enormous;
- does not only grow. With a date alone, all the new documents go to the last chunk, on one server.

A key of two fields often gives the first two at once. The index of the key must be there before a collection that has documents is sharded.

In `explain()`, `SINGLE_SHARD` says that one shard answers, `SHARD_MERGE` that several do.

**Zones** keep some ranges of the key on some shards: the documents of a country in this country, the old ones on slow disks.

```
sh.addShardToZone("shard-b", "nordic")
sh.updateZoneKeyRange("cinema.tickets", { town: "Oslo", buyer: MinKey() }, { town: "Oslo", buyer: MaxKey() }, "nordic")
```

The lower end is in the range, the upper end is not. `MinKey()` is before every value, `MaxKey()` after. A task of the cluster, the *balancer*, then moves the
chunks: some seconds here, hours for a big collection.
""")
            + info_subtitle(tr("TLS and certificates"), tag="tls")
            + tr("""
```
net:
  tls:
    mode: requireTLS
    certificateKeyFile: /etc/mongod.pem
    CAFile: /etc/mongod-ca.crt
```

- `mode`: `disabled`, `allowTLS`, `preferTLS`, `requireTLS`. The two in the middle accept both kinds of connections, for the time of a change.
- `certificateKeyFile`: the certificate **and** its private key, one after the other in one file, that only `mongodb` reads.
- `CAFile`: the authority that signed the certificates of the clients (and of the other members).

With a `CAFile`, the server asks every client for a certificate and cuts off those that have none. `allowConnectionsWithoutCertificates: true` lets them
in; they sign in with a password.

```
mongosh 'mongodb://mia:herPassword@db.example.org/cinema?tls=true&tlsCAFile=/etc/ca.crt'
```

The client checks the certificate of the server: its authority, its dates, and that it has the **name of the address**.

**To sign in with a certificate**, a program shows it instead of a password. Its account is kept in the database `$external`, and its name is the
*subject* of the certificate:

```
openssl x509 -in backup.pem -noout -subject -nameopt RFC2253

use $external
db.createUser({ user: "CN=backup.example.org,O=Cinema", roles: [ { role: "read", db: "cinema" } ] })
```

The address then has `authMechanism=MONGODB-X509&authSource=$external` and no account. A certificate of the right authority without an account is
refused: the certificate says **who** it is, the account says what it may do.
""")
            + info_subtitle(tr("Change streams"), tag="streams")
            + tr("""
A program that must react to each change does not have to ask again and again. It opens a **change stream** and waits; the server, a replica set, sends
the changes as they are confirmed by the majority.

```
with database.tickets.watch([{"$match": {"operationType": "update"}}]) as stream:
    for event in stream:
        print(event["operationType"], event["documentKey"], event["_id"])
```

| field of the event | |
|---|---|
| `operationType` | `insert`, `update`, `replace`, `delete`, … |
| `documentKey` | the `_id` of the document |
| `fullDocument` | the whole document (insertion, replacement) |
| `_id` | the **resume token**: the place of this event |

The stream starts now. To go on from where a program stopped, keep the last token somewhere safe and give it back: `watch(…, resume_after=token)`. The events
that follow it come first, those that happened meanwhile included, as long as the oplog still has them.

**Lost or twice.** A program does two things: its work for the event, and keeping the token. It may be killed between the two.

- Token first: the work is not done, and will never be. **Lost.**
- Work first: the event comes back, and the work is done again. **Twice.**

Choose the second, and make the work harmless when repeated: write with a **fixed `_id`** taken from the event, `replace_one({"_id": …}, …, upsert=True)`,
instead of adding one more document.
""")
            + info_subtitle(tr("A member that is late on purpose"), tag="delayed")
            + tr("""
Replication protects from a broken machine, not from a mistake: `deleteMany` with a wrong filter is on all the members within a second. A **delayed** member
applies the changes later, twelve hours here. As long as the delay has not passed, it still has the deleted documents.

```
rs.add({ host: "m4.example.org:27017", priority: 0, votes: 0, hidden: true, secondaryDelaySecs: 43200 })
```

- `priority: 0`, or a server in the past could become the primary; `hidden: true`, or programs would read old documents.
- `votes: 0`: a write that waits for the majority must not wait for this member. In a small set with a delayed voter, every such write blocks for the whole
  delay.

A member that joins first copies the documents as they are **now**; the delay is for the changes that follow.

After an accident, read this member directly (`directConnection=true`), export the documents that are missing, and import them on the primary. If the
accident is older, use the backup (section @@ref:oplog@@).
""")
        )

    # -- the states ------------------------------------------------------------------------------

    def hosts_content(self) -> str:
        d = self.data
        return "\n".join(["127.0.0.1 localhost"] + [
            f"{d.ip(m)} {m}.{d.domain} {m}" for m in MACHINES if m != "probe"]) + "\n"

    def _tool(self, machine: str, path: str, source: str, permissions: int = 0o700):
        self.file(machine, path, source, permissions=permissions)

    def _prepare(self, machine: str, setup: Setup, step: int):
        """The steps of ``lib/mongodb_setup.py`` on a server that runs since the step before."""
        self.file(machine, SETUP_FILE, setup.text(), permissions=0o600, step=step)
        self.cmd(machine, setup_cmd(SETUP_FILE), step=step, timeout=150)

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
            self.file(m, "/etc/hosts", self.hosts_content())
            self.file(m, "/etc/resolv.conf", "")
            if self._machine_specs[m].get("privileged"):
                self.cmd(m, WAIT_FOR_SYSTEMD_CMD, timeout=60)

        # -- the given servers: configuration, key, start (step 2); accounts and documents (step 3)
        for m, options in given_options(d).items():
            self.file(m, CONFIG_FILE, yaml_text(options))
            self.file(m, SETUP_PATH, setup_source(), permissions=0o700)
            self.cmd(m, "systemctl enable --now mongod >/dev/null 2>&1", step=2, timeout=60)
        for m, key in KEY_OF.items():
            self.file(m, KEY_FILE, d.keys[key] + "\n", permissions=0o400, owner="mongodb:mongodb")
        self._prepare("hub", hub_setup(d), 3)
        self._desk()
        self._vault()
        self._tickets()
        self._cluster()

        x, y = d.part("tls"), d.part("delayed")
        self._prepare("tls1", Setup().first_account(*d.account).insert(x.database, x.collection, [
            {"_id": i, "weight": 3 + i % 17, "to": store} for i, store in enumerate(STORES)]), 3)
        for name, text, mode in (("ca.crt", d.ca_cert, 0o644), ("server.crt", d.server[0], 0o644),
                                 ("server.key", d.server[1], 0o600)):
            self.file("tls1", f"{GIVEN_TLS}/{name}", text, permissions=mode)
        for who in ("client", "other"):
            self.file("tls1", f"{CLIENTS_DIR}/{d.names['tls'][who]}.pem", "".join(d.clients[who]), permissions=0o600)

        before, later = repairs(d)
        self._prepare("arc1", Setup().initiate("archive", f"arc1:{PORT}").first_account(*d.account)
                      .insert(y.database, y.collection, before), 3)
        self._tool("arc1", APP_PATH, app_source(), 0o755)
        self.file("arc1", f"{APPS_DIR}/accident.ini", app_config({
            "role": "accident", "uri": d.operator_uri("localhost", directConnection=True), "database": y.database,
            "collection": y.collection, "shop": y.shop, "later": f"{APPS_DIR}/later.json"}), permissions=0o600)
        self.file("arc1", f"{APPS_DIR}/later.json", json.dumps(ejson(later)) + "\n", permissions=0o600)
        self.file("arc1", ACCIDENT, f"#!/bin/sh\nexec python3 {APP_PATH} {APPS_DIR}/accident.ini\n", permissions=0o755)

        # -- probe: the client of the evaluation
        self._tool("probe", PROBE_PATH, probe_source())
        self.file("probe", HIDDEN_FILE, json.dumps(ejson(shop_data(d, hidden=True))) + "\n", permissions=0o600)
        self.file("probe", f"{PROBE_TLS}/ca.crt", d.ca_cert)
        for who, pair in d.clients.items():
            self.file("probe", f"{PROBE_TLS}/{who}.pem", "".join(pair), permissions=0o600)

    def _desk(self):
        """The files of parts 2 and 5 and of the bonus `streams`."""
        d = self.data
        self.file("desk", f"{DOCUMENTS_DIR}/products.csv", products_csv(d))
        self.file("desk", f"{DOCUMENTS_DIR}/customers.json",
                  "[\n" + ",\n".join(json.dumps(c, ensure_ascii=False) for c in customers(d)[0]) + "\n]\n")
        for part, directory, programs in (
                ("programs", PROGRAMS_DIR, {"reserve.py": RESERVE_SKELETON, "transfer.py": TRANSFER_SKELETON}),
                ("streams", STREAMS_DIR, {"follow.py": FOLLOW_SKELETON})):
            self.file("desk", f"{directory}/shop.py", SHOP_MODULE)
            self.file("desk", f"{directory}/shop.ini",
                      f"[mongodb]\nuri = {d.hub_uri(part)}\ndatabase = {d.part(part).database}\n", permissions=0o600)
            for name, text in programs.items():
                self.file("desk", f"{directory}/{name}", text, permissions=0o755)
        self.file("desk", MODULE_COPY, SHOP_MODULE)
        self._tool("desk", PROBE_PATH, probe_source())

    def _vault(self):
        """The dump of the night and the oplog of the day."""
        d = self.data
        r, story = d.part("recovery"), recovery_story(d)
        dump = f"{BACKUP_DIR}/dump/{r.database}"
        setup = Setup().first_account(*d.account)
        for name, documents in story.dump.items():
            setup.write_bson(f"{dump}/{name}.bson", documents)
            self.file("vault", f"{dump}/{name}.metadata.json", collection_metadata(name, [{"name" if name == r.collection
                                                                                          else "member": 1}]))
        self._prepare("vault", setup.write_bson(f"{BACKUP_DIR}/oplog.rs.bson", story.entries), 3)

    def _tickets(self):
        """The set and the second server in order, then the faults, then the applications."""
        d = self.data
        t, faults = d.part("tickets"), d.faults
        self.file("ops2", f"/etc/systemd/system/{ARCHIVE_UNIT}.service",
                  _server_unit("MongoDB, the server of the archives", f"/usr/bin/mongod --config {ARCHIVE_CONFIG}"))
        self.file("ops2", ARCHIVE_CONFIG, yaml_text(archive_options(d)))
        self.cmd("ops2", f"install -d -o mongodb -g mongodb {ARCHIVE_DIR}; systemctl daemon-reload; "
                         f"systemctl enable --now {ARCHIVE_UNIT} >/dev/null 2>&1", step=2, timeout=60)
        self._prepare("ops1", ops_setup(d), 3)
        self._prepare("ops2", Setup(f"mongodb://localhost:{ARCHIVE_PORT}/").first_account(*d.account).insert(
            t.archive, t.archive_collection, [{"_id": i, "shelf": f"{'ABCDEF'[i % 6]}{i % 23}", "year": 1990 + i % 30}
                                              for i in range(t.archive_count)]), 3)

        self._prepare("ops1", fault_setup(d), 4)
        self.file("ops2", ARCHIVE_CONFIG, yaml_text(archive_options(d, faults["start"])), step=4)
        wrong = {"owner": f"systemctl stop {ARCHIVE_UNIT}; chown -R root:root {ARCHIVE_DIR}; ",
                 }.get(faults["start"], "")
        self.cmd("ops2", f"{wrong}systemctl restart {ARCHIVE_UNIT}; true", step=4, timeout=60)
        if faults["follow"] == "key":
            self.file("ops2", KEY_FILE, d.keys["other"] + "\n", permissions=0o400, owner="mongodb:mongodb", step=4)
        self.file("ops2", CONFIG_FILE, yaml_text(ops2_options(d, faults["follow"])), step=4)
        if faults["follow"] in ("key", "bind"):
            self.cmd("ops2", "systemctl restart mongod", step=4, timeout=60)

        self._tool("ops1", APP_PATH, app_source(), 0o755)
        self.file("ops1", f"/etc/systemd/system/{APP_UNIT}.service", UNIT_TEXT)
        for name, settings in given_apps(d).items():
            self.file("ops1", f"{APPS_DIR}/{name}.ini", app_config(settings), permissions=0o600)
        self.cmd("ops1", "systemctl daemon-reload; systemctl enable --now "
                 + " ".join(f"{APP_UNIT}{name}" for name in given_apps(d)) + " >/dev/null 2>&1", step=5, timeout=60)

    def _cluster(self):
        """A cluster of one shard, which also holds its configuration; the second shard is a set of its own."""
        d = self.data
        p, rng = d.part("sharding"), d.rng("sharding")
        for m, name in (("shard1", "config"), ("shard2", p.shard)):
            settings = {"configsvr": True} if m == "shard1" else {}
            self._prepare(m, Setup().initiate(name, f"{m}:{PORT}", **settings).first_account(*d.account), 3)
        self.file("router", "/etc/mongos.conf", yaml_text(ROUTER_OPTIONS))
        self.file("router", "/etc/systemd/system/mongos.service",
                  _server_unit("MongoDB, the router of the cluster", "/usr/bin/mongos --config /etc/mongos.conf"))
        self.file("router", SETUP_PATH, setup_source(), permissions=0o700)
        self.cmd("router", "systemctl daemon-reload; systemctl enable --now mongos >/dev/null 2>&1", step=4, timeout=60)
        documents = [{"_id": i, "region": p.regions[i % 3], "device": f"dev-{rng.randrange(1, 500):04d}",
                      "at": datetime(2026, 8, 1) + timedelta(minutes=17 * i), "value": rng.randrange(0, 400)}
                     for i in range(READINGS)]
        for n, region in enumerate(p.regions):          # the device of each query exists
            documents[n]["device"] = documents[n + 3]["device"] = f"dev-{p.devices[1]:04d}"
        self._prepare("router", Setup().sign_in(*d.account).command("admin", {"transitionFromDedicatedConfigServer": 1})
                      .insert(p.database, p.collection, documents), 5)

    # one helper per part, used by its solve_ state and by final: the solution of the question, as a script

    def _run_solution(self, machine: str, key: str, lines: list, step: int = 1):
        script = f"{SOLVE_DIR}/{key}.sh"
        self.file(machine, script, _script(lines) + "\n", permissions=0o700, step=step)
        self.cmd(machine, f"bash {script} > {SOLVE_DIR}/{key}.log 2>&1; rm -f {script}", allow_error=True, timeout=120,
                 step=step)

    def _solve_part1(self):
        self._run_solution("db1", "part1", sol_server(self.data))

    def _solve_part2(self):
        self._run_solution("desk", "part2", sol_documents(self.data))

    def _solve_part3(self):
        self._run_solution("desk", "part3", sol_aggregation(self.data))

    def _solve_part4(self):
        self._run_solution("desk", "part4", sol_indexes(self.data))

    def _solve_part5(self):
        self.file("desk", f"{PROGRAMS_DIR}/reserve.py", RESERVE_SOLUTION, permissions=0o755)
        self.file("desk", f"{PROGRAMS_DIR}/transfer.py", TRANSFER_SOLUTION, permissions=0o755)

    def _solve_part6(self):
        self._run_solution("vault", "part6", sol_recovery(self.data))

    def _solve_part7(self):
        parts = sol_replica(self.data)
        for machine, lines in parts[:-1]:
            self._run_solution(machine, "part7", lines)
        self._run_solution(parts[-1][0], "part7-set", parts[-1][1], step=2)

    def _solve_part8(self):
        for machine in ("ops1", "ops2"):
            self._run_solution(machine, "part8", sol_tickets(self.data, machine))

    def _solve_bonus_sharding(self):
        """The solution, then the time for the documents to move."""
        p = self.data.part("sharding")
        self._run_solution("router", "sharding", sol_sharding(self.data) + shell(
            self.data.operator_uri("localhost"), "for (let i = 0; i < 60; i++) {",
            f'  if (sh.balancerCollectionStatus("{sharded_name(p)}").balancerCompliant) break', "  sleep(1000)", "}"))

    def _solve_bonus_tls(self):
        self._run_solution("tls1", "tls", sol_tls(self.data))

    def _solve_bonus_streams(self):
        self.file("desk", f"{STREAMS_DIR}/follow.py", FOLLOW_SOLUTION, permissions=0o755)

    def _solve_bonus_delayed(self):
        self._run_solution("arc1", "delayed", sol_delayed(self.data))

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the server of db1 and its accounts)",
                                                  fr="Partie 1 : solution (le serveur de db1 et ses comptes)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Part 2: solution (the two collections, the rule and the index)",
                                                  fr="Partie 2 : solution (les deux collections, la règle et l'index)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the three views)",
                                                  fr="Partie 3 : solution (les trois vues)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (the indexes)",
                                                  fr="Partie 4 : solution (les index)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (the two programs)",
                                                  fr="Partie 5 : solution (les deux programmes)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Part 6: solution (the recovery, and the answer)",
                                                  fr="Partie 6 : solution (la restauration, et la réponse)"))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Part 7: solution (the replica set)",
                                                  fr="Partie 7 : solution (le replica set)"))
    def solve_part7(self):
        self._solve_part7()

    @sre_state(user_allowed=False, description=tr("Part 8: solution (the four tickets)",
                                                  fr="Partie 8 : solution (les quatre tickets)"))
    def solve_part8(self):
        self._solve_part8()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the sharded collection and its zones)",
                                                  fr="Bonus : solution (la collection répartie et ses zones)"))
    def solve_bonus_sharding(self):
        self._solve_bonus_sharding()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (TLS and the sign-in by certificate)",
                                                  fr="Bonus : solution (TLS et la connexion par certificat)"))
    def solve_bonus_tls(self):
        self._solve_bonus_tls()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the program that follows the orders)",
                                                  fr="Bonus : solution (le programme qui suit les commandes)"))
    def solve_bonus_streams(self):
        self._solve_bonus_streams()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the delayed member and the documents taken back)",
                                                  fr="Bonus : solution (le membre retardé et les documents repris)"))
    def solve_bonus_delayed(self):
        self._solve_bonus_delayed()

    @sre_state(user_allowed=False, description=tr("Every part and every bonus.",
                                                  fr="Toutes les parties et tous les bonus."))
    def final(self):
        """Every grade element at its maximum, bonuses included."""
        self._solve_part1()
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_part6()
        self._solve_part7()
        self._solve_part8()
        self._solve_bonus_sharding()
        self._solve_bonus_tls()
        self._solve_bonus_streams()
        self._solve_bonus_delayed()


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _close(value, wanted, margin: float = 0.006) -> bool:
    """A number of a view against the reference (a decimal or a double)."""
    return isinstance(value, (int, float, Decimal)) and not isinstance(value, bool) and abs(
        float(value) - float(wanted)) <= margin


def _rows(facts, view: str) -> list:
    """The documents of a view (``[]``: no such view, or it failed)."""
    rows = plain(at(facts, view, default=[]))
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


def _same_rows(rows: list, wanted: dict, key, columns: tuple) -> bool:
    """One row for each key of *wanted* and no other, with these numbers in *columns*."""
    try:
        found = {key(r): r for r in rows}
    except (TypeError, KeyError):
        return False
    return bool(wanted) and len(rows) == len(wanted) and set(found) == set(wanted) and all(
        name is None or _close(found[k].get(name), value) for k, values in wanted.items() for name, value in zip(columns, values))


def _index(facts, collection: str, key: list) -> dict:
    """The index of this key ({}: there is none)."""
    return next((i for i in at(facts, "indexes", collection, default=[]) if i.get("key") == key), {})


def _state(facts, **wanted) -> bool:
    return isinstance(facts, dict) and all(facts.get(k) == v for k, v in wanted.items())


def _ticket_story(d: Data, ticket: str) -> TranslatedText:
    """What was changed, for the instructor."""
    t = d.part("tickets")
    return {
        "owner": tr("`ops2`: the files of `{path}` belong to `root` (somebody started the server by hand, as root)").format(
            path=ARCHIVE_DIR),
        "address": tr("`ops2`: `bindIp` of `{file}` holds {address}, which no machine has any more").format(
            file=ARCHIVE_CONFIG, address=d.old_address),
        "cache": tr("`ops2`: `cacheSizeGB` of `{file}` is 0.1, under the smallest value").format(file=ARCHIVE_CONFIG),
        "password": tr("the account `{app}` has another password in the server").format(app=t.access),
        "source": tr("`ops1`: the address in `{file}` looks for the account in `admin`").format(
            file=f"{APPS_DIR}/{t.access}.ini"),
        "role": tr("the account `{app}` has the role `read`, and the application writes").format(app=t.access),
        "missing": tr("the collection `{name}` has lost its index").format(name=t.sales),
        "hidden": tr("the index of `{name}` is hidden: it is kept up to date, and no query uses it").format(name=t.sales),
        "collation": tr("the index of `{name}` has a collation that the query does not have").format(name=t.sales),
        "key": tr("`ops2`: `{file}` is not the key of the set").format(file=KEY_FILE),
        "bind": tr("`ops2`: the server listens on `localhost` only").format(),
        "delay": tr("the configuration of the set has a `secondaryDelaySecs` of ten hours for `ops2`").format(),
    }[d.faults[ticket]]


def _by_language(text: TranslatedText, **values) -> TranslatedText:
    """*text* (a tr() text) formatted with *values*; a translated value gives its text of each language."""
    def of(value, lang):
        return value.get(lang, value[default_language]) if isinstance(value, dict) else value

    return TranslatedText({lang: version.format(**{k: of(v, lang) for k, v in values.items()})
                           for lang, version in text.items()})


class Grade(Grade0):
    def grade(self):
        d = self.get_data()

        def run(machine, command, timeout=60):
            return self.test(machine, command, timeout=timeout, allow_error=True)[0]

        # -- every test first (no short circuit: the commands are the same on every pass) --
        facts = parse_probe(run("probe", probe_cmd(probe_specification(d)), timeout=120))
        desk = parse_probe(run("desk", probe_cmd(desk_specification(d)), timeout=150))
        service1 = parse_service(run("db1", service_cmd(), timeout=20))
        archive_service = parse_service(run("ops2", service_cmd(ARCHIVE_UNIT), timeout=20))
        apps = parse_apps(run("ops1", APPS_CMD, timeout=20))

        def element(part, name, points, got, description, bonus=False):
            self.add_grade_element(title=no_tr(name), max_grade=points, grade_part=part, grade=got, bonus=bonus,
                                   description=description)

        # -- the session -------------------------------------------------------------------------
        self.question_dummy(
            title=tr("MongoDB: this session"),
            hash="4d040ddb38fbe99b",
            description=tr("""
The company `{domain}`, on the network `{net}`. Every machine knows the others by name.

| machine | address | role |
|---|---|---|
| `desk` | {desk} | your workstation: `mongosh`, the database tools, Python. Parts 2, 3, 4, 5 and the bonus on change streams |
| `hub` | {hub} | the **server of the company**. It works; you have no terminal on it. You use it from `desk` |
| `db1` | {db1} | MongoDB is installed, nothing is configured (part 1) |
| `vault` | {vault} | an empty server and the backups (part 6) |
| `rs1`, `rs2`, `rs3` | {rs1}, {rs2}, {rs3} | MongoDB is installed, nothing is configured (part 7) |
| `ops1`, `ops2` | {ops1}, {ops2} | servers and applications with faults (part 8) |
| `router`, `shard1`, `shard2` | {router}, {shard1}, {shard2} | a cluster (bonus) |
| `tls1` | {tls1} | a server without TLS (bonus) |
| `arc1`, `late` | {arc1}, {late} | a set of one member, and a server to add to it (bonus) |

**Your administrator account** on `vault`, `ops1`, `ops2`, `router`, `tls1` and `arc1`: `{operator}`, password `{password}`, kept in
the database `admin`. The evaluation uses it too: keep it as it is. The accounts for `hub` are in the questions.

**How to work.**

- The names and the values given in the questions are **imposed**. The parts are independent: do them in any order; a
  part done gives all its points.
- On the machine of a server: `mongosh 'mongodb://{operator}:{password}@localhost/'`. On `desk`, for a part done on `hub`:
  `mongosh 'mongodb://USER:PASSWORD@hub/DATABASE'`. Write the address between quotes.
- `mongod` runs under systemd; its configuration is `/etc/mongod.conf`, its log `/var/log/mongodb/mongod.log`.

**What the evaluation does.** A client that you do not see signs in with the accounts and tries what must work and what must be
refused. It runs your views and your two programs on documents of its own. It never stops a server, and it leaves
nothing behind.
""").format(domain=d.domain, net=d.nets.lan, operator=d.operator, password=d.operator_password,
            **{m: d.ip(m) for m in MACHINES if m != "probe"})
            + instructor(_by_language(tr("""
**For the instructor.** Every question ends with its solution, a script to run on the machine it names. `final` applies every
part and the four bonuses (115 + 20); `solve_part1` to `solve_part8` and `solve_bonus_…` apply one each. The hidden machine
`probe` is the client of the evaluation; its report is one JSON document (`sre cat --tests` on an archive), and a second
one comes from `desk` for the programs. The faults of part 8:

- {start};
- {access};
- {slow};
- {follow}.
"""), **{ticket: _ticket_story(d, ticket) for ticket in TICKETS})),
        )

        # -- part 1 ----------------------------------------------------------------------------
        p = d.part("server")
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 — A server in service"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A server and its accounts"),
            hash="c74cccbdcf42baea",
            description=tr("""
Sections @@ref:server@@ and @@ref:accounts@@. On `db1`, MongoDB is installed and has never been started.

1. Configure the server in `/etc/mongod.conf`:
    - it answers on the port **{port}**, on `localhost` and on the address of `db1`;
    - its cache has **{cache} GB**;
    - an operation is slow (and goes to the log) from **{slow} ms**;
    - nobody does anything without an account.
2. Start it; it must also start with the machine.
3. Create three accounts:

| account | password | kept in | what it may do |
|---|---|---|---|
| `{admin}` | `{admin_password}` | `admin` | everything (role `root`) |
| `{app}` | `{app_password}` | `{database}` | read and write in the database `{database}`, nothing else |
| `{reader}` | `{reader_password}` | `{database}` | read the collection `{collection}` of `{database}`, and no other collection |

No built-in role does what `{reader}` needs: create the role `{role}` in `{database}`.
""").format(**vars(p))
            + hint(tr("""
**Hint 1.** Section @@ref:server@@ has a configuration file and the service. Section @@ref:accounts@@ has the first account, the
others, and a role that opens one collection.
"""))
            + hint(tr("""
**Hint 2.**

- The file is YAML: two spaces a level, no tab. A misspelt name stops the server: `Unrecognized option: net.bindIP`. A server that
  does not start writes why in the journal (`journalctl -u mongod`) or at the end of its log.
- `mongosh --port {port}` on `db1`: without an account you may create **one** account, the first one. Make it `{admin}`, in the
  database `admin`. The next `createUser` is refused (`Command createUser requires authentication`): sign in as `{admin}`.
- An account belongs to the database where it is created: `use {database}` before `createUser` for the two others.
- To check: `mongosh 'mongodb://{reader}:{reader_password}@db1:{port}/{database}'`, then read the collection, read another one,
  try to insert. The answer to what is not allowed starts with `not authorized on {database}`.
""").format(**vars(p)), level=2)
            + hint(tr("""
**Hint 3.** On `db1`:

```
{code}
```
""").format(code=_script(sol_server(d))), level=3)
            + instructor(tr("""
**Solution.** On `db1`:
{code}
The evaluation signs in from another machine with the three accounts: `{app}` writes a document in `{collection}`, `{reader}`
reads it, then each tries what it may not do.
""").format(code=_code(sol_server(d)), app=p.app, reader=p.reader, collection=p.collection)),
        )
        f = at(facts, "server", default={})
        element(part1, "server_service", 2, int(service1[1]) + int(all(service1[:2])),
                tr("the server runs, and starts with the machine"))
        element(part1, "server_address", 2, 2 * int(at(f, "answers") is True),
                tr("it answers another machine on the port asked for"))
        element(part1, "server_settings", 2, int(at(f, "options", "cache") == p.cache)
                + int(at(f, "options", "profiling", "slowOpThresholdMs") == p.slow),
                tr("the size of the cache; the limit of the slow operations"))
        element(part1, "server_admin", 2, 2 * int(_state(f, open="refused", admin="ok", admin_accounts="ok")),
                tr("nothing without an account; the administrator does everything"))
        element(part1, "server_app", 2, 2 * int(_state(f, app_writes="ok", app_elsewhere="refused", app_accounts="refused")),
                tr("the application works in its database, and nowhere else"))
        element(part1, "server_reader", 2, 2 * int(_state(f, reader_reads=1, reader_writes="refused", reader_other="refused")),
                tr("the reader sees one collection, and changes nothing"))

        # -- part 2 ----------------------------------------------------------------------------
        p = d.part("documents")
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 — Clean documents"))
        products, wanted_customers = products_wanted(d), customers(d)[1]
        self.question_dummy(
            section=self.section(0),
            title=tr("Two files to import, to repair and to protect"),
            hash="84073d290104ab4c",
            description=tr("""
Sections @@ref:types@@ to @@ref:rules@@. On `desk`, the directory `{directory}` holds two files. They go to the database
`{database}` of `hub`: `mongosh 'mongodb://{user}:{password}@hub/{database}'`.

**The products**, `products.csv`, go to the collection `products`, with these types:

| field | type |
|---|---|
| `ref`, `name`, `brand` | text |
| `price` | decimal |
| `stock` | 32-bit integer |
| `added` | date |
| `tags` | array of texts |

An empty cell gives **no field** in the document.

**The customers**, `customers.json`, go to the collection `customers`. Then change them all:

- `since` is a date, not a text;
- `mail` becomes `email`, in lower case; there is no field `mail` any more;
- in `phones`, each number of kind `{wrong_kind}` gets the kind `{right_kind}`; the other numbers stay as they are.

**The rule.** From now on, the server refuses in `products`:

- a document without `ref`, without `name` or without `price`;
- a `ref` that is not `{prefix}-` and four digits;
- a `price` that is not a decimal, or under 0;
- a `stock` that is not a 32-bit integer from 0 to {most};
- `tags` that are not an array of texts;
- a second product with the same `ref`.

A product may have other fields.
""").format(directory=DOCUMENTS_DIR, **vars(p))
            + hint(tr("""
**Hint 1.** The import with its types is in section @@ref:import@@, the changes in section @@ref:updates@@, the rule in section
@@ref:rules@@. Look at the files first: `head products.csv customers.json`.
"""))
            + hint(tr("""
**Hint 2.**

- With `--columnsHaveTypes`, the names and the types come from `--fields`: take the first line away (`tail -n +2`). The layout of a
  date is an example day, always the same one: `date(2006-01-02)`. Without `--ignoreBlanks` an empty cell is not left out.
- `tags` arrives as one text, `new;light`. An update written as a **pipeline**, `[{{ $set: … }}]`, may compute a field from another
  one: `$split`, `$toLower`, `$dateFromString`. `$unset` takes a field away.
- `phones.$[p].kind` with `arrayFilters` changes the elements of the array that match, in each document.
- A wrong import is easy to start again: `db.products.drop()`. It also takes the rule and the index away.
- To check: `db.products.find({{ price: {{ $type: "double" }} }})` finds nothing; insert a bad document, the server answers
  `Document failed validation`.
""").format(), level=2)
            + hint(tr("""
**Hint 3.** On `desk`:

```
{code}
```
""").format(code=_script(sol_documents(d))), level=3)
            + instructor(tr("""
**Solution.** On `desk`:
{code}
The evaluation compares each field, with its type, and tries to insert good and bad products in transactions that it gives
up.
""").format(code=_code(sol_documents(d)))),
        )
        f = at(facts, "documents", default={})
        kept, people = at(f, "products", "fields", default={}), at(f, "customers", "fields", default={})
        right = {name: at(f, "products", "count") == len(products) and kept.get(name) == field_digest(products, "ref", name)
                 for name in PRODUCT_FIELDS}
        well = {name: at(f, "customers", "count") == len(wanted_customers)
                and people.get(name) == field_digest(wanted_customers, "code", name) for name in CUSTOMER_FIELDS}
        trials = at(f, "trials", default={})
        accepted = all(trials.get(name) == "ok" for name in ACCEPTED)

        def refused(*names):
            return int(accepted and all(trials.get(name) == 121 for name in names))

        element(part2, "documents_products", 4, int(right["name"] and right["brand"]) + int(right["price"])
                + int(right["stock"]) + int(right["added"]),
                tr("the products: the texts, the price, the stock and the date, each with its type"))
        element(part2, "documents_tags", 2, 2 * int(right["tags"]), tr("the tags are arrays"))
        element(part2, "documents_since", 1, int(well["name"] and well["since"]), tr("customers: the dates"))
        element(part2, "documents_email", 1, int(well["email"] and "mail" not in at(f, "customers", "names", default=[])),
                tr("customers: `email` in the place of `mail`, in lower case"))
        element(part2, "documents_phones", 2, 2 * int(well["phones"]), tr("customers: the kinds of the numbers"))
        element(part2, "documents_rule", 3, refused("no_price", "no_name", "bad_ref") + refused("double_price", "negative_price")
                + refused("stock_high", "stock_negative", "tags_text"),
                tr("the rule: the fields that must be there and the reference; the price; the stock and the tags"))
        element(part2, "documents_unique", 1, int(accepted and trials.get(TWICE) == 11000),
                tr("no reference is there twice"))

        # -- part 3 ----------------------------------------------------------------------------
        p = d.part("aggregation")
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 — Views on the sales"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Three aggregation pipelines"),
            hash="55504506545abb56",
            description=tr("""
Sections @@ref:aggregation@@ and @@ref:views@@. From `desk`: `mongosh 'mongodb://{user}:{password}@hub/{database}'`. The database
holds the collections `orders`, `products` and `takings`: look at a document of each one.

Create three **views**:

| view | one document for each | fields |
|---|---|---|
| `{customers}` | customer whose `{status}` orders reach **{least}** in total, that amount included | `_id` the customer, `orders` the number of these orders, `total` the sum of their `amount` |
| `{categories}` | category of products | `_id` the category, `quantity` the pieces sold, `revenue` the sum of quantity × price, in the `{status}` orders only |
| `{running}` | document of `takings` | `store`, `day`, `amount`, then `total` the sum of the store from its first day to this day, and `average` the average of the store over **{days} days**: this day and the {before} days before it |

In `takings` some days are missing: the {days} days are days of the calendar, not documents.
""").format(before=p.days - 1, **vars(p))
            + hint(tr("""
**Hint 1.** The stages are in section @@ref:aggregation@@: `$match`, `$group`, `$unwind`, `$lookup`, `$setWindowFields`. A view is a
pipeline with a name: section @@ref:views@@.
"""))
            + hint(tr("""
**Hint 2.**

- Write the pipeline with `db.orders.aggregate([…])` first, one stage more at a time, and look at what comes out. Then give the
  same text to `db.createView("{customers}", "orders", […])`. To start again: `db.{customers}.drop()`.
- `{customers}`: a `$match` before `$group` chooses the orders, a `$match` after it chooses the customers.
- `{categories}`: one document per line of an order (`$unwind`), then the product of the line (`$lookup` puts an **array** in the
  document: `$unwind` it too), then `$group`.
- `{running}`: `$setWindowFields` with `partitionBy` and `sortBy`. A window in `documents` counts documents; a window in `range` with a
  `unit` counts days, this day being 0.
""").format(**vars(p)), level=2)
            + hint(tr("""
**Hint 3.** On `desk`:

```
{code}
```
""").format(code=_script(sol_aggregation(d))), level=3)
            + instructor(tr("""
**Solution.** On `desk`:
{code}
The evaluation runs the pipelines of the views on other documents, in a database of its own: a customer exactly at the limit and
another one cent under it, orders with other statuses, days without takings.
""").format(code=_code(sol_aggregation(d)))),
        )
        f, shop = at(facts, "aggregation", default={}), shop_data(d, hidden=True)
        running = _rows(f, p.running)

        def day_of(row):
            return row["store"], row["day"]

        element(part3, "sales_customers", 4, 4 * int(_same_rows(
            _rows(f, p.customers), customers_view(p, shop), lambda r: r["_id"], ("orders", "total"))),
                tr("the customers above the limit, with the number and the sum of their orders"))
        element(part3, "sales_categories", 5, 5 * int(_same_rows(
            _rows(f, p.categories), categories_view(p, shop), lambda r: r["_id"], ("quantity", "revenue"))),
                tr("the pieces and the revenue of each category"))
        element(part3, "sales_total", 3, 3 * int(_same_rows(
            running, running_view(p, shop), day_of, ("amount", "total", None))), tr("the running total of each store"))
        element(part3, "sales_average", 3, 3 * int(_same_rows(
            running, running_view(p, shop), day_of, ("amount", None, "average"))), tr("the average over the last days"))

        # -- part 4 ----------------------------------------------------------------------------
        p = d.part("indexes")
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 — Indexes"))
        queries = queue_queries(p, example=True)
        self.question_dummy(
            section=self.section(0),
            title=tr("Four slow queries"),
            hash="f8ce7709c641cd38",
            description=tr("""
Sections @@ref:indexes@@ and @@ref:explain@@. From `desk`: `mongosh 'mongodb://{user}:{password}@hub/{database}'`. The collection
`{collection}` holds {count} documents. An application asks for them in four ways, with other values each time:

```
{code}
```

Create the indexes so that **no query reads the whole collection, and none sorts in memory**. Moreover:

- the first query reads in the collection only the documents it returns (at most 20);
- for the second one, the index holds the **open** documents only;
- the third one reads in the collection only the documents it returns;
- the fourth one finds an address whatever its upper and lower case letters.

Then:

- a document of `{sessions}` goes away by itself **{days} days** after its date `seen`;
- `{collection}` already has two indexes of its own, and one of them is useless because of the other: drop it.
""").format(count=QUEUE, code=_queue_calls(p, queries), **vars(p))
            + hint(tr("""
**Hint 1.** The order of the fields of an index is in section @@ref:indexes@@, with the partial indexes, the indexes on an array, the
collations and the indexes that delete. Section @@ref:explain@@ reads a plan.
"""))
            + hint(tr("""
**Hint 2.**

- Before and after each index: the query followed by `.explain("executionStats")`. Look for `COLLSCAN` and `SORT` in `winningPlan`,
  then compare `totalDocsExamined` with `nReturned`.
- First query: equality, then sort, then range. With `priority` before `opened`, a `SORT` stays. Without `priority` in the index, the
  server reads documents to throw them away.
- Second query: `partialFilterExpression`. The server uses such an index only when the query itself says `state: "open"`.
- Fourth query: the index needs the **same collation** as the query. With an ordinary index on `mail` the plan stays `COLLSCAN`.
- `expireAfterSeconds` counts seconds: a day has 86400. The server looks once a minute.
- An index on `(a, b)` also serves the queries on `a` alone: `db.{collection}.getIndexes()`.
""").format(collection=p.collection), level=2)
            + hint(tr("""
**Hint 3.** On `desk`:

```
{code}
```
""").format(code=_script(sol_indexes(d))), level=3)
            + instructor(tr("""
**Solution.** On `desk`:
{code}
The evaluation asks the server for the plan of the four queries, with other values.
""").format(code=_code(sol_indexes(d)))),
        )
        f = at(facts, "indexes", default={})
        plans = at(f, "plans", default={})
        element(part4, "index_agent", 3, 2 * int(uses_index(plans.get("agent")))
                + int(uses_index(plans.get("agent")) and exact_documents(plans.get("agent"))),
                tr("first query: no sort in memory; no document read for nothing"))
        element(part4, "index_open", 3, int(uses_index(plans.get("open")))
                + 2 * int(uses_index(plans.get("open")) and at(plans, "open", "partial") is True),
                tr("second query: an index; it holds the open documents only"))
        element(part4, "index_subject", 2, int(uses_index(plans.get("subject")))
                + int(uses_index(plans.get("subject")) and exact_documents(plans.get("subject"))),
                tr("third query: an index on the array; no document read for nothing"))
        element(part4, "index_mail", 2, 2 * int(uses_index(plans.get("mail")) and exact_documents(plans.get("mail"))),
                tr("fourth query: the addresses, whatever the case"))
        expiry = [i.get("expireAfterSeconds") for direction in (1, -1)
                  for i in [_index(f, p.sessions, [["seen", direction]])]]
        element(part4, "index_expiry", 2, 2 * int(p.days * 86400 in expiry), tr("the old sessions go away by themselves"))
        both = _index(f, p.collection, [[p.redundant, 1], [p.second, -1]])
        element(part4, "index_useless", 1, int(bool(both) and not both.get("hidden")
                                               and not _index(f, p.collection, [[p.redundant, 1]])),
                tr("the useless index is gone, the other one is there"))

        # -- part 5 ----------------------------------------------------------------------------
        p = d.part("programs")
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 — Programs that run many at once"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A booking and a transfer"),
            hash="5d6fc969d289c39d",
            description=tr("""
Sections @@ref:python@@ and @@ref:transactions@@. On `desk`, the directory `{directory}` holds two programs to complete and the
module `shop.py`, which gives the connection to the database `{database}` of `hub`. The module and `shop.ini` do not change.

**`reserve.py EVENT CUSTOMER SEATS`** books seats of an event: `./reserve.py concert ana 2`.

- Enough seats left: `left` goes down, the booking `customer`, `seats` is added to `bookings`; exit status 0.
- Not enough seats, or no such event: nothing changes; exit status 1.
- A hundred copies at the same time never sell a seat twice.

**`transfer.py FROM TO POINTS`** moves points from an account to another: `./transfer.py ana ben 30`.

- Enough points: the two accounts change, and a document `from`, `to`, `amount` is added to `movements`; exit status 0.
- Not enough points, or an account that does not exist: nothing changes; exit status 1.
- The server refuses a movement of more than {most} points (a validation rule of `movements`). The program may also be killed at any
  moment. In both cases, **all or nothing**: never points taken and not given, never a movement without its points.
- Several transfers on the same accounts at the same time all succeed when there are points enough.

To look at the documents: `mongosh 'mongodb://{user}:{password}@hub/{database}'`.
""").format(directory=PROGRAMS_DIR, **vars(p))
            + hint(tr("""
**Hint 1.** Section @@ref:python@@ shows the calls of the Python driver and an update that holds its own condition. Section
@@ref:transactions@@ shows a transaction that starts again when the server asks for it.
"""))
            + hint(tr("""
**Hint 2.**

- `reserve.py` is **one** `update_one`: the filter asks for the event *and* for enough seats, the update has a `$inc` and a `$push`.
  `modified_count` says whether it happened. A program that reads `left` first, then writes, sells seats twice.
- `transfer.py`: three writes in a function that `session.with_transaction()` calls, each one with `session=session`. A write without it
  is outside the transaction.
- In that function, raise an exception when the first update changed nothing (not enough points) or when the second one did (no such
  account): the transaction is given up, and the exception comes out of `with_transaction`.
- Two transactions that write the same document: one gets `WriteConflict`. `with_transaction` calls your function again; with
  `start_transaction` alone, it is your work.
- To try many copies: `for i in $(seq 20); do ./reserve.py theater c$i 3 & done; wait`.
""").format(), level=2)
            + hint(tr("""
**Hint 3.** `reserve.py`, after the connection:

```
{reserve}
```

`transfer.py`, after the connection:

```
{transfer}
```
""").format(reserve=_after_connection(RESERVE_SOLUTION), transfer=_after_connection(TRANSFER_SOLUTION)), level=3)
            + instructor(tr("""
**Solution.** `{directory}/reserve.py`:
{reserve}
`{directory}/transfer.py`:
{transfer}
The evaluation copies the programs and runs them on a database of its own: twelve bookings for five places through a slow link, a
movement that the server refuses, a transfer whose link is cut after two writes, six transfers at once.
""").format(directory=PROGRAMS_DIR, reserve=_code(RESERVE_SOLUTION, "python"), transfer=_code(TRANSFER_SOLUTION, "python"))),
        )
        f = at(desk, "programs", default={})
        booking, moving = at(f, "reserve", default={}), at(f, "transfer", default={})
        booked = _state(at(booking, "one"), status=0, left=7, seats=3, bookings=1, customers=["ana"])
        moved = _state(at(moving, "done"), status=0, points=[60, 140], movements=1, moved=40, to=["done-b"])
        untouched = {"points": [100, 100], "movements": 0}
        rich = [5 * p.most] * 2
        refusal = at(moving, "refused")
        whole = [moved and _state(refusal, points=rich, movements=0) and at(refusal, "status") not in (0, None),
                 moved and (_state(at(moving, "killed"), **untouched)
                            or _state(at(moving, "killed"), points=[90, 110], movements=1, moved=10))]
        element(part5, "reserve_done", 2, 2 * int(booked), tr("a booking"))
        element(part5, "reserve_full", 1, int(booked and _state(at(booking, "full"), status=1, left=2, bookings=0)),
                tr("a booking refused changes nothing"))
        element(part5, "reserve_many", 4, 4 * int(booked and _state(
            at(booking, "race"), done=5, refused=7, left=1, seats=10, bookings=5)), tr("many bookings at the same time"))
        element(part5, "transfer_done", 2, 2 * int(moved), tr("a transfer and its movement"))
        element(part5, "transfer_refused", 2, sum(int(moved and _state(at(moving, name), status=1, **untouched))
                                                  for name in ("poor", "unknown")),
                tr("not enough points, an account that does not exist: nothing changes"))
        element(part5, "transfer_whole", 2, sum(map(int, whole)),
                tr("all or nothing: a movement refused by the server; a program killed between two writes"))
        element(part5, "transfer_many", 3, 3 * int(all(whole) and _state(
            at(moving, "race"), done=6, points=[40, 160], movements=6, moved=60)), tr("several transfers at the same time"))

        # -- part 6 ----------------------------------------------------------------------------
        p, story = d.part("recovery"), recovery_story(d)
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 — Back to the moment before an accident"))
        answers = {"moment": str(story.accident)}
        given = self.question_form(
            section=self.section(0),
            title=tr("A dump and an oplog"),
            hash="bdf72a4336f92ef4",
            description=tr("""
Sections @@ref:backup@@ and @@ref:oplog@@. The server of the database `{database}` is lost. `vault` is the new one, still empty. It
has, in `{directory}`:

- `dump`: the dump of the last night, made at 02:00 UTC;
- `oplog.rs.bson`: a copy of the oplog, from 02:00 to the end of the day.

""").format(directory=BACKUP_DIR, database=p.database)
            + {"dropped": tr("During the day, the whole collection `{name}` disappeared: somebody dropped it."),
               "emptied": tr("During the day, the collection `{name}` was suddenly empty: somebody deleted all its "
                             "documents at once."),
               "overwritten": tr("During the day, every document of `{name}` suddenly had the state `cancelled`: "
                                 "somebody updated them all at once."),
               }[p.accident].format(name=p.collection)
            + tr("""
 The work of the day before that moment was good, and must come back.

1. Find in the oplog the **first entry of the accident**, and its timestamp.
2. In the server of `vault`, rebuild the database `{database}` as it was **just before** that entry: the two collections `{name}` and
   `{second}`, with their indexes. What came after the accident is given up.

The timestamp is written `SECONDS:RANK`, for example `1700000000:4`: the seconds, then the rank of the entry in that second.

**Your answer.**

- timestamp of the first entry of the accident: @@{{moment:[0-9]+:[0-9]+}}@@
""").format(database=p.database, name=p.collection, second=p.second)
            + hint(tr("""
**Hint 1.** Section @@ref:oplog@@ describes the entries and the replay up to a moment, section @@ref:backup@@ the dump. For the answer:
`bsondump` prints the oplog, one entry a line; the timestamp is the field `ts`.
"""))
            + hint(tr("""
**Hint 2.**

- `bsondump --quiet {directory}/oplog.rs.bson | jq -c '[.ts, .op, .ns, .o]' | less`. Most entries are the ordinary work of the day: one
  document each. An accident on a whole collection is one command (`op` is `c`) or a long run of entries in the same second.
- Several entries may share the second of the accident: the rank matters.
- `mongorestore --oplogReplay` reads the file `oplog.bson` at the top of the dump: put the oplog there, under that name.
- `--oplogLimit SECONDS:RANK` leaves out the entry of that timestamp and all that follow.
- A replay that went too far does not go back: drop the database (`db.dropDatabase()`) and start again from the dump.
""").format(directory=BACKUP_DIR), level=2)
            + hint(tr("""
**Hint 3.** On `vault`, with the timestamp you found in the place of `SECONDS:RANK`:

```
{code}
```
""").format(code=_script(sol_recovery(d, "SECONDS:RANK"))), level=3)
            + instructor(tr("""
**Solution.** The accident starts at `{moment}`: `bsondump --quiet {directory}/oplog.rs.bson | jq -c '[.ts, .op, .ns, .o]'` shows it. On
`vault`:
{code}
""").format(moment=str(story.accident), directory=BACKUP_DIR, code=_code(sol_recovery(d)))),
            cheat_answers={"final": answers, "solve_part6": answers},
        )
        f = at(facts, "recovery", default={})
        steady = [x for x in story.dump[p.collection] if x["_id"] in story.steady]
        dump_back = at(f, p.collection, "steady") == documents_digest(steady)
        element(part6, "recovery_moment", 4, 4 * int(str((given or {}).get("moment") or "").strip() == str(story.accident)),
                tr("the timestamp of the accident"))
        element(part6, "recovery_dump", 3, 3 * int(dump_back), tr("the documents of the night are back"))
        element(part6, "recovery_index", 1, int(dump_back and [["name", 1]] in at(f, p.collection, "indexes", default=[])),
                tr("the index is back"))
        element(part6, "recovery_state", 6, 6 * int(all([
            at(f, name, "digest") == documents_digest(documents) for name, documents in story.final.items()])),
                tr("the two collections as they were just before the accident"))

        # -- part 7 ----------------------------------------------------------------------------
        p = d.part("replica")
        part7 = self.add_grade_part(no_tr("part7"), tr("Part 7 — Three servers, one set"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A replica set"),
            hash="8c5deb09e90df065",
            description=tr("""
Sections @@ref:replica@@ and @@ref:members@@. On `rs1`, `rs2` and `rs3`, MongoDB is installed and has never been started. Make them
**one** replica set.

- The set is called `{name}`. Its members are `rs1:27017`, `rs2:27017` and `rs3:27017`.
- The three servers know each other by the same key, in `/etc/mongodb.key`: `{key}`. Nobody does anything without an account.
- In normal times `{preferred}` is the primary. `{never}` is **never** the primary, but it votes.
- Two accounts: your administrator `{operator}`, password `{password}`, role `root`, kept in `admin`; and `{app}`, password
  `{app_password}`, kept in `{database}`, which reads and writes in `{database}`.
- The servers start with their machines.
""").format(key=d.keys["replica"], operator=d.operator, password=d.operator_password, **vars(p))
            + hint(tr("""
**Hint 1.** Section @@ref:replica@@ goes from the key file to the first account. The priorities are in section @@ref:members@@.
"""))
            + hint(tr("""
**Hint 2.**

- The three machines get the same key file and nearly the same configuration: only the name in `bindIp` changes.
- The key file belongs to `mongodb`, mode 400. Else the log says `permissions on /etc/mongodb.key are too open`, and the server
  stops.
- Start the three servers first, then `rs.initiate(…)` on **one** of them: on `{preferred}`, it is the primary from the start. Before it,
  `rs.status()` answers `no replset config has been received`, and `createUser` answers `not primary`.
- The accounts are created on the primary, once: the others copy them. The first account through `localhost`, without signing in; the
  next one after signing in.
- `rs.status().members.map(m => [m.name, m.stateStr])` says `PRIMARY` once and `SECONDARY` twice.
- Something forgotten in the members? `c = rs.conf()`, change `c`, `rs.reconfig(c)`.
""").format(preferred=p.preferred), level=2)
            + hint(_by_language(tr("""
**Hint 3.** In this order:

{code}
"""), code=_by_machine(sol_replica(d))), level=3)
            + instructor(_by_language(tr("""
**Solution.** In this order:

{code}
The evaluation writes a document as `{app}` and reads it on each of the three servers.
"""), code=_by_machine(sol_replica(d)), app=p.app)),
        )
        f = at(facts, "replica", default={})
        machines = [at(f, "machines", m, default={}) for m in MEMBERS]
        views = [at(m, "set", "members", default={}) for m in machines if at(m, "set", "name") == p.name]
        members = max(views, key=lambda v: sum(at(v, h, "state") in ("PRIMARY", "SECONDARY") for h in v), default={})
        alive = [h for h in (f"{m}:{PORT}" for m in MEMBERS) if at(members, h, "state") in ("PRIMARY", "SECONDARY")]
        primary = [h for h in alive if members[h]["state"] == "PRIMARY"]
        three = len(alive) == 3 and len(primary) == 1
        first, never = f"{p.preferred}:{PORT}", f"{p.never}:{PORT}"
        weight = {h: at(members, h, "priority", default=0) for h in alive}
        element(part7, "replica_members", 4, 4 if three else 2 * int(len(alive) == 2 and len(primary) == 1),
                tr("three members that follow one another, one primary"))
        element(part7, "replica_primary", 3, 3 * int(primary == [first] and all(
            weight[first] > w for h, w in weight.items() if h != first)), tr("the primary is the server asked for, by its priority"))
        element(part7, "replica_never", 2, 2 * int(three and weight[never] == 0 and at(members, never, "votes") == 1
                                                   and all(w > 0 for h, w in weight.items() if h != never)),
                tr("the server that is never the primary, and votes"))
        element(part7, "replica_key", 3, 3 * int(three and all(
            at(m, "open") == "refused" and bool(at(m, "options", "keyFile")) for m in machines)),
                tr("the key; nothing without an account, on the three servers"))
        element(part7, "replica_copies", 3, 3 * int(at(f, "seen") == {m: 1 for m in MEMBERS}),
                tr("a document written by the application is on the three servers"))

        # -- part 8 ----------------------------------------------------------------------------
        t = d.part("tickets")
        part8 = self.add_grade_part(no_tr("part8"), tr("Part 8 — Four tickets"))
        fixes = {}
        for ticket in TICKETS:
            fixes[ticket] = _by_machine([ticket_fix(d, ticket)])
        self.question_dummy(
            section=self.section(0),
            title=tr("Four services that do not work any more"),
            hash="17545bde6e8e1875",
            description=tr("""
Section @@ref:diagnosis@@. `ops1` and `ops2` are a replica set: `ops1` is the primary, `ops2` holds a copy to consult and never votes.
`ops1` also runs two small applications (services `lab-app@NAME`, settings in `/etc/lab-apps`, journal `journalctl -u lab-app@NAME`),
and `ops2` a **second** server for the archives (service `mongod-archive`, settings in `/etc/mongod-archive.conf`, port 27018). Four
people complain. Each ticket has **one** cause.

**Ticket 1. "The archives do not answer."** The server `mongod-archive` of `ops2` does not start. Its documents, in the database
`{archive}`, are not lost.

**Ticket 2. "`{access}` is refused."** The application `{access}` reads and writes in the database `{access_database}`, with the account
`{access}`, password `{access_password}`, kept in that database. It has nothing to do in the other databases.

**Ticket 3. "`{slow}` never finds anything."** The application `{slow}` asks for the latest `{sales}` of a shop, in the database
`{slow_database}`. Somebody waits for the answer: it gives up after {limit_ms} ms. It was fast enough last week.

**Ticket 4. "The copy is old."** What is written on `ops1` does not arrive on `ops2` any more.

Repair **the cause**. No account gets more rights than it needs, no document goes away, the limit of `{slow}` stays, the servers go on
asking for an account, and `ops2` still never votes.
""").format(**vars(t))
            + hint(tr("""
**Hint 1.** Section @@ref:diagnosis@@ says where to look for each kind of fault: the journal and the log of a server, the message of a
refusal, the plan of a query, the state of the members.
"""))
            + hint(tr("""
**Hint 2.**

- Ticket 1: `systemctl status mongod-archive`, then the lines of `/var/log/mongodb/archive.log` with `"s":"E"` or `"s":"F"`, then
  `journalctl -u mongod-archive`: a server that refuses its configuration says so there. `Permission denied`: whose files are they?
  `Cannot assign requested address`: which address?
- Ticket 2: sign in with the account and the password of the ticket. If you can, compare with the address the application uses; if you
  cannot, the server has something else. `not authorized` is another problem: the roles, `db.getUser("{access}")`.
- Ticket 3: `getIndexes()`, then the plan of the query: `find({{ shop: "shop-1" }}).sort({{ day: -1 }}).limit(20).explain()`. An index may
  be there and not be used: read all its options.
- Ticket 4: `rs.status()` and `rs.conf()` on `ops1`, then the log of `ops1`. Does `ops2` answer? Does it accept the key? Is it late on
  purpose?
- An application reads its settings when it starts: `systemctl restart lab-app@NAME`.
""").format(access=t.access), level=2)
            + hint(_by_language(tr("""
**Hint 3.**

Ticket 1, on {start}
Ticket 2, on {access}
Ticket 3, on {slow}
Ticket 4, on {follow}
"""), **fixes), level=3)
            + instructor(_by_language(tr("""
**Solution.**

Ticket 1: {start_story}. On {start}
Ticket 2: {access_story}. On {access}
Ticket 3: {slow_story}. On {slow}
Ticket 4: {follow_story}. On {follow}
"""), **fixes, **{f"{ticket}_story": _ticket_story(d, ticket) for ticket in TICKETS})),
        )
        f = at(facts, "tickets", default={})
        started = at(f, "start", "count") == t.archive_count
        element(part8, "ticket_start", 3, 3 * int(started), tr("ticket 1: the archives answer, with their documents"))
        element(part8, "ticket_start_protection", 1, int(started and at(f, "start", "open") == "refused"
                                                         and archive_service[1] and archive_service[2] == ["mongodb"]),
                tr("ticket 1: the service runs under its own account, and asks for one"))
        access_ok = at(f, "access", "writes") == "ok" and at(apps, t.access, "ok") is True
        element(part8, "ticket_access", 3, 3 * int(access_ok), tr("ticket 2: the application reads and writes"))
        element(part8, "ticket_access_protection", 1, int(access_ok and _state(
            at(f, "access"), reads_elsewhere="refused", writes_elsewhere="refused")), tr("ticket 2: in its database only"))
        plan = at(f, "slow", "plan")
        fast = uses_index(plan) and exact_documents(plan) and at(apps, t.slow, "ok") is True
        element(part8, "ticket_slow", 3, 3 * int(fast), tr("ticket 3: the query uses an index, the application gets its answer"))
        element(part8, "ticket_slow_protection", 1, int(fast and at(apps, t.slow, "limit_ms") == t.limit_ms
                                                        and at(f, "slow", "count") == SALES),
                tr("ticket 3: the same limit, the same documents"))
        copied = at(f, "follow", "arrives") is True
        element(part8, "ticket_follow", 3, 3 * int(copied), tr("ticket 4: what is written on `ops1` arrives on `ops2`"))
        element(part8, "ticket_follow_protection", 1, int(copied and at(f, "follow", "open") == "refused"
                                                          and bool(at(f, "follow", "security", "keyFile"))
                                                          and _state(at(f, "follow", "member"), priority=0, votes=0)),
                tr("ticket 4: the key is still there, `ops2` does not vote"))

        # -- bonus: sharding -------------------------------------------------------------------
        p = d.part("sharding")
        name, (first, second, third) = sharded_name(p), p.regions
        bonus = self.add_grade_part(no_tr("bonus_sharding"), tr("Bonus — A collection on two shards"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: a sharded collection and its zones"),
            hash="ea705df82aa7722b",
            description=tr("""
Section @@ref:sharding@@. On `router`, `mongos` is the entry of a cluster with one shard, called `config`, on `shard1`. The collection
`{collection}` of the database `{database}` holds measures: `region`, `device`, `at`, `value`. It grows, and `shard2` waits: it runs a
replica set of one member, `{shard}`, with the key of the cluster.

1. Add `shard2` to the cluster.
2. Shard the collection. Choose the key: the applications always give the region **and** the device, and such a query must go to one
   shard only; one region may one day be too big for one chunk.
3. The documents of the region `{first}` are kept on `shard1`, those of `{second}` on `shard2`. Those of `{third}` go anywhere.

Everything is done from `router`: `mongosh 'mongodb://{operator}:{password}@localhost/'`.
""").format(first=first, second=second, third=third, operator=d.operator, password=d.operator_password, **vars(p))
            + hint(tr("""
**Hint 1.** Section @@ref:sharding@@ has the commands, the choice of a key and the zones.
"""))
            + hint(tr("""
**Hint 2.**

- `sh.status()` shows the shards, the collections and the zones. A shard that is a replica set is added as `SET/HOST:PORT`.
- A key made of `region` alone cannot be cut finer than a region. `region` first, then `device`.
- The collection holds documents: create the index of the key first. Else: `Please create an index that starts with the proposed shard
  key`.
- A zone belongs to a shard (`sh.addShardToZone`) and to a range of the key (`sh.updateZoneKeyRange`). The range of a whole region goes from
  `MinKey()` to `MaxKey()` of `device`.
- The documents move in the background: a few seconds. `db.getSiblingDB("{database}").{collection}.getShardDistribution()`.
""").format(database=p.database, collection=p.collection), level=2)
            + hint(tr("""
**Hint 3.** On `router`:

```
{code}
```
""").format(code=_script(sol_sharding(d))), level=3)
            + instructor(tr("""
**Solution.** On `router`:
{code}
The evaluation asks the router for the plan of three queries: a device of `{second}` (how many shards are asked), the whole region
`{first}`, the whole region `{second}` (which shards have the documents).
""").format(code=_code(sol_sharding(d)), first=first, second=second)),
        )
        f = at(facts, "sharding", default={})
        near, far = f"config/shard1:{PORT}", f"{p.shard}/shard2:{PORT}"
        added = far in at(f, "shards", default={}).values()
        key = at(f, "key", default=[])
        good_key = added and len(key) >= 2 and key[0][0] == "region" and "device" in [k for k, _ in key[1:]]

        element(bonus, "sharding_shard", 1, int(added), tr("the second shard"), bonus=True)
        element(bonus, "sharding_key", 2, 2 * int(good_key), tr("the key of the collection"), bonus=True)
        element(bonus, "sharding_target", 1, int(good_key and at(f, "sent", "device", "returned")
                                                     and len(at(f, "sent", "device", "shards", default=[])) == 1),
                tr("a query on a device goes to one shard"), bonus=True)
        element(bonus, "sharding_zones", 2, 2 * int(good_key and bool(at(f, "zones")) and at(f, "sent", "first", "holders") == [near]
                                                    and at(f, "sent", "second", "holders") == [far]), tr("each region on its shard"), bonus=True)

        # -- bonus: TLS ------------------------------------------------------------------------
        p = d.part("tls")
        bonus = self.add_grade_part(no_tr("bonus_tls"), tr("Bonus — TLS and sign-in by certificate"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: a server that speaks TLS only"),
            hash="80c681d3ff6a9491",
            description=tr("""
Section @@ref:tls@@. The server of `tls1` works, in clear. In `{given}`: the certificate of the authority `ca.crt`, the certificate of the
server `server.crt` (for the names `tls1` and `tls1.{domain}`) and its key `server.key`. In `{clients}`: two client certificates with their
keys, `{client}.pem` and `{other}.pem`, for your tests.

1. The server accepts TLS connections only, on the same port. A client without a certificate may still sign in with a password.
2. The robot `{client}` signs in with its certificate, without a password. It may read the database `{database}`, nothing else. The other
   robot has no account.

To try, on `tls1`:

```
mongosh 'mongodb://tls1/{database}?tls=true&tlsCAFile={given}/ca.crt&authSource=$external&authMechanism=MONGODB-X509' \\
  --tlsCertificateKeyFile {clients}/{client}.pem
```
""").format(given=GIVEN_TLS, clients=CLIENTS_DIR, domain=d.domain, **vars(p))
            + hint(tr("""
**Hint 1.** Section @@ref:tls@@: the options of `net.tls`, and the account that goes with a certificate.
"""))
            + hint(tr("""
**Hint 2.**

- `certificateKeyFile` is **one** file, the certificate then the key: `cat server.crt server.key`. With the certificate alone:
  `Cannot read PEM key`. The server runs as `mongodb`: it must be able to read it.
- Without `allowConnectionsWithoutCertificates`, a client that has a password and no certificate is cut off.
- The account of a certificate is in the database `$external`; its name is the subject of the certificate, `openssl x509 -in FILE -noout
  -subject -nameopt RFC2253`. It has no password.
- Once TLS is required, the host in the address must be a name of the certificate: `tls1`, not `localhost`. Create the account before
  you restart the server, it is simpler.
""").format(), level=2)
            + hint(tr("""
**Hint 3.** On `tls1`:

```
{code}
```
""").format(code=_script(sol_tls(d))), level=3)
            + instructor(tr("""
**Solution.** On `tls1`:
{code}
""").format(code=_code(sol_tls(d)))),
        )
        f = at(facts, "tls", default={})
        secure = str(at(f, "clear")).startswith("failed") and at(f, "password") == "ok" and at(f, "open") == "refused"
        element(bonus, "tls_only", 2, 2 * int(secure), tr("no connection in clear; the passwords still work"), bonus=True)
        robot = at(f, "certificate_reads") == "ok"
        element(bonus, "tls_certificate", 2, 2 * int(robot), tr("the robot signs in with its certificate"), bonus=True)
        element(bonus, "tls_rights", 1, int(robot and at(f, "certificate_writes") == "refused"
                                            and at(f, "other_certificate") == "sign-in"),
                tr("it only reads; the other certificate is refused"), bonus=True)

        # -- bonus: change streams -------------------------------------------------------------
        p = d.part("streams")
        bonus = self.add_grade_part(no_tr("bonus_streams"), tr("Bonus — A program that follows a collection"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: nothing lost, nothing twice"),
            hash="b2016e83b21f58f3",
            description=tr("""
Section @@ref:streams@@. On `desk`, in `{directory}`, complete `follow.py FILE`. The program follows the collection `orders` of the
database `{database}` of `hub`: each new order gives one document in the collection `journal`, with the same `_id`, the same `customer` and
the same `amount`. It never ends.

The program may be stopped or killed at any moment, and started again with the same `FILE`. Then:

- the orders that came while it was stopped are in `journal` too: **nothing is lost**;
- an order it had already written does not stop it, and gives no second document: **nothing is there twice**.

The module `shop.py` has two functions to read and to write `FILE`. To add orders: `mongosh 'mongodb://{user}:{password}@hub/{database}'`,
then `db.orders.insertOne({{ customer: "ana", amount: 12 }})`.
""").format(directory=STREAMS_DIR, **vars(p))
            + hint(tr("""
**Hint 1.** Section @@ref:streams@@: `watch()`, the place of an event and how to start again from it.
"""))
            + hint(tr("""
**Hint 2.**

- `database.orders.watch([{{"$match": {{"operationType": "insert"}}}}], resume_after=…)`; `resume_after=None` starts from now.
- The place of an event is its `_id`; the new order is in `fullDocument`.
- Write in `journal` first, keep the place after. In the other order, a program killed between the two loses an order.
- In that order, a program killed between the two sees the same order again: `insert_one` then fails with `DuplicateKeyError`.
  `replace_one` with `upsert=True` does not.
- To try: start it, add an order, stop it with Ctrl-C, add two orders, start it again.
""").format(), level=2)
            + hint(tr("""
**Hint 3.** After the connection:

```
{code}
```
""").format(code=_after_connection(FOLLOW_SOLUTION)), level=3)
            + instructor(tr("""
**Solution.** `{directory}/follow.py`:
{code}
The evaluation kills the program at work and starts it again, first with its own file, then with a copy made a moment before.
""").format(directory=STREAMS_DIR, code=_code(FOLLOW_SOLUTION, "python"))),
        )
        f = at(desk, "streams", default={})
        live = at(f, "live", "seen") is True
        resumed = live and all(_state(at(f, moment), lost=0, wrong=0) for moment in ("stopped", "killed"))
        element(bonus, "follow_live", 2, 2 * int(live), tr("the new orders are in the journal"), bonus=True)
        element(bonus, "follow_resume", 2, 2 * int(resumed), tr("stopped or killed: no order is lost"), bonus=True)
        element(bonus, "follow_once", 1, int(resumed and _state(at(f, "again"), lost=0, more=0, wrong=0, running=True)),
                tr("an order seen again: no harm"), bonus=True)

        # -- bonus: a delayed member -----------------------------------------------------------
        p = d.part("delayed")
        bonus = self.add_grade_part(no_tr("bonus_delayed"), tr("Bonus — A member that is late on purpose"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: a delayed member"),
            hash="18de6d51199a55ee",
            description=tr("""
Section @@ref:delayed@@. `arc1` is a replica set of one member. `late` runs a server with the same key and the same name of set, not yet in the
set.

1. Add `late:27017` to the set: a hidden member, never primary, without a vote, **{hours} hours** late.
2. On `arc1`, type `accident`. Somebody deletes the documents of the shop `{shop}` in the collection `{collection}` of the database
   `{database}`; then the work goes on. (The command refuses to do it as long as `late` does not follow.)
3. The deleted documents are still on `late`. Bring them back to `arc1`. The documents that came after the accident stay.
""").format(**vars(p))
            + hint(tr("""
**Hint 1.** Section @@ref:delayed@@ has the options of the member and the way to read it. The tools to copy documents are in section
@@ref:import@@.
"""))
            + hint(tr("""
**Hint 2.**

- Give all the options at once in `rs.add({{ … }})`. A delayed member **with** a vote blocks the writes that wait for the majority; if you did
  it, `rs.reconfig(c, {{ force: true }})` is the way out.
- `rs.status()`: `late` is `STARTUP2`, then `SECONDARY`. Then `accident`.
- Read `late` directly: `directConnection=true` in the address, and the account is in `admin`.
- `mongoexport` with a `--query`, then `mongoimport` on `arc1`. With `--jsonFormat canonical`, decimals and dates keep their types.
  The database is in the address or in `--db`, not in both.
- Do not bring the whole collection back with `--drop`: the new documents would go.
""").format(), level=2)
            + hint(tr("""
**Hint 3.** On `arc1`:

```
{code}
```
""").format(code=_script(sol_delayed(d))), level=3)
            + instructor(tr("""
**Solution.** On `arc1`:
{code}
""").format(code=_code(sol_delayed(d)))),
        )
        f = at(facts, "delayed", default={})
        element(bonus, "delayed_member", 2, 2 * int(_state(
            at(f, "set", "members", f"late:{PORT}"), state="SECONDARY", priority=0, votes=0, hidden=True, delay=p.hours * 3600)),
                tr("the member and its delay"), bonus=True)
        before, later = repairs(d)
        element(bonus, "delayed_back", 2, 2 * int(at(f, "documents", "digest") == documents_digest(before + later)),
                tr("the deleted documents are back, the new ones are still there"), bonus=True)


# ---------------------------------------------------------------------------
# translations: English is the source
# ---------------------------------------------------------------------------

_TRANSLATIONS = {'fr': {
    "MongoDB: servers, documents, aggregation, indexes, programs, recovery, replication": "MongoDB : serveurs, documents, agrégation, index, programmes, restauration, réplication",
    "**Contents**\n": """**Sommaire**
""",
    "Documents instead of rows": "Des documents au lieu de lignes",
    """
A cinema keeps its films. In a relational database a film with three actors and two prizes is spread over four or five tables, and
each page of the site joins them again. A **document database** keeps the film in one piece:

```
{
  _id: ObjectId("66f0c0ffee0000000000a001"),
  title: "The Long Quay",
  year: 1987,
  actors: ["Mina Roth", "Paul Ader"],
  prizes: [ { name: "Silver Reel", year: 1988 }, { name: "Best Score", year: 1988 } ]
}
```

| relational | MongoDB |
|---|---|
| database | database |
| table | **collection** |
| row | **document**: fields, whose values may be lists and documents |
| column | field; two documents of a collection may have different fields |
| primary key | the field `_id`, unique, given by the server when you do not give it |
| join | documents nested in one another; else `$lookup` |
| table definition | none at first; a validation rule if you want one (section @@ref:rules@@) |

**What goes together is kept together.** The bookings of a screening are read with the screening: put them in it. The actors are shared by
hundreds of films and change by themselves: a collection of their own, and their `_id` in the film. A document is limited to 16 MB: a list
that grows for ever needs its own collection.

A change to **one** document is atomic: another program sees it before or after, never in the middle. This is the main reason for a good choice
of documents.

This course is about MongoDB 9.0. Its programs:

| program | role |
|---|---|
| `mongod` | the server |
| `mongos` | the router of a cluster (section @@ref:sharding@@) |
| `mongosh` | the shell: JavaScript, for people |
| `mongoimport`, `mongoexport` | CSV and JSON files |
| `mongodump`, `mongorestore`, `bsondump` | backups |
""": """
Un cinéma garde ses films. Dans une base relationnelle, un film avec trois acteurs et deux prix est réparti dans quatre ou cinq tables, et
chaque page du site les joint de nouveau. Une **base de documents** garde le film d'un seul tenant :

```
{
  _id: ObjectId("66f0c0ffee0000000000a001"),
  title: "The Long Quay",
  year: 1987,
  actors: ["Mina Roth", "Paul Ader"],
  prizes: [ { name: "Silver Reel", year: 1988 }, { name: "Best Score", year: 1988 } ]
}
```

| relationnel | MongoDB |
|---|---|
| base de données | base de données |
| table | **collection** |
| ligne | **document** : des champs, dont les valeurs peuvent être des listes et des documents |
| colonne | champ ; deux documents d'une collection peuvent avoir des champs différents |
| clé primaire | le champ `_id`, unique, donné par le serveur quand vous ne le donnez pas |
| jointure | des documents imbriqués les uns dans les autres ; sinon `$lookup` |
| définition de la table | aucune au départ ; une règle de validation si vous en voulez une (section @@ref:rules@@) |

**Ce qui va ensemble est rangé ensemble.** Les réservations d'une séance se lisent avec la séance : mettez-les dedans. Les acteurs sont
partagés par des centaines de films et changent indépendamment d'eux : une collection à part, et leur `_id` dans le film. Un document est
limité à 16 Mo : une liste qui grandit sans fin a besoin de sa propre collection.

La modification d'**un** document est atomique : un autre programme le voit avant ou après, jamais au milieu. C'est la principale raison de
bien choisir ses documents.

Ce cours porte sur MongoDB 9.0. Ses programmes :

| programme | rôle |
|---|---|
| `mongod` | le serveur |
| `mongos` | le routeur d'un cluster (section @@ref:sharding@@) |
| `mongosh` | le shell : du JavaScript, pour les humains |
| `mongoimport`, `mongoexport` | les fichiers CSV et JSON |
| `mongodump`, `mongorestore`, `bsondump` | les sauvegardes |
""",
    "The server and its shell": "Le serveur et son shell",
    """
The configuration is `/etc/mongod.conf`, in YAML: levels are made with **two spaces**, never with tabs.

```
storage:
  dbPath: /var/lib/mongodb
  wiredTiger:
    engineConfig:
      cacheSizeGB: 1
systemLog:
  destination: file
  path: /var/log/mongodb/mongod.log
  logAppend: true
net:
  port: 27017
  bindIp: localhost,db.example.org
security:
  authorization: enabled
operationProfiling:
  slowOpThresholdMs: 200
```

- `bindIp`: the addresses, or names, where the server listens. The default is `localhost` only. An address the machine does not have stops the
  server.
- `cacheSizeGB`: the memory for the documents in use, at least 0.25. The default is half of the memory of the machine: too much when the
  machine does something else.
- `authorization`: **disabled by default**. Everybody who reaches the port may then do everything.
- `slowOpThresholdMs`: an operation that takes longer is written in the log, with its plan.

```
systemctl start mongod         # now
systemctl enable mongod        # at each start of the machine
systemctl status mongod
journalctl -u mongod
tail /var/log/mongodb/mongod.log
```

`systemctl start` comes back **before** the server is ready, and says nothing when it stops a second later: look at `status`. An error in the file
is told in the journal. What happens later is in the log, one JSON document per line; `"s"` is the severity (`I` information, `W` warning, `E`
error, `F` fatal):

```
grep -E '"s":"(E|F)"' /var/log/mongodb/mongod.log | tail -5
```

The files of `dbPath` belong to the account `mongodb`. A server started once by hand, as root, leaves files that the service cannot read any
more.

**The shell.** `mongosh` takes an address:

```
mongosh                                                     # localhost, port 27017
mongosh --port 27099
mongosh 'mongodb://mia:herPassword@db.example.org:27017/cinema'
```

Put the address between quotes: `&`, `?` and `$` mean something else to the shell of the system. In `mongosh`:

```
show dbs
use cinema                     // the database of the next commands; it is made by the first insertion
show collections
db.films.findOne()
db.getSiblingDB("other").news.countDocuments()
exit
```

A script goes on the standard input, or in `--eval`:

```
mongosh --quiet 'mongodb://db.example.org/cinema' --eval 'db.films.countDocuments()'
```
""": """
La configuration est `/etc/mongod.conf`, en YAML : les niveaux se marquent avec **deux espaces**, jamais avec des tabulations.

```
storage:
  dbPath: /var/lib/mongodb
  wiredTiger:
    engineConfig:
      cacheSizeGB: 1
systemLog:
  destination: file
  path: /var/log/mongodb/mongod.log
  logAppend: true
net:
  port: 27017
  bindIp: localhost,db.example.org
security:
  authorization: enabled
operationProfiling:
  slowOpThresholdMs: 200
```

- `bindIp` : les adresses, ou les noms, où le serveur écoute. Par défaut, `localhost` seulement. Une adresse que la machine n'a pas arrête le
  serveur.
- `cacheSizeGB` : la mémoire pour les documents en cours d'utilisation, au moins 0.25. Par défaut, la moitié de la mémoire de la machine :
  c'est trop quand la machine fait autre chose.
- `authorization` : **désactivée par défaut**. Tous ceux qui atteignent le port peuvent alors tout faire.
- `slowOpThresholdMs` : une opération qui dure plus longtemps est écrite dans le journal du serveur, avec son plan.

```
systemctl start mongod         # maintenant
systemctl enable mongod        # à chaque démarrage de la machine
systemctl status mongod
journalctl -u mongod
tail /var/log/mongodb/mongod.log
```

`systemctl start` rend la main **avant** que le serveur soit prêt, et ne dit rien quand il s'arrête une seconde plus tard : regardez `status`.
Une erreur dans le fichier est signalée dans le journal de systemd. Ce qui arrive ensuite est dans le journal du serveur, un document JSON par
ligne ; `"s"` est la gravité (`I` information, `W` avertissement, `E` erreur, `F` erreur fatale) :

```
grep -E '"s":"(E|F)"' /var/log/mongodb/mongod.log | tail -5
```

Les fichiers de `dbPath` appartiennent au compte `mongodb`. Un serveur démarré une fois à la main, en root, laisse des fichiers que le service
ne peut plus lire.

**Le shell.** `mongosh` prend une adresse :

```
mongosh                                                     # localhost, port 27017
mongosh --port 27099
mongosh 'mongodb://mia:herPassword@db.example.org:27017/cinema'
```

Mettez l'adresse entre apostrophes : `&`, `?` et `$` ont un autre sens pour le shell du système. Dans `mongosh` :

```
show dbs
use cinema                     // la base des commandes suivantes ; la première insertion la crée
show collections
db.films.findOne()
db.getSiblingDB("other").news.countDocuments()
exit
```

Un script se donne sur l'entrée standard, ou dans `--eval` :

```
mongosh --quiet 'mongodb://db.example.org/cinema' --eval 'db.films.countDocuments()'
```
""",
    "Accounts and roles": "Comptes et rôles",
    """
**The first account.** With `authorization: enabled` and no account yet, a client on the machine itself, through `localhost`, may create **one**
account (the *localhost exception*). Make it an administrator:

```
use admin
db.createUser({ user: "root1", pwd: "aPassword", roles: ["root"] })
```

The door is then closed: sign in for the next ones.

**An account belongs to a database**, the one where it was created. This database is given again at each sign-in:

```
use cinema
db.createUser({ user: "mia", pwd: "herPassword", roles: ["readWrite"] })
```

| address | the account is looked for in |
|---|---|
| `mongodb://mia:herPassword@db/cinema` | `cinema`: the database of the address |
| `mongodb://root1:aPassword@db/` | `admin`: no database in the address |
| `mongodb://root1:aPassword@db/cinema?authSource=admin` | `admin`; and `db` is `cinema` |

A wrong password, a wrong account and a wrong database give the same answer: `Authentication failed.`

**The roles** say what an account may do. A role is given for a database: `"readWrite"` is the one of the current database, `{ role: "read", db:
"archive" }` another one.

| role | allows |
|---|---|
| `read` | to read all the collections of the database |
| `readWrite` | and to change the documents, to create collections and indexes |
| `dbAdmin` | indexes, validation rules, statistics; not the documents |
| `userAdmin` | the accounts of the database |
| `readAnyDatabase`, `readWriteAnyDatabase`, `clusterAdmin`, `root` | everywhere; in `admin` only |

**A role of your own** when these allow too much: a list of *privileges*, each one a resource (a database, a collection; an empty name means all of
them) and actions:

```
use cinema
db.createRole({
  role: "seePrices",
  privileges: [ { resource: { db: "cinema", collection: "prices" }, actions: ["find"] } ],
  roles: []
})
db.createUser({ user: "display", pwd: "itsPassword", roles: ["seePrices"] })
```

Other actions: `insert`, `update`, `remove`, `createIndex`, `listCollections`. Then:

```
db.getUsers()
db.getUser("mia")
db.changeUserPassword("mia", "anotherPassword")
db.grantRolesToUser("mia", [{ role: "read", db: "archive" }])
db.revokeRolesFromUser("mia", ["readWrite"])
db.dropUser("mia")
```

What an account may not do is answered with `not authorized on cinema to execute command`.
""": """
**Le premier compte.** Avec `authorization: enabled` et encore aucun compte, un client de la machine elle-même, par `localhost`, peut créer
**un** compte (la *localhost exception*). Faites-en un administrateur :

```
use admin
db.createUser({ user: "root1", pwd: "aPassword", roles: ["root"] })
```

La porte est ensuite fermée : connectez-vous pour créer les suivants.

**Un compte appartient à une base**, celle où il a été créé. On redonne cette base à chaque connexion :

```
use cinema
db.createUser({ user: "mia", pwd: "herPassword", roles: ["readWrite"] })
```

| adresse | le compte est cherché dans |
|---|---|
| `mongodb://mia:herPassword@db/cinema` | `cinema` : la base de l'adresse |
| `mongodb://root1:aPassword@db/` | `admin` : pas de base dans l'adresse |
| `mongodb://root1:aPassword@db/cinema?authSource=admin` | `admin` ; et `db` désigne `cinema` |

Un mauvais mot de passe, un mauvais compte et une mauvaise base donnent la même réponse : `Authentication failed.`

**Les rôles** disent ce qu'un compte peut faire. Un rôle est donné pour une base : `"readWrite"` est celui de la base courante, `{ role: "read", db:
"archive" }` celui d'une autre.

| rôle | permet |
|---|---|
| `read` | de lire toutes les collections de la base |
| `readWrite` | et de modifier les documents, de créer des collections et des index |
| `dbAdmin` | les index, les règles de validation, les statistiques ; pas les documents |
| `userAdmin` | les comptes de la base |
| `readAnyDatabase`, `readWriteAnyDatabase`, `clusterAdmin`, `root` | partout ; dans `admin` seulement |

**Un rôle à vous** quand ceux-là permettent trop : une liste de *privilèges*, chacun fait d'une ressource (une base, une collection ; un nom vide
les désigne toutes) et d'actions :

```
use cinema
db.createRole({
  role: "seePrices",
  privileges: [ { resource: { db: "cinema", collection: "prices" }, actions: ["find"] } ],
  roles: []
})
db.createUser({ user: "display", pwd: "itsPassword", roles: ["seePrices"] })
```

D'autres actions : `insert`, `update`, `remove`, `createIndex`, `listCollections`. Ensuite :

```
db.getUsers()
db.getUser("mia")
db.changeUserPassword("mia", "anotherPassword")
db.grantRolesToUser("mia", [{ role: "read", db: "archive" }])
db.revokeRolesFromUser("mia", ["readWrite"])
db.dropUser("mia")
```

Ce qu'un compte n'a pas le droit de faire reçoit la réponse `not authorized on cinema to execute command`.
""",
    "Values have types": "Les valeurs ont un type",
    """
A document is stored in **BSON**, a binary JSON with more types. The type counts: `"12"`, `12` and `12.0` are not the same thing, a text is never
equal to a number, and dates kept as texts cannot be subtracted.

| type | name | in `mongosh` |
|---|---|---|
| text | `string` | `"abc"` |
| 32-bit integer | `int` | `12`, `Int32(12)` |
| 64-bit integer | `long` | `Long("12")` |
| floating point | `double` | `12.5`, `Double(12)` |
| decimal | `decimal` | `Decimal128("12.50")` |
| date | `date` | `ISODate("1999-12-31")`: an instant, in UTC |
| array, document | `array`, `object` | `[1, 2]`, `{ a: 1 }` |
| boolean, nothing | `bool`, `null` | `true`, `null` |

**An amount of money is a decimal.** In floating point, 0.1 + 0.2 is not 0.3.

To see and to look for types:

```
db.films.aggregate([ { $group: { _id: { $type: "$year" }, n: { $sum: 1 } } } ])
db.films.find({ year: { $type: "string" } })
```

A field that is absent and a field that is `null` are two things. `{ prizes: null }` finds both; `{ prizes: { $exists: false } }` only the first.
""": """
Un document est stocké en **BSON**, un JSON binaire avec davantage de types. Le type compte : `"12"`, `12` et `12.0` ne sont pas la même chose, un
texte n'est jamais égal à un nombre, et des dates gardées sous forme de textes ne se soustraient pas.

| type | nom | dans `mongosh` |
|---|---|---|
| texte | `string` | `"abc"` |
| entier sur 32 bits | `int` | `12`, `Int32(12)` |
| entier sur 64 bits | `long` | `Long("12")` |
| virgule flottante | `double` | `12.5`, `Double(12)` |
| décimal | `decimal` | `Decimal128("12.50")` |
| date | `date` | `ISODate("1999-12-31")` : un instant, en UTC |
| tableau, document | `array`, `object` | `[1, 2]`, `{ a: 1 }` |
| booléen, rien | `bool`, `null` | `true`, `null` |

**Une somme d'argent est un décimal.** En virgule flottante, 0,1 + 0,2 ne fait pas 0,3.

Pour voir et pour chercher les types :

```
db.films.aggregate([ { $group: { _id: { $type: "$year" }, n: { $sum: 1 } } } ])
db.films.find({ year: { $type: "string" } })
```

Un champ absent et un champ qui vaut `null` sont deux choses différentes. `{ prizes: null }` trouve les deux ; `{ prizes: { $exists: false } }`
seulement le premier.
""",
    "Files: import and export": "Les fichiers : import et export",
    """
```
mongoimport --uri 'mongodb://mia:herPassword@db/cinema' --collection films --jsonArray films.json
```

`--jsonArray` is for a file that is one list; without it, one document per line. JSON knows neither dates nor decimals: they arrive as texts and as
doubles, unless the file is in *extended JSON*, `{ "$date": "1999-12-31T00:00:00Z" }`, `{ "$numberDecimal": "12.50" }`.

**A CSV file** has no types at all. With `--headerline`, `mongoimport` takes the names from the first line and guesses: what looks like a number
becomes one, a date stays a text, an empty cell gives an empty text. To decide yourself, name the fields **with their types**:

```
tail -n +2 halls.csv | mongoimport --uri 'mongodb://mia:herPassword@db/cinema' --collection halls \\
  --type csv --columnsHaveTypes --ignoreBlanks \\
  --fields 'name.string(),seats.int32(),rent.decimal(),opened.date(2006-01-02)'
```

- `tail -n +2` leaves the first line out: the names are now in `--fields`.
- `date(…)` shows the layout with a fixed day, the 2nd of January 2006, 15:04:05: `2006-01-02` is year-month-day, `02/01/2006` day/month/year.
- `--ignoreBlanks`: no field for an empty cell.
- A cell that is not of its type stops the import; `--parseGrace skipRow` goes on without it.
- `--drop` empties the collection first.

The other way, `mongoexport`; canonical JSON keeps every type:

```
mongoexport --uri 'mongodb://mia:herPassword@db/cinema' --collection halls \\
  --query '{ "seats": { "$gte": 200 } }' --jsonFormat canonical --out halls.json
```

In `--query` the names are between double quotes: it is JSON, not JavaScript.

The database is in the address, or in `--db`, not in both. An administrator, whose account is in `admin`, writes
`'mongodb://root1:aPassword@db/?authSource=admin' --db cinema`.
""": """
```
mongoimport --uri 'mongodb://mia:herPassword@db/cinema' --collection films --jsonArray films.json
```

`--jsonArray` sert pour un fichier qui est une seule liste ; sans lui, un document par ligne. JSON ne connaît ni les dates ni les décimaux : ils
arrivent en textes et en doubles, sauf si le fichier est en *JSON étendu*, `{ "$date": "1999-12-31T00:00:00Z" }`, `{ "$numberDecimal": "12.50" }`.

**Un fichier CSV** n'a aucun type. Avec `--headerline`, `mongoimport` prend les noms dans la première ligne et devine : ce qui ressemble à un
nombre en devient un, une date reste un texte, une cellule vide donne un texte vide. Pour décider vous-même, nommez les champs **avec leurs
types** :

```
tail -n +2 halls.csv | mongoimport --uri 'mongodb://mia:herPassword@db/cinema' --collection halls \\
  --type csv --columnsHaveTypes --ignoreBlanks \\
  --fields 'name.string(),seats.int32(),rent.decimal(),opened.date(2006-01-02)'
```

- `tail -n +2` écarte la première ligne : les noms sont maintenant dans `--fields`.
- `date(…)` montre le format avec un jour fixe, le 2 janvier 2006 à 15:04:05 : `2006-01-02` signifie année-mois-jour, `02/01/2006`
  jour/mois/année.
- `--ignoreBlanks` : pas de champ pour une cellule vide.
- Une cellule qui n'est pas de son type arrête l'import ; `--parseGrace skipRow` continue sans elle.
- `--drop` vide d'abord la collection.

Dans l'autre sens, `mongoexport` ; le JSON canonique garde tous les types :

```
mongoexport --uri 'mongodb://mia:herPassword@db/cinema' --collection halls \\
  --query '{ "seats": { "$gte": 200 } }' --jsonFormat canonical --out halls.json
```

Dans `--query`, les noms sont entre guillemets : c'est du JSON, pas du JavaScript.

La base est dans l'adresse, ou dans `--db`, pas dans les deux. Un administrateur, dont le compte est dans `admin`, écrit
`'mongodb://root1:aPassword@db/?authSource=admin' --db cinema`.
""",
    "Queries": "Les requêtes",
    """
```
db.films.find({ year: 1987 })
db.films.find({ year: { $gte: 1980, $lt: 1990 }, actors: "Mina Roth" })
db.films.find({ "prizes.name": "Silver Reel" }, { title: 1, year: 1, _id: 0 })
db.films.find().sort({ year: -1, title: 1 }).limit(5)
db.films.countDocuments({ year: 1987 })
```

- Several conditions: all of them must hold. `$or: [ …, … ]` for one of them, `$in: [ … ]` for one of several values.
- `actors: "Mina Roth"` finds the films whose **list** holds this value.
- `"prizes.name"`, between quotes, goes into nested documents, those of a list too. When two conditions must hold for the **same** element, use
  `prizes: { $elemMatch: { name: "Silver Reel", year: 1988 } }`.
- The second argument chooses the fields.
""": """
```
db.films.find({ year: 1987 })
db.films.find({ year: { $gte: 1980, $lt: 1990 }, actors: "Mina Roth" })
db.films.find({ "prizes.name": "Silver Reel" }, { title: 1, year: 1, _id: 0 })
db.films.find().sort({ year: -1, title: 1 }).limit(5)
db.films.countDocuments({ year: 1987 })
```

- Plusieurs conditions : toutes doivent être vraies. `$or: [ …, … ]` pour l'une d'elles, `$in: [ … ]` pour l'une de plusieurs valeurs.
- `actors: "Mina Roth"` trouve les films dont la **liste** contient cette valeur.
- `"prizes.name"`, entre guillemets, descend dans les documents imbriqués, ceux d'une liste aussi. Quand deux conditions doivent être vraies pour
  le **même** élément, utilisez `prizes: { $elemMatch: { name: "Silver Reel", year: 1988 } }`.
- Le deuxième argument choisit les champs.
""",
    "Changing documents": "Modifier des documents",
    """
```
db.films.insertOne({ title: "Salt", year: 2003 })
db.films.updateOne({ title: "Salt" }, { $set: { year: 2004 } })
db.films.updateMany({ year: { $lt: 1930 } }, { $set: { silent: true }, $unset: { rating: "" } })
db.films.replaceOne({ title: "Salt" }, { title: "Salt", year: 2004 }, { upsert: true })
db.films.deleteOne({ title: "Salt" })
```

`updateMany` answers with `matchedCount`, the documents found, and `modifiedCount`, those that changed. `upsert: true` inserts the document when
none is found.

| operator | does |
|---|---|
| `$set`, `$unset`, `$rename` | gives, takes away, renames a field |
| `$inc` | adds a number (negative too) |
| `$push`, `$addToSet`, `$pull` | adds to a list; adds if it is not there; takes out |

**An update that computes.** In these operators a value is fixed: `$set: { title: "$old" }` writes the text `$old`, dollar included. With a
**list** as second argument, the update is a small pipeline, and `"$old"` is the value of the field:

```
db.films.updateMany({}, [
  { $set: { key: { $toUpper: "$title" }, decade: { $subtract: ["$year", { $mod: ["$year", 10] }] } } },
  { $unset: "rating" }
])
```

Useful there: `$toLower`, `$toUpper`, `$concat`, `$split: ["$text", ","]` (a text cut into a list), `$dateFromString: { dateString: "$text" }`,
`$toDecimal`, `$toInt`, `$round`, `$ifNull`, `$cond`. A value that cannot be converted stops the update.

**The elements of a list.** `$[]` is every element; `$[name]` those that satisfy the filter of this name:

```
db.films.updateMany({}, { $set: { "prizes.$[p].country": "France" } },
  { arrayFilters: [ { "p.name": "Silver Reel" } ] })
```
""": """
```
db.films.insertOne({ title: "Salt", year: 2003 })
db.films.updateOne({ title: "Salt" }, { $set: { year: 2004 } })
db.films.updateMany({ year: { $lt: 1930 } }, { $set: { silent: true }, $unset: { rating: "" } })
db.films.replaceOne({ title: "Salt" }, { title: "Salt", year: 2004 }, { upsert: true })
db.films.deleteOne({ title: "Salt" })
```

`updateMany` répond avec `matchedCount`, les documents trouvés, et `modifiedCount`, ceux qui ont changé. `upsert: true` insère le document quand
aucun n'est trouvé.

| opérateur | effet |
|---|---|
| `$set`, `$unset`, `$rename` | donne, enlève, renomme un champ |
| `$inc` | ajoute un nombre (négatif aussi) |
| `$push`, `$addToSet`, `$pull` | ajoute à une liste ; ajoute s'il n'y est pas ; retire |

**Une modification qui calcule.** Dans ces opérateurs, une valeur est fixe : `$set: { title: "$old" }` écrit le texte `$old`, dollar compris. Avec
une **liste** comme deuxième argument, la modification est un petit pipeline, et `"$old"` est la valeur du champ :

```
db.films.updateMany({}, [
  { $set: { key: { $toUpper: "$title" }, decade: { $subtract: ["$year", { $mod: ["$year", 10] }] } } },
  { $unset: "rating" }
])
```

Utiles ici : `$toLower`, `$toUpper`, `$concat`, `$split: ["$text", ","]` (un texte découpé en liste), `$dateFromString: { dateString: "$text" }`,
`$toDecimal`, `$toInt`, `$round`, `$ifNull`, `$cond`. Une valeur impossible à convertir arrête la modification.

**Les éléments d'une liste.** `$[]` désigne tous les éléments ; `$[nom]` ceux qui satisfont le filtre de ce nom :

```
db.films.updateMany({}, { $set: { "prizes.$[p].country": "France" } },
  { arrayFilters: [ { "p.name": "Silver Reel" } ] })
```
""",
    "Rules on the documents": "Des règles sur les documents",
    """
A **validation rule** makes the server refuse the documents that do not follow it, whatever the program that writes them. It is written in *JSON
Schema*:

```
db.runCommand({ collMod: "halls", validator: { $jsonSchema: {
  bsonType: "object",
  required: ["name", "seats"],
  properties: {
    name:   { bsonType: "string", pattern: "^Hall [A-Z]$" },
    seats:  { bsonType: "int", minimum: 20, maximum: 1500 },
    rent:   { bsonType: ["decimal", "null"] },
    doors:  { bsonType: "array", items: { bsonType: "string" }, minItems: 1 }
  }
} } })
```

`collMod` is for a collection that exists; for a new one, `db.createCollection("halls", { validator: … })`.

- A field described in `properties` may be **absent**: only `required` asks for it.
- The other fields are accepted, unless `additionalProperties: false` (then describe `_id` too).
- `pattern` is a regular expression that may match in the middle of the text: `^` and `$` hold both ends.
- `minimum` and `maximum` are accepted values.

A refusal says `Document failed validation`, and `mongosh` shows which rule. The documents that were there **before** the rule are not checked.
They stay, and their next change is refused if they do not follow it. To find them:

```
db.halls.find({ $nor: [ { $jsonSchema: … } ] })
```

A rule looks at one document at a time. That a value is **not there twice** is the work of a unique index:

```
db.halls.createIndex({ name: 1 }, { unique: true })
```

Its refusal is `E11000 duplicate key error`. It cannot be created while there are duplicates.
""": """
Avec une **règle de validation**, le serveur refuse les documents qui ne la respectent pas, quel que soit le programme qui les écrit. Elle s'écrit
en *JSON Schema* :

```
db.runCommand({ collMod: "halls", validator: { $jsonSchema: {
  bsonType: "object",
  required: ["name", "seats"],
  properties: {
    name:   { bsonType: "string", pattern: "^Hall [A-Z]$" },
    seats:  { bsonType: "int", minimum: 20, maximum: 1500 },
    rent:   { bsonType: ["decimal", "null"] },
    doors:  { bsonType: "array", items: { bsonType: "string" }, minItems: 1 }
  }
} } })
```

`collMod` est pour une collection qui existe ; pour une nouvelle, `db.createCollection("halls", { validator: … })`.

- Un champ décrit dans `properties` peut être **absent** : seul `required` l'exige.
- Les autres champs sont acceptés, sauf avec `additionalProperties: false` (décrivez alors aussi `_id`).
- `pattern` est une expression régulière, qui peut correspondre au milieu du texte : `^` et `$` fixent les deux bouts.
- `minimum` et `maximum` sont des valeurs acceptées.

Un refus dit `Document failed validation`, et `mongosh` montre quelle règle n'est pas respectée. Les documents présents **avant** la règle ne sont
pas vérifiés. Ils restent, et leur prochaine modification est refusée s'ils ne la respectent pas. Pour les trouver :

```
db.halls.find({ $nor: [ { $jsonSchema: … } ] })
```

Une règle regarde un document à la fois. Qu'une valeur **ne soit pas présente deux fois**, c'est le travail d'un index unique :

```
db.halls.createIndex({ name: 1 }, { unique: true })
```

Son refus est `E11000 duplicate key error`. Il ne peut pas être créé tant qu'il y a des doublons.
""",
    "Aggregation": "L'agrégation",
    """
A **pipeline** is a list of stages. The documents of the collection enter the first one; each stage gives its documents to the next.

```
db.tickets.aggregate([
  { $match: { kind: "evening" } },
  { $group: { _id: "$film", sold: { $sum: 1 }, income: { $sum: "$price" }, dearest: { $max: "$price" } } },
  { $match: { sold: { $gt: 1000 } } },
  { $sort: { income: -1 } }
])
```

`"$film"`, with a dollar, is the value of the field. A name on the left of `:` has none.

| stage | does |
|---|---|
| `$match` | keeps the documents that satisfy a query |
| `$group` | one document per value of `_id`; the other fields are computed: `$sum`, `$avg`, `$min`, `$max`, `$push`, `$addToSet` |
| `$project`, `$set`, `$unset` | chooses, computes, takes away fields |
| `$unwind` | one document per element of a list |
| `$lookup` | adds the documents of another collection |
| `$setWindowFields` | computes over the neighbours of a document |
| `$sort`, `$limit`, `$count` | |

`$sum: 1` counts, `$sum: "$price"` adds, `$sum: { $multiply: ["$price", "$seats"] }` adds a computed value. A `$match` **before** `$group` chooses the
documents that are counted, a `$match` **after** it chooses among the groups.

**`$unwind`.** A film with three actors gives three documents, the same ones except for `actors`:

```
db.films.aggregate([ { $unwind: "$actors" }, { $group: { _id: "$actors", films: { $sum: 1 } } } ])
```

**`$lookup`** is the join:

```
{ $lookup: { from: "halls", localField: "hall", foreignField: "name", as: "place" } }
```

`place` is a **list**: empty when nothing matches. `{ $unwind: "$place" }` makes it a document; then `"$place.seats"` is a value.

**Windows.** `$group` replaces the documents, `$setWindowFields` keeps them all and adds fields computed over a window:

```
{ $setWindowFields: {
    partitionBy: "$sensor",                 // each sensor by itself
    sortBy: { at: 1 },
    output: {
      count: { $sum: 1, window: { documents: ["unbounded", "current"] } },
      warmest: { $max: "$degrees", window: { range: [-23, 0], unit: "hour" } }
} } }
```

`documents` counts documents: `["unbounded", "current"]` goes from the first one to this one, `[-1, 1]` takes the neighbours. `range` with a `unit`
measures time on the field of `sortBy`: `[-23, 0]` goes from 23 hours before to now, whether there are two measures or fifty in it. When
measures are missing, only the second form is right.
""": """
Un **pipeline** est une liste d'étapes. Les documents de la collection entrent dans la première ; chaque étape donne ses documents à la suivante.

```
db.tickets.aggregate([
  { $match: { kind: "evening" } },
  { $group: { _id: "$film", sold: { $sum: 1 }, income: { $sum: "$price" }, dearest: { $max: "$price" } } },
  { $match: { sold: { $gt: 1000 } } },
  { $sort: { income: -1 } }
])
```

`"$film"`, avec un dollar, est la valeur du champ. Un nom à gauche de `:` n'en a pas.

| étape | effet |
|---|---|
| `$match` | garde les documents qui satisfont une requête |
| `$group` | un document par valeur de `_id` ; les autres champs sont calculés : `$sum`, `$avg`, `$min`, `$max`, `$push`, `$addToSet` |
| `$project`, `$set`, `$unset` | choisit, calcule, enlève des champs |
| `$unwind` | un document par élément d'une liste |
| `$lookup` | ajoute les documents d'une autre collection |
| `$setWindowFields` | calcule sur les voisins d'un document |
| `$sort`, `$limit`, `$count` | |

`$sum: 1` compte, `$sum: "$price"` additionne, `$sum: { $multiply: ["$price", "$seats"] }` additionne une valeur calculée. Un `$match` **avant**
`$group` choisit les documents comptés, un `$match` **après** choisit parmi les groupes.

**`$unwind`.** Un film avec trois acteurs donne trois documents, identiques sauf pour `actors` :

```
db.films.aggregate([ { $unwind: "$actors" }, { $group: { _id: "$actors", films: { $sum: 1 } } } ])
```

**`$lookup`** est la jointure :

```
{ $lookup: { from: "halls", localField: "hall", foreignField: "name", as: "place" } }
```

`place` est une **liste** : vide quand rien ne correspond. `{ $unwind: "$place" }` en fait un document ; `"$place.seats"` est alors une valeur.

**Les fenêtres.** `$group` remplace les documents, `$setWindowFields` les garde tous et ajoute des champs calculés sur une fenêtre :

```
{ $setWindowFields: {
    partitionBy: "$sensor",                 // chaque capteur séparément
    sortBy: { at: 1 },
    output: {
      count: { $sum: 1, window: { documents: ["unbounded", "current"] } },
      warmest: { $max: "$degrees", window: { range: [-23, 0], unit: "hour" } }
} } }
```

`documents` compte des documents : `["unbounded", "current"]` va du premier à celui-ci, `[-1, 1]` prend les voisins. `range` avec une `unit` mesure
un temps sur le champ de `sortBy` : `[-23, 0]` va de 23 heures avant jusqu'à maintenant, qu'il y ait dedans deux mesures ou cinquante. Quand des
mesures manquent, seule la seconde forme est juste.
""",
    "Views": "Les vues",
    """
A pipeline that has a name and is read like a collection:

```
db.createView("popular", "tickets", [
  { $group: { _id: "$film", sold: { $sum: 1 } } },
  { $match: { sold: { $gt: 1000 } } }
])
db.popular.find().sort({ sold: -1 })
```

Nothing is stored: the pipeline runs at each reading, on the documents of that moment. `db.getCollectionInfos({ name: "popular" })` shows it,
`db.popular.drop()` removes the view and no document. To change it, drop it and create it again.
""": """
Un pipeline qui porte un nom et se lit comme une collection :

```
db.createView("popular", "tickets", [
  { $group: { _id: "$film", sold: { $sum: 1 } } },
  { $match: { sold: { $gt: 1000 } } }
])
db.popular.find().sort({ sold: -1 })
```

Rien n'est stocké : le pipeline s'exécute à chaque lecture, sur les documents du moment. `db.getCollectionInfos({ name: "popular" })` le montre,
`db.popular.drop()` supprime la vue et aucun document. Pour la changer, supprimez-la et créez-la de nouveau.
""",
    "Indexes": "Les index",
    """
Without an index the server reads the whole collection for each query. An **index** is a sorted list of the values of some fields, with the place of
each document. There is always one on `_id`.

```
db.tickets.createIndex({ film: 1, sold: -1, price: 1 })
db.tickets.getIndexes()
db.tickets.dropIndex("film_1_sold_-1_price_1")
```

`1` is ascending, `-1` descending. The name is made of the fields.

**The order of the fields.** Think of a phone book, sorted by name, then by first name: good for a name, good for a name and a first name, useless
for a first name alone. An index on `(a, b, c)` therefore serves queries on `a`, on `a, b` and on `a, b, c`; an index on `a` alone next to it brings
nothing, and each insertion pays for it.

For a query with several conditions and a sort, the usual order is **E, S, R**:

1. **E**quality: the fields compared with one value;
2. **S**ort: the fields of the sort, in its directions (or all reversed);
3. **R**ange: the fields compared with `$gt`, `$lte`, `$ne`…

Behind the equality the entries are already in the order of the sort: the server reads them one after another and stops at the limit. With the range
before the sort, it must collect everything and sort it in memory. The range at the end still helps: the entries that do not match are thrown away
without reading their documents.

**An index on a list** (*multikey*) has one entry per element. Nothing special to write: `createIndex({ actors: 1, year: 1 })`.

**A partial index** holds only some documents: smaller, and cheaper to keep.

```
db.tickets.createIndex({ sold: 1 }, { partialFilterExpression: { refund: "asked" } })
```

A query uses it only when it asks for `refund: "asked"` itself: else the index might miss documents.

**A collation** says how texts are compared. With `strength: 2`, upper and lower case are equal:

```
db.people.createIndex({ city: 1 }, { collation: { locale: "en", strength: 2 } })
db.people.find({ city: "OSLO" }).collation({ locale: "en", strength: 2 })
```

The index and the query must have the **same** collation. A query without it does not use this index for a text.

**An index that deletes** (*TTL*), on a date: a document goes away when the date is older than the delay.

```
db.visits.createIndex({ at: 1 }, { expireAfterSeconds: 30 * 86400 })
```

A task of the server looks once a minute. The field must be a date: with a text, nothing ever goes away. To change the delay, use `collMod`; the
same index with another delay is refused.

**A hidden index** is kept up to date and never used: `db.tickets.hideIndex(NAME)` shows what would happen without it, `unhideIndex(NAME)` brings it
back at once.
""": """
Sans index, le serveur lit toute la collection à chaque requête. Un **index** est une liste triée des valeurs de quelques champs, avec la place de
chaque document. Il y en a toujours un sur `_id`.

```
db.tickets.createIndex({ film: 1, sold: -1, price: 1 })
db.tickets.getIndexes()
db.tickets.dropIndex("film_1_sold_-1_price_1")
```

`1` est l'ordre croissant, `-1` l'ordre décroissant. Le nom est fait avec les champs.

**L'ordre des champs.** Pensez à un annuaire, trié par nom, puis par prénom : bon pour un nom, bon pour un nom et un prénom, inutile pour un prénom
seul. Un index sur `(a, b, c)` sert donc les requêtes sur `a`, sur `a, b` et sur `a, b, c` ; un index sur `a` seul à côté de lui n'apporte rien, et
chaque insertion le paie.

Pour une requête avec plusieurs conditions et un tri, l'ordre habituel est **E, S, R** (en anglais *equality, sort, range*) :

1. l'**é**galité : les champs comparés à une seule valeur ;
2. le tri (**s**ort) : les champs du tri, dans ses sens (ou tous inversés) ;
3. l'intervalle (**r**ange) : les champs comparés avec `$gt`, `$lte`, `$ne`…

Derrière l'égalité, les entrées sont déjà dans l'ordre du tri : le serveur les lit l'une après l'autre et s'arrête à la limite. Avec l'intervalle
avant le tri, il doit tout rassembler et le trier en mémoire. L'intervalle à la fin aide encore : les entrées qui ne conviennent pas sont écartées
sans lire leurs documents.

**Un index sur une liste** (*multikey*) a une entrée par élément. Rien de particulier à écrire : `createIndex({ actors: 1, year: 1 })`.

**Un index partiel** ne contient que certains documents : plus petit, et moins cher à tenir à jour.

```
db.tickets.createIndex({ sold: 1 }, { partialFilterExpression: { refund: "asked" } })
```

Une requête ne l'utilise que si elle demande elle-même `refund: "asked"` : sinon, il pourrait manquer des documents dans l'index.

**Une collation** dit comment les textes se comparent. Avec `strength: 2`, majuscules et minuscules sont égales :

```
db.people.createIndex({ city: 1 }, { collation: { locale: "en", strength: 2 } })
db.people.find({ city: "OSLO" }).collation({ locale: "en", strength: 2 })
```

L'index et la requête doivent avoir la **même** collation. Une requête sans elle n'utilise pas cet index pour un texte.

**Un index qui supprime** (*TTL*), sur une date : un document disparaît quand la date est plus ancienne que le délai.

```
db.visits.createIndex({ at: 1 }, { expireAfterSeconds: 30 * 86400 })
```

Une tâche du serveur regarde une fois par minute. Le champ doit être une date : avec un texte, rien ne disparaît jamais. Pour changer le délai,
utilisez `collMod` ; le même index avec un autre délai est refusé.

**Un index caché** est tenu à jour et jamais utilisé : `db.tickets.hideIndex(NOM)` montre ce qui se passerait sans lui, `unhideIndex(NOM)` le ramène
aussitôt.
""",
    "What the server does with a query": "Ce que le serveur fait d'une requête",
    """
```
db.tickets.find({ film: "Salt", price: { $gte: 9 } }).sort({ sold: -1 }).limit(10).explain("executionStats")
```

In `queryPlanner.winningPlan`, the stages, from the outside to the inside (`inputStage`):

| stage | means |
|---|---|
| `COLLSCAN` | reads the whole collection |
| `IXSCAN` | reads a part of an index: `indexName`, `indexBounds` |
| `FETCH` | takes the documents of these entries; `filter` is what is still checked on them |
| `SORT` | sorts in memory |
| `LIMIT`, `PROJECTION_…` | |

A very simple search by one value may show `EXPRESS_IXSCAN`: an index too.

In `executionStats`, three numbers to compare:

| number | |
|---|---|
| `nReturned` | the documents of the answer |
| `totalKeysExamined` | the entries of indexes that were read |
| `totalDocsExamined` | the documents that were read |

A good index gives three close numbers. 20 returned for 30,000 examined: the index does not help, or a condition is not in it. On a small
collection everything is fast: look at these numbers, not at the time.
""": """
```
db.tickets.find({ film: "Salt", price: { $gte: 9 } }).sort({ sold: -1 }).limit(10).explain("executionStats")
```

Dans `queryPlanner.winningPlan`, les étapes, de l'extérieur vers l'intérieur (`inputStage`) :

| étape | signification |
|---|---|
| `COLLSCAN` | lit toute la collection |
| `IXSCAN` | lit une partie d'un index : `indexName`, `indexBounds` |
| `FETCH` | prend les documents de ces entrées ; `filter` est ce qui reste à vérifier sur eux |
| `SORT` | trie en mémoire |
| `LIMIT`, `PROJECTION_…` | |

Une recherche très simple par une valeur peut montrer `EXPRESS_IXSCAN` : c'est aussi un index.

Dans `executionStats`, trois nombres à comparer :

| nombre | |
|---|---|
| `nReturned` | les documents de la réponse |
| `totalKeysExamined` | les entrées d'index lues |
| `totalDocsExamined` | les documents lus |

Un bon index donne trois nombres proches. 20 documents rendus pour 30 000 examinés : l'index n'aide pas, ou une condition n'y est pas. Sur une petite
collection, tout est rapide : regardez ces nombres, pas le temps.
""",
    "Python, and many programs at once": "Python, et beaucoup de programmes à la fois",
    """
The driver is `pymongo`. The same words as in `mongosh`, spelled the Python way:

```
from pymongo import MongoClient
from pymongo.errors import DuplicateKeyError

client = MongoClient("mongodb://mia:herPassword@db/cinema")
database = client["cinema"]

film = database.films.find_one({"title": "Salt"})            # a dict, or None
for film in database.films.find({"year": {"$gte": 2000}}).sort("year", -1).limit(5):
    print(film["title"])

result = database.films.update_one({"_id": 12}, {"$inc": {"seen": 1}})
print(result.matched_count, result.modified_count)
```

**Reading, then writing, is a trap.** A hall has one free locker. Two programs read "1 free" at the same instant; both answer yes, and both write
"0 free". No error appears anywhere.

The remedy: **one** operation, that holds its own condition.

```
result = database.halls.update_one(
    {"_id": "A", "lockers": {"$gte": 1}},
    {"$inc": {"lockers": -1}, "$push": {"users": "mia"}})
if result.modified_count == 0:
    print("no locker left")
```

The server changes a document for one client at a time and checks the condition at that moment. The second program finds no document that
satisfies it: `modified_count` is 0, and nothing has changed. This works for everything that is in one document.
""": """
Le pilote est `pymongo`. Les mêmes mots que dans `mongosh`, écrits à la manière de Python :

```
from pymongo import MongoClient
from pymongo.errors import DuplicateKeyError

client = MongoClient("mongodb://mia:herPassword@db/cinema")
database = client["cinema"]

film = database.films.find_one({"title": "Salt"})            # un dict, ou None
for film in database.films.find({"year": {"$gte": 2000}}).sort("year", -1).limit(5):
    print(film["title"])

result = database.films.update_one({"_id": 12}, {"$inc": {"seen": 1}})
print(result.matched_count, result.modified_count)
```

**Lire, puis écrire, est un piège.** Une salle a un casier libre. Deux programmes lisent « 1 libre » au même instant ; les deux répondent oui, et les
deux écrivent « 0 libre ». Aucune erreur n'apparaît nulle part.

Le remède : **une seule** opération, qui contient sa propre condition.

```
result = database.halls.update_one(
    {"_id": "A", "lockers": {"$gte": 1}},
    {"$inc": {"lockers": -1}, "$push": {"users": "mia"}})
if result.modified_count == 0:
    print("no locker left")
```

Le serveur modifie un document pour un client à la fois et vérifie la condition à ce moment-là. Le second programme ne trouve aucun document qui la
satisfait : `modified_count` vaut 0, et rien n'a changé. Cela marche pour tout ce qui est dans un seul document.
""",
    "Transactions": "Les transactions",
    """
When several documents must change together, open a **transaction**: all its writes appear at once, or none. It needs a replica set, even one of a
single member.

```
def close_hall(session):
    database.halls.update_one({"_id": "A"}, {"$set": {"open": False}}, session=session)
    database.screenings.update_many({"hall": "A"}, {"$set": {"hall": "B"}}, session=session)
    if database.screenings.count_documents({"hall": "B"}, session=session) > 5:
        raise ValueError("too many screenings in hall B")

with client.start_session() as session:
    session.with_transaction(close_hall)
```

- **Every** operation has `session=session`. The one that has not is outside: done at once, and never undone.
- The function ends normally: the transaction is confirmed (*commit*). An exception comes out of it: everything is given up (*abort*), and the
  exception comes out of `with_transaction` too.
- A program that is killed, or a link that is cut, before the commit: the server gives the transaction up by itself.
- Two transactions change the same document: the second one gets `WriteConflict` at once. `with_transaction` then **calls your function again**.
  So the function does nothing else than its operations: no message, no counter of its own.

With `session.start_transaction()` alone you must do this loop yourself.

**What is a write worth?** The *write concern* says when the server answers: `w: 1`, the primary has it; `w: "majority"`, most of the members have it,
and it survives the loss of the primary (section @@ref:replica@@). `majority` is the default.
""": """
Quand plusieurs documents doivent changer ensemble, ouvrez une **transaction** : toutes ses écritures apparaissent d'un coup, ou aucune. Il lui faut un
replica set, même d'un seul membre.

```
def close_hall(session):
    database.halls.update_one({"_id": "A"}, {"$set": {"open": False}}, session=session)
    database.screenings.update_many({"hall": "A"}, {"$set": {"hall": "B"}}, session=session)
    if database.screenings.count_documents({"hall": "B"}, session=session) > 5:
        raise ValueError("too many screenings in hall B")

with client.start_session() as session:
    session.with_transaction(close_hall)
```

- **Chaque** opération a `session=session`. Celle qui ne l'a pas est en dehors : faite tout de suite, et jamais défaite.
- La fonction se termine normalement : la transaction est validée (*commit*). Une exception en sort : tout est abandonné (*abort*), et l'exception
  sort aussi de `with_transaction`.
- Un programme tué, ou un lien coupé, avant le commit : le serveur abandonne la transaction de lui-même.
- Deux transactions modifient le même document : la seconde reçoit aussitôt `WriteConflict`. `with_transaction` **appelle alors votre fonction de
  nouveau**. La fonction ne fait donc rien d'autre que ses opérations : pas de message, pas de compteur à elle.

Avec `session.start_transaction()` seul, vous devez écrire cette boucle vous-même.

**Que vaut une écriture ?** Le *write concern* dit quand le serveur répond : `w: 1`, le primaire l'a ; `w: "majority"`, la plupart des membres l'ont, et
elle survit à la perte du primaire (section @@ref:replica@@). `majority` est la valeur par défaut.
""",
    "Backups": "Les sauvegardes",
    """
```
mongodump --uri 'mongodb://root1:aPassword@db/' --out /backup/monday
mongorestore --uri 'mongodb://root1:aPassword@db/' /backup/monday
```

A dump is one directory per database. In it, each collection has `NAME.bson`, its documents, and `NAME.metadata.json`, its options and its
**indexes**, built again by `mongorestore`. `bsondump FILE.bson` prints the documents, one per line.

- `mongorestore` **adds**: a document whose `_id` is already there is not replaced, and is told as a duplicate. `--drop` drops each collection of the
  dump first.
- `--nsInclude 'cinema.*'` for a part of the dump.
- With a database in the address, the account is looked for in it: add `?authSource=admin` for an administrator.

On a big database a dump lasts, and the documents change meanwhile. `--oplog` also records these changes, in a file `oplog.bson` at the top of the
dump; `mongorestore --oplogReplay` plays them at the end, and the result is the database as it was at the end of the dump.
""": """
```
mongodump --uri 'mongodb://root1:aPassword@db/' --out /backup/monday
mongorestore --uri 'mongodb://root1:aPassword@db/' /backup/monday
```

Un dump est un répertoire par base. Dedans, chaque collection a `NOM.bson`, ses documents, et `NOM.metadata.json`, ses options et ses **index**, que
`mongorestore` reconstruit. `bsondump FICHIER.bson` affiche les documents, un par ligne.

- `mongorestore` **ajoute** : un document dont l'`_id` est déjà là n'est pas remplacé, et il est signalé comme doublon. `--drop` supprime d'abord chaque
  collection du dump.
- `--nsInclude 'cinema.*'` pour une partie du dump.
- Avec une base dans l'adresse, le compte y est cherché : ajoutez `?authSource=admin` pour un administrateur.

Sur une grosse base, un dump dure, et les documents changent pendant ce temps. `--oplog` enregistre aussi ces changements, dans un fichier `oplog.bson` à
la racine du dump ; `mongorestore --oplogReplay` les rejoue à la fin, et le résultat est la base telle qu'elle était à la fin du dump.
""",
    "The oplog: back to a chosen moment": "L'oplog : revenir à un moment choisi",
    """
Each member of a replica set writes every change in a special collection, `oplog.rs` of the database `local`. The other members read it to do the
same. It has a fixed size: the oldest entries go away.

| field | content |
|---|---|
| `ts` | the *timestamp*: the seconds since 1970, and the rank `i` of the entry in that second |
| `op` | `i` insertion, `u` update, `d` deletion, `c` command, `n` nothing (a heartbeat) |
| `ns` | the database and the collection, `cinema.films`; `cinema.$cmd` for a command |
| `o` | the document, the change, or the command: `{ drop: "films" }` |
| `o2` | for an update, the `_id` of the document |

A command that changes many documents at once does not leave **one** entry with its text: it leaves the changes, document by document. A big deletion
is often packed in a command `applyOps`, a list of deletions; a big update gives a run of entries.

A dump **and** a copy of the oplog since that dump bring the database back to any moment between the two. `mongorestore` plays the oplog and stops
**before** a timestamp:

```
bsondump --quiet oplog.rs.bson | jq -c 'select(.op != "n") | [.ts, .op, .ns, .o]' | less

mongorestore --uri 'mongodb://root1:aPassword@db/' --oplogReplay --oplogLimit 1000000000:3 /backup/monday
```

Here the entries up to `1000000000:2` are played; `1000000000:3` and what follows are not. The replayed oplog is the file `oplog.bson` at the top of
the dump. `date -u -d @1000000000` says the hour of a number of seconds.

An entry says the **result** (`left` is now 7) and not the operation (`left` minus 1). It can be played twice without harm: a replay may start before the
end of the dump.
""": """
Chaque membre d'un replica set écrit chaque changement dans une collection spéciale, `oplog.rs` de la base `local`. Les autres membres la lisent pour
faire de même. Elle a une taille fixe : les entrées les plus anciennes disparaissent.

| champ | contenu |
|---|---|
| `ts` | le *timestamp* : les secondes depuis 1970, et le rang `i` de l'entrée dans cette seconde |
| `op` | `i` insertion, `u` modification, `d` suppression, `c` commande, `n` rien (un battement de cœur) |
| `ns` | la base et la collection, `cinema.films` ; `cinema.$cmd` pour une commande |
| `o` | le document, le changement, ou la commande : `{ drop: "films" }` |
| `o2` | pour une modification, l'`_id` du document |

Une commande qui modifie beaucoup de documents à la fois ne laisse pas **une** entrée avec son texte : elle laisse les changements, document par document.
Une grosse suppression est souvent regroupée dans une commande `applyOps`, une liste de suppressions ; une grosse modification donne une suite d'entrées.

Un dump **et** une copie de l'oplog depuis ce dump ramènent la base à n'importe quel moment entre les deux. `mongorestore` rejoue l'oplog et s'arrête
**avant** un timestamp :

```
bsondump --quiet oplog.rs.bson | jq -c 'select(.op != "n") | [.ts, .op, .ns, .o]' | less

mongorestore --uri 'mongodb://root1:aPassword@db/' --oplogReplay --oplogLimit 1000000000:3 /backup/monday
```

Ici, les entrées jusqu'à `1000000000:2` sont rejouées ; `1000000000:3` et ce qui suit ne le sont pas. L'oplog rejoué est le fichier `oplog.bson` à la racine
du dump. `date -u -d @1000000000` donne l'heure d'un nombre de secondes.

Une entrée dit le **résultat** (`left` vaut maintenant 7) et non l'opération (`left` moins 1). On peut la rejouer deux fois sans dommage : un rejeu peut
commencer avant la fin du dump.
""",
    "Replica sets": "Les replica sets",
    """
Several servers with the same documents. One is the **primary**: it takes the writes. The others, the **secondaries**, copy its oplog.

```
  programs ---- writes ----> [ PRIMARY ] ---- oplog ----> [ SECONDARY ]
                                  \\
                                   +--------- oplog ----> [ SECONDARY ]
```

When the primary disappears, the others elect a new one within about ten seconds. An election needs **more than half of the votes**: two out of
three. With two members, the one that stays alone cannot be elected; hence three.

On each member:

```
replication:
  replSetName: cinema-set
security:
  authorization: enabled
  keyFile: /etc/mongodb.key
```

The **key file** holds a secret, the same on all the members, by which they recognize each other (`openssl rand -base64 48` makes one). Only `mongodb` may
read it: owner `mongodb`, mode 400. Accounts in a replica set need a key file: `security.keyFile is required when authorization is enabled with replica
sets`.

Start all the servers. They wait. Then, on **one** of them, through `localhost`:

```
rs.initiate({ _id: "cinema-set", members: [
  { _id: 0, host: "m1.example.org:27017" },
  { _id: 1, host: "m2.example.org:27017" },
  { _id: 2, host: "m3.example.org:27017" }
] })
```

- `_id` is the name of the configuration file. The hosts are the names by which the **members and the programs** reach each other: never
  `localhost`.
- Only this member may already have documents: the others must be empty, they copy everything.
- After some seconds one of them is the primary. Create the first account there: like all the rest, it is copied.

```
rs.status()          // the state of each member, the last operation it has
rs.conf()            // the configuration
rs.printSecondaryReplicationInfo()
```

A program gives several members and the name of the set, and finds the primary by itself:
`mongodb://mia:herPassword@m1,m2,m3/cinema?replicaSet=cinema-set`. With `directConnection=true` it talks to the machine named and to no other: this is how
to look **at** a secondary, which refuses the writes (`not primary`).
""": """
Plusieurs serveurs avec les mêmes documents. L'un est le **primaire** : il reçoit les écritures. Les autres, les **secondaires**, copient son oplog.

```
  programmes -- écritures --> [ PRIMARY ] ---- oplog ----> [ SECONDARY ]
                                   \\
                                    +--------- oplog ----> [ SECONDARY ]
```

Quand le primaire disparaît, les autres en élisent un nouveau en une dizaine de secondes. Une élection demande **plus de la moitié des voix** : deux sur
trois. Avec deux membres, celui qui reste seul ne peut pas être élu ; d'où trois.

Sur chaque membre :

```
replication:
  replSetName: cinema-set
security:
  authorization: enabled
  keyFile: /etc/mongodb.key
```

Le **fichier de clé** contient un secret, le même sur tous les membres, qui leur permet de se reconnaître (`openssl rand -base64 48` en fabrique un). Seul
`mongodb` doit pouvoir le lire : propriétaire `mongodb`, mode 400. Des comptes dans un replica set exigent un fichier de clé : `security.keyFile is required
when authorization is enabled with replica sets`.

Démarrez tous les serveurs. Ils attendent. Puis, sur **un seul** d'entre eux, par `localhost` :

```
rs.initiate({ _id: "cinema-set", members: [
  { _id: 0, host: "m1.example.org:27017" },
  { _id: 1, host: "m2.example.org:27017" },
  { _id: 2, host: "m3.example.org:27017" }
] })
```

- `_id` est le nom du fichier de configuration. Les hôtes sont les noms par lesquels les **membres et les programmes** se joignent : jamais
  `localhost`.
- Seul ce membre peut déjà avoir des documents : les autres doivent être vides, ils copient tout.
- Au bout de quelques secondes, l'un d'eux est le primaire. Créez-y le premier compte : comme tout le reste, il est copié.

```
rs.status()          // l'état de chaque membre, la dernière opération qu'il a
rs.conf()            // la configuration
rs.printSecondaryReplicationInfo()
```

Un programme donne plusieurs membres et le nom du replica set, et trouve le primaire tout seul :
`mongodb://mia:herPassword@m1,m2,m3/cinema?replicaSet=cinema-set`. Avec `directConnection=true`, il parle à la machine nommée et à aucune autre : c'est
ainsi qu'on **regarde** un secondaire, qui refuse les écritures (`not primary`).
""",
    "The role of each member": "Le rôle de chaque membre",
    """
Options of a member, in `rs.initiate()`, `rs.add()` or `rs.reconfig()`:

| option | default | |
|---|---|---|
| `priority` | 1 | the member with the highest one becomes the primary as soon as it can; **0: never** |
| `votes` | 1 | 0 or 1. Without a vote, the priority must be 0 |
| `hidden` | false | the programs do not see it; priority 0 |
| `secondaryDelaySecs` | 0 | late on purpose (section @@ref:delayed@@); priority 0 |

To change them, on the primary:

```
c = rs.conf()
c.members[2].priority = 0.5
rs.reconfig(c)
rs.add({ host: "m4.example.org:27017", priority: 0, votes: 0 })
rs.remove("m4.example.org:27017")
```

A member with priority 0 and a vote still counts: it copies, it elects, it makes the majority of a write. This is good for a slow machine, or for one in
another town.
""": """
Les options d'un membre, dans `rs.initiate()`, `rs.add()` ou `rs.reconfig()` :

| option | par défaut | |
|---|---|---|
| `priority` | 1 | le membre qui a la plus haute devient le primaire dès qu'il le peut ; **0 : jamais** |
| `votes` | 1 | 0 ou 1. Sans voix, la priorité doit être 0 |
| `hidden` | false | les programmes ne le voient pas ; priorité 0 |
| `secondaryDelaySecs` | 0 | en retard exprès (section @@ref:delayed@@) ; priorité 0 |

Pour les changer, sur le primaire :

```
c = rs.conf()
c.members[2].priority = 0.5
rs.reconfig(c)
rs.add({ host: "m4.example.org:27017", priority: 0, votes: 0 })
rs.remove("m4.example.org:27017")
```

Un membre de priorité 0 qui a une voix compte quand même : il copie, il élit, il participe à la majorité d'une écriture. C'est bien pour une machine
lente, ou pour une machine dans une autre ville.
""",
    "When something does not work": "Quand quelque chose ne marche pas",
    """
**The server does not start.** `systemctl status`, then the last lines of its log, then the journal.

| message | cause |
|---|---|
| `Unrecognized option` | a misspelt name in the configuration file, or no space after a colon (journal) |
| `illegal map value`, `end of map not found` | a tab, or a line that does not start in the right column (journal) |
| `cacheSizeGB must be greater than or equal to 0.25` | a value it refuses (journal) |
| `Permission denied` on a file of `dbPath` | the owner of the files |
| `Cannot assign requested address` | an address of `bindIp` that this machine does not have |
| `Address already in use` | another server on this port |
| `permissions on … are too open` | the key file |

**An account is refused.** Two very different refusals:

- `Authentication failed.`: the account, the password, or the **database** where it is looked for. The log of the server says more: `UserNotFound`, and in
  which database, or `storedKey mismatch`, a wrong password.
- `not authorized on …`: the account is recognized, and has no right to do this. `db.getUser(NAME)` shows its roles.

**An application is slow.** Its query, then `explain()` (section @@ref:explain@@), then `getIndexes()`. An index may be there and not be used: it is
hidden, partial, has another collation, or its fields are in another order. The slow operations are in the log:

```
grep '"Slow query"' /var/log/mongodb/mongod.log | tail -1 | jq .attr
```

**A member does not follow.** `rs.status()` on the primary:

| what you see | look at |
|---|---|
| `(not reachable/healthy)`, and `Connection refused` in `lastHeartbeatMessage` | the server is stopped, or does not listen on this address |
| `(not reachable/healthy)`, and `Authentication failed` in the log | the key file; it is read when the server starts |
| `SECONDARY`, but an old `optimeDate` | the configuration of the member: `rs.conf()` |
| `RECOVERING` for ever | it was away longer than the oplog lasts: it must copy everything again |

Change **one** thing, look again. Turning `authorization` off or giving `root` to an application makes the message go away, and leaves the door open.
""": """
**Le serveur ne démarre pas.** `systemctl status`, puis les dernières lignes de son journal, puis le journal de systemd.

| message | cause |
|---|---|
| `Unrecognized option` | un nom mal écrit dans le fichier de configuration, ou pas d'espace après un deux-points (journal de systemd) |
| `illegal map value`, `end of map not found` | une tabulation, ou une ligne qui ne commence pas dans la bonne colonne (journal de systemd) |
| `cacheSizeGB must be greater than or equal to 0.25` | une valeur qu'il refuse (journal de systemd) |
| `Permission denied` sur un fichier de `dbPath` | le propriétaire des fichiers |
| `Cannot assign requested address` | une adresse de `bindIp` que cette machine n'a pas |
| `Address already in use` | un autre serveur sur ce port |
| `permissions on … are too open` | le fichier de clé |

**Un compte est refusé.** Deux refus très différents :

- `Authentication failed.` : le compte, le mot de passe, ou la **base** où il est cherché. Le journal du serveur en dit plus : `UserNotFound`, et dans quelle
  base, ou `storedKey mismatch`, un mauvais mot de passe.
- `not authorized on …` : le compte est reconnu, et n'a pas le droit de faire cela. `db.getUser(NOM)` montre ses rôles.

**Une application est lente.** Sa requête, puis `explain()` (section @@ref:explain@@), puis `getIndexes()`. Un index peut être là et ne pas servir : il est
caché, partiel, il a une autre collation, ou ses champs sont dans un autre ordre. Les opérations lentes sont dans le journal du serveur :

```
grep '"Slow query"' /var/log/mongodb/mongod.log | tail -1 | jq .attr
```

**Un membre ne suit pas.** `rs.status()` sur le primaire :

| ce que vous voyez | regardez |
|---|---|
| `(not reachable/healthy)`, et `Connection refused` dans `lastHeartbeatMessage` | le serveur est arrêté, ou n'écoute pas sur cette adresse |
| `(not reachable/healthy)`, et `Authentication failed` dans le journal du serveur | le fichier de clé ; il est lu au démarrage du serveur |
| `SECONDARY`, mais un vieil `optimeDate` | la configuration du membre : `rs.conf()` |
| `RECOVERING` sans fin | il a été absent plus longtemps que ne dure l'oplog : il doit tout recopier |

Changez **une** chose, regardez de nouveau. Désactiver `authorization` ou donner `root` à une application fait disparaître le message, et laisse la porte
ouverte.
""",
    "Sharding: a collection on several servers": "Le sharding : une collection sur plusieurs serveurs",
    """
When a collection is too big, or written too much, for one server, it is **cut** into parts that several servers keep. Each part of the cluster, a
**shard**, is a replica set. Programs talk to a router, `mongos`, as they would to a server; it asks the shards concerned. The *configuration servers*
know what is where; one of the shards may do this work too.

```
                          +--> [ shard A ]   films from "A" to "K"
  program ---> [ mongos ]-+
                          +--> [ shard B ]   films from "K" to "Z"
```

```
sh.status()
sh.addShard("shard-b/m5.example.org:27017")            // SET/HOST:PORT
db.getSiblingDB("cinema").tickets.createIndex({ town: 1, buyer: 1 })
sh.shardCollection("cinema.tickets", { town: 1, buyer: 1 })
db.getSiblingDB("cinema").tickets.getShardDistribution()
```

The **shard key** says in which part a document goes. The collection is cut into *chunks*, ranges of the key, and a chunk is never cut inside **one** value
of the key. A good key:

- is in the queries that count: `{ town: "Oslo", buyer: "mia" }` or `{ town: "Oslo" }` then goes to the shards that have it; a query without the first field
  goes to **all** of them;
- has many values. With `{ kind: 1 }` and three kinds there are at most three chunks, and one may become enormous;
- does not only grow. With a date alone, all the new documents go to the last chunk, on one server.

A key of two fields often gives the first two at once. The index of the key must be there before a collection that has documents is sharded.

In `explain()`, `SINGLE_SHARD` says that one shard answers, `SHARD_MERGE` that several do.

**Zones** keep some ranges of the key on some shards: the documents of a country in this country, the old ones on slow disks.

```
sh.addShardToZone("shard-b", "nordic")
sh.updateZoneKeyRange("cinema.tickets", { town: "Oslo", buyer: MinKey() }, { town: "Oslo", buyer: MaxKey() }, "nordic")
```

The lower end is in the range, the upper end is not. `MinKey()` is before every value, `MaxKey()` after. A task of the cluster, the *balancer*, then moves the
chunks: some seconds here, hours for a big collection.
""": """
Quand une collection est trop grosse, ou trop écrite, pour un seul serveur, on la **découpe** en parties que plusieurs serveurs gardent. Chaque partie du
cluster, un **shard**, est un replica set. Les programmes parlent à un routeur, `mongos`, comme ils parleraient à un serveur ; il interroge les shards
concernés. Les *serveurs de configuration* savent ce qui est où ; l'un des shards peut aussi faire ce travail.

```
                          +--> [ shard A ]   films de "A" à "K"
  programme -> [ mongos ]-+
                          +--> [ shard B ]   films de "K" à "Z"
```

```
sh.status()
sh.addShard("shard-b/m5.example.org:27017")            // SET/HÔTE:PORT
db.getSiblingDB("cinema").tickets.createIndex({ town: 1, buyer: 1 })
sh.shardCollection("cinema.tickets", { town: 1, buyer: 1 })
db.getSiblingDB("cinema").tickets.getShardDistribution()
```

La **clé de sharding** dit dans quelle partie va un document. La collection est découpée en *chunks*, des intervalles de la clé, et un chunk n'est jamais
coupé à l'intérieur d'**une** valeur de la clé. Une bonne clé :

- est dans les requêtes qui comptent : `{ town: "Oslo", buyer: "mia" }` ou `{ town: "Oslo" }` va alors aux shards qui l'ont ; une requête sans le premier
  champ va à **tous** ;
- a beaucoup de valeurs. Avec `{ kind: 1 }` et trois sortes, il y a au plus trois chunks, et l'un d'eux peut devenir énorme ;
- ne fait pas que croître. Avec une date seule, tous les nouveaux documents vont au dernier chunk, sur un seul serveur.

Une clé de deux champs donne souvent les deux premières qualités à la fois. L'index de la clé doit exister avant de répartir une collection qui a des
documents.

Dans `explain()`, `SINGLE_SHARD` dit qu'un seul shard répond, `SHARD_MERGE` que plusieurs le font.

**Les zones** gardent certains intervalles de la clé sur certains shards : les documents d'un pays dans ce pays, les anciens sur des disques lents.

```
sh.addShardToZone("shard-b", "nordic")
sh.updateZoneKeyRange("cinema.tickets", { town: "Oslo", buyer: MinKey() }, { town: "Oslo", buyer: MaxKey() }, "nordic")
```

La borne inférieure est dans l'intervalle, la borne supérieure n'y est pas. `MinKey()` est avant toutes les valeurs, `MaxKey()` après. Une tâche du cluster,
le *balancer*, déplace ensuite les chunks : quelques secondes ici, des heures pour une grosse collection.
""",
    "TLS and certificates": "TLS et les certificats",
    """
```
net:
  tls:
    mode: requireTLS
    certificateKeyFile: /etc/mongod.pem
    CAFile: /etc/mongod-ca.crt
```

- `mode`: `disabled`, `allowTLS`, `preferTLS`, `requireTLS`. The two in the middle accept both kinds of connections, for the time of a change.
- `certificateKeyFile`: the certificate **and** its private key, one after the other in one file, that only `mongodb` reads.
- `CAFile`: the authority that signed the certificates of the clients (and of the other members).

With a `CAFile`, the server asks every client for a certificate and cuts off those that have none. `allowConnectionsWithoutCertificates: true` lets them
in; they sign in with a password.

```
mongosh 'mongodb://mia:herPassword@db.example.org/cinema?tls=true&tlsCAFile=/etc/ca.crt'
```

The client checks the certificate of the server: its authority, its dates, and that it has the **name of the address**.

**To sign in with a certificate**, a program shows it instead of a password. Its account is kept in the database `$external`, and its name is the
*subject* of the certificate:

```
openssl x509 -in backup.pem -noout -subject -nameopt RFC2253

use $external
db.createUser({ user: "CN=backup.example.org,O=Cinema", roles: [ { role: "read", db: "cinema" } ] })
```

The address then has `authMechanism=MONGODB-X509&authSource=$external` and no account. A certificate of the right authority without an account is
refused: the certificate says **who** it is, the account says what it may do.
""": """
```
net:
  tls:
    mode: requireTLS
    certificateKeyFile: /etc/mongod.pem
    CAFile: /etc/mongod-ca.crt
```

- `mode` : `disabled`, `allowTLS`, `preferTLS`, `requireTLS`. Les deux du milieu acceptent les deux sortes de connexions, le temps d'un changement.
- `certificateKeyFile` : le certificat **et** sa clé privée, l'un après l'autre dans un seul fichier, que seul `mongodb` peut lire.
- `CAFile` : l'autorité qui a signé les certificats des clients (et des autres membres).

Avec un `CAFile`, le serveur demande un certificat à chaque client et coupe ceux qui n'en ont pas. `allowConnectionsWithoutCertificates: true` les laisse
entrer ; ils se connectent avec un mot de passe.

```
mongosh 'mongodb://mia:herPassword@db.example.org/cinema?tls=true&tlsCAFile=/etc/ca.crt'
```

Le client vérifie le certificat du serveur : son autorité, ses dates, et qu'il porte bien le **nom de l'adresse**.

**Pour se connecter avec un certificat**, un programme le montre à la place d'un mot de passe. Son compte est gardé dans la base `$external`, et son nom est
le *sujet* du certificat :

```
openssl x509 -in backup.pem -noout -subject -nameopt RFC2253

use $external
db.createUser({ user: "CN=backup.example.org,O=Cinema", roles: [ { role: "read", db: "cinema" } ] })
```

L'adresse contient alors `authMechanism=MONGODB-X509&authSource=$external` et aucun compte. Un certificat de la bonne autorité mais sans compte est refusé :
le certificat dit **qui** il est, le compte dit ce qu'il peut faire.
""",
    "Change streams": "Les change streams",
    """
A program that must react to each change does not have to ask again and again. It opens a **change stream** and waits; the server, a replica set, sends
the changes as they are confirmed by the majority.

```
with database.tickets.watch([{"$match": {"operationType": "update"}}]) as stream:
    for event in stream:
        print(event["operationType"], event["documentKey"], event["_id"])
```

| field of the event | |
|---|---|
| `operationType` | `insert`, `update`, `replace`, `delete`, … |
| `documentKey` | the `_id` of the document |
| `fullDocument` | the whole document (insertion, replacement) |
| `_id` | the **resume token**: the place of this event |

The stream starts now. To go on from where a program stopped, keep the last token somewhere safe and give it back: `watch(…, resume_after=token)`. The events
that follow it come first, those that happened meanwhile included, as long as the oplog still has them.

**Lost or twice.** A program does two things: its work for the event, and keeping the token. It may be killed between the two.

- Token first: the work is not done, and will never be. **Lost.**
- Work first: the event comes back, and the work is done again. **Twice.**

Choose the second, and make the work harmless when repeated: write with a **fixed `_id`** taken from the event, `replace_one({"_id": …}, …, upsert=True)`,
instead of adding one more document.
""": """
Un programme qui doit réagir à chaque changement n'a pas à redemander sans cesse. Il ouvre un **change stream** (flux de changements) et attend ; le serveur,
un replica set, envoie les changements dès que la majorité les a confirmés.

```
with database.tickets.watch([{"$match": {"operationType": "update"}}]) as stream:
    for event in stream:
        print(event["operationType"], event["documentKey"], event["_id"])
```

| champ de l'événement | |
|---|---|
| `operationType` | `insert`, `update`, `replace`, `delete`, … |
| `documentKey` | l'`_id` du document |
| `fullDocument` | le document entier (insertion, remplacement) |
| `_id` | le **resume token** (jeton de reprise) : la place de cet événement |

Le flux commence maintenant. Pour repartir de l'endroit où un programme s'est arrêté, gardez le dernier jeton en lieu sûr et redonnez-le :
`watch(…, resume_after=token)`. Les événements qui le suivent arrivent d'abord, y compris ceux qui ont eu lieu entre-temps, tant que l'oplog les a encore.

**Perdu ou en double.** Un programme fait deux choses : son travail pour l'événement, et la sauvegarde du jeton. Il peut être tué entre les deux.

- Le jeton d'abord : le travail n'est pas fait, et ne le sera jamais. **Perdu.**
- Le travail d'abord : l'événement revient, et le travail est refait. **En double.**

Choisissez le second ordre, et rendez le travail sans effet quand il est répété : écrivez avec un **`_id` fixe** tiré de l'événement,
`replace_one({"_id": …}, …, upsert=True)`, au lieu d'ajouter un document de plus.
""",
    "A member that is late on purpose": "Un membre en retard exprès",
    """
Replication protects from a broken machine, not from a mistake: `deleteMany` with a wrong filter is on all the members within a second. A **delayed** member
applies the changes later, twelve hours here. As long as the delay has not passed, it still has the deleted documents.

```
rs.add({ host: "m4.example.org:27017", priority: 0, votes: 0, hidden: true, secondaryDelaySecs: 43200 })
```

- `priority: 0`, or a server in the past could become the primary; `hidden: true`, or programs would read old documents.
- `votes: 0`: a write that waits for the majority must not wait for this member. In a small set with a delayed voter, every such write blocks for the whole
  delay.

A member that joins first copies the documents as they are **now**; the delay is for the changes that follow.

After an accident, read this member directly (`directConnection=true`), export the documents that are missing, and import them on the primary. If the
accident is older, use the backup (section @@ref:oplog@@).
""": """
La réplication protège d'une machine en panne, pas d'une erreur : un `deleteMany` avec un mauvais filtre est sur tous les membres en moins d'une seconde. Un
membre **retardé** applique les changements plus tard, douze heures ici. Tant que le délai n'est pas écoulé, il a encore les documents supprimés.

```
rs.add({ host: "m4.example.org:27017", priority: 0, votes: 0, hidden: true, secondaryDelaySecs: 43200 })
```

- `priority: 0`, sinon un serveur qui vit dans le passé pourrait devenir le primaire ; `hidden: true`, sinon des programmes liraient de vieux documents.
- `votes: 0` : une écriture qui attend la majorité ne doit pas attendre ce membre. Dans un petit replica set dont un votant est retardé, chacune de ces
  écritures est bloquée pendant tout le délai.

Un membre qui rejoint le replica set copie d'abord les documents tels qu'ils sont **maintenant** ; le délai vaut pour les changements qui suivent.

Après un accident, lisez ce membre directement (`directConnection=true`), exportez les documents qui manquent, et importez-les sur le primaire. Si l'accident
est plus ancien, utilisez la sauvegarde (section @@ref:oplog@@).
""",
    "Part 1: solution (the server of db1 and its accounts)": "Partie 1 : solution (le serveur de db1 et ses comptes)",
    "Part 2: solution (the two collections, the rule and the index)": "Partie 2 : solution (les deux collections, la règle et l'index)",
    "Part 3: solution (the three views)": "Partie 3 : solution (les trois vues)",
    "Part 4: solution (the indexes)": "Partie 4 : solution (les index)",
    "Part 5: solution (the two programs)": "Partie 5 : solution (les deux programmes)",
    "Part 6: solution (the recovery, and the answer)": "Partie 6 : solution (la restauration, et la réponse)",
    "Part 7: solution (the replica set)": "Partie 7 : solution (le replica set)",
    "Part 8: solution (the four tickets)": "Partie 8 : solution (les quatre tickets)",
    "Bonus: solution (the sharded collection and its zones)": "Bonus : solution (la collection répartie et ses zones)",
    "Bonus: solution (TLS and the sign-in by certificate)": "Bonus : solution (TLS et la connexion par certificat)",
    "Bonus: solution (the program that follows the orders)": "Bonus : solution (le programme qui suit les commandes)",
    "Bonus: solution (the delayed member and the documents taken back)": "Bonus : solution (le membre retardé et les documents repris)",
    "Every part and every bonus.": "Toutes les parties et tous les bonus.",
    "`ops2`: the files of `{path}` belong to `root` (somebody started the server by hand, as root)": "sur `ops2`, les fichiers de `{path}` appartiennent à `root` (quelqu'un a démarré le serveur à la main, en root)",
    "`ops2`: `bindIp` of `{file}` holds {address}, which no machine has any more": "sur `ops2`, `bindIp` de `{file}` contient {address}, une adresse qu'aucune machine n'a plus",
    "`ops2`: `cacheSizeGB` of `{file}` is 0.1, under the smallest value": "sur `ops2`, `cacheSizeGB` de `{file}` vaut 0.1, moins que la plus petite valeur permise",
    "the account `{app}` has another password in the server": "le compte `{app}` a un autre mot de passe dans le serveur",
    "`ops1`: the address in `{file}` looks for the account in `admin`": "sur `ops1`, l'adresse écrite dans `{file}` cherche le compte dans `admin`",
    "the account `{app}` has the role `read`, and the application writes": "le compte `{app}` a le rôle `read`, et l'application écrit",
    "the collection `{name}` has lost its index": "la collection `{name}` a perdu son index",
    "the index of `{name}` is hidden: it is kept up to date, and no query uses it": "l'index de `{name}` est caché : il est tenu à jour, et aucune requête ne l'utilise",
    "the index of `{name}` has a collation that the query does not have": "l'index de `{name}` a une collation que la requête n'a pas",
    "`ops2`: `{file}` is not the key of the set": "sur `ops2`, `{file}` n'est pas la clé du replica set",
    "`ops2`: the server listens on `localhost` only": "sur `ops2`, le serveur n'écoute que sur `localhost`",
    "the configuration of the set has a `secondaryDelaySecs` of ten hours for `ops2`": "la configuration du replica set donne à `ops2` un `secondaryDelaySecs` de dix heures",
    "MongoDB: this session": "MongoDB : cette séance",
    """
The company `{domain}`, on the network `{net}`. Every machine knows the others by name.

| machine | address | role |
|---|---|---|
| `desk` | {desk} | your workstation: `mongosh`, the database tools, Python. Parts 2, 3, 4, 5 and the bonus on change streams |
| `hub` | {hub} | the **server of the company**. It works; you have no terminal on it. You use it from `desk` |
| `db1` | {db1} | MongoDB is installed, nothing is configured (part 1) |
| `vault` | {vault} | an empty server and the backups (part 6) |
| `rs1`, `rs2`, `rs3` | {rs1}, {rs2}, {rs3} | MongoDB is installed, nothing is configured (part 7) |
| `ops1`, `ops2` | {ops1}, {ops2} | servers and applications with faults (part 8) |
| `router`, `shard1`, `shard2` | {router}, {shard1}, {shard2} | a cluster (bonus) |
| `tls1` | {tls1} | a server without TLS (bonus) |
| `arc1`, `late` | {arc1}, {late} | a set of one member, and a server to add to it (bonus) |

**Your administrator account** on `vault`, `ops1`, `ops2`, `router`, `tls1` and `arc1`: `{operator}`, password `{password}`, kept in
the database `admin`. The evaluation uses it too: keep it as it is. The accounts for `hub` are in the questions.

**How to work.**

- The names and the values given in the questions are **imposed**. The parts are independent: do them in any order; a
  part done gives all its points.
- On the machine of a server: `mongosh 'mongodb://{operator}:{password}@localhost/'`. On `desk`, for a part done on `hub`:
  `mongosh 'mongodb://USER:PASSWORD@hub/DATABASE'`. Write the address between quotes.
- `mongod` runs under systemd; its configuration is `/etc/mongod.conf`, its log `/var/log/mongodb/mongod.log`.

**What the evaluation does.** A client that you do not see signs in with the accounts and tries what must work and what must be
refused. It runs your views and your two programs on documents of its own. It never stops a server, and it leaves
nothing behind.
""": """
L'entreprise `{domain}`, sur le réseau `{net}`. Chaque machine connaît les autres par leur nom.

| machine | adresse | rôle |
|---|---|---|
| `desk` | {desk} | votre poste de travail : `mongosh`, les outils de MongoDB, Python. Parties 2, 3, 4, 5 et le bonus sur les change streams |
| `hub` | {hub} | le **serveur de l'entreprise**. Il fonctionne ; vous n'y avez pas de terminal. Vous l'utilisez depuis `desk` |
| `db1` | {db1} | MongoDB est installé, rien n'est configuré (partie 1) |
| `vault` | {vault} | un serveur vide et les sauvegardes (partie 6) |
| `rs1`, `rs2`, `rs3` | {rs1}, {rs2}, {rs3} | MongoDB est installé, rien n'est configuré (partie 7) |
| `ops1`, `ops2` | {ops1}, {ops2} | des serveurs et des applications en panne (partie 8) |
| `router`, `shard1`, `shard2` | {router}, {shard1}, {shard2} | un cluster (bonus) |
| `tls1` | {tls1} | un serveur sans TLS (bonus) |
| `arc1`, `late` | {arc1}, {late} | un replica set d'un seul membre, et un serveur à lui ajouter (bonus) |

**Votre compte d'administrateur** sur `vault`, `ops1`, `ops2`, `router`, `tls1` et `arc1` : `{operator}`, mot de passe `{password}`, gardé dans la base
`admin`. L'évaluation s'en sert aussi : laissez-le tel quel. Les comptes pour `hub` sont dans les questions.

**Comment travailler.**

- Les noms et les valeurs donnés dans les questions sont **imposés**. Les parties sont indépendantes : faites-les dans l'ordre que vous voulez ; une
  partie faite donne tous ses points.
- Sur la machine d'un serveur : `mongosh 'mongodb://{operator}:{password}@localhost/'`. Sur `desk`, pour une partie faite sur `hub` :
  `mongosh 'mongodb://COMPTE:MOT_DE_PASSE@hub/BASE'`. Écrivez l'adresse entre apostrophes.
- `mongod` tourne sous systemd ; sa configuration est `/etc/mongod.conf`, son journal `/var/log/mongodb/mongod.log`.

**Ce que fait l'évaluation.** Un client que vous ne voyez pas se connecte avec les comptes et essaie ce qui doit marcher et ce qui doit être refusé. Il
exécute vos vues et vos deux programmes sur des documents à lui. Il n'arrête jamais un serveur, et il ne laisse rien derrière lui.
""",
    """
**For the instructor.** Every question ends with its solution, a script to run on the machine it names. `final` applies every
part and the four bonuses (115 + 20); `solve_part1` to `solve_part8` and `solve_bonus_…` apply one each. The hidden machine
`probe` is the client of the evaluation; its report is one JSON document (`sre cat --tests` on an archive), and a second
one comes from `desk` for the programs. The faults of part 8:

- {start};
- {access};
- {slow};
- {follow}.
""": """
**Pour l'enseignant.** Chaque question se termine par sa solution, un script à exécuter sur la machine qu'elle nomme. `final` applique toutes les parties
et les quatre bonus (115 + 20) ; `solve_part1` à `solve_part8` et `solve_bonus_…` en appliquent un chacun. La machine cachée `probe` est le client de
l'évaluation ; son rapport est un document JSON (`sre cat --tests` sur une archive), et un second vient de `desk` pour les programmes. Les pannes de la
partie 8 :

- {start} ;
- {access} ;
- {slow} ;
- {follow}.
""",
    "Part 1 — A server in service": "Partie 1 — Un serveur en service",
    "A server and its accounts": "Un serveur et ses comptes",
    """
Sections @@ref:server@@ and @@ref:accounts@@. On `db1`, MongoDB is installed and has never been started.

1. Configure the server in `/etc/mongod.conf`:
    - it answers on the port **{port}**, on `localhost` and on the address of `db1`;
    - its cache has **{cache} GB**;
    - an operation is slow (and goes to the log) from **{slow} ms**;
    - nobody does anything without an account.
2. Start it; it must also start with the machine.
3. Create three accounts:

| account | password | kept in | what it may do |
|---|---|---|---|
| `{admin}` | `{admin_password}` | `admin` | everything (role `root`) |
| `{app}` | `{app_password}` | `{database}` | read and write in the database `{database}`, nothing else |
| `{reader}` | `{reader_password}` | `{database}` | read the collection `{collection}` of `{database}`, and no other collection |

No built-in role does what `{reader}` needs: create the role `{role}` in `{database}`.
""": """
Sections @@ref:server@@ et @@ref:accounts@@. Sur `db1`, MongoDB est installé et n'a jamais été démarré.

1. Configurez le serveur dans `/etc/mongod.conf` :
    - il répond sur le port **{port}**, sur `localhost` et sur l'adresse de `db1` ;
    - son cache est de **{cache} Go** ;
    - une opération est lente (et va dans le journal) à partir de **{slow} ms** ;
    - personne ne fait rien sans un compte.
2. Démarrez-le ; il doit aussi démarrer avec la machine.
3. Créez trois comptes :

| compte | mot de passe | gardé dans | ce qu'il peut faire |
|---|---|---|---|
| `{admin}` | `{admin_password}` | `admin` | tout (rôle `root`) |
| `{app}` | `{app_password}` | `{database}` | lire et écrire dans la base `{database}`, rien d'autre |
| `{reader}` | `{reader_password}` | `{database}` | lire la collection `{collection}` de `{database}`, et aucune autre collection |

Aucun rôle prédéfini ne convient à `{reader}` : créez le rôle `{role}` dans `{database}`.
""",
    """
**Hint 1.** Section @@ref:server@@ has a configuration file and the service. Section @@ref:accounts@@ has the first account, the
others, and a role that opens one collection.
""": """
**Indice 1.** La section @@ref:server@@ présente un fichier de configuration et le service. La section @@ref:accounts@@ présente le premier compte, les
suivants, et un rôle qui ouvre une seule collection.
""",
    """
**Hint 2.**

- The file is YAML: two spaces a level, no tab. A misspelt name stops the server: `Unrecognized option: net.bindIP`. A server that
  does not start writes why in the journal (`journalctl -u mongod`) or at the end of its log.
- `mongosh --port {port}` on `db1`: without an account you may create **one** account, the first one. Make it `{admin}`, in the
  database `admin`. The next `createUser` is refused (`Command createUser requires authentication`): sign in as `{admin}`.
- An account belongs to the database where it is created: `use {database}` before `createUser` for the two others.
- To check: `mongosh 'mongodb://{reader}:{reader_password}@db1:{port}/{database}'`, then read the collection, read another one,
  try to insert. The answer to what is not allowed starts with `not authorized on {database}`.
""": """
**Indice 2.**

- Le fichier est en YAML : deux espaces par niveau, pas de tabulation. Un nom mal écrit arrête le serveur : `Unrecognized option: net.bindIP`. Un serveur
  qui ne démarre pas écrit pourquoi dans le journal de systemd (`journalctl -u mongod`) ou à la fin de son propre journal.
- `mongosh --port {port}` sur `db1` : sans compte, vous pouvez créer **un** compte, le premier. Que ce soit `{admin}`, dans la base `admin`. Le
  `createUser` suivant est refusé (`Command createUser requires authentication`) : connectez-vous en tant que `{admin}`.
- Un compte appartient à la base où il est créé : `use {database}` avant `createUser` pour les deux autres.
- Pour vérifier : `mongosh 'mongodb://{reader}:{reader_password}@db1:{port}/{database}'`, puis lisez la collection, lisez-en une autre, essayez
  d'insérer. La réponse à ce qui n'est pas permis commence par `not authorized on {database}`.
""",
    """
**Hint 3.** On `db1`:

```
{code}
```
""": """
**Indice 3.** Sur `db1` :

```
{code}
```
""",
    """
**Solution.** On `db1`:
{code}
The evaluation signs in from another machine with the three accounts: `{app}` writes a document in `{collection}`, `{reader}`
reads it, then each tries what it may not do.
""": """
**Solution.** Sur `db1` :
{code}
L'évaluation se connecte depuis une autre machine avec les trois comptes : `{app}` écrit un document dans `{collection}`, `{reader}` le lit, puis chacun
essaie ce qu'il n'a pas le droit de faire.
""",
    "the server runs, and starts with the machine": "le serveur tourne, et démarre avec la machine",
    "it answers another machine on the port asked for": "il répond à une autre machine sur le port demandé",
    "the size of the cache; the limit of the slow operations": "la taille du cache ; la limite des opérations lentes",
    "nothing without an account; the administrator does everything": "rien sans un compte ; l'administrateur fait tout",
    "the application works in its database, and nowhere else": "l'application travaille dans sa base, et nulle part ailleurs",
    "the reader sees one collection, and changes nothing": "le lecteur voit une collection, et ne modifie rien",
    "Part 2 — Clean documents": "Partie 2 — Des documents propres",
    "Two files to import, to repair and to protect": "Deux fichiers à importer, à réparer et à protéger",
    """
Sections @@ref:types@@ to @@ref:rules@@. On `desk`, the directory `{directory}` holds two files. They go to the database
`{database}` of `hub`: `mongosh 'mongodb://{user}:{password}@hub/{database}'`.

**The products**, `products.csv`, go to the collection `products`, with these types:

| field | type |
|---|---|
| `ref`, `name`, `brand` | text |
| `price` | decimal |
| `stock` | 32-bit integer |
| `added` | date |
| `tags` | array of texts |

An empty cell gives **no field** in the document.

**The customers**, `customers.json`, go to the collection `customers`. Then change them all:

- `since` is a date, not a text;
- `mail` becomes `email`, in lower case; there is no field `mail` any more;
- in `phones`, each number of kind `{wrong_kind}` gets the kind `{right_kind}`; the other numbers stay as they are.

**The rule.** From now on, the server refuses in `products`:

- a document without `ref`, without `name` or without `price`;
- a `ref` that is not `{prefix}-` and four digits;
- a `price` that is not a decimal, or under 0;
- a `stock` that is not a 32-bit integer from 0 to {most};
- `tags` that are not an array of texts;
- a second product with the same `ref`.

A product may have other fields.
""": """
Sections @@ref:types@@ à @@ref:rules@@. Sur `desk`, le répertoire `{directory}` contient deux fichiers. Ils vont dans la base `{database}` de `hub` :
`mongosh 'mongodb://{user}:{password}@hub/{database}'`.

**Les produits**, `products.csv`, vont dans la collection `products`, avec ces types :

| champ | type |
|---|---|
| `ref`, `name`, `brand` | texte |
| `price` | décimal |
| `stock` | entier sur 32 bits |
| `added` | date |
| `tags` | tableau de textes |

Une cellule vide ne donne **aucun champ** dans le document.

**Les clients**, `customers.json`, vont dans la collection `customers`. Modifiez-les ensuite tous :

- `since` est une date, pas un texte ;
- `mail` devient `email`, en minuscules ; il n'y a plus de champ `mail` ;
- dans `phones`, chaque numéro de type `{wrong_kind}` prend le type `{right_kind}` (champ `kind`) ; les autres numéros restent tels quels.

**La règle.** Désormais, le serveur refuse dans `products` :

- un document sans `ref`, sans `name` ou sans `price` ;
- un `ref` qui n'est pas `{prefix}-` suivi de quatre chiffres ;
- un `price` qui n'est pas un décimal, ou qui est inférieur à 0 ;
- un `stock` qui n'est pas un entier sur 32 bits de 0 à {most} ;
- un `tags` qui n'est pas un tableau de textes ;
- un second produit avec le même `ref`.

Un produit peut avoir d'autres champs.
""",
    """
**Hint 1.** The import with its types is in section @@ref:import@@, the changes in section @@ref:updates@@, the rule in section
@@ref:rules@@. Look at the files first: `head products.csv customers.json`.
""": """
**Indice 1.** L'import avec ses types est dans la section @@ref:import@@, les modifications dans la section @@ref:updates@@, la règle dans la section
@@ref:rules@@. Regardez d'abord les fichiers : `head products.csv customers.json`.
""",
    """
**Hint 2.**

- With `--columnsHaveTypes`, the names and the types come from `--fields`: take the first line away (`tail -n +2`). The layout of a
  date is an example day, always the same one: `date(2006-01-02)`. Without `--ignoreBlanks` an empty cell is not left out.
- `tags` arrives as one text, `new;light`. An update written as a **pipeline**, `[{{ $set: … }}]`, may compute a field from another
  one: `$split`, `$toLower`, `$dateFromString`. `$unset` takes a field away.
- `phones.$[p].kind` with `arrayFilters` changes the elements of the array that match, in each document.
- A wrong import is easy to start again: `db.products.drop()`. It also takes the rule and the index away.
- To check: `db.products.find({{ price: {{ $type: "double" }} }})` finds nothing; insert a bad document, the server answers
  `Document failed validation`.
""": """
**Indice 2.**

- Avec `--columnsHaveTypes`, les noms et les types viennent de `--fields` : enlevez la première ligne (`tail -n +2`). Le format d'une date est un jour
  d'exemple, toujours le même : `date(2006-01-02)`. Sans `--ignoreBlanks`, une cellule vide n'est pas écartée.
- `tags` arrive en un seul texte, `new;light`. Une modification écrite comme un **pipeline**, `[{{ $set: … }}]`, peut calculer un champ à partir d'un
  autre : `$split`, `$toLower`, `$dateFromString`. `$unset` enlève un champ.
- `phones.$[p].kind` avec `arrayFilters` modifie, dans chaque document, les éléments du tableau qui correspondent.
- Un import raté se recommence facilement : `db.products.drop()`. Cela enlève aussi la règle et l'index.
- Pour vérifier : `db.products.find({{ price: {{ $type: "double" }} }})` ne trouve rien ; insérez un mauvais document, le serveur répond
  `Document failed validation`.
""",
    """
**Hint 3.** On `desk`:

```
{code}
```
""": """
**Indice 3.** Sur `desk` :

```
{code}
```
""",
    """
**Solution.** On `desk`:
{code}
The evaluation compares each field, with its type, and tries to insert good and bad products in transactions that it gives
up.
""": """
**Solution.** Sur `desk` :
{code}
L'évaluation compare chaque champ, avec son type, et essaie d'insérer de bons et de mauvais produits dans des transactions qu'elle abandonne.
""",
    "the products: the texts, the price, the stock and the date, each with its type": "les produits : les textes, le prix, le stock et la date, chacun avec son type",
    "the tags are arrays": "les tags sont des tableaux",
    "customers: the dates": "les clients : les dates",
    "customers: `email` in the place of `mail`, in lower case": "les clients : `email` à la place de `mail`, en minuscules",
    "customers: the kinds of the numbers": "les clients : les types des numéros",
    "the rule: the fields that must be there and the reference; the price; the stock and the tags": "la règle : les champs obligatoires et la référence ; le prix ; le stock et les tags",
    "no reference is there twice": "aucune référence n'est présente deux fois",
    "Part 3 — Views on the sales": "Partie 3 — Des vues sur les ventes",
    "Three aggregation pipelines": "Trois pipelines d'agrégation",
    """
Sections @@ref:aggregation@@ and @@ref:views@@. From `desk`: `mongosh 'mongodb://{user}:{password}@hub/{database}'`. The database
holds the collections `orders`, `products` and `takings`: look at a document of each one.

Create three **views**:

| view | one document for each | fields |
|---|---|---|
| `{customers}` | customer whose `{status}` orders reach **{least}** in total, that amount included | `_id` the customer, `orders` the number of these orders, `total` the sum of their `amount` |
| `{categories}` | category of products | `_id` the category, `quantity` the pieces sold, `revenue` the sum of quantity × price, in the `{status}` orders only |
| `{running}` | document of `takings` | `store`, `day`, `amount`, then `total` the sum of the store from its first day to this day, and `average` the average of the store over **{days} days**: this day and the {before} days before it |

In `takings` some days are missing: the {days} days are days of the calendar, not documents.
""": """
Sections @@ref:aggregation@@ et @@ref:views@@. Depuis `desk` : `mongosh 'mongodb://{user}:{password}@hub/{database}'`. La base contient les collections
`orders`, `products` et `takings` : regardez un document de chacune.

Créez trois **vues** :

| vue | un document pour chaque | champs |
|---|---|---|
| `{customers}` | client dont les commandes `{status}` atteignent **{least}** au total, ce montant compris | `_id` le client, `orders` le nombre de ces commandes, `total` la somme de leurs `amount` |
| `{categories}` | catégorie de produits | `_id` la catégorie, `quantity` les pièces vendues, `revenue` la somme de quantité × prix, dans les commandes `{status}` seulement |
| `{running}` | document de `takings` | `store`, `day`, `amount`, puis `total` la somme du magasin depuis son premier jour jusqu'à ce jour, et `average` la moyenne du magasin sur **{days} jours** : ce jour et les {before} jours d'avant |

Dans `takings`, des jours manquent : les {days} jours sont des jours du calendrier, pas des documents.
""",
    """
**Hint 1.** The stages are in section @@ref:aggregation@@: `$match`, `$group`, `$unwind`, `$lookup`, `$setWindowFields`. A view is a
pipeline with a name: section @@ref:views@@.
""": """
**Indice 1.** Les étapes sont dans la section @@ref:aggregation@@ : `$match`, `$group`, `$unwind`, `$lookup`, `$setWindowFields`. Une vue est un pipeline
qui a un nom : section @@ref:views@@.
""",
    """
**Hint 2.**

- Write the pipeline with `db.orders.aggregate([…])` first, one stage more at a time, and look at what comes out. Then give the
  same text to `db.createView("{customers}", "orders", […])`. To start again: `db.{customers}.drop()`.
- `{customers}`: a `$match` before `$group` chooses the orders, a `$match` after it chooses the customers.
- `{categories}`: one document per line of an order (`$unwind`), then the product of the line (`$lookup` puts an **array** in the
  document: `$unwind` it too), then `$group`.
- `{running}`: `$setWindowFields` with `partitionBy` and `sortBy`. A window in `documents` counts documents; a window in `range` with a
  `unit` counts days, this day being 0.
""": """
**Indice 2.**

- Écrivez d'abord le pipeline avec `db.orders.aggregate([…])`, une étape de plus à la fois, et regardez ce qui sort. Donnez ensuite le même texte à
  `db.createView("{customers}", "orders", […])`. Pour recommencer : `db.{customers}.drop()`.
- `{customers}` : un `$match` avant `$group` choisit les commandes, un `$match` après choisit les clients.
- `{categories}` : un document par ligne de commande (`$unwind`), puis le produit de la ligne (`$lookup` met un **tableau** dans le document : `$unwind`
  lui aussi), puis `$group`.
- `{running}` : `$setWindowFields` avec `partitionBy` et `sortBy`. Une fenêtre en `documents` compte des documents ; une fenêtre en `range` avec une `unit`
  compte des jours, ce jour-ci étant 0.
""",
    """
**Solution.** On `desk`:
{code}
The evaluation runs the pipelines of the views on other documents, in a database of its own: a customer exactly at the limit and
another one cent under it, orders with other statuses, days without takings.
""": """
**Solution.** Sur `desk` :
{code}
L'évaluation exécute les pipelines des vues sur d'autres documents, dans une base à elle : un client exactement à la limite et un autre un centime
au-dessous, des commandes dans d'autres états, des jours sans recette.
""",
    "the customers above the limit, with the number and the sum of their orders": "les clients au-dessus de la limite, avec le nombre et la somme de leurs commandes",
    "the pieces and the revenue of each category": "les pièces et le revenu de chaque catégorie",
    "the running total of each store": "le total cumulé de chaque magasin",
    "the average over the last days": "la moyenne sur les derniers jours",
    "Part 4 — Indexes": "Partie 4 — Les index",
    "Four slow queries": "Quatre requêtes lentes",
    """
Sections @@ref:indexes@@ and @@ref:explain@@. From `desk`: `mongosh 'mongodb://{user}:{password}@hub/{database}'`. The collection
`{collection}` holds {count} documents. An application asks for them in four ways, with other values each time:

```
{code}
```

Create the indexes so that **no query reads the whole collection, and none sorts in memory**. Moreover:

- the first query reads in the collection only the documents it returns (at most 20);
- for the second one, the index holds the **open** documents only;
- the third one reads in the collection only the documents it returns;
- the fourth one finds an address whatever its upper and lower case letters.

Then:

- a document of `{sessions}` goes away by itself **{days} days** after its date `seen`;
- `{collection}` already has two indexes of its own, and one of them is useless because of the other: drop it.
""": """
Sections @@ref:indexes@@ et @@ref:explain@@. Depuis `desk` : `mongosh 'mongodb://{user}:{password}@hub/{database}'`. La collection `{collection}` contient
{count} documents. Une application les demande de quatre façons, avec d'autres valeurs à chaque fois :

```
{code}
```

Créez les index pour qu'**aucune requête ne lise toute la collection, et qu'aucune ne trie en mémoire**. De plus :

- la première requête ne lit dans la collection que les documents qu'elle rend (20 au plus) ;
- pour la deuxième, l'index ne contient que les documents **ouverts** (`open`) ;
- la troisième ne lit dans la collection que les documents qu'elle rend ;
- la quatrième trouve une adresse quelles que soient ses majuscules et ses minuscules.

Ensuite :

- un document de `{sessions}` disparaît de lui-même **{days} jours** après sa date `seen` ;
- `{collection}` a déjà deux index à elle, et l'un est inutile à cause de l'autre : supprimez-le.
""",
    """
**Hint 1.** The order of the fields of an index is in section @@ref:indexes@@, with the partial indexes, the indexes on an array, the
collations and the indexes that delete. Section @@ref:explain@@ reads a plan.
""": """
**Indice 1.** L'ordre des champs d'un index est dans la section @@ref:indexes@@, avec les index partiels, les index sur un tableau, les collations et les
index qui suppriment. La section @@ref:explain@@ apprend à lire un plan.
""",
    """
**Hint 2.**

- Before and after each index: the query followed by `.explain("executionStats")`. Look for `COLLSCAN` and `SORT` in `winningPlan`,
  then compare `totalDocsExamined` with `nReturned`.
- First query: equality, then sort, then range. With `priority` before `opened`, a `SORT` stays. Without `priority` in the index, the
  server reads documents to throw them away.
- Second query: `partialFilterExpression`. The server uses such an index only when the query itself says `state: "open"`.
- Fourth query: the index needs the **same collation** as the query. With an ordinary index on `mail` the plan stays `COLLSCAN`.
- `expireAfterSeconds` counts seconds: a day has 86400. The server looks once a minute.
- An index on `(a, b)` also serves the queries on `a` alone: `db.{collection}.getIndexes()`.
""": """
**Indice 2.**

- Avant et après chaque index : la requête suivie de `.explain("executionStats")`. Cherchez `COLLSCAN` et `SORT` dans `winningPlan`, puis comparez
  `totalDocsExamined` à `nReturned`.
- Première requête : l'égalité, puis le tri, puis l'intervalle. Avec `priority` avant `opened`, un `SORT` reste. Sans `priority` dans l'index, le serveur
  lit des documents pour les jeter.
- Deuxième requête : `partialFilterExpression`. Le serveur n'utilise un tel index que si la requête elle-même dit `state: "open"`.
- Quatrième requête : l'index a besoin de la **même collation** que la requête. Avec un index ordinaire sur `mail`, le plan reste `COLLSCAN`.
- `expireAfterSeconds` compte des secondes : un jour en a 86400. Le serveur regarde une fois par minute.
- Un index sur `(a, b)` sert aussi les requêtes sur `a` seul : `db.{collection}.getIndexes()`.
""",
    """
**Solution.** On `desk`:
{code}
The evaluation asks the server for the plan of the four queries, with other values.
""": """
**Solution.** Sur `desk` :
{code}
L'évaluation demande au serveur le plan des quatre requêtes, avec d'autres valeurs.
""",
    "first query: no sort in memory; no document read for nothing": "première requête : pas de tri en mémoire ; aucun document lu pour rien",
    "second query: an index; it holds the open documents only": "deuxième requête : un index ; il ne contient que les documents ouverts",
    "third query: an index on the array; no document read for nothing": "troisième requête : un index sur le tableau ; aucun document lu pour rien",
    "fourth query: the addresses, whatever the case": "quatrième requête : les adresses, quelle que soit la casse",
    "the old sessions go away by themselves": "les vieilles sessions disparaissent d'elles-mêmes",
    "the useless index is gone, the other one is there": "l'index inutile a disparu, l'autre est là",
    "Part 5 — Programs that run many at once": "Partie 5 — Des programmes lancés en grand nombre",
    "A booking and a transfer": "Une réservation et un transfert",
    """
Sections @@ref:python@@ and @@ref:transactions@@. On `desk`, the directory `{directory}` holds two programs to complete and the
module `shop.py`, which gives the connection to the database `{database}` of `hub`. The module and `shop.ini` do not change.

**`reserve.py EVENT CUSTOMER SEATS`** books seats of an event: `./reserve.py concert ana 2`.

- Enough seats left: `left` goes down, the booking `customer`, `seats` is added to `bookings`; exit status 0.
- Not enough seats, or no such event: nothing changes; exit status 1.
- A hundred copies at the same time never sell a seat twice.

**`transfer.py FROM TO POINTS`** moves points from an account to another: `./transfer.py ana ben 30`.

- Enough points: the two accounts change, and a document `from`, `to`, `amount` is added to `movements`; exit status 0.
- Not enough points, or an account that does not exist: nothing changes; exit status 1.
- The server refuses a movement of more than {most} points (a validation rule of `movements`). The program may also be killed at any
  moment. In both cases, **all or nothing**: never points taken and not given, never a movement without its points.
- Several transfers on the same accounts at the same time all succeed when there are points enough.

To look at the documents: `mongosh 'mongodb://{user}:{password}@hub/{database}'`.
""": """
Sections @@ref:python@@ et @@ref:transactions@@. Sur `desk`, le répertoire `{directory}` contient deux programmes à compléter et le module `shop.py`, qui
donne la connexion à la base `{database}` de `hub`. Le module et `shop.ini` ne changent pas.

**`reserve.py EVENT CUSTOMER SEATS`** réserve des places pour un événement : `./reserve.py concert ana 2`.

- Il reste assez de places : `left` diminue, la réservation `customer`, `seats` est ajoutée à `bookings` ; code de retour 0.
- Pas assez de places, ou pas d'événement de ce nom : rien ne change ; code de retour 1.
- Cent copies lancées en même temps ne vendent jamais une place deux fois.

**`transfer.py FROM TO POINTS`** déplace des points d'un compte à un autre : `./transfer.py ana ben 30`.

- Assez de points : les deux comptes changent, et un document `from`, `to`, `amount` est ajouté à `movements` ; code de retour 0.
- Pas assez de points, ou un compte qui n'existe pas : rien ne change ; code de retour 1.
- Le serveur refuse un mouvement de plus de {most} points (une règle de validation de `movements`). Le programme peut aussi être tué à tout moment. Dans
  les deux cas, **tout ou rien** : jamais des points pris et non donnés, jamais un mouvement sans ses points.
- Plusieurs transferts sur les mêmes comptes en même temps réussissent tous quand il y a assez de points.

Pour regarder les documents : `mongosh 'mongodb://{user}:{password}@hub/{database}'`.
""",
    """
**Hint 1.** Section @@ref:python@@ shows the calls of the Python driver and an update that holds its own condition. Section
@@ref:transactions@@ shows a transaction that starts again when the server asks for it.
""": """
**Indice 1.** La section @@ref:python@@ montre les appels du pilote Python et une modification qui contient sa propre condition. La section
@@ref:transactions@@ montre une transaction qui recommence quand le serveur le demande.
""",
    """
**Hint 2.**

- `reserve.py` is **one** `update_one`: the filter asks for the event *and* for enough seats, the update has a `$inc` and a `$push`.
  `modified_count` says whether it happened. A program that reads `left` first, then writes, sells seats twice.
- `transfer.py`: three writes in a function that `session.with_transaction()` calls, each one with `session=session`. A write without it
  is outside the transaction.
- In that function, raise an exception when the first update changed nothing (not enough points) or when the second one did (no such
  account): the transaction is given up, and the exception comes out of `with_transaction`.
- Two transactions that write the same document: one gets `WriteConflict`. `with_transaction` calls your function again; with
  `start_transaction` alone, it is your work.
- To try many copies: `for i in $(seq 20); do ./reserve.py theater c$i 3 & done; wait`.
""": """
**Indice 2.**

- `reserve.py` est **un seul** `update_one` : le filtre demande l'événement *et* assez de places, la modification a un `$inc` et un `$push`.
  `modified_count` dit si elle a eu lieu. Un programme qui lit d'abord `left`, puis écrit, vend des places deux fois.
- `transfer.py` : trois écritures dans une fonction que `session.with_transaction()` appelle, chacune avec `session=session`. Une écriture qui ne l'a pas
  est en dehors de la transaction.
- Dans cette fonction, levez une exception quand la première modification n'a rien changé (pas assez de points) ou quand la deuxième n'a rien changé (pas
  de compte de ce nom) : la transaction est abandonnée, et l'exception sort de `with_transaction`.
- Deux transactions qui écrivent le même document : l'une reçoit `WriteConflict`. `with_transaction` appelle votre fonction de nouveau ; avec
  `start_transaction` seul, c'est à vous de le faire.
- Pour essayer beaucoup de copies : `for i in $(seq 20); do ./reserve.py theater c$i 3 & done; wait`.
""",
    """
**Hint 3.** `reserve.py`, after the connection:

```
{reserve}
```

`transfer.py`, after the connection:

```
{transfer}
```
""": """
**Indice 3.** `reserve.py`, après la connexion :

```
{reserve}
```

`transfer.py`, après la connexion :

```
{transfer}
```
""",
    """
**Solution.** `{directory}/reserve.py`:
{reserve}
`{directory}/transfer.py`:
{transfer}
The evaluation copies the programs and runs them on a database of its own: twelve bookings for five places through a slow link, a
movement that the server refuses, a transfer whose link is cut after two writes, six transfers at once.
""": """
**Solution.** `{directory}/reserve.py` :
{reserve}
`{directory}/transfer.py` :
{transfer}
L'évaluation copie les programmes et les exécute sur une base à elle : douze réservations pour cinq places à travers un lien lent, un mouvement que le
serveur refuse, un transfert dont le lien est coupé après deux écritures, six transferts à la fois.
""",
    "a booking": "une réservation",
    "a booking refused changes nothing": "une réservation refusée ne change rien",
    "many bookings at the same time": "beaucoup de réservations en même temps",
    "a transfer and its movement": "un transfert et son mouvement",
    "not enough points, an account that does not exist: nothing changes": "pas assez de points, un compte qui n'existe pas : rien ne change",
    "all or nothing: a movement refused by the server; a program killed between two writes": "tout ou rien : un mouvement refusé par le serveur ; un programme tué entre deux écritures",
    "several transfers at the same time": "plusieurs transferts en même temps",
    "Part 6 — Back to the moment before an accident": "Partie 6 — Revenir juste avant un accident",
    "A dump and an oplog": "Un dump et un oplog",
    """
Sections @@ref:backup@@ and @@ref:oplog@@. The server of the database `{database}` is lost. `vault` is the new one, still empty. It
has, in `{directory}`:

- `dump`: the dump of the last night, made at 02:00 UTC;
- `oplog.rs.bson`: a copy of the oplog, from 02:00 to the end of the day.

""": """
Sections @@ref:backup@@ et @@ref:oplog@@. Le serveur de la base `{database}` est perdu. `vault` est le nouveau, encore vide. Il a, dans `{directory}` :

- `dump` : le dump de la nuit dernière, fait à 02:00 UTC ;
- `oplog.rs.bson` : une copie de l'oplog, de 02:00 à la fin de la journée.

""",
    "During the day, the whole collection `{name}` disappeared: somebody dropped it.": "Pendant la journée, toute la collection `{name}` a disparu : quelqu'un l'a supprimée.",
    "During the day, the collection `{name}` was suddenly empty: somebody deleted all its "
                             "documents at once.": "Pendant la journée, la collection `{name}` s'est soudain retrouvée vide : quelqu'un a supprimé tous ses documents d'un coup.",
    "During the day, every document of `{name}` suddenly had the state `cancelled`: "
                                 "somebody updated them all at once.": "Pendant la journée, tous les documents de `{name}` ont soudain eu l'état `cancelled` : quelqu'un les a tous modifiés d'un coup.",
    """
 The work of the day before that moment was good, and must come back.

1. Find in the oplog the **first entry of the accident**, and its timestamp.
2. In the server of `vault`, rebuild the database `{database}` as it was **just before** that entry: the two collections `{name}` and
   `{second}`, with their indexes. What came after the accident is given up.

The timestamp is written `SECONDS:RANK`, for example `1700000000:4`: the seconds, then the rank of the entry in that second.

**Your answer.**

- timestamp of the first entry of the accident: @@{{moment:[0-9]+:[0-9]+}}@@
""": """
 Le travail de la journée avant ce moment était bon, et doit revenir.

1. Trouvez dans l'oplog la **première entrée de l'accident**, et son timestamp.
2. Dans le serveur de `vault`, reconstruisez la base `{database}` telle qu'elle était **juste avant** cette entrée : les deux collections `{name}` et
   `{second}`, avec leurs index. Ce qui est venu après l'accident est abandonné.

Le timestamp s'écrit `SECONDS:RANK`, par exemple `1700000000:4` : les secondes, puis le rang de l'entrée dans cette seconde.

**Votre réponse.**

- timestamp de la première entrée de l'accident : @@{{moment:[0-9]+:[0-9]+}}@@
""",
    """
**Hint 1.** Section @@ref:oplog@@ describes the entries and the replay up to a moment, section @@ref:backup@@ the dump. For the answer:
`bsondump` prints the oplog, one entry a line; the timestamp is the field `ts`.
""": """
**Indice 1.** La section @@ref:oplog@@ décrit les entrées et le rejeu jusqu'à un moment, la section @@ref:backup@@ le dump. Pour la réponse : `bsondump`
affiche l'oplog, une entrée par ligne ; le timestamp est le champ `ts`.
""",
    """
**Hint 2.**

- `bsondump --quiet {directory}/oplog.rs.bson | jq -c '[.ts, .op, .ns, .o]' | less`. Most entries are the ordinary work of the day: one
  document each. An accident on a whole collection is one command (`op` is `c`) or a long run of entries in the same second.
- Several entries may share the second of the accident: the rank matters.
- `mongorestore --oplogReplay` reads the file `oplog.bson` at the top of the dump: put the oplog there, under that name.
- `--oplogLimit SECONDS:RANK` leaves out the entry of that timestamp and all that follow.
- A replay that went too far does not go back: drop the database (`db.dropDatabase()`) and start again from the dump.
""": """
**Indice 2.**

- `bsondump --quiet {directory}/oplog.rs.bson | jq -c '[.ts, .op, .ns, .o]' | less`. La plupart des entrées sont le travail ordinaire de la journée : un
  document chacune. Un accident sur toute une collection est une seule commande (`op` vaut `c`) ou une longue suite d'entrées dans la même seconde.
- Plusieurs entrées peuvent partager la seconde de l'accident : le rang compte.
- `mongorestore --oplogReplay` lit le fichier `oplog.bson` à la racine du dump : mettez-y l'oplog, sous ce nom.
- `--oplogLimit SECONDS:RANK` écarte l'entrée de ce timestamp et toutes celles qui suivent.
- Un rejeu allé trop loin ne revient pas en arrière : supprimez la base (`db.dropDatabase()`) et repartez du dump.
""",
    """
**Hint 3.** On `vault`, with the timestamp you found in the place of `SECONDS:RANK`:

```
{code}
```
""": """
**Indice 3.** Sur `vault`, avec le timestamp que vous avez trouvé à la place de `SECONDS:RANK` :

```
{code}
```
""",
    """
**Solution.** The accident starts at `{moment}`: `bsondump --quiet {directory}/oplog.rs.bson | jq -c '[.ts, .op, .ns, .o]'` shows it. On
`vault`:
{code}
""": """
**Solution.** L'accident commence à `{moment}` : `bsondump --quiet {directory}/oplog.rs.bson | jq -c '[.ts, .op, .ns, .o]'` le montre. Sur `vault` :
{code}
""",
    "the timestamp of the accident": "le timestamp de l'accident",
    "the documents of the night are back": "les documents de la nuit sont revenus",
    "the index is back": "l'index est revenu",
    "the two collections as they were just before the accident": "les deux collections telles qu'elles étaient juste avant l'accident",
    "Part 7 — Three servers, one set": "Partie 7 — Trois serveurs, un seul ensemble",
    "A replica set": "Un replica set",
    """
Sections @@ref:replica@@ and @@ref:members@@. On `rs1`, `rs2` and `rs3`, MongoDB is installed and has never been started. Make them
**one** replica set.

- The set is called `{name}`. Its members are `rs1:27017`, `rs2:27017` and `rs3:27017`.
- The three servers know each other by the same key, in `/etc/mongodb.key`: `{key}`. Nobody does anything without an account.
- In normal times `{preferred}` is the primary. `{never}` is **never** the primary, but it votes.
- Two accounts: your administrator `{operator}`, password `{password}`, role `root`, kept in `admin`; and `{app}`, password
  `{app_password}`, kept in `{database}`, which reads and writes in `{database}`.
- The servers start with their machines.
""": """
Sections @@ref:replica@@ et @@ref:members@@. Sur `rs1`, `rs2` et `rs3`, MongoDB est installé et n'a jamais été démarré. Faites-en **un seul** replica set.

- Le replica set s'appelle `{name}`. Ses membres sont `rs1:27017`, `rs2:27017` et `rs3:27017`.
- Les trois serveurs se reconnaissent par la même clé, dans `/etc/mongodb.key` : `{key}`. Personne ne fait rien sans un compte.
- En temps normal, `{preferred}` est le primaire. `{never}` n'est **jamais** le primaire, mais il vote.
- Deux comptes : votre administrateur `{operator}`, mot de passe `{password}`, rôle `root`, gardé dans `admin` ; et `{app}`, mot de passe `{app_password}`,
  gardé dans `{database}`, qui lit et écrit dans `{database}`.
- Les serveurs démarrent avec leurs machines.
""",
    """
**Hint 1.** Section @@ref:replica@@ goes from the key file to the first account. The priorities are in section @@ref:members@@.
""": """
**Indice 1.** La section @@ref:replica@@ va du fichier de clé au premier compte. Les priorités sont dans la section @@ref:members@@.
""",
    """
**Hint 2.**

- The three machines get the same key file and nearly the same configuration: only the name in `bindIp` changes.
- The key file belongs to `mongodb`, mode 400. Else the log says `permissions on /etc/mongodb.key are too open`, and the server
  stops.
- Start the three servers first, then `rs.initiate(…)` on **one** of them: on `{preferred}`, it is the primary from the start. Before it,
  `rs.status()` answers `no replset config has been received`, and `createUser` answers `not primary`.
- The accounts are created on the primary, once: the others copy them. The first account through `localhost`, without signing in; the
  next one after signing in.
- `rs.status().members.map(m => [m.name, m.stateStr])` says `PRIMARY` once and `SECONDARY` twice.
- Something forgotten in the members? `c = rs.conf()`, change `c`, `rs.reconfig(c)`.
""": """
**Indice 2.**

- Les trois machines reçoivent le même fichier de clé et presque la même configuration : seul le nom dans `bindIp` change.
- Le fichier de clé appartient à `mongodb`, mode 400. Sinon le journal du serveur dit `permissions on /etc/mongodb.key are too open`, et le serveur s'arrête.
- Démarrez d'abord les trois serveurs, puis `rs.initiate(…)` sur **un seul** : sur `{preferred}`, il est le primaire dès le départ. Avant, `rs.status()`
  répond `no replset config has been received`, et `createUser` répond `not primary`.
- Les comptes se créent sur le primaire, une seule fois : les autres les copient. Le premier compte par `localhost`, sans se connecter à un compte ; le
  suivant après s'être connecté.
- `rs.status().members.map(m => [m.name, m.stateStr])` dit `PRIMARY` une fois et `SECONDARY` deux fois.
- Un oubli dans les membres ? `c = rs.conf()`, modifiez `c`, `rs.reconfig(c)`.
""",
    """
**Hint 3.** In this order:

{code}
""": """
**Indice 3.** Dans cet ordre :

{code}
""",
    """
**Solution.** In this order:

{code}
The evaluation writes a document as `{app}` and reads it on each of the three servers.
""": """
**Solution.** Dans cet ordre :

{code}
L'évaluation écrit un document en tant que `{app}` et le lit sur chacun des trois serveurs.
""",
    "three members that follow one another, one primary": "trois membres qui se suivent, un seul primaire",
    "the primary is the server asked for, by its priority": "le primaire est le serveur demandé, par sa priorité",
    "the server that is never the primary, and votes": "le serveur qui n'est jamais le primaire, et qui vote",
    "the key; nothing without an account, on the three servers": "la clé ; rien sans un compte, sur les trois serveurs",
    "a document written by the application is on the three servers": "un document écrit par l'application est sur les trois serveurs",
    "Part 8 — Four tickets": "Partie 8 — Quatre tickets",
    "Four services that do not work any more": "Quatre services qui ne marchent plus",
    """
Section @@ref:diagnosis@@. `ops1` and `ops2` are a replica set: `ops1` is the primary, `ops2` holds a copy to consult and never votes.
`ops1` also runs two small applications (services `lab-app@NAME`, settings in `/etc/lab-apps`, journal `journalctl -u lab-app@NAME`),
and `ops2` a **second** server for the archives (service `mongod-archive`, settings in `/etc/mongod-archive.conf`, port 27018). Four
people complain. Each ticket has **one** cause.

**Ticket 1. "The archives do not answer."** The server `mongod-archive` of `ops2` does not start. Its documents, in the database
`{archive}`, are not lost.

**Ticket 2. "`{access}` is refused."** The application `{access}` reads and writes in the database `{access_database}`, with the account
`{access}`, password `{access_password}`, kept in that database. It has nothing to do in the other databases.

**Ticket 3. "`{slow}` never finds anything."** The application `{slow}` asks for the latest `{sales}` of a shop, in the database
`{slow_database}`. Somebody waits for the answer: it gives up after {limit_ms} ms. It was fast enough last week.

**Ticket 4. "The copy is old."** What is written on `ops1` does not arrive on `ops2` any more.

Repair **the cause**. No account gets more rights than it needs, no document goes away, the limit of `{slow}` stays, the servers go on
asking for an account, and `ops2` still never votes.
""": """
Section @@ref:diagnosis@@. `ops1` et `ops2` forment un replica set : `ops1` est le primaire, `ops2` tient une copie à consulter et ne vote jamais. `ops1` fait
aussi tourner deux petites applications (services `lab-app@NOM`, réglages dans `/etc/lab-apps`, journal `journalctl -u lab-app@NOM`), et `ops2` un **second**
serveur pour les archives (service `mongod-archive`, réglages dans `/etc/mongod-archive.conf`, port 27018). Quatre personnes se plaignent. Chaque ticket a
**une** cause.

**Ticket 1. « Les archives ne répondent pas. »** Le serveur `mongod-archive` de `ops2` ne démarre pas. Ses documents, dans la base `{archive}`, ne sont pas
perdus.

**Ticket 2. « `{access}` est refusée. »** L'application `{access}` lit et écrit dans la base `{access_database}`, avec le compte `{access}`, mot de passe
`{access_password}`, gardé dans cette base. Elle n'a rien à faire dans les autres bases.

**Ticket 3. « `{slow}` ne trouve jamais rien. »** L'application `{slow}` demande les derniers `{sales}` d'un magasin, dans la base `{slow_database}`. Quelqu'un
attend la réponse : elle abandonne après {limit_ms} ms. La semaine dernière, elle était assez rapide.

**Ticket 4. « La copie est vieille. »** Ce qui est écrit sur `ops1` n'arrive plus sur `ops2`.

Réparez **la cause**. Aucun compte ne reçoit plus de droits qu'il ne lui en faut, aucun document ne disparaît, la limite de `{slow}` reste, les serveurs
continuent à demander un compte, et `ops2` ne vote toujours pas.
""",
    """
**Hint 1.** Section @@ref:diagnosis@@ says where to look for each kind of fault: the journal and the log of a server, the message of a
refusal, the plan of a query, the state of the members.
""": """
**Indice 1.** La section @@ref:diagnosis@@ dit où regarder pour chaque sorte de panne : le journal de systemd et celui du serveur, le message d'un refus, le
plan d'une requête, l'état des membres.
""",
    """
**Hint 2.**

- Ticket 1: `systemctl status mongod-archive`, then the lines of `/var/log/mongodb/archive.log` with `"s":"E"` or `"s":"F"`, then
  `journalctl -u mongod-archive`: a server that refuses its configuration says so there. `Permission denied`: whose files are they?
  `Cannot assign requested address`: which address?
- Ticket 2: sign in with the account and the password of the ticket. If you can, compare with the address the application uses; if you
  cannot, the server has something else. `not authorized` is another problem: the roles, `db.getUser("{access}")`.
- Ticket 3: `getIndexes()`, then the plan of the query: `find({{ shop: "shop-1" }}).sort({{ day: -1 }}).limit(20).explain()`. An index may
  be there and not be used: read all its options.
- Ticket 4: `rs.status()` and `rs.conf()` on `ops1`, then the log of `ops1`. Does `ops2` answer? Does it accept the key? Is it late on
  purpose?
- An application reads its settings when it starts: `systemctl restart lab-app@NAME`.
""": """
**Indice 2.**

- Ticket 1 : `systemctl status mongod-archive`, puis les lignes de `/var/log/mongodb/archive.log` qui ont `"s":"E"` ou `"s":"F"`, puis
  `journalctl -u mongod-archive` : un serveur qui refuse sa configuration le dit là. `Permission denied` : à qui sont les fichiers ?
  `Cannot assign requested address` : quelle adresse ?
- Ticket 2 : connectez-vous avec le compte et le mot de passe du ticket. Si vous y arrivez, comparez avec l'adresse que l'application utilise ; sinon, le
  serveur a autre chose. `not authorized` est un autre problème : les rôles, `db.getUser("{access}")`.
- Ticket 3 : `getIndexes()`, puis le plan de la requête : `find({{ shop: "shop-1" }}).sort({{ day: -1 }}).limit(20).explain()`. Un index peut être là et ne
  pas servir : lisez toutes ses options.
- Ticket 4 : `rs.status()` et `rs.conf()` sur `ops1`, puis le journal du serveur de `ops1`. `ops2` répond-il ? Accepte-t-il la clé ? Est-il en retard
  exprès ?
- Une application lit ses réglages à son démarrage : `systemctl restart lab-app@NOM`.
""",
    """
**Hint 3.**

Ticket 1, on {start}
Ticket 2, on {access}
Ticket 3, on {slow}
Ticket 4, on {follow}
""": """
**Indice 3.**

Ticket 1, sur {start}
Ticket 2, sur {access}
Ticket 3, sur {slow}
Ticket 4, sur {follow}
""",
    """
**Solution.**

Ticket 1: {start_story}. On {start}
Ticket 2: {access_story}. On {access}
Ticket 3: {slow_story}. On {slow}
Ticket 4: {follow_story}. On {follow}
""": """
**Solution.**

Ticket 1 : {start_story}. Sur {start}
Ticket 2 : {access_story}. Sur {access}
Ticket 3 : {slow_story}. Sur {slow}
Ticket 4 : {follow_story}. Sur {follow}
""",
    "ticket 1: the archives answer, with their documents": "ticket 1 : les archives répondent, avec leurs documents",
    "ticket 1: the service runs under its own account, and asks for one": "ticket 1 : le service tourne sous son propre compte, et demande un compte à ses clients",
    "ticket 2: the application reads and writes": "ticket 2 : l'application lit et écrit",
    "ticket 2: in its database only": "ticket 2 : dans sa base seulement",
    "ticket 3: the query uses an index, the application gets its answer": "ticket 3 : la requête utilise un index, l'application obtient sa réponse",
    "ticket 3: the same limit, the same documents": "ticket 3 : la même limite, les mêmes documents",
    "ticket 4: what is written on `ops1` arrives on `ops2`": "ticket 4 : ce qui est écrit sur `ops1` arrive sur `ops2`",
    "ticket 4: the key is still there, `ops2` does not vote": "ticket 4 : la clé est toujours là, `ops2` ne vote pas",
    "Bonus — A collection on two shards": "Bonus — Une collection sur deux shards",
    "Bonus: a sharded collection and its zones": "Bonus : une collection répartie et ses zones",
    """
Section @@ref:sharding@@. On `router`, `mongos` is the entry of a cluster with one shard, called `config`, on `shard1`. The collection
`{collection}` of the database `{database}` holds measures: `region`, `device`, `at`, `value`. It grows, and `shard2` waits: it runs a
replica set of one member, `{shard}`, with the key of the cluster.

1. Add `shard2` to the cluster.
2. Shard the collection. Choose the key: the applications always give the region **and** the device, and such a query must go to one
   shard only; one region may one day be too big for one chunk.
3. The documents of the region `{first}` are kept on `shard1`, those of `{second}` on `shard2`. Those of `{third}` go anywhere.

Everything is done from `router`: `mongosh 'mongodb://{operator}:{password}@localhost/'`.
""": """
Section @@ref:sharding@@. Sur `router`, `mongos` est l'entrée d'un cluster qui a un seul shard, appelé `config`, sur `shard1`. La collection `{collection}` de
la base `{database}` contient des mesures : `region`, `device`, `at`, `value`. Elle grandit, et `shard2` attend : il fait tourner un replica set d'un seul
membre, `{shard}`, avec la clé du cluster.

1. Ajoutez `shard2` au cluster.
2. Répartissez la collection sur les shards. Choisissez la clé : les applications donnent toujours la région **et** l'appareil, et une telle requête ne doit
   aller qu'à un seul shard ; une région pourrait un jour être trop grosse pour un seul chunk.
3. Les documents de la région `{first}` sont gardés sur `shard1`, ceux de `{second}` sur `shard2`. Ceux de `{third}` vont n'importe où.

Tout se fait depuis `router` : `mongosh 'mongodb://{operator}:{password}@localhost/'`.
""",
    """
**Hint 1.** Section @@ref:sharding@@ has the commands, the choice of a key and the zones.
""": """
**Indice 1.** La section @@ref:sharding@@ présente les commandes, le choix d'une clé et les zones.
""",
    """
**Hint 2.**

- `sh.status()` shows the shards, the collections and the zones. A shard that is a replica set is added as `SET/HOST:PORT`.
- A key made of `region` alone cannot be cut finer than a region. `region` first, then `device`.
- The collection holds documents: create the index of the key first. Else: `Please create an index that starts with the proposed shard
  key`.
- A zone belongs to a shard (`sh.addShardToZone`) and to a range of the key (`sh.updateZoneKeyRange`). The range of a whole region goes from
  `MinKey()` to `MaxKey()` of `device`.
- The documents move in the background: a few seconds. `db.getSiblingDB("{database}").{collection}.getShardDistribution()`.
""": """
**Indice 2.**

- `sh.status()` montre les shards, les collections et les zones. Un shard qui est un replica set s'ajoute sous la forme `SET/HÔTE:PORT`.
- Une clé faite de `region` seule ne peut pas être découpée plus finement qu'une région. D'abord `region`, puis `device`.
- La collection contient des documents : créez d'abord l'index de la clé. Sinon : `Please create an index that starts with the proposed shard key`.
- Une zone est associée à un shard (`sh.addShardToZone`) et à un intervalle de la clé (`sh.updateZoneKeyRange`). L'intervalle d'une région entière va de
  `MinKey()` à `MaxKey()` pour `device`.
- Les documents se déplacent en arrière-plan : quelques secondes. `db.getSiblingDB("{database}").{collection}.getShardDistribution()`.
""",
    """
**Hint 3.** On `router`:

```
{code}
```
""": """
**Indice 3.** Sur `router` :

```
{code}
```
""",
    """
**Solution.** On `router`:
{code}
The evaluation asks the router for the plan of three queries: a device of `{second}` (how many shards are asked), the whole region
`{first}`, the whole region `{second}` (which shards have the documents).
""": """
**Solution.** Sur `router` :
{code}
L'évaluation demande au routeur le plan de trois requêtes : un appareil de `{second}` (combien de shards sont interrogés), toute la région `{first}`, toute la
région `{second}` (quels shards ont les documents).
""",
    "the second shard": "le second shard",
    "the key of the collection": "la clé de la collection",
    "a query on a device goes to one shard": "une requête sur un appareil va à un seul shard",
    "each region on its shard": "chaque région sur son shard",
    "Bonus — TLS and sign-in by certificate": "Bonus — TLS et connexion par certificat",
    "Bonus: a server that speaks TLS only": "Bonus : un serveur qui ne parle que TLS",
    """
Section @@ref:tls@@. The server of `tls1` works, in clear. In `{given}`: the certificate of the authority `ca.crt`, the certificate of the
server `server.crt` (for the names `tls1` and `tls1.{domain}`) and its key `server.key`. In `{clients}`: two client certificates with their
keys, `{client}.pem` and `{other}.pem`, for your tests.

1. The server accepts TLS connections only, on the same port. A client without a certificate may still sign in with a password.
2. The robot `{client}` signs in with its certificate, without a password. It may read the database `{database}`, nothing else. The other
   robot has no account.

To try, on `tls1`:

```
mongosh 'mongodb://tls1/{database}?tls=true&tlsCAFile={given}/ca.crt&authSource=$external&authMechanism=MONGODB-X509' \\
  --tlsCertificateKeyFile {clients}/{client}.pem
```
""": """
Section @@ref:tls@@. Le serveur de `tls1` fonctionne, en clair. Dans `{given}` : le certificat de l'autorité `ca.crt`, le certificat du serveur `server.crt`
(pour les noms `tls1` et `tls1.{domain}`) et sa clé `server.key`. Dans `{clients}` : deux certificats de clients avec leurs clés, `{client}.pem` et
`{other}.pem`, pour vos essais.

1. Le serveur n'accepte que des connexions TLS, sur le même port. Un client sans certificat peut toujours se connecter avec un mot de passe.
2. Le robot `{client}` se connecte avec son certificat, sans mot de passe. Il peut lire la base `{database}`, rien d'autre. L'autre robot n'a pas de compte.

Pour essayer, sur `tls1` :

```
mongosh 'mongodb://tls1/{database}?tls=true&tlsCAFile={given}/ca.crt&authSource=$external&authMechanism=MONGODB-X509' \\
  --tlsCertificateKeyFile {clients}/{client}.pem
```
""",
    """
**Hint 1.** Section @@ref:tls@@: the options of `net.tls`, and the account that goes with a certificate.
""": """
**Indice 1.** Section @@ref:tls@@ : les options de `net.tls`, et le compte qui va avec un certificat.
""",
    """
**Hint 2.**

- `certificateKeyFile` is **one** file, the certificate then the key: `cat server.crt server.key`. With the certificate alone:
  `Cannot read PEM key`. The server runs as `mongodb`: it must be able to read it.
- Without `allowConnectionsWithoutCertificates`, a client that has a password and no certificate is cut off.
- The account of a certificate is in the database `$external`; its name is the subject of the certificate, `openssl x509 -in FILE -noout
  -subject -nameopt RFC2253`. It has no password.
- Once TLS is required, the host in the address must be a name of the certificate: `tls1`, not `localhost`. Create the account before
  you restart the server, it is simpler.
""": """
**Indice 2.**

- `certificateKeyFile` est **un seul** fichier, le certificat puis la clé : `cat server.crt server.key`. Avec le certificat seul : `Cannot read PEM key`. Le
  serveur tourne sous le compte `mongodb` : celui-ci doit pouvoir le lire.
- Sans `allowConnectionsWithoutCertificates`, un client qui a un mot de passe et pas de certificat est coupé.
- Le compte d'un certificat est dans la base `$external` ; son nom est le sujet du certificat, `openssl x509 -in FICHIER -noout -subject -nameopt RFC2253`.
  Il n'a pas de mot de passe.
- Une fois TLS obligatoire, l'hôte de l'adresse doit être un nom du certificat : `tls1`, pas `localhost`. Créez le compte avant de redémarrer le serveur,
  c'est plus simple.
""",
    """
**Hint 3.** On `tls1`:

```
{code}
```
""": """
**Indice 3.** Sur `tls1` :

```
{code}
```
""",
    """
**Solution.** On `tls1`:
{code}
""": """
**Solution.** Sur `tls1` :
{code}
""",
    "no connection in clear; the passwords still work": "aucune connexion en clair ; les mots de passe marchent toujours",
    "the robot signs in with its certificate": "le robot se connecte avec son certificat",
    "it only reads; the other certificate is refused": "il ne fait que lire ; l'autre certificat est refusé",
    "Bonus — A program that follows a collection": "Bonus — Un programme qui suit une collection",
    "Bonus: nothing lost, nothing twice": "Bonus : rien de perdu, rien en double",
    """
Section @@ref:streams@@. On `desk`, in `{directory}`, complete `follow.py FILE`. The program follows the collection `orders` of the
database `{database}` of `hub`: each new order gives one document in the collection `journal`, with the same `_id`, the same `customer` and
the same `amount`. It never ends.

The program may be stopped or killed at any moment, and started again with the same `FILE`. Then:

- the orders that came while it was stopped are in `journal` too: **nothing is lost**;
- an order it had already written does not stop it, and gives no second document: **nothing is there twice**.

The module `shop.py` has two functions to read and to write `FILE`. To add orders: `mongosh 'mongodb://{user}:{password}@hub/{database}'`,
then `db.orders.insertOne({{ customer: "ana", amount: 12 }})`.
""": """
Section @@ref:streams@@. Sur `desk`, dans `{directory}`, complétez `follow.py FILE`. Le programme suit la collection `orders` de la base `{database}` de `hub` :
chaque nouvelle commande donne un document dans la collection `journal`, avec le même `_id`, le même `customer` et le même `amount`. Il ne se termine jamais.

Le programme peut être arrêté ou tué à tout moment, puis relancé avec le même `FILE`. Alors :

- les commandes arrivées pendant son arrêt sont aussi dans `journal` : **rien n'est perdu** ;
- une commande qu'il avait déjà écrite ne l'arrête pas, et ne donne pas de second document : **rien n'est en double**.

Le module `shop.py` a deux fonctions pour lire et pour écrire `FILE`. Pour ajouter des commandes : `mongosh 'mongodb://{user}:{password}@hub/{database}'`, puis
`db.orders.insertOne({{ customer: "ana", amount: 12 }})`.
""",
    """
**Hint 1.** Section @@ref:streams@@: `watch()`, the place of an event and how to start again from it.
""": """
**Indice 1.** Section @@ref:streams@@ : `watch()`, la place d'un événement et comment repartir de là.
""",
    """
**Hint 2.**

- `database.orders.watch([{{"$match": {{"operationType": "insert"}}}}], resume_after=…)`; `resume_after=None` starts from now.
- The place of an event is its `_id`; the new order is in `fullDocument`.
- Write in `journal` first, keep the place after. In the other order, a program killed between the two loses an order.
- In that order, a program killed between the two sees the same order again: `insert_one` then fails with `DuplicateKeyError`.
  `replace_one` with `upsert=True` does not.
- To try: start it, add an order, stop it with Ctrl-C, add two orders, start it again.
""": """
**Indice 2.**

- `database.orders.watch([{{"$match": {{"operationType": "insert"}}}}], resume_after=…)` ; `resume_after=None` part de maintenant.
- La place d'un événement est son `_id` ; la nouvelle commande est dans `fullDocument`.
- Écrivez d'abord dans `journal`, gardez la place après. Dans l'autre ordre, un programme tué entre les deux perd une commande.
- Dans cet ordre, un programme tué entre les deux revoit la même commande : `insert_one` échoue alors avec `DuplicateKeyError`. `replace_one` avec
  `upsert=True` n'échoue pas.
- Pour essayer : lancez-le, ajoutez une commande, arrêtez-le avec Ctrl-C, ajoutez deux commandes, relancez-le.
""",
    """
**Hint 3.** After the connection:

```
{code}
```
""": """
**Indice 3.** Après la connexion :

```
{code}
```
""",
    """
**Solution.** `{directory}/follow.py`:
{code}
The evaluation kills the program at work and starts it again, first with its own file, then with a copy made a moment before.
""": """
**Solution.** `{directory}/follow.py` :
{code}
L'évaluation tue le programme en plein travail et le relance, d'abord avec son propre fichier, puis avec une copie faite un moment plus tôt.
""",
    "the new orders are in the journal": "les nouvelles commandes sont dans `journal`",
    "stopped or killed: no order is lost": "arrêté ou tué : aucune commande n'est perdue",
    "an order seen again: no harm": "une commande revue : sans dommage",
    "Bonus — A member that is late on purpose": "Bonus — Un membre en retard exprès",
    "Bonus: a delayed member": "Bonus : un membre retardé",
    """
Section @@ref:delayed@@. `arc1` is a replica set of one member. `late` runs a server with the same key and the same name of set, not yet in the
set.

1. Add `late:27017` to the set: a hidden member, never primary, without a vote, **{hours} hours** late.
2. On `arc1`, type `accident`. Somebody deletes the documents of the shop `{shop}` in the collection `{collection}` of the database
   `{database}`; then the work goes on. (The command refuses to do it as long as `late` does not follow.)
3. The deleted documents are still on `late`. Bring them back to `arc1`. The documents that came after the accident stay.
""": """
Section @@ref:delayed@@. `arc1` est un replica set d'un seul membre. `late` fait tourner un serveur avec la même clé et le même nom de replica set, qui n'en fait
pas encore partie.

1. Ajoutez `late:27017` au replica set : un membre caché, jamais primaire, sans voix, en retard de **{hours} heures**.
2. Sur `arc1`, tapez `accident`. Quelqu'un supprime les documents du magasin `{shop}` dans la collection `{collection}` de la base `{database}` ; puis le travail
   continue. (La commande refuse de le faire tant que `late` ne suit pas.)
3. Les documents supprimés sont encore sur `late`. Ramenez-les sur `arc1`. Les documents arrivés après l'accident restent.
""",
    """
**Hint 1.** Section @@ref:delayed@@ has the options of the member and the way to read it. The tools to copy documents are in section
@@ref:import@@.
""": """
**Indice 1.** La section @@ref:delayed@@ présente les options du membre et la façon de le lire. Les outils pour copier des documents sont dans la section
@@ref:import@@.
""",
    """
**Hint 2.**

- Give all the options at once in `rs.add({{ … }})`. A delayed member **with** a vote blocks the writes that wait for the majority; if you did
  it, `rs.reconfig(c, {{ force: true }})` is the way out.
- `rs.status()`: `late` is `STARTUP2`, then `SECONDARY`. Then `accident`.
- Read `late` directly: `directConnection=true` in the address, and the account is in `admin`.
- `mongoexport` with a `--query`, then `mongoimport` on `arc1`. With `--jsonFormat canonical`, decimals and dates keep their types.
  The database is in the address or in `--db`, not in both.
- Do not bring the whole collection back with `--drop`: the new documents would go.
""": """
**Indice 2.**

- Donnez toutes les options d'un coup dans `rs.add({{ … }})`. Un membre retardé qui **a** une voix bloque les écritures qui attendent la majorité ; si vous l'avez
  fait, `rs.reconfig(c, {{ force: true }})` permet d'en sortir.
- `rs.status()` : `late` est `STARTUP2`, puis `SECONDARY`. Ensuite, `accident`.
- Lisez `late` directement : `directConnection=true` dans l'adresse, et le compte est dans `admin`.
- `mongoexport` avec une `--query`, puis `mongoimport` sur `arc1`. Avec `--jsonFormat canonical`, les décimaux et les dates gardent leurs types. La base est dans
  l'adresse ou dans `--db`, pas dans les deux.
- Ne ramenez pas toute la collection avec `--drop` : les nouveaux documents disparaîtraient.
""",
    """
**Hint 3.** On `arc1`:

```
{code}
```
""": """
**Indice 3.** Sur `arc1` :

```
{code}
```
""",
    """
**Solution.** On `arc1`:
{code}
""": """
**Solution.** Sur `arc1` :
{code}
""",
    "the member and its delay": "le membre et son retard",
    "the deleted documents are back, the new ones are still there": "les documents supprimés sont revenus, les nouveaux sont toujours là",
}}
