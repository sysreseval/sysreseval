"""RabbitMQ: message queues, routing, reliability, TLS and clustering.

What it teaches: what a message broker does between two programs, and how to run one: a broker put in service with
accounts that may do little; exchanges, queues and bindings; a worker and a sender that lose nothing (acknowledgements,
persistent messages, publisher confirms); what becomes of the messages that fail (policies: dead letters, expiry,
delayed retry, full queues); TLS and sign-in by certificate; a cluster of three nodes and a quorum queue; the usual
breakdowns; bonus, two sites joined by a shovel.

Machines, one network ``lan`` (a switch, a /24 drawn in 172.16.0.0/12), image ``sysreseval/monitoring13`` 1.52; every
name is in ``/etc/hosts``:

- ``dev``: the student's workstation (Firefox for the management pages, ``rabbitmqadmin``): parts 2 and 4;
- ``hub``: the company's broker, given, **no terminal** (its accounts would show the answer of part 1), one virtual
  host and one account for each part that uses it (2, 3, 4 and the bonus);
- ``mq1``: a broker installed and not configured (part 1); ``worker``: where the student's programs run (part 3);
- ``mq5``: a broker to secure (part 5); ``node1``, ``node2``, ``node3``: three brokers to join (part 6);
- ``mq7``, ``mq8``: two brokers and small applications (``lib/rabbitmq_app.py``, one unit ``lab-app@NAME`` each) with
  one fault per ticket (part 7).  The ticket that blocks a whole broker has its own;
- ``branch``: the broker of a second site (bonus);
- ``probe``: hidden, the AMQP client of the evaluation (``lib/rabbitmq_probe.py``).

Parts (100 + 6), each with its own machine or its own virtual host: 1 ``broker`` 14 · 2 ``routing`` 14 · 3 ``jobs`` 18 ·
4 ``failures`` 14 · 5 ``tls`` 12 · 6 ``cluster`` 12 · 7 ``tickets`` four faults, each drawn among three 16 · bonus
``shovel`` 6.  No form: every point is what the brokers do.

States: ``initial`` gives each broker an Erlang cookie of its own (one cookie in the image would let any student
machine administer ``hub``), loads the objects of the given brokers in one go (``rabbitmqctl import_definitions``) and
starts the applications.  Each ``solve_partN`` applies its part (a shell script, the same text as the solution and the
last hint of the question), ``solve_bonus`` the bonus, ``final`` all of them.

Grading: ``probe`` signs in with the accounts, sends marked messages and looks where they end up, all parts at the same
time; the same tool on ``worker`` runs the student's programs on jobs of its own and kills one in the middle of its
work.  Only the state of the cluster and the limits of ``mq8`` are read with ``rabbitmqctl``; no broker is ever stopped.
A refusal gives points only when the access it protects works.
"""
import json
import random
import string
from dataclasses import dataclass, field
from ipaddress import IPv4Interface, IPv4Network
from types import SimpleNamespace

from SRE.common import TranslatedText
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks
from net_config import set_net_config_entry
from rabbitmq import (
    APP_PATH, CLUSTER_CMD, CONFIG_FILE, COOKIE_FILE, DEFINITIONS_FILE, ENV_FILE, ENV_TEXT, NOTHING, PARTITIONS_CMD,
    PLUGINS_FILE, PROBE_PATH, SERVICE_CMD, START_LOG, STATUS_CMD, Definitions, amqp_uri, app_config, app_source, at,
    exact, parse_probe, parse_queues, parse_service, parse_status, partition_handling, plugins_text, policies_in_force,
    probe_cmd, probe_source, queues_cmd, running_nodes, start_broker_cmd,
)
from state_helpers import WAIT_FOR_SYSTEMD_CMD
from tls import generate_ca_pem, generate_client_cert_pem, generate_server_cert_pem

default_language = "en"
tr = make_tr(default_language)

title = tr("RabbitMQ: message queues, routing, reliability, TLS and clustering",
           fr="RabbitMQ : files de messages, routage, fiabilité, TLS et cluster")
lab_version = "1.0"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 180
eval_before_exit = True

# ---------------------------------------------------------------------------
# constants
# ---------------------------------------------------------------------------

IMAGE = sre_docker_image("monitoring13")
INIT = {"image": IMAGE, "privileged": True, "entrypoint": "/sbin/init"}
# the machines and the host part of their address
MACHINES = {"dev": 10, "hub": 20, "mq1": 31, "worker": 33, "mq5": 35, "mq7": 37, "mq8": 38, "node1": 41, "node2": 42,
            "node3": 43, "branch": 50, "probe": 200}
# one unit = 3.9 MiB, measured in a finished project: a broker takes 121 to 128 MiB, mq7 163, mq8 140; Firefox on dev 360
WEIGHTS = {"dev": 90, "hub": 33, "mq1": 33, "worker": 10, "mq5": 33, "mq7": 42, "mq8": 36, "node1": 32, "node2": 32,
           "node3": 32, "branch": 32, "probe": 1}
NODES = ("node1", "node2", "node3")
BROKERS = ("hub", "mq1", "mq5", *NODES, "mq7", "mq8", "branch")
SOLVE_DIR = "/root/.solve"

PAGES_PORT = 15672
MANAGEMENT = ("rabbitmq_management",)
ADMIN_CONF = "/root/.rabbitmqadmin.conf"

JOBS_DIR = "/root/jobs"
WORKER, SUBMIT = f"{JOBS_DIR}/worker.py", f"{JOBS_DIR}/submit.py"
REJECTED, CLOSED = "rejected", "closed"                 # the given queue and the given prefix of part 3

COMPANY_POLICY, COMPANY_PRIORITY = "company", 5         # the policy that is there before the student's (part 4)

GIVEN_TLS = "/root/tls"                                 # on mq5: the files of the authority
CLIENTS_DIR = "/root/clients"                           # on mq5: the certificates of two clients, to try
PROBE_TLS = "/root/tls"

APPS_DIR = "/etc/lab-apps"
APP_UNIT = "lab-app@"
TICKETS = ("orders", "access", "lost", "stuck")
# one fault per ticket, drawn among three
FAULTS = {
    "orders": ("disk", "memory", "limit"),
    "access": ("pattern", "vhost", "password"),
    "lost": ("binding", "ttl", "length"),
    "stuck": ("poison", "ghost", "queue"),
}
TASKS = tuple(f"task-{i}" for i in range(1, 13))
WEEK_MS = 7 * 24 * 3600 * 1000
ORDERS_MAX, INVOICES_MAX = 50000, 20000
DISK_RIGHT, DISK_WRONG, MEMORY_RIGHT, MEMORY_WRONG = "200MB", "200TB", "2GB", "20MB"

WORDS = ("amber", "basil", "cedar", "delta", "ember", "flint", "garnet", "hazel", "indigo", "jasper", "kestrel",
         "laurel", "maple", "nectar", "onyx", "poplar", "quartz", "raven", "saffron", "topaz", "umber", "velvet")
PEOPLE = ("alice", "bruno", "chloe", "dario", "elena", "farid", "greta", "hugo", "irene", "jonas", "karim", "lucie",
          "marta", "nadia", "oscar", "paula", "quentin", "rosa", "samir", "tessa")
VHOSTS = ("retail", "wholesale", "catalog", "logistics", "support", "finance", "returns", "loyalty", "stock", "delivery",
          "billing", "press", "events", "travel")
CITIES = ("lyon", "lille", "paris", "nantes", "brest", "metz", "dijon", "tours", "nice", "rouen")
SERVICES = ("orders", "payments", "parcels", "refunds", "contracts", "visits")
BAD_LEVELS = ("failed", "refused", "blocked")
GOOD_LEVELS = ("created", "done", "updated")

UNIT_TEXT = f"""[Unit]
Description=Company application %i
After=network.target rabbitmq-server.service
StartLimitIntervalSec=0

[Service]
ExecStart=/usr/bin/python3 {APP_PATH} {APPS_DIR}/%i.ini
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
"""

# -- part 3: what is given, and the two programs --------------------------------------------------------

JOBS_MODULE = '''"""Given: the connection to the broker, and the work itself.  Nothing to change here."""
import configparser
import json
import pathlib
import time

import pika

HERE = pathlib.Path(__file__).resolve().parent


class BadJob(Exception):
    """This message is not a job, and never will be."""


def connect():
    """A connection to the broker described in broker.ini."""
    parser = configparser.ConfigParser(interpolation=None)
    parser.read(HERE / "broker.ini")
    broker = parser["broker"]
    return pika.BlockingConnection(pika.ConnectionParameters(
        host=broker["host"], virtual_host=broker["vhost"],
        credentials=pika.PlainCredentials(broker["user"], broker["password"]), connection_attempts=1))


def do_job(body, directory):
    """Does one job: counts the lines and the words of a text file.

    body: the message, a JSON object {"id": "...", "source": "/path/of/the/file"}
    The result is written in directory/ID.txt.  The file may arrive after the job: do_job() waits for it, 60 seconds
    at most.  Raises BadJob when the message is not a job.
    """
    try:
        job = json.loads(body)
        name, source = job["id"], pathlib.Path(job["source"])
    except (ValueError, KeyError, TypeError) as error:
        raise BadJob(f"not a job: {body[:60]!r} ({error!r})") from None
    end = time.time() + 60
    while not source.exists():
        if time.time() > end:
            raise BadJob(f"{name}: {source} never came")
        time.sleep(0.2)
    text = source.read_text()
    result = f"{name}: {len(text.splitlines())} lines, {len(text.split())} words"
    pathlib.Path(directory, f"{name}.txt").write_text(result + "\\n")
    print(result, flush=True)
'''

WORKER_SKELETON = '''#!/usr/bin/env python3
# worker.py QUEUE DIRECTORY
#
# Takes the jobs of QUEUE one after the other, writes their results in DIRECTORY.  Never ends.
import sys

from jobs import BadJob, connect, do_job

queue, directory = sys.argv[1:3]
channel = connect().channel()

# 1. declare the queue: it must survive a restart of the broker
# 2. ask for one message at a time
# 3. for each message: do_job(body, directory), and only then tell the broker that it is done;
#    a message that is not a job (BadJob) is rejected, and does not come back
# 4. consume the queue, for ever

sys.exit("worker.py: to be written")
'''

SUBMIT_SKELETON = '''#!/usr/bin/env python3
# submit.py QUEUE FILE
#
# Sends the job written in FILE to QUEUE.  Exit status 0: the broker has the job and answers for it.
# Anything else: the job was not taken, the reason on the standard error, exit status 1.
# This program does not declare the queue: it is the worker's.
import sys

import pika
from pika.exceptions import NackError, UnroutableError

from jobs import connect

queue, file = sys.argv[1:3]
body = open(file, "rb").read()
channel = connect().channel()

# 1. ask the broker to confirm each message
# 2. publish the job: through the default exchange, persistent, and returned when no queue takes it
# 3. exit status 1 when it was not taken

sys.exit("submit.py: to be written")
'''

WORKER_SOLUTION = '''#!/usr/bin/env python3
import sys

from jobs import BadJob, connect, do_job

queue, directory = sys.argv[1:3]
channel = connect().channel()
channel.queue_declare(queue, durable=True)
channel.basic_qos(prefetch_count=1)


def on_message(channel, method, properties, body):
    try:
        do_job(body, directory)
    except BadJob as error:
        print(f"rejected: {error}", flush=True)
        channel.basic_reject(method.delivery_tag, requeue=False)
    else:
        channel.basic_ack(method.delivery_tag)


channel.basic_consume(queue, on_message)
channel.start_consuming()
'''

SUBMIT_SOLUTION = '''#!/usr/bin/env python3
import sys

import pika
from pika.exceptions import NackError, UnroutableError

from jobs import connect

queue, file = sys.argv[1:3]
body = open(file, "rb").read()
channel = connect().channel()
channel.confirm_delivery()
try:
    channel.basic_publish("", queue, body, pika.BasicProperties(delivery_mode=2), mandatory=True)
except UnroutableError:
    sys.exit(f"not sent: there is no queue {queue}")
except NackError:
    sys.exit(f"not sent: the broker refused the job, {queue} is full")
print("sent")
'''

# -- part 5: the students' test ---------------------------------------------------------------------------

TRY_AMQPS = """#!/usr/bin/env python3
# try-amqps CERTIFICATE [USER PASSWORD]
#
# Signs in to the broker of this machine by TLS, port 5671.  CERTIFICATE: a name in {clients} (NAME.crt,
# NAME.key), or "none".  With USER and PASSWORD: sign-in by password; without: by the certificate (EXTERNAL).
import ssl
import sys

import pika

if len(sys.argv) not in (2, 4):
    sys.exit(__doc__ or "usage: try-amqps CERTIFICATE|none [USER PASSWORD]")
certificate, account = sys.argv[1], sys.argv[2:]
context = ssl.create_default_context(cafile="{ca}")
if certificate != "none":
    context.load_cert_chain(f"{clients}/{{certificate}}.crt", f"{clients}/{{certificate}}.key")
credentials = pika.PlainCredentials(*account) if account else pika.credentials.ExternalCredentials()
try:
    connection = pika.BlockingConnection(pika.ConnectionParameters(
        "{name}", 5671, "{vhost}", credentials, connection_attempts=1, socket_timeout=5,
        ssl_options=pika.SSLOptions(context, "{name}")))
    connection.channel().close()
    connection.close()
except Exception as error:
    sys.exit(f"refused: {{type(error).__name__}} {{error or error.args}}")
print("signed in to {name}, virtual host {vhost}")
"""


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    domain: str = ''
    operator: str = ''                                  # the administrator account of the student's brokers
    operator_password: str = ''
    cookies: dict = field(default_factory=dict)         # {machine: Erlang cookie}
    ca_cert: str = ''
    server: list = field(default_factory=list)          # [certificate, key] of mq5
    clients: dict = field(default_factory=dict)         # {operator, machine, unknown, stranger: [certificate, key]}
    # what each part imposes: {part: {name: value}}, read through part()
    names: dict = field(default_factory=dict)
    faults: dict = field(default_factory=dict)          # {ticket: fault}

    @classmethod
    def generate(cls):
        rng = random.SystemRandom()
        alphabet = string.ascii_letters + string.digits

        def password(length=12):
            return ''.join(rng.choice(alphabet) for _ in range(length))

        word, robot, unknown = rng.sample(WORDS, 3)
        people = rng.sample(PEOPLE, 6)
        vhosts = rng.sample(VHOSTS, 9)
        cities = rng.sample(CITIES, 5)
        services = rng.sample(SERVICES, 3)
        bookings, offers, transfers, readings, pictures = (rng.choice(names) for names in (
            ("bookings", "claims", "quotes"), ("offers", "vouchers", "coupons"), ("transfers", "debits", "deposits"),
            ("readings", "positions", "temperatures"), ("pictures", "scans", "videos")))
        access, lost, stuck, orders = (rng.choice(names) for names in (
            ("reports", "labels", "badges"), ("invoicing", "accounting", "ledger"),
            ("planner", "scheduler", "dispatcher"), ("counter", "webshop", "kiosk")))
        consumer, printed = rng.choice((("printer", "to-print"), ("mailer", "to-mail"), ("packer", "to-pack")))
        country, other_country = rng.sample(("fr", "de", "be", "ch", "lu"), 2)
        half = password(5)
        names = {
            "broker": dict(
                vhost=vhosts[0], admin=people[0], admin_password=password(),
                monitor=rng.choice(("watcher", "lookout", "patrol")), monitor_password=password(),
                producer=rng.choice(("website", "checkout", "terminal")), producer_password=password(),
                consumer=consumer, consumer_password=password(),
                exchange=rng.choice(("sales", "purchases", "requests")), queue=printed,
                key=rng.choice(("new", "urgent", "daily"))),
            "routing": dict(
                vhost=vhosts[1], user=people[1], password=password(),
                exchange=rng.choice(("activity", "journal", "facts")),
                fanout=rng.choice(("announcements", "broadcast", "bulletin")),
                alternate=rng.choice(("leftovers", "orphans", "unclaimed")),
                cities=cities, services=services, bad=rng.choice(BAD_LEVELS), good=rng.choice(GOOD_LEVELS),
                city_queue=f"city-{cities[0]}", bad_queue=rng.choice(("incidents", "troubles", "to-check")),
                pair_queue=f"{services[0]}-{rng.choice(('desk', 'office', 'team'))}",
                fanout_queues=rng.sample(("screens", "mailing", "intranet", "radio"), 2),
                lost_queue=rng.choice(("nobody", "no-reader", "to-sort"))),
            "jobs": dict(vhost=vhosts[2], user=people[2], password=password(),
                         queue=rng.choice(("texts", "documents", "pages"))),
            "failures": dict(
                vhost=vhosts[3], user=people[3], password=password(),
                exchange=rng.choice(("failed", "setaside", "returned")),
                limit=bookings, limit_dead=f"{bookings}.dead", attempts=rng.randint(2, 5),
                expiry=offers, expiry_dead=f"{offers}.expired", ttl=rng.randint(2, 5),
                retry=transfers, retry_wait=f"{transfers}.wait", delay=rng.randint(2, 4),
                newest=readings, newest_max=rng.randint(5, 9), refusing=pictures, refusing_max=rng.randint(4, 8),
                company_max=rng.choice((8000, 12000, 15000))),
            "tls": dict(vhost=vhosts[4], queue=rng.choice(("measures", "samples", "signals")), machine=f"robot-{robot}",
                        unknown=f"robot-{unknown}"),
            "cluster": dict(vhost=vhosts[5], queue=rng.choice(("contracts", "registry", "deeds")),
                            classic=rng.choice(("drafts", "sketches", "notes"))),
            "tickets": dict(
                vhost=vhosts[6], vhost8=vhosts[7],
                orders=orders, orders_password=password(), orders_queue=f"{orders}.orders",
                access=access, access_password=password(), access_in=f"{access}.in", access_out=f"{access}.out",
                private=rng.choice(("payroll", "salaries", "bonuses")),
                lost=lost, lost_password=password(), lost_exchange=rng.choice(("papers", "mailroom", "outbox")),
                lost_queue=rng.choice(("invoices", "bills")), country=country, other_country=other_country,
                stuck=stuck, stuck_password=password(), stuck_in=f"{stuck}.tasks", stuck_out=f"{stuck}.done",
                stuck_other=f"{stuck}.tasks.old", ghost=f"{stuck}-old", ghost_password=password()),
            "shovel": dict(
                near_vhost=vhosts[8], near_queue=rng.choice(("till", "receipts", "takings")),
                far_vhost=f"sites-{word}", far_queue=f"from-{cities[1]}", site=cities[1],
                name=f"to-hub-{password(3).lower()}",
                # characters that an address cannot hold as they are
                user=f"site-{cities[1]}", password=f"{half}@{password(4)}/{password(3)}",
                auditor="auditor", auditor_password=password(20)),
        }
        data = cls(
            domain=f"{word}.example", operator=people[4], operator_password=password(), names=names,
            cookies={m: ''.join(rng.choice(string.ascii_uppercase) for _ in range(20)) for m in BROKERS},
            faults={ticket: rng.choice(FAULTS[ticket]) for ticket in TICKETS},
        )
        data.nets.lan = random_ipv4networks(24, from_network=IPv4Network("172.16.0.0/12"),
                                            exclude=[IPv4Network("172.17.0.0/16")])[0]
        hosts = list(data.nets.lan.hosts())
        for name, index in MACHINES.items():
            setattr(data.ips, name, IPv4Interface(f"{hosts[index - 1]}/{data.nets.lan.prefixlen}"))
        data.ca_cert, ca_key = generate_ca_pem(f"{data.domain} internal CA")
        other_cert, other_key = generate_ca_pem("Somebody else")
        data.server = list(generate_server_cert_pem(data.ca_cert, ca_key, data.host5, days=3650))
        machine = names["tls"]["machine"]
        data.clients = {
            "operator": list(generate_client_cert_pem(data.ca_cert, ca_key, data.operator, days=3650)),
            "machine": list(generate_client_cert_pem(data.ca_cert, ca_key, machine, days=3650)),
            "unknown": list(generate_client_cert_pem(data.ca_cert, ca_key, names["tls"]["unknown"], days=3650)),
            "stranger": list(generate_client_cert_pem(other_cert, other_key, machine, days=3650)),
        }
        return data

    def ip(self, machine: str) -> str:
        return str(getattr(self.ips, machine).ip)

    def part(self, name: str) -> SimpleNamespace:
        """What a part imposes, as attributes."""
        return SimpleNamespace(**self.names[name])

    @property
    def host5(self) -> str:
        return f"mq5.{self.domain}"

    @property
    def account(self) -> list:
        return [self.operator, self.operator_password]


# ---------------------------------------------------------------------------
# what the parts ask, as the evaluation and the solutions need it
# ---------------------------------------------------------------------------


def routing_keys(p) -> list:
    """The routing keys of the evaluation: each need of part 2 met and not met, two cities that nobody asked for."""
    a, b, c, e, f = p.cities
    first, second, third = p.services
    return [f"{a}.{second}.{p.good}", f"{a}.{third}.{p.bad}", f"{a}.{first}.{p.good}", f"{b}.{first}.{p.good}",
            f"{c}.{first}.{p.bad}", f"{b}.{second}.{p.good}", f"{e}.{first}.{p.good}", f"{f}.{second}.{p.bad}",
            f"{f}.{third}.{p.good}"]


def routing_expected(p) -> dict:
    """``{queue: [routing keys]}``: what each queue must receive of :func:`routing_keys`, nothing else."""
    wanted = {p.city_queue: lambda city, service, level: city == p.cities[0],
              p.bad_queue: lambda city, service, level: level == p.bad,
              p.pair_queue: lambda city, service, level: service == p.services[0] and city in p.cities[1:3]}
    keys = routing_keys(p)
    received = {queue: sorted(k for k in keys if rule(*k.split("."))) for queue, rule in wanted.items()}
    claimed = {k for some in received.values() for k in some}
    return {**received, p.lost_queue: sorted(k for k in keys if k not in claimed)}


def failure_policies(p) -> dict:
    """``{queue: definition}``: the policies of part 4."""
    company = {"max-length": p.company_max}

    def dead(queue):
        return {"dead-letter-exchange": p.exchange, "dead-letter-routing-key": queue}

    return {
        p.limit: {"delivery-limit": p.attempts, **dead(p.limit_dead), **company},
        p.expiry: {"message-ttl": p.ttl * 1000, **dead(p.expiry_dead), **company},
        p.retry: {**dead(p.retry_wait), **company},
        p.retry_wait: {"message-ttl": p.delay * 1000, "dead-letter-exchange": "", "dead-letter-routing-key": p.retry,
                       **company},
        p.newest: {"max-length": p.newest_max},
        p.refusing: {"max-length": p.refusing_max, "overflow": "reject-publish"},
    }


def tls_config() -> str:
    """The file rabbitmq.conf of part 5."""
    files = "/etc/rabbitmq/tls"
    return f"""listeners.tcp = none
listeners.ssl.default = 5671
ssl_options.cacertfile = {files}/ca.crt
ssl_options.certfile = {files}/server.crt
ssl_options.keyfile = {files}/server.key
ssl_options.verify = verify_peer
ssl_options.fail_if_no_peer_cert = true
auth_mechanisms.1 = PLAIN
auth_mechanisms.2 = EXTERNAL
ssl_cert_login_from = common_name
management.ssl.port = 15671
management.ssl.cacertfile = {files}/ca.crt
management.ssl.certfile = {files}/server.crt
management.ssl.keyfile = {files}/server.key
"""


def orders_config(fault: str = '') -> str:
    """The file rabbitmq.conf of mq8 (*fault*: ``disk`` or ``memory``, a wrong unit)."""
    memory = MEMORY_WRONG if fault == "memory" else MEMORY_RIGHT
    disk = DISK_WRONG if fault == "disk" else DISK_RIGHT
    return ("# below this free space, or above this memory, the broker takes no message any more\n"
            f"disk_free_limit.absolute = {disk}\nvm_memory_high_watermark.absolute = {memory}\n")


def orders_policy(fault: str = '') -> dict:
    return {"max-length": 5 if fault == "limit" else ORDERS_MAX, "overflow": "reject-publish"}


def invoices_policy(fault: str = '') -> dict:
    return {"": {"max-length": INVOICES_MAX, "message-ttl": WEEK_MS},
            "ttl": {"max-length": INVOICES_MAX, "message-ttl": 7},
            "length": {"max-length-bytes": 20, "message-ttl": WEEK_MS}}[fault if fault in ("ttl", "length") else ""]


def access_permissions(t) -> tuple:
    return "^$", exact("amq.default"), exact(t.access_in)


# ---------------------------------------------------------------------------
# the given brokers
# ---------------------------------------------------------------------------


def hub_definitions(d: Data) -> Definitions:
    r, j, f, s = (d.part(name) for name in ("routing", "jobs", "failures", "shovel"))
    objects = Definitions().vhost(r.vhost, j.vhost, f.vhost, s.far_vhost)
    objects.user(r.user, r.password, ("management",), r.vhost)
    # part 3: a rejected job goes to a queue of its own; the queues "closed..." take nothing
    objects.user(j.user, j.password, ("management",), j.vhost).queue(j.vhost, REJECTED)
    objects.policy(j.vhost, "rejected-jobs", f"^(?!{REJECTED}$)",
                   {"dead-letter-exchange": "", "dead-letter-routing-key": REJECTED})
    objects.policy(j.vhost, "closed", f"^{CLOSED}", {"max-length": 0, "overflow": "reject-publish"}, priority=1)
    # part 4: the queues of the applications, the exchange of the failed messages, the policy of the company
    objects.user(f.user, f.password, ("policymaker",), f.vhost).exchange(f.vhost, f.exchange)
    objects.queue(f.vhost, f.limit, "quorum")
    for queue in (f.limit_dead, f.expiry, f.expiry_dead, f.retry, f.retry_wait, f.newest, f.refusing):
        objects.queue(f.vhost, queue)
    for queue in (f.limit_dead, f.expiry_dead, f.retry_wait):
        objects.binding(f.vhost, f.exchange, queue, queue)
    objects.policy(f.vhost, COMPANY_POLICY, ".*", {"max-length": f.company_max}, COMPANY_PRIORITY)
    # bonus: the site may send to its queue, and nothing else
    objects.user(s.user, s.password, (), s.far_vhost, ("^$", exact("amq.default"), "^$")).queue(s.far_vhost, s.far_queue)
    return objects.user(s.auditor, s.auditor_password, (), s.far_vhost, ("^$", "^$", exact(s.far_queue)))


def own_definitions(d: Data, vhost: str, *queues: str) -> Definitions:
    """A broker of the student: the operator, one virtual host and some queues."""
    objects = Definitions().vhost(vhost).user(*d.account, ("administrator",), vhost)
    for queue in queues:
        objects.queue(vhost, queue)
    return objects


def orders_definitions(d: Data) -> Definitions:
    t = d.part("tickets")
    objects = own_definitions(d, t.vhost8, t.orders_queue)
    objects.user(t.orders, t.orders_password, (), t.vhost8, ("^$", exact("amq.default"), "^$"))
    return objects.policy(t.vhost8, "orders", exact(t.orders_queue), orders_policy(d.faults["orders"]))


def tickets_definitions(d: Data) -> Definitions:
    t = d.part("tickets")
    objects = own_definitions(d, t.vhost, t.access_in, t.access_out, t.private, t.lost_queue, t.stuck_out, t.stuck_other)
    objects.queue(t.vhost, t.stuck_in, single_active_consumer=True)
    # access
    fault = d.faults["access"]
    objects.user(t.access, t.access_password if fault != "password" else t.access_password[::-1] + "0")
    if fault != "vhost":
        permissions = access_permissions(t)
        objects.permission(t.access, t.vhost, permissions if fault != "pattern"
                           else (*permissions[:2], exact(f"{t.access}.input")))
    # lost
    fault = d.faults["lost"]
    objects.user(t.lost, t.lost_password, (), t.vhost, ("^$", exact(t.lost_exchange), "^$"))
    objects.exchange(t.vhost, t.lost_exchange, "topic")
    objects.binding(t.vhost, t.lost_exchange, t.lost_queue, "invoice.*" if fault == "binding" else "invoice.#")
    objects.policy(t.vhost, "keep", exact(t.lost_queue), invoices_policy(fault))
    # stuck
    objects.user(t.stuck, t.stuck_password, (), t.vhost,
                 ("^$", exact("amq.default"), exact(t.stuck_in, t.stuck_other)))
    if d.faults["stuck"] == "ghost":
        objects.user(t.ghost, t.ghost_password, (), t.vhost, ("^$", "^$", exact(t.stuck_in)))
    return objects


def given_apps(d: Data) -> dict:
    """``{machine: {name: settings}}``: the applications of the tickets."""
    t, faults = d.part("tickets"), d.faults
    apps = {
        "mq8": {t.orders: {"role": "send", "host": "mq8", "vhost": t.vhost8, "user": t.orders,
                           "password": t.orders_password, "routing_key": t.orders_queue, "what": "order", "every": 5}},
        "mq7": {
            t.access: {"role": "work", "host": "mq7", "vhost": t.vhost, "user": t.access, "password": t.access_password,
                       "queue": t.access_in, "output": t.access_out},
            t.lost: {"role": "send", "host": "mq7", "vhost": t.vhost, "user": t.lost, "password": t.lost_password,
                     "exchange": t.lost_exchange, "routing_key": invoice_key(t), "what": "invoice", "every": 10},
            t.stuck: {"role": "work", "host": "mq7", "vhost": t.vhost, "user": t.stuck, "password": t.stuck_password,
                      "queue": t.stuck_other if faults["stuck"] == "queue" else t.stuck_in, "output": t.stuck_out},
        },
    }
    if faults["stuck"] == "ghost":
        apps["mq7"][t.ghost] = {"role": "hold", "host": "mq7", "vhost": t.vhost, "user": t.ghost,
                                "password": t.ghost_password, "queue": t.stuck_in}
    return apps


def invoice_key(t) -> str:
    return f"invoice.{t.country}.sent"


def other_invoice_key(t) -> str:
    return f"invoice.{t.other_country}.paid"


def first_messages(d: Data) -> dict:
    """``{machine: [[exchange, key, body]]}``: what is in the queues of the tickets when the project starts."""
    t = d.part("tickets")
    tasks = [json.dumps({"id": name}) for name in TASKS]
    if d.faults["stuck"] == "poison":
        tasks.insert(0, "task-0;urgent;call back")
    return {"mq7": [["", t.stuck_in, body] for body in tasks],
            "mq8": [["", t.orders_queue, json.dumps({"id": f"order-0{i}"})] for i in range(1, 6)]}


# ---------------------------------------------------------------------------
# the reference solutions: the text of the last hint, of the solution and of the state
# ---------------------------------------------------------------------------


def _heredoc(command: str, text: str, mark: str = "EOF") -> list:
    return [f"{command} <<'{mark}'"] + text.rstrip("\n").split("\n") + [mark]


def set_permissions(vhost: str, user: str, permissions) -> str:
    return f"rabbitmqctl set_permissions -p {vhost} {user} " + " ".join(f"'{p}'" for p in permissions)


def set_policy(vhost: str, name: str, queue: str, definition: dict) -> str:
    return (f"rabbitmqctl set_policy -p {vhost} --apply-to queues {name} '{exact(queue)}' \\\n"
            f"  '{json.dumps(definition)}'")


def sol_broker(d: Data) -> list:
    p = d.part("broker")
    return [
        "systemctl enable --now rabbitmq-server",
        "rabbitmq-plugins enable rabbitmq_management",
        f"rabbitmqctl add_vhost {p.vhost}",
        f"rabbitmqctl add_user {p.admin} {p.admin_password}",
        f"rabbitmqctl set_user_tags {p.admin} administrator",
        set_permissions(p.vhost, p.admin, (".*", ".*", ".*")),
        f"rabbitmqctl add_user {p.monitor} {p.monitor_password}",
        f"rabbitmqctl set_user_tags {p.monitor} monitoring",
        f"rabbitmqctl add_user {p.producer} {p.producer_password}",
        set_permissions(p.vhost, p.producer, ("^$", exact(p.exchange), "^$")),
        f"rabbitmqctl add_user {p.consumer} {p.consumer_password}",
        set_permissions(p.vhost, p.consumer, ("^$", "^$", exact(p.queue))),
        "rabbitmqctl delete_user guest",
        f"a=\"rabbitmqadmin -u {p.admin} -p {p.admin_password} -V {p.vhost}\"",
        f"$a declare exchange name={p.exchange} type=direct",
        f"$a declare queue name={p.queue}",
        f"$a declare binding source={p.exchange} destination={p.queue} routing_key={p.key}",
    ]


def sol_routing(d: Data) -> list:
    p = d.part("routing")
    queues = " ".join((p.city_queue, p.bad_queue, p.pair_queue, *p.fanout_queues, p.lost_queue))
    bindings = [(p.exchange, p.city_queue, f"{p.cities[0]}.#"), (p.exchange, p.bad_queue, f"*.*.{p.bad}"),
                (p.exchange, p.pair_queue, f"{p.cities[1]}.{p.services[0]}.*"),
                (p.exchange, p.pair_queue, f"{p.cities[2]}.{p.services[0]}.*")]
    return [
        "a=\"rabbitmqadmin -N routing\"",
        f"$a declare exchange name={p.alternate} type=fanout",
        f"$a declare exchange name={p.exchange} type=topic \\",
        f"  arguments='{json.dumps({'alternate-exchange': p.alternate})}'",
        f"$a declare exchange name={p.fanout} type=fanout",
        f"for q in {queues}; do $a declare queue name=$q; done",
        *(f"$a declare binding source={x} destination={q} routing_key='{k}'" for x, q, k in bindings),
        *(f"$a declare binding source={p.fanout} destination={q}" for q in p.fanout_queues),
        f"$a declare binding source={p.alternate} destination={p.lost_queue}",
    ]


def sol_failures(d: Data) -> list:
    p = d.part("failures")
    lines = ["a=\"rabbitmqadmin -N failures\""]
    for queue, definition in failure_policies(p).items():
        lines += [f"$a declare policy name={queue} pattern='{exact(queue)}' priority=10 apply-to=queues \\",
                  f"  definition='{json.dumps(definition)}'"]
    return lines


def sol_tls(d: Data) -> list:
    p = d.part("tls")
    return [
        f"cp -r {GIVEN_TLS} /etc/rabbitmq/tls",
        "chown -R rabbitmq:rabbitmq /etc/rabbitmq/tls",
        "chmod 700 /etc/rabbitmq/tls",
        *_heredoc(f"cat > {CONFIG_FILE}", tls_config()),
        "rabbitmq-plugins enable rabbitmq_auth_mechanism_ssl",
        f"rabbitmqctl add_user {p.machine} for-a-moment",
        f"rabbitmqctl clear_password {p.machine}",
        set_permissions(p.vhost, p.machine, ("^$", exact("amq.default"), "^$")),
        "systemctl restart rabbitmq-server",
    ]


PARTITIONS_LINE = "cluster_partition_handling = pause_minority"


def sol_cluster(d: Data) -> list:
    """``[(machine, lines)]``, in this order."""
    p = d.part("cluster")
    joins = [(node, [
        "systemctl stop rabbitmq-server",
        f"echo {d.cookies['node1']} > {COOKIE_FILE}",
        f"echo '{PARTITIONS_LINE}' > {CONFIG_FILE}",
        "systemctl start rabbitmq-server",
        "rabbitmqctl stop_app",
        "rabbitmqctl join_cluster rabbit@node1",
        "rabbitmqctl start_app",
    ]) for node in NODES[1:]]
    return [("node1", [f"echo '{PARTITIONS_LINE}' > {CONFIG_FILE}", "systemctl restart rabbitmq-server"]), *joins,
            ("node1", [f"rabbitmqadmin declare queue name={p.queue} queue_type=quorum"])]


def ticket_fix(d: Data, ticket: str) -> list:
    """The commands that repair one ticket, on its machine."""
    t, fault = d.part("tickets"), d.faults[ticket]
    unit = APP_UNIT + t.stuck
    return {
        "disk": [f"sed -i 's/{DISK_WRONG}/{DISK_RIGHT}/' {CONFIG_FILE}", "systemctl restart rabbitmq-server"],
        "memory": [f"sed -i 's/{MEMORY_WRONG}/{MEMORY_RIGHT}/' {CONFIG_FILE}", "systemctl restart rabbitmq-server"],
        "limit": [set_policy(t.vhost8, "orders", t.orders_queue, orders_policy())],
        "pattern": [set_permissions(t.vhost, t.access, access_permissions(t))],
        "vhost": [set_permissions(t.vhost, t.access, access_permissions(t))],
        "password": [f"rabbitmqctl change_password {t.access} {t.access_password}"],
        "binding": [f"rabbitmqadmin declare binding source={t.lost_exchange} destination={t.lost_queue} "
                    "routing_key='invoice.#'"],
        "ttl": [set_policy(t.vhost, "keep", t.lost_queue, invoices_policy())],
        "length": [set_policy(t.vhost, "keep", t.lost_queue, invoices_policy())],
        "poison": [f"systemctl stop {unit}", f"rabbitmqadmin get queue={t.stuck_in} ackmode=reject_requeue_false count=1",
                   f"systemctl start {unit}"],
        "ghost": [f"systemctl disable --now {APP_UNIT}{t.ghost}"],
        "queue": [f"sed -i 's/^queue = .*/queue = {t.stuck_in}/' {APPS_DIR}/{t.stuck}.ini", f"systemctl restart {unit}"],
    }[fault]


TICKET_MACHINES = {"orders": "mq8", "access": "mq7", "lost": "mq7", "stuck": "mq7"}


def sol_tickets(d: Data, machine: str) -> list:
    return [line for ticket in TICKETS if TICKET_MACHINES[ticket] == machine for line in ticket_fix(d, ticket)]


def shovel_definition(p) -> dict:
    return {"src-protocol": "amqp091", "src-uri": amqp_uri("", p.near_vhost), "src-queue": p.near_queue,
            "dest-protocol": "amqp091", "dest-uri": amqp_uri("hub", p.far_vhost, p.user, p.password),
            "dest-queue": p.far_queue, "ack-mode": "on-confirm", "reconnect-delay": 5}


def sol_shovel(d: Data) -> list:
    p = d.part("shovel")
    text = json.dumps(shovel_definition(p), indent=2)
    return ["rabbitmq-plugins enable rabbitmq_shovel rabbitmq_shovel_management",
            f"rabbitmqctl set_parameter -p {p.near_vhost} shovel {p.name} '{text}'"]


def _script(lines) -> str:
    return "\n".join(lines)


def _by_machine(parts) -> TranslatedText:
    """One code block per machine, in the order of *parts*: ``[(machine, lines)]``."""
    return TranslatedText({lang: "\n".join(f"`{machine}`{colon}\n{_code(lines)}" for machine, lines in parts)
                           for lang, colon in (("en", ":"), ("fr", " :"))})


def _code(lines, lang: str = '') -> str:
    text = _script(lines) if isinstance(lines, (list, tuple)) else lines
    return f"\n```{lang}\n{text.rstrip(chr(10))}\n```\n"


# ---------------------------------------------------------------------------
# what the evaluation asks its client
# ---------------------------------------------------------------------------


def probe_specification(d: Data) -> dict:
    """Every part but the programs of part 3 (:func:`jobs_specification`)."""
    b, r, f, s5, c, t, s = (d.part(n) for n in ("broker", "routing", "failures", "tls", "cluster", "tickets", "shovel"))
    on7 = {"host": "mq7", "vhost": t.vhost, "operator": d.account}
    return {
        "broker": {"host": "mq1", "vhost": b.vhost, "admin": [b.admin, b.admin_password],
                   "monitor": [b.monitor, b.monitor_password], "producer": [b.producer, b.producer_password],
                   "consumer": [b.consumer, b.consumer_password], "exchange": b.exchange, "queue": b.queue, "key": b.key},
        "routing": {"host": "hub", "vhost": r.vhost, "account": [r.user, r.password], "exchange": r.exchange,
                    "fanout": r.fanout, "keys": routing_keys(r),
                    "queues": [r.city_queue, r.bad_queue, r.pair_queue, *r.fanout_queues, r.lost_queue]},
        "failures": {"host": "hub", "vhost": f.vhost, "account": [f.user, f.password],
                     "limit": {"queue": f.limit, "dead": f.limit_dead, "most": f.attempts + 4},
                     "expiry": {"queue": f.expiry, "dead": f.expiry_dead, "seconds": f.ttl},
                     "retry": {"queue": f.retry, "wait": f.retry_wait, "seconds": f.delay},
                     "newest": {"queue": f.newest, "send": f.newest_max + 3},
                     "refusing": {"queue": f.refusing, "send": f.refusing_max + 3}},
        "tls": {"host": "mq5", "name": d.host5, "vhost": s5.vhost, "account": d.account, "queue": s5.queue,
                "machine": s5.machine, "directory": PROBE_TLS},
        "cluster": {"write": "node2", "read": "node3", "vhost": c.vhost, "account": d.account, "queue": c.queue},
        "tickets": {
            "orders": {"host": "mq8", "vhost": t.vhost8, "app": [t.orders, t.orders_password], "operator": d.account,
                       "queue": t.orders_queue},
            "access": {**on7, "app": [t.access, t.access_password], "input": t.access_in, "output": t.access_out,
                       "other": t.private},
            "lost": {**on7, "exchange": t.lost_exchange, "queue": t.lost_queue,
                     "keys": [invoice_key(t), other_invoice_key(t), f"quote.{t.country}.sent"]},
            "stuck": {**on7, "input": t.stuck_in, "output": t.stuck_out, "tasks": list(TASKS)},
        },
        "shovel": {"source": {"host": "branch", "vhost": s.near_vhost, "account": d.account, "queue": s.near_queue},
                   "destination": {"host": "hub", "vhost": s.far_vhost, "account": [s.auditor, s.auditor_password],
                                   "queue": s.far_queue}},
    }


def jobs_specification(d: Data) -> dict:
    j = d.part("jobs")
    return {"jobs": {"host": "hub", "vhost": j.vhost, "account": [j.user, j.password], "directory": JOBS_DIR,
                     "full": CLOSED, "rejected": REJECTED}}


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "dev": {"image": IMAGE, "bridged": True, "x11_host": True, "color": "lightblue"},
        "hub": {**INIT, "color": "orange", "allow_connection": False},
        "mq1": {**INIT, "color": "lightgreen"},
        "worker": {"image": IMAGE, "color": "lightblue"},
        "mq5": {**INIT, "color": "lightgreen"},
        "node1": {**INIT, "color": "lightyellow"},
        "node2": {**INIT, "color": "lightyellow"},
        "node3": {**INIT, "color": "lightyellow"},
        "mq7": {**INIT, "color": "lightgreen"},
        "mq8": {**INIT, "color": "lightgreen"},
        "branch": {**INIT, "color": "lightgrey"},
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
            + info_subtitle(tr("Why a broker"), tag="why")
            + tr("""
A web shop takes an order, then has to print a label, send an e-mail and update the stock. If it calls the three
services itself, the customer waits for the slowest one, and an order is lost when one of them is down.

With a **message broker** between them, the shop hands over one **message** ("order 1234 was paid") and goes on. The
broker keeps the message in a **queue** until a program takes it. This changes three things:

- **time**: the sender does not wait for the work, and the receiver may be stopped for a night;
- **load**: a thousand orders in a minute wait in the queue; they do not break the service behind it. To go faster,
  start a second copy of the program that reads the queue;
- **knowledge**: the shop does not know who uses its messages. A new service subscribes without a change in the shop.

The price is that the sender gets no result: it knows that the message is stored, not that the work is done. A
question that needs its answer now ("is this password right?") is better asked directly.

**RabbitMQ** is a broker written in Erlang. Its main protocol is **AMQP 0-9-1** (port 5672); it also speaks AMQP 1.0,
MQTT and STOMP. This course is about RabbitMQ 4.0, the version of Debian 13.
""")
            + info_subtitle(tr("Exchanges, queues, bindings"), tag="model")
            + tr("""
A program never writes into a queue. It **publishes** to an **exchange**, with a **routing key**, a short text. The
exchange compares the key with its **bindings** and puts a copy of the message in each queue that matches. A
**consumer** reads the queue.

```
 producer --- publish, key "oslo.rain" ---> [ exchange ] --- binding "oslo.*" ---> [ queue ] ---> consumer
                                                 |
                                                 +---------- binding "#.rain" ---> [ queue ] ---> consumer
```

| type of exchange | a queue gets the message when |
|---|---|
| `direct` | the key of its binding is the routing key |
| `topic` | the pattern of its binding matches the routing key |
| `fanout` | it is bound, whatever the key |
| `headers` | the headers of the message are those of the binding (rare) |

In a **topic** exchange the keys are words separated by dots. In a pattern, `*` stands for exactly one word and `#` for
any number of words, zero included:

| pattern | `oslo.rain.high` | `oslo.rain` | `bergen.snow.high` |
|---|---|---|---|
| `oslo.*` | no | yes | no |
| `oslo.#` | yes | yes | no |
| `*.*.high` | yes | no | yes |
| `#` | yes | yes | yes |

A queue may have several bindings with the same exchange. It still gets **one** copy of a message that matches two of
them.

**The default exchange** has an empty name. Every queue is bound to it with its own name as key: publishing to `""` with
the key `weather-log` puts the message in the queue `weather-log`. It looks like writing into a queue, and it is why
the simplest programs seem to have no exchange.

**A message that no binding wants is dropped**, without an error. There are two ways to notice:

- the sender publishes with the flag `mandatory`: the broker returns the message;
- the exchange has an **alternate exchange**: what it cannot route goes there. A `fanout` exchange with one queue is
  enough to keep these messages and see them.

A connection is expensive, so a program opens one and creates **channels** in it. An error closes the channel, not the
connection.
""")
            + info_subtitle(tr("A broker on Debian"), tag="debian")
            + tr("""
The package `rabbitmq-server` brings the service `rabbitmq-server` and these files:

| path | content |
|---|---|
| `/etc/rabbitmq/rabbitmq.conf` | the configuration, `key = value`. **Absent** at first: every setting has a default |
| `/etc/rabbitmq/enabled_plugins` | written by `rabbitmq-plugins` |
| `/etc/rabbitmq/rabbitmq-env.conf` | options of the Erlang machine |
| `/var/lib/rabbitmq/` | the accounts, the queues, the messages, and the file `.erlang.cookie` |
| `/var/log/rabbitmq/rabbit@HOST.log` | the log of the broker: connections, refusals, alarms |
| `/var/log/rabbitmq/rabbitmq-server.log` | what it says when it starts: **why it did not start** is here, and not in `journalctl` |

The virtual hosts, accounts, queues and policies are **not** in `rabbitmq.conf`: they live in the database of the
broker. You change them while it runs, and they survive a restart.

Four commands, as root:

| command | for |
|---|---|
| `rabbitmqctl` | accounts, permissions, policies, lists: `rabbitmqctl list_queues -p VHOST name messages consumers` |
| `rabbitmq-plugins` | `rabbitmq-plugins list`, `rabbitmq-plugins enable NAME` (no restart needed) |
| `rabbitmq-diagnostics` | `status`, `listeners`, `check_local_alarms` |
| `rabbitmqadmin` | exchanges, queues, bindings, test messages. It goes through the management API, so it works from another machine |

**The management plugin**, `rabbitmq_management`, adds web pages and an HTTP API on port 15672. The pages show the
queues, who is connected, the rates; you can also publish a message and look into a queue there.

```
rabbitmqadmin -u USER -p PASSWORD -V VHOST declare exchange name=weather type=topic
rabbitmqadmin -u USER -p PASSWORD -V VHOST declare queue name=rain-oslo
rabbitmqadmin -u USER -p PASSWORD -V VHOST declare binding source=weather destination=rain-oslo routing_key='oslo.rain'
rabbitmqadmin -u USER -p PASSWORD -V VHOST publish exchange=weather routing_key=oslo.rain payload='12 mm'
rabbitmqadmin -u USER -p PASSWORD -V VHOST get queue=rain-oslo count=5
rabbitmqadmin -u USER -p PASSWORD -V VHOST list bindings
```

`-H HOST` names another broker. `get` puts the messages back in the queue; with `ackmode=ack_requeue_false` it removes
them. `publish` sends messages that a restart loses, unless you add `properties='{"delivery_mode": 2}'`.

The accounts can be kept in the file `~/.rabbitmqadmin.conf`, one section per account, and called by
`rabbitmqadmin -N SECTION ...`. Debian has the older `rabbitmqadmin`, a Python script; the documentation of the
project describes the new one ("v2"), whose options differ.

An exchange or a queue is **fixed for life**: to declare it again with other arguments fails with
`PRECONDITION_FAILED - inequivalent arg`. Delete it first, or, for most of the settings of a queue, use a policy
(section @@ref:failures@@).
""")
            + info_subtitle(tr("Virtual hosts, accounts, permissions"), tag="accounts")
            + tr("""
A **virtual host** is a separate broker inside the broker: its exchanges, queues, bindings, policies and permissions
are its own. One per application or per team is usual. The first one is named `/`.

An **account** has a password, **tags**, and permissions in each virtual host.

- The **tags** open the management pages: `management` (its own virtual hosts), `policymaker` (and their policies),
  `monitoring` (also the nodes and every connection), `administrator` (everything, the accounts included). An
  application needs none.
- The **permissions** are three regular expressions on the names of exchanges and queues, always in this order:

| permission | allows |
|---|---|
| configure | to create and delete |
| write | to publish to an exchange; to bind a queue |
| read | to read, to empty a queue; to bind to an exchange |

```
rabbitmqctl add_vhost demo
rabbitmqctl add_user sensor aPassword
rabbitmqctl set_permissions -p demo sensor '^$' '^weather$' '^$'
rabbitmqctl set_user_tags someone management
rabbitmqctl list_permissions -p demo
```

`sensor` can publish to the exchange `weather` and do nothing else. `^$` matches the empty text, that is, no name.
**Anchor the patterns**: `weather` alone also opens `weather-archive`. The default exchange is called `amq.default`
here: to publish to it, an account needs `write` on `^amq\\.default$`, and can then write into every queue.

A new broker has the account `guest`, password `guest`, administrator. It can only sign in from the machine itself. It
must go: `rabbitmqctl delete_user guest`.

What a refused program reads:

| message | meaning |
|---|---|
| `(403) ACCESS_REFUSED - Login was refused` | wrong account or password; the log of the broker says which |
| `(530) NOT_ALLOWED - access to vhost 'demo' refused for user 'sensor'` | no permission at all in this virtual host |
| `(403) ACCESS_REFUSED - write access to exchange 'weather' in vhost 'demo' refused` | the pattern does not match |
| `(404) NOT_FOUND - no queue 'rain' in vhost 'demo'` | no such object |
""")
            + info_subtitle(tr("Programs that lose nothing"), tag="programs")
            + tr("""
With **pika**, the usual Python library, a sender and a receiver are a few lines:

```
import pika

connection = pika.BlockingConnection(pika.ConnectionParameters(
    host="192.0.2.10", virtual_host="demo", credentials=pika.PlainCredentials("sensor", "aPassword")))
channel = connection.channel()
channel.basic_publish("weather", "oslo.rain", b"12 mm")
```

```
def on_message(channel, method, properties, body):
    print(method.routing_key, body)
    channel.basic_ack(method.delivery_tag)

channel.basic_consume("rain-oslo", on_message)
channel.start_consuming()
```

This works, until something fails. A message can be lost in four places.

**1. The broker restarts.** The queue must be **durable** (`queue_declare("rain-oslo", durable=True)`) *and* the
message **persistent** (`pika.BasicProperties(delivery_mode=2)`). A durable queue comes back; its messages come back
only if they were persistent.

**2. The message never reached a queue.** `basic_publish` puts bytes on a connection and returns; nobody has answered.
After `channel.confirm_delivery()` the broker **confirms** each message once it is stored, and pika waits for this
answer:

- `pika.exceptions.UnroutableError`: no queue wanted it. Only with `mandatory=True` in `basic_publish`; without it,
  the broker drops the message and confirms it all the same;
- `pika.exceptions.NackError`: the broker refused it, because the queue is full (section @@ref:failures@@).

**3. The receiver dies while it works.** With `auto_ack=True` the broker forgets a message as soon as it is sent. Without
it, the broker waits for the **acknowledgement**: `basic_ack` when the work is **done**, not when the message arrives.
If the connection falls before that, the message goes back to the queue and to another consumer, with the mark
`redelivered`.

So a job can be done **twice**: a worker that dies between the work and its acknowledgement has done it, and the
broker does not know. This is called *at least once*. The work must accept it: write the file `1234.pdf` again, do not
"add 1".

**4. The message cannot be treated.** A text that is not what the program expects will never be. If the program stops
on it, the message goes back to the queue, the next worker stops on it, and so on: a **poison message**. Catch the
error and reject the message: `basic_reject(tag, requeue=False)`. The broker drops it, or puts it aside when the
queue has a dead-letter exchange (section @@ref:failures@@).

**Sharing the work.** Several consumers on one queue each get different messages. But the broker sends the messages in
advance, as many as it has: the first worker may receive all of them and keep the others idle. The **prefetch**
limits the messages sent and not yet acknowledged: with `basic_qos(prefetch_count=1)` a worker gets the next job when
it has finished the one before. For short jobs a larger value (10 to 100) avoids a wait on the network.
""")
            + info_subtitle(tr("Classic and quorum queues"), tag="types")
            + tr("""
| type | where the messages are | for |
|---|---|---|
| classic | on one node | temporary queues, messages you can lose with the node |
| quorum | copied on several nodes (three, usually) | the data you must keep |
| stream | copied too, and kept after they are read | reading the same messages again, large volumes |

The type is chosen when the queue is declared (`rabbitmqadmin declare queue name=... queue_type=quorum`, or the argument
`x-queue-type`) and never changes. Old documents speak of *mirrored* classic queues: RabbitMQ 4 has removed them.

A quorum queue is always durable. It also counts the failed deliveries of each message, which a classic queue does
not.
""")
            + info_subtitle(tr("Messages that fail, queues that fill up"), tag="failures")
            + tr("""
What a queue does in these cases is set by a **policy**: a name, a pattern on the names of the queues, some settings, a
priority. A policy applies at once, to the queues that exist and to those to come, and no program has to change.

```
rabbitmqctl set_policy -p demo --apply-to queues rain '^rain-' '{"max-length": 1000}'
rabbitmqadmin ... declare policy name=rain pattern='^rain-' apply-to=queues priority=0 definition='{"max-length": 1000}'
rabbitmqctl list_queues -p demo name policy
```

**A queue has one policy**: among those whose pattern matches, the one with the highest priority. The settings of the
others do not add up. Two consequences:

- your policy does nothing as long as another one with a higher priority matches the same queue;
- when it wins, everything the other one said is lost for this queue. Repeat in it what must remain.

An *operator policy* (`set_operator_policy`) is the exception: its limits are combined with those of the policy. It is
the tool of an administrator who wants a limit that nobody can remove.

**Dead letters.** When a queue drops a message, it can publish it again to an exchange, the **dead-letter exchange**:

| setting | |
|---|---|
| `dead-letter-exchange` | where to publish; `""` is the default exchange |
| `dead-letter-routing-key` | the new routing key; without it, the message keeps its own |

A message becomes a dead letter when it is **rejected** without going back, when it **expires**, when the queue is
**too long**, or when it was **delivered too often**. The broker writes the history in its headers (`x-death`,
`x-first-death-reason`, `x-first-death-queue`).

| setting | effect |
|---|---|
| `message-ttl` | a message expires after this time, in **milliseconds** |
| `delivery-limit` | quorum queues only: how many times a message may come back. With 7, it is delivered 8 times: the first time and 7 more. The default of RabbitMQ 4 is 20 |
| `max-length`, `max-length-bytes` | the limit of the queue, in messages or in bytes |
| `overflow` | what happens at this limit: `drop-head` (the default) drops the **oldest** messages, `reject-publish` refuses the new ones |

With `reject-publish`, a sender that waits for the confirms gets an error; the others never know. With `drop-head` nobody
is told: right for temperatures, wrong for invoices.

**Trying again later.** `basic_reject(tag, requeue=True)` brings the message back at once: a loop that burns the
processor while the bank's service is down. To wait, use two queues and no program:

```
 [ work ] --- rejected ---> [ wait: message-ttl 60000, no consumer ] --- expired ---> [ work ]
```

The dead letters of `work` go to `wait`, where nobody reads. They expire there, and the dead letters of `wait` go back to
`work`, through the default exchange with the key `work`.

After a change of policy, `list_queues` and the web pages may show the old policy of a **quorum** queue for some
seconds. The queue itself already follows the new one.
""")
            + info_subtitle(tr("TLS and certificates"), tag="tls")
            + tr("""
On port 5672 the passwords and the messages are in clear. With TLS the port is 5671, and the addresses start with
`amqps://`. The settings are in `rabbitmq.conf`:

```
listeners.tcp = none
listeners.ssl.default = 5671
ssl_options.cacertfile = /etc/rabbitmq/tls/ca.crt
ssl_options.certfile = /etc/rabbitmq/tls/server.crt
ssl_options.keyfile = /etc/rabbitmq/tls/server.key
```

`listeners.tcp = none` closes the port in clear; without it, both are open. The broker runs as the user `rabbitmq`, which
must be able to read the three files, the key included.

**The client may have a certificate too.** With these two lines, whoever does not show one, signed by the authority of
`cacertfile`, is refused before any password:

```
ssl_options.verify = verify_peer
ssl_options.fail_if_no_peer_cert = true
```

`verify_peer` alone checks the certificates that are shown and accepts the clients that show none.

**A program can sign in with its certificate**, without a password that would lie in a file. The plugin
`rabbitmq_auth_mechanism_ssl` adds the mechanism `EXTERNAL`: the broker takes the name of the account from the
certificate.

```
auth_mechanisms.1 = PLAIN
auth_mechanisms.2 = EXTERNAL
ssl_cert_login_from = common_name
```

The list replaces the default one: keep `PLAIN` if people still sign in with a password. Without the last line the name
is the whole subject, `CN=sensor`. The account must exist and have its permissions; it needs no password. As
`rabbitmqctl add_user` asks for one, remove it after: `rabbitmqctl clear_password sensor`.

**The management pages** have settings of their own, and TLS moves them to port 15671:

```
management.ssl.port = 15671
management.ssl.cacertfile = ...
management.ssl.certfile = ...
management.ssl.keyfile = ...
```

`rabbitmq.conf` is read when the service starts. A mistake in it stops the broker; `/var/log/rabbitmq/rabbitmq-server.log`
names the line: `You've tried to set ssl_option.verify, but there is no setting with that name`, or
`ssl_options.keyfile invalid, file does not exist or cannot be read by the node`.
""")
            + info_subtitle(tr("Several nodes: a cluster"), tag="cluster")
            + tr("""
A broker on one machine stops with it. In a **cluster**, several **nodes** (`rabbit@HOST`) share the accounts, the
virtual hosts, the exchanges, the policies. A client connects to any of them and sees the same broker.

**The Erlang cookie** is a secret text in `/var/lib/rabbitmq/.erlang.cookie`. Two nodes with the same cookie trust each
other completely, and so does `rabbitmqctl` with a node: it is the key of the whole cluster. The file belongs to
`rabbitmq`, mode 400. Stop the broker before you change it.

A node joins like this, `rabbit@first` being a member already:

```
rabbitmqctl stop_app
rabbitmqctl join_cluster rabbit@first
rabbitmqctl start_app
rabbitmqctl cluster_status
```

`stop_app` stops RabbitMQ and leaves Erlang running. The node that joins **loses everything it had**. The nodes must find
each other by name.

**The messages are not shared.** A cluster copies the definitions, not the contents of a classic queue: it stays on its
node, and disappears with it until the node comes back. A **quorum** queue has a member on several nodes. One is the
**leader**; a message is confirmed when a **majority** has written it. With three members, one node can stop: another
leader is elected within seconds and nothing is lost. With two nodes out of three gone, the queue stops, and that is
deliberate.

This is why a cluster has three nodes, or five, and not two: with two, the loss of one takes the majority away.

A quorum queue gets its members when it is declared, on the nodes that are there. A node that joins later has none, until
`rabbitmq-queues grow rabbit@NODE all`.

**When the network is cut** each side may believe that the other is dead. `cluster_partition_handling` says what to do:
`ignore`, the default, lets both go on, with two different truths at the end; `pause_minority` stops the nodes that do
not see more than half of the cluster, and starts them again when the network is back. It goes in `rabbitmq.conf` on
**every** node.

A cluster is for one site. Between two sites, where the network is slow and often cut, use what follows.
""")
            + info_subtitle(tr("Two sites: the shovel"), tag="shovel")
            + tr("""
A **shovel** is a small client that runs inside a broker: it reads a queue, publishes elsewhere, and waits when the other
side does not answer. The sender talks to its own broker, always there; the shovel takes care of the distance.

It needs the plugins `rabbitmq_shovel` and, to see it in the pages, `rabbitmq_shovel_management`. A *dynamic* shovel is a
parameter of a virtual host, and survives a restart:

```
rabbitmqctl set_parameter -p demo shovel to-oslo '{
  "src-protocol": "amqp091", "src-uri": "amqp:///demo", "src-queue": "rain",
  "dest-protocol": "amqp091", "dest-uri": "amqp://bergen:aPassword@oslo.example.org/weather", "dest-queue": "rain-bergen",
  "ack-mode": "on-confirm"}'
```

- `amqp:///demo` is "this broker, virtual host `demo`". After the host, the path is the virtual host; without a path it
  is `/`, and the shovel then works in the wrong virtual host without a word.
- In an address, some characters of a password must be written with their code: `@` is `%40`, `/` is `%2F`, `:` is `%3A`.
- `ack-mode`: `on-confirm` (the default) removes a message here when the other broker has confirmed it. `on-publish` and
  `no-ack` are faster and lose messages when the link is cut.
- `reconnect-delay`: how many seconds between two attempts.

The state of the shovels is in the pages (*Admin*, *Shovel Status*) and in the API:
`curl -s -u USER:PASSWORD http://localhost:15672/api/shovels`. The command `rabbitmqctl shovel_status` of the documentation
is not found by the `rabbitmqctl` of Debian.

**Federation**, another plugin, links exchanges or queues of several brokers and moves only what somebody asks for on the
other side.
""")
            + info_subtitle(tr("Finding a fault"), tag="diagnosis")
            + tr("""
Follow the message: does it leave the sender, does it reach the queue, does somebody take it, is it acknowledged?

| what you see | look at |
|---|---|
| the sender waits and gets no answer | an **alarm**: `rabbitmq-diagnostics check_local_alarms`, connections in state `blocked` |
| the sender is refused (`basic.nack`) | the limit of the queue: `rabbitmqctl list_policies -p VHOST` |
| the program is refused | its message (section @@ref:accounts@@), the log of the broker, `list_permissions` |
| the sender is confirmed and the queue stays empty | the bindings, compared with the routing key; then the policy of the queue |
| messages *ready*, no consumer | the program does not run, or reads another queue |
| messages *unacknowledged*, for a long time | a consumer that never acknowledges |
| the program stops and starts without end | a message it cannot read, at the head of the queue |

```
rabbitmqctl list_queues -p VHOST name messages_ready messages_unacknowledged consumers policy
rabbitmqctl list_consumers -p VHOST
rabbitmqctl list_connections user peer_host peer_port state
rabbitmqctl list_bindings -p VHOST
rabbitmqctl list_policies -p VHOST
```

**Alarms.** When the memory of the broker goes above `vm_memory_high_watermark` (60 % of the memory of the machine by
default) or the free disk space below `disk_free_limit` (50 MB by default), RabbitMQ **blocks the connections that
publish**. There is no error: the senders wait. The connections that only read go on, which lets the queues empty.
`rabbitmqctl status` gives the limits and the present values.

A queue can have a **single active consumer** (argument `x-single-active-consumer`): the first consumer gets everything,
the others wait until it leaves. `list_consumers` says in its column `active` who has the queue.
""")
        )

    # -- the states ------------------------------------------------------------------------------

    def hosts_content(self) -> str:
        d = self.data
        return "\n".join(["127.0.0.1 localhost"] + [
            f"{d.ip(m)} {m}.{d.domain} {m}" for m in MACHINES if m != "probe"]) + "\n"

    def _broker(self, machine: str, definitions: Definitions, plugins=MANAGEMENT, config: str = ''):
        """A broker in service: its plugins, its configuration, its objects."""
        self.file(machine, PLUGINS_FILE, plugins_text(*plugins), owner="rabbitmq:rabbitmq", step=2)
        self.file(machine, DEFINITIONS_FILE, definitions.text(), permissions=0o600, owner="rabbitmq:rabbitmq", step=2)
        if config:
            self.file(machine, CONFIG_FILE, config, step=2)
        self.cmd(machine, start_broker_cmd(), step=2, timeout=120)

    def _admin_conf(self, machine: str, sections: dict):
        """The accounts of ``rabbitmqadmin``: ``{section: (broker, virtual host, user, password)}``."""
        self.file(machine, ADMIN_CONF, "\n".join(
            f"[{name}]\nhostname = {host}\nport = {PAGES_PORT}\nvhost = {vhost}\nusername = {user}\npassword = {password}\n"
            for name, (host, vhost, user, password) in sections.items()), permissions=0o600, step=2)

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
            self.file(m, "/etc/hosts", self.hosts_content())
            self.file(m, "/etc/resolv.conf", "")
        for m in BROKERS:
            self.cmd(m, WAIT_FOR_SYSTEMD_CMD, timeout=60)
            # a cookie of its own: whoever has the cookie of a broker administers it
            self.file(m, COOKIE_FILE, d.cookies[m], permissions=0o400, owner="rabbitmq:rabbitmq")
            self.file(m, ENV_FILE, ENV_TEXT)

        # -- the given broker
        self._broker("hub", hub_definitions(d))

        # -- dev: the accounts of rabbitmqadmin for parts 2 and 4
        r, j, f = d.part("routing"), d.part("jobs"), d.part("failures")
        self._admin_conf("dev", {"routing": ("hub", r.vhost, r.user, r.password),
                                 "failures": ("hub", f.vhost, f.user, f.password)})

        # -- worker: the programs of part 3
        self.file("worker", f"{JOBS_DIR}/jobs.py", JOBS_MODULE, step=2)
        self.file("worker", f"{JOBS_DIR}/broker.ini", f"[broker]\nhost = hub\nvhost = {j.vhost}\nuser = {j.user}\n"
                                                      f"password = {j.password}\n", permissions=0o600, step=2)
        self.file("worker", WORKER, WORKER_SKELETON, permissions=0o755, step=2)
        self.file("worker", SUBMIT, SUBMIT_SKELETON, permissions=0o755, step=2)
        self.file("worker", f"{JOBS_DIR}/examples/report.txt", "Sales of the week\nMonday 12\nTuesday 15\n", step=2)
        for name, source in (("report", "report.txt"), ("late", "late.txt")):
            self.file("worker", f"{JOBS_DIR}/examples/{name}.json",
                      json.dumps({"id": name, "source": f"{JOBS_DIR}/examples/{source}"}) + "\n", step=2)
        self.file("worker", f"{JOBS_DIR}/examples/bad.json", "this is not a job\n", step=2)
        self.cmd("worker", f"mkdir -p {JOBS_DIR}/results", step=2)
        self.file("worker", PROBE_PATH, probe_source(), permissions=0o700, step=2)

        # -- mq5: without TLS; the files of the authority, two client certificates to try
        s = d.part("tls")
        self._broker("mq5", own_definitions(d, s.vhost, s.queue))
        for name, text, mode in (("ca.crt", d.ca_cert, 0o644), ("server.crt", d.server[0], 0o644),
                                 ("server.key", d.server[1], 0o600)):
            self.file("mq5", f"{GIVEN_TLS}/{name}", text, permissions=mode, step=2)
        for name, client in ((d.operator, "operator"), (s.machine, "machine")):
            self.file("mq5", f"{CLIENTS_DIR}/{name}.crt", d.clients[client][0], step=2)
            self.file("mq5", f"{CLIENTS_DIR}/{name}.key", d.clients[client][1], permissions=0o600, step=2)
        self.file("mq5", "/usr/local/bin/try-amqps", TRY_AMQPS.format(
            clients=CLIENTS_DIR, ca=f"{GIVEN_TLS}/ca.crt", name=d.host5, vhost=s.vhost), permissions=0o755, step=2)

        # -- the three nodes, separate
        c = d.part("cluster")
        self._broker("node1", own_definitions(d, c.vhost, c.classic))
        self._admin_conf("node1", {"default": ("localhost", c.vhost, *d.account)})
        for node in NODES[1:]:
            self._broker(node, own_definitions(d, "/"))

        # -- the tickets: the brokers, what waits in the queues, the applications
        t = d.part("tickets")
        self._broker("mq7", tickets_definitions(d))
        self._broker("mq8", orders_definitions(d), config=orders_config(d.faults["orders"]))
        self._admin_conf("mq7", {"default": ("localhost", t.vhost, *d.account)})
        self._admin_conf("mq8", {"default": ("localhost", t.vhost8, *d.account)})
        messages = first_messages(d)
        for m, apps in given_apps(d).items():
            vhost = {"mq7": t.vhost, "mq8": t.vhost8}[m]
            self.file(m, APP_PATH, app_source(), permissions=0o755, step=2)
            self.file(m, f"/etc/systemd/system/{APP_UNIT}.service", UNIT_TEXT, step=2)
            for name, settings in apps.items():
                self.file(m, f"{APPS_DIR}/{name}.ini", app_config(settings), permissions=0o600, step=2)
            self.file(m, f"{SOLVE_DIR}/fill.json", json.dumps(messages[m]), permissions=0o600, step=2)
            self.file(m, f"{SOLVE_DIR}/fill.ini", app_config({
                "role": "fill", "host": m, "vhost": vhost, "user": d.operator, "password": d.operator_password,
                "messages": f"{SOLVE_DIR}/fill.json"}), permissions=0o600, step=2)
            # the forgotten program first: the queue has a single active consumer, the first one
            order = sorted(apps, key=lambda name: name != t.ghost)
            self.cmd(m, f"python3 {APP_PATH} {SOLVE_DIR}/fill.ini; rm -rf {SOLVE_DIR}; systemctl daemon-reload; "
                        + "; ".join(f"systemctl enable --now {APP_UNIT}{name} >/dev/null 2>&1"
                                    + ("; sleep 3" if name == t.ghost else "") for name in order), step=3, timeout=60)

        # -- branch
        b = d.part("shovel")
        self._broker("branch", own_definitions(d, b.near_vhost, b.near_queue))
        self._admin_conf("branch", {"default": ("localhost", b.near_vhost, *d.account)})

        # -- probe: the client of the evaluation, its certificates
        self.file("probe", PROBE_PATH, probe_source(), permissions=0o700, step=2)
        self.file("probe", f"{PROBE_TLS}/ca.crt", d.ca_cert, step=2)
        for name, (cert, key) in d.clients.items():
            name = {"operator": "person"}.get(name, name)
            self.file("probe", f"{PROBE_TLS}/{name}.crt", cert, step=2)
            self.file("probe", f"{PROBE_TLS}/{name}.key", key, permissions=0o600, step=2)

    # one helper per part, used by its solve_ state and by final: the solution of the question, as a script

    def _run_solution(self, machine: str, key: str, lines: list, step: int = 1):
        script = f"{SOLVE_DIR}/{key}.sh"
        self.file(machine, script, _script(lines) + "\n", permissions=0o700, step=step)
        self.cmd(machine, f"bash {script} > {SOLVE_DIR}/{key}.log 2>&1; rm -f {script}", allow_error=True, timeout=120,
                 step=step)

    def _solve_part1(self):
        self._run_solution("mq1", "part1", sol_broker(self.data))

    def _solve_part2(self):
        self._run_solution("dev", "part2", sol_routing(self.data))

    def _solve_part3(self):
        self.file("worker", WORKER, WORKER_SOLUTION, permissions=0o755)
        self.file("worker", SUBMIT, SUBMIT_SOLUTION, permissions=0o755)

    def _solve_part4(self):
        self._run_solution("dev", "part4", sol_failures(self.data))

    def _solve_part5(self):
        self._run_solution("mq5", "part5", sol_tls(self.data))

    def _solve_part6(self):
        for step, (machine, lines) in enumerate(sol_cluster(self.data), 1):
            self._run_solution(machine, f"part6-{step}", lines, step=step)

    def _solve_part7(self):
        for machine in ("mq7", "mq8"):
            self._run_solution(machine, "part7", sol_tickets(self.data, machine))

    def _solve_bonus(self):
        self._run_solution("branch", "bonus", sol_shovel(self.data))

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the broker of mq1, its accounts, its objects)",
                                                  fr="Partie 1 : solution (le broker de mq1, ses comptes, ses objets)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Part 2: solution (the exchanges, the queues and the bindings)",
                                                  fr="Partie 2 : solution (les exchanges, les files et les liaisons)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the two programs)",
                                                  fr="Partie 3 : solution (les deux programmes)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (the policies)",
                                                  fr="Partie 4 : solution (les politiques)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (TLS on mq5)",
                                                  fr="Partie 5 : solution (TLS sur mq5)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Part 6: solution (the cluster and its quorum queue)",
                                                  fr="Partie 6 : solution (le cluster et sa file quorum)"))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Part 7: solution (the four tickets)",
                                                  fr="Partie 7 : solution (les quatre tickets)"))
    def solve_part7(self):
        self._solve_part7()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the shovel of branch)",
                                                  fr="Bonus : solution (le shovel de branch)"))
    def solve_bonus(self):
        self._solve_bonus()

    @sre_state(user_allowed=False, description=tr("Every part and the bonus.", fr="Toutes les parties et le bonus."))
    def final(self):
        """Every grade element at its maximum, bonus included."""
        self._solve_part1()
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_part6()
        self._solve_part7()
        self._solve_bonus()


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _number(value) -> float:
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else 0


def _all(policies: list, rule) -> bool:
    """One policy at least is in force, and *rule* holds for it."""
    return bool(policies) and all(rule(definition) for definition in policies)


def _ticket_story(d: Data, ticket: str) -> TranslatedText:
    """What was changed, for the instructor."""
    t = d.part("tickets")
    return {
        "disk": tr("`{file}`: `disk_free_limit` is {wrong}, more than any disk; the broker blocks whoever publishes"
                   ).format(file=CONFIG_FILE, wrong=DISK_WRONG),
        "memory": tr("`{file}`: `vm_memory_high_watermark` is {wrong}, less than the broker uses at rest; it blocks "
                     "whoever publishes").format(file=CONFIG_FILE, wrong=MEMORY_WRONG),
        "limit": tr("the policy `orders` keeps 5 messages at most in place of {right}, and the queue refuses the next ones"
                    ).format(right=ORDERS_MAX),
        "pattern": tr("the account `{app}` may read `{app}.input`, and the queue is `{queue}`").format(
            app=t.access, queue=t.access_in),
        "vhost": tr("the account `{app}` has no permission in the virtual host `{vhost}`").format(
            app=t.access, vhost=t.vhost),
        "password": tr("the account `{app}` has another password in the broker").format(app=t.access),
        "binding": tr("the binding of `{queue}` is `invoice.*`, and the keys have three words").format(queue=t.lost_queue),
        "ttl": tr("the policy `keep` has `message-ttl` 7: seven milliseconds, not seven days").format(),
        "length": tr("the policy `keep` has `max-length-bytes` 20: twenty bytes, less than one message").format(),
        "poison": tr("the first message of `{queue}` is not JSON: the program stops on it, again and again").format(
            queue=t.stuck_in),
        "ghost": tr("the service `{unit}` of last year is still there: it is the single active consumer of `{queue}` and "
                    "acknowledges nothing").format(unit=APP_UNIT + t.ghost, queue=t.stuck_in),
        "queue": tr("the program reads `{other}`, the queue of last year").format(other=t.stuck_other),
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
        jobs = at(parse_probe(run("worker", probe_cmd(jobs_specification(d)), timeout=120)), "jobs", default={})
        service1 = parse_service(run("mq1", SERVICE_CMD, timeout=20))
        members = running_nodes(run("node1", CLUSTER_CMD))
        cluster_queues = parse_queues(run("node1", queues_cmd(d.part("cluster").vhost)))
        partitions = [partition_handling(run(node, PARTITIONS_CMD)) for node in NODES]
        status8 = parse_status(run("mq8", STATUS_CMD))

        # -- the session -------------------------------------------------------------------------
        self.question_dummy(
            title=tr("RabbitMQ: this session"),
            hash="456009bbd60d656f",
            description=tr("""
The company `{domain}`, on the network `{net}`. Every machine knows the others by name.

| machine | address | role |
|---|---|---|
| `dev` | {dev} | your workstation: `rabbitmqadmin`, Firefox (`firefox http://hub:15672/ &`). Parts 2 and 4 |
| `hub` | {hub} | the **broker of the company**. It works; you have no terminal on it. You use it from the other machines |
| `mq1` | {mq1} | a broker installed and never started (part 1) |
| `worker` | {worker} | the machine of your two programs (part 3) |
| `mq5` | {mq5} | a broker without TLS (part 5) |
| `node1`, `node2`, `node3` | {node1}, {node2}, {node3} | three separate brokers (part 6) |
| `mq7`, `mq8` | {mq7}, {mq8} | two brokers and their applications, with faults (part 7) |
| `branch` | {branch} | the broker of another site (bonus) |

**Your administrator account** on `mq5`, `node1`, `node2`, `node3`, `mq7`, `mq8` and `branch`: `{operator}`, password
`{password}`. The evaluation uses it too: keep it as it is. The accounts for `hub` are in the questions.

**How to work.**

- The names and the values given in the questions are **imposed**. The parts are independent: do them in any order; a part
  done gives all its points.
- The pages of a broker are at `http://MACHINE:15672/`, from Firefox on `dev`. To change account, sign out, or open a
  private window (`firefox --private-window &`).
- On `node1`, `mq7`, `mq8` and `branch`, `rabbitmqadmin` already knows your account and the virtual host:
  `rabbitmqadmin list queues` is enough.
- The commands `rabbitmqctl` and `rabbitmq-plugins` are typed on the machine of the broker, as root.

**What the evaluation does.** A client that you do not see signs in with the accounts, sends marked messages and looks
where they end up. It takes its own messages away and puts the others back, except in part 4, whose queues it empties. On
`worker` it runs your two programs with queues of its own. It never stops a broker.
""").format(domain=d.domain, net=d.nets.lan, operator=d.operator, password=d.operator_password,
            **{m: d.ip(m) for m in MACHINES if m != "probe"})
            + instructor(_by_language(tr("""
**For the instructor.** Every question ends with its solution, a script to run on the machine it names. `final` applies
every part and the bonus (100 + 6); `solve_part1` to `solve_part7` and `solve_bonus` apply one part each. The hidden machine
`probe` is the client of the evaluation; its report is one JSON document (`sre cat --tests` on an archive). The faults of
part 7:

- {orders};
- {access};
- {lost};
- {stuck}.
"""), **{ticket: _ticket_story(d, ticket) for ticket in TICKETS})),
        )

        # -- part 1 ----------------------------------------------------------------------------
        p = d.part("broker")
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 — A broker in service"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A broker and its accounts"),
            hash="214791b3e85a1022",
            description=tr("""
Sections @@ref:debian@@ and @@ref:accounts@@. On `mq1`, RabbitMQ is installed and has never been started.

1. Start the broker; it must also start with the machine. Its management pages must answer on port 15672.
2. Create the virtual host `{vhost}` and four accounts:

| account | password | role | in `{vhost}` |
|---|---|---|---|
| `{admin}` | `{admin_password}` | administrator | everything |
| `{monitor}` | `{monitor_password}` | sees the nodes and the connections in the pages, not the accounts | nothing |
| `{producer}` | `{producer_password}` | an application | publishes to the exchange `{exchange}`, nothing else |
| `{consumer}` | `{consumer_password}` | an application | reads the queue `{queue}`, nothing else |

3. In `{vhost}`, create the `direct` exchange `{exchange}` and the durable queue `{queue}`. The messages published with the
   key `{key}` go to this queue.
4. Remove the account `guest`.
""").format(**vars(p))
            + hint(tr("""
**Hint 1.** Section @@ref:debian@@ has the service, the plugins and the commands `rabbitmqadmin declare`. Section
@@ref:accounts@@ has the virtual hosts, the tags and the three permissions, in their order.
"""))
            + hint(tr("""
**Hint 2.**

- `systemctl enable --now` does the two halves of the first line.
- The tag of each account decides what it sees in the pages; an application needs no tag. Compare `monitoring` and
  `administrator` in the course.
- In `set_permissions`, a permission that allows nothing is `'^$'`. Anchor the names: `'^name$'`.
- `rabbitmqadmin` signs in with an account of the broker: create `{admin}` first, then use `-u`, `-p` and `-V`.
- Check: `rabbitmqctl list_permissions -p {vhost}`, `rabbitmqctl list_users`, then publish as `{producer}` in the pages or with
  `rabbitmqadmin`. An account without a tag is refused by the pages and by `rabbitmqadmin`: this is normal for an
  application.
""").format(admin=p.admin, vhost=p.vhost, producer=p.producer), level=2)
            + hint(tr("""
**Hint 3.** On `mq1`:

```
{code}
```
""").format(code=_script(sol_broker(d))), level=3)
            + instructor(tr("""
**Solution.** On `mq1`:
{code}
The client of the evaluation publishes as `{producer}`, reads as `{consumer}`, then tries what each must not do: create a
queue, read or publish elsewhere.
""").format(code=_code(sol_broker(d)), producer=p.producer, consumer=p.consumer)),
        )
        f = at(facts, "broker", default={})
        admin_ok = at(f, "admin_pages", "users") == 200 and at(f, "admin_declares") == "ok"
        tags = at(f, "tags", default={})
        path1 = at(f, "received") == 1
        self.add_grade_element(title=no_tr("broker_service"), max_grade=2, grade_part=part1,
                               grade=int(service1[1]) + int(all(service1)),
                               description=tr("the broker runs, and starts with the machine"))
        self.add_grade_element(title=no_tr("broker_admin"), max_grade=2, grade_part=part1, grade=2 * int(admin_ok),
                               description=tr("the pages answer; the administrator has every right in the virtual host"))
        self.add_grade_element(title=no_tr("broker_monitor"), max_grade=2, grade_part=part1,
                               grade=2 * int(at(f, "monitor_pages") == {"overview": 200, "users": 401}
                                             and at(f, "monitor_declares") == "refused"),
                               description=tr("the monitoring account sees the state of the broker, and nothing else"))
        self.add_grade_element(title=no_tr("broker_path"), max_grade=4, grade_part=part1, grade=4 * int(path1),
                               description=tr("a message of the producer reaches the consumer"))
        refusals = [at(f, k) for k in ("producer_declares", "producer_reads", "producer_elsewhere", "consumer_declares",
                                       "consumer_sends")]
        self.add_grade_element(title=no_tr("broker_refusals"), max_grade=3, grade_part=part1,
                               grade=3 * int(path1 and all(r == "refused" for r in refusals)
                                             and not tags.get(p.producer) and not tags.get(p.consumer)),
                               description=tr("the two applications can do nothing else"))
        self.add_grade_element(title=no_tr("broker_guest"), max_grade=1, grade_part=part1,
                               grade=int(admin_ok and bool(tags) and "guest" not in tags),
                               description=tr("the account guest is gone"))

        # -- part 2 ----------------------------------------------------------------------------
        p = d.part("routing")
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 — Who receives what"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Exchanges, queues and bindings"),
            hash="f0d5e2aab6e675ac",
            description=tr("""
Sections @@ref:model@@ and @@ref:debian@@. The agencies of the company tell everything they do to the broker `hub`, in the
virtual host `{vhost}`. The routing key of an event is `CITY.SERVICE.LEVEL`, for example `{city}.{service}.{good}` or
`{other}.{service}.{bad}`. Your account there: `{user}`, password `{password}`, with every right in `{vhost}`. On `dev`,
`rabbitmqadmin -N routing` uses this account.

Create the `topic` exchange `{exchange}`, the `fanout` exchange `{fanout}`, and these queues. Everything is durable. Each queue
must receive exactly what the table says.

| queue | receives |
|---|---|
| `{city_queue}` | every event of {city} |
| `{bad_queue}` | every event of level `{bad}`, whatever the city and the service |
| `{pair_queue}` | the events of the service `{service}`, of every level, for {second} and {third} only |
| `{screen}`, `{mail}` | everything published to `{fanout}`: each queue gets its copy |
| `{lost_queue}` | the events of `{exchange}` that no other queue wants |

For the last line, use an alternate exchange named `{alternate}`: an event must never disappear because nobody thought of it.
""").format(vhost=p.vhost, user=p.user, password=p.password, exchange=p.exchange, fanout=p.fanout, alternate=p.alternate,
            city=p.cities[0], second=p.cities[1], third=p.cities[2], other=p.cities[3], service=p.services[0], good=p.good,
            bad=p.bad, city_queue=p.city_queue, bad_queue=p.bad_queue, pair_queue=p.pair_queue, screen=p.fanout_queues[0],
            mail=p.fanout_queues[1], lost_queue=p.lost_queue)
            + hint(tr("""
**Hint 1.** The patterns of a `topic` exchange and the alternate exchange are in section @@ref:model@@, the three commands
`declare exchange`, `declare queue` and `declare binding` in section @@ref:debian@@.
"""))
            + hint(tr("""
**Hint 2.**

- `{pair_queue}` needs two bindings: a pattern has no "or".
- The alternate exchange is an **argument** of `{exchange}`, given when it is declared:
  `arguments='{{"alternate-exchange": "..."}}'`. If `{exchange}` exists already without it, delete it and declare it again; its
  bindings go with it.
- An alternate exchange passes on the message with its routing key: its type must accept any key.
- Publish one event per line of the table, then look at the queues:
  `rabbitmqadmin -N routing publish exchange={exchange} routing_key=... payload=test`, then
  `rabbitmqadmin -N routing get queue=... count=10`. The column `messages` of the lists is a few seconds late.
- One binding too wide gives a message too many: remove it with `rabbitmqadmin -N routing delete binding source={exchange}
  destination_type=queue destination=QUEUE properties_key='PATTERN'`.
""").format(pair_queue=p.pair_queue, exchange=p.exchange), level=2)
            + hint(tr("""
**Hint 3.** On `dev`:

```
{code}
```
""").format(code=_script(sol_routing(d))), level=3)
            + instructor(tr("""
**Solution.** On `dev`:
{code}
The evaluation publishes nine events and one announcement, each marked, and compares what each queue received.
""").format(code=_code(sol_routing(d)))),
        )
        f = at(facts, "routing", default={})
        received, expected = at(f, "received", default={}), routing_expected(p)

        def exact_match(queue):
            return received.get(queue) == [f"{p.exchange} {key}" for key in expected[queue]]

        def all_durable(kind, names):
            objects = at(f, kind, default={})
            return all(at(objects, name, "durable") is True for name in names)

        lost_right = (exact_match(p.lost_queue)
                      and at(f, "exchanges", p.exchange, "arguments", "alternate-exchange") == p.alternate)
        self.add_grade_element(title=no_tr("routing_city"), max_grade=2, grade_part=part2,
                               grade=2 * int(exact_match(p.city_queue)), description=tr("every event of one city"))
        self.add_grade_element(title=no_tr("routing_level"), max_grade=2, grade_part=part2,
                               grade=2 * int(exact_match(p.bad_queue)), description=tr("every event of one level"))
        self.add_grade_element(title=no_tr("routing_pair"), max_grade=3, grade_part=part2,
                               grade=3 * int(exact_match(p.pair_queue)),
                               description=tr("the events of one service, for two cities"))
        self.add_grade_element(title=no_tr("routing_fanout"), max_grade=3, grade_part=part2,
                               grade=3 * int(all(received.get(q) == [p.fanout] for q in p.fanout_queues)),
                               description=tr("each of the two queues gets its copy of the announcements"))
        self.add_grade_element(title=no_tr("routing_unclaimed"), max_grade=3, grade_part=part2, grade=3 * int(lost_right),
                               description=tr("the events that nobody wants are kept"))
        self.add_grade_element(title=no_tr("routing_durable"), max_grade=1, grade_part=part2,
                               grade=int(all_durable("exchanges", (p.exchange, p.fanout, p.alternate))
                                         and all_durable("queues", (*expected, *p.fanout_queues))),
                               description=tr("everything survives a restart of the broker"))

        # -- part 3 ----------------------------------------------------------------------------
        p = d.part("jobs")
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 — Two programs that lose nothing"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A sender and a worker"),
            hash="d03db65acd926474",
            description=tr("""
Section @@ref:programs@@. On `worker`, in `{dir}`, a team wants to give slow jobs to a queue of `hub`. A job is a JSON
text, `{{"id": "report", "source": "/path/of/a/file"}}`; doing it means counting the lines and the words of the file. The
connection (`connect()`) and the work (`do_job()`) are written, in `jobs.py`: read it, do not change it. **Complete the
two programs**, about ten lines each.

`worker.py QUEUE DIRECTORY` does the jobs of the queue, for ever:

- it declares the queue, which survives a restart of the broker;
- if a worker is killed in the middle of a job, another worker does this job again;
- a worker takes **one job at a time**: the others stay in the queue for whoever is free;
- a message that is not a job is rejected and does not come back; the worker goes on with the next one.

`submit.py QUEUE FILE` sends the job written in the file:

- the job survives a restart of the broker;
- exit status 0 only when the broker has answered for the job. If the queue does not exist, or refuses the job, the exit
  status is not 0. This program does not create the queue.

The account of `broker.ini` has every right in the virtual host `{vhost}`, and opens the pages of `hub` (`{user}`, password
`{password}`). There, the rejected messages arrive in the queue `{rejected}`, and every queue whose name starts with
`{closed}` refuses all messages.

**Try it**, with two terminals on `worker`:

1. `./worker.py {queue} results` in one, `./submit.py {queue} examples/report.json` in the other;
2. `./submit.py {queue} examples/late.json`: this job waits for a file that is not there yet. Kill the worker in the
   middle (`Ctrl-C`), start it again: it gets the job back. Then `echo hello > examples/late.txt`;
3. `./submit.py {queue} examples/bad.json`, then `./submit.py nowhere examples/report.json; echo $?`, and the same with
   the queue `{closed}`, after you have created it in the pages.
""").format(dir=JOBS_DIR, vhost=p.vhost, user=p.user, password=p.password, rejected=REJECTED, closed=CLOSED, queue=p.queue)
            + hint(tr("""
**Hint 1.** Section @@ref:programs@@: its two short programs are the starting point, then each of its four numbered
paragraphs gives one or two lines. The comments of the two files name the steps, in their order.
"""))
            + hint(tr("""
**Hint 2.**

- The acknowledgement comes **after** `do_job()`, on the same channel, with `method.delivery_tag`. An acknowledgement
  before the work, or `auto_ack=True`, loses the job of a worker that is killed.
- Put `do_job()` in a `try`: `BadJob` leads to the rejection, and nothing else does. Never acknowledge and reject the same
  message: the broker closes the channel (`PRECONDITION_FAILED - unknown delivery tag`).
- `basic_qos` comes before `basic_consume`; after it, the limit does not apply to the consumer.
- In `submit.py`, the default exchange is `""` and the routing key is the name of the queue. The two exceptions come only if
  you have called `confirm_delivery()`, and `UnroutableError` only with `mandatory=True`.
- An exception that nobody catches also gives an exit status of 1.
- In the pages of `hub`, a job that is being done is *Unacked* and the others are *Ready*: with one worker and three jobs you
  must read 1 and 2.
"""), level=2)
            + hint(tr("""
**Hint 3.** The heart of `worker.py`:

```
channel.queue_declare(queue, durable=True)
channel.basic_qos(prefetch_count=1)

def on_message(channel, method, properties, body):
    try:
        do_job(body, directory)
    except BadJob:
        channel.basic_reject(method.delivery_tag, requeue=False)
    else:
        channel.basic_ack(method.delivery_tag)

channel.basic_consume(queue, on_message)
channel.start_consuming()
```

and of `submit.py`:

```
channel.confirm_delivery()
try:
    channel.basic_publish("", queue, body, pika.BasicProperties(delivery_mode=2), mandatory=True)
except (UnroutableError, NackError) as error:
    sys.exit(f"not sent: {error!r}")
```

The line `sys.exit(... "to be written")` goes away.
"""), level=3)
            + instructor(tr("""
**Solution.** `{worker}`:
{worker_code}
`{submit}`:
{submit_code}
The evaluation starts a worker, gives it a job that waits for its file, then two short ones; starts a second worker, which
must do the two short ones; kills the first; and expects the long job from the second. Then it sends two messages that are not
jobs and one that is.
""").format(worker=WORKER, submit=SUBMIT, worker_code=_code(WORKER_SOLUTION, "python"),
            submit_code=_code(SUBMIT_SOLUTION, "python"))),
        )
        w, s = at(jobs, "worker", default={}), at(jobs, "submit", default={})
        stored = at(s, "accepted") == 0 and at(s, "stored") == [True]
        left = at(w, "left", default={})
        self.add_grade_element(title=no_tr("jobs_done"), max_grade=4, grade_part=part3,
                               grade=4 * int(at(w, "simple") is True and at(left, "good") == 0),
                               description=tr("the worker does the jobs, and the queue is empty at the end"))
        self.add_grade_element(title=no_tr("jobs_killed"), max_grade=4, grade_part=part3,
                               grade=4 * int(at(w, "redone") is True),
                               description=tr("the job of a worker that was killed is done by another"))
        self.add_grade_element(title=no_tr("jobs_one"), max_grade=2, grade_part=part3,
                               grade=2 * int(at(w, "waiting") == 2 and at(w, "shared") is True),
                               description=tr("one job at a time: a second worker does the jobs that wait"))
        self.add_grade_element(title=no_tr("jobs_bad"), max_grade=2, grade_part=part3,
                               grade=2 * int(at(w, "after") is True and at(w, "rejected") == 2 and at(left, "bad") == 0),
                               description=tr("a message that is not a job is rejected, and the worker goes on"))
        self.add_grade_element(title=no_tr("jobs_survive"), max_grade=3, grade_part=part3,
                               grade=int(at(w, "durable") is True) + 2 * int(stored and at(s, "persistent") == [True]),
                               description=tr("the queue and the jobs survive a restart of the broker"))
        self.add_grade_element(title=no_tr("jobs_confirmed"), max_grade=3, grade_part=part3,
                               grade=int(stored) * (int(_number(at(s, "nowhere")) != 0) + 2 * int(_number(at(s, "full")) != 0)),
                               description=tr("the sender says when its job was not taken"))

        # -- part 4 ----------------------------------------------------------------------------
        p = d.part("failures")
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 — Messages that fail"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Six queues and their policies"),
            hash="65d6e846eafbd9fb",
            description=tr("""
Section @@ref:failures@@. In the virtual host `{vhost}` of `hub`, the applications have created their queues, and nobody has
thought of what goes wrong. You may not touch the queues, the exchange nor the programs: **policies only**. Your account:
`{user}`, password `{password}`, with the tag `policymaker`. On `dev`, `rabbitmqadmin -N failures` uses it.

| queue | what must happen |
|---|---|
| `{limit}` (quorum) | a message that comes back is delivered {deliveries} times in all; then it goes to `{limit_dead}` |
| `{expiry}` | a message that nobody has taken after {ttl} s goes to `{expiry_dead}` |
| `{retry}` | a rejected message comes back in `{retry}` after {delay} s, as often as needed. It waits in `{retry_wait}` |
| `{newest}` | keeps the {newest_max} **newest** messages |
| `{refusing}` | holds {refusing_max} messages; the next ones are **refused**, and the sender knows it |

The `direct` exchange `{exchange}` is there for the failed messages. It is bound to `{limit_dead}`, `{expiry_dead}` and
`{retry_wait}`: look at the keys of its bindings.

The company already has a policy, `{company}`: no queue of this virtual host holds more than {company_max} messages. It must
remain, and this limit must still be true for **every** queue when you have finished.

The evaluation empties these queues before it tests them: put nothing there that you want to keep.
""").format(vhost=p.vhost, user=p.user, password=p.password, limit=p.limit, deliveries=p.attempts + 1,
            limit_dead=p.limit_dead, expiry=p.expiry, ttl=p.ttl, expiry_dead=p.expiry_dead, retry=p.retry, delay=p.delay,
            retry_wait=p.retry_wait, newest=p.newest, newest_max=p.newest_max, refusing=p.refusing,
            refusing_max=p.refusing_max, exchange=p.exchange, company=COMPANY_POLICY, company_max=p.company_max)
            + hint(tr("""
**Hint 1.** Section @@ref:failures@@ has every setting, and the drawing of the delayed retry. Read its paragraph "A queue has
one policy" before you write the first one: `rabbitmqadmin -N failures list policies` shows what is there.
"""))
            + hint(tr("""
**Hint 2.**

- The policy `{company}` matches every queue with the priority {priority}. Yours do nothing below or at this priority.
- A policy that wins takes the limit of the company away from its queue: write `max-length` in it too.
- One policy per queue, six in all: `{retry_wait}` needs its own. It sends its expired messages to the default exchange, whose
  name is the empty text.
- Without `dead-letter-routing-key` the message keeps its key, and the exchange `{exchange}` has no binding for it: it is lost.
- `delivery-limit` counts the **returns**, not the deliveries: one less.
- The times are in milliseconds. In the pattern, a dot matches any character: write `\\.`.
- To try the first line, take a message back several times: `rabbitmqadmin -N failures get queue={limit}
  ackmode=reject_requeue_true`. `ackmode=reject_requeue_false` rejects it for good.
- In the pages, the column *Features* gives the policy of each queue. For `{limit}` it is a few seconds late.
""").format(company=COMPANY_POLICY, priority=COMPANY_PRIORITY, retry_wait=p.retry_wait, exchange=p.exchange, limit=p.limit),
                   level=2)
            + hint(tr("""
**Hint 3.** On `dev`:

```
{code}
```
""").format(code=_script(sol_failures(d))), level=3)
            + instructor(tr("""
**Solution.** On `dev`:
{code}
""").format(code=_code(sol_failures(d)))),
        )
        f = at(facts, "failures", default={})
        limit_ok = at(f, "limit") == {"deliveries": p.attempts + 1, "dead": 1}
        after = at(f, "expiry", "after")
        expiry_ok = after is not None and p.ttl - 0.5 <= _number(after) <= p.ttl + 1.5
        back = at(f, "retry", "back", default=[])
        retry_ok = len(back) == 2 and all(p.delay - 0.5 <= _number(b) <= p.delay + 1.5 for b in back)
        newest_ok = at(f, "newest", "kept") == list(range(3, p.newest_max + 3))
        refusing_ok = (at(f, "refusing", "kept") == list(range(p.refusing_max))
                       and at(f, "refusing", "answers") == ["confirmed"] * p.refusing_max + ["refused"] * 3)
        kinds = {p.limit: "quorum"}
        limited = all(_all(policies_in_force(at(f, "policies"), queue, kinds.get(queue, "classic")),
                           lambda definition: 0 < _number(definition.get("max-length")) <= p.company_max)
                      for queue in (p.limit, p.limit_dead, p.expiry, p.expiry_dead, p.retry, p.retry_wait, p.newest,
                                    p.refusing))
        self.add_grade_element(title=no_tr("failures_limit"), max_grade=3, grade_part=part4, grade=3 * int(limit_ok),
                               description=tr("a message that always comes back is put aside"))
        self.add_grade_element(title=no_tr("failures_expiry"), max_grade=2, grade_part=part4, grade=2 * int(expiry_ok),
                               description=tr("a message that waits too long is put aside"))
        self.add_grade_element(title=no_tr("failures_retry"), max_grade=3, grade_part=part4, grade=3 * int(retry_ok),
                               description=tr("a rejected message comes back later"))
        self.add_grade_element(title=no_tr("failures_newest"), max_grade=2, grade_part=part4, grade=2 * int(newest_ok),
                               description=tr("a full queue that keeps the newest messages"))
        self.add_grade_element(title=no_tr("failures_refusing"), max_grade=2, grade_part=part4, grade=2 * int(refusing_ok),
                               description=tr("a full queue that refuses the next messages"))
        self.add_grade_element(title=no_tr("failures_company"), max_grade=2, grade_part=part4,
                               grade=2 * int(limited and limit_ok and expiry_ok and retry_ok),
                               description=tr("the first three rules work and the limit of the company still holds everywhere"))

        # -- part 5 ----------------------------------------------------------------------------
        p = d.part("tls")
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 — TLS and certificates"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A broker that speaks TLS only"),
            hash="443a3068dd963977",
            description=tr("""
Section @@ref:tls@@. On `mq5` a broker works in clear, with the virtual host `{vhost}`, its queue `{queue}` and your account
`{operator}`. The authority of the company has signed a certificate for `{host}`; it is in `{given}`: `ca.crt`,
`server.crt`, `server.key`.

1. The programs connect with TLS on port 5671. Port 5672 is closed.
2. A client must show a certificate signed by the authority of the company, or it is refused. People then sign in with their
   account and password, as before.
3. `{machine}` is a machine. It signs in with its certificate, **without a password**: the name of the account is the common
   name of the certificate (`CN={machine}`). Create its account. It may publish to the queue `{queue}` through the default
   exchange, and may neither create nor read anything.
4. The management pages are served by HTTPS on port 15671, with the same certificate, and no longer on port 15672. They ask
   no certificate from the browser.

`try-amqps` signs in from `mq5` as a program would, with a certificate of `{clients}` (`{operator}` or `{machine}`) or without
one:

```
try-amqps {operator} {operator} {password}
try-amqps {machine}
try-amqps none {operator} {password}
curl --cacert {given}/ca.crt -u {operator}:{password} https://{host}:15671/api/whoami
```
""").format(vhost=p.vhost, queue=p.queue, operator=d.operator, host=d.host5, given=GIVEN_TLS, machine=p.machine,
            clients=CLIENTS_DIR, password=d.operator_password)
            + hint(tr("""
**Hint 1.** Section @@ref:tls@@ has every line of `{file}`, block after block; this file does not exist yet. When the broker
does not start, read `{log}`.
""").format(file=CONFIG_FILE, log=START_LOG))
            + hint(tr("""
**Hint 2.**

- The broker does not run as root: copy the files where it can read them and give them to `rabbitmq`. The message
  `invalid, file does not exist or cannot be read by the node` means one or the other.
- A second `systemctl restart` may say that the service was asked to start too often, or wait: `systemctl reset-failed
  rabbitmq-server`, then start it.
- Sign-in by certificate needs three things: a plugin, `EXTERNAL` in the list of mechanisms, and the setting that takes the
  common name. An account refused with `EXTERNAL login refused: user '...'` in the log of the broker: the name between the
  quotes says which one the broker was looking for.
- `try-amqps none ...` must be refused, `try-amqps {machine}` accepted.
- Publishing through the default exchange is the permission `write` on `amq.default`.
""").format(machine=p.machine), level=2)
            + hint(tr("""
**Hint 3.** On `mq5`:

```
{code}
```
""").format(code=_script(sol_tls(d))), level=3)
            + instructor(tr("""
**Solution.** On `mq5`:
{code}
The evaluation also shows a certificate with the right name signed by another authority, and one of this authority whose name
has no account.
""").format(code=_code(sol_tls(d)))),
        )
        f = at(facts, "tls", default={})
        ports = at(f, "ports", default={})
        person, machine = at(f, "person") == "ok", at(f, "machine") == "ok"

        def turned_away(*names):
            """Every one of these sign-ins was tried and failed."""
            return all(isinstance(at(f, name), str) and at(f, name) != "ok" for name in names)

        self.add_grade_element(title=no_tr("tls_only"), max_grade=3, grade_part=part5,
                               grade=2 * int(person) + int(person and ports.get("5672") is False),
                               description=tr("the programs connect with TLS, and only with TLS"))
        self.add_grade_element(title=no_tr("tls_certificates"), max_grade=3, grade_part=part5,
                               grade=3 * int(person and turned_away("no_certificate", "stranger_person")),
                               description=tr("a client without a certificate of the company is refused"))
        self.add_grade_element(title=no_tr("tls_machine"), max_grade=3, grade_part=part5,
                               grade=3 * int(machine and at(f, "machine_sends") == "ok"
                                             and turned_away("unknown_machine", "stranger_machine")),
                               description=tr("the machine signs in with its certificate and sends its messages"))
        self.add_grade_element(title=no_tr("tls_rights"), max_grade=1, grade_part=part5,
                               grade=int(machine and at(f, "machine_declares") == "refused"
                                         and at(f, "machine_reads") == "refused" and at(f, "machine_password") is False),
                               description=tr("the machine has no password and no other right"))
        self.add_grade_element(title=no_tr("tls_pages"), max_grade=2, grade_part=part5,
                               grade=2 * int(at(f, "https") == {"status": 200, "user": d.operator}
                                             and ports.get("15672") is False),
                               description=tr("the pages are served by HTTPS only"))

        # -- part 6 ----------------------------------------------------------------------------
        p = d.part("cluster")
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 — A cluster"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Three nodes, one broker"),
            hash="09b3fa87ec42ef3f",
            description=tr("""
Sections @@ref:cluster@@ and @@ref:types@@. `node1`, `node2` and `node3` are three separate brokers. `node1` is in use: it
has the virtual host `{vhost}` and the classic queue `{classic}`. `node2` and `node3` are new and hold nothing of value.

1. Make one cluster of the three nodes. The virtual host and the accounts of `node1` must be there at the end. Keep the
   Erlang cookie of `node1`.
2. On each node, set the cluster to stop the side that is in the minority when the network is cut.
3. In `{vhost}`, create the **quorum** queue `{queue}`, with a member on each of the three nodes.

**Then watch it work** (no points):

- On `node1`, publish a message in each queue: `rabbitmqadmin publish routing_key={queue} payload=hello`, and the same with
  `{classic}`.
- `rabbitmqctl list_queues -p {vhost} name type state leader online messages` shows the leader of `{queue}`. Stop `node1`
  (`systemctl stop rabbitmq-server`) and type this command on `node2`: which queue still works, and who leads it? The number
  of messages is right after a few seconds.
- Stop `node3` too. What does `node2` answer now, and why is it better than going on alone?
- Start the two nodes again **before the evaluation**. The message of `{classic}` has not come back: `rabbitmqadmin` had not
  sent it persistent. The one of `{queue}` is there: a quorum queue writes every message on the disk.
""").format(vhost=p.vhost, classic=p.classic, queue=p.queue)
            + hint(tr("""
**Hint 1.** Section @@ref:cluster@@ has the cookie, the four commands of a node that joins, and the setting for a network that is
cut. Section @@ref:types@@ says how to choose the type of a queue.
"""))
            + hint(tr("""
**Hint 2.**

- The node that joins forgets everything it had: type `join_cluster` on `node2` and `node3`, never on `node1`.
- Change the cookie when the broker is **stopped**. The file must still belong to `rabbitmq`.
- With another cookie, `join_cluster` fails with `aborted_feature_flags_compat_check ... noconnection`, which does not name the
  cookie; the log of `node1` does better: `Connection attempt from node rabbit@node2 rejected. Invalid challenge reply`.
- `rabbitmq.conf` is read at the start: restart each node, one after the other, or write the file before you start it.
- Declare the quorum queue when the three nodes are there. If it is too early, `rabbitmq-queues grow rabbit@node2 all` adds a
  member.
- Check on any node: `rabbitmqctl cluster_status`, and `rabbitmqctl list_queues -p {vhost} name type members online`.
""").format(vhost=p.vhost), level=2)
            + hint(_by_language(tr("""
**Hint 3.** In this order:

{code}
"""), code=_by_machine(sol_cluster(d))), level=3)
            + instructor(_by_language(tr("""
**Solution.** In this order:

{code}

The evaluation reads the state of the cluster on `node1`, the setting on each node, publishes on `node2` and reads on `node3`. It
stops nothing. When `node1` is stopped, `{classic}` is `down` and `{queue}` has a new leader; with one node left out of three,
this node stops by itself (`pause_minority`).
"""), code=_by_machine(sol_cluster(d)), classic=p.classic, queue=p.queue)),
        )
        f = at(facts, "cluster", default={})
        three = members == list(NODES)
        quorum = at(cluster_queues, p.queue, default={})
        quorum_ok = (at(quorum, "type") == "quorum" and at(quorum, "members") == list(NODES)
                     and at(quorum, "online") == list(NODES))
        self.add_grade_element(title=no_tr("cluster_members"), max_grade=4, grade_part=part6, grade=4 * int(three),
                               description=tr("the three nodes run in one cluster"))
        self.add_grade_element(title=no_tr("cluster_partitions"), max_grade=2, grade_part=part6,
                               grade=2 * int(three and all(x == "pause_minority" for x in partitions)),
                               description=tr("each node stops when it is in the minority"))
        self.add_grade_element(title=no_tr("cluster_queue"), max_grade=4, grade_part=part6, grade=4 * int(quorum_ok),
                               description=tr("the quorum queue has a member on each node"))
        self.add_grade_element(title=no_tr("cluster_path"), max_grade=2, grade_part=part6,
                               grade=2 * int(at(f, "sent") is True and at(f, "received") == 1),
                               description=tr("a message published on one node is read on another"))

        # -- part 7 ----------------------------------------------------------------------------
        t = d.part("tickets")
        part7 = self.add_grade_part(no_tr("part7"), tr("Part 7 — Four tickets"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Four applications that do not work any more"),
            hash="02a5beb369402d2e",
            description=tr("""
Section @@ref:diagnosis@@. Four applications use the brokers `mq7` and `mq8`. Each runs on the machine of its broker, with its
file `{dir}/NAME.ini` and its service `{unit}NAME`; `journalctl -u {unit}NAME` shows what it does. Four tickets came in:

- **`{orders}`**, on `mq8`: "The shop does not register the orders any more."
- **`{access}`**, on `mq7`: "Nothing comes out since the accounts were reviewed."
- **`{lost}`**, on `mq7`: "We send the invoices, the program says that all is well, and the accounts department finds an empty
  queue."
- **`{stuck}`**, on `mq7`: "Twelve tasks were waiting this morning, `task-1` to `task-12`. They are still waiting."

What the documentation of each application says, and it is right:

| application | virtual host | what it does | limits to keep |
|---|---|---|---|
| `{orders}` | `{vhost8}` | puts the orders in the queue `{orders_queue}` | the queue holds {orders_max} messages at most and refuses the next ones. The broker keeps {disk} of the disk free and uses {memory} of memory at most |
| `{access}` | `{vhost}` | reads `{access_in}`, writes in `{access_out}` through the default exchange | its account can do nothing else, and has the password written in its file |
| `{lost}` | `{vhost}` | publishes the invoices to `{lost_exchange}`, with keys such as `{key}` and `{other_key}`; they arrive in `{lost_queue}`, where they wait for somebody to read them | only the invoices arrive there, not the quotes (`quote...`). The policy `keep` allows {invoices_max} messages, and seven days |
| `{stuck}` | `{vhost}` | takes the tasks of `{stuck_in}`, puts them in `{stuck_out}` when they are done | no task is thrown away. Leave the messages of `{stuck_out}` there: the evaluation counts them |

There is **one fault per ticket**. Find it, repair it, and leave the protections in place: the evaluation uses each application,
then checks the last column.
""").format(dir=APPS_DIR, unit=APP_UNIT, orders=t.orders, access=t.access, lost=t.lost, stuck=t.stuck, vhost8=t.vhost8,
            vhost=t.vhost, orders_queue=t.orders_queue, orders_max=ORDERS_MAX, disk=DISK_RIGHT, memory=MEMORY_RIGHT,
            access_in=t.access_in, access_out=t.access_out, lost_exchange=t.lost_exchange, key=invoice_key(t),
            other_key=other_invoice_key(t), lost_queue=t.lost_queue, invoices_max=INVOICES_MAX, stuck_in=t.stuck_in, stuck_out=t.stuck_out)
            + hint(tr("""
**Hint 1.** Start with the journal of the application, then the table of section @@ref:diagnosis@@. For the first ticket,
look at the state of the broker itself; for the second, at the table of the messages in section @@ref:accounts@@; for the
third, follow the message from the exchange to the queue; for the fourth, ask who reads the queue.
"""))
            + hint(tr("""
**Hint 2.**

- `{orders}`: *blocked* and *refused* are two different things. Blocked: `rabbitmq-diagnostics check_local_alarms`, then
  compare `{config}` with the table, units included. Refused: the queue is full, so read its policy.
- `{access}`: the broker says in one line what it refuses. Compare with `rabbitmqctl list_permissions -p {vhost}` and with the
  name of the queue, to the letter. A refused *login* is about the password: `rabbitmqctl change_password`. The program tries
  again by itself every two seconds.
- `{lost}`: `rabbitmqctl list_bindings -p {vhost}` against the key: count the words. If the binding is right, the messages do
  arrive and do not stay: `rabbitmqctl list_policies -p {vhost}`. The times are in milliseconds, the sizes in bytes.
- `{stuck}`: `rabbitmqctl list_consumers -p {vhost}`, `rabbitmqctl list_connections user peer_port`, `systemctl list-units
  '{unit}*'`. Is the program there, on the right queue, is it alone, does it stay alive? If a message kills it, stop the
  service, look at the first message (`rabbitmqadmin get queue={stuck_in}`), remove this one only, start the service. Emptying
  the queue would throw the twelve tasks away.
""").format(orders=t.orders, access=t.access, lost=t.lost, stuck=t.stuck, config=CONFIG_FILE, vhost=t.vhost, unit=APP_UNIT,
            stuck_in=t.stuck_in), level=2)
            + hint(tr("""
**Hint 3.** The four repairs. On `mq8`:

```
{mq8}
```

On `mq7`:

```
{mq7}
```
""").format(mq8=_script(sol_tickets(d, "mq8")), mq7=_script(sol_tickets(d, "mq7"))), level=3)
            + instructor(_by_language(tr("""
**Solution.** The faults: {orders}; {access}; {lost}; {stuck}. On `mq8`:
{mq8}
On `mq7`:
{mq7}
A repair that opens everything (`'.*' '.*' '.*'`, a binding `#`, no policy, a queue emptied) keeps the 3 points of the service
and loses the point of the protection. A task thrown away can be put back:
`rabbitmqadmin publish routing_key={stuck_in} payload='{{"id": "task-7"}}'`.
"""), mq8=_code(sol_tickets(d, "mq8")), mq7=_code(sol_tickets(d, "mq7")), stuck_in=t.stuck_in,
            **{ticket: _ticket_story(d, ticket) for ticket in TICKETS})),
        )
        f = at(facts, "tickets", default={})
        orders_policies = policies_in_force(at(f, "orders", "policies"), t.orders_queue)
        invoice_policies = policies_in_force(at(f, "lost", "policies"), t.lost_queue)
        arrived = at(f, "lost", "arrived", default=[])
        service = {
            "orders": at(f, "orders", "accepted") is True and at(f, "orders", "stored") == 1,
            "access": at(f, "access", "done") == 1,
            "lost": invoice_key(t) in arrived,
            "stuck": at(f, "stuck", "done") == 1,
        }
        protected = {
            "orders": (_all(orders_policies, lambda x: 0 < _number(x.get("max-length")) <= ORDERS_MAX
                            and str(x.get("overflow", "")).startswith("reject-publish"))
                       and _number(at(status8, "disk_free_limit")) >= 200 * 10 ** 6
                       and 0 < _number(at(status8, "memory_limit")) <= 2 * 2 ** 30),
            "access": (at(f, "access", "signs_in") == "ok" and at(f, "access", "declares") == "refused"
                       and at(f, "access", "reads_other") == "refused" and at(f, "access", "pages") == 401),
            "lost": (arrived == sorted((invoice_key(t), other_invoice_key(t)))
                     and _all(invoice_policies, lambda x: 0 < _number(x.get("max-length")) <= INVOICES_MAX
                              and 0 < _number(x.get("message-ttl")) <= WEEK_MS)),
            "stuck": at(f, "stuck", "finished") == sorted(TASKS),
        }
        labels = {
            "orders": (tr("the first ticket: the orders are registered"),
                       tr("the first ticket: the limits of the broker and of the queue are still there")),
            "access": (tr("the second ticket: the application works"),
                       tr("the second ticket: its account can do nothing else")),
            "lost": (tr("the third ticket: the invoices arrive and stay"),
                     tr("the third ticket: only the invoices, within their limits")),
            "stuck": (tr("the fourth ticket: a new task is done"),
                      tr("the fourth ticket: the twelve tasks that waited are done")),
        }
        for ticket in TICKETS:
            self.add_grade_element(title=no_tr(f"ticket_{ticket}"), max_grade=3, grade_part=part7,
                                   grade=3 * int(service[ticket]), description=labels[ticket][0])
            self.add_grade_element(title=no_tr(f"ticket_{ticket}_protection"), max_grade=1, grade_part=part7,
                                   grade=int(service[ticket] and protected[ticket]), description=labels[ticket][1])

        # -- bonus -----------------------------------------------------------------------------
        p = d.part("shovel")
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus — Two sites"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: a shovel between two brokers"),
            hash="c25fac920f6af6a2",
            description=tr("""
Section @@ref:shovel@@. The site of {site} has its own broker, `branch`, because its link with the head office is often cut. Its
tills write in the queue `{near_queue}` of the virtual host `{near_vhost}`.

With a **dynamic shovel** named `{name}`, declared on `branch`, send the messages of this queue to the queue `{far_queue}` of the
virtual host `{far_vhost}` of `hub`. The account of the site on `hub` is `{user}`, password `{password}`: it may only publish. A
message leaves `branch` when `hub` has confirmed it, and the shovel tries again every 5 seconds when `hub` does not answer.

**Then cut the link** (no points). On `branch`:

- `ip link set eth0 down`, then `rabbitmqadmin publish routing_key={near_queue} payload=test`;
- `rabbitmqctl list_queues -p {near_vhost} name messages_ready messages_unacknowledged`: the shovel has taken the message,
  nobody has confirmed it, so the queue still holds it;
- `ip link set eth0 up`, and the same command a few seconds later.
""").format(**vars(p))
            + hint(tr("""
**Hint 1.** Section @@ref:shovel@@ has the two plugins, the complete command and the meaning of each setting.
"""))
            + hint(tr("""
**Hint 2.**

- The password has characters that an address cannot hold: write their codes. `not a valid URI` in the answer of
  `set_parameter` means this.
- `running` is not enough: a source address without its virtual host works in `/`, creates a queue there, and forwards
  nothing.
- The state is in `curl -s -u {operator}:{operator_password} http://localhost:15672/api/shovels`; the reason of a failure is in
  `/var/log/rabbitmq/rabbit@branch.log`.
- To change a shovel, give `set_parameter` again with the same name.
""").format(operator=d.operator, operator_password=d.operator_password), level=2)
            + hint(tr("""
**Hint 3.** On `branch`:

```
{code}
```
""").format(code=_script(sol_shovel(d))), level=3)
            + instructor(tr("""
**Solution.** On `branch`:
{code}
""").format(code=_code(sol_shovel(d)))),
        )
        f = at(facts, "shovel", default={})
        forwarded = at(f, "forward") == {"arrived": 1, "left": 0}
        definition = next((x for x in at(f, "parameters", default=[]) if x.get("src-queue") == p.near_queue), {})
        self.add_grade_element(title=no_tr("shovel_forward"), max_grade=4, grade_part=bonus, bonus=True,
                               grade=4 * int(forwarded), description=tr("a message left on one site arrives at the other"))
        self.add_grade_element(title=no_tr("shovel_safe"), max_grade=2, grade_part=bonus, bonus=True,
                               grade=2 * int(forwarded and bool(definition) and at(f, "durable") is True
                                             and definition.get("ack-mode", "on-confirm") == "on-confirm"
                                             and definition.get("reconnect-delay") == 5
                                             and definition.get("src-delete-after", "never") == "never"),
                               description=tr("nothing is lost when the link is cut"))


_TRANSLATIONS = {'fr': {
    "RabbitMQ: message queues, routing, reliability, TLS and clustering": "RabbitMQ : files de messages, routage, fiabilité, TLS et cluster",
    "**Contents**\n": """**Sommaire**
""",
    "Why a broker": "Pourquoi un broker",
    """
A web shop takes an order, then has to print a label, send an e-mail and update the stock. If it calls the three
services itself, the customer waits for the slowest one, and an order is lost when one of them is down.

With a **message broker** between them, the shop hands over one **message** ("order 1234 was paid") and goes on. The
broker keeps the message in a **queue** until a program takes it. This changes three things:

- **time**: the sender does not wait for the work, and the receiver may be stopped for a night;
- **load**: a thousand orders in a minute wait in the queue; they do not break the service behind it. To go faster,
  start a second copy of the program that reads the queue;
- **knowledge**: the shop does not know who uses its messages. A new service subscribes without a change in the shop.

The price is that the sender gets no result: it knows that the message is stored, not that the work is done. A
question that needs its answer now ("is this password right?") is better asked directly.

**RabbitMQ** is a broker written in Erlang. Its main protocol is **AMQP 0-9-1** (port 5672); it also speaks AMQP 1.0,
MQTT and STOMP. This course is about RabbitMQ 4.0, the version of Debian 13.
""": """
Une boutique en ligne reçoit une commande, puis doit imprimer une étiquette, envoyer un e-mail et mettre le stock à jour.
Si elle appelle elle-même les trois services, le client attend le plus lent, et une commande est perdue quand l'un d'eux
est arrêté.

Avec un **broker de messages** entre eux, la boutique remet un seul **message** (« la commande 1234 est payée ») et passe à
la suite. Le broker garde le message dans une **file** (*queue*) jusqu'à ce qu'un programme le prenne. Cela change trois
choses :

- **le temps** : l'émetteur n'attend pas la fin du travail, et le récepteur peut être arrêté toute une nuit ;
- **la charge** : mille commandes en une minute attendent dans la file, elles n'écrasent pas le service qui est derrière.
  Pour aller plus vite, on lance une deuxième copie du programme qui lit la file ;
- **ce que chacun sait des autres** : la boutique ignore qui utilise ses messages. Un nouveau service s'abonne sans rien
  changer à la boutique.

En contrepartie, l'émetteur n'obtient pas de résultat : il sait que le message est enregistré, pas que le travail est fait.
Une question qui a besoin de sa réponse tout de suite (« ce mot de passe est-il bon ? ») se pose mieux directement.

**RabbitMQ** est un broker écrit en Erlang. Son protocole principal est **AMQP 0-9-1** (port 5672) ; il parle aussi
AMQP 1.0, MQTT et STOMP. Ce cours porte sur RabbitMQ 4.0, la version de Debian 13.
""",
    "Exchanges, queues, bindings": "Exchanges, files, liaisons",
    """
A program never writes into a queue. It **publishes** to an **exchange**, with a **routing key**, a short text. The
exchange compares the key with its **bindings** and puts a copy of the message in each queue that matches. A
**consumer** reads the queue.

```
 producer --- publish, key "oslo.rain" ---> [ exchange ] --- binding "oslo.*" ---> [ queue ] ---> consumer
                                                 |
                                                 +---------- binding "#.rain" ---> [ queue ] ---> consumer
```

| type of exchange | a queue gets the message when |
|---|---|
| `direct` | the key of its binding is the routing key |
| `topic` | the pattern of its binding matches the routing key |
| `fanout` | it is bound, whatever the key |
| `headers` | the headers of the message are those of the binding (rare) |

In a **topic** exchange the keys are words separated by dots. In a pattern, `*` stands for exactly one word and `#` for
any number of words, zero included:

| pattern | `oslo.rain.high` | `oslo.rain` | `bergen.snow.high` |
|---|---|---|---|
| `oslo.*` | no | yes | no |
| `oslo.#` | yes | yes | no |
| `*.*.high` | yes | no | yes |
| `#` | yes | yes | yes |

A queue may have several bindings with the same exchange. It still gets **one** copy of a message that matches two of
them.

**The default exchange** has an empty name. Every queue is bound to it with its own name as key: publishing to `""` with
the key `weather-log` puts the message in the queue `weather-log`. It looks like writing into a queue, and it is why
the simplest programs seem to have no exchange.

**A message that no binding wants is dropped**, without an error. There are two ways to notice:

- the sender publishes with the flag `mandatory`: the broker returns the message;
- the exchange has an **alternate exchange**: what it cannot route goes there. A `fanout` exchange with one queue is
  enough to keep these messages and see them.

A connection is expensive, so a program opens one and creates **channels** in it. An error closes the channel, not the
connection.
""": """
Un programme n'écrit jamais dans une file. Il **publie** vers un **exchange**, avec une **clé de routage** (*routing key*),
un texte court. L'exchange compare la clé à ses **liaisons** (*bindings*) et dépose une copie du message dans chaque file qui
correspond. Un **consommateur** lit la file.

```
 émetteur --- publie, clé "oslo.rain" ---> [ exchange ] --- liaison "oslo.*" ---> [ file ] ---> consommateur
                                                |
                                                +---------- liaison "#.rain" ---> [ file ] ---> consommateur
```

| type d'exchange | une file reçoit le message quand |
|---|---|
| `direct` | la clé de sa liaison est la clé de routage |
| `topic` | le motif de sa liaison correspond à la clé de routage |
| `fanout` | elle est liée, quelle que soit la clé |
| `headers` | les en-têtes du message sont ceux de la liaison (rare) |

Dans un exchange **topic**, les clés sont des mots séparés par des points. Dans un motif, `*` remplace exactement un mot et
`#` un nombre quelconque de mots, zéro compris :

| motif | `oslo.rain.high` | `oslo.rain` | `bergen.snow.high` |
|---|---|---|---|
| `oslo.*` | non | oui | non |
| `oslo.#` | oui | oui | non |
| `*.*.high` | oui | non | oui |
| `#` | oui | oui | oui |

Une file peut avoir plusieurs liaisons avec le même exchange. Elle ne reçoit quand même qu'**une** copie d'un message qui
correspond à deux d'entre elles.

**L'exchange par défaut** a un nom vide. Chaque file y est liée, avec son propre nom pour clé : publier vers `""` avec la clé
`weather-log` dépose le message dans la file `weather-log`. On croirait écrire dans une file, et c'est pourquoi les
programmes les plus simples semblent n'avoir aucun exchange.

**Un message dont aucune liaison ne veut est jeté**, sans erreur. Il y a deux façons de s'en apercevoir :

- l'émetteur publie avec le drapeau `mandatory` : le broker lui rend le message ;
- l'exchange a un **exchange de secours** (*alternate exchange*) : ce qu'il ne sait pas router y part. Un exchange `fanout`
  avec une seule file suffit pour garder ces messages et les voir.

Une connexion coûte cher : un programme en ouvre une seule et y crée des **canaux** (*channels*). Une erreur ferme le canal,
pas la connexion.
""",
    "A broker on Debian": "Un broker sous Debian",
    """
The package `rabbitmq-server` brings the service `rabbitmq-server` and these files:

| path | content |
|---|---|
| `/etc/rabbitmq/rabbitmq.conf` | the configuration, `key = value`. **Absent** at first: every setting has a default |
| `/etc/rabbitmq/enabled_plugins` | written by `rabbitmq-plugins` |
| `/etc/rabbitmq/rabbitmq-env.conf` | options of the Erlang machine |
| `/var/lib/rabbitmq/` | the accounts, the queues, the messages, and the file `.erlang.cookie` |
| `/var/log/rabbitmq/rabbit@HOST.log` | the log of the broker: connections, refusals, alarms |
| `/var/log/rabbitmq/rabbitmq-server.log` | what it says when it starts: **why it did not start** is here, and not in `journalctl` |

The virtual hosts, accounts, queues and policies are **not** in `rabbitmq.conf`: they live in the database of the
broker. You change them while it runs, and they survive a restart.

Four commands, as root:

| command | for |
|---|---|
| `rabbitmqctl` | accounts, permissions, policies, lists: `rabbitmqctl list_queues -p VHOST name messages consumers` |
| `rabbitmq-plugins` | `rabbitmq-plugins list`, `rabbitmq-plugins enable NAME` (no restart needed) |
| `rabbitmq-diagnostics` | `status`, `listeners`, `check_local_alarms` |
| `rabbitmqadmin` | exchanges, queues, bindings, test messages. It goes through the management API, so it works from another machine |

**The management plugin**, `rabbitmq_management`, adds web pages and an HTTP API on port 15672. The pages show the
queues, who is connected, the rates; you can also publish a message and look into a queue there.

```
rabbitmqadmin -u USER -p PASSWORD -V VHOST declare exchange name=weather type=topic
rabbitmqadmin -u USER -p PASSWORD -V VHOST declare queue name=rain-oslo
rabbitmqadmin -u USER -p PASSWORD -V VHOST declare binding source=weather destination=rain-oslo routing_key='oslo.rain'
rabbitmqadmin -u USER -p PASSWORD -V VHOST publish exchange=weather routing_key=oslo.rain payload='12 mm'
rabbitmqadmin -u USER -p PASSWORD -V VHOST get queue=rain-oslo count=5
rabbitmqadmin -u USER -p PASSWORD -V VHOST list bindings
```

`-H HOST` names another broker. `get` puts the messages back in the queue; with `ackmode=ack_requeue_false` it removes
them. `publish` sends messages that a restart loses, unless you add `properties='{"delivery_mode": 2}'`.

The accounts can be kept in the file `~/.rabbitmqadmin.conf`, one section per account, and called by
`rabbitmqadmin -N SECTION ...`. Debian has the older `rabbitmqadmin`, a Python script; the documentation of the
project describes the new one ("v2"), whose options differ.

An exchange or a queue is **fixed for life**: to declare it again with other arguments fails with
`PRECONDITION_FAILED - inequivalent arg`. Delete it first, or, for most of the settings of a queue, use a policy
(section @@ref:failures@@).
""": """
Le paquet `rabbitmq-server` apporte le service `rabbitmq-server` et ces fichiers :

| chemin | contenu |
|---|---|
| `/etc/rabbitmq/rabbitmq.conf` | la configuration, `clé = valeur`. **Absent** au départ : chaque réglage a une valeur par défaut |
| `/etc/rabbitmq/enabled_plugins` | écrit par `rabbitmq-plugins` |
| `/etc/rabbitmq/rabbitmq-env.conf` | les options de la machine Erlang |
| `/var/lib/rabbitmq/` | les comptes, les files, les messages, et le fichier `.erlang.cookie` |
| `/var/log/rabbitmq/rabbit@HÔTE.log` | le journal du broker : connexions, refus, alarmes |
| `/var/log/rabbitmq/rabbitmq-server.log` | ce qu'il dit à son démarrage : **la raison d'un démarrage raté** est ici, et pas dans `journalctl` |

Les hôtes virtuels, les comptes, les files et les politiques ne sont **pas** dans `rabbitmq.conf` : ils vivent dans la base de
données du broker. On les change pendant qu'il tourne, et ils survivent à un redémarrage.

Quatre commandes, en root :

| commande | pour |
|---|---|
| `rabbitmqctl` | les comptes, les permissions, les politiques, les listes : `rabbitmqctl list_queues -p VHOST name messages consumers` |
| `rabbitmq-plugins` | `rabbitmq-plugins list`, `rabbitmq-plugins enable NOM` (sans redémarrage) |
| `rabbitmq-diagnostics` | `status`, `listeners`, `check_local_alarms` |
| `rabbitmqadmin` | les exchanges, les files, les liaisons, les messages d'essai. Elle passe par l'API de gestion, et marche donc depuis une autre machine |

**Le plugin de gestion**, `rabbitmq_management`, ajoute des pages web et une API HTTP sur le port 15672. Les pages montrent
les files, qui est connecté, les débits ; on peut aussi y publier un message et regarder dans une file.

```
rabbitmqadmin -u COMPTE -p MOTDEPASSE -V VHOST declare exchange name=weather type=topic
rabbitmqadmin -u COMPTE -p MOTDEPASSE -V VHOST declare queue name=rain-oslo
rabbitmqadmin -u COMPTE -p MOTDEPASSE -V VHOST declare binding source=weather destination=rain-oslo routing_key='oslo.rain'
rabbitmqadmin -u COMPTE -p MOTDEPASSE -V VHOST publish exchange=weather routing_key=oslo.rain payload='12 mm'
rabbitmqadmin -u COMPTE -p MOTDEPASSE -V VHOST get queue=rain-oslo count=5
rabbitmqadmin -u COMPTE -p MOTDEPASSE -V VHOST list bindings
```

`-H HÔTE` désigne un autre broker. `get` remet les messages dans la file ; avec `ackmode=ack_requeue_false`, il les enlève.
`publish` envoie des messages qu'un redémarrage fait perdre, sauf si vous ajoutez `properties='{"delivery_mode": 2}'`.

On peut ranger les comptes dans le fichier `~/.rabbitmqadmin.conf`, une section par compte, et les appeler par
`rabbitmqadmin -N SECTION ...`. Debian fournit l'ancien `rabbitmqadmin`, un script Python ; la documentation du projet décrit
le nouveau (« v2 »), dont les options sont différentes.

Un exchange ou une file est **figé à sa création** : le déclarer de nouveau avec d'autres arguments échoue avec
`PRECONDITION_FAILED - inequivalent arg`. Supprimez-le d'abord ou, pour la plupart des réglages d'une file, utilisez une
politique (section @@ref:failures@@).
""",
    "Virtual hosts, accounts, permissions": "Hôtes virtuels, comptes, permissions",
    """
A **virtual host** is a separate broker inside the broker: its exchanges, queues, bindings, policies and permissions
are its own. One per application or per team is usual. The first one is named `/`.

An **account** has a password, **tags**, and permissions in each virtual host.

- The **tags** open the management pages: `management` (its own virtual hosts), `policymaker` (and their policies),
  `monitoring` (also the nodes and every connection), `administrator` (everything, the accounts included). An
  application needs none.
- The **permissions** are three regular expressions on the names of exchanges and queues, always in this order:

| permission | allows |
|---|---|
| configure | to create and delete |
| write | to publish to an exchange; to bind a queue |
| read | to read, to empty a queue; to bind to an exchange |

```
rabbitmqctl add_vhost demo
rabbitmqctl add_user sensor aPassword
rabbitmqctl set_permissions -p demo sensor '^$' '^weather$' '^$'
rabbitmqctl set_user_tags someone management
rabbitmqctl list_permissions -p demo
```

`sensor` can publish to the exchange `weather` and do nothing else. `^$` matches the empty text, that is, no name.
**Anchor the patterns**: `weather` alone also opens `weather-archive`. The default exchange is called `amq.default`
here: to publish to it, an account needs `write` on `^amq\\.default$`, and can then write into every queue.

A new broker has the account `guest`, password `guest`, administrator. It can only sign in from the machine itself. It
must go: `rabbitmqctl delete_user guest`.

What a refused program reads:

| message | meaning |
|---|---|
| `(403) ACCESS_REFUSED - Login was refused` | wrong account or password; the log of the broker says which |
| `(530) NOT_ALLOWED - access to vhost 'demo' refused for user 'sensor'` | no permission at all in this virtual host |
| `(403) ACCESS_REFUSED - write access to exchange 'weather' in vhost 'demo' refused` | the pattern does not match |
| `(404) NOT_FOUND - no queue 'rain' in vhost 'demo'` | no such object |
""": """
Un **hôte virtuel** (*virtual host*, *vhost*) est un broker à part dans le broker : ses exchanges, ses files, ses liaisons, ses
politiques et ses permissions n'appartiennent qu'à lui. On en crée d'habitude un par application ou par équipe. Le premier
s'appelle `/`.

Un **compte** a un mot de passe, des **tags**, et des permissions dans chaque hôte virtuel.

- Les **tags** ouvrent les pages de gestion : `management` (ses propres hôtes virtuels), `policymaker` (et leurs
  politiques), `monitoring` (aussi les nœuds et toutes les connexions), `administrator` (tout, comptes compris). Une
  application n'en a pas besoin.
- Les **permissions** sont trois expressions régulières sur les noms des exchanges et des files, toujours dans cet ordre :

| permission | autorise à |
|---|---|
| configure | créer et supprimer |
| write | publier vers un exchange ; lier une file |
| read | lire, vider une file ; lier à un exchange |

```
rabbitmqctl add_vhost demo
rabbitmqctl add_user sensor aPassword
rabbitmqctl set_permissions -p demo sensor '^$' '^weather$' '^$'
rabbitmqctl set_user_tags someone management
rabbitmqctl list_permissions -p demo
```

`sensor` peut publier vers l'exchange `weather` et ne peut rien faire d'autre. `^$` correspond au texte vide, c'est-à-dire à
aucun nom. **Ancrez les motifs** : `weather` seul ouvre aussi `weather-archive`. L'exchange par défaut s'appelle ici
`amq.default` : pour y publier, un compte a besoin de `write` sur `^amq\\.default$`, et peut alors écrire dans toutes les files.

Un broker neuf a le compte `guest`, mot de passe `guest`, administrateur. Il ne peut se connecter que depuis la machine
elle-même. Il doit disparaître : `rabbitmqctl delete_user guest`.

Ce que lit un programme refusé :

| message | signification |
|---|---|
| `(403) ACCESS_REFUSED - Login was refused` | compte ou mot de passe faux ; le journal du broker dit lequel |
| `(530) NOT_ALLOWED - access to vhost 'demo' refused for user 'sensor'` | aucune permission dans cet hôte virtuel |
| `(403) ACCESS_REFUSED - write access to exchange 'weather' in vhost 'demo' refused` | le motif ne correspond pas |
| `(404) NOT_FOUND - no queue 'rain' in vhost 'demo'` | cet objet n'existe pas |
""",
    "Programs that lose nothing": "Des programmes qui ne perdent rien",
    """
With **pika**, the usual Python library, a sender and a receiver are a few lines:

```
import pika

connection = pika.BlockingConnection(pika.ConnectionParameters(
    host="192.0.2.10", virtual_host="demo", credentials=pika.PlainCredentials("sensor", "aPassword")))
channel = connection.channel()
channel.basic_publish("weather", "oslo.rain", b"12 mm")
```

```
def on_message(channel, method, properties, body):
    print(method.routing_key, body)
    channel.basic_ack(method.delivery_tag)

channel.basic_consume("rain-oslo", on_message)
channel.start_consuming()
```

This works, until something fails. A message can be lost in four places.

**1. The broker restarts.** The queue must be **durable** (`queue_declare("rain-oslo", durable=True)`) *and* the
message **persistent** (`pika.BasicProperties(delivery_mode=2)`). A durable queue comes back; its messages come back
only if they were persistent.

**2. The message never reached a queue.** `basic_publish` puts bytes on a connection and returns; nobody has answered.
After `channel.confirm_delivery()` the broker **confirms** each message once it is stored, and pika waits for this
answer:

- `pika.exceptions.UnroutableError`: no queue wanted it. Only with `mandatory=True` in `basic_publish`; without it,
  the broker drops the message and confirms it all the same;
- `pika.exceptions.NackError`: the broker refused it, because the queue is full (section @@ref:failures@@).

**3. The receiver dies while it works.** With `auto_ack=True` the broker forgets a message as soon as it is sent. Without
it, the broker waits for the **acknowledgement**: `basic_ack` when the work is **done**, not when the message arrives.
If the connection falls before that, the message goes back to the queue and to another consumer, with the mark
`redelivered`.

So a job can be done **twice**: a worker that dies between the work and its acknowledgement has done it, and the
broker does not know. This is called *at least once*. The work must accept it: write the file `1234.pdf` again, do not
"add 1".

**4. The message cannot be treated.** A text that is not what the program expects will never be. If the program stops
on it, the message goes back to the queue, the next worker stops on it, and so on: a **poison message**. Catch the
error and reject the message: `basic_reject(tag, requeue=False)`. The broker drops it, or puts it aside when the
queue has a dead-letter exchange (section @@ref:failures@@).

**Sharing the work.** Several consumers on one queue each get different messages. But the broker sends the messages in
advance, as many as it has: the first worker may receive all of them and keep the others idle. The **prefetch**
limits the messages sent and not yet acknowledged: with `basic_qos(prefetch_count=1)` a worker gets the next job when
it has finished the one before. For short jobs a larger value (10 to 100) avoids a wait on the network.
""": """
Avec **pika**, la bibliothèque Python habituelle, un émetteur et un récepteur tiennent en quelques lignes :

```
import pika

connection = pika.BlockingConnection(pika.ConnectionParameters(
    host="192.0.2.10", virtual_host="demo", credentials=pika.PlainCredentials("sensor", "aPassword")))
channel = connection.channel()
channel.basic_publish("weather", "oslo.rain", b"12 mm")
```

```
def on_message(channel, method, properties, body):
    print(method.routing_key, body)
    channel.basic_ack(method.delivery_tag)

channel.basic_consume("rain-oslo", on_message)
channel.start_consuming()
```

Cela marche, jusqu'au premier incident. Un message peut se perdre à quatre endroits.

**1. Le broker redémarre.** La file doit être **durable** (`queue_declare("rain-oslo", durable=True)`) *et* le message
**persistant** (`pika.BasicProperties(delivery_mode=2)`). Une file durable revient ; ses messages ne reviennent que s'ils
étaient persistants.

**2. Le message n'a jamais atteint de file.** `basic_publish` envoie des octets sur une connexion et rend la main ; personne
n'a répondu. Après `channel.confirm_delivery()`, le broker **confirme** chaque message une fois qu'il est enregistré, et pika
attend cette réponse :

- `pika.exceptions.UnroutableError` : aucune file n'en voulait. Seulement avec `mandatory=True` dans `basic_publish` ; sans
  lui, le broker jette le message et le confirme quand même ;
- `pika.exceptions.NackError` : le broker l'a refusé, parce que la file est pleine (section @@ref:failures@@).

**3. Le récepteur meurt pendant son travail.** Avec `auto_ack=True`, le broker oublie un message dès qu'il l'a envoyé. Sans
lui, il attend l'**acquittement** : `basic_ack` quand le travail est **fait**, pas quand le message arrive. Si la connexion
tombe avant, le message retourne dans la file puis part vers un autre consommateur, avec la marque `redelivered`.

Une tâche peut donc être faite **deux fois** : un programme qui meurt entre le travail et son acquittement a fait ce travail, et
le broker ne le sait pas. C'est la garantie *at least once* (au moins une fois). Le travail doit le supporter : écrire de
nouveau le fichier `1234.pdf`, et non « ajouter 1 ».

**4. Le message ne peut pas être traité.** Un texte qui n'est pas ce que le programme attend ne le sera jamais. Si le
programme s'arrête dessus, le message retourne dans la file, le programme suivant s'arrête dessus, et ainsi de suite : c'est
un **message empoisonné** (*poison message*). Interceptez l'erreur et rejetez le message :
`basic_reject(tag, requeue=False)`. Le broker le jette, ou le met de côté quand la file a un exchange des messages morts
(section @@ref:failures@@).

**Partager le travail.** Plusieurs consommateurs sur une même file reçoivent chacun des messages différents. Mais le broker
envoie les messages d'avance, autant qu'il en a : le premier peut les recevoir tous et laisser les autres inactifs. Le
**prefetch** limite les messages envoyés et pas encore acquittés : avec `basic_qos(prefetch_count=1)`, un programme reçoit la
tâche suivante quand il a fini la précédente. Pour des tâches courtes, une valeur plus grande (10 à 100) évite d'attendre le
réseau.
""",
    "Classic and quorum queues": "Files classiques et files quorum",
    """
| type | where the messages are | for |
|---|---|---|
| classic | on one node | temporary queues, messages you can lose with the node |
| quorum | copied on several nodes (three, usually) | the data you must keep |
| stream | copied too, and kept after they are read | reading the same messages again, large volumes |

The type is chosen when the queue is declared (`rabbitmqadmin declare queue name=... queue_type=quorum`, or the argument
`x-queue-type`) and never changes. Old documents speak of *mirrored* classic queues: RabbitMQ 4 has removed them.

A quorum queue is always durable. It also counts the failed deliveries of each message, which a classic queue does
not.
""": """
| type | où sont les messages | pour |
|---|---|---|
| classic | sur un seul nœud | les files temporaires, les messages que l'on peut perdre avec le nœud |
| quorum | copiés sur plusieurs nœuds (trois, d'habitude) | les données à conserver |
| stream | copiés aussi, et gardés après leur lecture | relire les mêmes messages, les gros volumes |

Le type se choisit à la déclaration de la file (`rabbitmqadmin declare queue name=... queue_type=quorum`, ou l'argument
`x-queue-type`) et ne change jamais. D'anciens documents parlent de files classiques *en miroir* (*mirrored*) : RabbitMQ 4 les
a supprimées.

Une file quorum est toujours durable. Elle compte aussi les livraisons ratées de chaque message, ce qu'une file classique ne
fait pas.
""",
    "Messages that fail, queues that fill up": "Les messages qui échouent, les files qui se remplissent",
    """
What a queue does in these cases is set by a **policy**: a name, a pattern on the names of the queues, some settings, a
priority. A policy applies at once, to the queues that exist and to those to come, and no program has to change.

```
rabbitmqctl set_policy -p demo --apply-to queues rain '^rain-' '{"max-length": 1000}'
rabbitmqadmin ... declare policy name=rain pattern='^rain-' apply-to=queues priority=0 definition='{"max-length": 1000}'
rabbitmqctl list_queues -p demo name policy
```

**A queue has one policy**: among those whose pattern matches, the one with the highest priority. The settings of the
others do not add up. Two consequences:

- your policy does nothing as long as another one with a higher priority matches the same queue;
- when it wins, everything the other one said is lost for this queue. Repeat in it what must remain.

An *operator policy* (`set_operator_policy`) is the exception: its limits are combined with those of the policy. It is
the tool of an administrator who wants a limit that nobody can remove.

**Dead letters.** When a queue drops a message, it can publish it again to an exchange, the **dead-letter exchange**:

| setting | |
|---|---|
| `dead-letter-exchange` | where to publish; `""` is the default exchange |
| `dead-letter-routing-key` | the new routing key; without it, the message keeps its own |

A message becomes a dead letter when it is **rejected** without going back, when it **expires**, when the queue is
**too long**, or when it was **delivered too often**. The broker writes the history in its headers (`x-death`,
`x-first-death-reason`, `x-first-death-queue`).

| setting | effect |
|---|---|
| `message-ttl` | a message expires after this time, in **milliseconds** |
| `delivery-limit` | quorum queues only: how many times a message may come back. With 7, it is delivered 8 times: the first time and 7 more. The default of RabbitMQ 4 is 20 |
| `max-length`, `max-length-bytes` | the limit of the queue, in messages or in bytes |
| `overflow` | what happens at this limit: `drop-head` (the default) drops the **oldest** messages, `reject-publish` refuses the new ones |

With `reject-publish`, a sender that waits for the confirms gets an error; the others never know. With `drop-head` nobody
is told: right for temperatures, wrong for invoices.

**Trying again later.** `basic_reject(tag, requeue=True)` brings the message back at once: a loop that burns the
processor while the bank's service is down. To wait, use two queues and no program:

```
 [ work ] --- rejected ---> [ wait: message-ttl 60000, no consumer ] --- expired ---> [ work ]
```

The dead letters of `work` go to `wait`, where nobody reads. They expire there, and the dead letters of `wait` go back to
`work`, through the default exchange with the key `work`.

After a change of policy, `list_queues` and the web pages may show the old policy of a **quorum** queue for some
seconds. The queue itself already follows the new one.
""": """
Ce que fait une file dans ces cas se règle par une **politique** (*policy*) : un nom, un motif sur les noms des files, des
réglages, une priorité. Une politique s'applique aussitôt, aux files qui existent et à celles à venir, et aucun programme n'a à
changer.

```
rabbitmqctl set_policy -p demo --apply-to queues rain '^rain-' '{"max-length": 1000}'
rabbitmqadmin ... declare policy name=rain pattern='^rain-' apply-to=queues priority=0 definition='{"max-length": 1000}'
rabbitmqctl list_queues -p demo name policy
```

**Une file a une seule politique** : parmi celles dont le motif correspond, celle qui a la plus haute priorité. Les réglages
des autres ne s'ajoutent pas. Deux conséquences :

- votre politique ne fait rien tant qu'une autre, de priorité plus haute, correspond à la même file ;
- quand elle l'emporte, tout ce que disait l'autre est perdu pour cette file. Répétez-y ce qui doit rester.

Une *politique d'opérateur* (`set_operator_policy`) fait exception : ses limites se combinent avec celles de la politique.
C'est l'outil d'un administrateur qui veut une limite que personne ne puisse retirer.

**Les messages morts** (*dead letters*). Quand une file jette un message, elle peut le publier de nouveau vers un exchange,
l'**exchange des messages morts** (*dead-letter exchange*) :

| réglage | |
|---|---|
| `dead-letter-exchange` | où publier ; `""` est l'exchange par défaut |
| `dead-letter-routing-key` | la nouvelle clé de routage ; sans elle, le message garde la sienne |

Un message devient un message mort quand il est **rejeté** sans retour dans la file, quand il **expire**, quand la file est
**trop longue**, ou quand il a été **livré trop souvent**. Le broker écrit cette histoire dans ses en-têtes (`x-death`,
`x-first-death-reason`, `x-first-death-queue`).

| réglage | effet |
|---|---|
| `message-ttl` | un message expire après ce temps, en **millisecondes** |
| `delivery-limit` | files quorum seulement : combien de fois un message peut revenir. Avec 7, il est livré 8 fois : la première, puis 7 autres. La valeur par défaut de RabbitMQ 4 est 20 |
| `max-length`, `max-length-bytes` | la limite de la file, en messages ou en octets |
| `overflow` | ce qui se passe à cette limite : `drop-head` (par défaut) jette les messages les plus **anciens**, `reject-publish` refuse les nouveaux |

Avec `reject-publish`, un émetteur qui attend les confirmations reçoit une erreur ; les autres n'en savent jamais rien. Avec
`drop-head`, personne n'est prévenu : c'est bien pour des températures, pas pour des factures.

**Réessayer plus tard.** `basic_reject(tag, requeue=True)` fait revenir le message aussitôt : une boucle qui épuise le
processeur pendant que le service de la banque est arrêté. Pour attendre, il faut deux files et aucun programme :

```
 [ work ] --- rejeté ---> [ wait : message-ttl 60000, aucun consommateur ] --- expiré ---> [ work ]
```

Les messages morts de `work` vont dans `wait`, que personne ne lit. Ils y expirent, et les messages morts de `wait` retournent
dans `work`, par l'exchange par défaut avec la clé `work`.

Après un changement de politique, `list_queues` et les pages web peuvent montrer l'ancienne politique d'une file **quorum**
pendant quelques secondes. La file elle-même suit déjà la nouvelle.
""",
    "TLS and certificates": "TLS et certificats",
    """
On port 5672 the passwords and the messages are in clear. With TLS the port is 5671, and the addresses start with
`amqps://`. The settings are in `rabbitmq.conf`:

```
listeners.tcp = none
listeners.ssl.default = 5671
ssl_options.cacertfile = /etc/rabbitmq/tls/ca.crt
ssl_options.certfile = /etc/rabbitmq/tls/server.crt
ssl_options.keyfile = /etc/rabbitmq/tls/server.key
```

`listeners.tcp = none` closes the port in clear; without it, both are open. The broker runs as the user `rabbitmq`, which
must be able to read the three files, the key included.

**The client may have a certificate too.** With these two lines, whoever does not show one, signed by the authority of
`cacertfile`, is refused before any password:

```
ssl_options.verify = verify_peer
ssl_options.fail_if_no_peer_cert = true
```

`verify_peer` alone checks the certificates that are shown and accepts the clients that show none.

**A program can sign in with its certificate**, without a password that would lie in a file. The plugin
`rabbitmq_auth_mechanism_ssl` adds the mechanism `EXTERNAL`: the broker takes the name of the account from the
certificate.

```
auth_mechanisms.1 = PLAIN
auth_mechanisms.2 = EXTERNAL
ssl_cert_login_from = common_name
```

The list replaces the default one: keep `PLAIN` if people still sign in with a password. Without the last line the name
is the whole subject, `CN=sensor`. The account must exist and have its permissions; it needs no password. As
`rabbitmqctl add_user` asks for one, remove it after: `rabbitmqctl clear_password sensor`.

**The management pages** have settings of their own, and TLS moves them to port 15671:

```
management.ssl.port = 15671
management.ssl.cacertfile = ...
management.ssl.certfile = ...
management.ssl.keyfile = ...
```

`rabbitmq.conf` is read when the service starts. A mistake in it stops the broker; `/var/log/rabbitmq/rabbitmq-server.log`
names the line: `You've tried to set ssl_option.verify, but there is no setting with that name`, or
`ssl_options.keyfile invalid, file does not exist or cannot be read by the node`.
""": """
Sur le port 5672, les mots de passe et les messages passent en clair. Avec TLS, le port est 5671 et les adresses commencent
par `amqps://`. Les réglages sont dans `rabbitmq.conf` :

```
listeners.tcp = none
listeners.ssl.default = 5671
ssl_options.cacertfile = /etc/rabbitmq/tls/ca.crt
ssl_options.certfile = /etc/rabbitmq/tls/server.crt
ssl_options.keyfile = /etc/rabbitmq/tls/server.key
```

`listeners.tcp = none` ferme le port en clair ; sans cette ligne, les deux sont ouverts. Le broker tourne sous le compte
`rabbitmq`, qui doit pouvoir lire les trois fichiers, clé comprise.

**Le client peut avoir un certificat lui aussi.** Avec ces deux lignes, celui qui n'en présente pas un, signé par l'autorité
de `cacertfile`, est refusé avant tout mot de passe :

```
ssl_options.verify = verify_peer
ssl_options.fail_if_no_peer_cert = true
```

`verify_peer` seul vérifie les certificats présentés et accepte les clients qui n'en présentent aucun.

**Un programme peut se connecter avec son certificat**, sans mot de passe qui traînerait dans un fichier. Le plugin
`rabbitmq_auth_mechanism_ssl` ajoute le mécanisme `EXTERNAL` : le broker prend le nom du compte dans le certificat.

```
auth_mechanisms.1 = PLAIN
auth_mechanisms.2 = EXTERNAL
ssl_cert_login_from = common_name
```

Cette liste remplace celle par défaut : gardez `PLAIN` si des personnes se connectent encore avec un mot de passe. Sans la
dernière ligne, le nom est le sujet entier, `CN=sensor`. Le compte doit exister et avoir ses permissions ; il n'a pas besoin
de mot de passe. Comme `rabbitmqctl add_user` en demande un, retirez-le ensuite : `rabbitmqctl clear_password sensor`.

**Les pages de gestion** ont leurs propres réglages, et TLS les déplace sur le port 15671 :

```
management.ssl.port = 15671
management.ssl.cacertfile = ...
management.ssl.certfile = ...
management.ssl.keyfile = ...
```

`rabbitmq.conf` est lu au démarrage du service. Une erreur dans ce fichier arrête le broker ;
`/var/log/rabbitmq/rabbitmq-server.log` désigne la ligne :
`You've tried to set ssl_option.verify, but there is no setting with that name`, ou
`ssl_options.keyfile invalid, file does not exist or cannot be read by the node`.
""",
    "Several nodes: a cluster": "Plusieurs nœuds : un cluster",
    """
A broker on one machine stops with it. In a **cluster**, several **nodes** (`rabbit@HOST`) share the accounts, the
virtual hosts, the exchanges, the policies. A client connects to any of them and sees the same broker.

**The Erlang cookie** is a secret text in `/var/lib/rabbitmq/.erlang.cookie`. Two nodes with the same cookie trust each
other completely, and so does `rabbitmqctl` with a node: it is the key of the whole cluster. The file belongs to
`rabbitmq`, mode 400. Stop the broker before you change it.

A node joins like this, `rabbit@first` being a member already:

```
rabbitmqctl stop_app
rabbitmqctl join_cluster rabbit@first
rabbitmqctl start_app
rabbitmqctl cluster_status
```

`stop_app` stops RabbitMQ and leaves Erlang running. The node that joins **loses everything it had**. The nodes must find
each other by name.

**The messages are not shared.** A cluster copies the definitions, not the contents of a classic queue: it stays on its
node, and disappears with it until the node comes back. A **quorum** queue has a member on several nodes. One is the
**leader**; a message is confirmed when a **majority** has written it. With three members, one node can stop: another
leader is elected within seconds and nothing is lost. With two nodes out of three gone, the queue stops, and that is
deliberate.

This is why a cluster has three nodes, or five, and not two: with two, the loss of one takes the majority away.

A quorum queue gets its members when it is declared, on the nodes that are there. A node that joins later has none, until
`rabbitmq-queues grow rabbit@NODE all`.

**When the network is cut** each side may believe that the other is dead. `cluster_partition_handling` says what to do:
`ignore`, the default, lets both go on, with two different truths at the end; `pause_minority` stops the nodes that do
not see more than half of the cluster, and starts them again when the network is back. It goes in `rabbitmq.conf` on
**every** node.

A cluster is for one site. Between two sites, where the network is slow and often cut, use what follows.
""": """
Un broker sur une seule machine s'arrête avec elle. Dans un **cluster**, plusieurs **nœuds** (`rabbit@HÔTE`) partagent les
comptes, les hôtes virtuels, les exchanges, les politiques. Un client se connecte à n'importe lequel et voit le même broker.

**Le cookie Erlang** est un texte secret, dans `/var/lib/rabbitmq/.erlang.cookie`. Deux nœuds qui ont le même cookie se font
entièrement confiance, et `rabbitmqctl` fait de même avec un nœud : c'est la clé de tout le cluster. Le fichier appartient à
`rabbitmq`, mode 400. Arrêtez le broker avant de le changer.

Un nœud rejoint le cluster ainsi, `rabbit@first` en étant déjà membre :

```
rabbitmqctl stop_app
rabbitmqctl join_cluster rabbit@first
rabbitmqctl start_app
rabbitmqctl cluster_status
```

`stop_app` arrête RabbitMQ et laisse tourner Erlang. Le nœud qui rejoint **perd tout ce qu'il avait**. Les nœuds doivent se
trouver par leur nom.

**Les messages ne sont pas partagés.** Un cluster copie les définitions, pas le contenu d'une file classique : elle reste sur
son nœud, et disparaît avec lui jusqu'à ce qu'il revienne. Une file **quorum** a un membre sur plusieurs nœuds. L'un d'eux est
le **leader** ; un message est confirmé quand une **majorité** l'a écrit. Avec trois membres, un nœud peut s'arrêter : un autre
leader est élu en quelques secondes et rien n'est perdu. Quand deux nœuds sur trois ont disparu, la file s'arrête, et c'est
voulu.

C'est pourquoi un cluster a trois nœuds, ou cinq, et non deux : avec deux, la perte de l'un emporte la majorité.

Une file quorum reçoit ses membres à sa déclaration, sur les nœuds présents. Un nœud arrivé plus tard n'en a aucun, jusqu'à
`rabbitmq-queues grow rabbit@NŒUD all`.

**Quand le réseau est coupé**, chaque côté peut croire que l'autre est mort. `cluster_partition_handling` dit quoi faire :
`ignore`, la valeur par défaut, laisse les deux continuer, avec deux vérités différentes à la fin ; `pause_minority` arrête les
nœuds qui ne voient pas plus de la moitié du cluster, et les relance au retour du réseau. Ce réglage se met dans
`rabbitmq.conf` sur **chaque** nœud.

Un cluster est fait pour un seul site. Entre deux sites, où le réseau est lent et souvent coupé, utilisez ce qui suit.
""",
    "Two sites: the shovel": "Deux sites : le shovel",
    """
A **shovel** is a small client that runs inside a broker: it reads a queue, publishes elsewhere, and waits when the other
side does not answer. The sender talks to its own broker, always there; the shovel takes care of the distance.

It needs the plugins `rabbitmq_shovel` and, to see it in the pages, `rabbitmq_shovel_management`. A *dynamic* shovel is a
parameter of a virtual host, and survives a restart:

```
rabbitmqctl set_parameter -p demo shovel to-oslo '{
  "src-protocol": "amqp091", "src-uri": "amqp:///demo", "src-queue": "rain",
  "dest-protocol": "amqp091", "dest-uri": "amqp://bergen:aPassword@oslo.example.org/weather", "dest-queue": "rain-bergen",
  "ack-mode": "on-confirm"}'
```

- `amqp:///demo` is "this broker, virtual host `demo`". After the host, the path is the virtual host; without a path it
  is `/`, and the shovel then works in the wrong virtual host without a word.
- In an address, some characters of a password must be written with their code: `@` is `%40`, `/` is `%2F`, `:` is `%3A`.
- `ack-mode`: `on-confirm` (the default) removes a message here when the other broker has confirmed it. `on-publish` and
  `no-ack` are faster and lose messages when the link is cut.
- `reconnect-delay`: how many seconds between two attempts.

The state of the shovels is in the pages (*Admin*, *Shovel Status*) and in the API:
`curl -s -u USER:PASSWORD http://localhost:15672/api/shovels`. The command `rabbitmqctl shovel_status` of the documentation
is not found by the `rabbitmqctl` of Debian.

**Federation**, another plugin, links exchanges or queues of several brokers and moves only what somebody asks for on the
other side.
""": """
Un **shovel** (« pelle ») est un petit client qui tourne dans un broker : il lit une file, publie ailleurs, et attend quand
l'autre côté ne répond pas. L'émetteur parle à son propre broker, toujours là ; le shovel s'occupe de la distance.

Il lui faut les plugins `rabbitmq_shovel` et, pour le voir dans les pages, `rabbitmq_shovel_management`. Un shovel *dynamique*
est un paramètre d'un hôte virtuel, et survit à un redémarrage :

```
rabbitmqctl set_parameter -p demo shovel to-oslo '{
  "src-protocol": "amqp091", "src-uri": "amqp:///demo", "src-queue": "rain",
  "dest-protocol": "amqp091", "dest-uri": "amqp://bergen:aPassword@oslo.example.org/weather", "dest-queue": "rain-bergen",
  "ack-mode": "on-confirm"}'
```

- `amqp:///demo` veut dire « ce broker, hôte virtuel `demo` ». Après l'hôte, le chemin est l'hôte virtuel ; sans chemin, c'est
  `/`, et le shovel travaille alors dans le mauvais hôte virtuel sans rien dire.
- Dans une adresse, certains caractères d'un mot de passe s'écrivent avec leur code : `@` est `%40`, `/` est `%2F`, `:` est
  `%3A`.
- `ack-mode` : `on-confirm` (par défaut) retire un message ici quand l'autre broker l'a confirmé. `on-publish` et `no-ack` sont
  plus rapides et perdent des messages quand le lien est coupé.
- `reconnect-delay` : le nombre de secondes entre deux tentatives.

L'état des shovels est dans les pages (*Admin*, *Shovel Status*) et dans l'API :
`curl -s -u COMPTE:MOTDEPASSE http://localhost:15672/api/shovels`. La commande `rabbitmqctl shovel_status` de la documentation
est inconnue du `rabbitmqctl` de Debian.

La **fédération**, un autre plugin, relie des exchanges ou des files de plusieurs brokers et ne transporte que ce que
quelqu'un demande de l'autre côté.
""",
    "Finding a fault": "Trouver une panne",
    """
Follow the message: does it leave the sender, does it reach the queue, does somebody take it, is it acknowledged?

| what you see | look at |
|---|---|
| the sender waits and gets no answer | an **alarm**: `rabbitmq-diagnostics check_local_alarms`, connections in state `blocked` |
| the sender is refused (`basic.nack`) | the limit of the queue: `rabbitmqctl list_policies -p VHOST` |
| the program is refused | its message (section @@ref:accounts@@), the log of the broker, `list_permissions` |
| the sender is confirmed and the queue stays empty | the bindings, compared with the routing key; then the policy of the queue |
| messages *ready*, no consumer | the program does not run, or reads another queue |
| messages *unacknowledged*, for a long time | a consumer that never acknowledges |
| the program stops and starts without end | a message it cannot read, at the head of the queue |

```
rabbitmqctl list_queues -p VHOST name messages_ready messages_unacknowledged consumers policy
rabbitmqctl list_consumers -p VHOST
rabbitmqctl list_connections user peer_host peer_port state
rabbitmqctl list_bindings -p VHOST
rabbitmqctl list_policies -p VHOST
```

**Alarms.** When the memory of the broker goes above `vm_memory_high_watermark` (60 % of the memory of the machine by
default) or the free disk space below `disk_free_limit` (50 MB by default), RabbitMQ **blocks the connections that
publish**. There is no error: the senders wait. The connections that only read go on, which lets the queues empty.
`rabbitmqctl status` gives the limits and the present values.

A queue can have a **single active consumer** (argument `x-single-active-consumer`): the first consumer gets everything,
the others wait until it leaves. `list_consumers` says in its column `active` who has the queue.
""": """
Suivez le message : quitte-t-il l'émetteur, atteint-il la file, quelqu'un le prend-il, est-il acquitté ?

| ce que vous voyez | regardez |
|---|---|
| l'émetteur attend et ne reçoit pas de réponse | une **alarme** : `rabbitmq-diagnostics check_local_alarms`, des connexions dans l'état `blocked` |
| l'émetteur est refusé (`basic.nack`) | la limite de la file : `rabbitmqctl list_policies -p VHOST` |
| le programme est refusé | son message (section @@ref:accounts@@), le journal du broker, `list_permissions` |
| l'émetteur est confirmé et la file reste vide | les liaisons, comparées à la clé de routage ; puis la politique de la file |
| des messages *ready*, aucun consommateur | le programme ne tourne pas, ou lit une autre file |
| des messages *unacknowledged*, depuis longtemps | un consommateur qui n'acquitte jamais |
| le programme s'arrête et redémarre sans fin | un message qu'il ne sait pas lire, en tête de la file |

```
rabbitmqctl list_queues -p VHOST name messages_ready messages_unacknowledged consumers policy
rabbitmqctl list_consumers -p VHOST
rabbitmqctl list_connections user peer_host peer_port state
rabbitmqctl list_bindings -p VHOST
rabbitmqctl list_policies -p VHOST
```

**Les alarmes.** Quand la mémoire du broker dépasse `vm_memory_high_watermark` (60 % de la mémoire de la machine par défaut) ou
que l'espace libre du disque passe sous `disk_free_limit` (50 Mo par défaut), RabbitMQ **bloque les connexions qui publient**.
Il n'y a pas d'erreur : les émetteurs attendent. Les connexions qui ne font que lire continuent, ce qui laisse les files se
vider. `rabbitmqctl status` donne les limites et les valeurs actuelles.

Une file peut avoir un **consommateur actif unique** (argument `x-single-active-consumer`) : le premier consommateur reçoit
tout, les autres attendent son départ. `list_consumers` dit dans sa colonne `active` à qui est la file.
""",
    "Part 1: solution (the broker of mq1, its accounts, its objects)": "Partie 1 : solution (le broker de mq1, ses comptes, ses objets)",
    "Part 2: solution (the exchanges, the queues and the bindings)": "Partie 2 : solution (les exchanges, les files et les liaisons)",
    "Part 3: solution (the two programs)": "Partie 3 : solution (les deux programmes)",
    "Part 4: solution (the policies)": "Partie 4 : solution (les politiques)",
    "Part 5: solution (TLS on mq5)": "Partie 5 : solution (TLS sur mq5)",
    "Part 6: solution (the cluster and its quorum queue)": "Partie 6 : solution (le cluster et sa file quorum)",
    "Part 7: solution (the four tickets)": "Partie 7 : solution (les quatre tickets)",
    "Bonus: solution (the shovel of branch)": "Bonus : solution (le shovel de branch)",
    "Every part and the bonus.": "Toutes les parties et le bonus.",
    "`{file}`: `disk_free_limit` is {wrong}, more than any disk; the broker blocks whoever publishes": "`{file}` : `disk_free_limit` vaut {wrong}, plus que n'importe quel disque ; le broker bloque tous ceux qui publient",
    "`{file}`: `vm_memory_high_watermark` is {wrong}, less than the broker uses at rest; it blocks "
                     "whoever publishes": "`{file}` : `vm_memory_high_watermark` vaut {wrong}, moins que ce que le broker utilise au repos ; il bloque tous ceux qui publient",
    "the policy `orders` keeps 5 messages at most in place of {right}, and the queue refuses the next ones": "la politique `orders` garde au plus 5 messages au lieu de {right}, et la file refuse les suivants",
    "the account `{app}` may read `{app}.input`, and the queue is `{queue}`": "le compte `{app}` a le droit de lire `{app}.input`, et la file est `{queue}`",
    "the account `{app}` has no permission in the virtual host `{vhost}`": "le compte `{app}` n'a aucune permission dans l'hôte virtuel `{vhost}`",
    "the account `{app}` has another password in the broker": "le compte `{app}` a un autre mot de passe dans le broker",
    "the binding of `{queue}` is `invoice.*`, and the keys have three words": "la liaison de `{queue}` est `invoice.*`, et les clés ont trois mots",
    "the policy `keep` has `message-ttl` 7: seven milliseconds, not seven days": "la politique `keep` a un `message-ttl` de 7 : sept millisecondes, pas sept jours",
    "the policy `keep` has `max-length-bytes` 20: twenty bytes, less than one message": "la politique `keep` a un `max-length-bytes` de 20 : vingt octets, moins qu'un message",
    "the first message of `{queue}` is not JSON: the program stops on it, again and again": "le premier message de `{queue}` n'est pas du JSON : le programme s'arrête dessus, encore et encore",
    "the service `{unit}` of last year is still there: it is the single active consumer of `{queue}` and "
                    "acknowledges nothing": "le service `{unit}` de l'an dernier est toujours là : il est le consommateur actif unique de `{queue}` et n'acquitte rien",
    "the program reads `{other}`, the queue of last year": "le programme lit `{other}`, la file de l'an dernier",
    "RabbitMQ: this session": "RabbitMQ : cette séance",
    """
The company `{domain}`, on the network `{net}`. Every machine knows the others by name.

| machine | address | role |
|---|---|---|
| `dev` | {dev} | your workstation: `rabbitmqadmin`, Firefox (`firefox http://hub:15672/ &`). Parts 2 and 4 |
| `hub` | {hub} | the **broker of the company**. It works; you have no terminal on it. You use it from the other machines |
| `mq1` | {mq1} | a broker installed and never started (part 1) |
| `worker` | {worker} | the machine of your two programs (part 3) |
| `mq5` | {mq5} | a broker without TLS (part 5) |
| `node1`, `node2`, `node3` | {node1}, {node2}, {node3} | three separate brokers (part 6) |
| `mq7`, `mq8` | {mq7}, {mq8} | two brokers and their applications, with faults (part 7) |
| `branch` | {branch} | the broker of another site (bonus) |

**Your administrator account** on `mq5`, `node1`, `node2`, `node3`, `mq7`, `mq8` and `branch`: `{operator}`, password
`{password}`. The evaluation uses it too: keep it as it is. The accounts for `hub` are in the questions.

**How to work.**

- The names and the values given in the questions are **imposed**. The parts are independent: do them in any order; a part
  done gives all its points.
- The pages of a broker are at `http://MACHINE:15672/`, from Firefox on `dev`. To change account, sign out, or open a
  private window (`firefox --private-window &`).
- On `node1`, `mq7`, `mq8` and `branch`, `rabbitmqadmin` already knows your account and the virtual host:
  `rabbitmqadmin list queues` is enough.
- The commands `rabbitmqctl` and `rabbitmq-plugins` are typed on the machine of the broker, as root.

**What the evaluation does.** A client that you do not see signs in with the accounts, sends marked messages and looks
where they end up. It takes its own messages away and puts the others back, except in part 4, whose queues it empties. On
`worker` it runs your two programs with queues of its own. It never stops a broker.
""": """
L'entreprise `{domain}`, sur le réseau `{net}`. Chaque machine connaît les autres par leur nom.

| machine | adresse | rôle |
|---|---|---|
| `dev` | {dev} | votre poste de travail : `rabbitmqadmin`, Firefox (`firefox http://hub:15672/ &`). Parties 2 et 4 |
| `hub` | {hub} | le **broker de l'entreprise**. Il fonctionne ; vous n'y avez pas de terminal. Vous l'utilisez depuis les autres machines |
| `mq1` | {mq1} | un broker installé et jamais démarré (partie 1) |
| `worker` | {worker} | la machine de vos deux programmes (partie 3) |
| `mq5` | {mq5} | un broker sans TLS (partie 5) |
| `node1`, `node2`, `node3` | {node1}, {node2}, {node3} | trois brokers séparés (partie 6) |
| `mq7`, `mq8` | {mq7}, {mq8} | deux brokers et leurs applications, avec des pannes (partie 7) |
| `branch` | {branch} | le broker d'un autre site (bonus) |

**Votre compte d'administrateur** sur `mq5`, `node1`, `node2`, `node3`, `mq7`, `mq8` et `branch` : `{operator}`, mot de passe
`{password}`. L'évaluation l'utilise aussi : laissez-le tel quel. Les comptes de `hub` sont dans les questions.

**Comment travailler.**

- Les noms et les valeurs donnés dans les questions sont **imposés**. Les parties sont indépendantes : faites-les dans l'ordre
  que vous voulez ; une partie faite donne tous ses points.
- Les pages d'un broker sont à l'adresse `http://MACHINE:15672/`, depuis Firefox sur `dev`. Pour changer de compte,
  déconnectez-vous, ou ouvrez une fenêtre privée (`firefox --private-window &`).
- Sur `node1`, `mq7`, `mq8` et `branch`, `rabbitmqadmin` connaît déjà votre compte et l'hôte virtuel :
  `rabbitmqadmin list queues` suffit.
- Les commandes `rabbitmqctl` et `rabbitmq-plugins` se tapent sur la machine du broker, en root.

**Ce que fait l'évaluation.** Un client que vous ne voyez pas se connecte avec les comptes, envoie des messages marqués et
regarde où ils arrivent. Il retire ses propres messages et remet les autres, sauf dans la partie 4, dont il vide les files. Sur
`worker`, il lance vos deux programmes avec des files à lui. Il n'arrête jamais un broker.
""",
    """
**For the instructor.** Every question ends with its solution, a script to run on the machine it names. `final` applies
every part and the bonus (100 + 6); `solve_part1` to `solve_part7` and `solve_bonus` apply one part each. The hidden machine
`probe` is the client of the evaluation; its report is one JSON document (`sre cat --tests` on an archive). The faults of
part 7:

- {orders};
- {access};
- {lost};
- {stuck}.
""": """
**Pour l'enseignant.** Chaque question se termine par sa solution, un script à lancer sur la machine indiquée. `final` applique
toutes les parties et le bonus (100 + 6) ; `solve_part1` à `solve_part7` et `solve_bonus` appliquent chacun une partie. La
machine cachée `probe` est le client de l'évaluation ; son compte rendu est un document JSON (`sre cat --tests` sur une
archive). Les pannes de la partie 7 :

- {orders} ;
- {access} ;
- {lost} ;
- {stuck}.
""",
    "Part 1 — A broker in service": "Partie 1 — Un broker en service",
    "A broker and its accounts": "Un broker et ses comptes",
    """
Sections @@ref:debian@@ and @@ref:accounts@@. On `mq1`, RabbitMQ is installed and has never been started.

1. Start the broker; it must also start with the machine. Its management pages must answer on port 15672.
2. Create the virtual host `{vhost}` and four accounts:

| account | password | role | in `{vhost}` |
|---|---|---|---|
| `{admin}` | `{admin_password}` | administrator | everything |
| `{monitor}` | `{monitor_password}` | sees the nodes and the connections in the pages, not the accounts | nothing |
| `{producer}` | `{producer_password}` | an application | publishes to the exchange `{exchange}`, nothing else |
| `{consumer}` | `{consumer_password}` | an application | reads the queue `{queue}`, nothing else |

3. In `{vhost}`, create the `direct` exchange `{exchange}` and the durable queue `{queue}`. The messages published with the
   key `{key}` go to this queue.
4. Remove the account `guest`.
""": """
Sections @@ref:debian@@ et @@ref:accounts@@. Sur `mq1`, RabbitMQ est installé et n'a jamais été démarré.

1. Démarrez le broker ; il doit aussi démarrer avec la machine. Ses pages de gestion doivent répondre sur le port 15672.
2. Créez l'hôte virtuel `{vhost}` et quatre comptes :

| compte | mot de passe | rôle | dans `{vhost}` |
|---|---|---|---|
| `{admin}` | `{admin_password}` | administrateur | tout |
| `{monitor}` | `{monitor_password}` | voit les nœuds et les connexions dans les pages, pas les comptes | rien |
| `{producer}` | `{producer_password}` | une application | publie vers l'exchange `{exchange}`, rien d'autre |
| `{consumer}` | `{consumer_password}` | une application | lit la file `{queue}`, rien d'autre |

3. Dans `{vhost}`, créez l'exchange `direct` `{exchange}` et la file durable `{queue}`. Les messages publiés avec la clé
   `{key}` vont dans cette file.
4. Supprimez le compte `guest`.
""",
    """
**Hint 1.** Section @@ref:debian@@ has the service, the plugins and the commands `rabbitmqadmin declare`. Section
@@ref:accounts@@ has the virtual hosts, the tags and the three permissions, in their order.
""": """
**Indice 1.** La section @@ref:debian@@ présente le service, les plugins et les commandes `rabbitmqadmin declare`. La section
@@ref:accounts@@ présente les hôtes virtuels, les tags et les trois permissions, dans leur ordre.
""",
    """
**Hint 2.**

- `systemctl enable --now` does the two halves of the first line.
- The tag of each account decides what it sees in the pages; an application needs no tag. Compare `monitoring` and
  `administrator` in the course.
- In `set_permissions`, a permission that allows nothing is `'^$'`. Anchor the names: `'^name$'`.
- `rabbitmqadmin` signs in with an account of the broker: create `{admin}` first, then use `-u`, `-p` and `-V`.
- Check: `rabbitmqctl list_permissions -p {vhost}`, `rabbitmqctl list_users`, then publish as `{producer}` in the pages or with
  `rabbitmqadmin`. An account without a tag is refused by the pages and by `rabbitmqadmin`: this is normal for an
  application.
""": """
**Indice 2.**

- `systemctl enable --now` fait les deux moitiés de la première ligne.
- Le tag de chaque compte décide de ce qu'il voit dans les pages ; une application n'a pas besoin de tag. Comparez
  `monitoring` et `administrator` dans le cours.
- Dans `set_permissions`, une permission qui n'autorise rien s'écrit `'^$'`. Ancrez les noms : `'^nom$'`.
- `rabbitmqadmin` se connecte avec un compte du broker : créez d'abord `{admin}`, puis utilisez `-u`, `-p` et `-V`.
- Vérifiez : `rabbitmqctl list_permissions -p {vhost}`, `rabbitmqctl list_users`, puis publiez sous le nom de `{producer}` dans
  les pages ou avec `rabbitmqadmin`. Un compte sans tag est refusé par les pages et par `rabbitmqadmin` : c'est normal pour une
  application.
""",
    """
**Hint 3.** On `mq1`:

```
{code}
```
""": """
**Indice 3.** Sur `mq1` :

```
{code}
```
""",
    """
**Solution.** On `mq1`:
{code}
The client of the evaluation publishes as `{producer}`, reads as `{consumer}`, then tries what each must not do: create a
queue, read or publish elsewhere.
""": """
**Solution.** Sur `mq1` :
{code}
Le client de l'évaluation publie sous le nom de `{producer}`, lit sous le nom de `{consumer}`, puis essaie ce que chacun ne doit
pas pouvoir faire : créer une file, lire ou publier ailleurs.
""",
    "the broker runs, and starts with the machine": "le broker tourne, et démarre avec la machine",
    "the pages answer; the administrator has every right in the virtual host": "les pages répondent ; l'administrateur a tous les droits dans l'hôte virtuel",
    "the monitoring account sees the state of the broker, and nothing else": "le compte de supervision voit l'état du broker, et rien d'autre",
    "a message of the producer reaches the consumer": "un message du producteur arrive au consommateur",
    "the two applications can do nothing else": "les deux applications ne peuvent rien faire d'autre",
    "the account guest is gone": "le compte guest a disparu",
    "Part 2 — Who receives what": "Partie 2 — Qui reçoit quoi",
    "Exchanges, queues and bindings": "Exchanges, files et liaisons",
    """
Sections @@ref:model@@ and @@ref:debian@@. The agencies of the company tell everything they do to the broker `hub`, in the
virtual host `{vhost}`. The routing key of an event is `CITY.SERVICE.LEVEL`, for example `{city}.{service}.{good}` or
`{other}.{service}.{bad}`. Your account there: `{user}`, password `{password}`, with every right in `{vhost}`. On `dev`,
`rabbitmqadmin -N routing` uses this account.

Create the `topic` exchange `{exchange}`, the `fanout` exchange `{fanout}`, and these queues. Everything is durable. Each queue
must receive exactly what the table says.

| queue | receives |
|---|---|
| `{city_queue}` | every event of {city} |
| `{bad_queue}` | every event of level `{bad}`, whatever the city and the service |
| `{pair_queue}` | the events of the service `{service}`, of every level, for {second} and {third} only |
| `{screen}`, `{mail}` | everything published to `{fanout}`: each queue gets its copy |
| `{lost_queue}` | the events of `{exchange}` that no other queue wants |

For the last line, use an alternate exchange named `{alternate}`: an event must never disappear because nobody thought of it.
""": """
Sections @@ref:model@@ et @@ref:debian@@. Les agences de l'entreprise racontent tout ce qu'elles font au broker `hub`, dans
l'hôte virtuel `{vhost}`. La clé de routage d'un événement est `VILLE.SERVICE.NIVEAU`, par exemple `{city}.{service}.{good}` ou
`{other}.{service}.{bad}`. Votre compte y est `{user}`, mot de passe `{password}`, avec tous les droits dans `{vhost}`. Sur
`dev`, `rabbitmqadmin -N routing` utilise ce compte.

Créez l'exchange `topic` `{exchange}`, l'exchange `fanout` `{fanout}`, et ces files. Tout est durable. Chaque file doit recevoir
exactement ce que dit le tableau.

| file | reçoit |
|---|---|
| `{city_queue}` | tous les événements de {city} |
| `{bad_queue}` | tous les événements de niveau `{bad}`, quels que soient la ville et le service |
| `{pair_queue}` | les événements du service `{service}`, de tous les niveaux, pour {second} et {third} seulement |
| `{screen}`, `{mail}` | tout ce qui est publié vers `{fanout}` : chaque file reçoit sa copie |
| `{lost_queue}` | les événements de `{exchange}` dont aucune autre file ne veut |

Pour la dernière ligne, utilisez un exchange de secours (*alternate exchange*) nommé `{alternate}` : un événement ne doit jamais
disparaître parce que personne n'y a pensé.
""",
    """
**Hint 1.** The patterns of a `topic` exchange and the alternate exchange are in section @@ref:model@@, the three commands
`declare exchange`, `declare queue` and `declare binding` in section @@ref:debian@@.
""": """
**Indice 1.** Les motifs d'un exchange `topic` et l'exchange de secours sont dans la section @@ref:model@@, les trois commandes
`declare exchange`, `declare queue` et `declare binding` dans la section @@ref:debian@@.
""",
    """
**Hint 2.**

- `{pair_queue}` needs two bindings: a pattern has no "or".
- The alternate exchange is an **argument** of `{exchange}`, given when it is declared:
  `arguments='{{"alternate-exchange": "..."}}'`. If `{exchange}` exists already without it, delete it and declare it again; its
  bindings go with it.
- An alternate exchange passes on the message with its routing key: its type must accept any key.
- Publish one event per line of the table, then look at the queues:
  `rabbitmqadmin -N routing publish exchange={exchange} routing_key=... payload=test`, then
  `rabbitmqadmin -N routing get queue=... count=10`. The column `messages` of the lists is a few seconds late.
- One binding too wide gives a message too many: remove it with `rabbitmqadmin -N routing delete binding source={exchange}
  destination_type=queue destination=QUEUE properties_key='PATTERN'`.
""": """
**Indice 2.**

- `{pair_queue}` a besoin de deux liaisons : un motif ne sait pas dire « ou ».
- L'exchange de secours est un **argument** de `{exchange}`, donné à sa déclaration :
  `arguments='{{"alternate-exchange": "..."}}'`. Si `{exchange}` existe déjà sans lui, supprimez-le et déclarez-le de nouveau ;
  ses liaisons partent avec lui.
- Un exchange de secours transmet le message avec sa clé de routage : son type doit accepter n'importe quelle clé.
- Publiez un événement par ligne du tableau, puis regardez les files :
  `rabbitmqadmin -N routing publish exchange={exchange} routing_key=... payload=test`, puis
  `rabbitmqadmin -N routing get queue=... count=10`. La colonne `messages` des listes a quelques secondes de retard.
- Une liaison trop large donne un message de trop : retirez-la avec `rabbitmqadmin -N routing delete binding source={exchange}
  destination_type=queue destination=QUEUE properties_key='MOTIF'`.
""",
    """
**Hint 3.** On `dev`:

```
{code}
```
""": """
**Indice 3.** Sur `dev` :

```
{code}
```
""",
    """
**Solution.** On `dev`:
{code}
The evaluation publishes nine events and one announcement, each marked, and compares what each queue received.
""": """
**Solution.** Sur `dev` :
{code}
L'évaluation publie neuf événements et une annonce, tous marqués, et compare ce que chaque file a reçu.
""",
    "every event of one city": "tous les événements d'une ville",
    "every event of one level": "tous les événements d'un niveau",
    "the events of one service, for two cities": "les événements d'un service, pour deux villes",
    "each of the two queues gets its copy of the announcements": "chacune des deux files reçoit sa copie des annonces",
    "the events that nobody wants are kept": "les événements dont personne ne veut sont gardés",
    "everything survives a restart of the broker": "tout survit à un redémarrage du broker",
    "Part 3 — Two programs that lose nothing": "Partie 3 — Deux programmes qui ne perdent rien",
    "A sender and a worker": "Un émetteur et un worker",
    """
Section @@ref:programs@@. On `worker`, in `{dir}`, a team wants to give slow jobs to a queue of `hub`. A job is a JSON
text, `{{"id": "report", "source": "/path/of/a/file"}}`; doing it means counting the lines and the words of the file. The
connection (`connect()`) and the work (`do_job()`) are written, in `jobs.py`: read it, do not change it. **Complete the
two programs**, about ten lines each.

`worker.py QUEUE DIRECTORY` does the jobs of the queue, for ever:

- it declares the queue, which survives a restart of the broker;
- if a worker is killed in the middle of a job, another worker does this job again;
- a worker takes **one job at a time**: the others stay in the queue for whoever is free;
- a message that is not a job is rejected and does not come back; the worker goes on with the next one.

`submit.py QUEUE FILE` sends the job written in the file:

- the job survives a restart of the broker;
- exit status 0 only when the broker has answered for the job. If the queue does not exist, or refuses the job, the exit
  status is not 0. This program does not create the queue.

The account of `broker.ini` has every right in the virtual host `{vhost}`, and opens the pages of `hub` (`{user}`, password
`{password}`). There, the rejected messages arrive in the queue `{rejected}`, and every queue whose name starts with
`{closed}` refuses all messages.

**Try it**, with two terminals on `worker`:

1. `./worker.py {queue} results` in one, `./submit.py {queue} examples/report.json` in the other;
2. `./submit.py {queue} examples/late.json`: this job waits for a file that is not there yet. Kill the worker in the
   middle (`Ctrl-C`), start it again: it gets the job back. Then `echo hello > examples/late.txt`;
3. `./submit.py {queue} examples/bad.json`, then `./submit.py nowhere examples/report.json; echo $?`, and the same with
   the queue `{closed}`, after you have created it in the pages.
""": """
Section @@ref:programs@@. Sur `worker`, dans `{dir}`, une équipe veut confier des tâches lentes à une file de `hub`. Une tâche
est un texte JSON, `{{"id": "report", "source": "/chemin/d/un/fichier"}}` ; la faire consiste à compter les lignes et les mots
du fichier. La connexion (`connect()`) et le travail (`do_job()`) sont écrits, dans `jobs.py` : lisez-le, ne le changez pas.
**Complétez les deux programmes**, une dizaine de lignes chacun.

`worker.py QUEUE DIRECTORY` fait les tâches de la file, sans fin :

- il déclare la file, qui survit à un redémarrage du broker ;
- si un worker est tué au milieu d'une tâche, un autre worker refait cette tâche ;
- un worker prend **une tâche à la fois** : les autres restent dans la file pour celui qui est libre ;
- un message qui n'est pas une tâche est rejeté et ne revient pas ; le worker continue avec le suivant.

`submit.py QUEUE FILE` envoie la tâche écrite dans le fichier :

- la tâche survit à un redémarrage du broker ;
- le code de retour est 0 seulement quand le broker a pris la tâche en charge. Si la file n'existe pas, ou refuse la tâche, le code
  de retour n'est pas 0. Ce programme ne crée pas la file.

Le compte de `broker.ini` a tous les droits dans l'hôte virtuel `{vhost}`, et ouvre les pages de `hub` (`{user}`, mot de passe
`{password}`). Là, les messages rejetés arrivent dans la file `{rejected}`, et toute file dont le nom commence par `{closed}`
refuse tous les messages.

**Essayez**, avec deux terminaux sur `worker` :

1. `./worker.py {queue} results` dans l'un, `./submit.py {queue} examples/report.json` dans l'autre ;
2. `./submit.py {queue} examples/late.json` : cette tâche attend un fichier qui n'est pas encore là. Tuez le worker en plein
   milieu (`Ctrl-C`), relancez-le : la tâche lui revient. Puis `echo hello > examples/late.txt` ;
3. `./submit.py {queue} examples/bad.json`, puis `./submit.py nowhere examples/report.json; echo $?`, et la même chose avec la
   file `{closed}`, après l'avoir créée dans les pages.
""",
    """
**Hint 1.** Section @@ref:programs@@: its two short programs are the starting point, then each of its four numbered
paragraphs gives one or two lines. The comments of the two files name the steps, in their order.
""": """
**Indice 1.** Section @@ref:programs@@ : ses deux petits programmes sont le point de départ, puis chacun de ses quatre
paragraphes numérotés donne une ou deux lignes. Les commentaires des deux fichiers nomment les étapes, dans leur ordre.
""",
    """
**Hint 2.**

- The acknowledgement comes **after** `do_job()`, on the same channel, with `method.delivery_tag`. An acknowledgement
  before the work, or `auto_ack=True`, loses the job of a worker that is killed.
- Put `do_job()` in a `try`: `BadJob` leads to the rejection, and nothing else does. Never acknowledge and reject the same
  message: the broker closes the channel (`PRECONDITION_FAILED - unknown delivery tag`).
- `basic_qos` comes before `basic_consume`; after it, the limit does not apply to the consumer.
- In `submit.py`, the default exchange is `""` and the routing key is the name of the queue. The two exceptions come only if
  you have called `confirm_delivery()`, and `UnroutableError` only with `mandatory=True`.
- An exception that nobody catches also gives an exit status of 1.
- In the pages of `hub`, a job that is being done is *Unacked* and the others are *Ready*: with one worker and three jobs you
  must read 1 and 2.
""": """
**Indice 2.**

- L'acquittement vient **après** `do_job()`, sur le même canal, avec `method.delivery_tag`. Un acquittement avant le travail,
  ou `auto_ack=True`, perd la tâche d'un worker que l'on tue.
- Mettez `do_job()` dans un `try` : `BadJob` mène au rejet, et rien d'autre n'y mène. N'acquittez et ne rejetez jamais le même
  message : le broker ferme le canal (`PRECONDITION_FAILED - unknown delivery tag`).
- `basic_qos` vient avant `basic_consume` ; après, la limite ne s'applique pas au consommateur.
- Dans `submit.py`, l'exchange par défaut est `""` et la clé de routage est le nom de la file. Les deux exceptions n'arrivent
  que si vous avez appelé `confirm_delivery()`, et `UnroutableError` seulement avec `mandatory=True`.
- Une exception que personne n'intercepte donne aussi un code de retour de 1.
- Dans les pages de `hub`, une tâche en cours est *Unacked* et les autres sont *Ready* : avec un worker et trois tâches, vous
  devez lire 1 et 2.
""",
    """
**Hint 3.** The heart of `worker.py`:

```
channel.queue_declare(queue, durable=True)
channel.basic_qos(prefetch_count=1)

def on_message(channel, method, properties, body):
    try:
        do_job(body, directory)
    except BadJob:
        channel.basic_reject(method.delivery_tag, requeue=False)
    else:
        channel.basic_ack(method.delivery_tag)

channel.basic_consume(queue, on_message)
channel.start_consuming()
```

and of `submit.py`:

```
channel.confirm_delivery()
try:
    channel.basic_publish("", queue, body, pika.BasicProperties(delivery_mode=2), mandatory=True)
except (UnroutableError, NackError) as error:
    sys.exit(f"not sent: {error!r}")
```

The line `sys.exit(... "to be written")` goes away.
""": """
**Indice 3.** Le cœur de `worker.py` :

```
channel.queue_declare(queue, durable=True)
channel.basic_qos(prefetch_count=1)

def on_message(channel, method, properties, body):
    try:
        do_job(body, directory)
    except BadJob:
        channel.basic_reject(method.delivery_tag, requeue=False)
    else:
        channel.basic_ack(method.delivery_tag)

channel.basic_consume(queue, on_message)
channel.start_consuming()
```

et celui de `submit.py` :

```
channel.confirm_delivery()
try:
    channel.basic_publish("", queue, body, pika.BasicProperties(delivery_mode=2), mandatory=True)
except (UnroutableError, NackError) as error:
    sys.exit(f"not sent: {error!r}")
```

La ligne `sys.exit(... "to be written")` disparaît.
""",
    """
**Solution.** `{worker}`:
{worker_code}
`{submit}`:
{submit_code}
The evaluation starts a worker, gives it a job that waits for its file, then two short ones; starts a second worker, which
must do the two short ones; kills the first; and expects the long job from the second. Then it sends two messages that are not
jobs and one that is.
""": """
**Solution.** `{worker}` :
{worker_code}
`{submit}` :
{submit_code}
L'évaluation lance un worker, lui donne une tâche qui attend son fichier, puis deux courtes ; lance un deuxième worker, qui doit
faire les deux courtes ; tue le premier ; et attend la longue tâche du deuxième. Elle envoie ensuite deux messages qui ne sont
pas des tâches et un qui en est une.
""",
    "the worker does the jobs, and the queue is empty at the end": "le worker fait les tâches, et la file est vide à la fin",
    "the job of a worker that was killed is done by another": "la tâche d'un worker tué est faite par un autre",
    "one job at a time: a second worker does the jobs that wait": "une tâche à la fois : un deuxième worker fait les tâches qui attendent",
    "a message that is not a job is rejected, and the worker goes on": "un message qui n'est pas une tâche est rejeté, et le worker continue",
    "the queue and the jobs survive a restart of the broker": "la file et les tâches survivent à un redémarrage du broker",
    "the sender says when its job was not taken": "l'émetteur dit quand sa tâche n'a pas été prise",
    "Part 4 — Messages that fail": "Partie 4 — Les messages qui échouent",
    "Six queues and their policies": "Six files et leurs politiques",
    """
Section @@ref:failures@@. In the virtual host `{vhost}` of `hub`, the applications have created their queues, and nobody has
thought of what goes wrong. You may not touch the queues, the exchange nor the programs: **policies only**. Your account:
`{user}`, password `{password}`, with the tag `policymaker`. On `dev`, `rabbitmqadmin -N failures` uses it.

| queue | what must happen |
|---|---|
| `{limit}` (quorum) | a message that comes back is delivered {deliveries} times in all; then it goes to `{limit_dead}` |
| `{expiry}` | a message that nobody has taken after {ttl} s goes to `{expiry_dead}` |
| `{retry}` | a rejected message comes back in `{retry}` after {delay} s, as often as needed. It waits in `{retry_wait}` |
| `{newest}` | keeps the {newest_max} **newest** messages |
| `{refusing}` | holds {refusing_max} messages; the next ones are **refused**, and the sender knows it |

The `direct` exchange `{exchange}` is there for the failed messages. It is bound to `{limit_dead}`, `{expiry_dead}` and
`{retry_wait}`: look at the keys of its bindings.

The company already has a policy, `{company}`: no queue of this virtual host holds more than {company_max} messages. It must
remain, and this limit must still be true for **every** queue when you have finished.

The evaluation empties these queues before it tests them: put nothing there that you want to keep.
""": """
Section @@ref:failures@@. Dans l'hôte virtuel `{vhost}` de `hub`, les applications ont créé leurs files, et personne n'a pensé à
ce qui peut mal tourner. Vous ne devez toucher ni aux files, ni à l'exchange, ni aux programmes : **des politiques seulement**.
Votre compte : `{user}`, mot de passe `{password}`, avec le tag `policymaker`. Sur `dev`, `rabbitmqadmin -N failures` l'utilise.

| file | ce qui doit se passer |
|---|---|
| `{limit}` (quorum) | un message qui revient est livré {deliveries} fois en tout ; ensuite il va dans `{limit_dead}` |
| `{expiry}` | un message que personne n'a pris au bout de {ttl} s va dans `{expiry_dead}` |
| `{retry}` | un message rejeté revient dans `{retry}` après {delay} s, autant de fois qu'il le faut. Il attend dans `{retry_wait}` |
| `{newest}` | garde les {newest_max} messages les plus **récents** |
| `{refusing}` | contient {refusing_max} messages ; les suivants sont **refusés**, et l'émetteur le sait |

L'exchange `direct` `{exchange}` est là pour les messages qui ont échoué. Il est lié à `{limit_dead}`, `{expiry_dead}` et
`{retry_wait}` : regardez les clés de ses liaisons.

L'entreprise a déjà une politique, `{company}` : aucune file de cet hôte virtuel ne contient plus de {company_max} messages. Elle
doit rester, et cette limite doit encore être vraie pour **toutes** les files quand vous aurez fini.

L'évaluation vide ces files avant de les tester : n'y mettez rien que vous vouliez garder.
""",
    """
**Hint 1.** Section @@ref:failures@@ has every setting, and the drawing of the delayed retry. Read its paragraph "A queue has
one policy" before you write the first one: `rabbitmqadmin -N failures list policies` shows what is there.
""": """
**Indice 1.** La section @@ref:failures@@ présente tous les réglages, et le dessin du nouvel essai différé. Lisez son paragraphe
« Une file a une seule politique » avant d'écrire la première : `rabbitmqadmin -N failures list policies` montre ce qui existe.
""",
    """
**Hint 2.**

- The policy `{company}` matches every queue with the priority {priority}. Yours do nothing below or at this priority.
- A policy that wins takes the limit of the company away from its queue: write `max-length` in it too.
- One policy per queue, six in all: `{retry_wait}` needs its own. It sends its expired messages to the default exchange, whose
  name is the empty text.
- Without `dead-letter-routing-key` the message keeps its key, and the exchange `{exchange}` has no binding for it: it is lost.
- `delivery-limit` counts the **returns**, not the deliveries: one less.
- The times are in milliseconds. In the pattern, a dot matches any character: write `\\.`.
- To try the first line, take a message back several times: `rabbitmqadmin -N failures get queue={limit}
  ackmode=reject_requeue_true`. `ackmode=reject_requeue_false` rejects it for good.
- In the pages, the column *Features* gives the policy of each queue. For `{limit}` it is a few seconds late.
""": """
**Indice 2.**

- La politique `{company}` correspond à toutes les files, avec la priorité {priority}. Les vôtres ne font rien à cette priorité ou
  en dessous.
- Une politique qui l'emporte retire à sa file la limite de l'entreprise : écrivez-y aussi `max-length`.
- Une politique par file, six en tout : `{retry_wait}` a besoin de la sienne. Elle envoie ses messages expirés vers l'exchange par
  défaut, dont le nom est le texte vide.
- Sans `dead-letter-routing-key`, le message garde sa clé, et l'exchange `{exchange}` n'a pas de liaison pour elle : il est perdu.
- `delivery-limit` compte les **retours**, pas les livraisons : un de moins.
- Les temps sont en millisecondes. Dans le motif, un point correspond à n'importe quel caractère : écrivez `\\.`.
- Pour essayer la première ligne, prenez puis rendez un message plusieurs fois : `rabbitmqadmin -N failures get queue={limit}
  ackmode=reject_requeue_true`. `ackmode=reject_requeue_false` le rejette pour de bon.
- Dans les pages, la colonne *Features* donne la politique de chaque file. Pour `{limit}`, elle a quelques secondes de retard.
""",
    """
**Solution.** On `dev`:
{code}
""": """
**Solution.** Sur `dev` :
{code}
""",
    "a message that always comes back is put aside": "un message qui revient toujours est mis de côté",
    "a message that waits too long is put aside": "un message qui attend trop longtemps est mis de côté",
    "a rejected message comes back later": "un message rejeté revient plus tard",
    "a full queue that keeps the newest messages": "une file pleine qui garde les messages les plus récents",
    "a full queue that refuses the next messages": "une file pleine qui refuse les messages suivants",
    "the first three rules work and the limit of the company still holds everywhere": "les trois premières règles fonctionnent et la limite de l'entreprise tient toujours partout",
    "Part 5 — TLS and certificates": "Partie 5 — TLS et certificats",
    "A broker that speaks TLS only": "Un broker qui ne parle que TLS",
    """
Section @@ref:tls@@. On `mq5` a broker works in clear, with the virtual host `{vhost}`, its queue `{queue}` and your account
`{operator}`. The authority of the company has signed a certificate for `{host}`; it is in `{given}`: `ca.crt`,
`server.crt`, `server.key`.

1. The programs connect with TLS on port 5671. Port 5672 is closed.
2. A client must show a certificate signed by the authority of the company, or it is refused. People then sign in with their
   account and password, as before.
3. `{machine}` is a machine. It signs in with its certificate, **without a password**: the name of the account is the common
   name of the certificate (`CN={machine}`). Create its account. It may publish to the queue `{queue}` through the default
   exchange, and may neither create nor read anything.
4. The management pages are served by HTTPS on port 15671, with the same certificate, and no longer on port 15672. They ask
   no certificate from the browser.

`try-amqps` signs in from `mq5` as a program would, with a certificate of `{clients}` (`{operator}` or `{machine}`) or without
one:

```
try-amqps {operator} {operator} {password}
try-amqps {machine}
try-amqps none {operator} {password}
curl --cacert {given}/ca.crt -u {operator}:{password} https://{host}:15671/api/whoami
```
""": """
Section @@ref:tls@@. Sur `mq5`, un broker travaille en clair, avec l'hôte virtuel `{vhost}`, sa file `{queue}` et votre compte
`{operator}`. L'autorité de l'entreprise a signé un certificat pour `{host}` ; il est dans `{given}` : `ca.crt`, `server.crt`,
`server.key`.

1. Les programmes se connectent en TLS sur le port 5671. Le port 5672 est fermé.
2. Un client doit présenter un certificat signé par l'autorité de l'entreprise, sinon il est refusé. Les personnes se connectent
   ensuite avec leur compte et leur mot de passe, comme avant.
3. `{machine}` est une machine. Elle se connecte avec son certificat, **sans mot de passe** : le nom du compte est le nom commun
   du certificat (`CN={machine}`). Créez son compte. Elle peut publier dans la file `{queue}` par l'exchange par défaut, et ne
   peut rien créer ni rien lire.
4. Les pages de gestion sont servies en HTTPS sur le port 15671, avec le même certificat, et ne le sont plus sur le port 15672.
   Elles ne demandent pas de certificat au navigateur.

`try-amqps` se connecte depuis `mq5` comme le ferait un programme, avec un certificat de `{clients}` (`{operator}` ou
`{machine}`) ou sans certificat :

```
try-amqps {operator} {operator} {password}
try-amqps {machine}
try-amqps none {operator} {password}
curl --cacert {given}/ca.crt -u {operator}:{password} https://{host}:15671/api/whoami
```
""",
    """
**Hint 1.** Section @@ref:tls@@ has every line of `{file}`, block after block; this file does not exist yet. When the broker
does not start, read `{log}`.
""": """
**Indice 1.** La section @@ref:tls@@ présente toutes les lignes de `{file}`, bloc après bloc ; ce fichier n'existe pas encore.
Quand le broker ne démarre pas, lisez `{log}`.
""",
    """
**Hint 2.**

- The broker does not run as root: copy the files where it can read them and give them to `rabbitmq`. The message
  `invalid, file does not exist or cannot be read by the node` means one or the other.
- A second `systemctl restart` may say that the service was asked to start too often, or wait: `systemctl reset-failed
  rabbitmq-server`, then start it.
- Sign-in by certificate needs three things: a plugin, `EXTERNAL` in the list of mechanisms, and the setting that takes the
  common name. An account refused with `EXTERNAL login refused: user '...'` in the log of the broker: the name between the
  quotes says which one the broker was looking for.
- `try-amqps none ...` must be refused, `try-amqps {machine}` accepted.
- Publishing through the default exchange is the permission `write` on `amq.default`.
""": """
**Indice 2.**

- Le broker ne tourne pas en root : copiez les fichiers là où il peut les lire et donnez-les à `rabbitmq`. Le message
  `invalid, file does not exist or cannot be read by the node` veut dire l'un ou l'autre.
- Un deuxième `systemctl restart` peut répondre que le service a été démarré trop souvent, ou attendre : `systemctl reset-failed
  rabbitmq-server`, puis démarrez-le.
- La connexion par certificat demande trois choses : un plugin, `EXTERNAL` dans la liste des mécanismes, et le réglage qui prend
  le nom commun. Quand un compte est refusé avec `EXTERNAL login refused: user '...'` dans le journal du broker, le nom entre les
  apostrophes est celui que le broker cherchait.
- `try-amqps none ...` doit être refusé, `try-amqps {machine}` accepté.
- Publier par l'exchange par défaut demande la permission `write` sur `amq.default`.
""",
    """
**Hint 3.** On `mq5`:

```
{code}
```
""": """
**Indice 3.** Sur `mq5` :

```
{code}
```
""",
    """
**Solution.** On `mq5`:
{code}
The evaluation also shows a certificate with the right name signed by another authority, and one of this authority whose name
has no account.
""": """
**Solution.** Sur `mq5` :
{code}
L'évaluation présente aussi un certificat qui porte le bon nom mais signé par une autre autorité, et un certificat de cette
autorité dont le nom n'a pas de compte.
""",
    "the programs connect with TLS, and only with TLS": "les programmes se connectent en TLS, et seulement en TLS",
    "a client without a certificate of the company is refused": "un client sans certificat de l'entreprise est refusé",
    "the machine signs in with its certificate and sends its messages": "la machine se connecte avec son certificat et envoie ses messages",
    "the machine has no password and no other right": "la machine n'a ni mot de passe ni autre droit",
    "the pages are served by HTTPS only": "les pages sont servies en HTTPS seulement",
    "Part 6 — A cluster": "Partie 6 — Un cluster",
    "Three nodes, one broker": "Trois nœuds, un seul broker",
    """
Sections @@ref:cluster@@ and @@ref:types@@. `node1`, `node2` and `node3` are three separate brokers. `node1` is in use: it
has the virtual host `{vhost}` and the classic queue `{classic}`. `node2` and `node3` are new and hold nothing of value.

1. Make one cluster of the three nodes. The virtual host and the accounts of `node1` must be there at the end. Keep the
   Erlang cookie of `node1`.
2. On each node, set the cluster to stop the side that is in the minority when the network is cut.
3. In `{vhost}`, create the **quorum** queue `{queue}`, with a member on each of the three nodes.

**Then watch it work** (no points):

- On `node1`, publish a message in each queue: `rabbitmqadmin publish routing_key={queue} payload=hello`, and the same with
  `{classic}`.
- `rabbitmqctl list_queues -p {vhost} name type state leader online messages` shows the leader of `{queue}`. Stop `node1`
  (`systemctl stop rabbitmq-server`) and type this command on `node2`: which queue still works, and who leads it? The number
  of messages is right after a few seconds.
- Stop `node3` too. What does `node2` answer now, and why is it better than going on alone?
- Start the two nodes again **before the evaluation**. The message of `{classic}` has not come back: `rabbitmqadmin` had not
  sent it persistent. The one of `{queue}` is there: a quorum queue writes every message on the disk.
""": """
Sections @@ref:cluster@@ et @@ref:types@@. `node1`, `node2` et `node3` sont trois brokers séparés. `node1` est en service : il a
l'hôte virtuel `{vhost}` et la file classique `{classic}`. `node2` et `node3` sont neufs et ne contiennent rien d'important.

1. Faites un seul cluster des trois nœuds. L'hôte virtuel et les comptes de `node1` doivent être là à la fin. Gardez le cookie
   Erlang de `node1`.
2. Sur chaque nœud, réglez le cluster pour qu'il arrête le côté minoritaire quand le réseau est coupé.
3. Dans `{vhost}`, créez la file **quorum** `{queue}`, avec un membre sur chacun des trois nœuds.

**Regardez-le ensuite fonctionner** (sans points) :

- Sur `node1`, publiez un message dans chaque file : `rabbitmqadmin publish routing_key={queue} payload=hello`, et la même chose
  avec `{classic}`.
- `rabbitmqctl list_queues -p {vhost} name type state leader online messages` montre le leader de `{queue}`. Arrêtez `node1`
  (`systemctl stop rabbitmq-server`) et tapez cette commande sur `node2` : quelle file fonctionne encore, et qui la mène ? Le
  nombre de messages est juste après quelques secondes.
- Arrêtez aussi `node3`. Que répond `node2` maintenant, et pourquoi est-ce mieux que de continuer seul ?
- Redémarrez les deux nœuds **avant l'évaluation**. Le message de `{classic}` n'est pas revenu : `rabbitmqadmin` ne l'avait pas
  envoyé persistant. Celui de `{queue}` est là : une file quorum écrit tous ses messages sur le disque.
""",
    """
**Hint 1.** Section @@ref:cluster@@ has the cookie, the four commands of a node that joins, and the setting for a network that is
cut. Section @@ref:types@@ says how to choose the type of a queue.
""": """
**Indice 1.** La section @@ref:cluster@@ présente le cookie, les quatre commandes d'un nœud qui rejoint le cluster, et le réglage
pour un réseau coupé. La section @@ref:types@@ dit comment choisir le type d'une file.
""",
    """
**Hint 2.**

- The node that joins forgets everything it had: type `join_cluster` on `node2` and `node3`, never on `node1`.
- Change the cookie when the broker is **stopped**. The file must still belong to `rabbitmq`.
- With another cookie, `join_cluster` fails with `aborted_feature_flags_compat_check ... noconnection`, which does not name the
  cookie; the log of `node1` does better: `Connection attempt from node rabbit@node2 rejected. Invalid challenge reply`.
- `rabbitmq.conf` is read at the start: restart each node, one after the other, or write the file before you start it.
- Declare the quorum queue when the three nodes are there. If it is too early, `rabbitmq-queues grow rabbit@node2 all` adds a
  member.
- Check on any node: `rabbitmqctl cluster_status`, and `rabbitmqctl list_queues -p {vhost} name type members online`.
""": """
**Indice 2.**

- Le nœud qui rejoint oublie tout ce qu'il avait : tapez `join_cluster` sur `node2` et `node3`, jamais sur `node1`.
- Changez le cookie quand le broker est **arrêté**. Le fichier doit toujours appartenir à `rabbitmq`.
- Avec un autre cookie, `join_cluster` échoue avec `aborted_feature_flags_compat_check ... noconnection`, qui ne parle pas du
  cookie ; le journal de `node1` est plus clair : `Connection attempt from node rabbit@node2 rejected. Invalid challenge reply`.
- `rabbitmq.conf` est lu au démarrage : redémarrez chaque nœud, l'un après l'autre, ou écrivez le fichier avant de le démarrer.
- Déclarez la file quorum quand les trois nœuds sont là. Si c'était trop tôt, `rabbitmq-queues grow rabbit@node2 all` ajoute un
  membre.
- Vérifiez, sur n'importe quel nœud : `rabbitmqctl cluster_status`, et
  `rabbitmqctl list_queues -p {vhost} name type members online`.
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

The evaluation reads the state of the cluster on `node1`, the setting on each node, publishes on `node2` and reads on `node3`. It
stops nothing. When `node1` is stopped, `{classic}` is `down` and `{queue}` has a new leader; with one node left out of three,
this node stops by itself (`pause_minority`).
""": """
**Solution.** Dans cet ordre :

{code}

L'évaluation lit l'état du cluster sur `node1`, le réglage sur chaque nœud, publie sur `node2` et lit sur `node3`. Elle n'arrête
rien. Quand `node1` est arrêté, `{classic}` est `down` et `{queue}` a un nouveau leader ; quand il ne reste qu'un nœud sur trois,
ce nœud s'arrête de lui-même (`pause_minority`).
""",
    "the three nodes run in one cluster": "les trois nœuds tournent dans un seul cluster",
    "each node stops when it is in the minority": "chaque nœud s'arrête quand il est dans la minorité",
    "the quorum queue has a member on each node": "la file quorum a un membre sur chaque nœud",
    "a message published on one node is read on another": "un message publié sur un nœud est lu sur un autre",
    "Part 7 — Four tickets": "Partie 7 — Quatre tickets",
    "Four applications that do not work any more": "Quatre applications qui ne marchent plus",
    """
Section @@ref:diagnosis@@. Four applications use the brokers `mq7` and `mq8`. Each runs on the machine of its broker, with its
file `{dir}/NAME.ini` and its service `{unit}NAME`; `journalctl -u {unit}NAME` shows what it does. Four tickets came in:

- **`{orders}`**, on `mq8`: "The shop does not register the orders any more."
- **`{access}`**, on `mq7`: "Nothing comes out since the accounts were reviewed."
- **`{lost}`**, on `mq7`: "We send the invoices, the program says that all is well, and the accounts department finds an empty
  queue."
- **`{stuck}`**, on `mq7`: "Twelve tasks were waiting this morning, `task-1` to `task-12`. They are still waiting."

What the documentation of each application says, and it is right:

| application | virtual host | what it does | limits to keep |
|---|---|---|---|
| `{orders}` | `{vhost8}` | puts the orders in the queue `{orders_queue}` | the queue holds {orders_max} messages at most and refuses the next ones. The broker keeps {disk} of the disk free and uses {memory} of memory at most |
| `{access}` | `{vhost}` | reads `{access_in}`, writes in `{access_out}` through the default exchange | its account can do nothing else, and has the password written in its file |
| `{lost}` | `{vhost}` | publishes the invoices to `{lost_exchange}`, with keys such as `{key}` and `{other_key}`; they arrive in `{lost_queue}`, where they wait for somebody to read them | only the invoices arrive there, not the quotes (`quote...`). The policy `keep` allows {invoices_max} messages, and seven days |
| `{stuck}` | `{vhost}` | takes the tasks of `{stuck_in}`, puts them in `{stuck_out}` when they are done | no task is thrown away. Leave the messages of `{stuck_out}` there: the evaluation counts them |

There is **one fault per ticket**. Find it, repair it, and leave the protections in place: the evaluation uses each application,
then checks the last column.
""": """
Section @@ref:diagnosis@@. Quatre applications utilisent les brokers `mq7` et `mq8`. Chacune tourne sur la machine de son broker,
avec son fichier `{dir}/NOM.ini` et son service `{unit}NOM` ; `journalctl -u {unit}NOM` montre ce qu'elle fait. Quatre tickets
sont arrivés :

- **`{orders}`**, sur `mq8` : « La boutique n'enregistre plus les commandes. »
- **`{access}`**, sur `mq7` : « Plus rien ne sort depuis que les comptes ont été revus. »
- **`{lost}`**, sur `mq7` : « Nous envoyons les factures, le programme dit que tout va bien, et la comptabilité trouve une file
  vide. »
- **`{stuck}`**, sur `mq7` : « Douze tâches attendaient ce matin, de `task-1` à `task-12`. Elles attendent toujours. »

Ce que dit la documentation de chaque application, et elle est exacte :

| application | hôte virtuel | ce qu'elle fait | limites à garder |
|---|---|---|---|
| `{orders}` | `{vhost8}` | dépose les commandes dans la file `{orders_queue}` | la file contient au plus {orders_max} messages et refuse les suivants. Le broker laisse {disk} libres sur le disque et utilise au plus {memory} de mémoire |
| `{access}` | `{vhost}` | lit `{access_in}`, écrit dans `{access_out}` par l'exchange par défaut | son compte ne peut rien faire d'autre, et a le mot de passe écrit dans son fichier |
| `{lost}` | `{vhost}` | publie les factures vers `{lost_exchange}`, avec des clés comme `{key}` et `{other_key}` ; elles arrivent dans `{lost_queue}`, où elles attendent que quelqu'un les lise | seules les factures y arrivent, pas les devis (`quote...`). La politique `keep` autorise {invoices_max} messages, et sept jours |
| `{stuck}` | `{vhost}` | prend les tâches de `{stuck_in}`, les met dans `{stuck_out}` quand elles sont faites | aucune tâche n'est jetée. Laissez les messages de `{stuck_out}` où ils sont : l'évaluation les compte |

Il y a **une panne par ticket**. Trouvez-la, réparez-la, et laissez les protections en place : l'évaluation utilise chaque
application, puis vérifie la dernière colonne.
""",
    """
**Hint 1.** Start with the journal of the application, then the table of section @@ref:diagnosis@@. For the first ticket,
look at the state of the broker itself; for the second, at the table of the messages in section @@ref:accounts@@; for the
third, follow the message from the exchange to the queue; for the fourth, ask who reads the queue.
""": """
**Indice 1.** Commencez par le journal de l'application, puis le tableau de la section @@ref:diagnosis@@. Pour le premier ticket,
regardez l'état du broker lui-même ; pour le deuxième, le tableau des messages de la section @@ref:accounts@@ ; pour le
troisième, suivez le message de l'exchange à la file ; pour le quatrième, demandez-vous qui lit la file.
""",
    """
**Hint 2.**

- `{orders}`: *blocked* and *refused* are two different things. Blocked: `rabbitmq-diagnostics check_local_alarms`, then
  compare `{config}` with the table, units included. Refused: the queue is full, so read its policy.
- `{access}`: the broker says in one line what it refuses. Compare with `rabbitmqctl list_permissions -p {vhost}` and with the
  name of the queue, to the letter. A refused *login* is about the password: `rabbitmqctl change_password`. The program tries
  again by itself every two seconds.
- `{lost}`: `rabbitmqctl list_bindings -p {vhost}` against the key: count the words. If the binding is right, the messages do
  arrive and do not stay: `rabbitmqctl list_policies -p {vhost}`. The times are in milliseconds, the sizes in bytes.
- `{stuck}`: `rabbitmqctl list_consumers -p {vhost}`, `rabbitmqctl list_connections user peer_port`, `systemctl list-units
  '{unit}*'`. Is the program there, on the right queue, is it alone, does it stay alive? If a message kills it, stop the
  service, look at the first message (`rabbitmqadmin get queue={stuck_in}`), remove this one only, start the service. Emptying
  the queue would throw the twelve tasks away.
""": """
**Indice 2.**

- `{orders}` : *bloqué* et *refusé* sont deux choses différentes. Bloqué : `rabbitmq-diagnostics check_local_alarms`, puis
  comparez `{config}` au tableau, unités comprises. Refusé : la file est pleine, lisez donc sa politique.
- `{access}` : le broker dit en une ligne ce qu'il refuse. Comparez avec `rabbitmqctl list_permissions -p {vhost}` et avec le nom
  de la file, à la lettre près. Un *login* refusé concerne le mot de passe : `rabbitmqctl change_password`. Le programme réessaie
  de lui-même toutes les deux secondes.
- `{lost}` : `rabbitmqctl list_bindings -p {vhost}` face à la clé : comptez les mots. Si la liaison est bonne, les messages
  arrivent bien et ne restent pas : `rabbitmqctl list_policies -p {vhost}`. Les temps sont en millisecondes, les tailles en
  octets.
- `{stuck}` : `rabbitmqctl list_consumers -p {vhost}`, `rabbitmqctl list_connections user peer_port`, `systemctl list-units
  '{unit}*'`. Le programme est-il là, sur la bonne file, est-il seul, reste-t-il en vie ? Si un message le tue, arrêtez le
  service, regardez le premier message (`rabbitmqadmin get queue={stuck_in}`), retirez celui-là seulement, démarrez le service.
  Vider la file jetterait les douze tâches.
""",
    """
**Hint 3.** The four repairs. On `mq8`:

```
{mq8}
```

On `mq7`:

```
{mq7}
```
""": """
**Indice 3.** Les quatre réparations. Sur `mq8` :

```
{mq8}
```

Sur `mq7` :

```
{mq7}
```
""",
    """
**Solution.** The faults: {orders}; {access}; {lost}; {stuck}. On `mq8`:
{mq8}
On `mq7`:
{mq7}
A repair that opens everything (`'.*' '.*' '.*'`, a binding `#`, no policy, a queue emptied) keeps the 3 points of the service
and loses the point of the protection. A task thrown away can be put back:
`rabbitmqadmin publish routing_key={stuck_in} payload='{{"id": "task-7"}}'`.
""": """
**Solution.** Les pannes : {orders} ; {access} ; {lost} ; {stuck}. Sur `mq8` :
{mq8}
Sur `mq7` :
{mq7}
Une réparation qui ouvre tout (`'.*' '.*' '.*'`, une liaison `#`, aucune politique, une file vidée) garde les 3 points du service
et perd le point de la protection. Une tâche jetée peut être remise :
`rabbitmqadmin publish routing_key={stuck_in} payload='{{"id": "task-7"}}'`.
""",
    "the first ticket: the orders are registered": "le premier ticket : les commandes sont enregistrées",
    "the first ticket: the limits of the broker and of the queue are still there": "le premier ticket : les limites du broker et de la file sont toujours là",
    "the second ticket: the application works": "le deuxième ticket : l'application fonctionne",
    "the second ticket: its account can do nothing else": "le deuxième ticket : son compte ne peut rien faire d'autre",
    "the third ticket: the invoices arrive and stay": "le troisième ticket : les factures arrivent et restent",
    "the third ticket: only the invoices, within their limits": "le troisième ticket : seulement les factures, dans leurs limites",
    "the fourth ticket: a new task is done": "le quatrième ticket : une nouvelle tâche est faite",
    "the fourth ticket: the twelve tasks that waited are done": "le quatrième ticket : les douze tâches qui attendaient sont faites",
    "Bonus — Two sites": "Bonus — Deux sites",
    "Bonus: a shovel between two brokers": "Bonus : un shovel entre deux brokers",
    """
Section @@ref:shovel@@. The site of {site} has its own broker, `branch`, because its link with the head office is often cut. Its
tills write in the queue `{near_queue}` of the virtual host `{near_vhost}`.

With a **dynamic shovel** named `{name}`, declared on `branch`, send the messages of this queue to the queue `{far_queue}` of the
virtual host `{far_vhost}` of `hub`. The account of the site on `hub` is `{user}`, password `{password}`: it may only publish. A
message leaves `branch` when `hub` has confirmed it, and the shovel tries again every 5 seconds when `hub` does not answer.

**Then cut the link** (no points). On `branch`:

- `ip link set eth0 down`, then `rabbitmqadmin publish routing_key={near_queue} payload=test`;
- `rabbitmqctl list_queues -p {near_vhost} name messages_ready messages_unacknowledged`: the shovel has taken the message,
  nobody has confirmed it, so the queue still holds it;
- `ip link set eth0 up`, and the same command a few seconds later.
""": """
Section @@ref:shovel@@. Le site de {site} a son propre broker, `branch`, parce que son lien avec le siège est souvent coupé. Ses
caisses écrivent dans la file `{near_queue}` de l'hôte virtuel `{near_vhost}`.

Avec un **shovel dynamique** nommé `{name}`, déclaré sur `branch`, envoyez les messages de cette file dans la file `{far_queue}`
de l'hôte virtuel `{far_vhost}` de `hub`. Le compte du site sur `hub` est `{user}`, mot de passe `{password}` : il a seulement le
droit de publier. Un message quitte `branch` quand `hub` l'a confirmé, et le shovel réessaie toutes les 5 secondes quand `hub` ne
répond pas.

**Coupez ensuite le lien** (sans points). Sur `branch` :

- `ip link set eth0 down`, puis `rabbitmqadmin publish routing_key={near_queue} payload=test` ;
- `rabbitmqctl list_queues -p {near_vhost} name messages_ready messages_unacknowledged` : le shovel a pris le message, personne ne
  l'a confirmé, la file le garde donc encore ;
- `ip link set eth0 up`, et la même commande quelques secondes plus tard.
""",
    """
**Hint 1.** Section @@ref:shovel@@ has the two plugins, the complete command and the meaning of each setting.
""": """
**Indice 1.** La section @@ref:shovel@@ présente les deux plugins, la commande complète et le sens de chaque réglage.
""",
    """
**Hint 2.**

- The password has characters that an address cannot hold: write their codes. `not a valid URI` in the answer of
  `set_parameter` means this.
- `running` is not enough: a source address without its virtual host works in `/`, creates a queue there, and forwards
  nothing.
- The state is in `curl -s -u {operator}:{operator_password} http://localhost:15672/api/shovels`; the reason of a failure is in
  `/var/log/rabbitmq/rabbit@branch.log`.
- To change a shovel, give `set_parameter` again with the same name.
""": """
**Indice 2.**

- Le mot de passe a des caractères qu'une adresse ne peut pas contenir : écrivez leurs codes. `not a valid URI` dans la réponse
  de `set_parameter` veut dire cela.
- `running` ne suffit pas : une adresse de source sans son hôte virtuel travaille dans `/`, y crée une file, et ne transmet rien.
- L'état est dans `curl -s -u {operator}:{operator_password} http://localhost:15672/api/shovels` ; la raison d'un échec est dans
  `/var/log/rabbitmq/rabbit@branch.log`.
- Pour changer un shovel, redonnez `set_parameter` avec le même nom.
""",
    """
**Hint 3.** On `branch`:

```
{code}
```
""": """
**Indice 3.** Sur `branch` :

```
{code}
```
""",
    """
**Solution.** On `branch`:
{code}
""": """
**Solution.** Sur `branch` :
{code}
""",
    "a message left on one site arrives at the other": "un message laissé sur un site arrive sur l'autre",
    "nothing is lost when the link is cut": "rien n'est perdu quand le lien est coupé",
}}
