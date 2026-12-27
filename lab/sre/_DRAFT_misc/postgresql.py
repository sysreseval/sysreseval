"""PostgreSQL: administration and SQL.

What it teaches: what PostgreSQL does its own way.  For who runs the server: the clusters of Debian and where a
setting comes from; roles, ownership, default privileges and ``pg_hba.conf``; the archive of the WAL, a verified
base backup and a recovery up to a transaction; a standby, its promotion and ``pg_rewind``.  For who writes for it:
constraints up to ``EXCLUDE``, ``\\copy`` and sequences; a PL/pgSQL function that stays right when two sessions meet,
a trigger, a window function; indexes read in ``EXPLAIN``, a bloated table.  Bonuses: logical replication,
PgBouncer, row-level security, Patroni.

Machines, one network ``lan`` (a switch, a /24 drawn), all of the image ``sysreseval/web13`` (since 1.53):

- ``admin``: a workstation with ``psql``; ``app``: the server of an application (PgBouncer, bonus);
- ``db1`` (part 1), ``db2`` (part 2), ``vault`` (part 6), ``east`` and ``west`` (part 7): PostgreSQL servers;
- ``dev``: a PostgreSQL server with one database per part: ``booking`` (3), ``stock`` (4), ``events`` (5),
  ``tenants`` (bonus); the subscriber of the logical replication;
- ``core``: a given server **without terminal**, reached over the network only (bonuses logical and pooler);
  ``etcd``: the store of Patroni, without terminal; ``ha1``, ``ha2``: two machines without any cluster;
- ``probe``, hidden: an address no rule should let in, and the clients of the pooler.

Parts (100 + 20), each on machines or in a database of its own: 1 a cluster 13 · 2 access 15 · 3 a schema and an
import 15 · 4 functions 14 · 5 speed 13 · 6 backup and recovery 15 · 7 replication 15 · bonuses logical 5,
pooler 5, row-level security 4, Patroni 6.

States: ``initial`` makes the clusters (none is in the image), loads the databases, writes the history of the
accident of part 6 (a cluster made, damaged and dropped: its base backup, its WAL and its log stay) and starts
etcd.  ``solve_partN`` and ``solve_bonus_…`` run the scripts shown in the solutions, ``final`` all of them.

Grading: the behaviour, not the files.  Rows are tried in transactions that are undone and compared by SQLSTATE;
the function is run in a copy of the database, two sessions overlapping in a forced order, so that a missing lock
always shows; plans are asked with other values than those of the student; logins are tried from three machines; a
row written on a primary is looked for on its standby; the restored table is compared by a digest.  One typed answer:
the transaction of the accident, drawn (``initial`` burns transaction numbers up to it).
"""
import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Interface

from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks
from mariadb import digest, strong_password
from net_config import set_net_config_entry
from postgresql import (
    BIN_DIR, CHECK_VIOLATION, CLUSTERS_CMD, DEFAULT_PORT, EXCLUSION_VIOLATION, FOREIGN_KEY_VIOLATION, INDEXES_SQL,
    INSUFFICIENT_PRIVILEGE, NOT_NULL_VIOLATION, PROBE_PATH, SUCCESS, UNIQUE_VIOLATION, ask, attempt, config_dir,
    data_dir, digest_sql, explain, heartbeat_drop_lines, heartbeat_read_lines, heartbeat_write_lines, literal,
    login_cmd, on_copy_cmd, overlap_cmd, parse_clusters, parse_digest, parse_heartbeat, parse_indexes, parse_login,
    parse_overlap, parse_patroni, parse_patroni_history, parse_probe, parse_replication, parse_settings, parse_sql,
    patroni_cmd, plan_indexes, plan_nodes, probe_cmd, probe_source, reads_whole_table, replication_lines,
    rolled_back, script_cmd, service, settings_sql,
)
from state_helpers import WAIT_FOR_SYSTEMD_CMD
from sysadmin import marked_cmd, parse_marked

default_language = "en"
tr = make_tr(default_language)

title = tr("PostgreSQL: administration and SQL")
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 180
eval_before_exit = True

# ---------------------------------------------------------------------------
# constants
# ---------------------------------------------------------------------------

IMAGE = sre_docker_image("web13")
INIT = {"image": IMAGE, "privileged": True, "entrypoint": "/sbin/init"}
# the machines and the host part of their address
MACHINES = {"admin": 10, "app": 11, "db1": 21, "db2": 22, "dev": 30, "vault": 40, "east": 51, "west": 52,
            "core": 60, "etcd": 70, "ha1": 71, "ha2": 72, "probe": 99}
# measured once every part is done (1 unit = 3.9 MiB, the page cache apart)
WEIGHTS = {"admin": 2, "app": 6, "db1": 16, "db2": 13, "dev": 43, "vault": 15, "east": 13, "west": 11, "core": 17,
           "etcd": 9, "ha1": 20, "ha2": 20, "probe": 2}
SYSTEMD = tuple(m for m in MACHINES if m not in ("admin", "probe"))
MAIN = "main"

LAB_DIR = "/srv/lab"
SOLVE_DIR = "/root/.solve"
MB = 1024 * 1024

# part 1
MEMORY_FILE = f"{config_dir(MAIN)}/conf.d/memory.conf"
# part 2
SHOP_FILE = f"{LAB_DIR}/shop.sql"
SHOP_TABLES = ("customer", "purchase")
# part 3
BOOKING_DIR = f"{LAB_DIR}/booking"
# part 4
PROBE_PRODUCT = 900001              # products, rooms… the grader adds in its own transactions
# part 5
SLOW_FILE = f"{LAB_DIR}/events/slow.sql"
EVENTS = 200000
SESSIONS = 20000
SESSION_LIMIT = 9 * MB              # 4.6 MB once compacted, 27 MB as given
# part 6
BACKUP_DIR = "/var/backups/pg"
INCIDENT_DIR = "/srv/incident"
RESCUE = "rescue"
# bonuses
POOLER_PORT = 6432
CLIENTS = 30

WORDS = ("amber", "birch", "cedar", "coral", "delta", "ember", "fjord", "grove", "heron", "indigo", "juniper",
         "kelp", "lotus", "maple", "nectar", "olive", "pebble", "quartz", "raven", "saffron", "tulip", "umber",
         "velvet", "willow", "zephyr")


# ---------------------------------------------------------------------------
# Data: what each instance draws
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class Data(Data0):
    seed: int = 0                   # the datasets are drawn from it
    # part 1
    cluster: str = ''
    port: int = 0
    buffers: int = 0
    work_mem: int = 0
    slow_ms: int = 0
    connections: int = 0
    memory_file: int = 0
    memory_auto: int = 0
    # part 2
    schema: str = ''
    owner: str = ''
    app_role: str = ''
    app_password: str = ''
    group: str = ''
    reader: str = ''
    reader_password: str = ''
    # part 3
    max_capacity: int = 0
    # part 4
    short_state: str = ''
    unknown_state: str = ''
    # part 5
    rare_status: str = ''
    account: int = 0
    user_number: int = 0
    tag: int = 0
    # part 6
    archive: str = ''
    backup: str = ''
    rescue_port: int = 0
    accident: int = 0
    accident_kind: int = 0
    # part 7
    replication_password: str = ''
    rewind_password: str = ''
    west_slot: str = ''
    east_slot: str = ''
    # bonuses
    publisher: str = ''
    publisher_password: str = ''
    publication: str = ''
    subscription: str = ''
    web_role: str = ''
    web_password: str = ''
    web_limit: int = 0
    pool: int = 0
    tenants: list = field(default_factory=list)
    tenant_owner: str = ''
    ha_cluster: str = ''

    @classmethod
    def generate(cls):
        rng = random.SystemRandom()
        w = rng.sample(WORDS, 16)
        memory = rng.sample((24, 40, 48, 72, 80, 88, 112), 2)
        limit = rng.randint(6, 9)
        states = rng.sample(range(100, 1000), 2)
        data = cls(
            seed=rng.randrange(1, 10 ** 9),
            cluster=w[0], port=rng.randint(5440, 5489), buffers=8 * rng.randint(18, 30), work_mem=rng.randint(5, 15),
            slow_ms=10 * rng.randint(21, 89), connections=rng.randint(41, 89), memory_file=memory[0],
            memory_auto=memory[1],
            schema=w[1], owner=f"{w[1]}_owner", app_role=f"{w[2]}_app", app_password=strong_password(),
            group=f"{w[3]}_readers", reader=f"{w[4]}_analyst", reader_password=strong_password(),
            max_capacity=10 * rng.randint(6, 19),
            short_state=f"ST{states[0]}", unknown_state=f"ST{states[1]}",
            rare_status=rng.choice(("failed", "held", "expired")), account=rng.randint(100, 3900),
            user_number=rng.randint(100, 45000), tag=rng.randint(100, 1900),
            archive=f"{w[5]}-wal", backup=f"base-{w[6]}", rescue_port=rng.randint(5491, 5529),
            accident=rng.randint(2100, 7900), accident_kind=rng.randrange(len(ACCIDENTS)),
            replication_password=strong_password(), rewind_password=strong_password(), west_slot=f"{w[7]}_west",
            east_slot=f"{w[7]}_east",
            publisher=f"{w[8]}_publisher", publisher_password=strong_password(), publication=f"{w[9]}_pub",
            subscription=f"{w[9]}_sub", web_role=f"{w[10]}_web", web_password=strong_password(), web_limit=limit,
            pool=limit - rng.randint(2, 3), tenants=w[11:14], tenant_owner=f"{w[14]}_billing",
            ha_cluster=w[15])
        data.nets.lan = random_ipv4networks(masks=24, from_private_network=True)[0]
        hosts = list(data.nets.lan)
        for name, number in MACHINES.items():
            setattr(data.ips, name, IPv4Interface(f"{hosts[number]}/{data.nets.lan.prefixlen}"))
        return data

    def ip(self, machine: str) -> str:
        return str(getattr(self.ips, machine).ip)


# ---------------------------------------------------------------------------
# datasets, drawn from Data.seed
# ---------------------------------------------------------------------------

def _rng(d, name: str) -> random.Random:
    return random.Random(f"{d.seed}/{name}")


ROOM_NAMES = ("Ada", "Babbage", "Curie", "Darwin", "Euler", "Fermat")
FIRST_NAMES = ("alice", "bruno", "chloe", "david", "elena", "farid", "greta", "hugo", "ines", "jonas", "karim",
               "lena")
DAY = datetime(2027, 3, 1, tzinfo=timezone.utc)


def booking_data(d) -> dict:
    """``rooms``, ``members``, ``lines`` (the CSV: id, room, member, start, end), ``good`` (the lines to import) and
    ``bad`` ({id: reason}).  A bad line overlaps an earlier line of its room, names a room that does not exist, or
    ends before it starts."""
    rng = _rng(d, "booking")
    rooms = [(n + 1, name, rng.randrange(4, 60)) for n, name in enumerate(ROOM_NAMES)]
    members = [(n + 11, f"{name}@example.org", name.capitalize()) for n, name in enumerate(FIRST_NAMES)]
    good = []
    for room in rooms:
        for day in range(3):
            start = DAY + timedelta(days=day, hours=8)
            for _ in range(3):
                end = start + timedelta(minutes=30 * rng.randint(2, 5))
                good.append((room[0], rng.choice(members)[0], start, end))
                start = end + timedelta(minutes=30 * rng.randint(0, 2))    # 0: the next one follows at once
        good[-1] = (*good[-1][:2], good[-2][3], good[-2][3] + timedelta(hours=1))
    rng.shuffle(good)
    lines = [(row, None) for row in good]
    for reason in ("overlap", "overlap", "overlap", "room", "room", "order", "order"):
        at = rng.randrange(len(lines) // 2, len(lines))
        room, member, start, end = rng.choice([row for row, bad in lines[:at] if bad is None])
        member = rng.choice(members)[0]
        if reason == "overlap":
            row = (room, member, start + timedelta(minutes=15), end - timedelta(minutes=15))
        elif reason == "room":
            row = (rng.randint(len(rooms) + 2, 40), member, start, end)
        else:
            row = (room, member, end + timedelta(days=30), start + timedelta(days=30))
        lines.insert(at, (row, reason))
    first = rng.randint(101, 180)
    numbered = [((first + n, *row), bad) for n, (row, bad) in enumerate(lines)]
    return {"rooms": rooms, "members": members, "lines": [row for row, _ in numbered],
            "good": [row for row, bad in numbered if bad is None], "bad": {row[0]: bad for row, bad in numbered if bad}}


def _csv(header, rows) -> str:
    def cell(value):
        return value.strftime("%Y-%m-%d %H:%M:%S+00") if isinstance(value, datetime) else str(value)
    return "\n".join([",".join(header)] + [",".join(cell(v) for v in row) for row in rows]) + "\n"


BOOKING_COLUMNS = ("id", "room_id", "member_id", "extract(epoch FROM lower(during))::bigint",
                   "extract(epoch FROM upper(during))::bigint")


def booking_digest(d):
    return digest([(i, room, member, int(a.timestamp()), int(b.timestamp()))
                   for i, room, member, a, b in booking_data(d)["good"]])


PRODUCTS = ("bolt", "bracket", "cable", "fuse", "gasket", "hinge", "relay", "valve")


def stock_sql(d) -> str:
    """The two given tables of part 4."""
    rng = _rng(d, "stock")
    products = ", ".join(f"({n + 1}, '{name}', {rng.randint(20, 90)})" for n, name in enumerate(PRODUCTS))
    at = DAY
    moves = []
    for _ in range(40):
        at += timedelta(minutes=rng.randint(3, 300))
        moves.append(f"({rng.randint(1, len(PRODUCTS))}, {rng.randint(1, 12)}, '{at:%Y-%m-%d %H:%M:%S}+00')")
    return ("CREATE TABLE product (id integer PRIMARY KEY, name text NOT NULL, quantity integer NOT NULL);\n"
            "CREATE TABLE movement (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,\n"
            "    product_id integer NOT NULL REFERENCES product, quantity integer NOT NULL,\n"
            "    at timestamptz NOT NULL DEFAULT clock_timestamp());\n"
            f"INSERT INTO product VALUES {products};\n"
            f"INSERT INTO movement (product_id, quantity, at) VALUES {', '.join(moves)};\n")


def events_sql(d) -> str:
    """The two given tables of part 5: 200,000 rows computed by the server, and a table left without vacuum."""
    return f"""CREATE TABLE event (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, account_id integer NOT NULL,
    kind text NOT NULL, status text NOT NULL, email text NOT NULL, created_at timestamptz NOT NULL,
    payload jsonb NOT NULL);
INSERT INTO event (account_id, kind, status, email, created_at, payload)
SELECT (g::bigint * 7919) % 4001, (ARRAY['login', 'view', 'order', 'refund'])[1 + g % 4],
       CASE WHEN g % 211 = 0 THEN '{d.rare_status}' ELSE 'done' END,
       'User' || (g * 31) % 50021 || '@Example.org', timestamptz '2026-01-01 00:00:00+00' + g * interval '97 s',
       jsonb_build_object('tag', 't' || (g * 13) % 1999, 'size', g % 100, 'ref', md5(g::text))
FROM generate_series(1, {EVENTS}) g;
CREATE INDEX event_kind_idx ON event (kind);
CREATE INDEX event_by_kind ON event (kind);
CREATE TABLE session (id integer PRIMARY KEY, data text NOT NULL, hits integer NOT NULL)
    WITH (autovacuum_enabled = false);
INSERT INTO session SELECT g, repeat(md5(g::text), 6), 0 FROM generate_series(1, {SESSIONS}) g;
""" + "UPDATE session SET hits = hits + 1;\n" * 5 + "VACUUM ANALYZE event;\nANALYZE session;\n"


def slow_queries(d, account: int, user_number: int, tag: int, since: str, limit: int) -> dict:
    """The four queries of part 5 (the grader asks their plans with values of its own)."""
    return {
        "history": f"SELECT id, kind, created_at FROM event WHERE account_id = {account} AND created_at >= '{since}' "
                   f"ORDER BY created_at DESC LIMIT {limit}",
        "queue": f"SELECT id, created_at FROM event WHERE status = '{d.rare_status}' ORDER BY created_at "
                 f"LIMIT {limit}",
        "email": f"SELECT id, email FROM event WHERE lower(email) = 'user{user_number}@example.org'",
        "tag": f"SELECT id, payload FROM event WHERE payload @> '{{\"tag\": \"t{tag}\"}}'",
    }


# (the statement, what is wrong with it)
ACCIDENTS = ("UPDATE orders SET amount = 0", "UPDATE orders SET customer = 'test'", "DELETE FROM orders WHERE id > 0")


def order_rows(d) -> dict:
    """The orders of part 6: ``base`` (in the base backup), ``day`` (added after it), ``changed`` (one amount
    corrected just before the accident) and ``expected``: the table just before the accident."""
    rng = _rng(d, "orders")
    first = rng.randint(1000, 4000)
    names = [n.capitalize() for n in FIRST_NAMES]
    rows = [(first + n, rng.choice(names), rng.randint(5, 900)) for n in range(rng.randint(360, 440))]
    cut = rng.randint(250, 300)
    changed = (rows[rng.randrange(cut)][0], rng.randint(1000, 9000))
    expected = [(i, name, changed[1] if i == changed[0] else amount) for i, name, amount in rows]
    return {"base": rows[:cut], "day": rows[cut:-1], "last": rows[-1], "changed": changed, "expected": expected,
            "late": (rows[-1][0] + 1, rng.choice(names), rng.randint(5, 900))}


def _values(rows) -> str:
    return ", ".join("(" + ", ".join(literal(v) for v in row) + ")" for row in rows)


def incident_script(d) -> str:
    """Write the history of part 6 on ``vault``: a cluster made, backed up, filled, damaged, then dropped.  Its
    transaction numbers go up to ``accident - 2`` in a loop of empty transactions; then a correction, the last
    order, the accident, a late order."""
    rows = order_rows(d)
    log = "/var/log/postgresql/postgresql-17-yesterday.log"
    return f"""set -e
cd /
mkdir -p {INCIDENT_DIR}/wal
chown -R postgres:postgres {INCIDENT_DIR}
pg_createcluster 17 yesterday -p 5999 -- --data-checksums >/dev/null
cat > {config_dir('yesterday')}/conf.d/history.conf <<'END'
archive_mode = on
archive_command = 'cp %p {INCIDENT_DIR}/wal/%f'
autovacuum = off
fsync = off
log_line_prefix = '%m [%p] %q%u@%d '
log_statement = 'mod'
log_checkpoints = off
END
pg_ctlcluster 17 yesterday start
sql() {{ runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 -p 5999 -d "$1" -f -; }}
echo 'CREATE DATABASE shop;' | sql postgres
sql shop <<'END' >/dev/null
SET log_statement = 'none';
CREATE TABLE orders (id integer PRIMARY KEY, customer text NOT NULL, amount integer NOT NULL);
INSERT INTO orders VALUES {_values(rows['base'])};
END
runuser -u postgres -- pg_basebackup -p 5999 -D {INCIDENT_DIR}/base -c fast
sql shop <<'END' >/dev/null
SET log_statement = 'none';
INSERT INTO orders VALUES {_values(rows['day'])};
DO $$ BEGIN WHILE pg_current_xact_id()::text::bigint < {d.accident - 3} LOOP COMMIT; END LOOP; END $$;
RESET log_statement;
UPDATE orders SET amount = {rows['changed'][1]} WHERE id = {rows['changed'][0]};
SELECT pg_sleep(0.4);
INSERT INTO orders VALUES {_values([rows['last']])};
SELECT pg_sleep(1.2);
{ACCIDENTS[d.accident_kind]};
SELECT pg_sleep(1.2);
INSERT INTO orders VALUES {_values([rows['late']])};
SELECT pg_switch_wal();
END
pg_ctlcluster 17 yesterday stop
grep 'postgres@shop' {log} > {INCIDENT_DIR}/server.log
chown postgres:postgres {INCIDENT_DIR}/server.log
pg_dropcluster 17 yesterday
"""


def ledger_rows(d) -> list:
    rng = _rng(d, "ledger")
    return [(n + 1, f"entry {rng.randint(1000, 9999)}", rng.randint(-500, 500)) for n in range(300)]


def article_rows(d) -> list:
    rng = _rng(d, "catalog")
    return [(n + 1, f"article {rng.randint(100, 999)}", rng.randint(10, 400), rng.randint(5, 9)) for n in range(25)]


def invoice_rows(d) -> list:
    rng = _rng(d, "invoice")
    return [(n + 1, d.tenants[n % len(d.tenants)], rng.randint(20, 900)) for n in range(30)]


# ---------------------------------------------------------------------------
# the solutions: one shell script per machine, run by the states and shown in the questions
# ---------------------------------------------------------------------------

def _heredoc(command: str, text: str) -> list:
    """*command* reading *text*.  The delimiter is not ``END``, a line of its own at the end of a PL/pgSQL body."""
    lines = text.rstrip("\n").split("\n")
    if "EOF" in lines:
        raise ValueError(f"the text given to {command!r} holds the delimiter of the heredoc")
    return [f"{command} <<'EOF'", *lines, "EOF"]


def psql(database: str = "postgres", port: int = DEFAULT_PORT) -> str:
    return "sudo -u postgres psql" + (f" -p {port}" if port != DEFAULT_PORT else "") + f" -d {database}"


def sol_part1(d) -> list:
    settings = (f"listen_addresses = '*'\nmax_connections = {d.connections}\nshared_buffers = {d.buffers}MB\n"
                f"work_mem = {d.work_mem}MB\nlog_min_duration_statement = {d.slow_ms}ms\n"
                "shared_preload_libraries = 'pg_stat_statements'\n")
    return ([f"pg_createcluster 17 {d.cluster} -p {d.port} -- --data-checksums"]
            + _heredoc(f"cat > {config_dir(d.cluster)}/conf.d/server.conf", settings)
            + [f"systemctl start {service(d.cluster)}",
               f"{psql(port=d.port)} -c 'CREATE EXTENSION pg_stat_statements'",
               f"{psql()} -c 'ALTER SYSTEM RESET maintenance_work_mem' -c 'SELECT pg_reload_conf()'"])


def sol_part2(d) -> list:
    s, o, a, g, r = d.schema, d.owner, d.app_role, d.group, d.reader
    rows = "SELECT, INSERT, UPDATE, DELETE"
    sql = f"""CREATE ROLE {o} NOLOGIN;
CREATE ROLE {a} LOGIN PASSWORD '{d.app_password}';
CREATE ROLE {g} NOLOGIN;
CREATE ROLE {r} LOGIN PASSWORD '{d.reader_password}' IN ROLE {g};
REVOKE CONNECT ON DATABASE sales FROM PUBLIC;
GRANT CONNECT ON DATABASE sales TO {a}, {g};
CREATE SCHEMA {s} AUTHORIZATION {o};
GRANT USAGE ON SCHEMA {s} TO {a}, {g};
ALTER DEFAULT PRIVILEGES FOR ROLE {o} IN SCHEMA {s} GRANT {rows} ON TABLES TO {a};
ALTER DEFAULT PRIVILEGES FOR ROLE {o} IN SCHEMA {s} GRANT SELECT ON TABLES TO {g};
SET ROLE {o};
SET search_path = {s};
\\i {SHOP_FILE}
"""
    hba = f"{config_dir(MAIN)}/pg_hba.conf"
    rules = (f"hostssl  sales  {a}  {d.ip('app')}/32  scram-sha-256\n"
             f"hostssl  sales  +{g}  {d.ip('admin')}/32  scram-sha-256\n")
    return (_heredoc(psql("sales"), sql) + [f"sed -i '/^host .*trust$/d' {hba}"] + _heredoc(f"cat >> {hba}", rules)
            + [f"systemctl reload {service(MAIN)}"])


def sol_part3(d) -> list:
    sql = f"""CREATE EXTENSION btree_gist;
CREATE TABLE room (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL UNIQUE,
    capacity integer NOT NULL CHECK (capacity BETWEEN 1 AND {d.max_capacity}));
CREATE TABLE member (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    email text NOT NULL UNIQUE,
    name text NOT NULL);
CREATE TABLE booking (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    room_id integer NOT NULL REFERENCES room ON DELETE RESTRICT,
    member_id integer NOT NULL REFERENCES member ON DELETE CASCADE,
    during tstzrange NOT NULL CHECK (NOT isempty(during)),
    EXCLUDE USING gist (room_id WITH =, during WITH &&));
\\copy room (id, name, capacity) FROM 'rooms.csv' WITH (FORMAT csv, HEADER)
\\copy member (id, email, name) FROM 'members.csv' WITH (FORMAT csv, HEADER)
CREATE TEMP TABLE line (id integer, room_id integer, member_id integer, starts timestamptz, ends timestamptz);
\\copy line FROM 'bookings.csv' WITH (FORMAT csv, HEADER)
CREATE TABLE rejected AS SELECT id FROM line l
    WHERE l.ends <= l.starts
       OR NOT EXISTS (SELECT FROM room r WHERE r.id = l.room_id)
       OR EXISTS (SELECT FROM line e WHERE e.id < l.id AND e.room_id = l.room_id
                  AND e.starts < e.ends AND e.starts < l.ends AND l.starts < e.ends);
INSERT INTO booking OVERRIDING SYSTEM VALUE
    SELECT id, room_id, member_id, tstzrange(starts, ends) FROM line
    WHERE id NOT IN (SELECT id FROM rejected) ORDER BY id;
SELECT setval(pg_get_serial_sequence('room', 'id'), max(id)) FROM room;
SELECT setval(pg_get_serial_sequence('member', 'id'), max(id)) FROM member;
SELECT setval(pg_get_serial_sequence('booking', 'id'), max(id)) FROM booking;
"""
    return [f"cd {BOOKING_DIR}"] + _heredoc(psql("booking"), sql)


def sol_part4(d) -> list:
    sql = f"""CREATE FUNCTION take_stock(p_product integer, p_quantity integer) RETURNS integer
LANGUAGE plpgsql AS $$
DECLARE
    left_over integer;
BEGIN
    SELECT quantity - p_quantity INTO left_over FROM product WHERE id = p_product FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'unknown product %', p_product USING ERRCODE = '{d.unknown_state}';
    END IF;
    IF left_over < 0 THEN
        RAISE EXCEPTION 'not enough of product %', p_product USING ERRCODE = '{d.short_state}';
    END IF;
    UPDATE product SET quantity = left_over WHERE id = p_product;
    INSERT INTO movement (product_id, quantity) VALUES (p_product, p_quantity);
    RETURN left_over;
END
$$;

CREATE TABLE product_audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at timestamptz NOT NULL DEFAULT clock_timestamp(),
    operation text NOT NULL,
    old_row jsonb,
    new_row jsonb);
CREATE FUNCTION audit_product() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND OLD IS NOT DISTINCT FROM NEW THEN
        RETURN NULL;
    END IF;
    INSERT INTO product_audit (operation, old_row, new_row) VALUES (TG_OP, to_jsonb(OLD), to_jsonb(NEW));
    RETURN NULL;
END
$$;
CREATE TRIGGER product_audit AFTER INSERT OR UPDATE OR DELETE ON product
    FOR EACH ROW EXECUTE FUNCTION audit_product();

CREATE VIEW movement_history AS
    SELECT id, product_id, at, quantity,
           sum(quantity) OVER w AS running_total,
           lag(quantity) OVER w AS previous
    FROM movement WINDOW w AS (PARTITION BY product_id ORDER BY at, id);
"""
    return _heredoc(psql("stock"), sql)


def sol_part5(d) -> list:
    sql = f"""CREATE INDEX event_history_idx ON event (account_id, created_at);
CREATE INDEX event_queue_idx ON event (created_at) WHERE status = '{d.rare_status}';
CREATE INDEX event_email_idx ON event (lower(email));
CREATE INDEX event_payload_idx ON event USING gin (payload);
DROP INDEX event_by_kind;
ANALYZE event;
ALTER TABLE session RESET (autovacuum_enabled);
VACUUM FULL session;
"""
    return _heredoc(psql("events"), sql)


def sol_part6(d) -> list:
    archive, backup = f"{BACKUP_DIR}/{d.archive}", f"{BACKUP_DIR}/{d.backup}"
    archiving = f"archive_mode = on\narchive_command = 'test ! -f {archive}/%f && cp %p {archive}/%f'\n"
    recovery = (f"restore_command = 'cp {INCIDENT_DIR}/wal/%f %p'\nrecovery_target_xid = '{d.accident}'\n"
                "recovery_target_inclusive = off\nrecovery_target_action = promote\n")
    return ([f"install -d -o postgres -g postgres {BACKUP_DIR} {archive}"]
            + _heredoc(f"cat > {config_dir(MAIN)}/conf.d/archive.conf", archiving)
            + [f"systemctl restart {service(MAIN)}",
               f"sudo -u postgres pg_basebackup -D {backup} -c fast",
               f"{BIN_DIR}/pg_verifybackup {backup}",
               f"cat {INCIDENT_DIR}/server.log",
               f"{BIN_DIR}/pg_waldump --rmgr=Transaction {INCIDENT_DIR}/wal/000000010000000000000003 | tail -n 6",
               f"pg_createcluster 17 {RESCUE} -p {d.rescue_port}",
               f"rm -rf {data_dir(RESCUE)}",
               f"cp -a {INCIDENT_DIR}/base {data_dir(RESCUE)}"]
            + _heredoc(f"cat > {config_dir(RESCUE)}/conf.d/recovery.conf", recovery)
            + [f"sudo -u postgres touch {data_dir(RESCUE)}/recovery.signal",
               f"systemctl start {service(RESCUE)}"])


REPLICATION_RULES = ("hostssl  replication  replicator  samenet  scram-sha-256\n"
                     "hostssl  postgres     rewinder    samenet  scram-sha-256\n")


def sol_part7(d) -> list:
    """The steps of part 7 in order: ``(machine, lines)``."""
    hba = _heredoc(f"cat >> {config_dir(MAIN)}/pg_hba.conf", REPLICATION_RULES)
    data = data_dir(MAIN)
    conninfo = (f"primary_conninfo = 'host=west user=replicator password={d.replication_password}'\n"
                f"primary_slot_name = '{d.east_slot}'\n")
    return [
        ("east", hba + [f"systemctl reload {service(MAIN)}",
                        f"{psql()} -c \"SELECT pg_create_physical_replication_slot('{d.west_slot}')\""]),
        ("west", hba + [f"systemctl stop {service(MAIN)}", f"rm -rf {data}",
                        f"sudo -u postgres PGPASSWORD={d.replication_password} pg_basebackup -h east -U replicator "
                        f"-D {data} -R -S {d.west_slot} -c fast",
                        f"systemctl start {service(MAIN)}"]),
        ("east", [f"systemctl stop {service(MAIN)}"]),
        ("west", [f"{psql()} -c 'SELECT pg_promote()' -c CHECKPOINT "
                  f"-c \"SELECT pg_create_physical_replication_slot('{d.east_slot}')\""]),
        ("east", [f"sudo -u postgres PGPASSWORD={d.rewind_password} {BIN_DIR}/pg_rewind -D {data} \\",
                  "    --source-server='host=west user=rewinder dbname=postgres'",
                  f"sudo -u postgres touch {data}/standby.signal"]
         + _heredoc(f"sudo -u postgres tee {data}/postgresql.auto.conf", conninfo)
         + [f"systemctl start {service(MAIN)}"]),
    ]


def sol_bonus_logical(d) -> list:
    source = f"host=core dbname=catalog user={d.publisher} password={d.publisher_password}"
    publication = (f"CREATE PUBLICATION {d.publication} FOR TABLE article (id, name, price), stock_level;")
    tables = """CREATE TABLE article (id integer PRIMARY KEY, name text NOT NULL, price integer NOT NULL);
CREATE TABLE stock_level (article_id integer PRIMARY KEY, quantity integer NOT NULL);
"""
    return (_heredoc(f'psql "{source}"', publication)
            + ["sudo -u postgres createdb mirror"]
            + _heredoc(psql("mirror"), tables + f"CREATE SUBSCRIPTION {d.subscription}\n"
                                                f"    CONNECTION '{source}'\n    PUBLICATION {d.publication};"))


def sol_bonus_pooler(d) -> list:
    config = f"""[databases]
portal = host={d.ip('core')} dbname=portal

[pgbouncer]
listen_addr = *
listen_port = {POOLER_PORT}
unix_socket_dir = /var/run/postgresql
logfile = /var/log/postgresql/pgbouncer.log
pidfile = /var/run/postgresql/pgbouncer.pid
auth_type = scram-sha-256
auth_file = /etc/pgbouncer/userlist.txt
pool_mode = transaction
default_pool_size = {d.pool}
max_client_conn = 200
"""
    return (_heredoc("cat > /etc/pgbouncer/pgbouncer.ini", config)
            + _heredoc("cat > /etc/pgbouncer/userlist.txt", f'"{d.web_role}" "{d.web_password}"')
            + ["systemctl enable pgbouncer", "systemctl restart pgbouncer"])


def sol_bonus_rls(d) -> list:
    return _heredoc(psql("tenants"), """ALTER TABLE invoice ENABLE ROW LEVEL SECURITY;
ALTER TABLE invoice FORCE ROW LEVEL SECURITY;
CREATE POLICY own_invoices ON invoice USING (tenant = current_user) WITH CHECK (tenant = current_user);
ALTER VIEW invoice_total SET (security_invoker = true);
""")


def sol_bonus_patroni(d) -> list:
    """``(machine, lines)`` in order: the first machine takes the lead, the second one clones it."""
    config = f"/etc/patroni/17-{d.ha_cluster}.yml"

    def join(machine):
        return (_heredoc("cat > /etc/patroni/dcs.yml", f"etcd3:\n  host: {d.ip('etcd')}:2379")
                + [f"pg_createconfig_patroni --hostip={d.ip(machine)} --network={d.nets.lan} 17 {d.ha_cluster}",
                   f"systemctl enable --now patroni@17-{d.ha_cluster}"])

    listed = f"sudo -u postgres patronictl -c {config} list"
    return [
        ("ha1", join("ha1") + [f"until {listed} | grep -q 'Leader.*running'; do sleep 1; done"]),
        ("ha2", join("ha2") + [f"until {listed} | grep -q 'Replica.*streaming'; do sleep 1; done",
                               f"sudo -u postgres patronictl -c {config} switchover --leader ha1 --candidate ha2 "
                               "--force",
                               f"until {listed} | grep -q 'Replica.*streaming'; do sleep 1; done", listed]),
    ]


def _script(lines) -> str:
    return "\n".join(lines)


def _steps(steps) -> str:
    """The solution of a part done on several machines, one block per step."""
    return "\n\n".join(f"On `{machine}`:\n\n```\n{_script(lines)}\n```" for machine, lines in steps)


# ---------------------------------------------------------------------------
# what initial runs on each machine
# ---------------------------------------------------------------------------

def _cluster_lines(config: str = '', options: str = '', rules: str = '') -> list:
    """The cluster ``main`` of a machine, started now and with the machine."""
    lines = ["set -e", "cd /", f"pg_createcluster 17 {MAIN}{options} >/dev/null"]
    if config:
        lines += _heredoc(f"cat > {config_dir(MAIN)}/conf.d/server.conf", config)
    if rules:
        lines += _heredoc(f"cat >> {config_dir(MAIN)}/pg_hba.conf", rules)
    return lines + ["systemctl enable postgresql >/dev/null 2>&1", f"systemctl start {service(MAIN)}"]


def _load(database: str, sql: str) -> list:
    return _heredoc(f"runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 -d {database} -f - >/dev/null", sql)


NETWORK = "listen_addresses = '*'\n"
CHECKSUMS = " -- --data-checksums"
OLD_RULE = "# the office network, until every program has its password\nhost    all    all    samenet    trust\n"


def shop_sql() -> str:
    return """-- The tables of the shop. They are created in the first schema of search_path, by the current role.
CREATE TABLE customer (id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY, name text NOT NULL);
CREATE TABLE purchase (id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    customer_id integer NOT NULL REFERENCES customer, amount integer NOT NULL);
INSERT INTO customer (name) VALUES ('Alice'), ('Bruno'), ('Chloe');
INSERT INTO purchase (customer_id, amount) VALUES (1, 30), (2, 45), (1, 12);
"""


def slow_file(d) -> str:
    texts = slow_queries(d, d.account, d.user_number, d.tag, "2026-03-01", 20)
    notes = {"history": "1. the last events of an account", "queue": "2. the oldest events that wait for a person",
             "email": "3. a user, whatever the case of the address", "tag": "4. the events that carry a tag"}
    return "".join(f"-- {notes[key]}\n{text};\n\n" for key, text in texts.items())


def setup_scripts(d) -> dict:
    """``{machine: lines}``, run as root."""
    password = literal
    t = d.tenants
    return {
        "db1": _cluster_lines()
        + _heredoc(f"cat > {MEMORY_FILE}", f"maintenance_work_mem = {d.memory_file}MB\n")
        + _load("postgres", f"ALTER SYSTEM SET maintenance_work_mem = '{d.memory_auto}MB';\nSELECT pg_reload_conf();"),
        "db2": _cluster_lines(NETWORK)
        + _heredoc("cat > /tmp/old_rule", OLD_RULE)
        + [f"cat {config_dir(MAIN)}/pg_hba.conf >> /tmp/old_rule",
           f"cat /tmp/old_rule > {config_dir(MAIN)}/pg_hba.conf", "rm /tmp/old_rule",
           f"systemctl reload {service(MAIN)}"]
        + _load("postgres", "CREATE DATABASE sales;"),
        "dev": _cluster_lines()
        + _load("postgres", "CREATE DATABASE booking;\nCREATE DATABASE stock;\nCREATE DATABASE events;\n"
                            "CREATE DATABASE tenants;")
        + _load("stock", stock_sql(d)) + _load("events", events_sql(d))
        + _load("tenants", f"""CREATE ROLE {d.tenant_owner} NOLOGIN;
CREATE ROLE {t[0]} NOLOGIN;
CREATE ROLE {t[1]} NOLOGIN;
CREATE ROLE {t[2]} NOLOGIN;
CREATE TABLE invoice (id integer PRIMARY KEY, tenant text NOT NULL, amount integer NOT NULL);
INSERT INTO invoice VALUES {_values(invoice_rows(d))};
CREATE VIEW invoice_total AS SELECT tenant, count(*) AS invoices, sum(amount) AS total FROM invoice GROUP BY tenant;
ALTER TABLE invoice OWNER TO {d.tenant_owner};
ALTER VIEW invoice_total OWNER TO {d.tenant_owner};
GRANT SELECT, INSERT, UPDATE, DELETE ON invoice TO {', '.join(t)};
GRANT SELECT ON invoice_total TO {', '.join(t)};"""),
        "vault": [f"bash -s <<'SCRIPT'\n{incident_script(d)}SCRIPT"] + _cluster_lines(),
        "east": _cluster_lines(NETWORK + "wal_keep_size = 256MB\n", CHECKSUMS)
        + _load("postgres", f"""CREATE ROLE replicator LOGIN REPLICATION PASSWORD {password(d.replication_password)};
CREATE ROLE rewinder LOGIN PASSWORD {password(d.rewind_password)};
GRANT EXECUTE ON FUNCTION pg_ls_dir(text, boolean, boolean), pg_stat_file(text, boolean),
    pg_read_binary_file(text), pg_read_binary_file(text, bigint, bigint, boolean) TO rewinder;
CREATE DATABASE ledger;""")
        + _load("ledger", "CREATE TABLE entry (id integer PRIMARY KEY, label text NOT NULL, amount integer NOT NULL);\n"
                          f"INSERT INTO entry VALUES {_values(ledger_rows(d))};"),
        "west": _cluster_lines(NETWORK + "wal_keep_size = 256MB\n"),
        "core": _cluster_lines(NETWORK + "wal_level = logical\n",
                               rules=f"hostssl catalog {d.publisher} samenet scram-sha-256\n"
                                     f"hostssl portal {d.web_role} samenet scram-sha-256\n")
        + _load("postgres", f"""CREATE ROLE {d.publisher} LOGIN REPLICATION PASSWORD {password(d.publisher_password)};
CREATE ROLE {d.web_role} LOGIN PASSWORD {password(d.web_password)} CONNECTION LIMIT {d.web_limit};
CREATE DATABASE catalog OWNER {d.publisher};
CREATE DATABASE portal OWNER {d.web_role};""")
        + _load("catalog", f"""SET ROLE {d.publisher};
CREATE TABLE article (id integer PRIMARY KEY, name text NOT NULL, price integer NOT NULL, cost integer NOT NULL);
CREATE TABLE stock_level (article_id integer PRIMARY KEY, quantity integer NOT NULL);
CREATE TABLE supplier (id integer PRIMARY KEY, name text NOT NULL, iban text NOT NULL);
INSERT INTO article VALUES {_values(article_rows(d))};
INSERT INTO stock_level SELECT id, id * 3 FROM article;
INSERT INTO supplier VALUES (1, 'Northwind', 'XX00 1111');"""),
        "etcd": _heredoc("cat > /etc/default/etcd",
                         "ETCD_NAME=etcd\nETCD_LISTEN_CLIENT_URLS=http://0.0.0.0:2379\n"
                         f"ETCD_ADVERTISE_CLIENT_URLS=http://{d.ip('etcd')}:2379\n")
        + ["systemctl enable etcd >/dev/null 2>&1", "systemctl restart etcd"],
    }


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------

class NetScheme(NetScheme0):
    _machine_specs = {
        "admin": {"image": IMAGE, "color": "lightblue", "weight": WEIGHTS["admin"]},
        "app": {**INIT, "color": "lightblue", "weight": WEIGHTS["app"]},
        "db1": {**INIT, "color": "lightyellow", "weight": WEIGHTS["db1"]},
        "db2": {**INIT, "color": "lightyellow", "weight": WEIGHTS["db2"]},
        "dev": {**INIT, "color": "lightgreen", "weight": WEIGHTS["dev"]},
        "vault": {**INIT, "color": "lightyellow", "weight": WEIGHTS["vault"]},
        "east": {**INIT, "color": "orange", "weight": WEIGHTS["east"]},
        "west": {**INIT, "color": "orange", "weight": WEIGHTS["west"]},
        "core": {**INIT, "color": "lightgrey", "allow_connection": False, "weight": WEIGHTS["core"]},
        "etcd": {**INIT, "color": "lightgrey", "allow_connection": False, "weight": WEIGHTS["etcd"]},
        "ha1": {**INIT, "color": "pink", "weight": WEIGHTS["ha1"]},
        "ha2": {**INIT, "color": "pink", "weight": WEIGHTS["ha2"]},
        "probe": {"image": IMAGE, "hidden": True, "allow_connection": False, "weight": WEIGHTS["probe"]},
    }
    _network_specs = {"lan": {"mode": "switch", "color": "lightblue"}}
    _topology = {"lan": {m: 0 for m in MACHINES}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.net_config = {m: [([getattr(self.data.ips, m)], [])] for m in MACHINES}
        self.informations = self._informations()

    # -- the course ----------------------------------------------------------------------------

    def _informations(self):
        return (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("Clusters and their tools"), tag="cluster")
            + tr("""
A PostgreSQL server process serves one **cluster**: a data directory, a port, a set of databases and a set of
roles common to them. A machine can run several clusters. Debian names each one by a version and a name, and adds
its own commands around the tools of PostgreSQL:

| command | what it does |
|---------|--------------|
| `pg_lsclusters` | lists the clusters: port, state, data directory, log file |
| `pg_createcluster 17 lab1 -p 5599 -- OPTIONS` | makes a cluster; what follows `--` goes to `initdb` |
| `pg_dropcluster 17 lab1` | removes a stopped cluster **and its data** |
| `systemctl start postgresql@17-lab1` | starts it (`stop`, `restart`, `reload` too) |

For the cluster `lab1`, the data are in `/var/lib/postgresql/17/lab1`, the configuration **apart** in
`/etc/postgresql/17/lab1`, the log in `/var/log/postgresql/postgresql-17-lab1.log`. The tools a normal user does
not need (`pg_verifybackup`, `pg_waldump`, `pg_rewind`…) are in `/usr/lib/postgresql/17/bin`, which is not in the
`PATH`.

With `initdb --data-checksums` every page carries a checksum: a damaged disk is reported at the first read instead
of giving wrong data. PostgreSQL 17 does not do it unless it is asked; `SHOW data_checksums` tells.
""")
            + info_subtitle(tr("psql"), tag="psql")
            + tr("""
`psql` is the client. On the server itself, the account `postgres` of the system is let in as the superuser
`postgres`, without a password:

```
sudo -u postgres psql                          # the first cluster (port 5432), database postgres
sudo -u postgres psql -p 5599 -d mydb          # another cluster, another database
psql "host=10.0.0.9 dbname=mydb user=bob"      # over the network
```

SQL statements end with `;`. The commands that start with `\\` belong to `psql`: `\\l` lists the databases, `\\dt`
the tables, `\\d name` describes an object, `\\du` lists the roles, `\\dp` the privileges, `\\c mydb` changes the
database, `\\i file.sql` runs a file, `\\x` shows one column per line, `\\h CREATE TABLE` gives the syntax,
`\\q` leaves.

Each statement is a transaction, unless `BEGIN` opens one: then `COMMIT` keeps everything, `ROLLBACK` undoes
everything, `CREATE TABLE` included.
""")
            + info_subtitle(tr("Settings: which file wins"), tag="settings")
            + tr("""
A setting can be written in several places. The last one read wins:

1. `postgresql.conf`, in the configuration directory;
2. the files `conf.d/*.conf` beside it, in alphabetical order: the place for your own settings;
3. `postgresql.auto.conf`, in the **data** directory, written by `ALTER SYSTEM SET name = 'value'` and emptied by
   `ALTER SYSTEM RESET name`;
4. the settings of a database or a role (`ALTER DATABASE … SET`, `ALTER ROLE … SET`), then `SET` in a session.

The server says what it uses, and why:

```
SELECT name, setting, unit, sourcefile, pending_restart FROM pg_settings WHERE name = 'work_mem';
SELECT sourcefile, name, setting, applied FROM pg_file_settings;
```

Most settings change with a `reload` (or `SELECT pg_reload_conf()`). Those the server needs when it starts
(`listen_addresses`, `max_connections`, `shared_buffers`, `shared_preload_libraries`) wait for a **restart**; until
then `pending_restart` is true.

| setting | role |
|---------|------|
| `listen_addresses` | the addresses the server listens on: `localhost` by default, `'*'` for all |
| `shared_buffers` | the cache shared by all the processes |
| `work_mem` | the memory of **one** sort or hash, before it goes to disk |
| `log_min_duration_statement` | statements slower than this are written in the log |

An **extension** adds objects to one database: `CREATE EXTENSION name`. `pg_stat_statements` counts the statements
and their times; it also needs its library in `shared_preload_libraries`.
""")
            + info_subtitle(tr("Roles, ownership and privileges"), tag="roles")
            + tr("""
A **role** is a user (`LOGIN`), a group (`NOLOGIN`), or both. `GRANT staff TO bob` (or `CREATE ROLE bob … IN ROLE
staff`) makes `bob` a member, who has the privileges of the group.

An object belongs to the role that created it, and its owner may do anything with it. An application should
therefore **not** own its tables: it could drop them. The usual arrangement:

- an owner that nobody logs in as (`NOLOGIN`); an administrator takes its place with `SET ROLE owner`, and goes back
  with `RESET ROLE`;
- a role for the application, which reads and writes rows;
- a group for those who read, with its members.

To read a table, a role needs three doors open: `CONNECT` on the database (given to everybody, `PUBLIC`, by
default), `USAGE` on the schema, `SELECT` on the table.

`GRANT SELECT ON ALL TABLES IN SCHEMA hr TO staff` covers the tables that exist **now**. For those to come:

```
ALTER DEFAULT PRIVILEGES FOR ROLE hr_owner IN SCHEMA hr GRANT SELECT ON TABLES TO staff;
```

This applies to the tables that `hr_owner` will create, not to those of another role. A **schema** is a directory
of tables in a database; `CREATE SCHEMA hr AUTHORIZATION hr_owner` gives it to its owner, and `SET search_path = hr`
chooses where the names without a schema go.
""")
            + info_subtitle(tr("Who may log in: pg_hba.conf"), tag="hba")
            + tr("""
Before any password, the server looks for a line of `pg_hba.conf` (in the configuration directory) that fits the
connection. **The first line that fits decides**, alone: if its method refuses, the next lines are not tried. If no
line fits, the connection is refused.

```
# type   database  user     address          method
local    all       postgres                  peer
hostssl  hr        bob      192.0.2.15/32    scram-sha-256
hostssl  hr        +staff   192.0.2.0/24     scram-sha-256
```

- `local` is the socket of the machine, `host` any connection by the network, `hostssl` only an encrypted one;
- `+staff` means the members of the group `staff`; `samenet` the network of the server;
- `peer` trusts the account of the system, `scram-sha-256` asks for the password, `trust` asks for **nothing**.

After a change: `systemctl reload postgresql@17-lab1`. `SELECT * FROM pg_hba_file_rules` shows the lines in order,
with the errors. To try a login with and without encryption, add `sslmode=require` or `sslmode=disable` to the
connection string. Debian gives each cluster a certificate, so TLS works at once.

Keep the lines `local all postgres peer` and `local all all peer`: without them you lock yourself out, and the
evaluation too.
""")
            + info_subtitle(tr("Constraints that do the work"), tag="constraints")
            + tr("""
A rule written in the table holds for every program, today and later.

```
CREATE TABLE employee (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    login text NOT NULL UNIQUE,
    grade integer NOT NULL CHECK (grade BETWEEN 1 AND 9),
    office_id integer NOT NULL REFERENCES office ON DELETE RESTRICT);
```

- `GENERATED ALWAYS AS IDENTITY` numbers the rows from a **sequence**. An `INSERT` that gives the number itself needs
  `OVERRIDING SYSTEM VALUE`; `COPY` takes the numbers of the file.
- `REFERENCES` refuses a value that is not in the other table. When the row referred to is deleted, `ON DELETE
  RESTRICT` refuses, `ON DELETE CASCADE` deletes the rows that depend on it.
- `CHECK` refuses a row when its condition is **false**. A condition that gives `NULL` lets the row in.

A **range** is a single value with two ends: `tstzrange(a, b)` holds the times from `a` included to `b` excluded,
written `[a,b)`. `&&` tells if two ranges overlap. Two ranges where one ends when the other starts do not. An empty
range overlaps nothing, and its ends are `NULL`; `isempty()` finds it.

`UNIQUE` refuses two equal values. `EXCLUDE` generalises it: no two rows may satisfy **all** the operators given.

```
EXCLUDE USING gist (car_id WITH =, period WITH &&)
```

A car cannot be lent twice at the same time. The index behind it is a GiST index; the extension `btree_gist` lets it
handle `=` on plain types.
""")
            + info_subtitle(tr("Loading a file"), tag="copy")
            + tr("""
`COPY` loads a file of the **server**, with the rights of the server. `\\copy`, a command of `psql` written on one
line, reads the file of the **client**:

```
\\copy employee (id, login) FROM 'employee.csv' WITH (FORMAT csv, HEADER)
```

`COPY` stops at the first row refused and keeps nothing. For a file you do not trust, load it first in a table
without constraints, sort the rows with SQL, then `INSERT … SELECT` the good ones.

`COPY` and `OVERRIDING SYSTEM VALUE` do not move the sequence: it still stands at the beginning, and the next plain
`INSERT` meets a number already taken. Put it after the last one:

```
SELECT setval(pg_get_serial_sequence('employee', 'id'), max(id)) FROM employee;
```
""")
            + info_subtitle(tr("Functions, and two sessions at once"), tag="plpgsql")
            + tr("""
```
CREATE FUNCTION raise_grade(p_id integer, p_by integer) RETURNS integer
LANGUAGE plpgsql AS $$
DECLARE
    new_grade integer;
BEGIN
    UPDATE employee SET grade = grade + p_by WHERE id = p_id RETURNING grade INTO new_grade;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no employee %', p_id USING ERRCODE = 'HR404';
    END IF;
    RETURN new_grade;
END
$$;
SELECT raise_grade(7, 1);
```

An exception undoes everything the statement did. Its `ERRCODE`, five characters (`SQLSTATE`), is what a program
tests; `\\set VERBOSITY verbose` makes `psql` show it.

PostgreSQL keeps several versions of a row (**MVCC**): a reader never waits, it sees the version committed when its
statement began. So a function that reads a value, decides, then writes, can decide on a value another session is
changing at that moment: one of the two changes is lost. Two ways out:

- `SELECT … FOR UPDATE` reads the row and **locks** it until the end of the transaction. A second session that asks
  for the same row waits, then reads the new version;
- one single `UPDATE … WHERE …` that tests and writes together: it locks the row and tests it again after the wait.

To see it, open two `psql`: `BEGIN` in the first, call the function there, call it in the second, then `COMMIT` in
the first.
""")
            + info_subtitle(tr("Triggers and window functions"), tag="trigger")
            + tr("""
A **trigger** calls a function for each row changed. The function takes no argument and returns `trigger`; `TG_OP` holds
`INSERT`, `UPDATE` or `DELETE`, `OLD` the row before, `NEW` the row after (`NULL` where there is none). `to_jsonb(NEW)`
turns a row into a JSON document. `IS DISTINCT FROM` compares and accepts `NULL`.

```
CREATE TRIGGER employee_log AFTER INSERT OR UPDATE OR DELETE ON employee
    FOR EACH ROW EXECUTE FUNCTION log_employee();
```

A **window function** computes over the rows around the current one, without grouping them:

```
SELECT office_id, login,
       count(*) OVER w AS arrived,           -- so far, in this office
       lag(login) OVER w AS arrived_before   -- the previous one, NULL for the first
FROM employee WINDOW w AS (PARTITION BY office_id ORDER BY id);
```

With an `ORDER BY` in the window, `sum()` and `count()` run from the first row of the partition to the current one.
""")
            + info_subtitle(tr("Reading a plan, choosing an index"), tag="index")
            + tr("""
`EXPLAIN query` shows the plan, `EXPLAIN ANALYZE query` runs the query and adds the real times. `Seq Scan` reads the
whole table; `Index Scan` and `Bitmap Index Scan` go through an index; a `Sort` means that no index gave the order.
`\\timing` shows the time of each statement.

| the query | the index |
|-----------|-----------|
| `WHERE a = … AND b > … ORDER BY b` | on `(a, b)`: the column tested for equality first; the index then gives the order |
| always the same rare value: `WHERE state = 'new' ORDER BY d` | **partial**: `ON t (d) WHERE state = 'new'`, tiny |
| an expression: `WHERE upper(code) = …` | on the **expression**: `ON t (upper(code))` |
| what a `jsonb` contains: `WHERE doc @> '{"k": 1}'` | `USING gin (doc)` |

Each index is written at each change of the table: one that serves nobody, or that says the same as another, is a
pure cost. `\\d table` lists them.
""")
            + info_subtitle(tr("Dead rows and VACUUM"), tag="vacuum")
            + tr("""
An `UPDATE` writes a new version of the row and leaves the old one in place; a `DELETE` leaves the row. `VACUUM`
marks this space as free **for the same table**, and the server does it by itself (*autovacuum*), unless a table
says otherwise (`\\d+ table` shows its options, `ALTER TABLE … RESET (option)` removes one).

```
SELECT relname, n_live_tup, n_dead_tup, last_autovacuum FROM pg_stat_user_tables;
SELECT pg_size_pretty(pg_relation_size('employee'));
```

A table already swollen does not shrink with `VACUUM`. `VACUUM FULL` writes it again, compact, and gives the space
back to the system; nobody can use the table meanwhile.
""")
            + info_subtitle(tr("The WAL, its archive, base backups"), tag="backup")
            + tr("""
Every change is written first in the **WAL** (*write-ahead log*), files of 16 MB in `pg_wal`. A copy of the data
directory (a **base backup**) and all the WAL written since then rebuild the cluster at any moment after the
backup.

```
archive_mode = on                       # needs a restart
archive_command = 'test ! -f /safe/%f && cp %p /safe/%f'
```

The server runs this command, as `postgres`, for each finished file: `%p` is its path, `%f` its name. The command must
succeed only when the file is safe, and must **never overwrite** a file already there. `SELECT pg_switch_wal()`
finishes the current file; `pg_stat_archiver` counts the successes and the failures.

`pg_basebackup -D directory -c fast` copies a running cluster, with a manifest that lists each file and its checksum;
`pg_verifybackup directory` checks the copy against it. A backup nobody has checked is only a hope.
""")
            + info_subtitle(tr("Going back in time"), tag="pitr")
            + tr("""
To restore a cluster up to a chosen moment:

1. put the base backup in place of the data directory, owned by `postgres`, mode 700;
2. write in `conf.d` where the archived WAL is, and where to stop (below);
3. create the empty file `recovery.signal` in the data directory, and start the cluster. Its log tells where the
   recovery stopped.

```
restore_command = 'cp /safe/%f %p'
recovery_target_xid = '815'           # or recovery_target_time = '2031-05-04 10:15:00+00'
recovery_target_inclusive = off       # stop just before it
recovery_target_action = promote      # then open the cluster; by default it only pauses
```

Do it in a **new** cluster, never on the damaged one: a wrong target can then be tried again. On Debian, make the
cluster with `pg_createcluster`, then replace its data directory.

Each transaction that writes has a number, its *xid*. The log of the server gives the time of a statement; the WAL
gives the number of the transaction committed at that time:

```
pg_waldump --rmgr=Transaction FIRST_FILE [LAST_FILE]
```
""")
            + info_subtitle(tr("A standby"), tag="standby")
            + tr("""
A **standby** is a copy of a cluster that receives the WAL of its **primary** without end and applies it. It answers
queries, read only. To build one:

- on the primary: a role with `REPLICATION`; a line of `pg_hba.conf` whose database is the word `replication` (`all`
  does not cover it); a **replication slot**, which keeps the WAL the standby has not read yet:
  `SELECT pg_create_physical_replication_slot('name')`;
- on the standby: an empty data directory, then the command below.

```
pg_basebackup -h PRIMARY -U ROLE -D DIRECTORY -R -S SLOT -c fast
```

`-R` writes the file `standby.signal` and, in `postgresql.auto.conf`, the address of the primary
(`primary_conninfo`) and the slot (`primary_slot_name`).

`pg_stat_replication` on the primary and `pg_stat_wal_receiver` on the standby show the link; `pg_is_in_recovery()`
is true on a standby. On Debian the files of `/etc/postgresql` are not in the copy: `pg_hba.conf` and `conf.d` must be
written on **both** machines.
""")
            + info_subtitle(tr("Changing the primary"), tag="rewind")
            + tr("""
`SELECT pg_promote()` turns a standby into a primary. It then writes on a new **timeline**, a number in the names of
the WAL files. **The old primary must be stopped first**: two primaries accept different writes, and one of them will be
lost.

The old primary cannot simply follow the new one: it may hold changes the other never received. `pg_rewind`, run
on the stopped cluster, brings it back to the point where the two parted by copying only the blocks that differ:

```
pg_rewind -D DIRECTORY --source-server='host=NEW user=ROLE dbname=postgres'
```

- It needs checksums (or `wal_log_hints`), and the WAL since the last common checkpoint: `wal_keep_size` keeps some.
- The new primary must have written a checkpoint since its promotion: run `CHECKPOINT` there.
- It copies `postgresql.auto.conf` too, so the one it leaves is that of the **other** machine. Before the start,
  write there the right `primary_conninfo` and `primary_slot_name`, and create `standby.signal`.
- A slot is not copied to a standby: create on the new primary the one its own standby will use.
""")
            + info_subtitle(tr("Logical replication"), tag="logical")
            + tr("""
The replication above copies a whole cluster. **Logical** replication sends the changes of chosen tables, row by row,
to a server that is otherwise free (another version, other tables, writes of its own).

```
CREATE PUBLICATION staff_pub FOR TABLE employee (id, login), office;              -- at the source
CREATE SUBSCRIPTION staff_sub CONNECTION 'host=… dbname=… user=… password=…'      -- at the destination
    PUBLICATION staff_pub;
```

The source needs `wal_level = logical`. A list of columns leaves the others out; it must hold the primary key. The
definitions are not sent: create the tables at the destination first. The subscription copies the rows already there,
then follows. `pg_publication_tables`, `pg_stat_subscription` and the log of the server show what happens.
""")
            + info_subtitle(tr("A pooler: PgBouncer"), tag="pooler")
            + tr("""
A connection is a process of the server, with its memory: a few hundred are many. **PgBouncer** accepts thousands of
clients and shares a few server connections between them. With `pool_mode = session` a client keeps its server
connection until it leaves; with `transaction`, until the end of each transaction, so what belongs to a session (`SET`,
`LISTEN`) no longer works.

```
[databases]
hr = host=192.0.2.15 dbname=hr
[pgbouncer]
listen_addr = *
listen_port = 6432
auth_type = scram-sha-256
auth_file = /etc/pgbouncer/userlist.txt
pool_mode = transaction
default_pool_size = 10
```

`default_pool_size` counts the server connections for each couple (database, user). The file of users holds one line
`"user" "password"` per user. The configuration is `/etc/pgbouncer/pgbouncer.ini`, the log
`/var/log/postgresql/pgbouncer.log`.
""")
            + info_subtitle(tr("Row-level security"), tag="rls")
            + tr("""
A privilege opens a table; a **policy** chooses the rows. `ALTER TABLE t ENABLE ROW LEVEL SECURITY` hides every row
until a policy shows some:

```
CREATE POLICY own_rows ON t USING (login = current_user) WITH CHECK (login = current_user);
```

`USING` filters the rows read, changed or deleted, `WITH CHECK` those written. Superusers are never concerned. The
owner of the table is not either, unless `ALTER TABLE t FORCE ROW LEVEL SECURITY`. And a **view** reads its tables with
the rights of the owner of the view: it shows everything to those who may read it, unless it is made with
`security_invoker = true`.
""")
            + info_subtitle(tr("Automatic failover: Patroni"), tag="patroni")
            + tr("""
**Patroni** starts PostgreSQL itself, on each machine, and keeps in a shared store (here **etcd**) the name of the
leader, a lock to renew every few seconds. When the leader disappears, the lock expires and a standby takes it.

On Debian, on each machine, before any cluster exists:

1. `/etc/patroni/dcs.yml` names the store (below);
2. `pg_createconfig_patroni --hostip=ADDRESS --network=NETWORK/LENGTH 17 NAME` writes `/etc/patroni/17-NAME.yml`.
   Without the two options it looks for the address on the route to the Internet, and writes nothing useful on a
   network that has none;
3. `systemctl enable --now patroni@17-NAME`. The first machine makes the cluster, the next ones copy it.

```
etcd3:
  host: 192.0.2.70:2379
```

`patronictl -c /etc/patroni/17-NAME.yml list` shows the members, `switchover` moves the lead in good order. The same
facts are served in JSON on port 8008: `curl http://ADDRESS:8008/cluster`, and `/history` for the past failovers.
""")
        )

    # -- the states ----------------------------------------------------------------------------

    def hosts_content(self) -> str:
        return "\n".join(["127.0.0.1 localhost"]
                         + [f"{self.data.ip(m)} {m}" for m in MACHINES if m != "probe"]) + "\n"

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
            self.file(m, "/etc/hosts", self.hosts_content())
            self.file(m, "/etc/resolv.conf", "")
        for m in SYSTEMD:
            self.cmd(m, WAIT_FOR_SYSTEMD_CMD, timeout=60)
        for m, lines in setup_scripts(d).items():
            self.file(m, "/root/.setup.sh", _script(lines) + "\n", permissions=0o700, step=2)
            self.cmd(m, "bash /root/.setup.sh > /root/.setup.log 2>&1 && rm -f /root/.setup.log; rc=$?; "
                        "rm -f /root/.setup.sh; exit $rc", step=2, timeout=180)
        self.file("db2", SHOP_FILE, shop_sql(), step=2)
        data = booking_data(d)
        self.file("dev", f"{BOOKING_DIR}/rooms.csv", _csv(("id", "name", "capacity"), data["rooms"]), step=2)
        self.file("dev", f"{BOOKING_DIR}/members.csv", _csv(("id", "email", "name"), data["members"]), step=2)
        self.file("dev", f"{BOOKING_DIR}/bookings.csv",
                  _csv(("id", "room_id", "member_id", "starts", "ends"), data["lines"]), step=2)
        self.file("dev", SLOW_FILE, slow_file(d), step=2)
        self.file("probe", PROBE_PATH, probe_source(), permissions=0o700, step=2)

    # one helper per part, used by its solve_ state and by final: the solution of the question, as scripts

    def _run_solution(self, machine: str, key: str, lines: list, step: int = 1):
        script = f"{SOLVE_DIR}/{key}.sh"
        self.file(machine, script, _script(lines) + "\n", permissions=0o700, step=step)
        self.cmd(machine, f"bash {script} > {SOLVE_DIR}/{key}.log 2>&1; rm -f {script}", allow_error=True,
                 timeout=180, step=step)

    def _run_steps(self, key: str, steps: list):
        for n, (machine, lines) in enumerate(steps, 1):
            self._run_solution(machine, f"{key}-{n}", lines, step=n)

    def _solve_part1(self):
        self._run_solution("db1", "part1", sol_part1(self.data))

    def _solve_part2(self):
        self._run_solution("db2", "part2", sol_part2(self.data))

    def _solve_part3(self):
        self._run_solution("dev", "part3", sol_part3(self.data))

    def _solve_part4(self):
        self._run_solution("dev", "part4", sol_part4(self.data))

    def _solve_part5(self):
        self._run_solution("dev", "part5", sol_part5(self.data))

    def _solve_part6(self):
        self._run_solution("vault", "part6", sol_part6(self.data))

    def _solve_part7(self):
        self._run_steps("part7", sol_part7(self.data))

    def _solve_bonus_logical(self):
        self._run_solution("dev", "bonus_logical", sol_bonus_logical(self.data))

    def _solve_bonus_pooler(self):
        self._run_solution("app", "bonus_pooler", sol_bonus_pooler(self.data))

    def _solve_bonus_rls(self):
        self._run_solution("dev", "bonus_rls", sol_bonus_rls(self.data))

    def _solve_bonus_patroni(self):
        self._run_steps("bonus_patroni", sol_bonus_patroni(self.data))

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the new cluster of db1; main obeys its file)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Part 2: solution (the roles of db2 and its pg_hba.conf)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the tables of booking and the import)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (the function, the trigger and the view of stock)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (the indexes of events, the table session)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Part 6: solution (the archive and the backup of vault, the cluster "
                                                  "rescue; the answer)"))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Part 7: solution (west takes over, east follows it)"))
    def solve_part7(self):
        self._solve_part7()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the logical replication from core to dev)"))
    def solve_bonus_logical(self):
        self._solve_bonus_logical()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (PgBouncer on app)"))
    def solve_bonus_pooler(self):
        self._solve_bonus_pooler()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the policies of tenants)"))
    def solve_bonus_rls(self):
        self._solve_bonus_rls()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the Patroni cluster, one switchover done)"))
    def solve_bonus_patroni(self):
        self._solve_bonus_patroni()

    @sre_state(user_allowed=False, description=tr("Every part and the bonuses, the answer filled."))
    def final(self):
        """Every grade element at its maximum, bonuses included (the typed answer through cheat_answers)."""
        for solve in (self._solve_part1, self._solve_part2, self._solve_part3, self._solve_part4, self._solve_part5,
                      self._solve_part6, self._solve_part7, self._solve_bonus_logical, self._solve_bonus_pooler,
                      self._solve_bonus_rls, self._solve_bonus_patroni):
            solve()


# ---------------------------------------------------------------------------
# what the evaluation runs
# ---------------------------------------------------------------------------

COPY = "sre_check_stock"
FAR = "2031-06-02"                  # a day no line of the file touches


def rights_sql(role: str, schema: str, table: str) -> str:
    """``t,t,f,f,f``: may *role* enter the schema, then SELECT, INSERT, UPDATE, DELETE."""
    r, t = literal(role), literal(f"{schema}.{table}")
    tables = ", ".join(f"has_table_privilege({r}, {t}, '{p}')" for p in ("SELECT", "INSERT", "UPDATE", "DELETE"))
    return f"SELECT concat_ws(',', has_schema_privilege({r}, {literal(schema)}, 'USAGE'), {tables})"


READ_WRITE, READ_ONLY = "t,t,t,t,t", "t,t,f,f,f"


def access_lines(d) -> list:
    roles = ", ".join(literal(r) for r in (d.owner, d.app_role, d.group, d.reader))
    lines = [
        *ask("roles", "SELECT rolname, rolcanlogin, rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication "
                      f"FROM pg_roles WHERE rolname IN ({roles})"),
        *ask("member", f"SELECT pg_has_role({literal(d.reader)}, {literal(d.group)}, 'USAGE')"),
        *ask("owners", "SELECT c.relname, pg_get_userbyid(c.relowner), pg_get_userbyid(n.nspowner) FROM pg_class c "
                       f"JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = {literal(d.schema)} "
                       "AND c.relkind = 'r' ORDER BY 1"),
        *ask("public", "SELECT has_database_privilege('public', 'sales', 'CONNECT')"),
    ]
    for table in SHOP_TABLES:
        lines += ask(f"app.{table}", rights_sql(d.app_role, d.schema, table))
        lines += ask(f"reader.{table}", rights_sql(d.reader, d.schema, table))
    return lines + rolled_back([
        f"SET LOCAL ROLE {d.owner};", f"CREATE TABLE {d.schema}.sre_new (id integer);", "RESET ROLE;",
        *ask("app.new", rights_sql(d.app_role, d.schema, "sre_new")),
        *ask("reader.new", rights_sql(d.reader, d.schema, "sre_new"))])


def schema_lines(d) -> list:
    """Part 3: rows tried in a transaction that is undone, then the rows imported."""
    p, q = PROBE_PRODUCT, PROBE_PRODUCT + 1
    system = "OVERRIDING SYSTEM VALUE VALUES"

    def room(key, number, name, capacity):
        return attempt(key, f"INSERT INTO room (id, name, capacity) {system} ({number}, {name}, {capacity})")

    def member(key, number, email):
        return attempt(key, f"INSERT INTO member (id, email, name) {system} ({number}, {email}, 'sre')")

    def booking(key, number, room_id, member_id, during):
        return attempt(key, f"INSERT INTO booking (id, room_id, member_id, during) {system} "
                            f"({number}, {room_id}, {member_id}, {during})")

    def at(start, end):
        return f"tstzrange('{FAR} {start}+00', '{FAR} {end}+00')"

    lines = rolled_back([
        *room("room", p, "'sre a'", 2), *room("room_other", q, "'sre b'", d.max_capacity),
        *room("room_same_name", p + 5, "'sre a'", 2), *room("room_no_name", p + 5, "NULL", 2),
        *room("room_empty", p + 5, "'sre c'", 0), *room("room_huge", p + 5, "'sre d'", d.max_capacity + 1),
        *member("member", p, "'sre@example.org'"), *member("member_same", p + 5, "'sre@example.org'"),
        *booking("booking", p, p, p, at("10:00", "11:00")),
        *booking("overlap", p + 1, p, p, at("10:30", "11:30")),
        *booking("inside", p + 2, p, p, at("10:15", "10:45")),
        *booking("adjacent", p + 3, p, p, at("11:00", "12:00")),
        *booking("elsewhere", p + 4, q, p, at("10:00", "11:00")),
        *booking("nobody", p + 5, q, p + 7, at("15:00", "16:00")),
        *booking("nowhere", p + 5, p + 7, p, at("15:00", "16:00")),
        *booking("no_time", p + 5, q, p, "NULL"), *booking("empty_time", p + 5, q, p, at("15:00", "15:00")),
        *attempt("room_deleted", f"DELETE FROM room WHERE id = {q}"),
        *attempt("member_deleted", f"DELETE FROM member WHERE id = {p}"),
        *ask("left", f"SELECT count(*) FROM booking WHERE id >= {p}")])
    lines += ask("identity", "SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' "
                             "AND table_name IN ('room', 'member', 'booking') AND column_name = 'id' "
                             "AND is_identity = 'YES'")
    lines += ask("rooms", digest_sql("room", ("id", "name", "capacity")))
    lines += ask("members", digest_sql("member", ("id", "email", "name")))
    lines += ask("bookings", digest_sql("booking", BOOKING_COLUMNS))
    lines += ask("rejected", "SELECT string_agg(id::text, ',' ORDER BY id) FROM rejected")
    for table in ("room", "member", "booking"):
        lines.append(f"SELECT pg_get_serial_sequence('{table}', 'id') AS seq_{table} \\gset")
        lines += ask(f"next.{table}", "SELECT CASE WHEN is_called THEN last_value + 1 ELSE last_value END > "
                                      f"(SELECT max(id) FROM {table}) FROM :seq_{table}")
    return lines


def stock_command(d) -> str:
    """Part 4, in a copy of the database: the function alone and in two sessions, the trigger, the view."""
    a, b, c, e = (PROBE_PRODUCT + n for n in range(4))
    quiet = "SET session_replication_role = replica;"      # the function without the student's trigger

    def left(key, product):
        return ask(key, f"SELECT quantity FROM product WHERE id = {product}")

    def moved(key, product):
        return ask(key, f"SELECT count(*), coalesce(sum(quantity), 0) FROM movement WHERE product_id = {product}")

    alone = [
        quiet, f"INSERT INTO product VALUES ({a}, 'sre a', 10), ({b}, 'sre b', 10), ({c}, 'sre c', 5);",
        *ask("take", f"SELECT take_stock({c}, 2)"), *left("take_left", c), *moved("take_moved", c),
        *attempt("short", f"SELECT take_stock({c}, 4)"), *left("short_left", c), *moved("short_moved", c),
        *attempt("unknown", f"SELECT take_stock({e + 9}, 1)"),
        *ask("all", f"SELECT take_stock({c}, 3)"),
        "SET session_replication_role = origin;",
        f"INSERT INTO product VALUES ({e}, 'sre d', 7);", f"UPDATE product SET quantity = 8 WHERE id = {e};",
        f"UPDATE product SET quantity = 8 WHERE id = {e};", f"DELETE FROM product WHERE id = {e};",
        *ask("audit", "SELECT operation, old_row->>'quantity', new_row->>'quantity' FROM product_audit "
                      f"WHERE coalesce(new_row, old_row)->>'id' = '{e}' ORDER BY id"),
        quiet, f"INSERT INTO movement (product_id, quantity, at) VALUES ({b}, 4, '{FAR} 10:00+00'), "
               f"({b}, 9, '{FAR} 08:00+00'), ({b}, 2, '{FAR} 09:00+00');",
        *ask("view", "SELECT (SELECT count(*) FROM movement_history) = (SELECT count(*) FROM movement), "
                     "(SELECT count(*) FROM (SELECT product_id, at, quantity::bigint, running_total::bigint, "
                     "previous::bigint FROM movement_history EXCEPT ALL SELECT product_id, at, quantity, "
                     "sum(quantity) OVER w, lag(quantity) OVER w FROM movement "
                     "WINDOW w AS (PARTITION BY product_id ORDER BY at, id)) differing)"),
    ]
    first = [quiet, "BEGIN;", *ask("first", f"SELECT take_stock({a}, 7)"),
             *ask("first_other", f"SELECT take_stock({b}, 3)"), "SELECT pg_sleep(1.2);", "COMMIT;"]
    second = [quiet, "SELECT pg_sleep(0.5);", *attempt("second", f"SELECT take_stock({a}, 6)"),
              *ask("second_other", f"SELECT take_stock({b}, 4)"), "SELECT pg_sleep(1);",
              *left("left", a), *left("left_other", b)]
    return on_copy_cmd("stock", COPY, {
        "alone": script_cmd(alone, COPY), "overlap": overlap_cmd(script_cmd(first, COPY), script_cmd(second, COPY))})


def speed_lines(d) -> list:
    """Part 5: the plans of the four queries, asked with values that are not those of the file."""
    texts = slow_queries(d, (d.account + 1234) % 4001, (d.user_number + 4321) % 50021, (d.tag + 555) % 1999,
                         "2026-04-10", 15)
    lines = [line for key, text in texts.items() for line in explain(key, text)]
    return lines + ask("indexes", INDEXES_SQL) + ask(
        "session", "SELECT pg_relation_size(oid), (SELECT count(*) FROM session), "
                   "coalesce(array_to_string(reloptions, ','), '') FROM pg_class WHERE oid = 'session'::regclass")


def overwrite_cmd(d) -> str:
    """Run the ``archive_command`` of the student for a name already archived, in a directory of its own and in the
    real one: ``STATUS n``, then the two files, which must not have changed."""
    real = f"{BACKUP_DIR}/{d.archive}"
    return ("cd /; t=$(mktemp -d); echo new >$t/new; echo old >$t/sre-check; "
            f"test -d {real} && echo old >{real}/sre-check; chown -R postgres $t; chown postgres {real}/sre-check; "
            "c=$(runuser -u postgres -- psql -X -qAt -c 'SHOW archive_command' 2>/dev/null | "
            f"sed -e \"s#{real}#$t#g\" -e \"s#%p#$t/new#g\" -e 's#%f#sre-check#g'); "
            "runuser -u postgres -- sh -c \"$c\" >/dev/null 2>&1; echo \"STATUS $?\"; "
            f"cat $t/sre-check {real}/sre-check 2>/dev/null; rm -rf $t; rm -f {real}/sre-check; true")


def verify_cmd(d) -> str:
    backup = f"{BACKUP_DIR}/{d.backup}"
    return (f"{BIN_DIR}/pg_verifybackup -q {backup} >/dev/null 2>&1 && echo VERIFIED; "
            f"grep -o '\"System-Identifier\": *[0-9]*' {backup}/backup_manifest 2>/dev/null | grep -o '[0-9]*$'; true")


def tenant_lines(d) -> list:
    a, b = d.tenants[:2]
    p = PROBE_PRODUCT

    def seen(key):
        return (ask(f"{key}.rows", "SELECT count(*), count(*) FILTER (WHERE tenant <> current_user) FROM invoice")
                + ask(f"{key}.view", "SELECT string_agg(tenant, ',' ORDER BY tenant), sum(invoices) "
                                     "FROM invoice_total"))

    return rolled_back([
        f"SET LOCAL ROLE {a};", *seen("a"),
        *attempt("own", f"INSERT INTO invoice VALUES ({p}, {literal(a)}, 5)"),
        *attempt("other", f"INSERT INTO invoice VALUES ({p + 1}, {literal(b)}, 5)"),
        *attempt("moved", f"UPDATE invoice SET tenant = {literal(b)} WHERE id = {p}"),
        *ask("deleted", f"WITH gone AS (DELETE FROM invoice WHERE tenant = {literal(b)} RETURNING 1) "
                        "SELECT count(*) FROM gone"),
        "RESET ROLE;", f"SET LOCAL ROLE {b};", *seen("b"),
        "RESET ROLE;", f"SET LOCAL ROLE {d.tenant_owner};", *ask("owner", "SELECT count(*) FROM invoice"),
    ]) + ask("total", "SELECT count(*) FROM invoice")


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------

class Grade(Grade0):
    def grade(self):
        d = self.get_data()

        def run(machine, command, timeout=30, step=1):
            return self.test(machine, command, timeout=timeout, step=step, allow_error=True)[0] or ""

        def sql(machine, lines, database="postgres", port=DEFAULT_PORT, step=1):
            return parse_sql(run(machine, script_cmd(lines, database, port), step=step))

        def login(machine, *args, **kwargs):
            return parse_login(run(machine, login_cmd(*args, **kwargs), timeout=20))

        # -- every test first (no short circuit: the commands are the same on every pass) --
        names = ("max_connections", "shared_buffers", "work_mem", "log_min_duration_statement")
        clusters1 = parse_clusters(run("db1", CLUSTERS_CMD))
        new1 = sql("db1", ask("settings", settings_sql(names + ("data_checksums",)))
                   + ask("statements", "SELECT count(*) FROM pg_stat_statements"), port=d.port)
        old1 = sql("db1", ask("settings", settings_sql(("maintenance_work_mem",))))
        ready1 = run("admin", f"LC_ALL=C pg_isready -h db1 -p {d.port} -t 4 2>&1")

        access = sql("db2", access_lines(d), "sales")
        app_tls = login("app", "db2", d.app_role, "sales", d.app_password)
        app_plain = login("app", "db2", d.app_role, "sales", d.app_password, sslmode="disable")
        app_wrong = login("app", "db2", d.app_role, "sales", "wrong-" + d.app_password)
        app_elsewhere = login("admin", "db2", d.app_role, "sales", d.app_password)
        reader_tls = login("admin", "db2", d.reader, "sales", d.reader_password)
        reader_plain = login("admin", "db2", d.reader, "sales", d.reader_password, sslmode="disable")
        reader_elsewhere = login("app", "db2", d.reader, "sales", d.reader_password)
        stranger = login("probe", "db2", "postgres", "postgres")

        schema = sql("dev", schema_lines(d), "booking")
        stock = parse_marked(run("dev", stock_command(d), timeout=60))
        speed = sql("dev", speed_lines(d), "events")

        archiver = sql("vault", ask("settings", settings_sql(("archive_mode",)))
                       + ask("archiver", "SELECT last_archived_wal, last_failed_time IS NULL OR "
                                         "last_archived_time > last_failed_time FROM pg_stat_archiver")
                       + ask("system", "SELECT system_identifier FROM pg_control_system()"))
        archived = run("vault", f"ls -1 {BACKUP_DIR}/{d.archive} 2>/dev/null; true").split()
        overwrite = run("vault", overwrite_cmd(d)).split()
        verified = run("vault", verify_cmd(d), timeout=60).split()
        clusters6 = parse_clusters(run("vault", CLUSTERS_CMD))
        rescue = sql("vault", ask("standby", "SELECT pg_is_in_recovery()")
                     + ask("orders", digest_sql("orders", ("id", "customer", "amount"))), "shop", d.rescue_port)

        replication, beats, ledgers = {}, {}, {}
        for m in ("east", "west"):
            run(m, script_cmd(heartbeat_write_lines()))
            ledgers[m] = parse_digest(sql(m, ask("entry", digest_sql("entry", ("id", "label", "amount"))),
                                          "ledger")["entry"])
            replication[m] = parse_replication(sql(m, replication_lines(), step=2))
            beats[m] = parse_heartbeat(sql(m, heartbeat_read_lines(), step=2))
            run(m, script_cmd(heartbeat_drop_lines()), step=3)

        p = PROBE_PRODUCT
        published = sql("core", [
            f"DELETE FROM article WHERE id = {p};", f"DELETE FROM stock_level WHERE article_id = {p};",
            f"INSERT INTO article VALUES ({p}, 'sre ' || extract(epoch FROM clock_timestamp())::bigint, 1, 77777);",
            f"INSERT INTO stock_level VALUES ({p}, 3);",
            *ask("tables", "SELECT tablename, array_to_string(attnames, ',') FROM pg_publication_tables "
                           f"WHERE pubname = {literal(d.publication)} ORDER BY 1")], "catalog")
        mirror = sql("dev", [
            "SELECT pg_sleep(1.5);",
            *ask("new", "SELECT extract(epoch FROM clock_timestamp())::bigint - split_part(name, ' ', 2)::bigint "
                        f"FROM article WHERE id = {p}"),
            *ask("stock", f"SELECT quantity FROM stock_level WHERE article_id = {p}"),
            *ask("articles", digest_sql("article", ("id", "name", "price"), where=f"id < {p}")),
            *ask("cost", "SELECT count(cost) FROM article")], "mirror", step=2)
        run("core", script_cmd([f"DELETE FROM article WHERE id = {p};",
                                f"DELETE FROM stock_level WHERE article_id = {p};"], "catalog"), step=3)
        pooled = parse_probe(run("probe", probe_cmd("app", POOLER_PORT, "portal", d.web_role, d.web_password,
                                                    CLIENTS), timeout=60))
        pooler_wrong = login("probe", "app", d.web_role, "portal", "wrong-" + d.web_password, sslmode="prefer",
                             port=POOLER_PORT)
        tenants = sql("dev", tenant_lines(d), "tenants")
        members = (d.ip("ha1"), d.ip("ha2"))
        patroni = parse_patroni(run("probe", patroni_cmd(members, "cluster")))
        failovers = parse_patroni_history(run("probe", patroni_cmd(members, "history")))

        # -- the session -------------------------------------------------------------------------
        self.question_dummy(
            title=tr("How this project works"),
            hash="0b6f3c1d9a52e748",
            description=tr("""
Read the **Informations** tab: each question names the sections it needs. The parts are independent, do them in any
order. The machines of your instance, on the network {lan}:

| machine | address | what it is |
|---------|---------|------------|
| `admin` | {admin} | your workstation, with `psql` |
| `app` | {app} | the server of an application (part 2, bonus) |
| `db1` | {db1} | a server with an old cluster (part 1) |
| `db2` | {db2} | a server to protect (part 2) |
| `dev` | {dev} | a server with one database per part (parts 3, 4, 5, bonuses) |
| `vault` | {vault} | a server to back up, and the remains of another (part 6) |
| `east`, `west` | {east}, {west} | two servers to pair (part 7) |
| `core` | {core} | a server you reach only over the network (bonuses) |
| `ha1`, `ha2` | {ha1}, {ha2} | two servers without any cluster (bonus) |
| `etcd` | {etcd} | the store of Patroni, port 2379 (bonus) |

On a server, `sudo -u postgres psql` opens a session of the superuser. The evaluation enters the same way: keep the
`local` lines of every `pg_hba.conf`. What it writes, it removes.
""").format(lan=d.nets.lan, **{m: d.ip(m) for m in MACHINES if m != "probe"})
            + instructor(tr("""
**For the instructor.** Each state `solve_partN` or `solve_bonus_…` runs the scripts shown in the solution of its
question; `final` runs them all and fills the answer. A log of each script stays in `{solve}` on its machine. The rows
of the evaluation are tried in transactions that are undone, or in a copy of the database dropped at the end. The
evaluation never stops a server.
""")).format(solve=SOLVE_DIR),
        )

        # -- part 1 ---------------------------------------------------------------------------
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 — A cluster"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A new cluster, and an old one that does not listen"),
            hash="7d18e5a90c4b362f",
            description=tr("""
Sections @@ref:cluster@@, @@ref:psql@@ and @@ref:settings@@. On `db1`:

1. make a second cluster of version 17 named **{cluster}**, on port **{port}**, with data checksums;
2. write its settings in a file of its directory `conf.d` (any name ending with `.conf`):

| setting | value |
|---------|-------|
| `listen_addresses` | every address |
| `max_connections` | {connections} |
| `shared_buffers` | {buffers} MB |
| `work_mem` | {work_mem} MB |
| `log_min_duration_statement` | {slow} ms |

3. in the same cluster, install `pg_stat_statements` in the database `postgres`, so that
   `SELECT count(*) FROM pg_stat_statements` answers;
4. the old cluster `main` (port 5432) has a file, `{file}`, that asks for `maintenance_work_mem = {asked}MB`. The
   server uses another value. Find out why, and make it obey its file, without changing the file.
""").format(cluster=d.cluster, port=d.port, connections=d.connections, buffers=d.buffers, work_mem=d.work_mem,
            slow=d.slow_ms, file=MEMORY_FILE, asked=d.memory_file)
            + hint(tr("""
**Hint 1.** The table of section @@ref:cluster@@ has the command that makes a cluster and where its options go. The
order in which the files are read, and the view that shows them, are in section @@ref:settings@@.
"""))
            + hint(tr("""
**Hint 2.**

- `pg_createcluster` only prepares the cluster: write the file, then start it. Three of the settings need a restart
  if it runs already.
- The library goes in `shared_preload_libraries`, between quotes; `CREATE EXTENSION` comes after the start, in the
  right cluster (`-p`).
- On the old cluster, `SELECT sourcefile, setting, applied FROM pg_file_settings WHERE name =
  'maintenance_work_mem'` shows two files. The one that wins is not to be edited by hand: a statement empties it.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `db1`:

```
{code}
```
""").format(code=_script(sol_part1(d))), level=3)
            + instructor(tr("""
**Solution.** On `db1`:

```
{code}
```

Somebody once ran `ALTER SYSTEM SET maintenance_work_mem = '{auto}MB'`: the value is in `postgresql.auto.conf`, read
last.
""").format(code=_script(sol_part1(d)), auto=d.memory_auto)),
        )
        cluster = clusters1.get(d.cluster)
        settings = parse_settings(new1["settings"])
        in_file = f"{config_dir(d.cluster)}/conf.d/"

        def set_in_file(name, good):
            s = settings.get(name)
            return int(s is not None and good(s) and s.file.startswith(in_file) and not s.pending)

        checksums = settings.get("data_checksums")
        self.add_grade_element(title=no_tr("cluster_created"), max_grade=3, grade_part=part1,
                               grade=3 * int(cluster is not None and cluster.online and cluster.port == d.port
                                             and checksums is not None and checksums.value == "on"),
                               description=tr("the new cluster runs, with its name, its port and checksums"))
        self.add_grade_element(title=no_tr("cluster_settings"), max_grade=4, grade_part=part1,
                               grade=(set_in_file("max_connections", lambda s: s.value == str(d.connections))
                                      + set_in_file("shared_buffers", lambda s: s.bytes == d.buffers * MB)
                                      + set_in_file("work_mem", lambda s: s.bytes == d.work_mem * MB)
                                      + set_in_file("log_min_duration_statement",
                                                    lambda s: s.value == str(d.slow_ms))),
                               description=tr("the four values, set in conf.d and in use"))
        self.add_grade_element(title=no_tr("cluster_network"), max_grade=1, grade_part=part1,
                               grade=int("accepting connections" in ready1),
                               description=tr("the new cluster answers on the network"))
        self.add_grade_element(title=no_tr("cluster_statements"), max_grade=2, grade_part=part1,
                               grade=2 * int(new1["statements"].ok), description=tr("pg_stat_statements answers"))
        memory = parse_settings(old1["settings"]).get("maintenance_work_mem")
        self.add_grade_element(title=no_tr("main_obeys"), max_grade=3, grade_part=part1,
                               grade=3 * int(memory is not None and memory.bytes == d.memory_file * MB
                                             and memory.file == MEMORY_FILE),
                               description=tr("the cluster main takes the value of its file"))

        # -- part 2 ---------------------------------------------------------------------------
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 — Who may do what"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Roles, privileges and pg_hba.conf"),
            hash="c2946be07f13d85a",
            description=tr("""
Sections @@ref:roles@@ and @@ref:hba@@. On `db2`, the database `sales` is empty and everybody comes in. Make:

| role | kind | password | what it may do in `sales` |
|------|------|----------|---------------------------|
| `{owner}` | cannot log in | none | owns the schema `{schema}` and its tables |
| `{app_role}` | logs in | `{app_password}` | reads, inserts, updates and deletes rows |
| `{group}` | group, cannot log in | none | reads |
| `{reader}` | logs in, member of `{group}` | `{reader_password}` | what its group may do, nothing of its own |

1. Create the schema `{schema}` and its two tables with the file `{file}` (it creates `customer` and `purchase`), all
   owned by `{owner}`.
2. The rights must also hold for the tables `{owner}` will create **later**. `PUBLIC` may no longer connect to `sales`.
3. Over the network, only two logins are possible, both with TLS and the password: `{app_role}` from `app`, the members
   of `{group}` from `admin`, to the database `sales`. A line of `pg_hba.conf` opens everything: remove it.

Try them: `psql "host=db2 dbname=sales user=… sslmode=require"` from `app` and from `admin`.
""").format(owner=d.owner, schema=d.schema, app_role=d.app_role, app_password=d.app_password, group=d.group,
            reader=d.reader, reader_password=d.reader_password, file=SHOP_FILE)
            + hint(tr("""
**Hint 1.** Section @@ref:roles@@ has the three doors a role must pass, and the statement for the tables to come.
Section @@ref:hba@@ has the shape of a line, and says which one is used when several fit.
"""))
            + hint(tr("""
**Hint 2.**

- To have the file make the tables of the right owner in the right schema: `SET ROLE`, then `SET search_path`, then
  `\\i`, in the same session.
- `ALTER DEFAULT PRIVILEGES` needs `FOR ROLE` with the **owner**. Written before the file is loaded, it covers its
  tables too; written after, add a `GRANT … ON ALL TABLES IN SCHEMA`.
- The open line is at the top of `pg_hba.conf`, so it wins over any line you add below. The members of a group are
  written with a `+`; one address is a network of length 32.
- Reload the cluster, then read `SELECT * FROM pg_hba_file_rules`.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `db2`:

```
{code}
```
""").format(code=_script(sol_part2(d))), level=3)
            + instructor(tr("""
**Solution.** On `db2`:

```
{code}
```
""").format(code=_script(sol_part2(d)))),
        )
        roles = {r[0]: r[1:] for r in access["roles"].rows if len(r) == 3}
        owners = {r[0]: r[1:] for r in access["owners"].rows if len(r) == 3}
        no_login, logs_in = ("f", "f"), ("t", "f")
        self.add_grade_element(title=no_tr("access_roles"), max_grade=3, grade_part=part2,
                               grade=(int(roles.get(d.owner) == no_login) + int(roles.get(d.app_role) == logs_in)
                                      + int(roles.get(d.group) == no_login and roles.get(d.reader) == logs_in
                                            and access["member"].value == "t")),
                               description=tr("the four roles, the reader in its group, no special right"))
        self.add_grade_element(title=no_tr("access_owner"), max_grade=2, grade_part=part2,
                               grade=2 * int(all(owners.get(t) == (d.owner, d.owner) for t in SHOP_TABLES)),
                               description=tr("the schema and its tables belong to the owner"))
        self.add_grade_element(title=no_tr("access_rights"), max_grade=2, grade_part=part2,
                               grade=2 * int(all(access[f"app.{t}"].value == READ_WRITE
                                                 and access[f"reader.{t}"].value == READ_ONLY for t in SHOP_TABLES)
                                             and access["public"].value == "f"),
                               description=tr("the rights on the two tables; PUBLIC may not connect"))
        self.add_grade_element(title=no_tr("access_future"), max_grade=3, grade_part=part2,
                               grade=3 * int(access["app.new"].value == READ_WRITE
                                             and access["reader.new"].value == READ_ONLY),
                               description=tr("the same rights on a table the owner creates now"))
        self.add_grade_element(title=no_tr("login_app"), max_grade=2, grade_part=part2,
                               grade=2 * int(app_tls.accepted and app_plain.refused_by_rule
                                             and app_wrong.reason == "password" and app_elsewhere.refused_by_rule),
                               description=tr("the application: from app, with TLS and its password, only"))
        self.add_grade_element(title=no_tr("login_reader"), max_grade=2, grade_part=part2,
                               grade=2 * int(reader_tls.accepted and reader_plain.refused_by_rule
                                             and reader_elsewhere.refused_by_rule),
                               description=tr("the reader: from admin, with TLS, only"))
        self.add_grade_element(title=no_tr("login_stranger"), max_grade=1, grade_part=part2,
                               grade=int(stranger.refused_by_rule),
                               description=tr("another machine of the network is refused"))

        # -- part 3 ---------------------------------------------------------------------------
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 — Tables that defend themselves"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Room bookings"),
            hash="5e0a7c93d1f8b264",
            description=tr("""
Sections @@ref:constraints@@ and @@ref:copy@@. On `dev`, in the database `booking` (`sudo -u postgres psql booking`),
create three tables with exactly these columns, none of which may be `NULL`:

| table | columns |
|-------|---------|
| `room` | `id`, `name` (text), `capacity` (integer) |
| `member` | `id`, `email` (text), `name` (text) |
| `booking` | `id`, `room_id`, `member_id`, `during` (`tstzrange`) |

1. Each `id` is an integer identity (`GENERATED ALWAYS`) and the primary key. Two rooms never have the same name, two
   members never the same email. A capacity is between 1 and **{capacity}**.
2. A booking names a room and a member that exist, and its range is not empty. **Two bookings of one room never
   overlap**; one may start when the other ends.
3. Deleting a member deletes their bookings. Deleting a room that has bookings is refused.
4. Import the three files of `{directory}`, keeping their numbers. Some lines of `bookings.csv` are wrong: the end is
   not after the start, the room does not exist, or the booking overlaps one of a **smaller number** in the same room.
   Import the others, and put the `id` of the wrong ones in a table `rejected`, in a column `id`.
5. After the import, an `INSERT` that gives no number must work in the three tables.
""").format(capacity=d.max_capacity, directory=BOOKING_DIR)
            + hint(tr("""
**Hint 1.** The two examples of section @@ref:constraints@@ hold every constraint you need. Section @@ref:copy@@ has the
import, what to do with lines you do not trust, and the last point.
"""))
            + hint(tr("""
**Hint 2.**

- `CREATE EXTENSION btree_gist` first: without it the exclusion on an integer is refused.
- `lower()` and `upper()` of an empty range are `NULL`, and a `CHECK` lets `NULL` pass: test the range with `isempty()`.
- Load `bookings.csv` in a table without constraints, with two columns `timestamptz` for the start and the end. Do not
  build a `tstzrange` from a line whose end comes first: it is an error, not an empty range.
- Two periods overlap when each one starts before the other ends. Compare each line with those of a smaller number, in
  the same room, that are not backwards themselves.
- `INSERT INTO booking OVERRIDING SYSTEM VALUE SELECT …` keeps the numbers of the file.
- `psql` must be started in the directory of the files, or `\\copy` given their whole path.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `dev`:

```
{code}
```
""").format(code=_script(sol_part3(d))), level=3)
            + instructor(tr("""
**Solution.** On `dev`:

```
{code}
```

The wrong lines are {bad}.
""").format(code=_script(sol_part3(d)), bad=", ".join(str(n) for n in sorted(booking_data(d)["bad"])))),
        )
        data3 = booking_data(d)

        def states(*expected):
            return all(schema[key].state == state for key, state in expected)

        base = states(("room", SUCCESS), ("room_other", SUCCESS), ("member", SUCCESS))
        booked = base and states(("booking", SUCCESS))
        self.add_grade_element(title=no_tr("schema_keys"), max_grade=3, grade_part=part3,
                               grade=(int(schema["identity"].value == "3")
                                      + int(base and states(("room_same_name", UNIQUE_VIOLATION),
                                                            ("member_same", UNIQUE_VIOLATION),
                                                            ("room_no_name", NOT_NULL_VIOLATION)))
                                      + int(booked and states(("nobody", FOREIGN_KEY_VIOLATION),
                                                              ("nowhere", FOREIGN_KEY_VIOLATION),
                                                              ("no_time", NOT_NULL_VIOLATION)))),
                               description=tr("identities, unique names, existing rooms and members"))
        self.add_grade_element(title=no_tr("schema_checks"), max_grade=2, grade_part=part3,
                               grade=(int(base and states(("room_empty", CHECK_VIOLATION),
                                                          ("room_huge", CHECK_VIOLATION)))
                                      + int(booked and states(("empty_time", CHECK_VIOLATION)))),
                               description=tr("the capacity and the empty range are checked"))
        self.add_grade_element(title=no_tr("schema_overlap"), max_grade=4, grade_part=part3,
                               grade=4 * int(booked and states(
                                   ("overlap", EXCLUSION_VIOLATION), ("inside", EXCLUSION_VIOLATION),
                                   ("adjacent", SUCCESS), ("elsewhere", SUCCESS))),
                               description=tr("no overlap in a room; one booking may follow another"))
        self.add_grade_element(title=no_tr("schema_delete"), max_grade=2, grade_part=part3,
                               grade=2 * int(booked and states(("elsewhere", SUCCESS), ("member_deleted", SUCCESS),
                                                               ("room_deleted", FOREIGN_KEY_VIOLATION))
                                             and schema["left"].value == "0"),
                               description=tr("deleting a member, deleting a room"))
        self.add_grade_element(title=no_tr("import_rows"), max_grade=2, grade_part=part3,
                               grade=2 * int(parse_digest(schema["rooms"]) == digest(data3["rooms"])
                                             and parse_digest(schema["members"]) == digest(data3["members"])
                                             and parse_digest(schema["bookings"]) == booking_digest(d)),
                               description=tr("the right lines imported, with their numbers"))
        rejected = ",".join(str(n) for n in sorted(data3["bad"]))
        self.add_grade_element(title=no_tr("import_rejected"), max_grade=1, grade_part=part3,
                               grade=int(schema["rejected"].value == rejected),
                               description=tr("the wrong lines listed in rejected"))
        self.add_grade_element(title=no_tr("import_sequences"), max_grade=1, grade_part=part3,
                               grade=int(all(schema[f"next.{t}"].value == "t" for t in ("room", "member", "booking"))),
                               description=tr("the next numbers are free"))

        # -- part 4 ---------------------------------------------------------------------------
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 — Code in the database"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A stock that is never wrong"),
            hash="91f4d2b6a80c573e",
            description=tr("""
Sections @@ref:plpgsql@@ and @@ref:trigger@@. On `dev`, the database `stock` has two tables: `product (id, name,
quantity)` and `movement (id, product_id, quantity, at)`, one row for each time some units were taken.

1. Write the function `take_stock(p_product integer, p_quantity integer) RETURNS integer`. It takes the units off the
   product, adds the row of `movement`, and returns what is left (0 is allowed). It raises an exception and changes
   nothing when the stock is too small (`ERRCODE` **{short}**) or the product does not exist (`ERRCODE` **{unknown}**).
   It must stay right **when two sessions take the same product at the same time**.
2. Keep a trace of every change of `product`, whoever makes it, in a table `product_audit` with the columns `id`
   (identity), `at` (when), `operation` (`INSERT`, `UPDATE` or `DELETE`), `old_row` and `new_row` (`jsonb`, the whole
   row before and after, `NULL` where there is none). An `UPDATE` that changes nothing leaves no trace.
3. Make the view `movement_history` with the columns `id`, `product_id`, `at`, `quantity`, `running_total` (all that was
   taken of this product up to this row, in the order of `at` then `id`) and `previous` (the quantity of the movement
   before it for the same product, `NULL` for the first).
""").format(short=d.short_state, unknown=d.unknown_state)
            + hint(tr("""
**Hint 1.** Section @@ref:plpgsql@@ has a function that returns a value and raises an exception with its code, two
ways to lock a row, and how to see two sessions meet. The trigger and the window are in section @@ref:trigger@@.
"""))
            + hint(tr("""
**Hint 2.**

- A plain `SELECT quantity` followed by a test and an `UPDATE` works alone, and loses a movement when two sessions
  overlap: the second one decided on the old value. The row must be locked **when it is read**.
- After a `SELECT … INTO`, `FOUND` is false when no row was there.
- In the trigger function, `to_jsonb(OLD)` is `NULL` for an `INSERT`, and `to_jsonb(NEW)` for a `DELETE`. For an
  `UPDATE`, compare `OLD` and `NEW` with `IS DISTINCT FROM`.
- In the view, one window serves both columns: `PARTITION BY product_id ORDER BY at, id`.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `dev`:

```
{code}
```
""").format(code=_script(sol_part4(d))), level=3)
            + instructor(tr("""
**Solution.** On `dev`:

```
{code}
```

A single `UPDATE product SET quantity = quantity - p_quantity WHERE id = p_product AND quantity >= p_quantity
RETURNING quantity` is right too: it tests the row again after the wait. The evaluation runs two overlapping sessions
in a copy of the database: the first takes 7 of 10 units and commits late, the second asks for 6 meanwhile.
""").format(code=_script(sol_part4(d)))),
        )
        alone = parse_sql(stock.get("alone", ("", None))[0])
        first, second = parse_overlap(stock.get("overlap", ("", None))[0])
        self.add_grade_element(title=no_tr("stock_take"), max_grade=3, grade_part=part4,
                               grade=3 * int(alone["take"].value == "3" and alone["take_left"].value == "3"
                                             and alone["take_moved"].rows == [("1", "2")]
                                             and alone["all"].value == "0"),
                               description=tr("take_stock takes, records and returns what is left"))
        self.add_grade_element(title=no_tr("stock_refuse"), max_grade=2, grade_part=part4,
                               grade=(int(alone["short"].state == d.short_state and alone["short_left"].value == "3"
                                          and alone["short_moved"].rows == [("1", "2")])
                                      + int(alone["unknown"].state == d.unknown_state)),
                               description=tr("the two refusals, with their codes and no change"))
        self.add_grade_element(title=no_tr("stock_sessions"), max_grade=4, grade_part=part4,
                               grade=4 * int(first["first"].value == "3" and first["first_other"].value == "7"
                                             and second["second"].state == d.short_state
                                             and second["second_other"].value == "3"
                                             and second["left"].value == "3" and second["left_other"].value == "3"),
                               description=tr("two sessions at the same time lose nothing"))
        self.add_grade_element(title=no_tr("stock_audit"), max_grade=3, grade_part=part4,
                               grade=3 * int(alone["audit"].rows == [("INSERT", "", "7"), ("UPDATE", "7", "8"),
                                                                     ("DELETE", "8", "")]),
                               description=tr("product_audit keeps the three kinds of change, and only them"))
        self.add_grade_element(title=no_tr("stock_view"), max_grade=2, grade_part=part4,
                               grade=2 * int(alone["view"].rows == [("t", "0")]),
                               description=tr("movement_history: the running total and the previous quantity"))

        # -- part 5 ---------------------------------------------------------------------------
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 — Speed"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Four slow queries and a swollen table"),
            hash="3ab85f61e7d4092c",
            description=tr("""
Sections @@ref:index@@ and @@ref:vacuum@@. On `dev`, the database `events` has a table `event` of {rows} rows and a
table `session`.

1. The file `{file}` holds four queries that read the whole table. Give each one the index that suits it, so that a
   query of the same shape **with other values** no longer reads the table, and the first two no longer sort:
   the first with one index for its two conditions and its order; the second with an index that holds only the rows
   with the status `{status}`; the third and the fourth as they are written, without changing them.
2. Two indexes of `event` say the same thing. Drop one.
3. `session` has {sessions} short rows and takes several times the space it needs. Find out why it was allowed to, put
   the usual behaviour back, and give the space back to the system.
""").format(rows=EVENTS, file=SLOW_FILE, status=d.rare_status, sessions=SESSIONS)
            + hint(tr("""
**Hint 1.** The table of section @@ref:index@@ has one line for each query. `EXPLAIN` before and after tells if the
index is used. For the table `session`, `\\d+ session` shows what it has that others do not.
"""))
            + hint(tr("""
**Hint 2.**

- First query: the column tested with `=` comes first, then the one that gives the range and the order.
- Second query: index the column of the `ORDER BY`, with a `WHERE` on the status.
- Third query: the index must hold `lower(email)`, not `email`; mind the double parentheses.
- Fourth query: a B-tree does not know `@>`.
- `VACUUM` alone does not shrink a file. Removing the option does not either: both steps are needed.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `dev`:

```
{code}
```
""").format(code=_script(sol_part5(d))), level=3)
            + instructor(tr("""
**Solution.** On `dev`:

```
{code}
```

The table `session` was created with `autovacuum_enabled = false`: the dead versions of five updates of every row are
still in it.
""").format(code=_script(sol_part5(d)))),
        )
        indexes = {i.name: i for i in parse_indexes(speed["indexes"]).values() if i.table == "event" and i.valid}

        def served(key, good):
            nodes = plan_nodes(speed[key])
            used = [indexes[name] for name in plan_indexes(nodes) if name in indexes]
            return int(not reads_whole_table(nodes) and any(good(i) for i in used)
                       and not any("Sort" in str(n.get("Node Type")) for n in nodes))

        account_id, kind = 2, 3        # the place of the columns in the table event
        for key, good, text in (
                ("history", lambda i: i.columns[:1] == (account_id,),
                 tr("the events of an account: one index, no sort")),
                ("queue", lambda i: i.predicate != "", tr("the rare status: a partial index, no sort")),
                ("email", lambda i: i.expression != "", tr("the email whatever its case: an index")),
                ("tag", lambda i: i.method == "gin", tr("the tag in the document: an index"))):
            self.add_grade_element(title=no_tr(f"speed_{key}"), max_grade=2, grade_part=part5,
                                   grade=2 * served(key, good), description=text)
        shapes = [(i.method, i.columns, i.expression, i.predicate) for i in indexes.values()]
        self.add_grade_element(title=no_tr("speed_duplicate"), max_grade=2, grade_part=part5,
                               grade=2 * int(len(set(shapes)) == len(shapes)
                                             and any(i.columns[:1] == (kind,) for i in indexes.values())),
                               description=tr("no index twice, the column kind still indexed"))
        session = (speed["session"].rows or [("0", "", "off")])[0]
        autovacuum_off = any(o in session[2].replace(" ", "").lower() for o in
                             ("autovacuum_enabled=false", "autovacuum_enabled=off", "autovacuum_enabled=0", "off"))
        kept = session[1] == str(SESSIONS)
        self.add_grade_element(title=no_tr("speed_session"), max_grade=3, grade_part=part5,
                               grade=(2 * int(kept and int(session[0]) <= SESSION_LIMIT)
                                      + int(kept and not autovacuum_off)),
                               description=tr("session is compact again, and vacuumed by the server"))

        # -- part 6 ---------------------------------------------------------------------------
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 — Backup and recovery"))
        answer6 = {"xid": str(d.accident)}
        q6 = self.question_form(
            section=self.section(0),
            title=tr("Back to the second before"),
            hash="e87c10d35b9f642a",
            description=tr("""
Sections @@ref:backup@@ and @@ref:pitr@@. On `vault`:

1. the cluster `main` must archive its WAL in `{archive}` (to be created, owned by `postgres`), without ever
   overwriting a file already there. Make it finish a file, and see it arrive;
2. take a base backup of `main` in `{backup}`, and verify it;
3. another server is lost: only `{incident}` is left, with a base backup of its cluster (`base`), its archived WAL
   (`wal`) and the end of its log (`server.log`). In its database `shop`, somebody ran a statement on the **whole**
   table `orders`. Find the number of that transaction, then restore the cluster as it was **just before** it, in a new
   cluster named `{rescue}`, on port **{port}**, open for writing.
""").format(archive=f"{BACKUP_DIR}/{d.archive}", backup=f"{BACKUP_DIR}/{d.backup}", incident=INCIDENT_DIR,
            rescue=RESCUE, port=d.rescue_port)
            + hint(tr("""
**Hint 1.** Section @@ref:backup@@ has the two settings of the archive and the two commands of the backup; one of the
settings needs a restart. Section @@ref:pitr@@ has the four settings of a recovery and where to read the number of a
transaction. The tools are in `/usr/lib/postgresql/17/bin`.
"""))
            + hint(tr("""
**Hint 2.**

- `postgres` runs the archive command and `pg_basebackup`: the directories must be its own. `SELECT * FROM
  pg_stat_archiver` counts the failures, the log of the cluster says why.
- The log gives the statement and its time. In the WAL, look for the `COMMIT` at that time, a few milliseconds later:
  the number after `tx:` is the one you want. The last WAL file is enough.
- Make the cluster `{rescue}` with `pg_createcluster` (it writes the configuration), then replace its data directory by
  a copy that keeps the owner and the mode (`cp -a`).
- Without `recovery.signal` the cluster starts and forgets the archive. Without `recovery_target_action` it stays
  read only, waiting for you.
- A wrong target? Stop the cluster, copy the base backup again, start again.
""").format(rescue=RESCUE), level=2)
            + hint(tr("""
**Hint 3.** On `vault`, once `XID` is replaced by the number found in the output of `pg_waldump`:

```
{code}
```
""").format(code=_script(sol_part6(d)).replace(f"'{d.accident}'", "'XID'")), level=3)
            + instructor(tr("""
**Solution.** On `vault`:

```
{code}
```

The accident is the transaction **{xid}**: `{statement}`. The two transactions before it (a corrected amount, a last
order) must be there after the recovery, the order that follows it must not.
""").format(code=_script(sol_part6(d)), xid=d.accident, statement=ACCIDENTS[d.accident_kind]))
            + tr("""
**Question.**

- number of the transaction of the accident: @@{xid:[0-9]+}@@
""")
            + hint(tr("""
**Hint 1.** The time is in `server.log`, the number in the WAL: the end of section @@ref:pitr@@ has the command that
lists the transactions.
""")),
            cheat_answers={"final": answer6, "solve_part6": answer6},
        )
        mode = parse_settings(archiver["settings"]).get("archive_mode")
        last = (archiver["archiver"].rows or [("", "f")])[0]
        archiving = mode is not None and mode.value == "on" and last[0] in archived and last[1] == "t"
        self.add_grade_element(title=no_tr("backup_archive"), max_grade=3, grade_part=part6,
                               grade=3 * int(archiving), description=tr("the WAL of main reaches its archive"))
        self.add_grade_element(title=no_tr("backup_overwrite"), max_grade=1, grade_part=part6,
                               grade=int(archiving and overwrite[1:2] != ["0"] and overwrite[2:] == ["old", "old"]),
                               description=tr("a file already archived is not overwritten"))
        self.add_grade_element(title=no_tr("backup_base"), max_grade=3, grade_part=part6,
                               grade=3 * int(verified == ["VERIFIED", archiver["system"].value]),
                               description=tr("the base backup of main passes its verification"))
        rescued = clusters6.get(RESCUE)
        writable = (rescued is not None and rescued.online and rescued.port == d.rescue_port
                    and rescue["standby"].value == "f")
        self.add_grade_element(title=no_tr("rescue_open"), max_grade=2, grade_part=part6,
                               grade=2 * int(writable and rescue["orders"].ok),
                               description=tr("the cluster rescue is open for writing, with the table orders"))
        self.add_grade_element(title=no_tr("rescue_rows"), max_grade=4, grade_part=part6,
                               grade=4 * int(parse_digest(rescue["orders"]) == digest(order_rows(d)["expected"])),
                               description=tr("its orders are those of just before the accident"))
        self.add_grade_element(title=no_tr("answer_xid"), max_grade=2, grade_part=part6,
                               grade=2 * int(q6.get("xid", "").strip() == str(d.accident)),
                               description=tr("the transaction of the accident"))

        # -- part 7 ---------------------------------------------------------------------------
        part7 = self.add_grade_part(no_tr("part7"), tr("Part 7 — Replication"))
        steps7 = _steps(sol_part7(d))
        self.question_dummy(
            section=self.section(0),
            title=tr("A standby, then the other way round"),
            hash="26d9f0b84ce1735a",
            description=tr("""
Sections @@ref:standby@@ and @@ref:rewind@@. `east` has a cluster `main` with a database `ledger`; the cluster `main`
of `west` is empty and may be thrown away. Two roles already exist on `east`:

| role | password | what for |
|------|----------|----------|
| `replicator` | `{replication}` | the replication |
| `rewinder` | `{rewind}` | `pg_rewind`: it may read the files of the server |

1. Make `west` a standby of `east`, through a replication slot named `{west_slot}`. Look at what arrives on `west`
   when you write on `east`. The first points are for this, and stay if you go on.
2. Then change over: stop `east`, make `west` the primary, and bring `east` back as a standby of `west` with
   `pg_rewind`, through a slot named `{east_slot}`.

At the end `west` is the primary, on a new timeline, and `east` follows it. The table `entry` has lost nothing.
""").format(replication=d.replication_password, rewind=d.rewind_password, west_slot=d.west_slot,
            east_slot=d.east_slot)
            + hint(tr("""
**Hint 1.** Section @@ref:standby@@ lists what each side needs, section @@ref:rewind@@ the traps of the way back. The
form of a line of `pg_hba.conf` is in section @@ref:hba@@.
"""))
            + hint(tr("""
**Hint 2.**

- Both machines need the lines of `pg_hba.conf`: one for the database `replication` and the role `replicator`, one for
  the database `postgres` and the role `rewinder`. `samenet` fits both.
- `pg_basebackup` runs as `postgres`, in an **empty** data directory, the cluster stopped. `PGPASSWORD=…` gives the
  password; `-R` then keeps it in `primary_conninfo`.
- Changing over, in this order: stop `east`; on `west` promote, `CHECKPOINT`, create the slot of `east`; on `east`
  `pg_rewind`, then `standby.signal` and the two settings, then the start.
- After `pg_rewind`, the `postgresql.auto.conf` of `east` is the one of `west`: it still says to follow `east`.
"""), level=2)
            + hint(tr("""
**Hint 3.** In this order:

{steps}
""").format(steps=steps7), level=3)
            + instructor(tr("""
**Solution.** In this order:

{steps}
""").format(steps=steps7)),
        )
        east, west = replication["east"], replication["west"]
        ledger = digest(ledger_rows(d))

        def follows(standby, primary, address):
            return (primary.primary and standby.standby is True and standby.status == "streaming"
                    and standby.system == primary.system != "" and address in primary.replicas)

        west_follows = follows(west, east, d.ip("west"))
        east_follows = follows(east, west, d.ip("east"))
        beat = beats["west"] if west_follows else beats["east"] if east_follows else None
        slot = ((west_follows and west.slot == d.west_slot in east.active_slots)
                or (east_follows and east.slot == d.east_slot in west.active_slots))
        standby_name = "west" if west_follows else "east"
        self.add_grade_element(title=no_tr("standby_follows"), max_grade=4, grade_part=part7,
                               grade=4 * int(beat is not None and beat <= 60),
                               description=tr("a row written now on the primary is on its standby"))
        self.add_grade_element(title=no_tr("standby_slot"), max_grade=2, grade_part=part7, grade=2 * int(slot),
                               description=tr("the standby uses the slot asked"))
        self.add_grade_element(title=no_tr("standby_rows"), max_grade=2, grade_part=part7,
                               grade=2 * int((west_follows or east_follows) and ledgers[standby_name] == ledger),
                               description=tr("the standby has the table entry, whole"))
        promoted = west.primary and west.timeline >= 2 and ledgers["west"] == ledger
        self.add_grade_element(title=no_tr("west_promoted"), max_grade=3, grade_part=part7, grade=3 * int(promoted),
                               description=tr("west is the primary, on a new timeline"))
        self.add_grade_element(title=no_tr("east_returned"), max_grade=4, grade_part=part7,
                               grade=4 * int(promoted and east_follows and east.timeline == west.timeline),
                               description=tr("east follows west on that timeline"))

        self._bonuses(d, published, mirror, pooled, pooler_wrong, tenants, patroni, failovers)

    def _bonuses(self, d, published, mirror, pooled, pooler_wrong, tenants, patroni, failovers):
        # -- logical replication ----------------------------------------------------------------
        logical = self.add_grade_part(no_tr("bonus_logical"), tr("Bonus — Logical replication"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: only some tables"),
            hash="b40e6d7291ca385f",
            description=tr("""
Section @@ref:logical@@. The server `core` has a database `catalog` with three tables: `article (id, name, price,
cost)`, `stock_level (article_id, quantity)` and `supplier`. You reach it from any machine as `{role}`, password
`{password}`, owner of these tables. The server `dev` needs a live copy of the first two, **without the column
`cost`**, which must not leave `core`.

1. On `core`, create the publication `{publication}`.
2. On `dev`, create the database `mirror`, its two tables, and the subscription `{subscription}`.
""").format(role=d.publisher, password=d.publisher_password, publication=d.publication, subscription=d.subscription)
            + hint(tr("""
**Hint 1.** The two statements are in section @@ref:logical@@, with what each side needs before them.
"""))
            + hint(tr("""
**Hint 2.**

- `psql "host=core dbname=catalog user=… password=…"` from `dev` opens the session on `core`; `\\d article` shows the
  types.
- The list of columns follows the name of the table in the publication.
- On `dev`, work as `postgres`. The tables have the same names and the columns that are published, with their primary
  keys.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `dev`:

```
{code}
```
""").format(code=_script(sol_bonus_logical(d))), level=3)
            + instructor(tr("""
**Solution.** On `dev`:

```
{code}
```
""").format(code=_script(sol_bonus_logical(d)))),
        )
        tables = {r[0]: set(r[1].split(",")) for r in published["tables"].rows if len(r) == 2}
        self.add_grade_element(title=no_tr("logical_publication"), max_grade=2, grade_part=logical, bonus=True,
                               grade=2 * int(tables == {"article": {"id", "name", "price"},
                                                        "stock_level": {"article_id", "quantity"}}),
                               description=tr("the publication: two tables, without the cost"))
        age = mirror["new"].value or ""
        no_cost = mirror["cost"].value == "0" or mirror["cost"].state not in (None, SUCCESS)
        self.add_grade_element(title=no_tr("logical_rows"), max_grade=3, grade_part=logical, bonus=True,
                               grade=3 * int(age.isdigit() and int(age) <= 60 and mirror["stock"].value == "3"
                                             and no_cost and parse_digest(mirror["articles"])
                                             == digest([row[:3] for row in article_rows(d)])),
                               description=tr("the rows of before and a row written now are on dev"))

        # -- PgBouncer ----------------------------------------------------------------------------
        pooler = self.add_grade_part(no_tr("bonus_pooler"), tr("Bonus — A pooler"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: thirty clients, a few connections"),
            hash="f63a19c8047be25d",
            description=tr("""
Section @@ref:pooler@@. The role `{role}` (password `{password}`) may open only {limit} connections to the database
`portal` of `core`. Its application needs {clients} at the same time. On `app`, PgBouncer is installed and stopped.
Configure it:

- it listens on port {port} of every address, and serves the database `portal` of `core`;
- it asks its clients for their password (SCRAM), and opens at most **{pool}** connections to `core`;
- all {clients} clients are served while they stay connected.

Start it, now and with the machine.
""").format(role=d.web_role, password=d.web_password, limit=d.web_limit, clients=CLIENTS, port=POOLER_PORT,
            pool=d.pool)
            + hint(tr("""
**Hint 1.** The example of section @@ref:pooler@@ is almost the file you need; one line of it decides what happens to
a client that stays connected and does nothing.
"""))
            + hint(tr("""
**Hint 2.**

- With `pool_mode = session`, the first clients keep every connection and the others wait.
- Keep `logfile`, `pidfile` and `unix_socket_dir` as Debian wrote them: without them the service does not start.
- `userlist.txt` must hold the role and its password, between double quotes, and stay readable by `postgres`.
- `psql -h app -p {port} -U {role} portal` from `admin` tries it.
""").format(port=POOLER_PORT, role=d.web_role), level=2)
            + hint(tr("""
**Hint 3.** On `app`:

```
{code}
```
""").format(code=_script(sol_bonus_pooler(d))), level=3)
            + instructor(tr("""
**Solution.** On `app`:

```
{code}
```
""").format(code=_script(sol_bonus_pooler(d)))),
        )
        everybody = pooled.get("served") == CLIENTS
        self.add_grade_element(title=no_tr("pooler_served"), max_grade=3, grade_part=pooler, bonus=True,
                               grade=3 * int(everybody), description=tr("all the clients are served together"))
        self.add_grade_element(title=no_tr("pooler_size"), max_grade=1, grade_part=pooler, bonus=True,
                               grade=int(everybody and 1 <= pooled.get("backends", 0) <= d.pool),
                               description=tr("by no more connections than asked"))
        self.add_grade_element(title=no_tr("pooler_password"), max_grade=1, grade_part=pooler, bonus=True,
                               grade=int(everybody and pooler_wrong.reason == "password"),
                               description=tr("a wrong password is refused"))

        # -- row-level security ---------------------------------------------------------------------
        rls = self.add_grade_part(no_tr("bonus_rls"), tr("Bonus — Row-level security"))
        a, b, c = d.tenants
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: one table, several customers"),
            hash="48c7b2e50f96a1d3",
            description=tr("""
Section @@ref:rls@@. On `dev`, in the database `tenants`, the table `invoice` holds the invoices of three customers.
The column `tenant` has the name of the role of each one: `{a}`, `{b}`, `{c}`. All three may read and write the table,
and read the view `invoice_total`. The table and the view belong to `{owner}`.

1. Each customer must see, add, change and delete only their own invoices, and never give one to another.
2. The owner `{owner}` must obey the same rule.
3. The view must show each customer their own total only.

`SET ROLE {a}`, then `RESET ROLE`, in a session of the superuser, shows what a customer sees.
""").format(a=a, b=b, c=c, owner=d.tenant_owner)
            + hint(tr("""
**Hint 1.** Section @@ref:rls@@ has the policy, and names the three who escape it: two of them concern you here.
"""))
            + hint(tr("""
**Hint 2.**

- One policy is enough: it compares `tenant` with `current_user`, for the rows read (`USING`) and written (`WITH
  CHECK`).
- `ENABLE` leaves the owner out of it; another word of the same statement brings them in.
- `ALTER VIEW … SET (…)` changes the option of a view that exists.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `dev`:

```
{code}
```
""").format(code=_script(sol_bonus_rls(d))), level=3)
            + instructor(tr("""
**Solution.** On `dev`:

```
{code}
```
""").format(code=_script(sol_bonus_rls(d)))),
        )
        mine = {t: sum(1 for row in invoice_rows(d) if row[1] == t) for t in d.tenants}
        whole = tenants["total"].value == str(len(invoice_rows(d)))
        self.add_grade_element(title=no_tr("rls_read"), max_grade=1, grade_part=rls, bonus=True,
                               grade=int(whole and tenants["a.rows"].rows == [(str(mine[a]), "0")]
                                         and tenants["b.rows"].rows[-1:] == [(str(mine[b]), "0")]),
                               description=tr("each customer reads their own rows, all of them"))
        self.add_grade_element(title=no_tr("rls_write"), max_grade=1, grade_part=rls, bonus=True,
                               grade=int(whole and tenants["own"].ok
                                         and tenants["other"].state == INSUFFICIENT_PRIVILEGE
                                         and tenants["moved"].state == INSUFFICIENT_PRIVILEGE
                                         and tenants["deleted"].value == "0"),
                               description=tr("and writes only their own"))
        self.add_grade_element(title=no_tr("rls_owner"), max_grade=1, grade_part=rls, bonus=True,
                               grade=int(whole and tenants["owner"].value == "0"),
                               description=tr("the owner obeys the policy"))
        self.add_grade_element(title=no_tr("rls_view"), max_grade=1, grade_part=rls, bonus=True,
                               grade=int(whole and tenants["a.view"].rows == [(a, str(mine[a]))]
                                         and tenants["b.view"].rows == [(b, str(mine[b]))]),
                               description=tr("the view shows one customer"))

        # -- Patroni --------------------------------------------------------------------------------
        ha = self.add_grade_part(no_tr("bonus_patroni"), tr("Bonus — Automatic failover"))
        steps = _steps(sol_bonus_patroni(d))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: a cluster that repairs itself"),
            hash="d5720ea4b8f3c619",
            description=tr("""
Section @@ref:patroni@@. The store etcd answers at `{etcd}:2379`; `ha1` and `ha2` have PostgreSQL and Patroni, and no
cluster.

1. With Patroni and the tools of Debian, make a cluster **{cluster}** of version 17 on `ha1` and `ha2`: one leader, one
   replica that streams.
2. Have the lead change hands at least once: stop Patroni on the leader and watch, or use `patronictl switchover`. At
   the end both machines are members again.
""").format(etcd=d.ip("etcd"), cluster=d.ha_cluster)
            + hint(tr("""
**Hint 1.** Section @@ref:patroni@@ gives the three steps, to be done on `ha1` first, then on `ha2`. Mind the two
options of the second step on this network.
"""))
            + hint(tr("""
**Hint 2.**

- `/etc/patroni/dcs.yml` comes with another store: replace its content.
- `--hostip` takes the address of the machine itself, `--network` is `{lan}`.
- Wait until `patronictl … list` shows a running leader before you start `ha2`. `journalctl -u patroni@17-{cluster}`
  tells what it is doing.
- Never use `pg_ctlcluster` or `systemctl … postgresql@` on these machines: Patroni starts and stops the server.
""").format(lan=d.nets.lan, cluster=d.ha_cluster), level=2)
            + hint(tr("""
**Hint 3.** In this order:

{steps}
""").format(steps=steps), level=3)
            + instructor(tr("""
**Solution.** In this order:

{steps}
""").format(steps=steps)),
        )
        paired = patroni.scope == f"17-{d.ha_cluster}" and patroni.leader != "" and len(patroni.streaming) >= 1
        self.add_grade_element(title=no_tr("patroni_cluster"), max_grade=3, grade_part=ha, bonus=True,
                               grade=3 * int(paired), description=tr("one leader, one replica that streams"))
        self.add_grade_element(title=no_tr("patroni_failover"), max_grade=3, grade_part=ha, bonus=True,
                               grade=3 * int(paired and patroni.timeline >= 2 and patroni.leader in failovers[-1:]),
                               description=tr("the lead has changed hands"))


_TRANSLATIONS = {}
