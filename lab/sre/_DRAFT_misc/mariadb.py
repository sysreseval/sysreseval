"""MariaDB administration: configuration, security, schema and SQL, privileges, backups, point-in-time
recovery, replication and performance.

The students are the database administrator of Libris, an online bookshop (domain ``libris.test``).
One network ``lan``:

- ``admin``: their workstation (web13 without systemd: the MariaDB client tools), the analysts' host;
- ``app``: the application server of the shop (the account ``shop`` connects from there);
- ``db1``: the main MariaDB server, stopped and disabled after a reboot, left wide open by the previous
  administrator (anonymous accounts, ``root@'%'``, ``test``, ``dev@'%'`` without password); it holds the
  sales history ``history`` (no secondary index), the CSV export of the shop in ``/root/libris/``,
  yesterday's slow query log, a certificate of the company CA (parts 1 to 5, 9, bonus TLS, source of
  part 8);
- ``db2``: the future replica, which does not start (an unknown option, a data directory owned by
  root) (part 8);
- ``stock``: the warehouse server, binary log on, a full dump of this morning, then a maintenance
  script that zeroed the quantities and deleted the movements in one transaction, then a few more
  transactions (parts 6 and 7, bonus point-in-time recovery);
- ``probe`` (hidden): the grader's client from an address no account allows.

The three servers are privileged ``/sbin/init`` machines of the image ``sysreseval/web13`` (init13 +
MariaDB 11.8, mariadb-backup since 1.39).  Every dataset (sales history, CSV export, warehouse) is drawn
from ``Data.seed`` and written by ``initial``; the expected answers and digests are computed once in
``Data.generate()``.

Parts (100 + 8 bonus), each on its own database or machine: 1 the server's service and option files (9) ·
2 securing the installation (8) · 3 schema and CSV import (15) · 4 SQL queries and a view (13) · 5
accounts, roles and remote access (13) · 6 logical and physical backups (12) · 7 point-in-time recovery
(9) · 8 replication (12) · 9 slow queries and indexes (9) · bonus TLS (4) · bonus recovery keeping the
transactions after the accident (4).

The evaluation reads the servers as root through the unix socket, logs in from ``app``, ``admin`` and
``probe``, runs the students' backup script on ``stock`` (and removes the dump it wrote), writes a
nonce in ``heartbeat.beats`` on ``db1`` and reads it on ``db2``.  Helpers: ``lib/mariadb.py``,
``lib/web_hosting.py`` (SQL commands), ``lib/sysadmin.py`` (marked commands, cron).

Written in English first (`default_language = "en"`); the French is in `_TRANSLATIONS['fr']`, keyed by the
English texts (the texts written on the machines stay English).
"""
import csv
import hashlib
import io
import random
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from decimal import Decimal, InvalidOperation
from fractions import Fraction
from functools import lru_cache
from ipaddress import IPv4Network
from typing import Dict, List, Optional, Tuple

from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_ipv4s
from mariadb import (
    ACCOUNTS_SQL,
    GROUP_CONCAT_MAX_SQL,
    MARIABACKUP_CHECKPOINTS,
    PREPARED_BACKUP_TYPES,
    PRINT_DEFAULTS_CMD,
    REPLICA_STATUS_CMD,
    backup_run_cmd,
    binlog_event_cmd,
    checks_sql,
    client_sql_cmd,
    columns_sql,
    digest,
    digest_sql,
    explain_row,
    find_foreign_key,
    foreign_keys_sql,
    heartbeat_read_sql,
    heartbeat_write_cmd,
    indexes_sql,
    normalize_gtid,
    option_bytes,
    option_true,
    option_values,
    parse_accounts,
    parse_backup_run,
    parse_binlog_event,
    parse_checks,
    parse_columns,
    parse_digest,
    parse_explain,
    parse_foreign_keys,
    parse_grants,
    parse_indexes,
    parse_mariabackup_checkpoints,
    parse_print_defaults,
    parse_replica_status,
    parse_variables,
    primary_key,
    strong_password,
    variable_on,
    variables_sql,
)
from net_config import set_ip_forward, set_net_config_entry
from ssh import parse_ss_listeners, ssh_listener_cmd
from sysadmin import marked_cmd, parse_crontab, parse_marked, parse_systemctl_show, systemctl_show_cmd
from tls import generate_ca_pem, generate_server_cert_pem
from web_hosting import parse_nonce, parse_privileges, parse_sections, parse_sql, privileges_sql, sections_sql, \
    sql_cmd, sql_str, unit_state, units_cmd

default_language = "en"
tr = make_tr(default_language)

title = tr("MariaDB administration: configuration, security, SQL, backups, replication and performance",
           fr="Administration de MariaDB : configuration, sécurité, SQL, sauvegardes, réplication et performances")
lab_version = "1.0"
shared_path = True
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
# The Kathara export would reveal the grader's hidden machine.
export_kathara_project = False
eval_interval_without_exam_mode = 180
eval_before_exit = True
record_sessions = False

COMPANY = "Libris"
DOMAIN = "libris.test"
IMAGE = sre_docker_image("web13")
# The servers: MariaDB under a genuine systemd (165 to 200 MiB each once `final` ran, the clients 1.3 MiB:
# docker stats on s14, 2026-12-01).
INIT = {"image": IMAGE, "privileged": True, "entrypoint": "/sbin/init"}
SERVER_WEIGHT = 48
CLIENT_WEIGHT = 1
SERVERS = ("db1", "db2", "stock")
MACHINES = ("admin", "app", "db1", "db2", "stock", "probe")

CONF_DIR = "/etc/mysql/mariadb.conf.d"
SLOW_LOG = "/var/log/mysql/mariadb-slow.log"
LIBRIS_DIR = "/root/libris"
LIBRIS_TABLES = ("authors", "books", "customers", "orders", "order_items")
SLOW_EXTRACT = "/root/slow-yesterday.log"
SSL_DIR = "/etc/mysql/ssl"
CA_CLIENT = "/etc/ssl/libris/ca.crt"
BACKUP_DIR = "/var/backups/mariadb"
PHYSICAL_DIR = f"{BACKUP_DIR}/physical"
FULL_DUMP = "warehouse-full.sql.gz"
BACKUP_SCRIPT = "/usr/local/sbin/backup-warehouse"
BACKUP_CNF = "/etc/mysql/backup.cnf"
BACKUP_UNIT = "backup-warehouse"
BINLOG_DIR = "/var/lib/mysql"
STOCK_SERVER_ID = 3
DAY_BINLOG = "mariadb-bin.000002"       # the file the dump of `initial` starts (--flush-logs after the first)
SETUP_DIR = "/root/.sre-setup"
SOLUTION_DIR = "/root/.sre-solution"
SHOP_PRIVILEGES = {"SELECT", "INSERT", "UPDATE", "DELETE"}
DUMP_PRIVILEGES = {"SELECT", "SHOW VIEW", "TRIGGER", "LOCK TABLES", "EVENT"}
DUMP_ALLOWED = DUMP_PRIVILEGES | {"RELOAD", "PROCESS", "BINLOG MONITOR", "REPLICATION CLIENT", "SHOW CREATE ROUTINE"}
REPL_ALLOWED = {"REPLICATION SLAVE", "BINLOG MONITOR", "REPLICATION CLIENT", "SLAVE MONITOR", "REPLICA MONITOR"}
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")
EMOJI_TITLE = "Reading Corner \U0001F4DA for Little Ones"
YEAR = 2025
P1_CHOICES = ("100", "151", "200", "256", "1000")
P2_CHOICES = ("1045", "1130", "1142", "1819", "2002")
P3_CHOICES = ("1048", "1062", "1364", "1451", "4025")
P5_CHOICES = ("1044", "1045", "1142", "1227", "1370")
P6_CHOICES = ("backup-my.cnf", "mariadb_backup_binlog_info", "mariadb_backup_checkpoints", "mariadb_backup_info",
              "ib_logfile0")
P6_ANSWERS = ("mariadb_backup_binlog_info", "mariadb_backup_info")      # both give the position and the GTID
P9_CHOICES = ("ALL", "index", "range", "ref", "const")

FIRST_NAMES = ("Alice", "Bruno", "Chloé", "Dmitri", "Elena", "Farid", "Greta", "Hugo", "Inès", "Jonas", "Keiko",
               "Liam", "Maëlle", "Nadia", "Oskar", "Priya", "Quentin", "Rosa", "Søren", "Tariq", "Ulla", "Victor",
               "Wen", "Ximena", "Yusuf", "Zoé", "Aurélien", "Björn", "Camille", "Diego", "Emeka", "Fatou")
LAST_NAMES = ("Martin", "Okafor", "Müller", "Rossi", "García", "Nakamura", "Dubois", "Kowalski", "Haddad",
              "Lindqvist", "Moreau", "Novak", "Pereira", "Schmidt", "Tanaka", "Vidal", "Weber", "Yilmaz", "Zhang",
              "Bernard", "Costa", "Fontaine", "Ivanova", "Jensen", "Laurent", "Mendes", "Petit", "Quiroga", "Roux",
              "Silva", "Ndiaye", "Brun")
CITIES = ("Lyon", "Nantes", "Lille", "Bordeaux", "Rennes", "Grenoble", "Dijon", "Toulouse", "Nancy", "Brest",
          "Angers", "Tours")
COUNTRIES = ("FR", "GB", "DE", "IT", "ES", "US", "JP", "NG", "SE", "BR", "PL", "CA")
TITLE_A = ("Silent", "Hidden", "Last", "Golden", "Broken", "Northern", "Paper", "Winter", "Distant", "Secret",
           "Burning", "Quiet", "Endless", "Crimson", "Little", "Forgotten", "Wild", "Glass", "Midnight", "Salt")
TITLE_B = ("River", "Garden", "Lighthouse", "Orchard", "Archive", "Harbour", "Mountain", "Library", "Clock",
           "Island", "Forest", "Kingdom", "Letters", "Station", "Bridge", "Machine", "Tides", "Mirror", "Road",
           "Summer")
STATUSES = ("new", "paid", "shipped", "cancelled")
WAREHOUSE_NOUNS = ("Gift wrap roll", "Tote bag", "Reading lamp", "Bookend pair", "Notebook", "Pen set",
                   "Poster tube", "Shipping box", "Bubble wrap", "Bookmark pack", "Book light", "Book stand",
                   "Label roll", "Packing tape", "Greeting card")
WAREHOUSE_VARIANTS = ("small", "medium", "large", "blue", "green", "red", "black", "kraft", "deluxe", "A5", "A4")
REASONS_IN = ("delivery", "return")
REASONS_OUT = ("order", "inventory")

# history: the sales of YEAR (parts 4, 5, 8, 9); libris: the CSV export (part 3)
HISTORY_SIZES = (40, 160, 600, 3000)
LIBRIS_SIZES = (20, 60, 150, 400)


# ---------------------------------------------------------------------------
# datasets (drawn from Data.seed, the same in the states and in Data.generate)
# ---------------------------------------------------------------------------


def money(cents: int) -> str:
    return f"{cents // 100}.{cents % 100:02d}"


def _ascii(text: str) -> str:
    return unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode().lower()


def _isbn(rng: random.Random) -> str:
    digits = "978" + "".join(str(rng.randrange(10)) for _ in range(9))
    total = sum(int(c) * (1 if i % 2 == 0 else 3) for i, c in enumerate(digits))
    return digits + str((10 - total % 10) % 10)


def _datetime(rng: random.Random, year: int) -> str:
    start = datetime(year, 1, 1)
    return (start + timedelta(seconds=rng.randrange(365 * 86400))).strftime("%Y-%m-%d %H:%M:%S")


@dataclass(frozen=True)
class Shop:
    authors: tuple        # (id, name, country or None)
    books: tuple          # (id, isbn, title, author_id, price cents, stock, published or None)
    customers: tuple      # (id, email, name, city, created_at)
    orders: tuple         # (id, customer_id, ordered_at, status)
    items: tuple          # (id, order_id, book_id, quantity, unit price cents)


def make_shop(seed: int, sizes: Tuple[int, int, int, int], year: int, emoji: bool = False) -> Shop:
    rng = random.Random(seed)
    n_authors, n_books, n_customers, n_orders = sizes
    full = [f"{f} {last}" for f in FIRST_NAMES for last in LAST_NAMES]
    author_names = rng.sample(full, n_authors)
    authors = tuple((i + 1, name, rng.choice(COUNTRIES) if rng.random() > 0.1 else None)
                    for i, name in enumerate(author_names))
    titles = rng.sample([f"The {a} {b}" for a in TITLE_A for b in TITLE_B], n_books)
    if emoji:
        titles[rng.randrange(n_books)] = EMOJI_TITLE
    isbns = set()
    books = []
    for i, book_title in enumerate(titles):
        isbn = _isbn(rng)
        while isbn in isbns:
            isbn = _isbn(rng)
        isbns.add(isbn)
        price = rng.randint(45, 450) * 10 - rng.choice((0, 0, 1, 5))
        published = (f"{rng.randint(1990, year)}-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}"
                     if rng.random() > 0.1 else None)
        books.append((i + 1, isbn, book_title, rng.randint(1, n_authors), price, rng.randint(0, 200), published))
    customers = []
    for i in range(n_customers):
        first, last = rng.choice(FIRST_NAMES), rng.choice(LAST_NAMES)
        email = f"{_ascii(first)}.{_ascii(last)}{i + 1}@{rng.choice(('mail.test', 'post.test', 'inbox.test'))}"
        customers.append((i + 1, email, f"{first} {last}", rng.choice(CITIES), _datetime(rng, year - 1)))
    active = rng.sample(range(1, n_customers + 1), int(n_customers * 0.85))
    dates = sorted(_datetime(rng, year) for _ in range(n_orders))
    orders, items = [], []
    for i, ordered_at in enumerate(dates):
        status = rng.choices(STATUSES, weights=(8, 22, 60, 10))[0]
        orders.append((i + 1, rng.choice(active), ordered_at, status))
        for book_id in rng.sample(range(1, n_books + 1), rng.choices((1, 2, 3, 4), weights=(45, 30, 17, 8))[0]):
            price = books[book_id - 1][4]
            if rng.random() < 0.15:
                price = int(round(price * 0.9))
            items.append((len(items) + 1, i + 1, book_id, rng.choices((1, 2, 3, 5), weights=(70, 20, 8, 2))[0], price))
    return Shop(authors, tuple(books), tuple(customers), tuple(orders), tuple(items))


@lru_cache(maxsize=8)
def history_shop(seed: int) -> Shop:
    return make_shop(seed, HISTORY_SIZES, YEAR)


@lru_cache(maxsize=8)
def libris_shop(seed: int) -> Shop:
    return make_shop(seed + 1, LIBRIS_SIZES, YEAR, emoji=True)


def history_answers(shop: Shop, month: int, city: str) -> Optional[dict]:
    """The answers of part 4, the rows of the view and the literals of the slow queries; ``None``
    when a maximum is shared (the seed is drawn again)."""
    orders = {o[0]: o for o in shop.orders}
    customers = {c[0]: c for c in shop.customers}
    sold = [i for i in shop.items if orders[i[1]][3] in ("paid", "shipped")]
    copies: Dict[int, int] = {}
    for i in sold:
        copies[i[2]] = copies.get(i[2], 0) + i[3]
    best = sorted(copies.items(), key=lambda kv: -kv[1])
    if len(best) < 2 or best[0][1] == best[1][1]:
        return None
    by_author: Dict[int, List[int]] = {}
    for b in shop.books:
        by_author.setdefault(b[3], []).append(b[4])
    averages = sorted(((Fraction(sum(p), len(p)), a) for a, p in by_author.items() if len(p) >= 3), reverse=True)
    if len(averages) < 2 or averages[0][0] == averages[1][0]:
        return None
    month_customers = {o[1] for o in shop.orders if int(o[2][5:7]) == month}
    city_revenue = sum(i[3] * i[4] for i in shop.items
                       if orders[i[1]][3] == "shipped" and customers[orders[i[1]][1]][3] == city)
    ordering = {o[1] for o in shop.orders}
    view: Dict[int, List[int]] = {}
    books = {b[0]: b for b in shop.books}
    for i in sold:
        row = view.setdefault(books[i[2]][3], [0, 0])
        row[0] += i[3]
        row[1] += i[3] * i[4]
    names = {a[0]: a[1] for a in shop.authors}
    per_customer: Dict[int, int] = {}
    for o in shop.orders:
        per_customer[o[1]] = per_customer.get(o[1], 0) + 1
    busiest = max(sorted(per_customer), key=lambda c: per_customer[c])
    book_id = max(sorted(copies), key=lambda b: (sum(1 for i in shop.items if i[2] == b), -b))
    return {
        "answers": {
            "q_month": str(len(month_customers)),
            "q_isbn": books[best[0][0]][1],
            "q_city": money(city_revenue),
            "q_never": str(len(customers) - len(ordering)),
            "q_author": names[averages[0][1]],
        },
        "view": [[names[a], str(c), money(r)] for a, (c, r) in sorted(view.items())],
        "explain": {"customer_id": str(busiest), "since": f"{YEAR}-07-01",
                    "email": customers[busiest][1], "book_id": str(book_id)},
    }


@dataclass(frozen=True)
class Warehouse:
    items: tuple          # (id, sku, name, quantity, price cents) as in the full dump
    movements: tuple      # (id, item_id, delta, moved_at, reason) as in the full dump
    day: tuple            # transactions of the day: (movement, item_id, delta)
    new_items: tuple      # after the accident: (item, movement)
    prices: tuple         # after the accident: (item_id, new price cents)


@lru_cache(maxsize=8)
def make_warehouse(seed: int, day: str) -> Warehouse:
    rng = random.Random(seed + 2)
    n_items = rng.randint(40, 55)
    names = rng.sample([f"{n} {v}" for n in WAREHOUSE_NOUNS for v in WAREHOUSE_VARIANTS], n_items + 5)
    skus = rng.sample(range(1000, 10000), n_items + 5)
    items = [(i + 1, f"WH-{skus[i]}", names[i], rng.randint(5, 300), rng.randint(90, 4500))
             for i in range(n_items)]
    quantity = {it[0]: it[3] for it in items}
    start = date.fromisoformat(day) - timedelta(days=20)
    movements = []
    for i in range(rng.randint(110, 150)):
        moved = datetime.combine(start, datetime.min.time()) + timedelta(minutes=rng.randrange(19 * 24 * 60))
        delta = rng.randint(5, 60) if rng.random() < 0.4 else -rng.randint(1, 8)
        reason = rng.choice(REASONS_IN if delta > 0 else REASONS_OUT)
        movements.append([moved.strftime("%Y-%m-%d %H:%M:%S"), rng.randint(1, n_items), delta, reason])
    movements.sort()
    movements = tuple((i + 1, m[1], m[2], m[0], m[3]) for i, m in enumerate(movements))
    morning = datetime.fromisoformat(f"{day} 06:00:00")
    day_tx = []
    next_id = len(movements) + 1
    for k in range(rng.randint(25, 35)):
        item = rng.randint(1, n_items)
        delta = rng.randint(10, 60) if rng.random() < 0.35 else -rng.randint(1, min(8, quantity[item]) or 1)
        if quantity[item] + delta < 0:
            delta = rng.randint(10, 60)
        quantity[item] += delta
        moved = (morning + timedelta(minutes=8 * k + rng.randrange(8))).strftime("%Y-%m-%d %H:%M:%S")
        reason = rng.choice(REASONS_IN if delta > 0 else REASONS_OUT)
        day_tx.append(((next_id, item, delta, moved, reason), item, delta))
        next_id += 1
    later = datetime.fromisoformat(f"{day} 11:30:00")
    new_items = []
    for k in range(rng.randint(3, 5)):
        qty = rng.randint(20, 120)
        item = (n_items + k + 1, f"WH-{skus[n_items + k]}", names[n_items + k], qty, rng.randint(90, 4500))
        moved = (later + timedelta(minutes=5 * k)).strftime("%Y-%m-%d %H:%M:%S")
        new_items.append((item, (next_id, item[0], qty, moved, "delivery")))
        next_id += 1
    prices = tuple((item_id, rng.randint(90, 4500)) for item_id in rng.sample(range(1, n_items + 1), rng.randint(3, 5)))
    return Warehouse(tuple(items), movements, tuple(day_tx), tuple(new_items), prices)


def warehouse_expected(w: Warehouse) -> dict:
    """Digests of the warehouse just before the accident and with every transaction but the accident."""
    quantity = {it[0]: it[3] for it in w.items}
    for _, item, delta in w.day:
        quantity[item] += delta
    before_movements = list(w.movements) + [m for m, _, _ in w.day]
    k, m = len(w.items), len(before_movements)
    price = {it[0]: it[4] for it in w.items}
    for item_id, cents in w.prices:
        price[item_id] = cents
    complete_items = [(it[0], quantity[it[0]], money(price[it[0]])) for it in w.items]
    complete_items += [(it[0], it[3], money(it[4])) for it, _ in w.new_items]
    complete_movements = before_movements + [mv for _, mv in w.new_items]
    return {
        "k": k, "m": m,
        "items_before": list(digest([(i, quantity[i]) for i in range(1, k + 1)])),
        "movements_before": list(digest(before_movements)),
        "items_complete": list(digest(complete_items)),
        "movements_complete": list(digest(complete_movements)),
        # CREATE DATABASE, two CREATE TABLE, CREATE PROCEDURE, two INSERT, then one transaction per movement
        "gtid": f"0-{STOCK_SERVER_ID}-{6 + len(w.day) + 1}",
    }


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    seed: int = 0
    day: str = ""                                            # the day of the warehouse history
    passwords: Dict[str, str] = field(default_factory=dict)  # shop, analyst, auditor, repl, backup
    max_connections: int = 0
    max_packet_mb: int = 0
    buffer_pool_mb: int = 0
    long_query_time: str = ""
    max_user_connections: int = 0
    month: int = 0
    city: str = ""
    answers: Dict[str, str] = field(default_factory=dict)    # part 4
    view_rows: List[list] = field(default_factory=list)      # [author, copies, revenue] of sales_by_author
    explain: Dict[str, str] = field(default_factory=dict)    # the literals of the slow queries (part 9)
    slow_count: int = 0
    history_digest: List = field(default_factory=list)       # [count, md5] of history.orders
    history_orders: int = 0
    libris: Dict[str, object] = field(default_factory=dict)  # counts, digests, the emoji title, a customer
    warehouse: Dict[str, object] = field(default_factory=dict)
    ca_cert: str = ""
    ca_key: str = ""
    db1_cert: str = ""
    db1_key: str = ""

    @classmethod
    def generate(cls):
        data = cls()
        data.day = date.today().isoformat()
        data.passwords = {name: strong_password() for name in ("shop", "analyst", "auditor", "repl", "backup")}
        data.max_connections = random.choice(range(200, 401, 25))
        data.max_packet_mb = random.choice((32, 48, 64, 96))
        data.buffer_pool_mb = random.choice((192, 256, 320))
        data.long_query_time = random.choice(("0.5", "1", "1.5", "2"))
        data.max_user_connections = random.choice((10, 15, 20, 25, 30))
        data.month = random.randint(1, 12)
        data.city = random.choice(CITIES)
        for _ in range(200):
            data.seed = random.randrange(1, 2 ** 31)
            found = history_answers(history_shop(data.seed), data.month, data.city)
            if found is not None:
                break
        data.answers = found["answers"]
        data.view_rows = found["view"]
        data.explain = found["explain"]
        data.slow_count = random.randint(22, 36)
        shop = history_shop(data.seed)
        data.history_digest = list(digest([o for o in shop.orders]))
        data.history_orders = len(shop.orders)
        libris = libris_shop(data.seed)
        emoji = next(b for b in libris.books if b[2] == EMOJI_TITLE)
        busy = max(sorted({o[1] for o in libris.orders}), key=lambda c: sum(1 for o in libris.orders if o[1] == c))
        data.libris = {
            "counts": [len(libris.authors), len(libris.books), len(libris.customers), len(libris.orders),
                       len(libris.items)],
            "orders": list(digest(libris.orders)),
            "items": list(digest(sorted((i[1], i[2], i[3], money(i[4])) for i in libris.items))),
            "emoji_id": emoji[0],
            "emoji_hex": EMOJI_TITLE.encode().hex().upper(),
            "customer": busy,
        }
        data.warehouse = warehouse_expected(make_warehouse(data.seed, data.day))
        data.ca_cert, data.ca_key = generate_ca_pem(f"{COMPANY} CA")
        data.db1_cert, data.db1_key = generate_server_cert_pem(data.ca_cert, data.ca_key, f"db1.{DOMAIN}")
        data.nets.lan = random_ipv4networks(masks=24, from_private_network=True,
                                            exclude=[IPv4Network("10.0.0.0/16"), IPv4Network("172.17.0.0/16")])[0]
        (data.ips.admin, data.ips.app, data.ips.db1, data.ips.db2, data.ips.stock,
         data.ips.probe) = random_ipv4s(data.nets.lan, len(MACHINES))
        return data

    def ip(self, name: str) -> str:
        return str(getattr(self.ips, name).ip)

    def history(self) -> Shop:
        return history_shop(self.seed)

    def libris_data(self) -> Shop:
        return libris_shop(self.seed)

    def stock_data(self) -> Warehouse:
        return make_warehouse(self.seed, self.day)


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


def _sql_value(value) -> str:
    if value is None:
        return "NULL"
    if isinstance(value, int):
        return str(value)
    return sql_str(value)


def _inserts(table: str, rows, batch: int = 400) -> str:
    out = []
    for start in range(0, len(rows), batch):
        values = ",".join("(" + ",".join(_sql_value(v) for v in row) + ")" for row in rows[start:start + batch])
        out.append(f"INSERT INTO {table} VALUES {values};\n")
    return "".join(out)


def _csv(header, rows) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(header)
    for row in rows:
        writer.writerow(["\\N" if v is None else v for v in row])
    return buffer.getvalue()


class NetScheme(NetScheme0):
    _machine_specs = {
        "admin": {"image": IMAGE, "weight": CLIENT_WEIGHT, "color": "lightgreen"},
        "app": {"image": IMAGE, "weight": CLIENT_WEIGHT, "color": "lightyellow"},
        "db1": {**INIT, "weight": SERVER_WEIGHT, "color": "lightpink"},
        "db2": {**INIT, "weight": SERVER_WEIGHT, "color": "lightpink"},
        "stock": {**INIT, "weight": SERVER_WEIGHT, "color": "lightblue"},
        # Hidden helper of the auto-grader: a MariaDB client from an address no account allows.
        "probe": {"image": IMAGE, "hidden": True, "allow_connection": False, "weight": 1},
    }
    _network_specs = {"lan": {"color": "lightblue"}}
    _topology = {"lan": {"admin": 0, "app": 0, "db1": 0, "db2": 0, "stock": 0, "probe": 0}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        self.net_config = {m: [([getattr(d.ips, m)], [])] for m in MACHINES}
        self._pending: Dict[str, List[str]] = {}
        self.informations = self.course()

    # -- the course -----------------------------------------------------------

    def course(self):
        return (
            no_tr("## ")
            + title
            + no_tr("\n\n")
            + tr("""**Contents**
""")
            + info_toc()
            + info_subtitle(tr("MariaDB in a nutshell"), tag="intro")
            + tr("""
MariaDB is a relational database server, a fork of MySQL (same protocol, same client commands, mostly the
same SQL). Debian 13 ships MariaDB **11.8**, a long-term support release.

| piece | Debian 13 |
|---|---|
| server | `mariadbd`, unit `mariadb` (`systemctl status mariadb`), runs as the system user `mysql` |
| client | `mariadb` (also named `mysql`); `mariadb-dump`, `mariadb-binlog`, `mariadb-admin`, `mariadb-backup` |
| local connection | unix socket `/run/mysqld/mysqld.sock` |
| network connection | TCP port 3306 |
| data | `/var/lib/mysql` (one directory per database, the InnoDB files, the binary logs if enabled) |
| configuration | `/etc/mysql/my.cnf`, which includes `/etc/mysql/conf.d/` and `/etc/mysql/mariadb.conf.d/` |
| logs | the journal: `journalctl -u mariadb` |

A server holds **databases** (also called *schemas*), each holding **tables**. Every table has a **storage
engine**: InnoDB, the default, offers transactions, row locks, foreign keys and crash recovery; Aria and
MyISAM have none of these and are used for a few system tables only.

**Logging in.** As the system user root, `mariadb` connects through the socket as the MariaDB account
`root@localhost` without a password (authentication `unix_socket`: the server trusts the identity of the
process). From another machine: `mariadb -h <server> -u <account> -p [<database>]` (`-p` alone asks the
password). In the client, `\\s` shows the connection (server version, TLS), `\\G` instead of `;` prints the
rows vertically, `\\q` quits. From a script: `mariadb -N -B -e 'SELECT ...'` prints raw rows.
""")
            + info_subtitle(tr("Option files and server variables"), tag="config")
            + tr("""
**Option files.** The server reads its options from groups of the option files: `[mariadbd]`, `[mysqld]`,
`[server]`, `[mariadb]` (and `[mariadb-11.8]`); the clients read `[client]`, `[mariadb-client]`, and a
program reads its own group (`[mariadb-dump]`). On Debian, `my.cnf` includes every `*.cnf` file of
`/etc/mysql/mariadb.conf.d/` in **alphabetical order**, and an option read later wins: put your own
settings in a file of your own sorted after Debian's (`60-libris.cnf` after `50-server.cnf`) rather than
editing the packaged files.

```ini
# /etc/mysql/mariadb.conf.d/60-example.cnf
[mariadbd]
max_connections = 300
max_allowed_packet = 64M
```

Dashes and underscores are the same in option names (`max-connections` = `max_connections`); sizes take
`K`, `M`, `G`; a boolean option alone means on (`skip_name_resolve`). An unknown option stops the server at
startup (`[ERROR] mariadbd: unknown variable ...`), unless it is written `loose-<name>` (ignored when
unknown, useful for the options of a plugin that may not be loaded).

What the server will read: `my_print_defaults --mysqld` (one option per line) or
`mariadbd --print-defaults`.

**Variables.** Each option becomes a server variable:

```sql
SHOW GLOBAL VARIABLES LIKE 'max_conn%';
SELECT @@max_connections, @@datadir;
SET GLOBAL max_connections = 300;     -- now, until the next restart only
SHOW GLOBAL STATUS LIKE 'Threads_connected';
```

`SET GLOBAL` changes a dynamic variable at once but **is lost at the next restart**: a setting is done when
it is in an option file *and* active (restart, or `SET GLOBAL` as well). Some variables can only be changed
by a restart.

| variable | role | default |
|---|---|---|
| `bind_address` | addresses the server listens on | `127.0.0.1` on Debian |
| `port` | TCP port | 3306 |
| `max_connections` | simultaneous client connections | see `SELECT @@max_connections` |
| `max_allowed_packet` | largest query or row exchanged | 16M |
| `innodb_buffer_pool_size` | cache of the InnoDB data and indexes: the main memory setting (50 to 70 % of the memory of a dedicated server) | 128M |
| `slow_query_log`, `slow_query_log_file`, `long_query_time` | log the queries slower than `long_query_time` seconds into the file | off, `<host>-slow.log` in the data directory, 10 |
| `skip_name_resolve` | do not resolve the address of a client into a name | off |
| `character_set_server`, `collation_server` | defaults of the new databases | `utf8mb4`, `utf8mb4_uca1400_ai_ci` |
| `log_bin`, `server_id`, `read_only` | binary log, identity in a replication, read-only server | section @@ref:binlog@@ and @@ref:replication@@ |

On Debian 13, `/var/log/mysql` does not exist: a log file there needs the directory, owned by `mysql`
(`install -d -o mysql -g adm /var/log/mysql`). A server that cannot open its slow query log starts all the
same, without this log (`journalctl -u mariadb` says why).
""")
            + info_subtitle(tr("Accounts and authentication"), tag="accounts")
            + tr("""
**An account is `'user'@'host'`.** `'shop'@'192.0.2.20'` and `'shop'@'%'` are two different accounts,
each with its own password and privileges. The host part is an address, an address pattern
(`'192.0.2.%'`), a name, `localhost` (the unix socket) or `%` (anywhere). When several accounts match a
client, the server takes the most specific host first. An empty user name `''` is an **anonymous**
account: anyone coming from its host logs in with any user name.

```sql
SELECT user, host FROM mysql.user;                       -- a view of mysql.global_priv
CREATE USER 'shop'@'192.0.2.20' IDENTIFIED BY 'S3cret-pass';
ALTER USER 'shop'@'192.0.2.20' IDENTIFIED BY 'N3w-pass.x';
ALTER USER 'old'@'%' ACCOUNT LOCK;
RENAME USER 'a'@'%' TO 'a'@'192.0.2.20';
DROP USER IF EXISTS ''@'localhost', 'old'@'%';
```

**Authentication plugins.** `mysql_native_password` (a password hash), `ed25519` (a stronger password
scheme), `unix_socket` (the system user of the client process, local connections only). An account may
accept several: Debian creates `root@localhost` with `IDENTIFIED VIA mysql_native_password USING 'invalid'
OR unix_socket`: no password works, only the system user root through the socket. An account created
without `IDENTIFIED BY` has **no password**: anyone may use it.

**Securing a fresh or inherited server** (`mariadb-secure-installation` asks these questions; by hand):

- no anonymous account (`DROP USER ''@'localhost', ''@'<host>'`);
- no `root` reachable from the network: only `root@localhost` through the socket;
- no `test` database: old installations created it with privileges for everyone on `test` and
  `test\\_%` (`SELECT user, host, db FROM mysql.db`);
- no account without a password, no forgotten account with `ALL PRIVILEGES ON *.*`;
- then check again `SELECT user, host FROM mysql.user` and `SHOW DATABASES`.

**Password policy.** Plugins check every new password: `simple_password_check` (length and kinds of
characters: `simple_password_check_minimal_length` (8), `..._digits`, `..._letters_same_case`,
`..._other_characters`), `password_reuse_check`. A plugin is loaded:

- at runtime with `INSTALL SONAME 'simple_password_check';`, recorded in `mysql.plugin` and loaded again
  at every start;
- or by the option files: `plugin_load_add = simple_password_check`.

Its variables are options like the others (`simple_password_check_minimal_length = 12` in an option file;
`loose-` in front if the plugin might not be loaded). Check: `SELECT PLUGIN_NAME, PLUGIN_STATUS FROM
information_schema.PLUGINS WHERE PLUGIN_NAME LIKE 'simple%';`.
""")
            + info_subtitle(tr("Databases, types and constraints"), tag="ddl")
            + tr("""
```sql
CREATE DATABASE shop CHARACTER SET utf8mb4;      -- the collation: the server's default
USE shop;
SHOW TABLES; DESCRIBE orders; SHOW CREATE TABLE orders\\G
```

**Character sets.** `utf8mb4` is the real UTF-8 (1 to 4 bytes per character). `utf8` (an alias of
`utf8mb3`) stores 3 bytes at most and **refuses emoji** and other characters beyond the first 65536 code
points; `latin1` stores Western European letters only. The collation decides comparisons and sorting
(`utf8mb4_uca1400_ai_ci`: Unicode 14, accent and case insensitive).

**Data types.**

| type | for |
|---|---|
| `INT UNSIGNED`, `SMALLINT UNSIGNED`, `BIGINT` | integers (`UNSIGNED`: no negative values, twice the range) |
| `DECIMAL(6,2)` | exact decimal numbers: 6 digits, 2 after the point (money: never `FLOAT`) |
| `CHAR(13)`, `VARCHAR(200)` | fixed / variable length text (length in characters) |
| `TEXT`, `BLOB` | long texts, binary data |
| `DATE`, `DATETIME`, `TIMESTAMP` | a date, a date and time, a point in time converted with the time zone |
| `ENUM('a','b')` | one value of a list |

**Constraints.**

```sql
CREATE TABLE books (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  isbn CHAR(13) NOT NULL UNIQUE,
  title VARCHAR(200) NOT NULL,
  author_id INT UNSIGNED NOT NULL,
  price DECIMAL(6,2) NOT NULL CHECK (price >= 0),
  stock INT UNSIGNED NOT NULL DEFAULT 0,
  CONSTRAINT fk_books_author FOREIGN KEY (author_id) REFERENCES authors (id) ON DELETE RESTRICT
) ENGINE=InnoDB;
```

- `PRIMARY KEY`: unique, not null, one per table; it may hold several columns: `PRIMARY KEY (a, b)`;
- `AUTO_INCREMENT`: the next number when none is given (an explicit id is kept);
- `NOT NULL`, `DEFAULT`, `UNIQUE`, `CHECK (expression)` (enforced since MariaDB 10.2);
- `FOREIGN KEY (col) REFERENCES parent (col)`: a row may only reference an existing parent row. What
  happens to the children when the parent is deleted: `ON DELETE RESTRICT` (or `NO ACTION`, the default:
  the delete is refused), `ON DELETE CASCADE` (the children are deleted too), `ON DELETE SET NULL`. Both
  columns have the same type; InnoDB indexes the child column.

Change a table: `ALTER TABLE t ADD COLUMN ...`, `MODIFY ...`, `ADD CONSTRAINT ...`, `DROP FOREIGN KEY ...`.
The description of everything is in `information_schema`: `TABLES`, `COLUMNS`, `STATISTICS` (indexes),
`KEY_COLUMN_USAGE` and `REFERENTIAL_CONSTRAINTS` (foreign keys), `CHECK_CONSTRAINTS`.
""")
            + info_subtitle(tr("Loading and querying data"), tag="sql")
            + tr("""
**Loading a CSV file.** `LOAD DATA INFILE` makes the **server** read a file of its own machine (as the
user `mysql`, limited by `secure_file_priv`); `LOAD DATA LOCAL INFILE` makes the **client** read the file
and send it (allowed by the server's `local_infile`, on by default):

```sql
LOAD DATA LOCAL INFILE '/root/export/books.csv' INTO TABLE books
  CHARACTER SET utf8mb4
  FIELDS TERMINATED BY ',' OPTIONALLY ENCLOSED BY '"'
  LINES TERMINATED BY '\\n'
  IGNORE 1 LINES;                -- the header
SHOW WARNINGS;
```

`\\N` in a field is NULL. With foreign keys, load the parents before the children (or
`SET foreign_key_checks = 0;` for the session, at your own risk). `mariadb shop < file.sql` runs an SQL file.

**Querying.**

```sql
SELECT c.city, COUNT(DISTINCT o.customer_id) AS buyers, SUM(i.quantity * i.unit_price) AS revenue
FROM orders o
JOIN customers c ON c.id = o.customer_id
JOIN order_items i ON i.order_id = o.id
WHERE o.status IN ('paid', 'shipped')
  AND o.ordered_at >= '2025-03-01' AND o.ordered_at < '2025-04-01'
GROUP BY c.city
HAVING COUNT(*) >= 10
ORDER BY revenue DESC
LIMIT 5;
```

- `JOIN ... ON` keeps the matching pairs; `LEFT JOIN` keeps every row of the left table, with NULL
  columns when nothing matches (`WHERE right.id IS NULL`: the rows without match; or `NOT EXISTS`);
- aggregates `COUNT(*)`, `COUNT(DISTINCT x)`, `SUM`, `AVG`, `MIN`, `MAX` with `GROUP BY`; `HAVING` filters
  the groups, `WHERE` the rows before grouping;
- dates: `YEAR(d)`, `MONTH(d)`, `DATE(d)`; a half-open range (`>= start AND < end`) is exact and can use an
  index;
- `INSERT`, `UPDATE ... WHERE`, `DELETE ... WHERE` (without `WHERE`: every row).

**Views.** A stored query, read like a table:

```sql
CREATE OR REPLACE VIEW city_sales AS
  SELECT c.city AS city, SUM(i.quantity * i.unit_price) AS revenue
  FROM ... GROUP BY c.city;
SELECT * FROM city_sales WHERE revenue > 1000;
```

**Transactions** (InnoDB): `START TRANSACTION; ...; COMMIT;` (or `ROLLBACK;`); outside of one, every
statement is committed on its own (`autocommit`).
""")
            + info_subtitle(tr("Privileges, roles and remote access"), tag="privileges")
            + tr("""
**Privileges** are given at a level: global (`*.*`), database (`shop.*`), table (`shop.orders`), column,
routine.

```sql
GRANT SELECT, INSERT, UPDATE, DELETE ON shop.* TO 'shop'@'192.0.2.20';
GRANT SELECT (id, title) ON shop.books TO 'web'@'192.0.2.21';
REVOKE DELETE ON shop.* FROM 'shop'@'192.0.2.20';
REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'old'@'%';
SHOW GRANTS FOR 'shop'@'192.0.2.20';
SHOW GRANTS;                                     -- the current account
```

A privilege may be given on a database that does not exist yet. **Least privilege**: an application
account gets the data privileges of its own database, never `ALL ON *.*`, never `WITH GRANT OPTION` (the
right to give its privileges away), never from `%` when the application runs on a known machine.

**Resource limits**: `CREATE USER ... WITH MAX_USER_CONNECTIONS 20` (or `ALTER USER`), also
`MAX_QUERIES_PER_HOUR`, `MAX_CONNECTIONS_PER_HOUR`; see `SELECT user, host, max_user_connections FROM
mysql.user`.

**Roles** group privileges:

```sql
CREATE ROLE accounting;
GRANT SELECT ON sales.* TO accounting;
GRANT accounting TO 'bob'@'192.0.2.30';
SET DEFAULT ROLE accounting FOR 'bob'@'192.0.2.30';   -- active at each login
```

A granted role is inactive until `SET ROLE accounting;` in the session, or set as the account's default
role. `SELECT CURRENT_ROLE();` shows the active role.

**Remote access** needs three things: the server listens on the network (`bind_address = 0.0.0.0`, or its
address, in an option file, then a restart; check with `ss -ltn`), no firewall in between, and an account
whose host matches the client. With `skip_name_resolve` the server never turns the client's address into a
name: accounts must give addresses (or patterns), a name in the host part no longer matches anything.
Without it, the name comes from a reverse lookup (`/etc/hosts` first: the first name of the line).

| client error | meaning |
|---|---|
| `ERROR 2002 (HY000): Can't connect to local server through socket` | no local server (stopped) |
| `ERROR 2002 (HY000): Can't connect to server on '...' (115)` | nothing listens there (`bind_address`, stopped, firewall) |
| `ERROR 1130 (HY000): Host '...' is not allowed to connect` | no account at all for this client's host |
| `ERROR 1045 (28000): Access denied for user ...` | wrong password, or no account of that user for this host |
| `ERROR 1698 (28000): Access denied for user ...` | an account without a password to check (`root@localhost`: `unix_socket`), or no account of that user for this host |
| `ERROR 1044 (42000): Access denied ... to database` | connected, but no privilege on that database |

The 11.8 client starts TLS first: a server refusing the client before the end of the handshake shows as
`ERROR 2002 (HY000): Received error packet before completion of TLS handshake. The authenticity of the
following error cannot be verified: 1130 - Host '...' is not allowed to connect`: the real error comes
after *cannot be verified*.
""")
            + info_subtitle(tr("Backups"), tag="backups")
            + tr("""
| | logical backup | physical backup |
|---|---|---|
| tool | `mariadb-dump` | `mariadb-backup` (mariabackup) |
| content | SQL statements (`CREATE TABLE`, `INSERT`) | copies of the data files |
| restore | run the SQL; any version, any machine | copy the files back to a stopped server of the same version |
| speed | slow for large databases (rebuilds the indexes) | fast |
| granularity | a table, a database | the whole server (partial with care) |

**mariadb-dump.**

```sh
mariadb-dump --single-transaction --routines --triggers --events --databases shop > shop.sql
mariadb-dump --all-databases --single-transaction > all.sql
mariadb < shop.sql                     # restore (--databases wrote CREATE DATABASE and USE)
```

`--single-transaction` reads every InnoDB table in one consistent snapshot without locking the
application out; `--routines` / `--triggers` / `--events` add the stored procedures and functions, the
triggers (on by default) and the scheduled events; `--master-data=2` writes the binary log position of
the dump as a comment (`--master-data=1`: as a statement, to start a replica; with `--gtid`, as a GTID
position), `--flush-logs` starts a new binary log file at the dump.

**Credentials for scripts**: never on the command line (visible in `ps`): in an option file read by the
program, readable by root only:

```ini
# /etc/mysql/dump.cnf (chmod 600)
[mariadb-dump]
user = dumper
password = S3cret-pass
```

`mariadb-dump --defaults-extra-file=/etc/mysql/dump.cnf ...` (the option comes first). An account that
only dumps needs `SELECT`, `SHOW VIEW`, `TRIGGER`, `LOCK TABLES` and `EVENT` on `*.*`: with these privileges
on one database only, `--routines` leaves the procedures out without any message (reading them takes the
global `SELECT`, or `SHOW CREATE ROUTINE` on that database).

**Automation.** A script that fails loudly:

```sh
#!/bin/bash
set -euo pipefail          # pipefail: a failing mariadb-dump makes the pipe fail, not only gzip
umask 077
out=/var/backups/db/shop-$(date +%Y%m%d-%H%M%S).sql.gz
mariadb-dump --defaults-extra-file=/etc/mysql/dump.cnf --single-transaction --databases shop | gzip > "$out"
find /var/backups/db -name 'shop-*.sql.gz' -mtime +7 -delete     # keep a week
```

Scheduled by a **systemd timer** (a `.service` that runs the script, a `.timer` with `OnCalendar=*-*-*
03:15:00` and `[Install] WantedBy=timers.target`; `systemctl daemon-reload`, `systemctl enable --now
x.timer`, `systemctl list-timers`) or by **cron** (`15 3 * * * /usr/local/sbin/x` in `crontab -e`, or a
file of `/etc/cron.d` with the user field; the daemon `cron` must run: it is disabled in these machines).
A backup is only proven by a restore: try one.

**mariabackup.**

```sh
mariadb-backup --backup --target-dir=/srv/backup/full      # as root: through the socket
mariadb-backup --prepare --target-dir=/srv/backup/full     # apply the redo log: consistent files
# restore: systemctl stop mariadb; empty /var/lib/mysql;
mariadb-backup --copy-back --target-dir=/srv/backup/full
chown -R mysql:mysql /var/lib/mysql; systemctl start mariadb
```

A backup that was not prepared cannot be used as is. A few small text files of the backup describe it
(its type and log sequence numbers, the binary log position at the time of the backup, the options of the
server): read them.
""")
            + info_subtitle(tr("Binary log and point-in-time recovery"), tag="binlog")
            + tr("""
The **binary log** records every change (not the `SELECT`s), transaction by transaction, in files
`<base>.000001`, `.000002`... listed by `<base>.index`. It serves replication and point-in-time recovery.

```ini
[mariadbd]
server_id = 3
log_bin = /var/lib/mysql/mariadb-bin
binlog_format = MIXED        # STATEMENT: the SQL text; ROW: the changed rows; MIXED: SQL when it is safe
```

```sql
SHOW BINARY LOGS; SHOW MASTER STATUS; FLUSH BINARY LOGS;   -- the files; the current one; a new file
PURGE BINARY LOGS BEFORE NOW() - INTERVAL 7 DAY;            -- or expire_logs_days in an option file
SELECT @@gtid_binlog_pos;
```

Every event has a **position** (its byte offset in the file, `# at 1234`) and every transaction a **GTID**
`domain-server_id-sequence` (`0-3-57`), the same on every server of a replication.

`mariadb-binlog` prints the events as SQL that the client can run again:

```sh
mariadb-binlog /var/lib/mysql/mariadb-bin.000002 | less
mariadb-binlog --base64-output=decode-rows -vv mariadb-bin.000002   # ROW events shown as pseudo-SQL
mariadb-binlog --start-position=389 --stop-position=5120 mariadb-bin.000002 | mariadb
mariadb-binlog --start-datetime='2026-01-15 08:00:00' --stop-datetime='2026-01-15 10:42:17' ...
```

Each transaction starts with a `GTID` event (`#260115 10:42:17 server id 3 ... GTID 0-3-57 trans`) and ends
with its `COMMIT` (an `Xid` event). `--stop-position=N` stops before the first event at position ≥ N (give
the position of the faulty transaction's GTID event); `--stop-datetime=T` stops at the first event at or
after `T` (one-second resolution: events of the same second go together); `--start-position` /
`--start-datetime` resume after it.

**Point-in-time recovery.** After a destructive mistake (an `UPDATE` without `WHERE`, a `DROP TABLE`):

1. find the faulty transaction in the binary log (its position, time, GTID);
2. restore the last full backup (`mariadb-dump --master-data=2` wrote in its header, as a `CHANGE MASTER TO
   MASTER_LOG_FILE=..., MASTER_LOG_POS=...` comment, where the binary log stood at the backup);
3. replay the binary log from that position up to just before the faulty transaction;
4. if the transactions committed after the mistake must survive, replay them too from the position that
   follows the faulty transaction.

The restore and the replay are logged themselves into the current binary log file: replay from files
closed before you started (`FLUSH BINARY LOGS` first if needed), never from the file being written.
""")
            + info_subtitle(tr("Replication"), tag="replication")
            + tr("""
In an asynchronous replication, a **replica** connects to the **primary** (*master*), receives its binary
log (I/O thread, written to the replica's *relay log*) and applies it (SQL thread). The replica serves
reads, backups, a standby in case of failure; it lags behind by a few milliseconds to minutes.

**Requirements**: every server has its own `server_id`; the primary has its binary log on and accepts the
replica's connections (`bind_address`); an account on the primary with the privilege `REPLICATION SLAVE`
only, from the replica's address:

```sql
CREATE USER 'repl'@'192.0.2.12' IDENTIFIED BY 'R3pl-pass.x';
GRANT REPLICATION SLAVE ON *.* TO 'repl'@'192.0.2.12';
```

**Seeding the replica.** It must start from a copy of the primary and the exact position of that copy:

```sh
# on the primary
mariadb-dump --all-databases --flush-privileges --single-transaction --master-data=1 --gtid \\
    --routines --events > /shared/seed.sql
# on the replica
mariadb < /shared/seed.sql        # also sets gtid_slave_pos (the GTID position of the copy)
```

The dump of the database `mysql` writes the accounts into its tables; the server only uses them after
`FLUSH PRIVILEGES` (what `--flush-privileges` adds at the end of the dump). Without it the replica does not
know the accounts of the primary, and the first replicated statement about one of them (`ALTER USER`,
`GRANT`) stops the replication with `Operation ALTER USER failed`.

(`mariadb-backup` is the fast way for large servers: the file `mariadb_backup_binlog_info` of the backup
gives the position.) Then, on the replica:

```sql
CHANGE MASTER TO MASTER_HOST='192.0.2.11', MASTER_USER='repl', MASTER_PASSWORD='R3pl-pass.x',
  MASTER_USE_GTID=slave_pos;
START REPLICA;                      -- START SLAVE
SHOW REPLICA STATUS\\G
```

| field | meaning |
|---|---|
| `Slave_IO_Running` / `Slave_SQL_Running` | both `Yes`: receiving and applying |
| `Last_IO_Error` / `Last_SQL_Error` | why a thread stopped (wrong password, missing row...) |
| `Seconds_Behind_Master` | the lag |
| `Using_Gtid`, `Gtid_IO_Pos` | GTID mode, last GTID received |

When the primary restarts, the replica's I/O thread reconnects after `MASTER_CONNECT_RETRY` seconds (60
by default): `Slave_IO_Running: Connecting` meanwhile. `STOP REPLICA; RESET REPLICA ALL;` forgets the
configuration. Protect the replica's data with
`read_only = ON` in an option file: the accounts without the `READ_ONLY ADMIN` privilege can no longer
write (the replication threads still do).

When a server does not start, `journalctl -u mariadb` (or `systemctl status mariadb`) shows the last
`[ERROR]` lines: an unknown option, a file the user `mysql` cannot read or write (`Errcode: 13 "Permission
denied"`), a port already in use...
""")
            + info_subtitle(tr("Performance: slow queries and indexes"), tag="performance")
            + tr("""
**The slow query log** records the queries slower than `long_query_time` seconds, with their time, the
rows examined and sent. `mariadb-dumpslow` groups the queries that differ only by their values (numbers
become `N`, strings `'S'`) and sorts the groups: `-s t` by total time, `-s at` by average time (the
default), `-s c` by count; `-t 5` keeps the first five.

```sh
mariadb-dumpslow -s t -t 5 /var/log/mysql/mariadb-slow.log
```

**EXPLAIN** shows how the server will run a query:

```sql
EXPLAIN SELECT id, ordered_at FROM orders WHERE customer_id = 42 AND ordered_at >= '2025-06-01';
```

| column | meaning |
|---|---|
| `type` | access type, from worst to best: `ALL` (reads the whole table), `index` (the whole index), `range` (a range of an index), `ref` (the rows of one index value), `eq_ref` / `const` (at most one row, through a unique index) |
| `possible_keys`, `key` | the candidate indexes, the index chosen (NULL: none) |
| `rows` | rows the server expects to examine |
| `Extra` | `Using where`, `Using index` (the index alone answers), `Using filesort` (an extra sort) |

**Indexes** (B-trees) let the server find rows without reading the whole table:

```sql
ALTER TABLE orders ADD INDEX idx_customer_date (customer_id, ordered_at);
ALTER TABLE customers ADD UNIQUE INDEX uq_email (email);
SHOW INDEX FROM orders;
```

- a **composite** index serves the conditions on its first columns, from the left: `(customer_id,
  ordered_at)` serves `customer_id = ?`, and `customer_id = ? AND ordered_at >= ?` (equality first, then the
  range), but not `ordered_at >= ?` alone;
- a **unique** index also forbids duplicates;
- every index costs space and slows down the writes: index what the slow queries need, not every column;
  a column with few distinct values (a status) rarely deserves one;
- `ANALYZE TABLE t;` refreshes the statistics the optimizer uses.
""")
            + info_subtitle(tr("Encrypted connections (TLS)"), tag="tls")
            + tr("""
Since MariaDB 11.4 the server encrypts the connections by default: without any configuration it makes
itself a certificate at each start, and the client checks it through the password (a fingerprint
derived from it), which protects password logins without any certificate authority.

**A certificate of your own**, signed by the company's CA, lets any client check the server by its name:

```ini
[mariadbd]
ssl_cert = /etc/mysql/ssl/server.crt
ssl_key  = /etc/mysql/ssl/server.key       # readable by the user mysql
ssl_ca   = /etc/mysql/ssl/ca.crt
```

A key the user `mysql` cannot read stops the server (`SSL error: Unable to get private key`). Client side:

```sh
mariadb -h db.example.test -u x -p --ssl-ca=/etc/ssl/example/ca.crt --ssl-verify-server-cert
```

checks the chain up to that CA and that the name typed after `-h` is in the certificate.

**Requiring TLS**: per account `CREATE USER ... REQUIRE SSL` (or `ALTER USER ... REQUIRE SSL`; `REQUIRE X509`
also asks for a client certificate), or `require_secure_transport = ON` for every TCP connection. A client
that disables TLS (`--skip-ssl`) is then refused. In a session: `\\s`, or `SHOW SESSION STATUS LIKE
'Ssl_version';`.
""")
            + info_subtitle(tr("Troubleshooting and cheat sheet"), tag="cheatsheet")
            + tr("""
| symptom | look at |
|---|---|
| the server does not start | `systemctl status mariadb`, `journalctl -u mariadb -n 50`: the `[ERROR]` lines |
| a setting has no effect | `my_print_defaults --mysqld` (read?), `SELECT @@name` (active?), file order |
| a client is refused | the error number (section @@ref:privileges@@), `SELECT user, host FROM mysql.user`, `ss -ltn` |
| a query is slow | the slow query log, `EXPLAIN`, `SHOW INDEX` |
| a replica stops | `SHOW REPLICA STATUS\\G`: `Last_IO_Error`, `Last_SQL_Error` |

| command | role |
|---|---|
| `mariadb -e 'SHOW DATABASES'` | one query from the shell (`-N -B`: raw output) |
| `mariadb-admin status` / `processlist` | uptime and load / the running queries |
| `mariadb-dump ... | gzip > x.sql.gz`, `zcat x.sql.gz | mariadb` | logical backup and restore |
| `mariadb-binlog file` | read a binary log |
| `mariadb-dumpslow -s t file` | summarize a slow query log |
| `mariadb-backup --backup / --prepare / --copy-back` | physical backup |
""")
        )

    # -- the files of the instance ---------------------------------------------

    def hosts_content(self) -> str:
        d = self.data
        lines = ["127.0.0.1\tlocalhost"]
        for m in ("admin", "app", "db1", "db2", "stock"):
            lines.append(f"{d.ip(m)}\t{m}.{DOMAIN} {m}")
        return "\n".join(lines) + "\n"

    def history_sql(self) -> str:
        shop = self.data.history()
        return ("CREATE DATABASE IF NOT EXISTS history CHARACTER SET utf8mb4;\nUSE history;\n"
                "CREATE TABLE authors (id INT UNSIGNED NOT NULL PRIMARY KEY, name VARCHAR(100) NOT NULL, "
                "country CHAR(2) NULL) ENGINE=InnoDB;\n"
                "CREATE TABLE books (id INT UNSIGNED NOT NULL PRIMARY KEY, isbn CHAR(13) NOT NULL, "
                "title VARCHAR(200) NOT NULL, author_id INT UNSIGNED NOT NULL, price DECIMAL(6,2) NOT NULL, "
                "stock INT UNSIGNED NOT NULL, published DATE NULL) ENGINE=InnoDB;\n"
                "CREATE TABLE customers (id INT UNSIGNED NOT NULL PRIMARY KEY, email VARCHAR(190) NOT NULL, "
                "name VARCHAR(100) NOT NULL, city VARCHAR(60) NOT NULL, created_at DATETIME NOT NULL) ENGINE=InnoDB;\n"
                "CREATE TABLE orders (id INT UNSIGNED NOT NULL PRIMARY KEY, customer_id INT UNSIGNED NOT NULL, "
                "ordered_at DATETIME NOT NULL, status ENUM('new','paid','shipped','cancelled') NOT NULL) ENGINE=InnoDB;\n"
                "CREATE TABLE order_items (id INT UNSIGNED NOT NULL PRIMARY KEY, order_id INT UNSIGNED NOT NULL, "
                "book_id INT UNSIGNED NOT NULL, quantity SMALLINT UNSIGNED NOT NULL, "
                "unit_price DECIMAL(6,2) NOT NULL) ENGINE=InnoDB;\n"
                + _inserts("authors", shop.authors)
                + _inserts("books", [(b[0], b[1], b[2], b[3], money(b[4]), b[5], b[6]) for b in shop.books])
                + _inserts("customers", shop.customers)
                + _inserts("orders", shop.orders)
                + _inserts("order_items", [(i[0], i[1], i[2], i[3], money(i[4])) for i in shop.items]))

    @staticmethod
    def careless_sql() -> str:
        """What the previous administrator left on db1."""
        return ("CREATE USER IF NOT EXISTS ''@'localhost';\n"
                "CREATE USER IF NOT EXISTS ''@'db1';\n"
                "CREATE USER IF NOT EXISTS 'root'@'%' IDENTIFIED BY 'root';\n"
                "GRANT ALL PRIVILEGES ON *.* TO 'root'@'%' WITH GRANT OPTION;\n"
                "CREATE USER IF NOT EXISTS 'dev'@'%';\n"
                "GRANT ALL PRIVILEGES ON *.* TO 'dev'@'%';\n"
                "CREATE DATABASE IF NOT EXISTS test;\n"
                "GRANT ALL PRIVILEGES ON test.* TO ''@'localhost';\n"
                "GRANT ALL PRIVILEGES ON `test\\_%`.* TO ''@'db1';\n"
                "FLUSH PRIVILEGES;\n")

    @staticmethod
    def libris_schema() -> str:
        return ("-- Libris: the tables of the shop that already exist (run in the database libris)\n"
                "CREATE TABLE authors (\n"
                "  id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,\n"
                "  name VARCHAR(100) NOT NULL,\n"
                "  country CHAR(2) NULL\n"
                ") ENGINE=InnoDB;\n\n"
                "CREATE TABLE books (\n"
                "  id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,\n"
                "  isbn CHAR(13) NOT NULL UNIQUE,\n"
                "  title VARCHAR(200) NOT NULL,\n"
                "  author_id INT UNSIGNED NOT NULL,\n"
                "  price DECIMAL(6,2) NOT NULL CHECK (price >= 0),\n"
                "  stock INT UNSIGNED NOT NULL DEFAULT 0,\n"
                "  published DATE NULL,\n"
                "  CONSTRAINT fk_books_author FOREIGN KEY (author_id) REFERENCES authors (id)\n"
                ") ENGINE=InnoDB;\n\n"
                "CREATE TABLE customers (\n"
                "  id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,\n"
                "  email VARCHAR(190) NOT NULL UNIQUE,\n"
                "  name VARCHAR(100) NOT NULL,\n"
                "  city VARCHAR(60) NOT NULL,\n"
                "  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP\n"
                ") ENGINE=InnoDB;\n")

    def libris_files(self) -> Dict[str, str]:
        shop = self.data.libris_data()
        return {
            "authors.csv": _csv(("id", "name", "country"), shop.authors),
            "books.csv": _csv(("id", "isbn", "title", "author_id", "price", "stock", "published"),
                              [(b[0], b[1], b[2], b[3], money(b[4]), b[5], b[6]) for b in shop.books]),
            "customers.csv": _csv(("id", "email", "name", "city", "created_at"), shop.customers),
            "orders.csv": _csv(("id", "customer_id", "ordered_at", "status"), shop.orders),
            "order_items.csv": _csv(("order_id", "book_id", "quantity", "unit_price"),
                                    [(i[1], i[2], i[3], money(i[4])) for i in shop.items]),
        }

    def slow_log(self) -> str:
        """Yesterday's slow query log of db1 (database history): the three slow shapes of
        part 9, the first the largest in total time, and a fourth one that needs no index."""
        d = self.data
        rng = random.Random(d.seed + 3)
        shop = d.history()
        day = date.fromisoformat(d.day) - timedelta(days=1)
        app = d.ip("app")
        entries = []

        def add(query, low, high, examined, sent):
            when = datetime.combine(day, datetime.min.time()) + timedelta(seconds=rng.randrange(8 * 3600, 20 * 3600))
            entries.append((when, query, rng.uniform(low, high), examined, sent))

        for _ in range(d.slow_count):
            cid = rng.choice(shop.customers)[0]
            add(f"SELECT id, ordered_at, status FROM orders WHERE customer_id = {cid} "
                f"AND ordered_at >= '{YEAR}-{rng.randint(1, 12):02d}-01' ORDER BY ordered_at;",
                1.2, 2.6, len(shop.orders), rng.randint(0, 9))
        for _ in range(rng.randint(8, 14)):
            add(f"SELECT id, name, city FROM customers WHERE email = '{rng.choice(shop.customers)[1]}';",
                0.5, 1.1, len(shop.customers), 1)
        for _ in range(rng.randint(10, 18)):
            add(f"SELECT order_id, quantity, unit_price FROM order_items WHERE book_id = {rng.choice(shop.books)[0]};",
                0.6, 1.3, len(shop.items), rng.randint(10, 80))
        for _ in range(3):
            add("SELECT COUNT(*) FROM orders WHERE status = 'new';", 0.5, 0.7, len(shop.orders), 1)
        entries.sort()
        out = ["/usr/sbin/mariadbd, Version: 11.8.9-MariaDB-0+deb13u1-log (Debian). started with:\n"
               "Tcp port: 3306  Unix socket: /run/mysqld/mysqld.sock\n"
               "Time\t\t    Id Command\tArgument\n"]
        for n, (when, query, seconds, examined, sent) in enumerate(entries):
            out.append(f"# Time: {when.strftime('%y%m%d %H:%M:%S')}\n"
                       f"# User@Host: shop[shop] @  [{app}]\n"
                       f"# Thread_id: {4100 + n}  Schema: history  QC_hit: No\n"
                       f"# Query_time: {seconds:.6f}  Lock_time: 0.000{rng.randint(100, 999)}  Rows_sent: {sent}  "
                       f"Rows_examined: {examined}\n"
                       f"# Rows_affected: 0  Bytes_sent: {120 + 40 * sent}\n"
                       f"SET timestamp={int(when.timestamp())};\n{query}\n")
        return "".join(out)

    def warehouse_sql(self) -> Dict[str, str]:
        w = self.data.stock_data()
        d0 = ("CREATE DATABASE warehouse CHARACTER SET utf8mb4;\nUSE warehouse;\n"
              "CREATE TABLE items (id INT UNSIGNED NOT NULL PRIMARY KEY, sku CHAR(7) NOT NULL UNIQUE, "
              "name VARCHAR(80) NOT NULL, quantity INT UNSIGNED NOT NULL DEFAULT 0, price DECIMAL(8,2) NOT NULL) "
              "ENGINE=InnoDB;\n"
              "CREATE TABLE movements (id INT UNSIGNED NOT NULL PRIMARY KEY, item_id INT UNSIGNED NOT NULL, "
              "delta INT NOT NULL, moved_at DATETIME NOT NULL, reason VARCHAR(20) NOT NULL, KEY (item_id), "
              "CONSTRAINT fk_movements_item FOREIGN KEY (item_id) REFERENCES items (id)) ENGINE=InnoDB;\n"
              "CREATE PROCEDURE restock(IN p_item INT UNSIGNED, IN p_qty INT UNSIGNED) "
              "UPDATE items SET quantity = quantity + p_qty WHERE id = p_item;\n"
              + _inserts("items", [(i[0], i[1], i[2], i[3], money(i[4])) for i in w.items], batch=10000)
              + _inserts("movements", w.movements, batch=10000))
        day = []
        for movement, item, delta in w.day:
            change = f"quantity + {delta}" if delta >= 0 else f"quantity - {-delta}"
            day.append(f"START TRANSACTION; INSERT INTO movements VALUES ({','.join(_sql_value(v) for v in movement)}); "
                       f"UPDATE items SET quantity = {change} WHERE id = {item}; COMMIT;\n")
        after = []
        for item, movement in w.new_items:
            after.append(f"START TRANSACTION; INSERT INTO items VALUES ({item[0]},{sql_str(item[1])},{sql_str(item[2])},"
                         f"{item[3]},{money(item[4])}); "
                         f"INSERT INTO movements VALUES ({','.join(_sql_value(v) for v in movement)}); COMMIT;\n")
        for item_id, cents in w.prices:
            after.append(f"UPDATE items SET price = {money(cents)} WHERE id = {item_id};\n")
        return {
            "d0.sql": d0,
            "day.sql": "".join(day),
            "accident.sql": ("-- the maintenance script (meant to reset a test copy)\n"
                             "START TRANSACTION;\nUPDATE items SET quantity = 0;\nDELETE FROM movements;\nCOMMIT;\n"),
            "after.sql": "".join(after),
        }

    # -- reference configuration (solutions, quoted by the instructor texts) ---

    def sol_db1_cnf(self) -> str:
        d = self.data
        return ("# /etc/mysql/mariadb.conf.d/60-libris.cnf\n"
                "[mariadbd]\n"
                f"max_connections = {d.max_connections}\n"
                f"max_allowed_packet = {d.max_packet_mb}M\n"
                f"innodb_buffer_pool_size = {d.buffer_pool_mb}M\n"
                "slow_query_log = ON\n"
                f"slow_query_log_file = {SLOW_LOG}\n"
                f"long_query_time = {d.long_query_time}\n"
                "skip_name_resolve = ON\n")

    @staticmethod
    def sol_security_sql() -> str:
        return ("DROP USER IF EXISTS ''@'localhost', ''@'db1', 'root'@'%', 'dev'@'%';\n"
                "DROP DATABASE IF EXISTS test;\n"
                "DELETE FROM mysql.db WHERE Db LIKE 'test%';\n"
                "FLUSH PRIVILEGES;\n")

    @staticmethod
    def sol_security_cnf() -> str:
        return ("# /etc/mysql/mariadb.conf.d/61-security.cnf\n"
                "[mariadbd]\n"
                "plugin_load_add = simple_password_check\n"
                "simple_password_check_minimal_length = 12\n")

    @staticmethod
    def sol_libris_ddl() -> str:
        return ("CREATE TABLE orders (\n"
                "  id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,\n"
                "  customer_id INT UNSIGNED NOT NULL,\n"
                "  ordered_at DATETIME NOT NULL,\n"
                "  status ENUM('new','paid','shipped','cancelled') NOT NULL DEFAULT 'new',\n"
                "  CONSTRAINT fk_orders_customer FOREIGN KEY (customer_id) REFERENCES customers (id)\n"
                "    ON DELETE RESTRICT\n"
                ") ENGINE=InnoDB;\n\n"
                "CREATE TABLE order_items (\n"
                "  order_id INT UNSIGNED NOT NULL,\n"
                "  book_id INT UNSIGNED NOT NULL,\n"
                "  quantity SMALLINT UNSIGNED NOT NULL,\n"
                "  unit_price DECIMAL(6,2) NOT NULL,\n"
                "  PRIMARY KEY (order_id, book_id),\n"
                "  CONSTRAINT chk_quantity CHECK (quantity > 0),\n"
                "  CONSTRAINT fk_items_order FOREIGN KEY (order_id) REFERENCES orders (id) ON DELETE CASCADE,\n"
                "  CONSTRAINT fk_items_book FOREIGN KEY (book_id) REFERENCES books (id) ON DELETE RESTRICT\n"
                ") ENGINE=InnoDB;\n")

    @staticmethod
    def sol_libris_load() -> str:
        return "".join(f"LOAD DATA LOCAL INFILE '{LIBRIS_DIR}/{t}.csv' INTO TABLE {t} CHARACTER SET utf8mb4 "
                       "FIELDS TERMINATED BY ',' OPTIONALLY ENCLOSED BY '\"' IGNORE 1 LINES;\n"
                       for t in LIBRIS_TABLES)

    @staticmethod
    def sol_view_sql() -> str:
        return ("CREATE OR REPLACE VIEW history.sales_by_author AS\n"
                "  SELECT a.name AS author, SUM(i.quantity) AS copies, SUM(i.quantity * i.unit_price) AS revenue\n"
                "  FROM history.order_items i\n"
                "  JOIN history.orders o ON o.id = i.order_id\n"
                "  JOIN history.books b ON b.id = i.book_id\n"
                "  JOIN history.authors a ON a.id = b.author_id\n"
                "  WHERE o.status IN ('paid', 'shipped')\n"
                "  GROUP BY a.id, a.name;\n")

    def sol_queries_sql(self) -> str:
        d = self.data
        return ("-- 1\n"
                "SELECT COUNT(DISTINCT customer_id) FROM orders\n"
                f"  WHERE ordered_at >= '{YEAR}-{d.month:02d}-01' AND ordered_at < "
                f"'{YEAR + (d.month == 12)}-{d.month % 12 + 1:02d}-01';\n"
                "-- 2\n"
                "SELECT b.isbn, SUM(i.quantity) AS copies FROM order_items i\n"
                "  JOIN orders o ON o.id = i.order_id JOIN books b ON b.id = i.book_id\n"
                "  WHERE o.status IN ('paid', 'shipped') GROUP BY b.id, b.isbn ORDER BY copies DESC LIMIT 2;\n"
                "-- 3\n"
                "SELECT SUM(i.quantity * i.unit_price) FROM order_items i\n"
                "  JOIN orders o ON o.id = i.order_id JOIN customers c ON c.id = o.customer_id\n"
                f"  WHERE o.status = 'shipped' AND c.city = '{d.city}';\n"
                "-- 4\n"
                "SELECT COUNT(*) FROM customers c LEFT JOIN orders o ON o.customer_id = c.id WHERE o.id IS NULL;\n"
                "-- 5\n"
                "SELECT a.name, AVG(b.price) AS average, COUNT(*) AS n FROM books b JOIN authors a ON a.id = b.author_id\n"
                "  GROUP BY a.id, a.name HAVING COUNT(*) >= 3 ORDER BY average DESC LIMIT 2;\n")

    @staticmethod
    def sol_network_cnf() -> str:
        return ("# /etc/mysql/mariadb.conf.d/62-network.cnf\n"
                "[mariadbd]\n"
                "bind_address = 0.0.0.0\n")

    def sol_accounts_sql(self) -> str:
        d = self.data
        app, admin = d.ip("app"), d.ip("admin")
        return (f"DROP USER IF EXISTS 'shop'@'{app}', 'analyst'@'{admin}';\n"
                "DROP ROLE IF EXISTS reporting;\n"
                f"CREATE USER 'shop'@'{app}' IDENTIFIED BY '{d.passwords['shop']}'\n"
                f"  WITH MAX_USER_CONNECTIONS {d.max_user_connections};\n"
                f"GRANT SELECT, INSERT, UPDATE, DELETE ON libris.* TO 'shop'@'{app}';\n"
                "CREATE ROLE reporting;\n"
                "GRANT SELECT ON history.* TO reporting;\n"
                f"CREATE USER 'analyst'@'{admin}' IDENTIFIED BY '{d.passwords['analyst']}';\n"
                f"GRANT reporting TO 'analyst'@'{admin}';\n"
                f"SET DEFAULT ROLE reporting FOR 'analyst'@'{admin}';\n")

    def sol_backup_sql(self) -> str:
        return ("DROP USER IF EXISTS 'backup'@'localhost';\n"
                f"CREATE USER 'backup'@'localhost' IDENTIFIED BY '{self.data.passwords['backup']}';\n"
                "GRANT SELECT, SHOW VIEW, TRIGGER, LOCK TABLES, EVENT ON *.* TO 'backup'@'localhost';\n")

    def sol_backup_cnf(self) -> str:
        return (f"# {BACKUP_CNF} (chmod 600)\n"
                "[mariadb-dump]\n"
                "user = backup\n"
                f"password = {self.data.passwords['backup']}\n")

    @staticmethod
    def sol_backup_script() -> str:
        return ("#!/bin/bash\n"
                f"# {BACKUP_SCRIPT}: nightly dump of the database warehouse, kept 7 days\n"
                "set -euo pipefail\n"
                "umask 077\n"
                f"dir={BACKUP_DIR}\n"
                "mkdir -p \"$dir\"\n"
                "out=\"$dir/warehouse-$(date +%Y%m%d-%H%M%S).sql.gz\"\n"
                f"mariadb-dump --defaults-extra-file={BACKUP_CNF} --single-transaction --routines --triggers \\\n"
                "    --events --databases warehouse | gzip > \"$out\"\n"
                "find \"$dir\" -maxdepth 1 -name 'warehouse-*.sql.gz' -mtime +7 -delete\n")

    @staticmethod
    def sol_backup_service() -> str:
        return (f"# /etc/systemd/system/{BACKUP_UNIT}.service\n"
                "[Unit]\n"
                "Description=Nightly dump of the warehouse database\n"
                "After=mariadb.service\n\n"
                "[Service]\n"
                "Type=oneshot\n"
                f"ExecStart={BACKUP_SCRIPT}\n")

    @staticmethod
    def sol_backup_timer() -> str:
        return (f"# /etc/systemd/system/{BACKUP_UNIT}.timer\n"
                "[Unit]\n"
                "Description=Nightly dump of the warehouse database at 02:30\n\n"
                "[Timer]\n"
                "OnCalendar=*-*-* 02:30:00\n"
                "Persistent=true\n\n"
                "[Install]\n"
                "WantedBy=timers.target\n")

    @staticmethod
    def pitr_script(complete: bool) -> str:
        """The recovery, positions read from the dump header and the binary log (the solution states)."""
        dump = f"{BACKUP_DIR}/{FULL_DUMP}"
        event = binlog_event_cmd(f"{BINLOG_DIR}/$file", "DELETE FROM movements")
        resume = (f'[ "$resume" != "-" ] && mariadb-binlog --start-position="$resume" "{BINLOG_DIR}/$file" | mariadb\n'
                  if complete else "")
        return ("#!/bin/sh\n"
                "# point-in-time recovery of the database warehouse (solution of the MariaDB lab)\n"
                "set -e\n"
                f"line=$(zcat {dump} | grep -m1 'CHANGE MASTER TO')\n"
                "file=$(echo \"$line\" | sed \"s/.*MASTER_LOG_FILE='\\([^']*\\)'.*/\\1/\")\n"
                "pos=$(echo \"$line\" | sed 's/.*MASTER_LOG_POS=\\([0-9]*\\).*/\\1/')\n"
                f"event=$({event})\n"
                "stop=$(echo \"$event\" | cut -d' ' -f4)\n"
                "resume=$(echo \"$event\" | cut -d' ' -f5)\n"
                f"zcat {dump} | mariadb\n"
                f'mariadb-binlog --start-position="$pos" --stop-position="$stop" "{BINLOG_DIR}/$file" | mariadb\n'
                + resume
                + "echo PITR-DONE\n")

    @staticmethod
    def sol_pitr_text(complete: bool) -> str:
        # -B14: from the "# at" line of the GTID event; -A6: to the one of the next transaction
        context = "-B14 -A6" if complete else "-B14"
        text = (f"zcat {BACKUP_DIR}/{FULL_DUMP} | grep -m1 'CHANGE MASTER TO'     # file and position of the backup\n"
                f"mariadb-binlog {BINLOG_DIR}/{DAY_BINLOG} | grep {context} 'DELETE FROM movements'\n"
                f"zcat {BACKUP_DIR}/{FULL_DUMP} | mariadb\n"
                f"mariadb-binlog --start-position=<backup position> --stop-position=<GTID event of the faulty "
                f"transaction> \\\n    {BINLOG_DIR}/{DAY_BINLOG} | mariadb\n")
        if complete:
            text += (f"mariadb-binlog --start-position=<GTID event after the faulty transaction> "
                     f"{BINLOG_DIR}/{DAY_BINLOG} | mariadb\n")
        return text

    def sol_replication_db1_cnf(self) -> str:
        return ("# db1: /etc/mysql/mariadb.conf.d/64-replication.cnf\n"
                "[mariadbd]\n"
                "server_id = 1\n"
                "log_bin = /var/lib/mysql/mariadb-bin\n"
                "bind_address = 0.0.0.0\n")

    @staticmethod
    def sol_replication_db2_cnf() -> str:
        return ("# db2: /etc/mysql/mariadb.conf.d/70-replica.cnf (the typo bind-adress removed)\n"
                "[mariadbd]\n"
                "server_id = 2\n"
                "read_only = ON\n")

    def sol_repl_sql(self) -> str:
        db2 = self.data.ip("db2")
        return (f"DROP USER IF EXISTS 'repl'@'{db2}';\n"
                f"CREATE USER 'repl'@'{db2}' IDENTIFIED BY '{self.data.passwords['repl']}';\n"
                f"GRANT REPLICATION SLAVE ON *.* TO 'repl'@'{db2}';\n")

    def sol_change_master_sql(self) -> str:
        return (f"CHANGE MASTER TO MASTER_HOST='{self.data.ip('db1')}', MASTER_USER='repl', "
                f"MASTER_PASSWORD='{self.data.passwords['repl']}', MASTER_USE_GTID=slave_pos;\n"
                "START REPLICA;\n")

    @staticmethod
    def sol_indexes_sql() -> str:
        return ("ALTER TABLE history.orders ADD INDEX IF NOT EXISTS idx_customer_date (customer_id, ordered_at);\n"
                "ALTER TABLE history.customers ADD UNIQUE INDEX IF NOT EXISTS uq_email (email);\n"
                "ALTER TABLE history.order_items ADD INDEX IF NOT EXISTS idx_book (book_id);\n")

    @staticmethod
    def sol_tls_cnf() -> str:
        return ("# /etc/mysql/mariadb.conf.d/63-tls.cnf (and: chown mysql /etc/mysql/ssl/db1.key)\n"
                "[mariadbd]\n"
                f"ssl_cert = {SSL_DIR}/db1.crt\n"
                f"ssl_key = {SSL_DIR}/db1.key\n"
                f"ssl_ca = {SSL_DIR}/ca.crt\n"
                "bind_address = 0.0.0.0\n")

    def sol_tls_sql(self) -> str:
        admin = self.data.ip("admin")
        return (f"DROP USER IF EXISTS 'auditor'@'{admin}';\n"
                f"CREATE USER 'auditor'@'{admin}' IDENTIFIED BY '{self.data.passwords['auditor']}' REQUIRE SSL;\n"
                f"GRANT SELECT ON history.* TO 'auditor'@'{admin}';\n")

    # -- states ----------------------------------------------------------------

    def _restart(self, machine: str):
        """MariaDB of *machine* restarted (and enabled) at the end of the state."""
        if machine not in self._pending:
            self._pending[machine] = ["mariadb"]

    def _flush_restarts(self, step: int = 2):
        for machine in self._pending:
            self.cmd(machine, "systemctl restart mariadb 2>&1; systemctl is-active mariadb", step=step, timeout=120,
                     allow_error=True)
        self._pending = {}

    def _sql(self, machine: str, text: str, step: int = 1, options: str = ""):
        """Run *text* (statements, one file) as root on *machine*, the server started first."""
        name = f"{SOLUTION_DIR}/{hashlib.md5(text.encode()).hexdigest()[:12]}.sql"
        self.file(machine, name, text, permissions=0o600, step=step)
        self.cmd(machine, f"systemctl start mariadb; mariadb {options} < {name} 2>&1 | tail -5; rm -f {name}",
                 step=step, timeout=120, allow_error=True)

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
            if m in SERVERS:
                # privileged: /proc/sys is already writable (set_ip_forward's remount would fail)
                self.cmd(m, "sysctl -w net.ipv4.ip_forward=0 >/dev/null")
            else:
                set_ip_forward(net_scheme=self, machine_name=m, ip_forward=False)
            self.file(m, "/etc/hosts", self.hosts_content())
            self.file(m, "/etc/resolv.conf", "")
        for m in ("admin", "probe"):
            self.file(m, CA_CLIENT, d.ca_cert)
        # db1: the sales history, the leftovers, the files given; stopped and disabled at the end
        self.file("db1", f"{SETUP_DIR}/history.sql", self.history_sql(), permissions=0o600)
        self.file("db1", f"{SETUP_DIR}/careless.sql", self.careless_sql(), permissions=0o600)
        self.file("db1", f"{LIBRIS_DIR}/schema.sql", self.libris_schema())
        for name, content in self.libris_files().items():
            self.file("db1", f"{LIBRIS_DIR}/{name}", content)
        self.file("db1", SLOW_EXTRACT, self.slow_log())
        self.file("db1", f"{SSL_DIR}/ca.crt", d.ca_cert)
        self.file("db1", f"{SSL_DIR}/db1.crt", d.db1_cert)
        self.file("db1", f"{SSL_DIR}/db1.key", d.db1_key, permissions=0o600)
        self.cmd("db1", f"systemctl start mariadb && mariadb < {SETUP_DIR}/history.sql && "
                        f"mariadb < {SETUP_DIR}/careless.sql; rm -rf {SETUP_DIR}; systemctl stop mariadb; "
                        "systemctl disable mariadb 2>/dev/null; systemctl is-active mariadb", timeout=180,
                 allow_error=True)
        # db2: the intern's replica, which does not start
        self.file("db2", f"{CONF_DIR}/70-replica.cnf",
                  "# Replica settings (prepared by the intern)\n[mariadbd]\nbind-adress = 0.0.0.0\n")
        self.cmd("db2", "chown -R root:root /var/lib/mysql")
        # stock: binary log on, the warehouse, this morning's full dump, the day, the accident, the rest
        self.file("stock", f"{CONF_DIR}/60-binlog.cnf",
                  f"# binary log of the warehouse server\n[mariadbd]\nserver_id = {STOCK_SERVER_ID}\n"
                  f"log_bin = {BINLOG_DIR}/mariadb-bin\nbinlog_format = MIXED\n")
        for name, content in self.warehouse_sql().items():
            self.file("stock", f"{SETUP_DIR}/{name}", content, permissions=0o600)
        self.cmd("stock", "systemctl enable mariadb 2>&1 | tail -1; systemctl restart mariadb && "
                          f"mariadb < {SETUP_DIR}/d0.sql && echo D0-OK", timeout=180, allow_error=True)
        self.cmd("stock", f"mkdir -p {BACKUP_DIR} && chmod 700 {BACKUP_DIR} && mariadb-dump --single-transaction "
                          "--master-data=2 --flush-logs --routines --triggers --databases warehouse "
                          f"| gzip > {BACKUP_DIR}/{FULL_DUMP} && echo DUMP-OK", timeout=120, allow_error=True)
        self.cmd("stock", f"sleep 1.5; mariadb warehouse < {SETUP_DIR}/day.sql && sleep 1.5 && "
                          f"mariadb warehouse < {SETUP_DIR}/accident.sql && sleep 1.5 && "
                          f"mariadb warehouse < {SETUP_DIR}/after.sql && mariadb -e 'FLUSH BINARY LOGS' && "
                          f"echo HISTORY-OK; rm -rf {SETUP_DIR}", timeout=120, allow_error=True)

    def _solve_part1(self):
        self.file("db1", f"{CONF_DIR}/60-libris.cnf", self.sol_db1_cnf())
        self.cmd("db1", "install -d -o mysql -g adm /var/log/mysql; systemctl enable mariadb 2>&1 | tail -1",
                 allow_error=True)
        self._restart("db1")

    def _solve_part2(self):
        self._sql("db1", self.sol_security_sql())
        self.file("db1", f"{CONF_DIR}/61-security.cnf", self.sol_security_cnf())
        self._restart("db1")

    def _solve_part3(self):
        self._sql("db1", "DROP DATABASE IF EXISTS libris;\nCREATE DATABASE libris CHARACTER SET utf8mb4;\nUSE libris;\n"
                  + self.libris_schema() + self.sol_libris_ddl() + self.sol_libris_load(),
                  options="--local-infile=1")

    def _solve_part4(self):
        self._sql("db1", self.sol_view_sql())

    def _solve_part5(self):
        self.file("db1", f"{CONF_DIR}/62-network.cnf", self.sol_network_cnf())
        self._sql("db1", self.sol_accounts_sql())
        self._restart("db1")

    def _solve_part6(self):
        self._sql("stock", self.sol_backup_sql())
        self.file("stock", BACKUP_CNF, self.sol_backup_cnf(), permissions=0o600)
        self.file("stock", BACKUP_SCRIPT, self.sol_backup_script(), permissions=0o755)
        self.file("stock", f"/etc/systemd/system/{BACKUP_UNIT}.service", self.sol_backup_service())
        self.file("stock", f"/etc/systemd/system/{BACKUP_UNIT}.timer", self.sol_backup_timer())
        self.cmd("stock", f"systemctl daemon-reload; systemctl enable --now {BACKUP_UNIT}.timer 2>&1 | tail -1; "
                          f"rm -rf {PHYSICAL_DIR} && mariadb-backup --backup --target-dir={PHYSICAL_DIR} "
                          f">/tmp/mariabackup.log 2>&1 && mariadb-backup --prepare --target-dir={PHYSICAL_DIR} "
                          ">>/tmp/mariabackup.log 2>&1 && echo PHYSICAL-OK", timeout=300, allow_error=True)

    def _solve_part7(self, complete: bool = False):
        script = f"{SOLUTION_DIR}/pitr.sh"
        self.file("stock", script, self.pitr_script(complete), permissions=0o700)
        self.cmd("stock", f"sh {script} 2>&1 | tail -3; rm -f {script}", timeout=300, allow_error=True)

    def _solve_part8(self):
        """Steps 1-2: the configuration and the restarts; 3: the copy of db1; 4: the replica."""
        self.file("db1", f"{CONF_DIR}/64-replication.cnf", self.sol_replication_db1_cnf())
        self._sql("db1", self.sol_repl_sql())
        self._restart("db1")
        self.file("db2", f"{CONF_DIR}/70-replica.cnf", self.sol_replication_db2_cnf())
        self.cmd("db2", "chown -R mysql:mysql /var/lib/mysql; systemctl enable mariadb 2>&1 | tail -1",
                 allow_error=True)
        self._restart("db2")
        seed = "/shared/.sre-db1-seed.sql"
        self.cmd("db1", "mariadb-dump --all-databases --flush-privileges --single-transaction --master-data=1 --gtid "
                        f"--routines --events --triggers > {seed} && echo SEED-OK", step=3, timeout=300, allow_error=True)
        self.file("db2", f"{SOLUTION_DIR}/change-master.sql", self.sol_change_master_sql(), permissions=0o600, step=4)
        self.cmd("db2", f"mariadb -e 'STOP REPLICA; RESET REPLICA ALL' 2>/dev/null; mariadb < {seed} && "
                        f"mariadb < {SOLUTION_DIR}/change-master.sql && echo REPLICA-OK; rm -f {seed} "
                        f"{SOLUTION_DIR}/change-master.sql", step=4, timeout=300, allow_error=True)

    def _solve_part9(self):
        self._sql("db1", self.sol_indexes_sql())

    def _solve_bonus_tls(self):
        self.cmd("db1", f"chown mysql:mysql {SSL_DIR}/db1.key")
        self.file("db1", f"{CONF_DIR}/63-tls.cnf", self.sol_tls_cnf())
        self._sql("db1", self.sol_tls_sql())
        self._restart("db1")

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the service and the option files of db1)",
                                                  fr="Partie 1 : solution (le service et les fichiers d'options de "
                                                     "db1)"))
    def solve_part1(self):
        self._solve_part1()
        self._flush_restarts()

    @sre_state(user_allowed=False, description=tr("Part 2: solution (securing db1)",
                                                  fr="Partie 2 : solution (sécuriser db1)"))
    def solve_part2(self):
        self._solve_part2()
        self._flush_restarts()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the database libris and its import)",
                                                  fr="Partie 3 : solution (la base libris et son import)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (the view; the answers through the cheat answers)",
                                                  fr="Partie 4 : solution (la vue ; les réponses par les réponses de "
                                                     "triche)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (remote access, accounts and the role)",
                                                  fr="Partie 5 : solution (accès distant, comptes et rôle)"))
    def solve_part5(self):
        self._solve_part5()
        self._flush_restarts()

    @sre_state(user_allowed=False, description=tr("Part 6: solution (backup account, script, timer, mariabackup)",
                                                  fr="Partie 6 : solution (compte de sauvegarde, script, timer, "
                                                     "mariabackup)"))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Part 7: solution (point-in-time recovery up to the accident)",
                                                  fr="Partie 7 : solution (restauration à un instant donné jusqu'à "
                                                     "l'accident)"))
    def solve_part7(self):
        self._solve_part7()

    @sre_state(user_allowed=False, description=tr("Part 8: solution (db2 repaired, replication db1 to db2)",
                                                  fr="Partie 8 : solution (db2 réparé, réplication de db1 vers db2)"))
    def solve_part8(self):
        self._solve_part8()
        self._flush_restarts()

    @sre_state(user_allowed=False, description=tr("Part 9: solution (the indexes of the slow queries)",
                                                  fr="Partie 9 : solution (les index des requêtes lentes)"))
    def solve_part9(self):
        self._solve_part9()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (TLS with the company certificate)",
                                                  fr="Bonus : solution (TLS avec le certificat de l'entreprise)"))
    def solve_bonus_tls(self):
        self._solve_bonus_tls()
        self._flush_restarts()

    @sre_state(user_allowed=False,
               description=tr("Bonus: solution (recovery keeping the transactions after the accident)",
                              fr="Bonus : solution (restauration qui garde les transactions postérieures à "
                                 "l'accident)"))
    def solve_bonus_pitr(self):
        self._solve_part7(complete=True)

    @sre_state(user_allowed=False,
               description=tr("Reference solution: every part and both bonuses, forms filled.",
                              fr="Solution de référence : toutes les parties et les deux bonus, formulaires remplis."))
    def final(self):
        """Reference solution of every part, bonuses included: every grade element is at its maximum
        once the state has run (the forms through cheat_answers)."""
        self._solve_part1()
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_part9()
        self._solve_bonus_tls()
        self._solve_part7(complete=True)
        self._solve_part6()
        self._solve_part8()
        self._flush_restarts()


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _choices(values) -> str:
    return "|".join(values)


def _decimal(text) -> Optional[Decimal]:
    try:
        return Decimal(str(text).strip().replace(",", "."))
    except (InvalidOperation, ValueError):
        return None


def _same_number(answer, expected: str) -> bool:
    value = _decimal(answer or "")
    return value is not None and value == Decimal(expected)


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme=net_scheme)
        self.section_fmt = [("N", 1), ("N", 2)]

    def db1_sections(self) -> Dict[str, str]:
        d = self.get_data()
        e = d.explain
        variables = ("max_connections", "max_allowed_packet", "innodb_buffer_pool_size", "slow_query_log",
                     "slow_query_log_file", "long_query_time", "skip_name_resolve", "simple_password_check_minimal_length",
                     "server_id", "log_bin", "bind_address")
        return {
            "vars": variables_sql(variables),
            "accounts": ACCOUNTS_SQL,
            "databases": "SHOW DATABASES",
            "test_grants": "SELECT user, host, db FROM mysql.db WHERE db LIKE 'test%'",
            "plugin": ("SELECT PLUGIN_STATUS FROM information_schema.PLUGINS "
                       "WHERE PLUGIN_NAME = 'simple_password_check'"),
            "plugin_table": "SELECT name FROM mysql.plugin WHERE name = 'simple_password_check'",
            "libris_charset": "SELECT DEFAULT_CHARACTER_SET_NAME FROM information_schema.SCHEMATA "
                              "WHERE SCHEMA_NAME = 'libris'",
            "libris_columns": columns_sql("libris", ["orders", "order_items"]),
            "libris_indexes": indexes_sql("libris", ["order_items"]),
            "libris_fks": foreign_keys_sql("libris"),
            "libris_checks": checks_sql("libris"),
            "libris_counts": "SELECT " + ", ".join(f"(SELECT COUNT(*) FROM libris.{t})" for t in LIBRIS_TABLES),
            "libris_orders": digest_sql("libris.orders", ["id", "customer_id", "ordered_at", "status"]),
            "libris_items": digest_sql("libris.order_items", ["order_id", "book_id", "quantity", "unit_price"],
                                       order_by="order_id, book_id"),
            "libris_emoji": f"SELECT HEX(title) FROM libris.books WHERE id = {int(d.libris['emoji_id'])}",
            "view": "SELECT author, copies, revenue FROM history.sales_by_author",
            "history_indexes": indexes_sql("history", ["orders", "customers", "order_items"]),
            "explain_orders": (f"EXPLAIN SELECT id, ordered_at, status FROM history.orders WHERE customer_id = "
                               f"{int(e['customer_id'])} AND ordered_at >= {sql_str(e['since'])} ORDER BY ordered_at"),
            "explain_customers": ("EXPLAIN SELECT id, name, city FROM history.customers WHERE email = "
                                  f"{sql_str(e['email'])}"),
            "explain_items": ("EXPLAIN SELECT order_id, quantity, unit_price FROM history.order_items WHERE book_id = "
                              f"{int(e['book_id'])}"),
            **privileges_sql("shop"),
            "shop_limits": "SELECT host, max_user_connections FROM mysql.user WHERE user = 'shop'",
            **privileges_sql("analyst"),
            "analyst_tables": ("SELECT COUNT(*) FROM information_schema.TABLE_PRIVILEGES "
                               "WHERE GRANTEE LIKE '''analyst''@%'"),
            "reporting_grants": "SHOW GRANTS FOR reporting",
            **privileges_sql("repl"),
        }

    def grade(self):
        d = self.get_data()
        ns = self.net_scheme
        D1, D2, ST, APP, ADM = d.ip("db1"), d.ip("db2"), d.ip("stock"), d.ip("app"), d.ip("admin")
        w = d.warehouse
        pw = d.passwords

        def run(machine, command, step=1, timeout=30):
            return self.test(machine, command, step=step, timeout=timeout, allow_error=True)[0]

        # -- every test first (no short circuit: the commands are the same on every pass) --
        # db1
        db1_units = run("db1", units_cmd(["mariadb"]))
        db1_marked = parse_marked(run("db1", marked_cmd({
            "defaults": PRINT_DEFAULTS_CMD,
            "ss": ssh_listener_cmd(),
            "slowlog": f"test -f {SLOW_LOG} && echo present",
        })))
        db1 = parse_sections(run("db1", sql_cmd([GROUP_CONCAT_MAX_SQL] + sections_sql(self.db1_sections()),
                                                force=True, timeout=10), timeout=60))
        nonce = parse_nonce(run("db1", heartbeat_write_cmd()))
        # clients
        shop_query = "SELECT CURRENT_USER()"
        shop_app = parse_sql(run("app", sql_cmd(shop_query, user="shop", password=pw["shop"], host=D1)))
        shop_far = parse_sql(run("probe", sql_cmd(shop_query, user="shop", password=pw["shop"], host=D1)))
        analyst = parse_sections(run("admin", sql_cmd(sections_sql({
            "role": "SELECT IFNULL(CURRENT_ROLE(), 'NONE')",
            "count": "SELECT COUNT(*) FROM history.orders",
        }), user="analyst", password=pw["analyst"], host=D1, force=True)))
        tls_query = "SELECT VARIABLE_VALUE FROM information_schema.SESSION_STATUS WHERE VARIABLE_NAME = 'Ssl_version'"
        tls_ok = parse_sql(run("admin", client_sql_cmd(tls_query, "auditor", pw["auditor"], f"db1.{DOMAIN}",
                                                       [f"--ssl-ca={CA_CLIENT}", "--ssl-verify-server-cert"])))
        tls_plain = parse_sql(run("admin", client_sql_cmd(tls_query, "auditor", pw["auditor"], f"db1.{DOMAIN}",
                                                          ["--skip-ssl"])))
        # db2
        db2_units = run("db2", units_cmd(["mariadb"]))
        db2_defaults = parse_print_defaults(run("db2", PRINT_DEFAULTS_CMD))
        db2 = parse_sections(run("db2", sql_cmd([GROUP_CONCAT_MAX_SQL] + sections_sql({
            "vars": variables_sql(("server_id", "read_only", "log_bin")),
            "history": digest_sql("history.orders", ["id", "customer_id", "ordered_at", "status"]),
        }), force=True)))
        replica = parse_replica_status(run("db2", REPLICA_STATUS_CMD))
        beats = parse_sql(run("db2", "sleep 3; " + sql_cmd(heartbeat_read_sql()), step=2))
        # stock
        stock = parse_sections(run("stock", sql_cmd([GROUP_CONCAT_MAX_SQL] + sections_sql({
            "items_before": digest_sql("warehouse.items", ["id", "quantity"], where=f"id <= {int(w['k'])}"),
            "movements_before": digest_sql("warehouse.movements", ["id", "item_id", "delta", "moved_at", "reason"],
                                           where=f"id <= {int(w['m'])}"),
            "items_complete": digest_sql("warehouse.items", ["id", "quantity", "price"]),
            "movements_complete": digest_sql("warehouse.movements", ["id", "item_id", "delta", "moved_at", "reason"]),
            **privileges_sql("backup"),
        }), force=True)))
        # two empty files named like dumps, dated 10 and 2 days back by the command (fixed names: the
        # command keeps its text from one day to the next)
        old_name, recent_name = "warehouse-sre-probe-old.sql.gz", "warehouse-sre-probe-recent.sql.gz"
        dump_file = f"{BACKUP_DIR}/{FULL_DUMP}"
        stock_marked = parse_marked(run("stock", marked_cmd({
            "backup": backup_run_cmd(BACKUP_SCRIPT, BACKUP_DIR, "warehouse-", old_name, recent_name, [FULL_DUMP]),
            "units": systemctl_show_cmd([f"{BACKUP_UNIT}.timer", f"{BACKUP_UNIT}.service", "cron.service"],
                                        ["ActiveState", "UnitFileState", "TimersCalendar", "ExecStart"]),
            "crontab": "crontab -l 2>/dev/null; true",
            "crond": "cat /etc/cron.d/* /etc/crontab 2>/dev/null; true",
            "cnf": f"stat -c '%a %U' {BACKUP_CNF}",
            "cnf_dump": (f"mariadb-dump --defaults-extra-file={BACKUP_CNF} --no-data warehouse >/dev/null 2>&1 "
                         "&& echo DUMP-OK"),
            "physical": f"cat {PHYSICAL_DIR}/{MARIABACKUP_CHECKPOINTS}; test -f {PHYSICAL_DIR}/warehouse/items.ibd "
                        "&& echo HAS-WAREHOUSE",
            "event": (f"f=$(zcat {dump_file} 2>/dev/null | grep -m1 -o \"MASTER_LOG_FILE='[^']*'\" | cut -d\"'\" -f2); "
                      "echo \"FILE $f\"; [ -n \"$f\" ] && "
                      + binlog_event_cmd(f"{BINLOG_DIR}/$f", "DELETE FROM movements")),
        }), timeout=240))

        # -- the session ---------------------------------------------------------
        self.question_dummy(
            title=tr("Libris: this session"),
            hash="037ed8c82f2f7c89",
            description=tr("""
You are the new database administrator of **{company}**, an online bookshop. Its machines are on the
network `{net}` (domain `{domain}`: `db1` and `db1.{domain}` both work):

| machine | address | role |
|---|---|---|
| `admin` | {admin} | your workstation (MariaDB client tools); the analysts' and auditors' machine |
| `app` | {app} | the application server of the shop |
| `db1` | {db1} | the main MariaDB server (parts 1 to 5, 9, bonus TLS, source of part 8) |
| `db2` | {db2} | the future replica of db1 (part 8) |
| `stock` | {stock} | the warehouse server (parts 6 and 7, bonus recovery) |

Accounts to create, with these passwords (they satisfy the password policy of part 2):

| account | password | part |
|---|---|---|
| `shop` (from app) | `{shop_pw}` | 5 |
| `analyst` (from admin) | `{analyst_pw}` | 5 |
| `backup@localhost` on stock | `{backup_pw}` | 6 |
| `repl` (from db2) | `{repl_pw}` | 8 |
| `auditor` (from admin) | `{auditor_pw}` | bonus TLS |

**How to work.**

- On the servers, `mariadb` as root logs you in through the unix socket. Keep `root@localhost` as it is:
  the evaluation uses it.
- The parts are independent: do them in any order; a part done gives all its points. Part 8 and the TLS
  bonus also need db1 to accept network connections (first step of part 5).
- `/shared` is the same directory on every machine (to copy a dump from db1 to db2).
- The servers are real: a change made with `SET GLOBAL` only, or a server that does not come back after a
  restart, does not count.

**What the evaluation does.** It reads the servers as root through the unix socket (accounts,
variables, `my_print_defaults`, tables, `EXPLAIN`), logs in from `app`, `admin` and another machine of the
network, runs your backup script on `stock` (then removes the dump it wrote), and writes a row in the
database `heartbeat` of db1, then looks for it on db2.
""").format(company=COMPANY, net=d.nets.lan, domain=DOMAIN, admin=ADM, app=APP, db1=D1, db2=D2, stock=ST,
            shop_pw=pw["shop"], analyst_pw=pw["analyst"], backup_pw=pw["backup"], repl_pw=pw["repl"],
            auditor_pw=pw["auditor"])
            + instructor(tr("""
**For the instructor.** Every question ends with its solution. The state `final` applies every part and
both bonuses (100 + 8, the forms through the cheat answers); `solve_part1` to `solve_part9`,
`solve_bonus_tls` and `solve_bonus_pitr` apply one part each (`solve_part8` and `solve_bonus_tls` also make
db1 listen on the network, which gives the first element of part 5). The warehouse history was written by
`initial` in real time: the faulty transaction is a few seconds after the start of the project.
""")),
        )

        # -- part 1 ---------------------------------------------------------------
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 — The server: service and option files"))
        q1_answers = {"p1_default": "151"}
        q1 = self.question_form(
            section=self.section(0),
            title=tr("The server: service and option files"),
            hash="e9d385060f35b648",
            description=tr("""
Sections @@ref:intro@@ and @@ref:config@@. After a reboot, MariaDB did not come back on `db1`. On `db1`:

1. Start MariaDB and make it start at boot.
2. In an option file of your own in `/etc/mysql/mariadb.conf.d/` (for instance `60-libris.cnf`), set:

   | setting | value |
   |---|---|
   | simultaneous client connections | {maxconn} |
   | largest packet (query or row) | {packet}M |
   | InnoDB buffer pool | {pool}M |
   | slow query log | on, in `{slow}`, for the queries longer than {lqt} s |
   | name resolution of the clients' addresses | off (the accounts will give addresses) |

3. Restart MariaDB. Each setting must be **active** (`SELECT @@...`) **and read from the option files**
   (`my_print_defaults --mysqld`): a `SET GLOBAL` alone is lost at the next restart.
""").format(maxconn=d.max_connections, packet=d.max_packet_mb, pool=d.buffer_pool_mb, slow=SLOW_LOG,
            lqt=d.long_query_time)
            + hint(tr("""
**Hint 1.** Section @@ref:config@@: the paragraph about the option files (the group, the name of the
file, the order in which the files are read), the table of the variables, and the last paragraph for the
directory of the slow query log. The unit is in the first table of section @@ref:intro@@.
"""))
            + hint(tr("""
**Hint 2.**

- Running now and starting at boot are two things: `systemctl is-active mariadb` and
  `systemctl is-enabled mariadb` must both give a good answer.
- An option without its group line `[mariadbd]` above it is not read by the server. A misspelt option
  stops it: `journalctl -u mariadb` says `unknown variable`.
- The server starts even when it cannot open its slow query log, and `SELECT @@slow_query_log` still
  says 1: only the journal says `Could not use {slow} for logging`. The directory must exist **before**
  the restart, and belong to `mysql`.
- Compare both sides after the restart: `my_print_defaults --mysqld` (what is read) and `SELECT @@...`
  (what is active; the sizes are shown in bytes).
""").format(slow=SLOW_LOG), level=2)
            + hint(tr("""
**Hint 3.** On `db1`, `systemctl enable --now mariadb`, then the file `{confdir}/60-libris.cnf`:

```ini
{cnf}```

the directory of the log, and the restart:

```
install -d -o mysql -g adm /var/log/mysql
systemctl restart mariadb
```
""").format(cnf=ns.sol_db1_cnf(), confdir=CONF_DIR), level=3)
            + instructor(tr("""
**Solution.** `systemctl enable --now mariadb`, then:

```ini
{cnf}
```

`install -d -o mysql -g adm /var/log/mysql` (the directory does not exist: without it the slow log
cannot be opened), `systemctl restart mariadb`, then `my_print_defaults --mysqld` and `SELECT
@@max_connections, @@max_allowed_packet, @@innodb_buffer_pool_size, @@slow_query_log_file,
@@long_query_time, @@skip_name_resolve;`. The default of `max_connections` is 151.
""").format(cnf=ns.sol_db1_cnf().rstrip()))
            + tr("""
**Question.** Before your change, what was the value of `max_connections`? @@{{p1_default:>{choices}}}@@
""").format(choices=_choices(P1_CHOICES))
            + hint(tr("""
**Hint 1.** `SELECT @@max_connections;` in `mariadb`, before your file is read. Too late? Nobody changed
this setting on `stock`: the same query gives the default there.
""")),
            cheat_answers={"final": q1_answers, "solve_part1": q1_answers},
        )
        mariadb1 = unit_state(db1_units, "mariadb")
        v1 = parse_variables(db1.get("vars"))
        defaults1_out = db1_marked.get("defaults", ("", None))[0]
        defaults1 = parse_print_defaults(defaults1_out)
        up1 = bool(v1)

        def both(name, runtime_ok, config_ok):
            return up1 and runtime_ok(v1.get(name, "")) and config_ok(defaults1)

        mb = 1024 * 1024
        self.add_grade_element(title=no_tr("db1_service"), max_grade=2, grade_part=part1,
                               grade=2 * int(mariadb1.active and mariadb1.enabled and up1),
                               description=tr("MariaDB runs on db1 and starts at boot"))
        self.add_grade_element(title=no_tr("db1_max_connections"), max_grade=1, grade_part=part1,
                               grade=int(both("max_connections", lambda v: v == str(d.max_connections),
                                              lambda o: (o.get("max_connections") or "").strip() == str(d.max_connections))),
                               description=tr("max_connections set in an option file"))
        self.add_grade_element(title=no_tr("db1_max_allowed_packet"), max_grade=1, grade_part=part1,
                               grade=int(both("max_allowed_packet", lambda v: v == str(d.max_packet_mb * mb),
                                              lambda o: option_bytes(o, "max_allowed_packet") == d.max_packet_mb * mb)),
                               description=tr("max_allowed_packet set in an option file"))
        self.add_grade_element(title=no_tr("db1_buffer_pool"), max_grade=1, grade_part=part1,
                               grade=int(both("innodb_buffer_pool_size", lambda v: v == str(d.buffer_pool_mb * mb),
                                              lambda o: option_bytes(o, "innodb_buffer_pool_size")
                                              == d.buffer_pool_mb * mb)),
                               description=tr("innodb_buffer_pool_size set in an option file"))

        def lqt_ok(value) -> bool:
            number = _decimal(value)
            return number is not None and number == Decimal(d.long_query_time)

        slow_ok = (both("slow_query_log", lambda v: v == "ON", lambda o: option_true(o, "slow_query_log"))
                   and v1.get("slow_query_log_file") == SLOW_LOG
                   and (defaults1.get("slow_query_log_file") or "").strip("'\"") == SLOW_LOG
                   and lqt_ok(v1.get("long_query_time")) and lqt_ok(defaults1.get("long_query_time"))
                   and "present" in db1_marked.get("slowlog", ("", None))[0])
        self.add_grade_element(title=no_tr("db1_slow_log"), max_grade=2, grade_part=part1, grade=2 * int(slow_ok),
                               description=tr("the slow query log on, in its file, with its threshold"))
        self.add_grade_element(title=no_tr("db1_skip_name_resolve"), max_grade=1, grade_part=part1,
                               grade=int(both("skip_name_resolve", lambda v: v == "ON",
                                              lambda o: option_true(o, "skip_name_resolve"))),
                               description=tr("no name resolution of the clients"))
        self.add_grade_element(title=no_tr("answer_p1_default"), max_grade=1, grade_part=part1,
                               grade=int((q1.get("p1_default") or "").strip() == "151"),
                               description=tr("the default number of connections"))

        # -- part 2 ---------------------------------------------------------------
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 — Securing the installation"))
        q2_answers = {"p2_error": "1819"}
        q2 = self.question_form(
            section=self.section(0),
            title=tr("Securing the installation"),
            hash="fa433eb788260d12",
            description=tr("""
Section @@ref:accounts@@. The previous administrator left `db1` wide open. On `db1` (`mariadb` as root):

1. List the accounts and the databases.
2. Remove the anonymous accounts, every `root` account but `root@localhost`, the old developer account
   `dev`, and the database `test` with the privileges given on it.
3. No account may be left that anyone could use without a password.
4. Load the password check plugin `simple_password_check` for good (it must survive a restart) and require
   passwords of at least 12 characters, also for good.
""")
            + hint(tr("""
**Hint 1.** Section @@ref:accounts@@: the list of what a secured server no longer has, with the queries
that show it, and the paragraph about the password policy (two ways to load a plugin for good, the
variable of the length).
"""))
            + hint(tr("""
**Hint 2.**

- An account is a name **and** a host: `DROP USER 'root'` alone does not name the one to remove. There
  are two anonymous accounts, written `''@'<host>'`: read their hosts in `mysql.user`.
- `DROP DATABASE test` leaves the privileges given on it: look at `SELECT user, host, db FROM mysql.db`
  afterwards, it must have no line left for `test` nor for `test\\_%`.
- If the server no longer starts with `unknown variable 'simple_password_check_minimal_length=12'` in
  `journalctl -u mariadb`, the plugin is not loaded when the option is read: load it in the same file.
- Check after a restart: the plugin `ACTIVE` in `information_schema.PLUGINS`, and
  `SELECT @@simple_password_check_minimal_length;`.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `db1`, in `mariadb`:

```sql
{sql}```

then the file `{confdir}/61-security.cnf`:

```ini
{cnf}```

and `systemctl restart mariadb`.
""").format(sql=ns.sol_security_sql(), cnf=ns.sol_security_cnf(), confdir=CONF_DIR), level=3)
            + instructor(tr("""
**Solution.** `SELECT user, host FROM mysql.user; SHOW DATABASES; SELECT user, host, db FROM mysql.db;`,
then:

```sql
{sql}
```

and the plugin from the option files (or `INSTALL SONAME 'simple_password_check'`, recorded in
`mysql.plugin`, plus the length in an option file):

```ini
{cnf}
```

`systemctl restart mariadb`. Then `CREATE USER 'test1'@'localhost' IDENTIFIED BY 'short'` gives `ERROR 1819
(HY000): Your password does not satisfy the current policy requirements (simple_password_check)`; with the
plugin, `CREATE USER` without a password is refused as well.
""").format(sql=ns.sol_security_sql().rstrip(), cnf=ns.sol_security_cnf().rstrip()))
            + tr("""
**Question.** Once the plugin is active, `CREATE USER 'test1'@'localhost' IDENTIFIED BY 'short'` fails:
with which error number? @@{{p2_error:>{choices}}}@@
""").format(choices=_choices(P2_CHOICES))
            + hint(tr("""
**Hint 1.** Type the statement of the question in `mariadb` on `db1`: the number follows the word
`ERROR`, before the code in parentheses. If the account is created, the plugin is not active:
`DROP USER 'test1'@'localhost';` and go back to step 4.
""")),
            cheat_answers={"final": q2_answers, "solve_part2": q2_answers},
        )
        accounts = parse_accounts(db1.get("accounts"))
        accounts_ok = bool(accounts)
        databases = db1.get("databases")
        databases_ok = databases is not None and not databases.errors and bool(databases.rows)
        test_grants = db1.get("test_grants")
        plugin = db1.get("plugin")
        plugin_table = db1.get("plugin_table")
        plugin_active = plugin is not None and plugin.first() == "ACTIVE"
        plugin_persistent = ((plugin_table is not None and bool(plugin_table.rows))
                             or any("simple_password_check" in value
                                    for value in option_values(defaults1_out, "plugin_load_add"))
                             or "simple_password_check" in (defaults1.get("plugin_load") or ""))
        self.add_grade_element(title=no_tr("db1_no_anonymous"), max_grade=1, grade_part=part2,
                               grade=int(accounts_ok and not any(a.user == "" for a in accounts)),
                               description=tr("no anonymous account"))
        self.add_grade_element(title=no_tr("db1_no_remote_root"), max_grade=1, grade_part=part2,
                               grade=int(accounts_ok and not any(a.user == "root" and a.host not in LOCAL_HOSTS
                                                                 for a in accounts)),
                               description=tr("root only through localhost"))
        self.add_grade_element(title=no_tr("db1_no_dev"), max_grade=1, grade_part=part2,
                               grade=int(accounts_ok and not any(a.user == "dev" for a in accounts)),
                               description=tr("the account dev removed"))
        self.add_grade_element(title=no_tr("db1_no_test"), max_grade=1, grade_part=part2,
                               grade=int(databases_ok and "test" not in databases.column(0)
                                         and test_grants is not None and not test_grants.errors
                                         and not test_grants.rows),
                               description=tr("no test database, no privilege left on it"))
        self.add_grade_element(title=no_tr("db1_no_empty_password"), max_grade=1, grade_part=part2,
                               grade=int(accounts_ok and not any(a.without_authentication for a in accounts)),
                               description=tr("no account usable without a password"))
        self.add_grade_element(title=no_tr("db1_password_plugin"), max_grade=1, grade_part=part2,
                               grade=int(plugin_active and plugin_persistent),
                               description=tr("simple_password_check loaded for good"))
        self.add_grade_element(title=no_tr("db1_password_length"), max_grade=1, grade_part=part2,
                               grade=int(plugin_active and v1.get("simple_password_check_minimal_length") == "12"
                                         and (defaults1.get("simple_password_check_minimal_length") or "") == "12"),
                               description=tr("passwords of at least 12 characters, in an option file"))
        self.add_grade_element(title=no_tr("answer_p2_error"), max_grade=1, grade_part=part2,
                               grade=int((q2.get("p2_error") or "").strip() == "1819"),
                               description=tr("the error of a weak password"))

        # -- part 3 ---------------------------------------------------------------
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 — A database for the shop: schema and import"))
        q3_answers = {"p3_error": "1451"}
        q3 = self.question_form(
            section=self.section(0),
            title=tr("A database for the shop: schema and import"),
            hash="3f20f62f4f2de3cd",
            description=tr("""
Sections @@ref:ddl@@ and @@ref:sql@@. The new shop application needs its database `libris` on `db1`.
`{dir}/` holds `schema.sql` (the tables `authors`, `books`, `customers`) and five CSV files exported from
the old shop (a header line, commas, text between double quotes when needed, `\\N` for NULL, UTF-8).

1. Create the database `libris` with the character set `utf8mb4` and run `schema.sql` in it.
2. Create the two missing tables, InnoDB:

   - `orders`: `id` (unsigned integer, automatically numbered, primary key); `customer_id` (unsigned
     integer, mandatory, a customer of `customers`; a customer who has orders cannot be deleted);
     `ordered_at` (date and time, mandatory); `status` (one of `new`, `paid`, `shipped`, `cancelled`,
     mandatory, `new` by default);
   - `order_items`: `order_id` (unsigned integer, mandatory, an order of `orders`; deleting an order deletes
     its lines); `book_id` (unsigned integer, mandatory, a book of `books`; a book that was sold cannot be
     deleted); `quantity` (small unsigned integer, mandatory, always greater than 0); `unit_price` (decimal
     number of 6 digits, 2 of them after the point, mandatory); primary key (`order_id`, `book_id`).

3. Import the five CSV files into their tables, with their ids, in an order the foreign keys accept.

One book title holds an emoji: it must come back intact.
""").format(dir=LIBRIS_DIR)
            + hint(tr("""
**Hint 1.** The types, the constraints and what happens to the children (`ON DELETE`) are in section
@@ref:ddl@@, with a whole example; `{dir}/schema.sql` shows the types of the parent tables. `LOAD DATA`
is at the beginning of section @@ref:sql@@.
""").format(dir=LIBRIS_DIR))
            + hint(tr("""
**Hint 2.**

- A foreign key and the key it references have exactly the same type, `UNSIGNED` included. Otherwise:
  `Can't create table ... (errno: 150 "Foreign key constraint is incorrectly formed")`.
- Each of the three foreign keys has its own rule: read again who disappears with whom, and who prevents
  the deletion.
- With `LOCAL`, a refused line is only a warning: `books` loaded before `authors` gives no error and an
  empty table. Type `SHOW WARNINGS;` right after each load, in the same session.
- Without `IGNORE 1 LINES`, the header becomes a row and takes the number of the first true one, which
  is lost. In the end, compare `SELECT COUNT(*)` with the number of lines of each file, less the header.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `db1`, in `mariadb`, the database and its first tables:

```sql
CREATE DATABASE libris CHARACTER SET utf8mb4;
USE libris;
SOURCE {dir}/schema.sql;
```

the two missing tables:

```sql
{ddl}```

then the import, the parents first:

```sql
{load}```
""").format(dir=LIBRIS_DIR, ddl=ns.sol_libris_ddl(), load=ns.sol_libris_load()), level=3)
            + instructor(tr("""
**Solution.**

```sql
CREATE DATABASE libris CHARACTER SET utf8mb4;
USE libris;
SOURCE {dir}/schema.sql;
{ddl}
```

then, with a client that may send local files (`mariadb --local-infile=1 libris`; the 11.8 client allows it
by default), parents first:

```sql
{load}
```

`SHOW WARNINGS` after each load; `SELECT title FROM books WHERE title LIKE '%Reading%'` shows the emoji (a
database in `utf8mb3` would refuse it). `DELETE FROM customers WHERE id = {cid}` gives `ERROR 1451 (23000):
Cannot delete or update a parent row: a foreign key constraint fails`.
""").format(dir=LIBRIS_DIR, ddl=ns.sol_libris_ddl().rstrip(), load=ns.sol_libris_load().rstrip(),
            cid=d.libris["customer"]))
            + tr("""
**Question.** `DELETE FROM customers WHERE id = {cid}` (a customer with orders): which error number?
@@{{p3_error:>{choices}}}@@
""").format(cid=d.libris["customer"], choices=_choices(P3_CHOICES))
            + hint(tr("""
**Hint 1.** Type the `DELETE` in the database `libris` once the five files are imported: the number
follows the word `ERROR`, and the message names the constraint that refuses. If the row is deleted, the
foreign key of `orders` is missing: create it and import again.
""")),
            cheat_answers={"final": q3_answers, "solve_part3": q3_answers},
        )
        charset = db1.get("libris_charset")
        columns = parse_columns(db1.get("libris_columns"))
        indexes3 = parse_indexes(db1.get("libris_indexes"))
        fks = parse_foreign_keys(db1.get("libris_fks"))
        checks = parse_checks(db1.get("libris_checks"))
        counts = db1.get("libris_counts")
        orders_cols = columns.get("orders", {})

        def column_ok(cols, name, base_type, nullable=False, default=None, extra=None) -> bool:
            col = cols.get(name)
            return (col is not None and col.base_type == base_type and col.nullable == nullable
                    and (default is None or (col.default or "").strip("'") == default)
                    and (extra is None or extra in col.extra.lower()))

        orders_ok = (column_ok(orders_cols, "id", "int unsigned", extra="auto_increment")
                     and column_ok(orders_cols, "customer_id", "int unsigned")
                     and column_ok(orders_cols, "ordered_at", "datetime")
                     and column_ok(orders_cols, "status", "enum('new','paid','shipped','cancelled')", default="new"))
        items_cols = columns.get("order_items", {})
        items_types = (column_ok(items_cols, "order_id", "int unsigned") and column_ok(items_cols, "book_id", "int unsigned")
                       and column_ok(items_cols, "quantity", "smallint unsigned")
                       and column_ok(items_cols, "unit_price", "decimal(6,2)"))
        check_ok = any(c.strip("()") in ("quantity>0", "quantity>=1", "0<quantity") for c in checks.get("order_items", []))
        fk_customer = find_foreign_key(fks, "orders", ["customer_id"], "customers")
        fk_order = find_foreign_key(fks, "order_items", ["order_id"], "orders")
        fk_book = find_foreign_key(fks, "order_items", ["book_id"], "books")
        expected_counts = [str(c) for c in d.libris["counts"]]
        counts_ok = counts is not None and not counts.errors and bool(counts.rows) and counts.rows[0] == expected_counts
        emoji = db1.get("libris_emoji")
        self.add_grade_element(title=no_tr("libris_charset"), max_grade=1, grade_part=part3,
                               grade=int(charset is not None and charset.first() == "utf8mb4"),
                               description=tr("the database libris in utf8mb4"))
        self.add_grade_element(title=no_tr("libris_orders_columns"), max_grade=2, grade_part=part3,
                               grade=2 * int(orders_ok),
                               description=tr("the columns of orders: types, NOT NULL, default, numbering"))
        self.add_grade_element(title=no_tr("libris_items_key"), max_grade=1, grade_part=part3,
                               grade=int(items_types and primary_key(indexes3, "order_items") == ["order_id", "book_id"]),
                               description=tr("order_items: its types and the primary key (order_id, book_id)"))
        self.add_grade_element(title=no_tr("libris_items_check"), max_grade=1, grade_part=part3,
                               grade=int(items_types and check_ok),
                               description=tr("order_items: the quantity checked greater than 0"))
        self.add_grade_element(title=no_tr("libris_fk_customer"), max_grade=1, grade_part=part3,
                               grade=int(fk_customer is not None and fk_customer.restricts_delete()),
                               description=tr("orders → customers, a customer with orders cannot be deleted"))
        self.add_grade_element(title=no_tr("libris_fk_order"), max_grade=1, grade_part=part3,
                               grade=int(fk_order is not None and fk_order.delete_rule.upper() == "CASCADE"),
                               description=tr("order_items → orders, deleted with their order"))
        self.add_grade_element(title=no_tr("libris_fk_book"), max_grade=1, grade_part=part3,
                               grade=int(fk_book is not None and fk_book.restricts_delete()),
                               description=tr("order_items → books, a sold book cannot be deleted"))
        self.add_grade_element(title=no_tr("libris_counts"), max_grade=2, grade_part=part3, grade=2 * int(counts_ok),
                               description=tr("the five tables imported: every row"))
        self.add_grade_element(title=no_tr("libris_orders_data"), max_grade=1, grade_part=part3,
                               grade=int(parse_digest(db1.get("libris_orders")) == tuple(d.libris["orders"])),
                               description=tr("orders imported with their ids, dates and statuses"))
        self.add_grade_element(title=no_tr("libris_items_data"), max_grade=1, grade_part=part3,
                               grade=int(parse_digest(db1.get("libris_items")) == tuple(d.libris["items"])),
                               description=tr("order_items imported with their quantities and prices"))
        self.add_grade_element(title=no_tr("libris_emoji"), max_grade=1, grade_part=part3,
                               grade=int(emoji is not None and emoji.first() == d.libris["emoji_hex"]),
                               description=tr("the title with an emoji intact"))
        self.add_grade_element(title=no_tr("answer_p3_error"), max_grade=2, grade_part=part3,
                               grade=2 * int((q3.get("p3_error") or "").strip() == "1451"),
                               description=tr("the error of a delete refused by a foreign key"))

        # -- part 4 ---------------------------------------------------------------
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 — SQL queries and a view"))
        q4_answers = dict(d.answers)
        q4 = self.question_form(
            section=self.section(0),
            title=tr("SQL queries and a view"),
            hash="399c4c1865049d9d",
            description=tr("""
Section @@ref:sql@@. The database `history` of `db1` holds the sales of {year}: `authors`, `books`,
`customers`, `orders`, `order_items` (`DESCRIBE` them). Answer with SQL queries; the revenue of a line is
`quantity × unit_price`.
""").format(year=YEAR)
            + hint(tr("""
**Hint 1.** The long `SELECT` of section @@ref:sql@@ holds nearly every clause you need; the list under
it explains `LEFT JOIN`, `HAVING` and the ranges of dates, and the paragraph after it shows a view.
"""))
            + hint(tr("""
**Hint 2.**

- Query 1: a customer who ordered twice counts once (`DISTINCT`). `ordered_at` holds an hour: a range
  that ends with `<=` on the last day stops at its midnight; write `<` with the first day of the next
  month.
- Queries 2 and 3 and the view: copies are a sum of `quantity`, not a number of lines; the price is the
  one of the line sold (`unit_price`), not the present one of `books`.
- Query 4: a plain `JOIN` never shows a customer without orders. Query 5: the condition on the number of
  books is about a group, `WHERE` does not know it; and do not join the sales, a book sold often would
  weigh more.
- The view: name its three columns with `AS`, and group by the number of the author.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `db1`, `mariadb history`. The view:

```sql
{view}```

and the five queries:

```sql
{queries}```
""").format(queries=ns.sol_queries_sql(), view=ns.sol_view_sql()), level=3)
            + instructor(tr("""
**Solution.** In the database `history`:

```sql
{sql}
```

Expected: 1. {q_month}; 2. {q_isbn}; 3. {q_city}; 4. {q_never}; 5. {q_author} (the second line of the
queries 2 and 5 shows the maximum is not shared). The view:

```sql
{view}
```
""").format(sql=ns.sol_queries_sql().rstrip(), view=ns.sol_view_sql().rstrip(), **d.answers))
            + tr("""
1. How many different customers placed at least one order (any status) during the month {period}?
   @@{{q_month:[0-9]+}}@@
2. Counting the paid and shipped orders only, which book sold the most copies? Its ISBN:
   @@{{q_isbn:[0-9 -]+}}@@
3. What is the revenue of the shipped orders of the customers living in {city}? @@{{q_city:[0-9.,]+}}@@
4. How many customers never placed any order? @@{{q_never:[0-9]+}}@@
5. Among the authors with at least three books in `books`, whose books have the highest average price?
   Their name: @@{{q_author:.+}}@@
6. Create the view `history.sales_by_author` with the columns `author` (the name), `copies` and `revenue`:
   one row per author who sold at least one copy, paid and shipped orders only.
""").format(period=f"{YEAR}-{d.month:02d}", city=d.city)
            + hint(tr("""
**Hint 1.** Each value is in the result of the query with the same number. For 2 and 5, sort in
decreasing order: the answer is on the first line (the ISBN, the name as it is written in `authors`).
For 3, the sum with its two decimals.
""")),
            cheat_answers={"final": q4_answers, "solve_part4": q4_answers},
        )
        a = d.answers
        self.add_grade_element(title=no_tr("answer_q_month"), max_grade=2, grade_part=part4,
                               grade=2 * int(_same_number(q4.get("q_month"), a["q_month"])),
                               description=tr("the customers of one month (COUNT DISTINCT)"))
        self.add_grade_element(title=no_tr("answer_q_isbn"), max_grade=2, grade_part=part4,
                               grade=2 * int(re.sub(r"[\s-]", "", q4.get("q_isbn") or "") == a["q_isbn"]),
                               description=tr("the best-selling book (JOIN, GROUP BY, ORDER BY)"))
        self.add_grade_element(title=no_tr("answer_q_city"), max_grade=2, grade_part=part4,
                               grade=2 * int(_same_number(q4.get("q_city"), a["q_city"])),
                               description=tr("the revenue of a city (three tables, SUM)"))
        self.add_grade_element(title=no_tr("answer_q_never"), max_grade=2, grade_part=part4,
                               grade=2 * int(_same_number(q4.get("q_never"), a["q_never"])),
                               description=tr("the customers without orders (LEFT JOIN)"))
        self.add_grade_element(title=no_tr("answer_q_author"), max_grade=2, grade_part=part4,
                               grade=2 * int((q4.get("q_author") or "").strip().casefold() == a["q_author"].casefold()),
                               description=tr("the author with the highest average price (HAVING)"))
        view = db1.get("view")
        view_rows = {}
        if view is not None and not view.errors:
            for row in view.rows:
                if len(row) >= 3:
                    view_rows[row[0]] = (_decimal(row[1]), _decimal(row[2]))
        expected_view = {r[0]: (Decimal(r[1]), Decimal(r[2])) for r in d.view_rows}
        self.add_grade_element(title=no_tr("history_view"), max_grade=3, grade_part=part4,
                               grade=3 * int(bool(view_rows) and view_rows == expected_view),
                               description=tr("the view sales_by_author: one exact row per author"))

        # -- part 5 ---------------------------------------------------------------
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 — Accounts, roles and remote access"))
        q5_answers = {"p5_error": "1142"}
        q5 = self.question_form(
            section=self.section(0),
            title=tr("Accounts, roles and remote access"),
            hash="57dd72300dacda82",
            description=tr("""
Section @@ref:privileges@@. On `db1`:

1. MariaDB must accept connections from the network (it listens on 127.0.0.1 only).
2. The shop application runs on `app` ({app}): create the account `shop` usable from `app` only (give its
   address: name resolution may be off, part 1), password `{shop_pw}`, at most {limit} simultaneous
   connections, with `SELECT`, `INSERT`, `UPDATE` and `DELETE` on the database `libris` and nothing else (the
   database may not exist yet: privileges can be given before).
3. The analysts work on `admin` ({admin}): create the role `reporting`, which may read the whole database
   `history`, and the account `analyst` usable from `admin` only, password `{analyst_pw}`, whose only
   privilege is the role `reporting`, active as soon as it logs in (no `SET ROLE` needed).

Test from `app`: `mariadb -h db1 -u shop -p`; from `admin`: `mariadb -h db1 -u analyst -p history`.
""").format(app=APP, admin=ADM, shop_pw=pw["shop"], analyst_pw=pw["analyst"], limit=d.max_user_connections)
            + hint(tr("""
**Hint 1.** Section @@ref:privileges@@: the paragraph about the three things a remote access needs, the
resource limits, the four statements of a role, and the table of the errors of the client. The variable
to change is in the table of section @@ref:config@@.
"""))
            + hint(tr("""
**Hint 2.**

- `Can't connect to server on 'db1' (115)`: MariaDB does not listen on the network (`ss -ltn` on `db1`),
  or was not restarted. `Host '...' is not allowed to connect`, at the end of a message about TLS: the
  server answers, but no account has the address of this client.
- The host part of both accounts is an address: `%` would let every machine in.
- The role was granted, but `Access denied for user 'analyst'... to database 'history'`: it is not
  active at the login, `SELECT CURRENT_ROLE();` says `NULL`. A second statement makes it the default
  role.
- `SHOW GRANTS FOR ...` must show nothing more than what is asked: `USAGE` means no privilege.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `db1`, the file `{confdir}/62-network.cnf`:

```ini
{cnf}```

then `systemctl restart mariadb`, and in `mariadb`:

```sql
{sql}```
""").format(cnf=ns.sol_network_cnf(), sql=ns.sol_accounts_sql(), confdir=CONF_DIR), level=3)
            + instructor(tr("""
**Solution.**

```ini
{cnf}
```

`systemctl restart mariadb` (`ss -ltn` shows `0.0.0.0:3306`), then:

```sql
{sql}
```

From `app`, `SELECT CURRENT_USER();` gives `shop@{app}`; from another machine the client gets `1130 - Host
'...' is not allowed to connect` (inside the TLS error 2002 of the 11.8 client). As analyst, `INSERT INTO
history.authors (id, name) VALUES (999, 'X')` gives `ERROR 1142 (42000): INSERT command denied to user`.
""").format(cnf=ns.sol_network_cnf().rstrip(), sql=ns.sol_accounts_sql().rstrip(), app=APP))
            + tr("""
**Question.** As `analyst`, `INSERT INTO history.authors (id, name) VALUES (999, 'X')` is refused: with which
error number? @@{{p5_error:>{choices}}}@@
""").format(choices=_choices(P5_CHOICES))
            + hint(tr("""
**Hint 1.** From `admin`, log in as `analyst` and type the `INSERT` of the question: the number follows
the word `ERROR`, and the message names the command that is denied. If the message is about the
database, the role is not active yet.
""")),
            cheat_answers={"final": q5_answers, "solve_part5": q5_answers},
        )
        listeners = parse_ss_listeners(db1_marked.get("ss", ("", None))[0])
        shop_ok = shop_app.ok and shop_app.first().startswith("shop@")
        shop_privileges = parse_privileges(db1, "shop")
        shop_hosts = {APP, "app", f"app.{DOMAIN}"}
        limits = db1.get("shop_limits")
        limit_values = {row[1] for row in (limits.rows if limits is not None and not limits.errors else [])
                        if len(row) >= 2}
        reporting = parse_grants(db1.get("reporting_grants"))
        reporting_role = any(acc.user == "reporting" and acc.is_role for acc in accounts)
        analyst_role = analyst.get("role")
        analyst_count = analyst.get("count")
        analyst_ok = (analyst_role is not None and analyst_role.first() == "reporting" and analyst_count is not None
                      and analyst_count.first() == str(d.history_orders))
        analyst_privileges = parse_privileges(db1, "analyst")
        analyst_tables = db1.get("analyst_tables")
        self.add_grade_element(title=no_tr("db1_listens"), max_grade=2, grade_part=part5,
                               grade=2 * int(any(lst.port == 3306 and lst.address not in ("127.0.0.1", "::1")
                                                 for lst in listeners)),
                               description=tr("db1 accepts network connections"))
        self.add_grade_element(title=no_tr("shop_from_app"), max_grade=2, grade_part=part5, grade=2 * int(shop_ok),
                               description=tr("the account shop works from app"))
        self.add_grade_element(title=no_tr("shop_refused_elsewhere"), max_grade=1, grade_part=part5,
                               grade=int(shop_ok and shop_far.refused),
                               description=tr("the account shop is refused from another machine"))
        self.add_grade_element(title=no_tr("shop_least_privilege"), max_grade=2, grade_part=part5,
                               grade=2 * int(shop_ok and shop_privileges.only_on("libris", SHOP_PRIVILEGES)
                                             and set(shop_privileges.hosts) <= shop_hosts),
                               description=tr("shop: SELECT, INSERT, UPDATE, DELETE on libris only, from app only"))
        self.add_grade_element(title=no_tr("shop_connection_limit"), max_grade=1, grade_part=part5,
                               grade=int(shop_ok and limit_values == {str(d.max_user_connections)}),
                               description=tr("shop: its limit of simultaneous connections"))
        self.add_grade_element(title=no_tr("role_reporting"), max_grade=1, grade_part=part5,
                               grade=int(reporting_role and "SELECT" in reporting.privileges.get("history.*", set())),
                               description=tr("the role reporting reads the database history"))
        self.add_grade_element(title=no_tr("analyst_default_role"), max_grade=2, grade_part=part5,
                               grade=2 * int(analyst_ok),
                               description=tr("analyst reads history from admin without SET ROLE"))
        self.add_grade_element(title=no_tr("analyst_only_role"), max_grade=1, grade_part=part5,
                               grade=int(analyst_ok and analyst_privileges.no_global()
                                         and not analyst_privileges.schema_privileges.get(ADM)
                                         and not any(analyst_privileges.schema_privileges.values())
                                         and analyst_tables is not None and analyst_tables.first() == "0"),
                               description=tr("analyst has no privilege but its role"))
        self.add_grade_element(title=no_tr("answer_p5_error"), max_grade=1, grade_part=part5,
                               grade=int((q5.get("p5_error") or "").strip() == "1142"),
                               description=tr("the error of a statement without its privilege"))

        # -- part 6 ---------------------------------------------------------------
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 — Backups: logical and physical"))
        q6_answers = {"p6_file": P6_ANSWERS[0]}
        q6 = self.question_form(
            section=self.section(0),
            title=tr("Backups: logical and physical"),
            hash="752e087f8940ef4e",
            description=tr("""
Section @@ref:backups@@. On `stock`, the warehouse server (database `warehouse`):

1. Create the account `backup@localhost`, password `{pw}`, with only what `mariadb-dump` needs (`SELECT`,
   `SHOW VIEW`, `TRIGGER`, `LOCK TABLES`, `EVENT`, on `*.*`), and write its credentials in `{cnf}` (group
   `[mariadb-dump]`), readable by root only.
2. Write the script `{script}`: a consistent dump of the database `warehouse` with its procedures and
   triggers, made as `backup` through that file, compressed into
   `{dir}/warehouse-YYYYmmdd-HHMMSS.sql.gz`; it then deletes the files `warehouse-*.sql.gz` of that
   directory older than 7 days. The script must fail when the dump fails.
3. Run it every day at 02:30: a systemd timer `{unit}.timer` (with its service `{unit}.service`), or cron.
4. Take a physical backup of the server with mariabackup into `{physical}` and prepare it (ready to be
   copied back).

The evaluation runs your script, checks the dump it wrote, then removes it.
""").format(pw=pw["backup"], cnf=BACKUP_CNF, script=BACKUP_SCRIPT, dir=BACKUP_DIR, unit=BACKUP_UNIT,
            physical=PHYSICAL_DIR)
            + hint(tr("""
**Hint 1.** Section @@ref:backups@@, in the order of the question: the option file of a program and the
privileges of an account that only dumps, the example of a script, the paragraph about the timer and
cron, then the commands of mariabackup.
"""))
            + hint(tr("""
**Hint 2.**

- `--defaults-extra-file` must come first on the line of `mariadb-dump`: elsewhere it is an
  `unknown variable`.
- Put a wrong password in `{cnf}` for a moment and run `{script}; echo $?`: a script without `pipefail`
  says 0 although the dump failed, because `gzip` succeeded.
- `zgrep -l PROCEDURE {dir}/*.sql.gz` must name your dump too. If it does not, look at `SHOW GRANTS FOR
  'backup'@'localhost'`: privileges on `warehouse.*` only leave the procedure out, without any message.
- It is the timer that is enabled, not the service: `systemctl list-timers` must show `{unit}.timer`
  with its next run at 02:30. The script needs the execution right.
- `mariadb-backup --backup` refuses a directory that already holds a backup (`File exists`): empty it
  before a second try. Both commands end with `completed OK!`; without the second one the backup cannot
  be used.
""").format(cnf=BACKUP_CNF, script=BACKUP_SCRIPT, unit=BACKUP_UNIT, dir=BACKUP_DIR), level=2)
            + hint(tr("""
**Hint 3.** On `stock`, in `mariadb`:

```sql
{sql}```

The file `{cnf_path}`:

```ini
{cnf}```

The script `{path}`:

```sh
{script}```

The files `{unit}.service` and `{unit}.timer` of `/etc/systemd/system/`:

```ini
{service}```

```ini
{timer}```

Then, in a shell:

```
chmod 600 {cnf_path}
chmod 755 {path}
systemctl daemon-reload
systemctl enable --now {unit}.timer
mariadb-backup --backup --target-dir={physical}
mariadb-backup --prepare --target-dir={physical}
```
""").format(sql=ns.sol_backup_sql(), cnf=ns.sol_backup_cnf(), cnf_path=BACKUP_CNF,
                  script=ns.sol_backup_script(), path=BACKUP_SCRIPT, unit=BACKUP_UNIT,
                  service=ns.sol_backup_service(), timer=ns.sol_backup_timer(), physical=PHYSICAL_DIR), level=3)
            + instructor(tr("""
**Solution.**

```sql
{sql}
```

```ini
{cnf}
```

`chmod 600 {cnf_path}`; the script (`chmod 755`):

```sh
{script}
```

Two units, then `systemctl daemon-reload; systemctl enable --now {unit}.timer` (`systemctl list-timers`):

```ini
{service}

{timer}
```

(With cron instead: `30 2 * * * {script_path}` in `crontab -e`, and `systemctl enable --now cron`.)
Physical backup:

```sh
mariadb-backup --backup --target-dir={physical}
mariadb-backup --prepare --target-dir={physical}
```

`mariadb_backup_checkpoints` then says `backup_type = log-applied`; `mariadb_backup_binlog_info` holds the
binary log file, position and GTID of the backup (`mariadb_backup_info` gives them too, on its line
`binlog_pos`: both answers are accepted).
""").format(sql=ns.sol_backup_sql().rstrip(), cnf=ns.sol_backup_cnf().rstrip(), cnf_path=BACKUP_CNF,
            script=ns.sol_backup_script().rstrip(), unit=BACKUP_UNIT, service=ns.sol_backup_service().rstrip(),
            timer=ns.sol_backup_timer().rstrip(), script_path=BACKUP_SCRIPT, physical=PHYSICAL_DIR))
            + tr("""
**Question.** Which file of the physical backup gives the binary log position and the GTID of the backup?
@@{{p6_file:>{choices}}}@@
""").format(choices=_choices(P6_CHOICES))
            + hint(tr("""
**Hint 1.** Open the small text files of `{physical}` with `cat` (end of section @@ref:backups@@) and look
for the name of a binary log file, with a position and a GTID beside it. Two of them show the three: either
one is a right answer.
""").format(physical=PHYSICAL_DIR)),
            cheat_answers={"final": q6_answers, "solve_part6": q6_answers},
        )
        backup_run = parse_backup_run(stock_marked.get("backup", ("", None))[0])
        units = parse_systemctl_show(stock_marked.get("units", ("", None))[0])
        timer = units.get(f"{BACKUP_UNIT}.timer", {})
        service = units.get(f"{BACKUP_UNIT}.service", {})
        cron = units.get("cron.service", {})
        timer_ok = (timer.get("ActiveState") == "active" and timer.get("UnitFileState") == "enabled"
                    and re.search(r"OnCalendar=\*-\*-\* 02:30:00\b", timer.get("TimersCalendar", "")) is not None
                    and BACKUP_SCRIPT in service.get("ExecStart", ""))
        cron_entries = (parse_crontab(stock_marked.get("crontab", ("", None))[0])
                        + parse_crontab(stock_marked.get("crond", ("", None))[0], system=True))

        def nightly(entry) -> bool:
            return (entry.values(0) == frozenset({30}) and entry.values(1) == frozenset({2})
                    and entry.values(2) == frozenset(range(1, 32)) and entry.values(3) == frozenset(range(1, 13))
                    and entry.values(4) == frozenset(range(0, 7)) and BACKUP_SCRIPT in entry.command)

        cron_ok = (cron.get("ActiveState") == "active" and cron.get("UnitFileState") == "enabled"
                   and any(nightly(entry) for entry in cron_entries))
        backup_privileges = parse_privileges(stock, "backup")
        granted = set()
        for host_privileges in backup_privileges.global_privileges.values():
            granted |= host_privileges - {"USAGE"}
        for schemas in backup_privileges.schema_privileges.values():
            for privileges in schemas.values():
                granted |= privileges
        cnf_dump_ok = "DUMP-OK" in stock_marked.get("cnf_dump", ("", None))[0]
        cnf_mode = stock_marked.get("cnf", ("", None))[0].split()
        physical = stock_marked.get("physical", ("", None))[0]
        checkpoints = parse_mariabackup_checkpoints(physical)
        self.add_grade_element(title=no_tr("backup_script_dump"), max_grade=2, grade_part=part6,
                               grade=2 * int(backup_run.rc == 0 and backup_run.valid_dump),
                               description=tr("the script writes a complete compressed dump"))
        self.add_grade_element(title=no_tr("backup_script_content"), max_grade=1, grade_part=part6,
                               grade=int(backup_run.valid_dump and {"items", "movements"} <= backup_run.tables
                                         and "restock" in backup_run.procedures),
                               description=tr("the dump holds the tables and the procedure"))
        self.add_grade_element(title=no_tr("backup_rotation"), max_grade=2, grade_part=part6,
                               grade=2 * int(backup_run.valid_dump and backup_run.present.get(old_name) is False
                                             and backup_run.present.get(recent_name) is True
                                             and backup_run.present.get(FULL_DUMP) is True),
                               description=tr("the dumps older than 7 days removed, the others kept"))
        self.add_grade_element(title=no_tr("backup_schedule"), max_grade=2, grade_part=part6,
                               grade=2 * int(timer_ok or cron_ok),
                               description=tr("the script runs every day at 02:30 (timer or cron)"))
        self.add_grade_element(title=no_tr("backup_account"), max_grade=1, grade_part=part6,
                               grade=int(cnf_dump_ok and backup_privileges.hosts == ["localhost"]
                                         and "SELECT" in granted and granted <= DUMP_ALLOWED
                                         and not backup_privileges.grantable),
                               description=tr("backup@localhost dumps with the dump privileges only"))
        self.add_grade_element(title=no_tr("backup_cnf"), max_grade=1, grade_part=part6,
                               grade=int(cnf_dump_ok and len(cnf_mode) == 2 and cnf_mode[0] in ("600", "400")
                                         and cnf_mode[1] == "root"),
                               description=tr("the credentials in an option file readable by root only"))
        self.add_grade_element(title=no_tr("backup_physical"), max_grade=2, grade_part=part6,
                               grade=2 * int(checkpoints.get("backup_type") in PREPARED_BACKUP_TYPES
                                             and "HAS-WAREHOUSE" in physical),
                               description=tr("a prepared mariabackup backup"))
        self.add_grade_element(title=no_tr("answer_p6_file"), max_grade=1, grade_part=part6,
                               grade=int((q6.get("p6_file") or "").strip() in P6_ANSWERS),
                               description=tr("the file of the binary log position"))

        # -- part 7 ---------------------------------------------------------------
        part7 = self.add_grade_part(no_tr("part7"), tr("Part 7 — Point-in-time recovery"))
        event_out = stock_marked.get("event", ("", None))[0]
        live_file = next((line[5:].strip() for line in event_out.splitlines() if line.startswith("FILE ")), "")
        live_event = parse_binlog_event(event_out)
        expected_file = live_file or DAY_BINLOG
        expected_gtid = live_event.gtid or str(w["gtid"])
        q7_answers = {"p7_file": DAY_BINLOG, "p7_gtid": str(w["gtid"])}
        q7 = self.question_form(
            section=self.section(0),
            title=tr("Point-in-time recovery"),
            hash="242f92178aaccb46",
            description=tr("""
Section @@ref:binlog@@. On `stock` the binary log is on (`{binlog_dir}/mariadb-bin.*`). This morning's
full backup is `{dump}` (made with `--master-data=2`). The warehouse went on working after it, until a
maintenance script ran, in one transaction, `UPDATE items SET quantity = 0` and `DELETE FROM movements`. A
few transactions were committed after it (new items, their deliveries, new prices).

1. Find the faulty transaction in the binary log.
2. Bring the database `warehouse` back, on `stock` itself, to its state just before the faulty
   transaction: restore the full backup, then replay the binary log from the position of the backup up
   to the faulty transaction excluded.
""").format(binlog_dir=BINLOG_DIR, dump=f"{BACKUP_DIR}/{FULL_DUMP}")
            + hint(tr("""
**Hint 1.** Section @@ref:binlog@@ gives the four steps of a point-in-time recovery and the options of
`mariadb-binlog`, with the event that marks the beginning of a transaction.
"""))
            + hint(tr("""
**Hint 2.**

- Two positions to find: where the replay starts is in the header of `{dump}` (`zcat`), where it stops
  is in the binary log.
- The number after `# at` is the position of the event **below** it. Stop at the one just above the line
  `GTID ... trans` of the faulty transaction, not at the one of its `DELETE`.
- Restore first, replay next: the dump drops and creates the two tables again. This also makes a wrong
  try harmless: start again from the dump.
- `SELECT SUM(quantity) FROM items;` at 0, or `movements` nearly empty: the faulty transaction was
  replayed too.
""").format(dump=f"{BACKUP_DIR}/{FULL_DUMP}"), level=2)
            + hint(tr("""
**Hint 3.** On `stock`, the first command gives `FILE` (`MASTER_LOG_FILE`) and `START`
(`MASTER_LOG_POS`):

```
zcat {dump} | grep -m1 'CHANGE MASTER TO'
```

In the output of the second one, `STOP` is the number of the first `# at` line, the one above `GTID`:

```
mariadb-binlog {dir}/FILE | grep -B14 'DELETE FROM movements'
```

Then, with your three values:

```
zcat {dump} | mariadb
mariadb-binlog --start-position=START --stop-position=STOP {dir}/FILE | mariadb
```
""").format(dump=f"{BACKUP_DIR}/{FULL_DUMP}", dir=BINLOG_DIR), level=3)
            + instructor(tr("""
**Solution.**

```sh
{pitr}
```

The header of the dump gives `MASTER_LOG_FILE='{file}'`; in `mariadb-binlog` the transaction starts with
`# at <position>` followed by `... GTID {gtid} trans`, then the `UPDATE` and the `DELETE`. `--stop-datetime`
works too (the faulty transaction is alone in its second). Check: `SELECT SUM(quantity) FROM items;
SELECT COUNT(*) FROM movements;`.
""").format(pitr=ns.sol_pitr_text(False).rstrip(), file=DAY_BINLOG, gtid=w["gtid"]))
            + tr("""
**Questions.** From which binary log file must the replay start? @@{p7_file:[A-Za-z0-9._-]+}@@

Which GTID does the faulty transaction carry? @@{p7_gtid:[0-9 -]+}@@
""")
            + hint(tr("""
**Hint 1.** The file is named in the comment `CHANGE MASTER TO` of the header of `{dump}`. The GTID has
three numbers separated by dashes: it follows the word `GTID` in the output of `mariadb-binlog`, on the
line that opens the transaction of the `UPDATE` and the `DELETE`.
""").format(dump=f"{BACKUP_DIR}/{FULL_DUMP}")),
            cheat_answers={"final": q7_answers, "solve_part7": q7_answers, "solve_bonus_pitr": q7_answers},
        )
        self.add_grade_element(title=no_tr("pitr_quantities"), max_grade=4, grade_part=part7,
                               grade=4 * int(parse_digest(stock.get("items_before")) == tuple(w["items_before"])),
                               description=tr("the quantities just before the faulty transaction"))
        self.add_grade_element(title=no_tr("pitr_movements"), max_grade=3, grade_part=part7,
                               grade=3 * int(parse_digest(stock.get("movements_before"))
                                             == tuple(w["movements_before"])),
                               description=tr("the movements recorded before the faulty transaction"))
        self.add_grade_element(title=no_tr("answer_p7_file"), max_grade=1, grade_part=part7,
                               grade=int((q7.get("p7_file") or "").strip() == expected_file),
                               description=tr("the binary log file of the replay"))
        self.add_grade_element(title=no_tr("answer_p7_gtid"), max_grade=1, grade_part=part7,
                               grade=int(normalize_gtid(q7.get("p7_gtid") or "") == expected_gtid),
                               description=tr("the GTID of the faulty transaction"))

        # -- part 8 ---------------------------------------------------------------
        part8 = self.add_grade_part(no_tr("part8"), tr("Part 8 — Replication"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Replication"),
            hash="d3de106acbf5faa3",
            description=tr("""
Section @@ref:replication@@. `db2` ({db2}) must become a replica of `db1`. An intern prepared it, but
MariaDB does not start there.

1. Find out why and repair `db2` (two faults). MariaDB starts at boot on `db2`.
2. In option files: on `db1` the binary log on and `server_id = 1`; on `db2` `server_id = 2` and the
   server read-only for the ordinary accounts.
3. On `db1`, the account `repl` usable from `db2` only, password `{pw}`, with the replication privilege
   only.
4. Copy the databases of `db1` to `db2` together with the position of the copy, then start the
   replication from it, using the GTIDs.

Test: a row written on `db1` appears on `db2` at once; `SHOW REPLICA STATUS\\G` on `db2`.
""").format(db2=D2, pw=pw["repl"])
            + hint(tr("""
**Hint 1.** Section @@ref:replication@@: its last paragraph says where to read why a server does not
start; the rest follows the order of the question (the requirements and the account, the copy,
`CHANGE MASTER TO`, the fields to read). The options of the binary log are in section @@ref:binlog@@.
"""))
            + hint(tr("""
**Hint 2.**

- One fault of `db2` hides the other: repair the first `[ERROR]` line of `journalctl -u mariadb`, start
  again, and read the new one. `Errcode: 13` is about the owner of a file, `unknown variable` about an
  option file.
- Configure and restart `db1` **before** the copy: without a binary log `mariadb-dump` stops with
  `You are not using binary logging`. `db1` must also listen on the network.
- `Slave_IO_Running: Connecting` with `Access denied` in `Last_IO_Error`: the account `repl`, its
  password or its host. `Slave_SQL_Running: No`: read `Last_SQL_Error`; a copy made without
  `--flush-privileges` stops the replication at the first statement about an account.
- After a restart of `db1`, the replica may take a minute to come back: wait before you change anything.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `db1`, the file `{confdir}/64-replication.cnf`:

```ini
{db1_cnf}```

then `systemctl restart mariadb`, and in `mariadb`:

```sql
{repl}```

On `db2`, the whole content of `{confdir}/70-replica.cnf`:

```ini
{db2_cnf}```

then:

```
chown -R mysql:mysql /var/lib/mysql
systemctl enable --now mariadb
```

The copy, on `db1`:

```
mariadb-dump --all-databases --flush-privileges --single-transaction --master-data=1 --gtid \\
    --routines --events > /shared/seed.sql
```

On `db2`, `mariadb < /shared/seed.sql`, then in `mariadb`:

```sql
{change}```
""").format(db1_cnf=ns.sol_replication_db1_cnf(), db2_cnf=ns.sol_replication_db2_cnf(),
                  repl=ns.sol_repl_sql(), change=ns.sol_change_master_sql(), confdir=CONF_DIR), level=3)
            + instructor(tr("""
**Solution.** On `db2`, `journalctl -u mariadb` shows first `Can't create/write to file
'./ddl_recovery.log' (Errcode: 13 "Permission denied")`: the data directory belongs to root, `chown -R
mysql:mysql /var/lib/mysql`; the next start stops on `unknown variable 'bind-adress=0.0.0.0'` (a typo of
`70-replica.cnf`, and db2 does not need it). Then:

```ini
{db1_cnf}

{db2_cnf}
```

`systemctl restart mariadb` on both (`systemctl enable mariadb` on db2). On `db1`:

```sql
{repl}
```

```sh
mariadb-dump --all-databases --flush-privileges --single-transaction --master-data=1 --gtid --routines \\
    --events > /shared/seed.sql
```

On `db2`: `mariadb < /shared/seed.sql` (it sets `gtid_slave_pos`; without `--flush-privileges`, run `FLUSH
PRIVILEGES` after it, or the first replicated statement about an account stops the replication), then:

```sql
{change}
SHOW REPLICA STATUS\\G
```

`Slave_IO_Running: Yes`, `Slave_SQL_Running: Yes`, `Using_Gtid: Slave_Pos`. After a restart of db1 the
replica reconnects within 60 s: an evaluation in between finds the replication stopped.
""").format(db1_cnf=ns.sol_replication_db1_cnf().rstrip(), db2_cnf=ns.sol_replication_db2_cnf().rstrip(),
            repl=ns.sol_repl_sql().rstrip(), change=ns.sol_change_master_sql().rstrip())),
        )
        mariadb2 = unit_state(db2_units, "mariadb")
        v2 = parse_variables(db2.get("vars"))
        up2 = bool(v2)
        repl = parse_privileges(db1, "repl")
        repl_granted = set()
        for host_privileges in repl.global_privileges.values():
            repl_granted |= host_privileges - {"USAGE"}
        replicating = (replica.io_running and replica.sql_running
                       and replica.source_host in (D1, "db1", f"db1.{DOMAIN}"))
        self.add_grade_element(title=no_tr("db2_service"), max_grade=2, grade_part=part8,
                               grade=2 * int(mariadb2.active and mariadb2.enabled and up2),
                               description=tr("db2 repaired: MariaDB runs and starts at boot"))
        self.add_grade_element(title=no_tr("replication_ids"), max_grade=1, grade_part=part8,
                               grade=int(up1 and up2 and variable_on(v1, "log_bin") and v1.get("server_id") == "1"
                                         and v2.get("server_id") == "2"),
                               description=tr("server_id 1 and 2, the binary log on db1"))
        self.add_grade_element(title=no_tr("replication_account"), max_grade=2, grade_part=part8,
                               grade=2 * int(bool(repl.hosts) and set(repl.hosts) <= {D2, "db2", f"db2.{DOMAIN}"}
                                             and "REPLICATION SLAVE" in repl_granted
                                             and repl_granted <= REPL_ALLOWED
                                             and not any(repl.schema_privileges.values())
                                             and not repl.grantable),
                               description=tr("repl: the replication privilege only, from db2 only"))
        self.add_grade_element(title=no_tr("replication_running"), max_grade=2, grade_part=part8,
                               grade=2 * int(replicating),
                               description=tr("db2 replicates db1: both threads running"))
        self.add_grade_element(title=no_tr("replication_gtid"), max_grade=1, grade_part=part8,
                               grade=int(replicating and replica.using_gtid in ("Slave_Pos", "Current_Pos")),
                               description=tr("the replication uses the GTIDs"))
        self.add_grade_element(title=no_tr("replication_copy"), max_grade=1, grade_part=part8,
                               grade=int(parse_digest(db2.get("history")) == tuple(d.history_digest)),
                               description=tr("the data of db1 on db2"))
        self.add_grade_element(title=no_tr("replication_heartbeat"), max_grade=2, grade_part=part8,
                               grade=2 * int(bool(nonce) and beats.ok and nonce in beats.column(0)),
                               description=tr("a row written on db1 arrives on db2"))
        self.add_grade_element(title=no_tr("replica_read_only"), max_grade=1, grade_part=part8,
                               grade=int(up2 and variable_on(v2, "read_only") and option_true(db2_defaults, "read_only")),
                               description=tr("db2 read-only, in an option file"))

        # -- part 9 ---------------------------------------------------------------
        part9 = self.add_grade_part(no_tr("part9"), tr("Part 9 — Slow queries and indexes"))
        q9_answers = {"p9_count": str(d.slow_count), "p9_type": "ALL"}
        q9 = self.question_form(
            section=self.section(0),
            title=tr("Slow queries and indexes"),
            hash="63990e2896ec24d6",
            description=tr("""
Section @@ref:performance@@. The developers complain about slow pages. `{log}` on `db1` is yesterday's
slow query log (database `history`).

1. Summarize it with `mariadb-dumpslow`.
2. Add the indexes that let three of its four queries use an index (`EXPLAIN`): the orders of one
   customer since a date (one index for both conditions), a customer by its email (an email belongs to one
   customer only: let the index enforce it), the sales lines of one book. Leave the fourth one, the count of
   the orders of a status, as it is.
""").format(log=SLOW_EXTRACT)
            + hint(tr("""
**Hint 1.** Section @@ref:performance@@: the options of `mariadb-dumpslow`, the columns of `EXPLAIN`,
and the list about the composite and unique indexes.
"""))
            + hint(tr("""
**Hint 2.**

- `mariadb-dumpslow` replaces the numbers by `N` and the texts by `'S'`: put a real value back before
  `EXPLAIN`, in the database `history`.
- Two indexes of one column are not one index of two columns: `EXPLAIN` shows only one of them in `key`,
  and `Using filesort` stays in `Extra`.
- The order of the columns matters: with the date first, `EXPLAIN` names the index in `possible_keys`
  but `key` stays `NULL`. The column compared with `=` comes first.
- An ordinary index on the email would be used too, but would accept the same email twice.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `db1`, `mariadb-dumpslow -s t {log}`, then in `mariadb history`, before and after the
indexes:

```sql
EXPLAIN SELECT id, ordered_at, status FROM orders
  WHERE customer_id = 1 AND ordered_at >= '{since}' ORDER BY ordered_at;
```

The three indexes:

```sql
{sql}```
""").format(log=SLOW_EXTRACT, sql=ns.sol_indexes_sql(), since=d.explain["since"]), level=3)
            + instructor(tr("""
**Solution.** `mariadb-dumpslow -s t {log}`: the orders query comes first (Count: {count}), then the
sales lines, the customers and the count by status (3 times, no index asked). Before the indexes, `EXPLAIN`
gives `type: ALL` (every row read). In `history`:

```sql
{sql}
```

Then `EXPLAIN SELECT id, ordered_at, status FROM orders WHERE customer_id = {cid} AND ordered_at >=
'{since}' ORDER BY ordered_at;` shows `range` on `idx_customer_date`, the email query `const`, the book
query `ref`.
""").format(log=SLOW_EXTRACT, count=d.slow_count, sql=ns.sol_indexes_sql().rstrip(),
            cid=d.explain["customer_id"], since=d.explain["since"]))
            + tr("""
**Questions.** Sorted by total time (`mariadb-dumpslow -s t`), how many times does the first query appear
(`Count`)? @@{{p9_count:[0-9]+}}@@

Before your indexes, which access type does `EXPLAIN` show for the table `orders` of that query?
@@{{p9_type:>{choices}}}@@
""").format(choices=_choices(P9_CHOICES))
            + hint(tr("""
**Hint 1.** The count is the first number of the first group that `mariadb-dumpslow -s t` prints
(without `-s t` the groups are sorted by average time). The access type is the column `type` of
`EXPLAIN`, before your index on `orders`; too late, drop this index
(`ALTER TABLE orders DROP INDEX ...`), read the column, and add it again.
""")),
            cheat_answers={"final": q9_answers, "solve_part9": q9_answers},
        )
        hidx = parse_indexes(db1.get("history_indexes"))

        def index_of(table, rows_name):
            row = explain_row(parse_explain(db1.get(rows_name)), table)
            if row is None or not row.uses_index:
                return row, None
            return row, hidx.get((table, row.key))

        o_row, o_index = index_of("orders", "explain_orders")
        c_row, c_index = index_of("customers", "explain_customers")
        b_row, b_index = index_of("order_items", "explain_items")
        self.add_grade_element(title=no_tr("index_orders_customer"), max_grade=2, grade_part=part9,
                               grade=2 * int(o_index is not None and o_index.columns[:1] == ["customer_id"]),
                               description=tr("the orders of a customer through an index"))
        self.add_grade_element(title=no_tr("index_orders_composite"), max_grade=1, grade_part=part9,
                               grade=int(o_index is not None and o_index.columns[:2] == ["customer_id", "ordered_at"]),
                               description=tr("one index (customer_id, ordered_at) for both conditions"))
        self.add_grade_element(title=no_tr("index_customers_email"), max_grade=2, grade_part=part9,
                               grade=2 * int(c_index is not None and c_index.unique and c_index.columns == ["email"]
                                             and c_row.type == "const"),
                               description=tr("a customer by its email through a unique index"))
        self.add_grade_element(title=no_tr("index_items_book"), max_grade=2, grade_part=part9,
                               grade=2 * int(b_index is not None and b_index.columns[:1] == ["book_id"]),
                               description=tr("the lines of a book through an index"))
        self.add_grade_element(title=no_tr("answer_p9_count"), max_grade=1, grade_part=part9,
                               grade=int(_same_number(q9.get("p9_count"), str(d.slow_count))),
                               description=tr("the count of the slowest query in total"))
        self.add_grade_element(title=no_tr("answer_p9_type"), max_grade=1, grade_part=part9,
                               grade=int((q9.get("p9_type") or "").strip() == "ALL"),
                               description=tr("the access type without index"))

        # -- bonus TLS --------------------------------------------------------------
        bonus_tls = self.add_grade_part(no_tr("bonus_tls"), tr("Bonus — Encrypted connections with the company certificate"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: encrypted connections with the company certificate"),
            hash="605e153a8cd4855e",
            description=tr("""
Section @@ref:tls@@. `{ssl}/` on `db1` holds a certificate for `db1.{domain}` signed by the company CA, its
key and the CA (`{ca}` on `admin`). db1 must accept network connections (part 5, first step).

1. Make MariaDB on `db1` use this certificate.
2. Create the account `auditor` usable from `admin` only, password `{pw}`, which may read `history` and must
   use TLS.

From `admin`, `mariadb -h db1.{domain} -u auditor -p --ssl-ca={ca} --ssl-verify-server-cert` must work, and
the same with `--skip-ssl` must be refused.
""").format(ssl=SSL_DIR, domain=DOMAIN, ca=CA_CLIENT, pw=pw["auditor"])
            + hint(tr("""
**Hint 1.** Section @@ref:tls@@: the three options of the server, who must be able to read the key, the
command of the client, and the clause that makes an account require TLS.
"""))
            + hint(tr("""
**Hint 2.**

- `ls -l {ssl}`: the server does not run as root. If it no longer starts, `journalctl -u mariadb` says
  `SSL error: Unable to get private key`.
- `TLS/SSL error: self-signed certificate` on `admin`: the server still uses the certificate it made
  itself; the options are not read, or it was not restarted.
- `Hostname verification failed`: the certificate is for `db1.{domain}`, type this name after `-h`, not
  `db1`.
- If `--skip-ssl` lets you in, the account does not require TLS: an encrypted connection was only
  possible.
""").format(ssl=SSL_DIR, domain=DOMAIN), level=2)
            + hint(tr("""
**Hint 3.** On `db1`, `chown mysql:mysql {ssl}/db1.key`, then the file `{confdir}/63-tls.cnf`:

```ini
{cnf}```

then `systemctl restart mariadb`, and in `mariadb`:

```sql
{sql}```
""").format(ssl=SSL_DIR, cnf=ns.sol_tls_cnf(), sql=ns.sol_tls_sql(), confdir=CONF_DIR), level=3)
            + instructor(tr("""
**Solution.** The key belongs to root (mode 600): the user `mysql` cannot read it and the server would stop
(`SSL error: Unable to get private key`): `chown mysql:mysql {ssl}/db1.key`. Then:

```ini
{cnf}
```

`systemctl restart mariadb`, and:

```sql
{sql}
```

Without the company certificate the server's own certificate fails the check of `--ssl-verify-server-cert`
(`ERROR 2026 (HY000): TLS/SSL error: self-signed certificate`); with `--skip-ssl` the account gets `ERROR
1045`.
""").format(ssl=SSL_DIR, cnf=ns.sol_tls_cnf().rstrip(), sql=ns.sol_tls_sql().rstrip())),
        )
        tls_verified = tls_ok.ok and tls_ok.first().startswith("TLS")
        self.add_grade_element(title=no_tr("tls_verified"), max_grade=2, grade_part=bonus_tls, bonus=True,
                               grade=2 * int(tls_verified),
                               description=tr("auditor connects with the certificate checked by its name"))
        self.add_grade_element(title=no_tr("tls_required"), max_grade=2, grade_part=bonus_tls, bonus=True,
                               grade=2 * int(tls_verified and 1045 in tls_plain.errors),
                               description=tr("auditor is refused without TLS"))

        # -- bonus recovery -------------------------------------------------------------
        bonus_pitr = self.add_grade_part(no_tr("bonus_pitr"), tr("Bonus — Recovery without losing the later transactions"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: recovery without losing the later transactions"),
            hash="dfec0a344838f438",
            description=tr("""
Section @@ref:binlog@@. In part 7 the transactions committed after the faulty one were lost too. Replay them
as well: in the end `warehouse` must hold every transaction of the binary log but the faulty one (the new
items, their deliveries and the new prices included).
""")
            + hint(tr("""
**Hint 1.** The fourth step of the point-in-time recovery in section @@ref:binlog@@, with the option
`--start-position`.
"""))
            + hint(tr("""
**Hint 2.**

- Same binary log file as in part 7, but the position that **follows** the `COMMIT` of the faulty
  transaction: the one of the next `GTID` line. No `--stop-position`: the replay goes to the end of the
  file.
- Replay this end only once: a second time, the new items already exist (`Duplicate entry`). If in
  doubt, start again from the backup and do both replays one after the other.
- Check: `SELECT COUNT(*) FROM items;` gives more items than the backup had, and their deliveries are
  the last lines of `movements`.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `stock`, after the recovery of part 7, with the same `FILE`:

```
mariadb-binlog {dir}/FILE | grep -A6 'DELETE FROM movements'
```

`RESUME` is the number of the `# at` line that comes after `COMMIT`. Then:

```
mariadb-binlog --start-position=RESUME {dir}/FILE | mariadb
```
""").format(dir=BINLOG_DIR), level=3)
            + instructor(tr("""
**Solution.** After the recovery of part 7, resume the replay at the position of the GTID event that follows
the faulty transaction (the end of its `COMMIT`):

```sh
{pitr}
```
""").format(pitr=ns.sol_pitr_text(True).rstrip())),
        )
        self.add_grade_element(title=no_tr("pitr_complete"), max_grade=4, grade_part=bonus_pitr, bonus=True,
                               grade=4 * int(parse_digest(stock.get("items_complete")) == tuple(w["items_complete"])
                                             and parse_digest(stock.get("movements_complete"))
                                             == tuple(w["movements_complete"])),
                               description=tr("every transaction but the faulty one"))


# The French of the texts, keyed by their English literal (the texts written on the machines stay
# English).
_TRANSLATIONS = {'fr': {
    'MariaDB administration: configuration, security, SQL, backups, replication and performance':
        'Administration de MariaDB : configuration, sécurité, SQL, sauvegardes, réplication et performances',
    """**Contents**
""":
        """**Sommaire**
""",
    'MariaDB in a nutshell':
        'MariaDB en bref',
    """
MariaDB is a relational database server, a fork of MySQL (same protocol, same client commands, mostly the
same SQL). Debian 13 ships MariaDB **11.8**, a long-term support release.

| piece | Debian 13 |
|---|---|
| server | `mariadbd`, unit `mariadb` (`systemctl status mariadb`), runs as the system user `mysql` |
| client | `mariadb` (also named `mysql`); `mariadb-dump`, `mariadb-binlog`, `mariadb-admin`, `mariadb-backup` |
| local connection | unix socket `/run/mysqld/mysqld.sock` |
| network connection | TCP port 3306 |
| data | `/var/lib/mysql` (one directory per database, the InnoDB files, the binary logs if enabled) |
| configuration | `/etc/mysql/my.cnf`, which includes `/etc/mysql/conf.d/` and `/etc/mysql/mariadb.conf.d/` |
| logs | the journal: `journalctl -u mariadb` |

A server holds **databases** (also called *schemas*), each holding **tables**. Every table has a **storage
engine**: InnoDB, the default, offers transactions, row locks, foreign keys and crash recovery; Aria and
MyISAM have none of these and are used for a few system tables only.

**Logging in.** As the system user root, `mariadb` connects through the socket as the MariaDB account
`root@localhost` without a password (authentication `unix_socket`: the server trusts the identity of the
process). From another machine: `mariadb -h <server> -u <account> -p [<database>]` (`-p` alone asks the
password). In the client, `\\s` shows the connection (server version, TLS), `\\G` instead of `;` prints the
rows vertically, `\\q` quits. From a script: `mariadb -N -B -e 'SELECT ...'` prints raw rows.
""":
        """
MariaDB est un serveur de bases de données relationnelles, un fork de MySQL (même protocole, mêmes commandes
clientes, presque le même SQL). Debian 13 fournit MariaDB **11.8**, une version à support long terme.

| élément | Debian 13 |
|---|---|
| serveur | `mariadbd`, unité `mariadb` (`systemctl status mariadb`), tourne sous l'utilisateur système `mysql` |
| client | `mariadb` (aussi nommé `mysql`) ; `mariadb-dump`, `mariadb-binlog`, `mariadb-admin`, `mariadb-backup` |
| connexion locale | socket unix `/run/mysqld/mysqld.sock` |
| connexion réseau | port TCP 3306 |
| données | `/var/lib/mysql` (un répertoire par base, les fichiers InnoDB, les journaux binaires s'ils sont activés) |
| configuration | `/etc/mysql/my.cnf`, qui inclut `/etc/mysql/conf.d/` et `/etc/mysql/mariadb.conf.d/` |
| journaux | le journal système : `journalctl -u mariadb` |

Un serveur contient des **bases de données** (aussi appelées *schémas*), qui contiennent chacune des
**tables**. Chaque table a un **moteur de stockage** : InnoDB, celui par défaut, offre les transactions, le
verrouillage par ligne, les clés étrangères et la reprise après un arrêt brutal ; Aria et MyISAM n'ont rien
de tout cela et ne servent qu'à quelques tables système.

**Se connecter.** En tant qu'utilisateur système root, `mariadb` se connecte par la socket sous le compte
MariaDB `root@localhost` sans mot de passe (authentification `unix_socket` : le serveur fait confiance à
l'identité du processus). Depuis une autre machine : `mariadb -h <serveur> -u <compte> -p [<base>]` (`-p`
seul demande le mot de passe). Dans le client, `\\s` affiche la connexion (version du serveur, TLS), `\\G` à
la place de `;` affiche les lignes verticalement, `\\q` quitte. Depuis un script : `mariadb -N -B -e 'SELECT
...'` affiche les lignes brutes.
""",
    'Option files and server variables':
        "Fichiers d'options et variables du serveur",
    """
**Option files.** The server reads its options from groups of the option files: `[mariadbd]`, `[mysqld]`,
`[server]`, `[mariadb]` (and `[mariadb-11.8]`); the clients read `[client]`, `[mariadb-client]`, and a
program reads its own group (`[mariadb-dump]`). On Debian, `my.cnf` includes every `*.cnf` file of
`/etc/mysql/mariadb.conf.d/` in **alphabetical order**, and an option read later wins: put your own
settings in a file of your own sorted after Debian's (`60-libris.cnf` after `50-server.cnf`) rather than
editing the packaged files.

```ini
# /etc/mysql/mariadb.conf.d/60-example.cnf
[mariadbd]
max_connections = 300
max_allowed_packet = 64M
```

Dashes and underscores are the same in option names (`max-connections` = `max_connections`); sizes take
`K`, `M`, `G`; a boolean option alone means on (`skip_name_resolve`). An unknown option stops the server at
startup (`[ERROR] mariadbd: unknown variable ...`), unless it is written `loose-<name>` (ignored when
unknown, useful for the options of a plugin that may not be loaded).

What the server will read: `my_print_defaults --mysqld` (one option per line) or
`mariadbd --print-defaults`.

**Variables.** Each option becomes a server variable:

```sql
SHOW GLOBAL VARIABLES LIKE 'max_conn%';
SELECT @@max_connections, @@datadir;
SET GLOBAL max_connections = 300;     -- now, until the next restart only
SHOW GLOBAL STATUS LIKE 'Threads_connected';
```

`SET GLOBAL` changes a dynamic variable at once but **is lost at the next restart**: a setting is done when
it is in an option file *and* active (restart, or `SET GLOBAL` as well). Some variables can only be changed
by a restart.

| variable | role | default |
|---|---|---|
| `bind_address` | addresses the server listens on | `127.0.0.1` on Debian |
| `port` | TCP port | 3306 |
| `max_connections` | simultaneous client connections | see `SELECT @@max_connections` |
| `max_allowed_packet` | largest query or row exchanged | 16M |
| `innodb_buffer_pool_size` | cache of the InnoDB data and indexes: the main memory setting (50 to 70 % of the memory of a dedicated server) | 128M |
| `slow_query_log`, `slow_query_log_file`, `long_query_time` | log the queries slower than `long_query_time` seconds into the file | off, `<host>-slow.log` in the data directory, 10 |
| `skip_name_resolve` | do not resolve the address of a client into a name | off |
| `character_set_server`, `collation_server` | defaults of the new databases | `utf8mb4`, `utf8mb4_uca1400_ai_ci` |
| `log_bin`, `server_id`, `read_only` | binary log, identity in a replication, read-only server | section @@ref:binlog@@ and @@ref:replication@@ |

On Debian 13, `/var/log/mysql` does not exist: a log file there needs the directory, owned by `mysql`
(`install -d -o mysql -g adm /var/log/mysql`). A server that cannot open its slow query log starts all the
same, without this log (`journalctl -u mariadb` says why).
""":
        """
**Fichiers d'options.** Le serveur lit ses options dans des groupes des fichiers d'options : `[mariadbd]`,
`[mysqld]`, `[server]`, `[mariadb]` (et `[mariadb-11.8]`) ; les clients lisent `[client]`,
`[mariadb-client]`, et un programme lit son propre groupe (`[mariadb-dump]`). Sur Debian, `my.cnf` inclut
tous les fichiers `*.cnf` de `/etc/mysql/mariadb.conf.d/` par **ordre alphabétique**, et une option lue plus
tard l'emporte : mettez vos réglages dans un fichier à vous, trié après ceux de Debian (`60-libris.cnf` après
`50-server.cnf`), plutôt que de modifier les fichiers du paquet.

```ini
# /etc/mysql/mariadb.conf.d/60-exemple.cnf
[mariadbd]
max_connections = 300
max_allowed_packet = 64M
```

Tirets et soulignés sont équivalents dans les noms d'options (`max-connections` = `max_connections`) ; les
tailles acceptent `K`, `M`, `G` ; une option booléenne seule vaut « activée » (`skip_name_resolve`). Une
option inconnue arrête le serveur au démarrage (`[ERROR] mariadbd: unknown variable ...`), sauf si elle est
écrite `loose-<nom>` (ignorée si inconnue, utile pour les options d'un plugin qui peut ne pas être chargé).

Ce que le serveur lira : `my_print_defaults --mysqld` (une option par ligne) ou
`mariadbd --print-defaults`.

**Variables.** Chaque option devient une variable du serveur :

```sql
SHOW GLOBAL VARIABLES LIKE 'max_conn%';
SELECT @@max_connections, @@datadir;
SET GLOBAL max_connections = 300;     -- tout de suite, jusqu'au prochain redémarrage seulement
SHOW GLOBAL STATUS LIKE 'Threads_connected';
```

`SET GLOBAL` change une variable dynamique immédiatement mais **est perdu au prochain redémarrage** : un
réglage est fait quand il est dans un fichier d'options *et* actif (redémarrage, ou `SET GLOBAL` en plus).
Certaines variables ne changent qu'avec un redémarrage.

| variable | rôle | défaut |
|---|---|---|
| `bind_address` | adresses sur lesquelles le serveur écoute | `127.0.0.1` sur Debian |
| `port` | port TCP | 3306 |
| `max_connections` | connexions clientes simultanées | voir `SELECT @@max_connections` |
| `max_allowed_packet` | plus grande requête ou ligne échangée | 16M |
| `innodb_buffer_pool_size` | cache des données et index InnoDB : le principal réglage mémoire (50 à 70 % de la mémoire d'un serveur dédié) | 128M |
| `slow_query_log`, `slow_query_log_file`, `long_query_time` | journaliser dans le fichier les requêtes plus lentes que `long_query_time` secondes | désactivé, `<hôte>-slow.log` dans le répertoire des données, 10 |
| `skip_name_resolve` | ne pas résoudre l'adresse d'un client en nom | désactivé |
| `character_set_server`, `collation_server` | valeurs par défaut des nouvelles bases | `utf8mb4`, `utf8mb4_uca1400_ai_ci` |
| `log_bin`, `server_id`, `read_only` | journal binaire, identité dans une réplication, serveur en lecture seule | sections @@ref:binlog@@ et @@ref:replication@@ |

Sur Debian 13, `/var/log/mysql` n'existe pas : un fichier de journal à cet endroit demande le répertoire,
appartenant à `mysql` (`install -d -o mysql -g adm /var/log/mysql`). Un serveur qui ne peut pas ouvrir son
journal des requêtes lentes démarre quand même, sans ce journal (`journalctl -u mariadb` dit pourquoi).
""",
    'Accounts and authentication':
        'Comptes et authentification',
    """
**An account is `'user'@'host'`.** `'shop'@'192.0.2.20'` and `'shop'@'%'` are two different accounts,
each with its own password and privileges. The host part is an address, an address pattern
(`'192.0.2.%'`), a name, `localhost` (the unix socket) or `%` (anywhere). When several accounts match a
client, the server takes the most specific host first. An empty user name `''` is an **anonymous**
account: anyone coming from its host logs in with any user name.

```sql
SELECT user, host FROM mysql.user;                       -- a view of mysql.global_priv
CREATE USER 'shop'@'192.0.2.20' IDENTIFIED BY 'S3cret-pass';
ALTER USER 'shop'@'192.0.2.20' IDENTIFIED BY 'N3w-pass.x';
ALTER USER 'old'@'%' ACCOUNT LOCK;
RENAME USER 'a'@'%' TO 'a'@'192.0.2.20';
DROP USER IF EXISTS ''@'localhost', 'old'@'%';
```

**Authentication plugins.** `mysql_native_password` (a password hash), `ed25519` (a stronger password
scheme), `unix_socket` (the system user of the client process, local connections only). An account may
accept several: Debian creates `root@localhost` with `IDENTIFIED VIA mysql_native_password USING 'invalid'
OR unix_socket`: no password works, only the system user root through the socket. An account created
without `IDENTIFIED BY` has **no password**: anyone may use it.

**Securing a fresh or inherited server** (`mariadb-secure-installation` asks these questions; by hand):

- no anonymous account (`DROP USER ''@'localhost', ''@'<host>'`);
- no `root` reachable from the network: only `root@localhost` through the socket;
- no `test` database: old installations created it with privileges for everyone on `test` and
  `test\\_%` (`SELECT user, host, db FROM mysql.db`);
- no account without a password, no forgotten account with `ALL PRIVILEGES ON *.*`;
- then check again `SELECT user, host FROM mysql.user` and `SHOW DATABASES`.

**Password policy.** Plugins check every new password: `simple_password_check` (length and kinds of
characters: `simple_password_check_minimal_length` (8), `..._digits`, `..._letters_same_case`,
`..._other_characters`), `password_reuse_check`. A plugin is loaded:

- at runtime with `INSTALL SONAME 'simple_password_check';`, recorded in `mysql.plugin` and loaded again
  at every start;
- or by the option files: `plugin_load_add = simple_password_check`.

Its variables are options like the others (`simple_password_check_minimal_length = 12` in an option file;
`loose-` in front if the plugin might not be loaded). Check: `SELECT PLUGIN_NAME, PLUGIN_STATUS FROM
information_schema.PLUGINS WHERE PLUGIN_NAME LIKE 'simple%';`.
""":
        """
**Un compte est `'utilisateur'@'hôte'`.** `'shop'@'192.0.2.20'` et `'shop'@'%'` sont deux comptes
différents, chacun avec son mot de passe et ses privilèges. La partie hôte est une adresse, un motif
d'adresses (`'192.0.2.%'`), un nom, `localhost` (la socket unix) ou `%` (n'importe où). Quand plusieurs
comptes correspondent à un client, le serveur prend d'abord l'hôte le plus précis. Un nom d'utilisateur vide
`''` est un compte **anonyme** : quiconque vient de son hôte se connecte avec n'importe quel nom.

```sql
SELECT user, host FROM mysql.user;                       -- une vue de mysql.global_priv
CREATE USER 'shop'@'192.0.2.20' IDENTIFIED BY 'S3cret-pass';
ALTER USER 'shop'@'192.0.2.20' IDENTIFIED BY 'N3w-pass.x';
ALTER USER 'old'@'%' ACCOUNT LOCK;
RENAME USER 'a'@'%' TO 'a'@'192.0.2.20';
DROP USER IF EXISTS ''@'localhost', 'old'@'%';
```

**Plugins d'authentification.** `mysql_native_password` (une empreinte du mot de passe), `ed25519` (un
schéma de mot de passe plus robuste), `unix_socket` (l'utilisateur système du processus client, connexions
locales seulement). Un compte peut en accepter plusieurs : Debian crée `root@localhost` avec `IDENTIFIED VIA
mysql_native_password USING 'invalid' OR unix_socket` : aucun mot de passe ne marche, seul l'utilisateur
système root passe, par la socket. Un compte créé sans `IDENTIFIED BY` n'a **aucun mot de passe** : tout le
monde peut l'utiliser.

**Sécuriser un serveur neuf ou hérité** (`mariadb-secure-installation` pose ces questions ; à la main) :

- aucun compte anonyme (`DROP USER ''@'localhost', ''@'<hôte>'`) ;
- aucun `root` joignable par le réseau : seulement `root@localhost` par la socket ;
- pas de base `test` : les anciennes installations la créaient avec des privilèges pour tout le monde sur
  `test` et `test\\_%` (`SELECT user, host, db FROM mysql.db`) ;
- aucun compte sans mot de passe, aucun compte oublié avec `ALL PRIVILEGES ON *.*` ;
- puis vérifier à nouveau `SELECT user, host FROM mysql.user` et `SHOW DATABASES`.

**Politique de mots de passe.** Des plugins vérifient chaque nouveau mot de passe : `simple_password_check`
(longueur et sortes de caractères : `simple_password_check_minimal_length` (8), `..._digits`,
`..._letters_same_case`, `..._other_characters`), `password_reuse_check`. Un plugin est chargé :

- à chaud avec `INSTALL SONAME 'simple_password_check';`, enregistré dans `mysql.plugin` et rechargé à
  chaque démarrage ;
- ou par les fichiers d'options : `plugin_load_add = simple_password_check`.

Ses variables sont des options comme les autres (`simple_password_check_minimal_length = 12` dans un fichier
d'options ; `loose-` devant si le plugin risque de ne pas être chargé). Vérifier : `SELECT PLUGIN_NAME,
PLUGIN_STATUS FROM information_schema.PLUGINS WHERE PLUGIN_NAME LIKE 'simple%';`.
""",
    'Databases, types and constraints':
        'Bases, types et contraintes',
    """
```sql
CREATE DATABASE shop CHARACTER SET utf8mb4;      -- the collation: the server's default
USE shop;
SHOW TABLES; DESCRIBE orders; SHOW CREATE TABLE orders\\G
```

**Character sets.** `utf8mb4` is the real UTF-8 (1 to 4 bytes per character). `utf8` (an alias of
`utf8mb3`) stores 3 bytes at most and **refuses emoji** and other characters beyond the first 65536 code
points; `latin1` stores Western European letters only. The collation decides comparisons and sorting
(`utf8mb4_uca1400_ai_ci`: Unicode 14, accent and case insensitive).

**Data types.**

| type | for |
|---|---|
| `INT UNSIGNED`, `SMALLINT UNSIGNED`, `BIGINT` | integers (`UNSIGNED`: no negative values, twice the range) |
| `DECIMAL(6,2)` | exact decimal numbers: 6 digits, 2 after the point (money: never `FLOAT`) |
| `CHAR(13)`, `VARCHAR(200)` | fixed / variable length text (length in characters) |
| `TEXT`, `BLOB` | long texts, binary data |
| `DATE`, `DATETIME`, `TIMESTAMP` | a date, a date and time, a point in time converted with the time zone |
| `ENUM('a','b')` | one value of a list |

**Constraints.**

```sql
CREATE TABLE books (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  isbn CHAR(13) NOT NULL UNIQUE,
  title VARCHAR(200) NOT NULL,
  author_id INT UNSIGNED NOT NULL,
  price DECIMAL(6,2) NOT NULL CHECK (price >= 0),
  stock INT UNSIGNED NOT NULL DEFAULT 0,
  CONSTRAINT fk_books_author FOREIGN KEY (author_id) REFERENCES authors (id) ON DELETE RESTRICT
) ENGINE=InnoDB;
```

- `PRIMARY KEY`: unique, not null, one per table; it may hold several columns: `PRIMARY KEY (a, b)`;
- `AUTO_INCREMENT`: the next number when none is given (an explicit id is kept);
- `NOT NULL`, `DEFAULT`, `UNIQUE`, `CHECK (expression)` (enforced since MariaDB 10.2);
- `FOREIGN KEY (col) REFERENCES parent (col)`: a row may only reference an existing parent row. What
  happens to the children when the parent is deleted: `ON DELETE RESTRICT` (or `NO ACTION`, the default:
  the delete is refused), `ON DELETE CASCADE` (the children are deleted too), `ON DELETE SET NULL`. Both
  columns have the same type; InnoDB indexes the child column.

Change a table: `ALTER TABLE t ADD COLUMN ...`, `MODIFY ...`, `ADD CONSTRAINT ...`, `DROP FOREIGN KEY ...`.
The description of everything is in `information_schema`: `TABLES`, `COLUMNS`, `STATISTICS` (indexes),
`KEY_COLUMN_USAGE` and `REFERENTIAL_CONSTRAINTS` (foreign keys), `CHECK_CONSTRAINTS`.
""":
        """
```sql
CREATE DATABASE shop CHARACTER SET utf8mb4;      -- la collation : celle par défaut du serveur
USE shop;
SHOW TABLES; DESCRIBE orders; SHOW CREATE TABLE orders\\G
```

**Jeux de caractères.** `utf8mb4` est le vrai UTF-8 (1 à 4 octets par caractère). `utf8` (un alias de
`utf8mb3`) stocke 3 octets au plus et **refuse les emoji** et les autres caractères au-delà des 65536
premiers points de code ; `latin1` ne stocke que les lettres d'Europe de l'Ouest. La collation décide des
comparaisons et du tri (`utf8mb4_uca1400_ai_ci` : Unicode 14, insensible aux accents et à la casse).

**Types de données.**

| type | pour |
|---|---|
| `INT UNSIGNED`, `SMALLINT UNSIGNED`, `BIGINT` | entiers (`UNSIGNED` : pas de valeurs négatives, une plage deux fois plus grande) |
| `DECIMAL(6,2)` | nombres décimaux exacts : 6 chiffres, dont 2 après la virgule (l'argent : jamais `FLOAT`) |
| `CHAR(13)`, `VARCHAR(200)` | texte de longueur fixe / variable (longueur en caractères) |
| `TEXT`, `BLOB` | textes longs, données binaires |
| `DATE`, `DATETIME`, `TIMESTAMP` | une date, une date et une heure, un instant converti selon le fuseau horaire |
| `ENUM('a','b')` | une valeur d'une liste |

**Contraintes.**

```sql
CREATE TABLE books (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  isbn CHAR(13) NOT NULL UNIQUE,
  title VARCHAR(200) NOT NULL,
  author_id INT UNSIGNED NOT NULL,
  price DECIMAL(6,2) NOT NULL CHECK (price >= 0),
  stock INT UNSIGNED NOT NULL DEFAULT 0,
  CONSTRAINT fk_books_author FOREIGN KEY (author_id) REFERENCES authors (id) ON DELETE RESTRICT
) ENGINE=InnoDB;
```

- `PRIMARY KEY` : unique, non nulle, une par table ; elle peut porter sur plusieurs colonnes :
  `PRIMARY KEY (a, b)` ;
- `AUTO_INCREMENT` : le numéro suivant quand aucun n'est donné (un id explicite est conservé) ;
- `NOT NULL`, `DEFAULT`, `UNIQUE`, `CHECK (expression)` (appliquée depuis MariaDB 10.2) ;
- `FOREIGN KEY (col) REFERENCES parent (col)` : une ligne ne peut référencer qu'une ligne parente
  existante. Ce qu'il advient des enfants quand le parent est supprimé : `ON DELETE RESTRICT` (ou
  `NO ACTION`, le défaut : la suppression est refusée), `ON DELETE CASCADE` (les enfants sont supprimés
  aussi), `ON DELETE SET NULL`. Les deux colonnes ont le même type ; InnoDB indexe la colonne enfant.

Modifier une table : `ALTER TABLE t ADD COLUMN ...`, `MODIFY ...`, `ADD CONSTRAINT ...`,
`DROP FOREIGN KEY ...`. La description de tout est dans `information_schema` : `TABLES`, `COLUMNS`,
`STATISTICS` (index), `KEY_COLUMN_USAGE` et `REFERENTIAL_CONSTRAINTS` (clés étrangères), `CHECK_CONSTRAINTS`.
""",
    'Loading and querying data':
        'Charger et interroger des données',
    """
**Loading a CSV file.** `LOAD DATA INFILE` makes the **server** read a file of its own machine (as the
user `mysql`, limited by `secure_file_priv`); `LOAD DATA LOCAL INFILE` makes the **client** read the file
and send it (allowed by the server's `local_infile`, on by default):

```sql
LOAD DATA LOCAL INFILE '/root/export/books.csv' INTO TABLE books
  CHARACTER SET utf8mb4
  FIELDS TERMINATED BY ',' OPTIONALLY ENCLOSED BY '"'
  LINES TERMINATED BY '\\n'
  IGNORE 1 LINES;                -- the header
SHOW WARNINGS;
```

`\\N` in a field is NULL. With foreign keys, load the parents before the children (or
`SET foreign_key_checks = 0;` for the session, at your own risk). `mariadb shop < file.sql` runs an SQL file.

**Querying.**

```sql
SELECT c.city, COUNT(DISTINCT o.customer_id) AS buyers, SUM(i.quantity * i.unit_price) AS revenue
FROM orders o
JOIN customers c ON c.id = o.customer_id
JOIN order_items i ON i.order_id = o.id
WHERE o.status IN ('paid', 'shipped')
  AND o.ordered_at >= '2025-03-01' AND o.ordered_at < '2025-04-01'
GROUP BY c.city
HAVING COUNT(*) >= 10
ORDER BY revenue DESC
LIMIT 5;
```

- `JOIN ... ON` keeps the matching pairs; `LEFT JOIN` keeps every row of the left table, with NULL
  columns when nothing matches (`WHERE right.id IS NULL`: the rows without match; or `NOT EXISTS`);
- aggregates `COUNT(*)`, `COUNT(DISTINCT x)`, `SUM`, `AVG`, `MIN`, `MAX` with `GROUP BY`; `HAVING` filters
  the groups, `WHERE` the rows before grouping;
- dates: `YEAR(d)`, `MONTH(d)`, `DATE(d)`; a half-open range (`>= start AND < end`) is exact and can use an
  index;
- `INSERT`, `UPDATE ... WHERE`, `DELETE ... WHERE` (without `WHERE`: every row).

**Views.** A stored query, read like a table:

```sql
CREATE OR REPLACE VIEW city_sales AS
  SELECT c.city AS city, SUM(i.quantity * i.unit_price) AS revenue
  FROM ... GROUP BY c.city;
SELECT * FROM city_sales WHERE revenue > 1000;
```

**Transactions** (InnoDB): `START TRANSACTION; ...; COMMIT;` (or `ROLLBACK;`); outside of one, every
statement is committed on its own (`autocommit`).
""":
        """
**Charger un fichier CSV.** `LOAD DATA INFILE` fait lire au **serveur** un fichier de sa propre machine (en
tant qu'utilisateur `mysql`, limité par `secure_file_priv`) ; `LOAD DATA LOCAL INFILE` fait lire le fichier
par le **client**, qui l'envoie (autorisé par `local_infile` du serveur, activé par défaut) :

```sql
LOAD DATA LOCAL INFILE '/root/export/books.csv' INTO TABLE books
  CHARACTER SET utf8mb4
  FIELDS TERMINATED BY ',' OPTIONALLY ENCLOSED BY '"'
  LINES TERMINATED BY '\\n'
  IGNORE 1 LINES;                -- l'en-tête
SHOW WARNINGS;
```

`\\N` dans un champ vaut NULL. Avec des clés étrangères, chargez les parents avant les enfants (ou
`SET foreign_key_checks = 0;` pour la session, à vos risques). `mariadb shop < fichier.sql` exécute un
fichier SQL.

**Interroger.**

```sql
SELECT c.city, COUNT(DISTINCT o.customer_id) AS buyers, SUM(i.quantity * i.unit_price) AS revenue
FROM orders o
JOIN customers c ON c.id = o.customer_id
JOIN order_items i ON i.order_id = o.id
WHERE o.status IN ('paid', 'shipped')
  AND o.ordered_at >= '2025-03-01' AND o.ordered_at < '2025-04-01'
GROUP BY c.city
HAVING COUNT(*) >= 10
ORDER BY revenue DESC
LIMIT 5;
```

- `JOIN ... ON` garde les paires qui correspondent ; `LEFT JOIN` garde toutes les lignes de la table de
  gauche, avec des colonnes NULL quand rien ne correspond (`WHERE droite.id IS NULL` : les lignes sans
  correspondance ; ou `NOT EXISTS`) ;
- agrégats `COUNT(*)`, `COUNT(DISTINCT x)`, `SUM`, `AVG`, `MIN`, `MAX` avec `GROUP BY` ; `HAVING` filtre les
  groupes, `WHERE` les lignes avant le regroupement ;
- dates : `YEAR(d)`, `MONTH(d)`, `DATE(d)` ; un intervalle semi-ouvert (`>= début AND < fin`) est exact et
  peut utiliser un index ;
- `INSERT`, `UPDATE ... WHERE`, `DELETE ... WHERE` (sans `WHERE` : toutes les lignes).

**Vues.** Une requête enregistrée, lue comme une table :

```sql
CREATE OR REPLACE VIEW city_sales AS
  SELECT c.city AS city, SUM(i.quantity * i.unit_price) AS revenue
  FROM ... GROUP BY c.city;
SELECT * FROM city_sales WHERE revenue > 1000;
```

**Transactions** (InnoDB) : `START TRANSACTION; ...; COMMIT;` (ou `ROLLBACK;`) ; hors d'une transaction,
chaque instruction est validée à part (`autocommit`).
""",
    'Privileges, roles and remote access':
        'Privilèges, rôles et accès distant',
    """
**Privileges** are given at a level: global (`*.*`), database (`shop.*`), table (`shop.orders`), column,
routine.

```sql
GRANT SELECT, INSERT, UPDATE, DELETE ON shop.* TO 'shop'@'192.0.2.20';
GRANT SELECT (id, title) ON shop.books TO 'web'@'192.0.2.21';
REVOKE DELETE ON shop.* FROM 'shop'@'192.0.2.20';
REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'old'@'%';
SHOW GRANTS FOR 'shop'@'192.0.2.20';
SHOW GRANTS;                                     -- the current account
```

A privilege may be given on a database that does not exist yet. **Least privilege**: an application
account gets the data privileges of its own database, never `ALL ON *.*`, never `WITH GRANT OPTION` (the
right to give its privileges away), never from `%` when the application runs on a known machine.

**Resource limits**: `CREATE USER ... WITH MAX_USER_CONNECTIONS 20` (or `ALTER USER`), also
`MAX_QUERIES_PER_HOUR`, `MAX_CONNECTIONS_PER_HOUR`; see `SELECT user, host, max_user_connections FROM
mysql.user`.

**Roles** group privileges:

```sql
CREATE ROLE accounting;
GRANT SELECT ON sales.* TO accounting;
GRANT accounting TO 'bob'@'192.0.2.30';
SET DEFAULT ROLE accounting FOR 'bob'@'192.0.2.30';   -- active at each login
```

A granted role is inactive until `SET ROLE accounting;` in the session, or set as the account's default
role. `SELECT CURRENT_ROLE();` shows the active role.

**Remote access** needs three things: the server listens on the network (`bind_address = 0.0.0.0`, or its
address, in an option file, then a restart; check with `ss -ltn`), no firewall in between, and an account
whose host matches the client. With `skip_name_resolve` the server never turns the client's address into a
name: accounts must give addresses (or patterns), a name in the host part no longer matches anything.
Without it, the name comes from a reverse lookup (`/etc/hosts` first: the first name of the line).

| client error | meaning |
|---|---|
| `ERROR 2002 (HY000): Can't connect to local server through socket` | no local server (stopped) |
| `ERROR 2002 (HY000): Can't connect to server on '...' (115)` | nothing listens there (`bind_address`, stopped, firewall) |
| `ERROR 1130 (HY000): Host '...' is not allowed to connect` | no account at all for this client's host |
| `ERROR 1045 (28000): Access denied for user ...` | wrong password, or no account of that user for this host |
| `ERROR 1698 (28000): Access denied for user ...` | an account without a password to check (`root@localhost`: `unix_socket`), or no account of that user for this host |
| `ERROR 1044 (42000): Access denied ... to database` | connected, but no privilege on that database |

The 11.8 client starts TLS first: a server refusing the client before the end of the handshake shows as
`ERROR 2002 (HY000): Received error packet before completion of TLS handshake. The authenticity of the
following error cannot be verified: 1130 - Host '...' is not allowed to connect`: the real error comes
after *cannot be verified*.
""":
        """
**Les privilèges** sont donnés à un niveau : global (`*.*`), base (`shop.*`), table (`shop.orders`),
colonne, routine.

```sql
GRANT SELECT, INSERT, UPDATE, DELETE ON shop.* TO 'shop'@'192.0.2.20';
GRANT SELECT (id, title) ON shop.books TO 'web'@'192.0.2.21';
REVOKE DELETE ON shop.* FROM 'shop'@'192.0.2.20';
REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'old'@'%';
SHOW GRANTS FOR 'shop'@'192.0.2.20';
SHOW GRANTS;                                     -- le compte courant
```

Un privilège peut être donné sur une base qui n'existe pas encore. **Moindre privilège** : un compte
applicatif reçoit les privilèges sur les données de sa propre base, jamais `ALL ON *.*`, jamais
`WITH GRANT OPTION` (le droit de céder ses privilèges), jamais depuis `%` quand l'application tourne sur une
machine connue.

**Limites de ressources** : `CREATE USER ... WITH MAX_USER_CONNECTIONS 20` (ou `ALTER USER`), aussi
`MAX_QUERIES_PER_HOUR`, `MAX_CONNECTIONS_PER_HOUR` ; voir `SELECT user, host, max_user_connections FROM
mysql.user`.

**Les rôles** regroupent des privilèges :

```sql
CREATE ROLE accounting;
GRANT SELECT ON sales.* TO accounting;
GRANT accounting TO 'bob'@'192.0.2.30';
SET DEFAULT ROLE accounting FOR 'bob'@'192.0.2.30';   -- actif à chaque connexion
```

Un rôle accordé reste inactif tant que la session ne fait pas `SET ROLE accounting;`, ou qu'il n'est pas le
rôle par défaut du compte. `SELECT CURRENT_ROLE();` affiche le rôle actif.

**L'accès distant** demande trois choses : le serveur écoute sur le réseau (`bind_address = 0.0.0.0`, ou son
adresse, dans un fichier d'options, puis un redémarrage ; vérifier avec `ss -ltn`), aucun pare-feu entre les
deux, et un compte dont l'hôte correspond au client. Avec `skip_name_resolve`, le serveur ne transforme
jamais l'adresse du client en nom : les comptes doivent donner des adresses (ou des motifs), un nom dans la
partie hôte ne correspond plus à rien. Sans, le nom vient d'une résolution inverse (`/etc/hosts` d'abord : le
premier nom de la ligne).

| erreur du client | signification |
|---|---|
| `ERROR 2002 (HY000): Can't connect to local server through socket` | pas de serveur local (arrêté) |
| `ERROR 2002 (HY000): Can't connect to server on '...' (115)` | rien n'écoute là (`bind_address`, arrêté, pare-feu) |
| `ERROR 1130 (HY000): Host '...' is not allowed to connect` | aucun compte du tout pour l'hôte de ce client |
| `ERROR 1045 (28000): Access denied for user ...` | mauvais mot de passe, ou aucun compte de cet utilisateur pour cet hôte |
| `ERROR 1698 (28000): Access denied for user ...` | un compte sans mot de passe à vérifier (`root@localhost` : `unix_socket`), ou aucun compte de cet utilisateur pour cet hôte |
| `ERROR 1044 (42000): Access denied ... to database` | connecté, mais aucun privilège sur cette base |

Le client 11.8 commence par TLS : un serveur qui refuse le client avant la fin de la négociation apparaît
comme `ERROR 2002 (HY000): Received error packet before completion of TLS handshake. The authenticity of the
following error cannot be verified: 1130 - Host '...' is not allowed to connect` : la vraie erreur est
celle qui suit *cannot be verified*.
""",
    'Backups':
        'Sauvegardes',
    """
| | logical backup | physical backup |
|---|---|---|
| tool | `mariadb-dump` | `mariadb-backup` (mariabackup) |
| content | SQL statements (`CREATE TABLE`, `INSERT`) | copies of the data files |
| restore | run the SQL; any version, any machine | copy the files back to a stopped server of the same version |
| speed | slow for large databases (rebuilds the indexes) | fast |
| granularity | a table, a database | the whole server (partial with care) |

**mariadb-dump.**

```sh
mariadb-dump --single-transaction --routines --triggers --events --databases shop > shop.sql
mariadb-dump --all-databases --single-transaction > all.sql
mariadb < shop.sql                     # restore (--databases wrote CREATE DATABASE and USE)
```

`--single-transaction` reads every InnoDB table in one consistent snapshot without locking the
application out; `--routines` / `--triggers` / `--events` add the stored procedures and functions, the
triggers (on by default) and the scheduled events; `--master-data=2` writes the binary log position of
the dump as a comment (`--master-data=1`: as a statement, to start a replica; with `--gtid`, as a GTID
position), `--flush-logs` starts a new binary log file at the dump.

**Credentials for scripts**: never on the command line (visible in `ps`): in an option file read by the
program, readable by root only:

```ini
# /etc/mysql/dump.cnf (chmod 600)
[mariadb-dump]
user = dumper
password = S3cret-pass
```

`mariadb-dump --defaults-extra-file=/etc/mysql/dump.cnf ...` (the option comes first). An account that
only dumps needs `SELECT`, `SHOW VIEW`, `TRIGGER`, `LOCK TABLES` and `EVENT` on `*.*`: with these privileges
on one database only, `--routines` leaves the procedures out without any message (reading them takes the
global `SELECT`, or `SHOW CREATE ROUTINE` on that database).

**Automation.** A script that fails loudly:

```sh
#!/bin/bash
set -euo pipefail          # pipefail: a failing mariadb-dump makes the pipe fail, not only gzip
umask 077
out=/var/backups/db/shop-$(date +%Y%m%d-%H%M%S).sql.gz
mariadb-dump --defaults-extra-file=/etc/mysql/dump.cnf --single-transaction --databases shop | gzip > "$out"
find /var/backups/db -name 'shop-*.sql.gz' -mtime +7 -delete     # keep a week
```

Scheduled by a **systemd timer** (a `.service` that runs the script, a `.timer` with `OnCalendar=*-*-*
03:15:00` and `[Install] WantedBy=timers.target`; `systemctl daemon-reload`, `systemctl enable --now
x.timer`, `systemctl list-timers`) or by **cron** (`15 3 * * * /usr/local/sbin/x` in `crontab -e`, or a
file of `/etc/cron.d` with the user field; the daemon `cron` must run: it is disabled in these machines).
A backup is only proven by a restore: try one.

**mariabackup.**

```sh
mariadb-backup --backup --target-dir=/srv/backup/full      # as root: through the socket
mariadb-backup --prepare --target-dir=/srv/backup/full     # apply the redo log: consistent files
# restore: systemctl stop mariadb; empty /var/lib/mysql;
mariadb-backup --copy-back --target-dir=/srv/backup/full
chown -R mysql:mysql /var/lib/mysql; systemctl start mariadb
```

A backup that was not prepared cannot be used as is. A few small text files of the backup describe it
(its type and log sequence numbers, the binary log position at the time of the backup, the options of the
server): read them.
""":
        """
| | sauvegarde logique | sauvegarde physique |
|---|---|---|
| outil | `mariadb-dump` | `mariadb-backup` (mariabackup) |
| contenu | des instructions SQL (`CREATE TABLE`, `INSERT`) | des copies des fichiers de données |
| restauration | exécuter le SQL ; n'importe quelle version, n'importe quelle machine | recopier les fichiers vers un serveur arrêté de la même version |
| vitesse | lente pour les grosses bases (reconstruit les index) | rapide |
| granularité | une table, une base | tout le serveur (partielle avec précaution) |

**mariadb-dump.**

```sh
mariadb-dump --single-transaction --routines --triggers --events --databases shop > shop.sql
mariadb-dump --all-databases --single-transaction > all.sql
mariadb < shop.sql                     # restauration (--databases a écrit CREATE DATABASE et USE)
```

`--single-transaction` lit toutes les tables InnoDB dans un instantané cohérent sans bloquer l'application ;
`--routines` / `--triggers` / `--events` ajoutent les procédures et fonctions stockées, les déclencheurs
(inclus par défaut) et les événements planifiés ; `--master-data=2` écrit la position du journal binaire de
la sauvegarde en commentaire (`--master-data=1` : en instruction, pour démarrer un réplica ; avec `--gtid`,
en position GTID), `--flush-logs` commence un nouveau fichier de journal binaire au moment de la sauvegarde.

**Identifiants pour les scripts** : jamais sur la ligne de commande (visible dans `ps`) : dans un fichier
d'options lu par le programme, lisible par root seulement :

```ini
# /etc/mysql/dump.cnf (chmod 600)
[mariadb-dump]
user = dumper
password = S3cret-pass
```

`mariadb-dump --defaults-extra-file=/etc/mysql/dump.cnf ...` (l'option vient en premier). Un compte qui ne
fait que des sauvegardes a besoin de `SELECT`, `SHOW VIEW`, `TRIGGER`, `LOCK TABLES` et `EVENT` sur `*.*` :
avec ces privilèges sur une seule base, `--routines` omet les procédures sans aucun message (les lire demande
le `SELECT` global, ou `SHOW CREATE ROUTINE` sur cette base).

**Automatisation.** Un script qui échoue franchement :

```sh
#!/bin/bash
set -euo pipefail          # pipefail : un mariadb-dump en échec fait échouer le tube, pas seulement gzip
umask 077
out=/var/backups/db/shop-$(date +%Y%m%d-%H%M%S).sql.gz
mariadb-dump --defaults-extra-file=/etc/mysql/dump.cnf --single-transaction --databases shop | gzip > "$out"
find /var/backups/db -name 'shop-*.sql.gz' -mtime +7 -delete     # garder une semaine
```

Planifié par un **timer systemd** (un `.service` qui lance le script, un `.timer` avec
`OnCalendar=*-*-* 03:15:00` et `[Install] WantedBy=timers.target` ; `systemctl daemon-reload`,
`systemctl enable --now x.timer`, `systemctl list-timers`) ou par **cron** (`15 3 * * * /usr/local/sbin/x`
dans `crontab -e`, ou un fichier de `/etc/cron.d` avec le champ utilisateur ; le démon `cron` doit tourner :
il est désactivé dans ces machines). Seule une restauration prouve une sauvegarde : essayez-en une.

**mariabackup.**

```sh
mariadb-backup --backup --target-dir=/srv/backup/full      # en root : par la socket
mariadb-backup --prepare --target-dir=/srv/backup/full     # appliquer le journal redo : des fichiers cohérents
# restauration : systemctl stop mariadb ; vider /var/lib/mysql ;
mariadb-backup --copy-back --target-dir=/srv/backup/full
chown -R mysql:mysql /var/lib/mysql; systemctl start mariadb
```

Une sauvegarde qui n'a pas été préparée n'est pas utilisable telle quelle. Quelques petits fichiers texte de
la sauvegarde la décrivent (son type et ses numéros de séquence du journal, la position du journal binaire
au moment de la sauvegarde, les options du serveur) : lisez-les.
""",
    'Binary log and point-in-time recovery':
        'Journal binaire et restauration à un instant donné',
    """
The **binary log** records every change (not the `SELECT`s), transaction by transaction, in files
`<base>.000001`, `.000002`... listed by `<base>.index`. It serves replication and point-in-time recovery.

```ini
[mariadbd]
server_id = 3
log_bin = /var/lib/mysql/mariadb-bin
binlog_format = MIXED        # STATEMENT: the SQL text; ROW: the changed rows; MIXED: SQL when it is safe
```

```sql
SHOW BINARY LOGS; SHOW MASTER STATUS; FLUSH BINARY LOGS;   -- the files; the current one; a new file
PURGE BINARY LOGS BEFORE NOW() - INTERVAL 7 DAY;            -- or expire_logs_days in an option file
SELECT @@gtid_binlog_pos;
```

Every event has a **position** (its byte offset in the file, `# at 1234`) and every transaction a **GTID**
`domain-server_id-sequence` (`0-3-57`), the same on every server of a replication.

`mariadb-binlog` prints the events as SQL that the client can run again:

```sh
mariadb-binlog /var/lib/mysql/mariadb-bin.000002 | less
mariadb-binlog --base64-output=decode-rows -vv mariadb-bin.000002   # ROW events shown as pseudo-SQL
mariadb-binlog --start-position=389 --stop-position=5120 mariadb-bin.000002 | mariadb
mariadb-binlog --start-datetime='2026-01-15 08:00:00' --stop-datetime='2026-01-15 10:42:17' ...
```

Each transaction starts with a `GTID` event (`#260115 10:42:17 server id 3 ... GTID 0-3-57 trans`) and ends
with its `COMMIT` (an `Xid` event). `--stop-position=N` stops before the first event at position ≥ N (give
the position of the faulty transaction's GTID event); `--stop-datetime=T` stops at the first event at or
after `T` (one-second resolution: events of the same second go together); `--start-position` /
`--start-datetime` resume after it.

**Point-in-time recovery.** After a destructive mistake (an `UPDATE` without `WHERE`, a `DROP TABLE`):

1. find the faulty transaction in the binary log (its position, time, GTID);
2. restore the last full backup (`mariadb-dump --master-data=2` wrote in its header, as a `CHANGE MASTER TO
   MASTER_LOG_FILE=..., MASTER_LOG_POS=...` comment, where the binary log stood at the backup);
3. replay the binary log from that position up to just before the faulty transaction;
4. if the transactions committed after the mistake must survive, replay them too from the position that
   follows the faulty transaction.

The restore and the replay are logged themselves into the current binary log file: replay from files
closed before you started (`FLUSH BINARY LOGS` first if needed), never from the file being written.
""":
        """
Le **journal binaire** (*binary log*) enregistre chaque modification (pas les `SELECT`), transaction par
transaction, dans des fichiers `<base>.000001`, `.000002`... listés par `<base>.index`. Il sert à la
réplication et à la restauration à un instant donné.

```ini
[mariadbd]
server_id = 3
log_bin = /var/lib/mysql/mariadb-bin
binlog_format = MIXED        # STATEMENT : le texte SQL ; ROW : les lignes modifiées ; MIXED : le SQL quand c'est sûr
```

```sql
SHOW BINARY LOGS; SHOW MASTER STATUS; FLUSH BINARY LOGS;   -- les fichiers ; le fichier courant ; un nouveau fichier
PURGE BINARY LOGS BEFORE NOW() - INTERVAL 7 DAY;            -- ou expire_logs_days dans un fichier d'options
SELECT @@gtid_binlog_pos;
```

Chaque événement a une **position** (son décalage en octets dans le fichier, `# at 1234`) et chaque
transaction un **GTID** `domaine-server_id-séquence` (`0-3-57`), le même sur tous les serveurs d'une
réplication.

`mariadb-binlog` affiche les événements sous forme de SQL que le client peut exécuter à nouveau :

```sh
mariadb-binlog /var/lib/mysql/mariadb-bin.000002 | less
mariadb-binlog --base64-output=decode-rows -vv mariadb-bin.000002   # les événements ROW en pseudo-SQL
mariadb-binlog --start-position=389 --stop-position=5120 mariadb-bin.000002 | mariadb
mariadb-binlog --start-datetime='2026-01-15 08:00:00' --stop-datetime='2026-01-15 10:42:17' ...
```

Chaque transaction commence par un événement `GTID` (`#260115 10:42:17 server id 3 ... GTID 0-3-57 trans`)
et se termine par son `COMMIT` (un événement `Xid`). `--stop-position=N` s'arrête avant le premier événement
de position ≥ N (donnez la position de l'événement GTID de la transaction fautive) ; `--stop-datetime=T`
s'arrête au premier événement daté de `T` ou après (résolution d'une seconde : les événements d'une même
seconde vont ensemble) ; `--start-position` / `--start-datetime` reprennent après elle.

**Restauration à un instant donné.** Après une erreur destructrice (un `UPDATE` sans `WHERE`, un
`DROP TABLE`) :

1. trouver la transaction fautive dans le journal binaire (sa position, son heure, son GTID) ;
2. restaurer la dernière sauvegarde complète (`mariadb-dump --master-data=2` a écrit dans son en-tête, en
   commentaire `CHANGE MASTER TO MASTER_LOG_FILE=..., MASTER_LOG_POS=...`, où en était le journal binaire
   au moment de la sauvegarde) ;
3. rejouer le journal binaire depuis cette position jusqu'à juste avant la transaction fautive ;
4. si les transactions validées après l'erreur doivent survivre, les rejouer aussi à partir de la position
   qui suit la transaction fautive.

La restauration et le rejeu sont eux-mêmes journalisés dans le fichier de journal binaire courant : rejouez
des fichiers fermés avant d'avoir commencé (`FLUSH BINARY LOGS` d'abord si besoin), jamais le fichier en
cours d'écriture.
""",
    'Replication':
        'Réplication',
    """
In an asynchronous replication, a **replica** connects to the **primary** (*master*), receives its binary
log (I/O thread, written to the replica's *relay log*) and applies it (SQL thread). The replica serves
reads, backups, a standby in case of failure; it lags behind by a few milliseconds to minutes.

**Requirements**: every server has its own `server_id`; the primary has its binary log on and accepts the
replica's connections (`bind_address`); an account on the primary with the privilege `REPLICATION SLAVE`
only, from the replica's address:

```sql
CREATE USER 'repl'@'192.0.2.12' IDENTIFIED BY 'R3pl-pass.x';
GRANT REPLICATION SLAVE ON *.* TO 'repl'@'192.0.2.12';
```

**Seeding the replica.** It must start from a copy of the primary and the exact position of that copy:

```sh
# on the primary
mariadb-dump --all-databases --flush-privileges --single-transaction --master-data=1 --gtid \\
    --routines --events > /shared/seed.sql
# on the replica
mariadb < /shared/seed.sql        # also sets gtid_slave_pos (the GTID position of the copy)
```

The dump of the database `mysql` writes the accounts into its tables; the server only uses them after
`FLUSH PRIVILEGES` (what `--flush-privileges` adds at the end of the dump). Without it the replica does not
know the accounts of the primary, and the first replicated statement about one of them (`ALTER USER`,
`GRANT`) stops the replication with `Operation ALTER USER failed`.

(`mariadb-backup` is the fast way for large servers: the file `mariadb_backup_binlog_info` of the backup
gives the position.) Then, on the replica:

```sql
CHANGE MASTER TO MASTER_HOST='192.0.2.11', MASTER_USER='repl', MASTER_PASSWORD='R3pl-pass.x',
  MASTER_USE_GTID=slave_pos;
START REPLICA;                      -- START SLAVE
SHOW REPLICA STATUS\\G
```

| field | meaning |
|---|---|
| `Slave_IO_Running` / `Slave_SQL_Running` | both `Yes`: receiving and applying |
| `Last_IO_Error` / `Last_SQL_Error` | why a thread stopped (wrong password, missing row...) |
| `Seconds_Behind_Master` | the lag |
| `Using_Gtid`, `Gtid_IO_Pos` | GTID mode, last GTID received |

When the primary restarts, the replica's I/O thread reconnects after `MASTER_CONNECT_RETRY` seconds (60
by default): `Slave_IO_Running: Connecting` meanwhile. `STOP REPLICA; RESET REPLICA ALL;` forgets the
configuration. Protect the replica's data with
`read_only = ON` in an option file: the accounts without the `READ_ONLY ADMIN` privilege can no longer
write (the replication threads still do).

When a server does not start, `journalctl -u mariadb` (or `systemctl status mariadb`) shows the last
`[ERROR]` lines: an unknown option, a file the user `mysql` cannot read or write (`Errcode: 13 "Permission
denied"`), a port already in use...
""":
        """
Dans une réplication asynchrone, un **réplica** se connecte au **primaire** (*master*), reçoit son journal
binaire (thread I/O, écrit dans le *relay log* du réplica) et l'applique (thread SQL). Le réplica sert aux
lectures, aux sauvegardes, de secours en cas de panne ; il a quelques millisecondes à quelques minutes de
retard.

**Prérequis** : chaque serveur a son propre `server_id` ; le primaire a son journal binaire activé et
accepte les connexions du réplica (`bind_address`) ; un compte sur le primaire avec le seul privilège
`REPLICATION SLAVE`, depuis l'adresse du réplica :

```sql
CREATE USER 'repl'@'192.0.2.12' IDENTIFIED BY 'R3pl-pass.x';
GRANT REPLICATION SLAVE ON *.* TO 'repl'@'192.0.2.12';
```

**Amorcer le réplica.** Il doit partir d'une copie du primaire et de la position exacte de cette copie :

```sh
# sur le primaire
mariadb-dump --all-databases --flush-privileges --single-transaction --master-data=1 --gtid \\
    --routines --events > /shared/seed.sql
# sur le réplica
mariadb < /shared/seed.sql        # règle aussi gtid_slave_pos (la position GTID de la copie)
```

La sauvegarde de la base `mysql` écrit les comptes dans ses tables ; le serveur ne les utilise qu'après
`FLUSH PRIVILEGES` (ce que `--flush-privileges` ajoute à la fin de la sauvegarde). Sans cela le réplica ne
connaît pas les comptes du primaire, et la première instruction répliquée qui concerne l'un d'eux
(`ALTER USER`, `GRANT`) arrête la réplication avec `Operation ALTER USER failed`.

(`mariadb-backup` est la méthode rapide pour les gros serveurs : le fichier `mariadb_backup_binlog_info` de
la sauvegarde donne la position.) Ensuite, sur le réplica :

```sql
CHANGE MASTER TO MASTER_HOST='192.0.2.11', MASTER_USER='repl', MASTER_PASSWORD='R3pl-pass.x',
  MASTER_USE_GTID=slave_pos;
START REPLICA;                      -- START SLAVE
SHOW REPLICA STATUS\\G
```

| champ | signification |
|---|---|
| `Slave_IO_Running` / `Slave_SQL_Running` | tous les deux `Yes` : réception et application |
| `Last_IO_Error` / `Last_SQL_Error` | pourquoi un thread s'est arrêté (mauvais mot de passe, ligne manquante...) |
| `Seconds_Behind_Master` | le retard |
| `Using_Gtid`, `Gtid_IO_Pos` | mode GTID, dernier GTID reçu |

Quand le primaire redémarre, le thread I/O du réplica se reconnecte au bout de `MASTER_CONNECT_RETRY`
secondes (60 par défaut) : `Slave_IO_Running: Connecting` en attendant. `STOP REPLICA; RESET REPLICA ALL;`
oublie la configuration. Protégez les données du réplica avec
`read_only = ON` dans un fichier d'options : les comptes sans le privilège `READ_ONLY ADMIN` ne peuvent plus
écrire (les threads de réplication, si).

Quand un serveur ne démarre pas, `journalctl -u mariadb` (ou `systemctl status mariadb`) montre les
dernières lignes `[ERROR]` : une option inconnue, un fichier que l'utilisateur `mysql` ne peut pas lire ou
écrire (`Errcode: 13 "Permission denied"`), un port déjà utilisé...
""",
    'Performance: slow queries and indexes':
        'Performances : requêtes lentes et index',
    """
**The slow query log** records the queries slower than `long_query_time` seconds, with their time, the
rows examined and sent. `mariadb-dumpslow` groups the queries that differ only by their values (numbers
become `N`, strings `'S'`) and sorts the groups: `-s t` by total time, `-s at` by average time (the
default), `-s c` by count; `-t 5` keeps the first five.

```sh
mariadb-dumpslow -s t -t 5 /var/log/mysql/mariadb-slow.log
```

**EXPLAIN** shows how the server will run a query:

```sql
EXPLAIN SELECT id, ordered_at FROM orders WHERE customer_id = 42 AND ordered_at >= '2025-06-01';
```

| column | meaning |
|---|---|
| `type` | access type, from worst to best: `ALL` (reads the whole table), `index` (the whole index), `range` (a range of an index), `ref` (the rows of one index value), `eq_ref` / `const` (at most one row, through a unique index) |
| `possible_keys`, `key` | the candidate indexes, the index chosen (NULL: none) |
| `rows` | rows the server expects to examine |
| `Extra` | `Using where`, `Using index` (the index alone answers), `Using filesort` (an extra sort) |

**Indexes** (B-trees) let the server find rows without reading the whole table:

```sql
ALTER TABLE orders ADD INDEX idx_customer_date (customer_id, ordered_at);
ALTER TABLE customers ADD UNIQUE INDEX uq_email (email);
SHOW INDEX FROM orders;
```

- a **composite** index serves the conditions on its first columns, from the left: `(customer_id,
  ordered_at)` serves `customer_id = ?`, and `customer_id = ? AND ordered_at >= ?` (equality first, then the
  range), but not `ordered_at >= ?` alone;
- a **unique** index also forbids duplicates;
- every index costs space and slows down the writes: index what the slow queries need, not every column;
  a column with few distinct values (a status) rarely deserves one;
- `ANALYZE TABLE t;` refreshes the statistics the optimizer uses.
""":
        """
**Le journal des requêtes lentes** enregistre les requêtes plus lentes que `long_query_time` secondes, avec
leur durée, les lignes examinées et envoyées. `mariadb-dumpslow` regroupe les requêtes qui ne diffèrent que
par leurs valeurs (les nombres deviennent `N`, les chaînes `'S'`) et trie les groupes : `-s t` par temps
total, `-s at` par temps moyen (le défaut), `-s c` par nombre ; `-t 5` garde les cinq premiers.

```sh
mariadb-dumpslow -s t -t 5 /var/log/mysql/mariadb-slow.log
```

**EXPLAIN** montre comment le serveur va exécuter une requête :

```sql
EXPLAIN SELECT id, ordered_at FROM orders WHERE customer_id = 42 AND ordered_at >= '2025-06-01';
```

| colonne | signification |
|---|---|
| `type` | type d'accès, du pire au meilleur : `ALL` (lit toute la table), `index` (tout l'index), `range` (une plage d'un index), `ref` (les lignes d'une valeur de l'index), `eq_ref` / `const` (au plus une ligne, par un index unique) |
| `possible_keys`, `key` | les index candidats, l'index choisi (NULL : aucun) |
| `rows` | lignes que le serveur pense examiner |
| `Extra` | `Using where`, `Using index` (l'index seul répond), `Using filesort` (un tri en plus) |

**Les index** (arbres B) permettent au serveur de trouver des lignes sans lire toute la table :

```sql
ALTER TABLE orders ADD INDEX idx_customer_date (customer_id, ordered_at);
ALTER TABLE customers ADD UNIQUE INDEX uq_email (email);
SHOW INDEX FROM orders;
```

- un index **composite** sert les conditions sur ses premières colonnes, en partant de la gauche :
  `(customer_id, ordered_at)` sert `customer_id = ?`, et `customer_id = ? AND ordered_at >= ?` (l'égalité
  d'abord, puis la plage), mais pas `ordered_at >= ?` seul ;
- un index **unique** interdit en plus les doublons ;
- chaque index coûte de la place et ralentit les écritures : indexez ce dont les requêtes lentes ont besoin,
  pas chaque colonne ; une colonne avec peu de valeurs distinctes (un statut) en mérite rarement un ;
- `ANALYZE TABLE t;` rafraîchit les statistiques qu'utilise l'optimiseur.
""",
    'Encrypted connections (TLS)':
        'Connexions chiffrées (TLS)',
    """
Since MariaDB 11.4 the server encrypts the connections by default: without any configuration it makes
itself a certificate at each start, and the client checks it through the password (a fingerprint
derived from it), which protects password logins without any certificate authority.

**A certificate of your own**, signed by the company's CA, lets any client check the server by its name:

```ini
[mariadbd]
ssl_cert = /etc/mysql/ssl/server.crt
ssl_key  = /etc/mysql/ssl/server.key       # readable by the user mysql
ssl_ca   = /etc/mysql/ssl/ca.crt
```

A key the user `mysql` cannot read stops the server (`SSL error: Unable to get private key`). Client side:

```sh
mariadb -h db.example.test -u x -p --ssl-ca=/etc/ssl/example/ca.crt --ssl-verify-server-cert
```

checks the chain up to that CA and that the name typed after `-h` is in the certificate.

**Requiring TLS**: per account `CREATE USER ... REQUIRE SSL` (or `ALTER USER ... REQUIRE SSL`; `REQUIRE X509`
also asks for a client certificate), or `require_secure_transport = ON` for every TCP connection. A client
that disables TLS (`--skip-ssl`) is then refused. In a session: `\\s`, or `SHOW SESSION STATUS LIKE
'Ssl_version';`.
""":
        """
Depuis MariaDB 11.4, le serveur chiffre les connexions par défaut : sans aucune configuration, il se fabrique
un certificat à chaque démarrage, et le client le vérifie grâce au mot de passe (une empreinte qui en est
dérivée), ce qui protège les connexions par mot de passe sans autorité de certification.

**Un certificat à vous**, signé par l'AC de l'entreprise, permet à n'importe quel client de vérifier le
serveur par son nom :

```ini
[mariadbd]
ssl_cert = /etc/mysql/ssl/server.crt
ssl_key  = /etc/mysql/ssl/server.key       # lisible par l'utilisateur mysql
ssl_ca   = /etc/mysql/ssl/ca.crt
```

Une clé que l'utilisateur `mysql` ne peut pas lire arrête le serveur (`SSL error: Unable to get private
key`). Côté client :

```sh
mariadb -h db.example.test -u x -p --ssl-ca=/etc/ssl/example/ca.crt --ssl-verify-server-cert
```

vérifie la chaîne jusqu'à cette AC et que le nom tapé après `-h` figure dans le certificat.

**Exiger TLS** : par compte `CREATE USER ... REQUIRE SSL` (ou `ALTER USER ... REQUIRE SSL` ; `REQUIRE X509`
demande aussi un certificat client), ou `require_secure_transport = ON` pour toute connexion TCP. Un client
qui désactive TLS (`--skip-ssl`) est alors refusé. Dans une session : `\\s`, ou `SHOW SESSION STATUS LIKE
'Ssl_version';`.
""",
    'Troubleshooting and cheat sheet':
        'Dépannage et aide-mémoire',
    """
| symptom | look at |
|---|---|
| the server does not start | `systemctl status mariadb`, `journalctl -u mariadb -n 50`: the `[ERROR]` lines |
| a setting has no effect | `my_print_defaults --mysqld` (read?), `SELECT @@name` (active?), file order |
| a client is refused | the error number (section @@ref:privileges@@), `SELECT user, host FROM mysql.user`, `ss -ltn` |
| a query is slow | the slow query log, `EXPLAIN`, `SHOW INDEX` |
| a replica stops | `SHOW REPLICA STATUS\\G`: `Last_IO_Error`, `Last_SQL_Error` |

| command | role |
|---|---|
| `mariadb -e 'SHOW DATABASES'` | one query from the shell (`-N -B`: raw output) |
| `mariadb-admin status` / `processlist` | uptime and load / the running queries |
| `mariadb-dump ... | gzip > x.sql.gz`, `zcat x.sql.gz | mariadb` | logical backup and restore |
| `mariadb-binlog file` | read a binary log |
| `mariadb-dumpslow -s t file` | summarize a slow query log |
| `mariadb-backup --backup / --prepare / --copy-back` | physical backup |
""":
        """
| symptôme | regarder |
|---|---|
| le serveur ne démarre pas | `systemctl status mariadb`, `journalctl -u mariadb -n 50` : les lignes `[ERROR]` |
| un réglage n'a pas d'effet | `my_print_defaults --mysqld` (lu ?), `SELECT @@nom` (actif ?), ordre des fichiers |
| un client est refusé | le numéro d'erreur (section @@ref:privileges@@), `SELECT user, host FROM mysql.user`, `ss -ltn` |
| une requête est lente | le journal des requêtes lentes, `EXPLAIN`, `SHOW INDEX` |
| un réplica s'arrête | `SHOW REPLICA STATUS\\G` : `Last_IO_Error`, `Last_SQL_Error` |

| commande | rôle |
|---|---|
| `mariadb -e 'SHOW DATABASES'` | une requête depuis le shell (`-N -B` : sortie brute) |
| `mariadb-admin status` / `processlist` | temps de fonctionnement et charge / les requêtes en cours |
| `mariadb-dump ... | gzip > x.sql.gz`, `zcat x.sql.gz | mariadb` | sauvegarde logique et restauration |
| `mariadb-binlog fichier` | lire un journal binaire |
| `mariadb-dumpslow -s t fichier` | résumer un journal des requêtes lentes |
| `mariadb-backup --backup / --prepare / --copy-back` | sauvegarde physique |
""",
    'Part 1: solution (the service and the option files of db1)':
        "Partie 1 : solution (le service et les fichiers d'options de db1)",
    'Part 2: solution (securing db1)':
        'Partie 2 : solution (sécuriser db1)',
    'Part 3: solution (the database libris and its import)':
        'Partie 3 : solution (la base libris et son import)',
    'Part 4: solution (the view; the answers through the cheat answers)':
        'Partie 4 : solution (la vue ; les réponses par les réponses de triche)',
    'Part 5: solution (remote access, accounts and the role)':
        'Partie 5 : solution (accès distant, comptes et rôle)',
    'Part 6: solution (backup account, script, timer, mariabackup)':
        'Partie 6 : solution (compte de sauvegarde, script, timer, mariabackup)',
    'Part 7: solution (point-in-time recovery up to the accident)':
        "Partie 7 : solution (restauration à un instant donné jusqu'à l'accident)",
    'Part 8: solution (db2 repaired, replication db1 to db2)':
        'Partie 8 : solution (db2 réparé, réplication de db1 vers db2)',
    'Part 9: solution (the indexes of the slow queries)':
        'Partie 9 : solution (les index des requêtes lentes)',
    'Bonus: solution (TLS with the company certificate)':
        "Bonus : solution (TLS avec le certificat de l'entreprise)",
    'Bonus: solution (recovery keeping the transactions after the accident)':
        "Bonus : solution (restauration qui garde les transactions postérieures à l'accident)",
    'Reference solution: every part and both bonuses, forms filled.':
        'Solution de référence : toutes les parties et les deux bonus, formulaires remplis.',
    'Libris: this session':
        'Libris : cette séance',
    """
You are the new database administrator of **{company}**, an online bookshop. Its machines are on the
network `{net}` (domain `{domain}`: `db1` and `db1.{domain}` both work):

| machine | address | role |
|---|---|---|
| `admin` | {admin} | your workstation (MariaDB client tools); the analysts' and auditors' machine |
| `app` | {app} | the application server of the shop |
| `db1` | {db1} | the main MariaDB server (parts 1 to 5, 9, bonus TLS, source of part 8) |
| `db2` | {db2} | the future replica of db1 (part 8) |
| `stock` | {stock} | the warehouse server (parts 6 and 7, bonus recovery) |

Accounts to create, with these passwords (they satisfy the password policy of part 2):

| account | password | part |
|---|---|---|
| `shop` (from app) | `{shop_pw}` | 5 |
| `analyst` (from admin) | `{analyst_pw}` | 5 |
| `backup@localhost` on stock | `{backup_pw}` | 6 |
| `repl` (from db2) | `{repl_pw}` | 8 |
| `auditor` (from admin) | `{auditor_pw}` | bonus TLS |

**How to work.**

- On the servers, `mariadb` as root logs you in through the unix socket. Keep `root@localhost` as it is:
  the evaluation uses it.
- The parts are independent: do them in any order; a part done gives all its points. Part 8 and the TLS
  bonus also need db1 to accept network connections (first step of part 5).
- `/shared` is the same directory on every machine (to copy a dump from db1 to db2).
- The servers are real: a change made with `SET GLOBAL` only, or a server that does not come back after a
  restart, does not count.

**What the evaluation does.** It reads the servers as root through the unix socket (accounts,
variables, `my_print_defaults`, tables, `EXPLAIN`), logs in from `app`, `admin` and another machine of the
network, runs your backup script on `stock` (then removes the dump it wrote), and writes a row in the
database `heartbeat` of db1, then looks for it on db2.
""":
        """
Vous êtes le nouvel administrateur des bases de données de **{company}**, une librairie en ligne. Ses
machines sont sur le réseau `{net}` (domaine `{domain}` : `db1` et `db1.{domain}` marchent tous les deux) :

| machine | adresse | rôle |
|---|---|---|
| `admin` | {admin} | votre poste de travail (outils clients MariaDB) ; la machine des analystes et des auditeurs |
| `app` | {app} | le serveur d'application de la boutique |
| `db1` | {db1} | le serveur MariaDB principal (parties 1 à 5, 9, bonus TLS, source de la partie 8) |
| `db2` | {db2} | le futur réplica de db1 (partie 8) |
| `stock` | {stock} | le serveur de l'entrepôt (parties 6 et 7, bonus restauration) |

Comptes à créer, avec ces mots de passe (ils respectent la politique de mots de passe de la partie 2) :

| compte | mot de passe | partie |
|---|---|---|
| `shop` (depuis app) | `{shop_pw}` | 5 |
| `analyst` (depuis admin) | `{analyst_pw}` | 5 |
| `backup@localhost` sur stock | `{backup_pw}` | 6 |
| `repl` (depuis db2) | `{repl_pw}` | 8 |
| `auditor` (depuis admin) | `{auditor_pw}` | bonus TLS |

**Comment travailler.**

- Sur les serveurs, `mariadb` en root vous connecte par la socket unix. Laissez `root@localhost` tel quel :
  l'évaluation s'en sert.
- Les parties sont indépendantes : faites-les dans l'ordre que vous voulez ; une partie faite donne tous ses
  points. La partie 8 et le bonus TLS demandent aussi que db1 accepte les connexions réseau (première étape
  de la partie 5).
- `/shared` est le même répertoire sur toutes les machines (pour copier une sauvegarde de db1 vers db2).
- Les serveurs sont réels : un changement fait seulement avec `SET GLOBAL`, ou un serveur qui ne revient pas
  après un redémarrage, ne compte pas.

**Ce que fait l'évaluation.** Elle lit les serveurs en root par la socket unix (comptes, variables,
`my_print_defaults`, tables, `EXPLAIN`), se connecte depuis `app`, `admin` et une autre machine du réseau,
lance votre script de sauvegarde sur `stock` (puis supprime la sauvegarde qu'il a écrite), et écrit une ligne
dans la base `heartbeat` de db1, puis la cherche sur db2.
""",
    """
**For the instructor.** Every question ends with its solution. The state `final` applies every part and
both bonuses (100 + 8, the forms through the cheat answers); `solve_part1` to `solve_part9`,
`solve_bonus_tls` and `solve_bonus_pitr` apply one part each (`solve_part8` and `solve_bonus_tls` also make
db1 listen on the network, which gives the first element of part 5). The warehouse history was written by
`initial` in real time: the faulty transaction is a few seconds after the start of the project.
""":
        """
**Pour l'enseignant.** Chaque question se termine par sa solution. L'état `final` applique toutes les
parties et les deux bonus (100 + 8, les formulaires par les réponses de triche) ; `solve_part1` à
`solve_part9`, `solve_bonus_tls` et `solve_bonus_pitr` appliquent une partie chacun (`solve_part8` et
`solve_bonus_tls` font aussi écouter db1 sur le réseau, ce qui donne le premier élément de la partie 5).
L'historique de l'entrepôt a été écrit par `initial` en temps réel : la transaction fautive a lieu quelques
secondes après le démarrage du projet.
""",
    'Part 1 — The server: service and option files':
        "Partie 1 — Le serveur : service et fichiers d'options",
    'The server: service and option files':
        "Le serveur : service et fichiers d'options",
    """
Sections @@ref:intro@@ and @@ref:config@@. After a reboot, MariaDB did not come back on `db1`. On `db1`:

1. Start MariaDB and make it start at boot.
2. In an option file of your own in `/etc/mysql/mariadb.conf.d/` (for instance `60-libris.cnf`), set:

   | setting | value |
   |---|---|
   | simultaneous client connections | {maxconn} |
   | largest packet (query or row) | {packet}M |
   | InnoDB buffer pool | {pool}M |
   | slow query log | on, in `{slow}`, for the queries longer than {lqt} s |
   | name resolution of the clients' addresses | off (the accounts will give addresses) |

3. Restart MariaDB. Each setting must be **active** (`SELECT @@...`) **and read from the option files**
   (`my_print_defaults --mysqld`): a `SET GLOBAL` alone is lost at the next restart.
""":
        """
Sections @@ref:intro@@ et @@ref:config@@. Après un redémarrage, MariaDB n'est pas revenu sur `db1`. Sur
`db1` :

1. Démarrez MariaDB et faites-le démarrer au boot.
2. Dans un fichier d'options à vous dans `/etc/mysql/mariadb.conf.d/` (par exemple `60-libris.cnf`),
   réglez :

   | réglage | valeur |
   |---|---|
   | connexions clientes simultanées | {maxconn} |
   | plus gros paquet (requête ou ligne) | {packet}M |
   | buffer pool InnoDB | {pool}M |
   | journal des requêtes lentes | activé, dans `{slow}`, pour les requêtes de plus de {lqt} s |
   | résolution en nom des adresses des clients | désactivée (les comptes donneront des adresses) |

3. Redémarrez MariaDB. Chaque réglage doit être **actif** (`SELECT @@...`) **et lu dans les fichiers
   d'options** (`my_print_defaults --mysqld`) : un `SET GLOBAL` seul est perdu au prochain redémarrage.
""",
    """
**Hint 1.** Section @@ref:config@@: the paragraph about the option files (the group, the name of the
file, the order in which the files are read), the table of the variables, and the last paragraph for the
directory of the slow query log. The unit is in the first table of section @@ref:intro@@.
""": """
**Indice 1.** Section @@ref:config@@ : le paragraphe sur les fichiers d'options (le groupe, le nom du
fichier, l'ordre de lecture des fichiers), le tableau des variables, et le dernier paragraphe pour le
répertoire du journal des requêtes lentes. L'unité est dans le premier tableau de la section
@@ref:intro@@.
""",
    """
**Hint 2.**

- Running now and starting at boot are two things: `systemctl is-active mariadb` and
  `systemctl is-enabled mariadb` must both give a good answer.
- An option without its group line `[mariadbd]` above it is not read by the server. A misspelt option
  stops it: `journalctl -u mariadb` says `unknown variable`.
- The server starts even when it cannot open its slow query log, and `SELECT @@slow_query_log` still
  says 1: only the journal says `Could not use {slow} for logging`. The directory must exist **before**
  the restart, and belong to `mysql`.
- Compare both sides after the restart: `my_print_defaults --mysqld` (what is read) and `SELECT @@...`
  (what is active; the sizes are shown in bytes).
""": """
**Indice 2.**

- Tourner maintenant et démarrer au boot sont deux choses : `systemctl is-active mariadb` et
  `systemctl is-enabled mariadb` doivent donner toutes les deux une bonne réponse.
- Une option sans la ligne de son groupe `[mariadbd]` au-dessus d'elle n'est pas lue par le serveur. Une
  option mal écrite l'arrête : `journalctl -u mariadb` dit `unknown variable`.
- Le serveur démarre même quand il ne peut pas ouvrir son journal des requêtes lentes, et
  `SELECT @@slow_query_log` donne encore 1 : seul le journal dit `Could not use {slow} for logging`. Le
  répertoire doit exister **avant** le redémarrage, et appartenir à `mysql`.
- Comparez les deux côtés après le redémarrage : `my_print_defaults --mysqld` (ce qui est lu) et
  `SELECT @@...` (ce qui est actif ; les tailles sont affichées en octets).
""",
    """
**Hint 3.** On `db1`, `systemctl enable --now mariadb`, then the file `{confdir}/60-libris.cnf`:

```ini
{cnf}```

the directory of the log, and the restart:

```
install -d -o mysql -g adm /var/log/mysql
systemctl restart mariadb
```
""": """
**Indice 3.** Sur `db1`, `systemctl enable --now mariadb`, puis le fichier `{confdir}/60-libris.cnf` :

```ini
{cnf}```

le répertoire du journal, et le redémarrage :

```
install -d -o mysql -g adm /var/log/mysql
systemctl restart mariadb
```
""",
    """
**Solution.** `systemctl enable --now mariadb`, then:

```ini
{cnf}
```

`install -d -o mysql -g adm /var/log/mysql` (the directory does not exist: without it the slow log
cannot be opened), `systemctl restart mariadb`, then `my_print_defaults --mysqld` and `SELECT
@@max_connections, @@max_allowed_packet, @@innodb_buffer_pool_size, @@slow_query_log_file,
@@long_query_time, @@skip_name_resolve;`. The default of `max_connections` is 151.
""":
        """
**Solution.** `systemctl enable --now mariadb`, puis :

```ini
{cnf}
```

`install -d -o mysql -g adm /var/log/mysql` (le répertoire n'existe pas : sans lui le journal des requêtes
lentes ne peut pas être ouvert), `systemctl restart mariadb`, puis `my_print_defaults --mysqld` et `SELECT
@@max_connections, @@max_allowed_packet, @@innodb_buffer_pool_size, @@slow_query_log_file,
@@long_query_time, @@skip_name_resolve;`. La valeur par défaut de `max_connections` est 151.
""",
    """
**Question.** Before your change, what was the value of `max_connections`? @@{{p1_default:>{choices}}}@@
""":
        """
**Question.** Avant votre modification, quelle était la valeur de `max_connections` ? @@{{p1_default:>{choices}}}@@
""",
    """
**Hint 1.** `SELECT @@max_connections;` in `mariadb`, before your file is read. Too late? Nobody changed
this setting on `stock`: the same query gives the default there.
""": """
**Indice 1.** `SELECT @@max_connections;` dans `mariadb`, avant que votre fichier soit lu. Trop tard ?
Personne n'a changé ce réglage sur `stock` : la même requête y donne la valeur par défaut.
""",
    'MariaDB runs on db1 and starts at boot':
        'MariaDB tourne sur db1 et démarre au boot',
    'max_connections set in an option file':
        "max_connections réglé dans un fichier d'options",
    'max_allowed_packet set in an option file':
        "max_allowed_packet réglé dans un fichier d'options",
    'innodb_buffer_pool_size set in an option file':
        "innodb_buffer_pool_size réglé dans un fichier d'options",
    'the slow query log on, in its file, with its threshold':
        'le journal des requêtes lentes activé, dans son fichier, avec son seuil',
    'no name resolution of the clients':
        'pas de résolution en nom des clients',
    'the default number of connections':
        'le nombre de connexions par défaut',
    'Part 2 — Securing the installation':
        "Partie 2 — Sécuriser l'installation",
    'Securing the installation':
        "Sécuriser l'installation",
    """
Section @@ref:accounts@@. The previous administrator left `db1` wide open. On `db1` (`mariadb` as root):

1. List the accounts and the databases.
2. Remove the anonymous accounts, every `root` account but `root@localhost`, the old developer account
   `dev`, and the database `test` with the privileges given on it.
3. No account may be left that anyone could use without a password.
4. Load the password check plugin `simple_password_check` for good (it must survive a restart) and require
   passwords of at least 12 characters, also for good.
""":
        """
Section @@ref:accounts@@. L'administrateur précédent a laissé `db1` grand ouvert. Sur `db1` (`mariadb` en
root) :

1. Listez les comptes et les bases.
2. Supprimez les comptes anonymes, tous les comptes `root` sauf `root@localhost`, l'ancien compte de
   développeur `dev`, et la base `test` avec les privilèges donnés dessus.
3. Il ne doit rester aucun compte que n'importe qui pourrait utiliser sans mot de passe.
4. Chargez pour de bon le plugin de vérification des mots de passe `simple_password_check` (il doit survivre
   à un redémarrage) et exigez des mots de passe d'au moins 12 caractères, pour de bon aussi.
""",
    """
**Hint 1.** Section @@ref:accounts@@: the list of what a secured server no longer has, with the queries
that show it, and the paragraph about the password policy (two ways to load a plugin for good, the
variable of the length).
""": """
**Indice 1.** Section @@ref:accounts@@ : la liste de ce qu'un serveur sécurisé n'a plus, avec les
requêtes qui le montrent, et le paragraphe sur la politique de mots de passe (deux façons de charger un
plugin durablement, la variable de la longueur).
""",
    """
**Hint 2.**

- An account is a name **and** a host: `DROP USER 'root'` alone does not name the one to remove. There
  are two anonymous accounts, written `''@'<host>'`: read their hosts in `mysql.user`.
- `DROP DATABASE test` leaves the privileges given on it: look at `SELECT user, host, db FROM mysql.db`
  afterwards, it must have no line left for `test` nor for `test\\_%`.
- If the server no longer starts with `unknown variable 'simple_password_check_minimal_length=12'` in
  `journalctl -u mariadb`, the plugin is not loaded when the option is read: load it in the same file.
- Check after a restart: the plugin `ACTIVE` in `information_schema.PLUGINS`, and
  `SELECT @@simple_password_check_minimal_length;`.
""": """
**Indice 2.**

- Un compte est un nom **et** un hôte : `DROP USER 'root'` seul ne désigne pas celui qu'il faut
  supprimer. Il y a deux comptes anonymes, qui s'écrivent `''@'<hôte>'` : lisez leurs hôtes dans
  `mysql.user`.
- `DROP DATABASE test` laisse les privilèges donnés sur elle : regardez ensuite
  `SELECT user, host, db FROM mysql.db`, il ne doit rester aucune ligne pour `test` ni pour `test\\_%`.
- Si le serveur ne démarre plus, avec `unknown variable 'simple_password_check_minimal_length=12'` dans
  `journalctl -u mariadb`, le plugin n'est pas chargé quand l'option est lue : chargez-le dans le même
  fichier.
- Vérifiez après un redémarrage : le plugin `ACTIVE` dans `information_schema.PLUGINS`, et
  `SELECT @@simple_password_check_minimal_length;`.
""",
    """
**Hint 3.** On `db1`, in `mariadb`:

```sql
{sql}```

then the file `{confdir}/61-security.cnf`:

```ini
{cnf}```

and `systemctl restart mariadb`.
""": """
**Indice 3.** Sur `db1`, dans `mariadb` :

```sql
{sql}```

puis le fichier `{confdir}/61-security.cnf` :

```ini
{cnf}```

et `systemctl restart mariadb`.
""",
    """
**Solution.** `SELECT user, host FROM mysql.user; SHOW DATABASES; SELECT user, host, db FROM mysql.db;`,
then:

```sql
{sql}
```

and the plugin from the option files (or `INSTALL SONAME 'simple_password_check'`, recorded in
`mysql.plugin`, plus the length in an option file):

```ini
{cnf}
```

`systemctl restart mariadb`. Then `CREATE USER 'test1'@'localhost' IDENTIFIED BY 'short'` gives `ERROR 1819
(HY000): Your password does not satisfy the current policy requirements (simple_password_check)`; with the
plugin, `CREATE USER` without a password is refused as well.
""":
        """
**Solution.** `SELECT user, host FROM mysql.user; SHOW DATABASES; SELECT user, host, db FROM mysql.db;`,
puis :

```sql
{sql}
```

et le plugin par les fichiers d'options (ou `INSTALL SONAME 'simple_password_check'`, enregistré dans
`mysql.plugin`, plus la longueur dans un fichier d'options) :

```ini
{cnf}
```

`systemctl restart mariadb`. Ensuite `CREATE USER 'test1'@'localhost' IDENTIFIED BY 'short'` donne `ERROR
1819 (HY000): Your password does not satisfy the current policy requirements (simple_password_check)` ;
avec le plugin, un `CREATE USER` sans mot de passe est refusé lui aussi.
""",
    """
**Question.** Once the plugin is active, `CREATE USER 'test1'@'localhost' IDENTIFIED BY 'short'` fails:
with which error number? @@{{p2_error:>{choices}}}@@
""":
        """
**Question.** Une fois le plugin actif, `CREATE USER 'test1'@'localhost' IDENTIFIED BY 'short'` échoue :
avec quel numéro d'erreur ? @@{{p2_error:>{choices}}}@@
""",
    """
**Hint 1.** Type the statement of the question in `mariadb` on `db1`: the number follows the word
`ERROR`, before the code in parentheses. If the account is created, the plugin is not active:
`DROP USER 'test1'@'localhost';` and go back to step 4.
""": """
**Indice 1.** Tapez l'instruction de la question dans `mariadb` sur `db1` : le numéro suit le mot
`ERROR`, avant le code entre parenthèses. Si le compte est créé, le plugin n'est pas actif :
`DROP USER 'test1'@'localhost';` et revenez à l'étape 4.
""",
    'no anonymous account':
        'aucun compte anonyme',
    'root only through localhost':
        'root seulement par localhost',
    'the account dev removed':
        'le compte dev supprimé',
    'no test database, no privilege left on it':
        'pas de base test, aucun privilège resté dessus',
    'no account usable without a password':
        'aucun compte utilisable sans mot de passe',
    'simple_password_check loaded for good':
        'simple_password_check chargé pour de bon',
    'passwords of at least 12 characters, in an option file':
        "des mots de passe d'au moins 12 caractères, dans un fichier d'options",
    'the error of a weak password':
        "l'erreur d'un mot de passe trop faible",
    'Part 3 — A database for the shop: schema and import':
        'Partie 3 — Une base pour la boutique : schéma et import',
    'A database for the shop: schema and import':
        'Une base pour la boutique : schéma et import',
    """
Sections @@ref:ddl@@ and @@ref:sql@@. The new shop application needs its database `libris` on `db1`.
`{dir}/` holds `schema.sql` (the tables `authors`, `books`, `customers`) and five CSV files exported from
the old shop (a header line, commas, text between double quotes when needed, `\\N` for NULL, UTF-8).

1. Create the database `libris` with the character set `utf8mb4` and run `schema.sql` in it.
2. Create the two missing tables, InnoDB:

   - `orders`: `id` (unsigned integer, automatically numbered, primary key); `customer_id` (unsigned
     integer, mandatory, a customer of `customers`; a customer who has orders cannot be deleted);
     `ordered_at` (date and time, mandatory); `status` (one of `new`, `paid`, `shipped`, `cancelled`,
     mandatory, `new` by default);
   - `order_items`: `order_id` (unsigned integer, mandatory, an order of `orders`; deleting an order deletes
     its lines); `book_id` (unsigned integer, mandatory, a book of `books`; a book that was sold cannot be
     deleted); `quantity` (small unsigned integer, mandatory, always greater than 0); `unit_price` (decimal
     number of 6 digits, 2 of them after the point, mandatory); primary key (`order_id`, `book_id`).

3. Import the five CSV files into their tables, with their ids, in an order the foreign keys accept.

One book title holds an emoji: it must come back intact.
""":
        """
Sections @@ref:ddl@@ et @@ref:sql@@. La nouvelle application de la boutique a besoin de sa base `libris`
sur `db1`. `{dir}/` contient `schema.sql` (les tables `authors`, `books`, `customers`) et cinq fichiers CSV
exportés de l'ancienne boutique (une ligne d'en-tête, des virgules, le texte entre guillemets doubles si
besoin, `\\N` pour NULL, UTF-8).

1. Créez la base `libris` avec le jeu de caractères `utf8mb4` et exécutez-y `schema.sql`.
2. Créez les deux tables manquantes, en InnoDB :

   - `orders` : `id` (entier non signé, numéroté automatiquement, clé primaire) ; `customer_id` (entier
     non signé, obligatoire, un client de `customers` ; un client qui a des commandes ne peut pas être
     supprimé) ; `ordered_at` (date et heure, obligatoire) ; `status` (l'une des valeurs `new`, `paid`,
     `shipped`, `cancelled`, obligatoire, `new` par défaut) ;
   - `order_items` : `order_id` (entier non signé, obligatoire, une commande de `orders` ; supprimer une
     commande supprime ses lignes) ; `book_id` (entier non signé, obligatoire, un livre de `books` ; un livre
     qui a été vendu ne peut pas être supprimé) ; `quantity` (petit entier non signé, obligatoire, toujours
     supérieur à 0) ; `unit_price` (nombre décimal de 6 chiffres, dont 2 après la virgule, obligatoire) ;
     clé primaire (`order_id`, `book_id`).

3. Importez les cinq fichiers CSV dans leurs tables, avec leurs ids, dans un ordre que les clés étrangères
   acceptent.

Le titre d'un livre contient un emoji : il doit revenir intact.
""",
    """
**Hint 1.** The types, the constraints and what happens to the children (`ON DELETE`) are in section
@@ref:ddl@@, with a whole example; `{dir}/schema.sql` shows the types of the parent tables. `LOAD DATA`
is at the beginning of section @@ref:sql@@.
""": """
**Indice 1.** Les types, les contraintes et le sort des lignes filles (`ON DELETE`) sont dans la section
@@ref:ddl@@, avec un exemple complet ; `{dir}/schema.sql` montre les types des tables parentes.
`LOAD DATA` est au début de la section @@ref:sql@@.
""",
    """
**Hint 2.**

- A foreign key and the key it references have exactly the same type, `UNSIGNED` included. Otherwise:
  `Can't create table ... (errno: 150 "Foreign key constraint is incorrectly formed")`.
- Each of the three foreign keys has its own rule: read again who disappears with whom, and who prevents
  the deletion.
- With `LOCAL`, a refused line is only a warning: `books` loaded before `authors` gives no error and an
  empty table. Type `SHOW WARNINGS;` right after each load, in the same session.
- Without `IGNORE 1 LINES`, the header becomes a row and takes the number of the first true one, which
  is lost. In the end, compare `SELECT COUNT(*)` with the number of lines of each file, less the header.
""": """
**Indice 2.**

- Une clé étrangère et la clé qu'elle référence ont exactement le même type, `UNSIGNED` compris. Sinon :
  `Can't create table ... (errno: 150 "Foreign key constraint is incorrectly formed")`.
- Chacune des trois clés étrangères a sa propre règle : relisez qui disparaît avec qui, et qui empêche
  la suppression.
- Avec `LOCAL`, une ligne refusée n'est qu'un avertissement : `books` chargée avant `authors` ne donne
  aucune erreur et une table vide. Tapez `SHOW WARNINGS;` juste après chaque chargement, dans la même
  session.
- Sans `IGNORE 1 LINES`, l'en-tête devient une ligne et prend le numéro de la première vraie ligne, qui
  est perdue. À la fin, comparez `SELECT COUNT(*)` avec le nombre de lignes de chaque fichier, moins
  l'en-tête.
""",
    """
**Hint 3.** On `db1`, in `mariadb`, the database and its first tables:

```sql
CREATE DATABASE libris CHARACTER SET utf8mb4;
USE libris;
SOURCE {dir}/schema.sql;
```

the two missing tables:

```sql
{ddl}```

then the import, the parents first:

```sql
{load}```
""": """
**Indice 3.** Sur `db1`, dans `mariadb`, la base et ses premières tables :

```sql
CREATE DATABASE libris CHARACTER SET utf8mb4;
USE libris;
SOURCE {dir}/schema.sql;
```

les deux tables manquantes :

```sql
{ddl}```

puis l'import, les parents d'abord :

```sql
{load}```
""",
    """
**Solution.**

```sql
CREATE DATABASE libris CHARACTER SET utf8mb4;
USE libris;
SOURCE {dir}/schema.sql;
{ddl}
```

then, with a client that may send local files (`mariadb --local-infile=1 libris`; the 11.8 client allows it
by default), parents first:

```sql
{load}
```

`SHOW WARNINGS` after each load; `SELECT title FROM books WHERE title LIKE '%Reading%'` shows the emoji (a
database in `utf8mb3` would refuse it). `DELETE FROM customers WHERE id = {cid}` gives `ERROR 1451 (23000):
Cannot delete or update a parent row: a foreign key constraint fails`.
""":
        """
**Solution.**

```sql
CREATE DATABASE libris CHARACTER SET utf8mb4;
USE libris;
SOURCE {dir}/schema.sql;
{ddl}
```

puis, avec un client qui a le droit d'envoyer des fichiers locaux (`mariadb --local-infile=1 libris` ; le
client 11.8 l'autorise par défaut), les parents d'abord :

```sql
{load}
```

`SHOW WARNINGS` après chaque chargement ; `SELECT title FROM books WHERE title LIKE '%Reading%'` montre
l'emoji (une base en `utf8mb3` le refuserait). `DELETE FROM customers WHERE id = {cid}` donne `ERROR 1451
(23000): Cannot delete or update a parent row: a foreign key constraint fails`.
""",
    """
**Question.** `DELETE FROM customers WHERE id = {cid}` (a customer with orders): which error number?
@@{{p3_error:>{choices}}}@@
""":
        """
**Question.** `DELETE FROM customers WHERE id = {cid}` (un client qui a des commandes) : quel numéro
d'erreur ? @@{{p3_error:>{choices}}}@@
""",
    """
**Hint 1.** Type the `DELETE` in the database `libris` once the five files are imported: the number
follows the word `ERROR`, and the message names the constraint that refuses. If the row is deleted, the
foreign key of `orders` is missing: create it and import again.
""": """
**Indice 1.** Tapez le `DELETE` dans la base `libris` une fois les cinq fichiers importés : le numéro
suit le mot `ERROR`, et le message nomme la contrainte qui refuse. Si la ligne est supprimée, la clé
étrangère de `orders` manque : créez-la et refaites l'import.
""",
    'the database libris in utf8mb4':
        'la base libris en utf8mb4',
    'the columns of orders: types, NOT NULL, default, numbering':
        'les colonnes de orders : types, NOT NULL, défaut, numérotation',
    'order_items: its types and the primary key (order_id, book_id)':
        'order_items : ses types et la clé primaire (order_id, book_id)',
    'order_items: the quantity checked greater than 0':
        'order_items : la quantité vérifiée supérieure à 0',
    'orders → customers, a customer with orders cannot be deleted':
        'orders → customers, un client qui a des commandes ne peut pas être supprimé',
    'order_items → orders, deleted with their order':
        'order_items → orders, supprimées avec leur commande',
    'order_items → books, a sold book cannot be deleted':
        'order_items → books, un livre vendu ne peut pas être supprimé',
    'the five tables imported: every row':
        'les cinq tables importées : toutes les lignes',
    'orders imported with their ids, dates and statuses':
        'orders importée avec ses ids, ses dates et ses statuts',
    'order_items imported with their quantities and prices':
        'order_items importée avec ses quantités et ses prix',
    'the title with an emoji intact':
        'le titre avec un emoji intact',
    'the error of a delete refused by a foreign key':
        "l'erreur d'une suppression refusée par une clé étrangère",
    'Part 4 — SQL queries and a view':
        'Partie 4 — Requêtes SQL et une vue',
    'SQL queries and a view':
        'Requêtes SQL et une vue',
    """
Section @@ref:sql@@. The database `history` of `db1` holds the sales of {year}: `authors`, `books`,
`customers`, `orders`, `order_items` (`DESCRIBE` them). Answer with SQL queries; the revenue of a line is
`quantity × unit_price`.
""":
        """
Section @@ref:sql@@. La base `history` de `db1` contient les ventes de {year} : `authors`, `books`,
`customers`, `orders`, `order_items` (faites-en `DESCRIBE`). Répondez par des requêtes SQL ; le chiffre
d'affaires d'une ligne est `quantity × unit_price`.
""",
    """
**Hint 1.** The long `SELECT` of section @@ref:sql@@ holds nearly every clause you need; the list under
it explains `LEFT JOIN`, `HAVING` and the ranges of dates, and the paragraph after it shows a view.
""": """
**Indice 1.** Le long `SELECT` de la section @@ref:sql@@ contient presque toutes les clauses dont vous
avez besoin ; la liste qui le suit explique `LEFT JOIN`, `HAVING` et les intervalles de dates, et le
paragraphe d'après montre une vue.
""",
    """
**Hint 2.**

- Query 1: a customer who ordered twice counts once (`DISTINCT`). `ordered_at` holds an hour: a range
  that ends with `<=` on the last day stops at its midnight; write `<` with the first day of the next
  month.
- Queries 2 and 3 and the view: copies are a sum of `quantity`, not a number of lines; the price is the
  one of the line sold (`unit_price`), not the present one of `books`.
- Query 4: a plain `JOIN` never shows a customer without orders. Query 5: the condition on the number of
  books is about a group, `WHERE` does not know it; and do not join the sales, a book sold often would
  weigh more.
- The view: name its three columns with `AS`, and group by the number of the author.
""": """
**Indice 2.**

- Requête 1 : un client qui a commandé deux fois compte une fois (`DISTINCT`). `ordered_at` contient une
  heure : un intervalle qui finit par `<=` sur le dernier jour s'arrête à son minuit ; écrivez `<` avec
  le premier jour du mois suivant.
- Requêtes 2 et 3 et la vue : les exemplaires sont une somme de `quantity`, pas un nombre de lignes ; le
  prix est celui de la ligne vendue (`unit_price`), pas le prix actuel de `books`.
- Requête 4 : un simple `JOIN` ne montre jamais un client sans commande. Requête 5 : la condition sur le
  nombre de livres porte sur un groupe, `WHERE` ne le connaît pas ; et ne joignez pas les ventes, un
  livre souvent vendu pèserait plus.
- La vue : nommez ses trois colonnes avec `AS`, et groupez par le numéro de l'auteur.
""",
    """
**Hint 3.** On `db1`, `mariadb history`. The view:

```sql
{view}```

and the five queries:

```sql
{queries}```
""": """
**Indice 3.** Sur `db1`, `mariadb history`. La vue :

```sql
{view}```

et les cinq requêtes :

```sql
{queries}```
""",
    """
**Solution.** In the database `history`:

```sql
{sql}
```

Expected: 1. {q_month}; 2. {q_isbn}; 3. {q_city}; 4. {q_never}; 5. {q_author} (the second line of the
queries 2 and 5 shows the maximum is not shared). The view:

```sql
{view}
```
""":
        """
**Solution.** Dans la base `history` :

```sql
{sql}
```

Attendu : 1. {q_month} ; 2. {q_isbn} ; 3. {q_city} ; 4. {q_never} ; 5. {q_author} (la deuxième ligne des
requêtes 2 et 5 montre que le maximum n'est pas partagé). La vue :

```sql
{view}
```
""",
    """
1. How many different customers placed at least one order (any status) during the month {period}?
   @@{{q_month:[0-9]+}}@@
2. Counting the paid and shipped orders only, which book sold the most copies? Its ISBN:
   @@{{q_isbn:[0-9 -]+}}@@
3. What is the revenue of the shipped orders of the customers living in {city}? @@{{q_city:[0-9.,]+}}@@
4. How many customers never placed any order? @@{{q_never:[0-9]+}}@@
5. Among the authors with at least three books in `books`, whose books have the highest average price?
   Their name: @@{{q_author:.+}}@@
6. Create the view `history.sales_by_author` with the columns `author` (the name), `copies` and `revenue`:
   one row per author who sold at least one copy, paid and shipped orders only.
""":
        """
1. Combien de clients différents ont passé au moins une commande (tous statuts) pendant le mois {period} ?
   @@{{q_month:[0-9]+}}@@
2. En ne comptant que les commandes payées et expédiées, quel livre s'est vendu au plus grand nombre
   d'exemplaires ? Son ISBN : @@{{q_isbn:[0-9 -]+}}@@
3. Quel est le chiffre d'affaires des commandes expédiées des clients qui habitent à {city} ?
   @@{{q_city:[0-9.,]+}}@@
4. Combien de clients n'ont jamais passé de commande ? @@{{q_never:[0-9]+}}@@
5. Parmi les auteurs qui ont au moins trois livres dans `books`, lequel a les livres au prix moyen le plus
   élevé ? Son nom : @@{{q_author:.+}}@@
6. Créez la vue `history.sales_by_author` avec les colonnes `author` (le nom), `copies` et `revenue` : une
   ligne par auteur qui a vendu au moins un exemplaire, commandes payées et expédiées seulement.
""",
    """
**Hint 1.** Each value is in the result of the query with the same number. For 2 and 5, sort in
decreasing order: the answer is on the first line (the ISBN, the name as it is written in `authors`).
For 3, the sum with its two decimals.
""": """
**Indice 1.** Chaque valeur est dans le résultat de la requête du même numéro. Pour 2 et 5, triez par
ordre décroissant : la réponse est sur la première ligne (l'ISBN, le nom tel qu'il est écrit dans
`authors`). Pour 3, la somme avec ses deux décimales.
""",
    'the customers of one month (COUNT DISTINCT)':
        "les clients d'un mois (COUNT DISTINCT)",
    'the best-selling book (JOIN, GROUP BY, ORDER BY)':
        'le livre le plus vendu (JOIN, GROUP BY, ORDER BY)',
    'the revenue of a city (three tables, SUM)':
        "le chiffre d'affaires d'une ville (trois tables, SUM)",
    'the customers without orders (LEFT JOIN)':
        'les clients sans commande (LEFT JOIN)',
    'the author with the highest average price (HAVING)':
        "l'auteur au prix moyen le plus élevé (HAVING)",
    'the view sales_by_author: one exact row per author':
        'la vue sales_by_author : une ligne exacte par auteur',
    'Part 5 — Accounts, roles and remote access':
        'Partie 5 — Comptes, rôles et accès distant',
    'Accounts, roles and remote access':
        'Comptes, rôles et accès distant',
    """
Section @@ref:privileges@@. On `db1`:

1. MariaDB must accept connections from the network (it listens on 127.0.0.1 only).
2. The shop application runs on `app` ({app}): create the account `shop` usable from `app` only (give its
   address: name resolution may be off, part 1), password `{shop_pw}`, at most {limit} simultaneous
   connections, with `SELECT`, `INSERT`, `UPDATE` and `DELETE` on the database `libris` and nothing else (the
   database may not exist yet: privileges can be given before).
3. The analysts work on `admin` ({admin}): create the role `reporting`, which may read the whole database
   `history`, and the account `analyst` usable from `admin` only, password `{analyst_pw}`, whose only
   privilege is the role `reporting`, active as soon as it logs in (no `SET ROLE` needed).

Test from `app`: `mariadb -h db1 -u shop -p`; from `admin`: `mariadb -h db1 -u analyst -p history`.
""":
        """
Section @@ref:privileges@@. Sur `db1` :

1. MariaDB doit accepter les connexions venant du réseau (il n'écoute que sur 127.0.0.1).
2. L'application de la boutique tourne sur `app` ({app}) : créez le compte `shop` utilisable depuis `app`
   seulement (donnez son adresse : la résolution de noms est peut-être désactivée, partie 1), mot de passe
   `{shop_pw}`, au plus {limit} connexions simultanées, avec `SELECT`, `INSERT`, `UPDATE` et `DELETE` sur la
   base `libris` et rien d'autre (la base n'existe peut-être pas encore : les privilèges peuvent être donnés
   avant).
3. Les analystes travaillent sur `admin` ({admin}) : créez le rôle `reporting`, qui peut lire toute la base
   `history`, et le compte `analyst` utilisable depuis `admin` seulement, mot de passe `{analyst_pw}`, dont le
   seul privilège est le rôle `reporting`, actif dès la connexion (sans `SET ROLE`).

Testez depuis `app` : `mariadb -h db1 -u shop -p` ; depuis `admin` : `mariadb -h db1 -u analyst -p history`.
""",
    """
**Hint 1.** Section @@ref:privileges@@: the paragraph about the three things a remote access needs, the
resource limits, the four statements of a role, and the table of the errors of the client. The variable
to change is in the table of section @@ref:config@@.
""": """
**Indice 1.** Section @@ref:privileges@@ : le paragraphe sur les trois choses qu'il faut à un accès
distant, les limites de ressources, les quatre instructions d'un rôle, et le tableau des erreurs du
client. La variable à changer est dans le tableau de la section @@ref:config@@.
""",
    """
**Hint 2.**

- `Can't connect to server on 'db1' (115)`: MariaDB does not listen on the network (`ss -ltn` on `db1`),
  or was not restarted. `Host '...' is not allowed to connect`, at the end of a message about TLS: the
  server answers, but no account has the address of this client.
- The host part of both accounts is an address: `%` would let every machine in.
- The role was granted, but `Access denied for user 'analyst'... to database 'history'`: it is not
  active at the login, `SELECT CURRENT_ROLE();` says `NULL`. A second statement makes it the default
  role.
- `SHOW GRANTS FOR ...` must show nothing more than what is asked: `USAGE` means no privilege.
""": """
**Indice 2.**

- `Can't connect to server on 'db1' (115)` : MariaDB n'écoute pas sur le réseau (`ss -ltn` sur `db1`),
  ou n'a pas été redémarré. `Host '...' is not allowed to connect`, à la fin d'un message sur TLS : le
  serveur répond, mais aucun compte n'a l'adresse de ce client.
- La partie hôte des deux comptes est une adresse : `%` laisserait entrer toutes les machines.
- Le rôle a été donné, mais `Access denied for user 'analyst'... to database 'history'` : il n'est pas
  actif à la connexion, `SELECT CURRENT_ROLE();` donne `NULL`. Une deuxième instruction en fait le rôle
  par défaut.
- `SHOW GRANTS FOR ...` ne doit rien montrer de plus que ce qui est demandé : `USAGE` veut dire aucun
  privilège.
""",
    """
**Hint 3.** On `db1`, the file `{confdir}/62-network.cnf`:

```ini
{cnf}```

then `systemctl restart mariadb`, and in `mariadb`:

```sql
{sql}```
""": """
**Indice 3.** Sur `db1`, le fichier `{confdir}/62-network.cnf` :

```ini
{cnf}```

puis `systemctl restart mariadb`, et dans `mariadb` :

```sql
{sql}```
""",
    """
**Solution.**

```ini
{cnf}
```

`systemctl restart mariadb` (`ss -ltn` shows `0.0.0.0:3306`), then:

```sql
{sql}
```

From `app`, `SELECT CURRENT_USER();` gives `shop@{app}`; from another machine the client gets `1130 - Host
'...' is not allowed to connect` (inside the TLS error 2002 of the 11.8 client). As analyst, `INSERT INTO
history.authors (id, name) VALUES (999, 'X')` gives `ERROR 1142 (42000): INSERT command denied to user`.
""":
        """
**Solution.** Dans un fichier d'options :

```ini
{cnf}
```

`systemctl restart mariadb` (`ss -ltn` montre `0.0.0.0:3306`), puis :

```sql
{sql}
```

Depuis `app`, `SELECT CURRENT_USER();` donne `shop@{app}` ; depuis une autre machine le client reçoit
`1130 - Host '...' is not allowed to connect` (dans l'erreur TLS 2002 du client 11.8). En tant qu'analyst,
`INSERT INTO history.authors (id, name) VALUES (999, 'X')` donne `ERROR 1142 (42000): INSERT command denied
to user`.
""",
    """
**Question.** As `analyst`, `INSERT INTO history.authors (id, name) VALUES (999, 'X')` is refused: with which
error number? @@{{p5_error:>{choices}}}@@
""":
        """
**Question.** En tant qu'`analyst`, `INSERT INTO history.authors (id, name) VALUES (999, 'X')` est refusé :
avec quel numéro d'erreur ? @@{{p5_error:>{choices}}}@@
""",
    """
**Hint 1.** From `admin`, log in as `analyst` and type the `INSERT` of the question: the number follows
the word `ERROR`, and the message names the command that is denied. If the message is about the
database, the role is not active yet.
""": """
**Indice 1.** Depuis `admin`, connectez-vous en tant que `analyst` et tapez l'`INSERT` de la question :
le numéro suit le mot `ERROR`, et le message nomme la commande refusée. Si le message parle de la base,
le rôle n'est pas encore actif.
""",
    'db1 accepts network connections':
        'db1 accepte les connexions réseau',
    'the account shop works from app':
        'le compte shop fonctionne depuis app',
    'the account shop is refused from another machine':
        'le compte shop est refusé depuis une autre machine',
    'shop: SELECT, INSERT, UPDATE, DELETE on libris only, from app only':
        'shop : SELECT, INSERT, UPDATE, DELETE sur libris seulement, depuis app seulement',
    'shop: its limit of simultaneous connections':
        'shop : sa limite de connexions simultanées',
    'the role reporting reads the database history':
        'le rôle reporting lit la base history',
    'analyst reads history from admin without SET ROLE':
        'analyst lit history depuis admin sans SET ROLE',
    'analyst has no privilege but its role':
        "analyst n'a aucun privilège hormis son rôle",
    'the error of a statement without its privilege':
        "l'erreur d'une instruction sans son privilège",
    'Part 6 — Backups: logical and physical':
        'Partie 6 — Sauvegardes : logique et physique',
    'Backups: logical and physical':
        'Sauvegardes : logique et physique',
    """
Section @@ref:backups@@. On `stock`, the warehouse server (database `warehouse`):

1. Create the account `backup@localhost`, password `{pw}`, with only what `mariadb-dump` needs (`SELECT`,
   `SHOW VIEW`, `TRIGGER`, `LOCK TABLES`, `EVENT`, on `*.*`), and write its credentials in `{cnf}` (group
   `[mariadb-dump]`), readable by root only.
2. Write the script `{script}`: a consistent dump of the database `warehouse` with its procedures and
   triggers, made as `backup` through that file, compressed into
   `{dir}/warehouse-YYYYmmdd-HHMMSS.sql.gz`; it then deletes the files `warehouse-*.sql.gz` of that
   directory older than 7 days. The script must fail when the dump fails.
3. Run it every day at 02:30: a systemd timer `{unit}.timer` (with its service `{unit}.service`), or cron.
4. Take a physical backup of the server with mariabackup into `{physical}` and prepare it (ready to be
   copied back).

The evaluation runs your script, checks the dump it wrote, then removes it.
""":
        """
Section @@ref:backups@@. Sur `stock`, le serveur de l'entrepôt (base `warehouse`) :

1. Créez le compte `backup@localhost`, mot de passe `{pw}`, avec seulement ce dont `mariadb-dump` a besoin
   (`SELECT`, `SHOW VIEW`, `TRIGGER`, `LOCK TABLES`, `EVENT`, sur `*.*`), et écrivez ses identifiants dans `{cnf}`
   (groupe `[mariadb-dump]`), lisible par root seulement.
2. Écrivez le script `{script}` : une sauvegarde cohérente de la base `warehouse` avec ses procédures et ses
   déclencheurs, faite en tant que `backup` grâce à ce fichier, compressée dans
   `{dir}/warehouse-YYYYmmdd-HHMMSS.sql.gz` ; il supprime ensuite les fichiers `warehouse-*.sql.gz` de ce
   répertoire vieux de plus de 7 jours. Le script doit échouer quand la sauvegarde échoue.
3. Lancez-le tous les jours à 02:30 : un timer systemd `{unit}.timer` (avec son service `{unit}.service`),
   ou cron.
4. Faites une sauvegarde physique du serveur avec mariabackup dans `{physical}` et préparez-la (prête à être
   recopiée).

L'évaluation lance votre script, vérifie la sauvegarde qu'il a écrite, puis la supprime.
""",
    """
**Hint 1.** Section @@ref:backups@@, in the order of the question: the option file of a program and the
privileges of an account that only dumps, the example of a script, the paragraph about the timer and
cron, then the commands of mariabackup.
""": """
**Indice 1.** Section @@ref:backups@@, dans l'ordre de la question : le fichier d'options d'un programme
et les privilèges d'un compte qui ne fait que sauvegarder, l'exemple de script, le paragraphe sur le
timer et cron, puis les commandes de mariabackup.
""",
    """
**Hint 2.**

- `--defaults-extra-file` must come first on the line of `mariadb-dump`: elsewhere it is an
  `unknown variable`.
- Put a wrong password in `{cnf}` for a moment and run `{script}; echo $?`: a script without `pipefail`
  says 0 although the dump failed, because `gzip` succeeded.
- `zgrep -l PROCEDURE {dir}/*.sql.gz` must name your dump too. If it does not, look at `SHOW GRANTS FOR
  'backup'@'localhost'`: privileges on `warehouse.*` only leave the procedure out, without any message.
- It is the timer that is enabled, not the service: `systemctl list-timers` must show `{unit}.timer`
  with its next run at 02:30. The script needs the execution right.
- `mariadb-backup --backup` refuses a directory that already holds a backup (`File exists`): empty it
  before a second try. Both commands end with `completed OK!`; without the second one the backup cannot
  be used.
""": """
**Indice 2.**

- `--defaults-extra-file` doit venir en premier sur la ligne de `mariadb-dump` : ailleurs, c'est une
  `unknown variable`.
- Mettez un instant un mauvais mot de passe dans `{cnf}` et lancez `{script}; echo $?` : un script sans
  `pipefail` donne 0 alors que la sauvegarde a échoué, parce que `gzip` a réussi.
- `zgrep -l PROCEDURE {dir}/*.sql.gz` doit nommer aussi votre sauvegarde. Sinon, regardez `SHOW GRANTS FOR
  'backup'@'localhost'` : des privilèges sur `warehouse.*` seulement laissent la procédure de côté, sans
  aucun message.
- C'est le timer qu'on active, pas le service : `systemctl list-timers` doit montrer `{unit}.timer` avec
  sa prochaine exécution à 02:30. Le script a besoin du droit d'exécution.
- `mariadb-backup --backup` refuse un répertoire qui contient déjà une sauvegarde (`File exists`) :
  videz-le avant un deuxième essai. Les deux commandes finissent par `completed OK!` ; sans la seconde,
  la sauvegarde est inutilisable.
""",
    """
**Hint 3.** On `stock`, in `mariadb`:

```sql
{sql}```

The file `{cnf_path}`:

```ini
{cnf}```

The script `{path}`:

```sh
{script}```

The files `{unit}.service` and `{unit}.timer` of `/etc/systemd/system/`:

```ini
{service}```

```ini
{timer}```

Then, in a shell:

```
chmod 600 {cnf_path}
chmod 755 {path}
systemctl daemon-reload
systemctl enable --now {unit}.timer
mariadb-backup --backup --target-dir={physical}
mariadb-backup --prepare --target-dir={physical}
```
""": """
**Indice 3.** Sur `stock`, dans `mariadb` :

```sql
{sql}```

Le fichier `{cnf_path}` :

```ini
{cnf}```

Le script `{path}` :

```sh
{script}```

Les fichiers `{unit}.service` et `{unit}.timer` de `/etc/systemd/system/` :

```ini
{service}```

```ini
{timer}```

Puis, dans un shell :

```
chmod 600 {cnf_path}
chmod 755 {path}
systemctl daemon-reload
systemctl enable --now {unit}.timer
mariadb-backup --backup --target-dir={physical}
mariadb-backup --prepare --target-dir={physical}
```
""",
    """
**Solution.**

```sql
{sql}
```

```ini
{cnf}
```

`chmod 600 {cnf_path}`; the script (`chmod 755`):

```sh
{script}
```

Two units, then `systemctl daemon-reload; systemctl enable --now {unit}.timer` (`systemctl list-timers`):

```ini
{service}

{timer}
```

(With cron instead: `30 2 * * * {script_path}` in `crontab -e`, and `systemctl enable --now cron`.)
Physical backup:

```sh
mariadb-backup --backup --target-dir={physical}
mariadb-backup --prepare --target-dir={physical}
```

`mariadb_backup_checkpoints` then says `backup_type = log-applied`; `mariadb_backup_binlog_info` holds the
binary log file, position and GTID of the backup (`mariadb_backup_info` gives them too, on its line
`binlog_pos`: both answers are accepted).
""":
        """
**Solution.** Le compte et ses identifiants :

```sql
{sql}
```

```ini
{cnf}
```

`chmod 600 {cnf_path}` ; le script (`chmod 755`) :

```sh
{script}
```

Deux unités, puis `systemctl daemon-reload; systemctl enable --now {unit}.timer` (`systemctl list-timers`) :

```ini
{service}

{timer}
```

(Avec cron à la place : `30 2 * * * {script_path}` dans `crontab -e`, et `systemctl enable --now cron`.)
Sauvegarde physique :

```sh
mariadb-backup --backup --target-dir={physical}
mariadb-backup --prepare --target-dir={physical}
```

`mariadb_backup_checkpoints` indique alors `backup_type = log-applied` ; `mariadb_backup_binlog_info`
contient le fichier, la position et le GTID du journal binaire au moment de la sauvegarde
(`mariadb_backup_info` les donne aussi, sur sa ligne `binlog_pos` : les deux réponses sont acceptées).
""",
    """
**Question.** Which file of the physical backup gives the binary log position and the GTID of the backup?
@@{{p6_file:>{choices}}}@@
""":
        """
**Question.** Quel fichier de la sauvegarde physique donne la position du journal binaire et le GTID de la
sauvegarde ? @@{{p6_file:>{choices}}}@@
""",
    """
**Hint 1.** Open the small text files of `{physical}` with `cat` (end of section @@ref:backups@@) and look
for the name of a binary log file, with a position and a GTID beside it. Two of them show the three: either
one is a right answer.
""": """
**Indice 1.** Ouvrez les petits fichiers texte de `{physical}` avec `cat` (fin de la section
@@ref:backups@@) et cherchez le nom d'un fichier du journal binaire, avec une position et un GTID à côté.
Deux d'entre eux montrent les trois : l'un ou l'autre est une bonne réponse.
""",
    'the script writes a complete compressed dump':
        'le script écrit une sauvegarde complète et compressée',
    'the dump holds the tables and the procedure':
        'la sauvegarde contient les tables et la procédure',
    'the dumps older than 7 days removed, the others kept':
        'les sauvegardes de plus de 7 jours supprimées, les autres gardées',
    'the script runs every day at 02:30 (timer or cron)':
        'le script tourne tous les jours à 02:30 (timer ou cron)',
    'backup@localhost dumps with the dump privileges only':
        'backup@localhost sauvegarde avec les seuls privilèges de sauvegarde',
    'the credentials in an option file readable by root only':
        "les identifiants dans un fichier d'options lisible par root seulement",
    'a prepared mariabackup backup':
        'une sauvegarde mariabackup préparée',
    'the file of the binary log position':
        'le fichier de la position du journal binaire',
    'Part 7 — Point-in-time recovery':
        'Partie 7 — Restauration à un instant donné',
    'Point-in-time recovery':
        'Restauration à un instant donné',
    """
Section @@ref:binlog@@. On `stock` the binary log is on (`{binlog_dir}/mariadb-bin.*`). This morning's
full backup is `{dump}` (made with `--master-data=2`). The warehouse went on working after it, until a
maintenance script ran, in one transaction, `UPDATE items SET quantity = 0` and `DELETE FROM movements`. A
few transactions were committed after it (new items, their deliveries, new prices).

1. Find the faulty transaction in the binary log.
2. Bring the database `warehouse` back, on `stock` itself, to its state just before the faulty
   transaction: restore the full backup, then replay the binary log from the position of the backup up
   to the faulty transaction excluded.
""":
        """
Section @@ref:binlog@@. Sur `stock` le journal binaire est activé (`{binlog_dir}/mariadb-bin.*`). La
sauvegarde complète de ce matin est `{dump}` (faite avec `--master-data=2`). L'entrepôt a continué de
travailler après elle, jusqu'à ce qu'un script de maintenance exécute, en une seule transaction,
`UPDATE items SET quantity = 0` et `DELETE FROM movements`. Quelques transactions ont été validées après lui
(de nouveaux articles, leurs livraisons, de nouveaux prix).

1. Trouvez la transaction fautive dans le journal binaire.
2. Ramenez la base `warehouse`, sur `stock` même, à son état juste avant la transaction fautive : restaurez
   la sauvegarde complète, puis rejouez le journal binaire depuis la position de la sauvegarde jusqu'à la
   transaction fautive exclue.
""",
    """
**Hint 1.** Section @@ref:binlog@@ gives the four steps of a point-in-time recovery and the options of
`mariadb-binlog`, with the event that marks the beginning of a transaction.
""": """
**Indice 1.** La section @@ref:binlog@@ donne les quatre étapes d'une restauration à un instant donné et
les options de `mariadb-binlog`, avec l'événement qui marque le début d'une transaction.
""",
    """
**Hint 2.**

- Two positions to find: where the replay starts is in the header of `{dump}` (`zcat`), where it stops
  is in the binary log.
- The number after `# at` is the position of the event **below** it. Stop at the one just above the line
  `GTID ... trans` of the faulty transaction, not at the one of its `DELETE`.
- Restore first, replay next: the dump drops and creates the two tables again. This also makes a wrong
  try harmless: start again from the dump.
- `SELECT SUM(quantity) FROM items;` at 0, or `movements` nearly empty: the faulty transaction was
  replayed too.
""": """
**Indice 2.**

- Deux positions à trouver : celle où le rejeu commence est dans l'en-tête de `{dump}` (`zcat`), celle
  où il s'arrête est dans le journal binaire.
- Le nombre qui suit `# at` est la position de l'événement écrit **en dessous**. Arrêtez-vous à celui
  qui est juste au-dessus de la ligne `GTID ... trans` de la transaction fautive, pas à celui de son
  `DELETE`.
- Restaurez d'abord, rejouez ensuite : la sauvegarde supprime et recrée les deux tables. Un essai manqué
  est donc sans conséquence : repartez de la sauvegarde.
- `SELECT SUM(quantity) FROM items;` à 0, ou `movements` presque vide : la transaction fautive a été
  rejouée aussi.
""",
    """
**Hint 3.** On `stock`, the first command gives `FILE` (`MASTER_LOG_FILE`) and `START`
(`MASTER_LOG_POS`):

```
zcat {dump} | grep -m1 'CHANGE MASTER TO'
```

In the output of the second one, `STOP` is the number of the first `# at` line, the one above `GTID`:

```
mariadb-binlog {dir}/FILE | grep -B14 'DELETE FROM movements'
```

Then, with your three values:

```
zcat {dump} | mariadb
mariadb-binlog --start-position=START --stop-position=STOP {dir}/FILE | mariadb
```
""": """
**Indice 3.** Sur `stock`, la première commande donne `FILE` (`MASTER_LOG_FILE`) et `START`
(`MASTER_LOG_POS`) :

```
zcat {dump} | grep -m1 'CHANGE MASTER TO'
```

Dans la sortie de la deuxième, `STOP` est le nombre de la première ligne `# at`, celle qui est au-dessus
de `GTID` :

```
mariadb-binlog {dir}/FILE | grep -B14 'DELETE FROM movements'
```

Puis, avec vos trois valeurs :

```
zcat {dump} | mariadb
mariadb-binlog --start-position=START --stop-position=STOP {dir}/FILE | mariadb
```
""",
    """
**Solution.**

```sh
{pitr}
```

The header of the dump gives `MASTER_LOG_FILE='{file}'`; in `mariadb-binlog` the transaction starts with
`# at <position>` followed by `... GTID {gtid} trans`, then the `UPDATE` and the `DELETE`. `--stop-datetime`
works too (the faulty transaction is alone in its second). Check: `SELECT SUM(quantity) FROM items;
SELECT COUNT(*) FROM movements;`.
""":
        """
**Solution.** Sur `stock` :

```sh
{pitr}
```

L'en-tête de la sauvegarde donne `MASTER_LOG_FILE='{file}'` ; dans `mariadb-binlog` la transaction commence
par `# at <position>` suivi de `... GTID {gtid} trans`, puis l'`UPDATE` et le `DELETE`. `--stop-datetime`
marche aussi (la transaction fautive est seule dans sa seconde). Vérifier : `SELECT SUM(quantity) FROM
items; SELECT COUNT(*) FROM movements;`.
""",
    """
**Questions.** From which binary log file must the replay start? @@{p7_file:[A-Za-z0-9._-]+}@@

Which GTID does the faulty transaction carry? @@{p7_gtid:[0-9 -]+}@@
""":
        """
**Questions.** À partir de quel fichier du journal binaire le rejeu doit-il commencer ?
@@{p7_file:[A-Za-z0-9._-]+}@@

Quel GTID porte la transaction fautive ? @@{p7_gtid:[0-9 -]+}@@
""",
    """
**Hint 1.** The file is named in the comment `CHANGE MASTER TO` of the header of `{dump}`. The GTID has
three numbers separated by dashes: it follows the word `GTID` in the output of `mariadb-binlog`, on the
line that opens the transaction of the `UPDATE` and the `DELETE`.
""": """
**Indice 1.** Le fichier est nommé dans le commentaire `CHANGE MASTER TO` de l'en-tête de `{dump}`. Le
GTID est fait de trois nombres séparés par des tirets : il suit le mot `GTID` dans la sortie de
`mariadb-binlog`, sur la ligne qui ouvre la transaction de l'`UPDATE` et du `DELETE`.
""",
    'the quantities just before the faulty transaction':
        'les quantités juste avant la transaction fautive',
    'the movements recorded before the faulty transaction':
        'les mouvements enregistrés avant la transaction fautive',
    'the binary log file of the replay':
        'le fichier du journal binaire du rejeu',
    'the GTID of the faulty transaction':
        'le GTID de la transaction fautive',
    'Part 8 — Replication':
        'Partie 8 — Réplication',
    """
Section @@ref:replication@@. `db2` ({db2}) must become a replica of `db1`. An intern prepared it, but
MariaDB does not start there.

1. Find out why and repair `db2` (two faults). MariaDB starts at boot on `db2`.
2. In option files: on `db1` the binary log on and `server_id = 1`; on `db2` `server_id = 2` and the
   server read-only for the ordinary accounts.
3. On `db1`, the account `repl` usable from `db2` only, password `{pw}`, with the replication privilege
   only.
4. Copy the databases of `db1` to `db2` together with the position of the copy, then start the
   replication from it, using the GTIDs.

Test: a row written on `db1` appears on `db2` at once; `SHOW REPLICA STATUS\\G` on `db2`.
""":
        """
Section @@ref:replication@@. `db2` ({db2}) doit devenir un réplica de `db1`. Un stagiaire l'a préparé, mais
MariaDB n'y démarre pas.

1. Trouvez pourquoi et réparez `db2` (deux fautes). MariaDB démarre au boot sur `db2`.
2. Dans des fichiers d'options : sur `db1` le journal binaire activé et `server_id = 1` ; sur `db2`
   `server_id = 2` et le serveur en lecture seule pour les comptes ordinaires.
3. Sur `db1`, le compte `repl` utilisable depuis `db2` seulement, mot de passe `{pw}`, avec le seul privilège
   de réplication.
4. Copiez les bases de `db1` vers `db2` avec la position de la copie, puis démarrez la réplication à partir
   d'elle, en utilisant les GTID.

Test : une ligne écrite sur `db1` apparaît aussitôt sur `db2` ; `SHOW REPLICA STATUS\\G` sur `db2`.
""",
    """
**Hint 1.** Section @@ref:replication@@: its last paragraph says where to read why a server does not
start; the rest follows the order of the question (the requirements and the account, the copy,
`CHANGE MASTER TO`, the fields to read). The options of the binary log are in section @@ref:binlog@@.
""": """
**Indice 1.** Section @@ref:replication@@ : son dernier paragraphe dit où lire pourquoi un serveur ne
démarre pas ; le reste suit l'ordre de la question (les conditions et le compte, la copie,
`CHANGE MASTER TO`, les champs à lire). Les options du journal binaire sont dans la section
@@ref:binlog@@.
""",
    """
**Hint 2.**

- One fault of `db2` hides the other: repair the first `[ERROR]` line of `journalctl -u mariadb`, start
  again, and read the new one. `Errcode: 13` is about the owner of a file, `unknown variable` about an
  option file.
- Configure and restart `db1` **before** the copy: without a binary log `mariadb-dump` stops with
  `You are not using binary logging`. `db1` must also listen on the network.
- `Slave_IO_Running: Connecting` with `Access denied` in `Last_IO_Error`: the account `repl`, its
  password or its host. `Slave_SQL_Running: No`: read `Last_SQL_Error`; a copy made without
  `--flush-privileges` stops the replication at the first statement about an account.
- After a restart of `db1`, the replica may take a minute to come back: wait before you change anything.
""": """
**Indice 2.**

- Une faute de `db2` cache l'autre : réparez la première ligne `[ERROR]` de `journalctl -u mariadb`,
  redémarrez, et lisez la nouvelle. `Errcode: 13` concerne le propriétaire d'un fichier,
  `unknown variable` un fichier d'options.
- Configurez et redémarrez `db1` **avant** la copie : sans journal binaire, `mariadb-dump` s'arrête sur
  `You are not using binary logging`. `db1` doit aussi écouter sur le réseau.
- `Slave_IO_Running: Connecting` avec `Access denied` dans `Last_IO_Error` : le compte `repl`, son mot
  de passe ou son hôte. `Slave_SQL_Running: No` : lisez `Last_SQL_Error` ; une copie faite sans
  `--flush-privileges` arrête la réplication à la première instruction qui concerne un compte.
- Après un redémarrage de `db1`, le réplica peut mettre une minute à revenir : attendez avant de changer
  quoi que ce soit.
""",
    """
**Hint 3.** On `db1`, the file `{confdir}/64-replication.cnf`:

```ini
{db1_cnf}```

then `systemctl restart mariadb`, and in `mariadb`:

```sql
{repl}```

On `db2`, the whole content of `{confdir}/70-replica.cnf`:

```ini
{db2_cnf}```

then:

```
chown -R mysql:mysql /var/lib/mysql
systemctl enable --now mariadb
```

The copy, on `db1`:

```
mariadb-dump --all-databases --flush-privileges --single-transaction --master-data=1 --gtid \\
    --routines --events > /shared/seed.sql
```

On `db2`, `mariadb < /shared/seed.sql`, then in `mariadb`:

```sql
{change}```
""": """
**Indice 3.** Sur `db1`, le fichier `{confdir}/64-replication.cnf` :

```ini
{db1_cnf}```

puis `systemctl restart mariadb`, et dans `mariadb` :

```sql
{repl}```

Sur `db2`, tout le contenu de `{confdir}/70-replica.cnf` :

```ini
{db2_cnf}```

puis :

```
chown -R mysql:mysql /var/lib/mysql
systemctl enable --now mariadb
```

La copie, sur `db1` :

```
mariadb-dump --all-databases --flush-privileges --single-transaction --master-data=1 --gtid \\
    --routines --events > /shared/seed.sql
```

Sur `db2`, `mariadb < /shared/seed.sql`, puis dans `mariadb` :

```sql
{change}```
""",
    """
**Solution.** On `db2`, `journalctl -u mariadb` shows first `Can't create/write to file
'./ddl_recovery.log' (Errcode: 13 "Permission denied")`: the data directory belongs to root, `chown -R
mysql:mysql /var/lib/mysql`; the next start stops on `unknown variable 'bind-adress=0.0.0.0'` (a typo of
`70-replica.cnf`, and db2 does not need it). Then:

```ini
{db1_cnf}

{db2_cnf}
```

`systemctl restart mariadb` on both (`systemctl enable mariadb` on db2). On `db1`:

```sql
{repl}
```

```sh
mariadb-dump --all-databases --flush-privileges --single-transaction --master-data=1 --gtid --routines \\
    --events > /shared/seed.sql
```

On `db2`: `mariadb < /shared/seed.sql` (it sets `gtid_slave_pos`; without `--flush-privileges`, run `FLUSH
PRIVILEGES` after it, or the first replicated statement about an account stops the replication), then:

```sql
{change}
SHOW REPLICA STATUS\\G
```

`Slave_IO_Running: Yes`, `Slave_SQL_Running: Yes`, `Using_Gtid: Slave_Pos`. After a restart of db1 the
replica reconnects within 60 s: an evaluation in between finds the replication stopped.
""":
        """
**Solution.** Sur `db2`, `journalctl -u mariadb` montre d'abord `Can't create/write to file
'./ddl_recovery.log' (Errcode: 13 "Permission denied")` : le répertoire des données appartient à root,
`chown -R mysql:mysql /var/lib/mysql` ; le démarrage suivant s'arrête sur `unknown variable
'bind-adress=0.0.0.0'` (une faute de frappe de `70-replica.cnf`, et db2 n'en a pas besoin). Ensuite :

```ini
{db1_cnf}

{db2_cnf}
```

`systemctl restart mariadb` sur les deux (`systemctl enable mariadb` sur db2). Sur `db1` :

```sql
{repl}
```

```sh
mariadb-dump --all-databases --flush-privileges --single-transaction --master-data=1 --gtid --routines \\
    --events > /shared/seed.sql
```

Sur `db2` : `mariadb < /shared/seed.sql` (il règle `gtid_slave_pos` ; sans `--flush-privileges`, faites
`FLUSH PRIVILEGES` après, sinon la première instruction répliquée qui concerne un compte arrête la
réplication), puis :

```sql
{change}
SHOW REPLICA STATUS\\G
```

`Slave_IO_Running: Yes`, `Slave_SQL_Running: Yes`, `Using_Gtid: Slave_Pos`. Après un redémarrage de db1 le
réplica se reconnecte en moins de 60 s : une évaluation entre les deux trouve la réplication arrêtée.
""",
    'db2 repaired: MariaDB runs and starts at boot':
        'db2 réparé : MariaDB tourne et démarre au boot',
    'server_id 1 and 2, the binary log on db1':
        'server_id 1 et 2, le journal binaire activé sur db1',
    'repl: the replication privilege only, from db2 only':
        'repl : le seul privilège de réplication, depuis db2 seulement',
    'db2 replicates db1: both threads running':
        'db2 réplique db1 : les deux threads tournent',
    'the replication uses the GTIDs':
        'la réplication utilise les GTID',
    'the data of db1 on db2':
        'les données de db1 sur db2',
    'a row written on db1 arrives on db2':
        'une ligne écrite sur db1 arrive sur db2',
    'db2 read-only, in an option file':
        "db2 en lecture seule, dans un fichier d'options",
    'Part 9 — Slow queries and indexes':
        'Partie 9 — Requêtes lentes et index',
    'Slow queries and indexes':
        'Requêtes lentes et index',
    """
Section @@ref:performance@@. The developers complain about slow pages. `{log}` on `db1` is yesterday's
slow query log (database `history`).

1. Summarize it with `mariadb-dumpslow`.
2. Add the indexes that let three of its four queries use an index (`EXPLAIN`): the orders of one
   customer since a date (one index for both conditions), a customer by its email (an email belongs to one
   customer only: let the index enforce it), the sales lines of one book. Leave the fourth one, the count of
   the orders of a status, as it is.
""":
        """
Section @@ref:performance@@. Les développeurs se plaignent de pages lentes. `{log}` sur `db1` est le journal
des requêtes lentes d'hier (base `history`).

1. Résumez-le avec `mariadb-dumpslow`.
2. Ajoutez les index qui permettent à trois de ses quatre requêtes d'utiliser un index (`EXPLAIN`) :
   les commandes d'un client depuis une date (un seul index pour les deux conditions), un client par son
   email (un email n'appartient qu'à un client : que l'index l'impose), les lignes de vente d'un livre.
   Laissez la quatrième, le nombre de commandes d'un statut, comme elle est.
""",
    """
**Hint 1.** Section @@ref:performance@@: the options of `mariadb-dumpslow`, the columns of `EXPLAIN`,
and the list about the composite and unique indexes.
""": """
**Indice 1.** Section @@ref:performance@@ : les options de `mariadb-dumpslow`, les colonnes de
`EXPLAIN`, et la liste sur les index composés et uniques.
""",
    """
**Hint 2.**

- `mariadb-dumpslow` replaces the numbers by `N` and the texts by `'S'`: put a real value back before
  `EXPLAIN`, in the database `history`.
- Two indexes of one column are not one index of two columns: `EXPLAIN` shows only one of them in `key`,
  and `Using filesort` stays in `Extra`.
- The order of the columns matters: with the date first, `EXPLAIN` names the index in `possible_keys`
  but `key` stays `NULL`. The column compared with `=` comes first.
- An ordinary index on the email would be used too, but would accept the same email twice.
""": """
**Indice 2.**

- `mariadb-dumpslow` remplace les nombres par `N` et les textes par `'S'` : remettez une vraie valeur
  avant `EXPLAIN`, dans la base `history`.
- Deux index d'une colonne ne font pas un index de deux colonnes : `EXPLAIN` n'en montre qu'un dans
  `key`, et `Using filesort` reste dans `Extra`.
- L'ordre des colonnes compte : avec la date en premier, `EXPLAIN` nomme l'index dans `possible_keys`
  mais `key` reste à `NULL`. La colonne comparée avec `=` vient en premier.
- Un index ordinaire sur l'email servirait aussi, mais accepterait deux fois le même email.
""",
    """
**Hint 3.** On `db1`, `mariadb-dumpslow -s t {log}`, then in `mariadb history`, before and after the
indexes:

```sql
EXPLAIN SELECT id, ordered_at, status FROM orders
  WHERE customer_id = 1 AND ordered_at >= '{since}' ORDER BY ordered_at;
```

The three indexes:

```sql
{sql}```
""": """
**Indice 3.** Sur `db1`, `mariadb-dumpslow -s t {log}`, puis dans `mariadb history`, avant et après les
index :

```sql
EXPLAIN SELECT id, ordered_at, status FROM orders
  WHERE customer_id = 1 AND ordered_at >= '{since}' ORDER BY ordered_at;
```

Les trois index :

```sql
{sql}```
""",
    """
**Solution.** `mariadb-dumpslow -s t {log}`: the orders query comes first (Count: {count}), then the
sales lines, the customers and the count by status (3 times, no index asked). Before the indexes, `EXPLAIN`
gives `type: ALL` (every row read). In `history`:

```sql
{sql}
```

Then `EXPLAIN SELECT id, ordered_at, status FROM orders WHERE customer_id = {cid} AND ordered_at >=
'{since}' ORDER BY ordered_at;` shows `range` on `idx_customer_date`, the email query `const`, the book
query `ref`.
""":
        """
**Solution.** `mariadb-dumpslow -s t {log}` : la requête sur les commandes vient en premier (Count :
{count}), puis les lignes de vente, les clients et le nombre par statut (3 fois, aucun index demandé). Avant
les index, `EXPLAIN` donne `type: ALL` (toutes les lignes lues). Dans `history` :

```sql
{sql}
```

Ensuite `EXPLAIN SELECT id, ordered_at, status FROM orders WHERE customer_id = {cid} AND ordered_at >=
'{since}' ORDER BY ordered_at;` montre `range` sur `idx_customer_date`, la requête par email `const`, celle
par livre `ref`.
""",
    """
**Questions.** Sorted by total time (`mariadb-dumpslow -s t`), how many times does the first query appear
(`Count`)? @@{{p9_count:[0-9]+}}@@

Before your indexes, which access type does `EXPLAIN` show for the table `orders` of that query?
@@{{p9_type:>{choices}}}@@
""":
        """
**Questions.** Triée par temps total (`mariadb-dumpslow -s t`), combien de fois la première requête
apparaît-elle (`Count`) ? @@{{p9_count:[0-9]+}}@@

Avant vos index, quel type d'accès `EXPLAIN` affiche-t-il pour la table `orders` de cette requête ?
@@{{p9_type:>{choices}}}@@
""",
    """
**Hint 1.** The count is the first number of the first group that `mariadb-dumpslow -s t` prints
(without `-s t` the groups are sorted by average time). The access type is the column `type` of
`EXPLAIN`, before your index on `orders`; too late, drop this index
(`ALTER TABLE orders DROP INDEX ...`), read the column, and add it again.
""": """
**Indice 1.** Le nombre est le premier du premier groupe affiché par `mariadb-dumpslow -s t` (sans
`-s t`, les groupes sont triés par temps moyen). Le type d'accès est la colonne `type` de `EXPLAIN`,
avant votre index sur `orders` ; trop tard ? supprimez cet index (`ALTER TABLE orders DROP INDEX ...`),
lisez la colonne, et remettez-le.
""",
    'the orders of a customer through an index':
        "les commandes d'un client par un index",
    'one index (customer_id, ordered_at) for both conditions':
        'un seul index (customer_id, ordered_at) pour les deux conditions',
    'a customer by its email through a unique index':
        'un client par son email grâce à un index unique',
    'the lines of a book through an index':
        "les lignes d'un livre par un index",
    'the count of the slowest query in total':
        'le nombre de la requête la plus lente au total',
    'the access type without index':
        "le type d'accès sans index",
    'Bonus — Encrypted connections with the company certificate':
        "Bonus — Connexions chiffrées avec le certificat de l'entreprise",
    'Bonus: encrypted connections with the company certificate':
        "Bonus : connexions chiffrées avec le certificat de l'entreprise",
    """
Section @@ref:tls@@. `{ssl}/` on `db1` holds a certificate for `db1.{domain}` signed by the company CA, its
key and the CA (`{ca}` on `admin`). db1 must accept network connections (part 5, first step).

1. Make MariaDB on `db1` use this certificate.
2. Create the account `auditor` usable from `admin` only, password `{pw}`, which may read `history` and must
   use TLS.

From `admin`, `mariadb -h db1.{domain} -u auditor -p --ssl-ca={ca} --ssl-verify-server-cert` must work, and
the same with `--skip-ssl` must be refused.
""":
        """
Section @@ref:tls@@. `{ssl}/` sur `db1` contient un certificat pour `db1.{domain}` signé par l'AC de
l'entreprise, sa clé et l'AC (`{ca}` sur `admin`). db1 doit accepter les connexions réseau (partie 5,
première étape).

1. Faites utiliser ce certificat à MariaDB sur `db1`.
2. Créez le compte `auditor` utilisable depuis `admin` seulement, mot de passe `{pw}`, qui peut lire
   `history` et doit utiliser TLS.

Depuis `admin`, `mariadb -h db1.{domain} -u auditor -p --ssl-ca={ca} --ssl-verify-server-cert` doit
fonctionner, et la même commande avec `--skip-ssl` doit être refusée.
""",
    """
**Hint 1.** Section @@ref:tls@@: the three options of the server, who must be able to read the key, the
command of the client, and the clause that makes an account require TLS.
""": """
**Indice 1.** Section @@ref:tls@@ : les trois options du serveur, qui doit pouvoir lire la clé, la
commande du client, et la clause qui fait exiger TLS à un compte.
""",
    """
**Hint 2.**

- `ls -l {ssl}`: the server does not run as root. If it no longer starts, `journalctl -u mariadb` says
  `SSL error: Unable to get private key`.
- `TLS/SSL error: self-signed certificate` on `admin`: the server still uses the certificate it made
  itself; the options are not read, or it was not restarted.
- `Hostname verification failed`: the certificate is for `db1.{domain}`, type this name after `-h`, not
  `db1`.
- If `--skip-ssl` lets you in, the account does not require TLS: an encrypted connection was only
  possible.
""": """
**Indice 2.**

- `ls -l {ssl}` : le serveur ne tourne pas en root. S'il ne démarre plus, `journalctl -u mariadb` dit
  `SSL error: Unable to get private key`.
- `TLS/SSL error: self-signed certificate` sur `admin` : le serveur utilise encore le certificat qu'il a
  fait lui-même ; les options ne sont pas lues, ou il n'a pas été redémarré.
- `Hostname verification failed` : le certificat est pour `db1.{domain}`, tapez ce nom après `-h`, pas
  `db1`.
- Si `--skip-ssl` vous laisse entrer, le compte n'exige pas TLS : la connexion chiffrée était seulement
  possible.
""",
    """
**Hint 3.** On `db1`, `chown mysql:mysql {ssl}/db1.key`, then the file `{confdir}/63-tls.cnf`:

```ini
{cnf}```

then `systemctl restart mariadb`, and in `mariadb`:

```sql
{sql}```
""": """
**Indice 3.** Sur `db1`, `chown mysql:mysql {ssl}/db1.key`, puis le fichier `{confdir}/63-tls.cnf` :

```ini
{cnf}```

puis `systemctl restart mariadb`, et dans `mariadb` :

```sql
{sql}```
""",
    """
**Solution.** The key belongs to root (mode 600): the user `mysql` cannot read it and the server would stop
(`SSL error: Unable to get private key`): `chown mysql:mysql {ssl}/db1.key`. Then:

```ini
{cnf}
```

`systemctl restart mariadb`, and:

```sql
{sql}
```

Without the company certificate the server's own certificate fails the check of `--ssl-verify-server-cert`
(`ERROR 2026 (HY000): TLS/SSL error: self-signed certificate`); with `--skip-ssl` the account gets `ERROR
1045`.
""":
        """
**Solution.** La clé appartient à root (mode 600) : l'utilisateur `mysql` ne peut pas la lire et le serveur
s'arrêterait (`SSL error: Unable to get private key`) : `chown mysql:mysql {ssl}/db1.key`. Ensuite :

```ini
{cnf}
```

`systemctl restart mariadb`, et :

```sql
{sql}
```

Sans le certificat de l'entreprise, le certificat propre du serveur échoue à la vérification de
`--ssl-verify-server-cert` (`ERROR 2026 (HY000): TLS/SSL error: self-signed certificate`) ; avec `--skip-ssl`
le compte reçoit `ERROR 1045`.
""",
    'auditor connects with the certificate checked by its name':
        'auditor se connecte avec le certificat vérifié par son nom',
    'auditor is refused without TLS':
        'auditor est refusé sans TLS',
    'Bonus — Recovery without losing the later transactions':
        'Bonus — Restauration sans perdre les transactions suivantes',
    'Bonus: recovery without losing the later transactions':
        'Bonus : restauration sans perdre les transactions suivantes',
    """
Section @@ref:binlog@@. In part 7 the transactions committed after the faulty one were lost too. Replay them
as well: in the end `warehouse` must hold every transaction of the binary log but the faulty one (the new
items, their deliveries and the new prices included).
""":
        """
Section @@ref:binlog@@. Dans la partie 7, les transactions validées après la transaction fautive ont été
perdues aussi. Rejouez-les également : à la fin, `warehouse` doit contenir toutes les transactions du
journal binaire sauf la fautive (les nouveaux articles, leurs livraisons et les nouveaux prix compris).
""",
    """
**Hint 1.** The fourth step of the point-in-time recovery in section @@ref:binlog@@, with the option
`--start-position`.
""": """
**Indice 1.** La quatrième étape de la restauration à un instant donné dans la section @@ref:binlog@@,
avec l'option `--start-position`.
""",
    """
**Hint 2.**

- Same binary log file as in part 7, but the position that **follows** the `COMMIT` of the faulty
  transaction: the one of the next `GTID` line. No `--stop-position`: the replay goes to the end of the
  file.
- Replay this end only once: a second time, the new items already exist (`Duplicate entry`). If in
  doubt, start again from the backup and do both replays one after the other.
- Check: `SELECT COUNT(*) FROM items;` gives more items than the backup had, and their deliveries are
  the last lines of `movements`.
""": """
**Indice 2.**

- Le même fichier du journal binaire que dans la partie 7, mais la position qui **suit** le `COMMIT` de
  la transaction fautive : celle de la ligne `GTID` suivante. Pas de `--stop-position` : le rejeu va
  jusqu'à la fin du fichier.
- Ne rejouez cette fin qu'une fois : la deuxième fois, les nouveaux articles existent déjà
  (`Duplicate entry`). Dans le doute, repartez de la sauvegarde et faites les deux rejeux l'un après
  l'autre.
- Vérification : `SELECT COUNT(*) FROM items;` donne plus d'articles que n'en avait la sauvegarde, et
  leurs livraisons sont les dernières lignes de `movements`.
""",
    """
**Hint 3.** On `stock`, after the recovery of part 7, with the same `FILE`:

```
mariadb-binlog {dir}/FILE | grep -A6 'DELETE FROM movements'
```

`RESUME` is the number of the `# at` line that comes after `COMMIT`. Then:

```
mariadb-binlog --start-position=RESUME {dir}/FILE | mariadb
```
""": """
**Indice 3.** Sur `stock`, après la restauration de la partie 7, avec le même `FILE` :

```
mariadb-binlog {dir}/FILE | grep -A6 'DELETE FROM movements'
```

`RESUME` est le nombre de la ligne `# at` qui vient après `COMMIT`. Puis :

```
mariadb-binlog --start-position=RESUME {dir}/FILE | mariadb
```
""",
    """
**Solution.** After the recovery of part 7, resume the replay at the position of the GTID event that follows
the faulty transaction (the end of its `COMMIT`):

```sh
{pitr}
```
""":
        """
**Solution.** Après la restauration de la partie 7, reprenez le rejeu à la position de l'événement GTID qui
suit la transaction fautive (la fin de son `COMMIT`) :

```sh
{pitr}
```
""",
    'every transaction but the faulty one':
        'toutes les transactions sauf la fautive',
}}
