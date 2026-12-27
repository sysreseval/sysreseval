"""PostgreSQL 17 on Debian 13, as a grader reads it (the lab ``lab/sre/_DRAFT_misc/postgresql.py``).

Everything goes through ``psql``, on one line (a test command holds no newline):

- :func:`script_cmd` runs a psql script given as a list of lines, as the account ``postgres`` through the local
  socket (``runuser``, the ``peer`` rule of Debian's ``pg_hba.conf``) or as a role over the network;
- :func:`ask` and :func:`attempt` write the lines of a script: the rows of a query, or only the **SQLSTATE** of a
  statement, each under a key; :func:`parse_sql` reads them back.  psql keeps the state of the last statement in
  its variable ``SQLSTATE``, so nothing is read from the error output: its order against the standard output is
  lost in a pipe, and its texts follow the language of the server;
- :func:`rolled_back` puts lines in a transaction that is always undone; ``ON_ERROR_ROLLBACK`` gives each
  statement a savepoint, so that a refused row does not refuse the next ones.

The rest reads one thing each: the clusters of ``pg_lsclusters``, settings and where they come from, a login from
another machine and why it was refused, a query plan, the digest of the rows of a table, the state of a
replication, a heartbeat written on a primary and read on its standby, the REST API of Patroni.
"""
import json
import re
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from sysadmin import marked_cmd
from web_hosting import RC_SUFFIX, split_rc

VERSION = "17"
SUPERUSER = "postgres"
DEFAULT_PORT = 5432
BIN_DIR = f"/usr/lib/postgresql/{VERSION}/bin"
SEPARATOR = "\x1f"            # between two columns: no value of a lab holds it
QUERY_MARK = "===SRE-Q"
STATE_MARK = "===SRE-E"
SUCCESS = "00000"

# the SQLSTATE values the labs compare with
NOT_NULL_VIOLATION = "23502"
FOREIGN_KEY_VIOLATION = "23503"
UNIQUE_VIOLATION = "23505"
CHECK_VIOLATION = "23514"
EXCLUSION_VIOLATION = "23P01"
INSUFFICIENT_PRIVILEGE = "42501"

_KEY_RE = re.compile(r"[A-Za-z0-9_.-]+")


def data_dir(cluster: str) -> str:
    return f"/var/lib/postgresql/{VERSION}/{cluster}"


def config_dir(cluster: str) -> str:
    return f"/etc/postgresql/{VERSION}/{cluster}"


def service(cluster: str) -> str:
    return f"postgresql@{VERSION}-{cluster}"


# ---------------------------------------------------------------------------
# psql scripts
# ---------------------------------------------------------------------------

def literal(value) -> str:
    """*value* as an SQL literal."""
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return "'" + str(value).replace("'", "''") + "'"


def _key(key: str) -> str:
    if not _KEY_RE.fullmatch(key):
        raise ValueError(f"bad key {key!r}")
    return key


def ask(key: str, sql: str) -> List[str]:
    """The lines that print the rows of *sql* and its SQLSTATE under *key*."""
    return [f"\\echo {QUERY_MARK} {_key(key)}", sql.rstrip().rstrip(";") + ";", f"\\echo {STATE_MARK} {key} :SQLSTATE"]


def attempt(key: str, sql: str) -> List[str]:
    """The same for a statement whose outcome alone matters (an INSERT refused or not)."""
    return ask(key, sql)


def rolled_back(lines: Iterable[str]) -> List[str]:
    """*lines* in a transaction that is undone.  What a sequence gave is not given back: give the identities
    explicitly (``OVERRIDING SYSTEM VALUE``)."""
    return ["BEGIN;", *lines, "ROLLBACK;"]


def script_cmd(lines: Iterable[str], database: str = "postgres", port: int = DEFAULT_PORT,
               timeout: int = 20) -> str:
    """Run the psql script *lines* as ``postgres`` through the local socket of the cluster on *port*."""
    lines = ["\\set ON_ERROR_ROLLBACK on", "\\pset fieldsep '\\037'", "SET lock_timeout = '4s';", *lines]
    for line in lines:
        if "\n" in line or "@@@" in line:
            raise ValueError(f"a line of a test command holds a newline or the separator of the commands: {line!r}")
    text = " ".join(shlex.quote(line) for line in lines)
    return (f"cd /; printf '%s\\n' {text} | timeout {timeout} runuser -u {SUPERUSER} -- "
            f"psql -X -qAt -p {port} -d {shlex.quote(database)} -f - 2>/dev/null; true")


@dataclass(frozen=True)
class SqlResult:
    """The rows of one statement (texts, a NULL is empty) and its SQLSTATE (None: it never ran)."""
    text: str = ""
    state: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.state == SUCCESS

    @property
    def rows(self) -> List[Tuple[str, ...]]:
        return [tuple(line.split(SEPARATOR)) for line in self.text.split("\n")] if self.text else []

    @property
    def value(self) -> Optional[str]:
        """The first column of the first row; None for a refused statement or an empty result."""
        return self.rows[0][0] if self.ok and self.rows else None

    @property
    def json(self):
        try:
            return json.loads(self.text) if self.ok else None
        except ValueError:
            return None


class SqlResults(Dict[str, SqlResult]):
    """The results of a script by key; a key that is not there reads as a statement that never ran."""

    def __missing__(self, key):
        return SqlResult()


def parse_sql(output: Optional[str]) -> SqlResults:
    results = SqlResults()
    key, lines = None, []
    for line in (output or "").split("\n"):
        if line.startswith(QUERY_MARK + " "):
            key, lines = line[len(QUERY_MARK) + 1:].strip(), []
        elif line.startswith(STATE_MARK + " "):
            words = line.split()
            if key is not None and len(words) == 3 and words[1] == key:
                results[key] = SqlResult("\n".join(lines), words[2])
            key, lines = None, []
        elif key is not None:
            lines.append(line)
    return results


# ---------------------------------------------------------------------------
# a copy of a database, two sessions at once
# ---------------------------------------------------------------------------

FIRST_MARK = "===SRE-FIRST"


def on_copy_cmd(database: str, copy: str, commands: Mapping[str, str]) -> str:
    """Run *commands* (``sysadmin.parse_marked()`` reads them back) while the database *copy* is a copy of
    *database*, then drop it.  By ``pg_dump``: ``CREATE DATABASE … TEMPLATE`` is refused while anybody is connected
    to the source, and a student has a ``psql`` open."""
    if database == copy:
        raise ValueError("the copy needs a name of its own")
    source, name = shlex.quote(database), shlex.quote(copy)
    run = f"runuser -u {SUPERUSER} --"
    drop = f"{run} dropdb -f --if-exists {name} >/dev/null 2>&1"
    return (f"cd /; {drop}; {run} createdb {name} 2>/dev/null; timeout 20 {run} pg_dump --lock-wait-timeout=4000 "
            f"-d {source} 2>/dev/null | {run} psql -X -q -d {name} >/dev/null 2>&1; "
            f"{marked_cmd(commands)}; {drop}; true")


def overlap_cmd(first: str, second: str) -> str:
    """Two commands of :func:`script_cmd` at the same time; the order of what they do comes from their own
    ``pg_sleep()``.  :func:`parse_overlap` reads both outputs back."""
    return f"out=$(mktemp); ( {first} ) >\"$out\" & ( {second} ); wait; echo '{FIRST_MARK}'; cat \"$out\"; rm -f \"$out\""


def parse_overlap(output: Optional[str]) -> Tuple[SqlResults, SqlResults]:
    second, _, first = (output or "").partition(FIRST_MARK + "\n")
    return parse_sql(first), parse_sql(second)


def digest_sql(table: str, columns: Sequence[str], order_by: str = "id", where: str = "true") -> str:
    """The number of rows of *table* and the MD5 of their *columns* (``mariadb.digest()`` computes the same from
    Python rows; no column may be NULL)."""
    return (f"SELECT count(*), coalesce(md5(string_agg(concat_ws(':', {', '.join(columns)}), ',' "
            f"ORDER BY {order_by})), '') FROM {table} WHERE {where}")


def parse_digest(result: SqlResult) -> Optional[Tuple[int, str]]:
    if not result.ok or not result.rows or len(result.rows[0]) != 2:
        return None
    count, md5 = result.rows[0]
    return (int(count), md5) if count.isdigit() else None


# ---------------------------------------------------------------------------
# clusters and settings
# ---------------------------------------------------------------------------

CLUSTERS_CMD = "pg_lsclusters -h 2>/dev/null; true"


@dataclass(frozen=True)
class Cluster:
    name: str
    port: int
    status: Tuple[str, ...]        # ('online',), ('online', 'recovery'), ('down',), …
    directory: str

    @property
    def online(self) -> bool:
        return "online" in self.status


def parse_clusters(output: Optional[str]) -> Dict[str, Cluster]:
    """The clusters of version 17, by name."""
    found = {}
    for line in (output or "").splitlines():
        words = line.split()
        if len(words) >= 6 and words[0] == VERSION and words[2].isdigit():
            found[words[1]] = Cluster(words[1], int(words[2]), tuple(words[3].split(",")), words[5])
    return found


@dataclass(frozen=True)
class Setting:
    value: str = ""
    unit: str = ""
    file: str = ""                 # the file the value comes from
    pending: bool = False          # changed in a file, waiting for a restart

    @property
    def bytes(self) -> Optional[int]:
        """The size in bytes of a memory setting (``16384`` and ``8kB`` → 134217728)."""
        m = re.fullmatch(r"(\d*)(B|kB|MB|GB)", self.unit)
        if not m or not self.value.lstrip("-").isdigit():
            return None
        factor = {"B": 1, "kB": 1024, "MB": 1024 ** 2, "GB": 1024 ** 3}[m.group(2)]
        return int(self.value) * int(m.group(1) or 1) * factor


def settings_sql(names: Sequence[str]) -> str:
    return ("SELECT name, setting, coalesce(unit, ''), coalesce(sourcefile, ''), pending_restart FROM pg_settings "
            f"WHERE name IN ({', '.join(literal(n) for n in names)}) ORDER BY name")


def parse_settings(result: SqlResult) -> Dict[str, Setting]:
    return {r[0]: Setting(r[1], r[2], r[3], r[4] == "t") for r in result.rows if len(r) == 5} if result.ok else {}


# ---------------------------------------------------------------------------
# logins over the network
# ---------------------------------------------------------------------------

def login_cmd(host: str, user: str, database: str, password: Optional[str] = None, sslmode: str = "require",
              sql: str = "SELECT current_user", port: int = DEFAULT_PORT) -> str:
    """A login as *user*, never prompting; ``PGPASSFILE`` keeps a ``~/.pgpass`` of the student out of it."""
    secret = f"PGPASSWORD={shlex.quote(password)} " if password is not None else ""
    return (f"LC_ALL=C PGPASSFILE=/dev/null {secret}PGSSLMODE={sslmode} PGCONNECT_TIMEOUT=5 psql -X -w -qAt "
            f"-F '|' -h {shlex.quote(host)} -p {port} -U {shlex.quote(user)} -d {shlex.quote(database)} "
            f"-c {shlex.quote(sql)} 2>&1" + RC_SUFFIX)


@dataclass(frozen=True)
class Login:
    accepted: bool = False
    reason: str = ""               # "rule", "password", "database", "limit", "unreachable", "other"
    text: str = ""

    @property
    def refused_by_rule(self) -> bool:
        return self.reason == "rule"


_REASONS = (("no pg_hba.conf entry", "rule"), ("pg_hba.conf rejects", "rule"),
            ("password authentication failed", "password"), ("no password supplied", "password"),
            ("SASL authentication failed", "password"),
            ("permission denied for database", "database"), ("too many connections", "limit"),
            ("Connection refused", "unreachable"), ("timeout expired", "unreachable"),
            ("could not translate host name", "unreachable"), ("No route to host", "unreachable"))


def parse_login(output: Optional[str]) -> Login:
    text, rc = split_rc(output)
    if rc == 0:
        return Login(True, "", text.strip())
    if rc is None:
        return Login()
    return Login(False, next((why for said, why in _REASONS if said in text), "other"), text.strip())


# ---------------------------------------------------------------------------
# query plans
# ---------------------------------------------------------------------------

def explain(key: str, sql: str) -> List[str]:
    return ask(key, f"EXPLAIN (FORMAT JSON) {sql}")


def plan_nodes(result: SqlResult) -> List[dict]:
    """Every node of a plan, parents first, their ``Plans`` left out; [] when the statement was refused."""
    document = result.json
    if not isinstance(document, list) or not document or not isinstance(document[0], dict):
        return []
    nodes, waiting = [], [document[0].get("Plan")]
    while waiting:
        node = waiting.pop(0)
        if isinstance(node, dict):
            nodes.append({k: v for k, v in node.items() if k != "Plans"})
            waiting = list(node.get("Plans") or []) + waiting
    return nodes


def plan_indexes(nodes: Sequence[Mapping]) -> List[str]:
    return [n["Index Name"] for n in nodes if "Index Name" in n]


def reads_whole_table(nodes: Sequence[Mapping]) -> bool:
    """A sequential scan is in the plan, or there is no plan at all."""
    return not nodes or any(n.get("Node Type") == "Seq Scan" for n in nodes)


INDEXES_SQL = ("SELECT i.indexrelid::regclass, i.indrelid::regclass, a.amname, i.indkey, "
               "coalesce(pg_get_expr(i.indexprs, i.indrelid), ''), coalesce(pg_get_expr(i.indpred, i.indrelid), ''), "
               "i.indisvalid, i.indisprimary FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
               "JOIN pg_am a ON a.oid = c.relam JOIN pg_namespace n ON n.oid = c.relnamespace "
               "WHERE n.nspname = 'public' ORDER BY 2, 1")


@dataclass(frozen=True)
class Index:
    name: str
    table: str
    method: str                    # btree, gin, gist…
    columns: Tuple[int, ...]       # attribute numbers, 0 for an expression
    expression: str
    predicate: str
    valid: bool
    primary: bool


def parse_indexes(result: SqlResult) -> Dict[str, Index]:
    if not result.ok:
        return {}
    return {r[0]: Index(r[0], r[1], r[2], tuple(int(c) for c in r[3].split()), r[4], r[5], r[6] == "t", r[7] == "t")
            for r in result.rows if len(r) == 8}


# ---------------------------------------------------------------------------
# replication
# ---------------------------------------------------------------------------

HEARTBEAT_TABLE = "public.sre_heartbeat"


def replication_lines() -> List[str]:
    """What a server says of its own part in a replication (:func:`parse_replication`)."""
    return [
        *ask("standby", "SELECT pg_is_in_recovery()"),
        *ask("system", "SELECT system_identifier FROM pg_control_system()"),
        *ask("receiver", "SELECT status, coalesce(slot_name, ''), coalesce(sender_host, ''), received_tli "
                         "FROM pg_stat_wal_receiver"),
        *ask("senders", "SELECT host(client_addr), state FROM pg_stat_replication WHERE client_addr IS NOT NULL"),
        *ask("slots", "SELECT slot_name, slot_type, active FROM pg_replication_slots ORDER BY 1"),
        # the timeline a primary writes on: its control file keeps the old one until the next checkpoint
        *ask("wal", "SELECT CASE WHEN NOT pg_is_in_recovery() THEN pg_walfile_name(pg_current_wal_lsn()) END"),
    ]


@dataclass(frozen=True)
class Replication:
    standby: Optional[bool] = None         # None: the server did not answer
    system: str = ""
    status: str = ""                       # of the WAL receiver: "streaming"
    slot: str = ""                         # the slot this standby reads
    sender: str = ""
    timeline: int = 0                      # written (primary) or received (standby)
    replicas: Tuple[str, ...] = ()         # addresses of the standbys that stream from this server
    active_slots: Tuple[str, ...] = ()     # physical slots in use

    @property
    def primary(self) -> bool:
        return self.standby is False


def parse_replication(results: SqlResults) -> Replication:
    standby = results["standby"].value
    if standby is None:
        return Replication()
    receiver = results["receiver"].rows[0] if results["receiver"].rows else ("", "", "", "0")
    wal = results["wal"].value or ""
    timeline = int(wal[:8], 16) if re.fullmatch(r"[0-9A-F]{24}", wal) else int(receiver[3] or 0)
    return Replication(
        standby == "t", results["system"].value or "", receiver[0], receiver[1], receiver[2], timeline,
        tuple(r[0] for r in results["senders"].rows if len(r) == 2 and r[1] == "streaming"),
        tuple(r[0] for r in results["slots"].rows if len(r) == 3 and r[1] == "physical" and r[2] == "t"))


def heartbeat_write_lines() -> List[str]:
    """On a primary, a row with the time in a small table of the database ``postgres``; nothing on a standby."""
    return ["SELECT pg_is_in_recovery() AS standby \\gset", "\\if :standby", "\\else",
            f"CREATE TABLE IF NOT EXISTS {HEARTBEAT_TABLE} (at timestamptz NOT NULL);",
            f"DELETE FROM {HEARTBEAT_TABLE};",
            f"INSERT INTO {HEARTBEAT_TABLE} VALUES (clock_timestamp());", "\\endif"]


def heartbeat_read_lines() -> List[str]:
    """The age in seconds of that row, on a standby: waited for up to two seconds."""
    return ["SELECT pg_is_in_recovery() AS standby \\gset", "\\if :standby", "SELECT pg_sleep(1);",
            *ask("beat", f"SELECT extract(epoch FROM clock_timestamp() - at)::int FROM {HEARTBEAT_TABLE}"), "\\endif"]


def heartbeat_drop_lines() -> List[str]:
    return ["SELECT pg_is_in_recovery() AS standby \\gset", "\\if :standby", "\\else",
            f"DROP TABLE IF EXISTS {HEARTBEAT_TABLE};", "\\endif"]


def parse_heartbeat(results: SqlResults) -> Optional[int]:
    value = results["beat"].value
    return int(value) if value is not None and re.fullmatch(r"-?\d+", value) else None


# ---------------------------------------------------------------------------
# Patroni
# ---------------------------------------------------------------------------

PATRONI_PORT = 8008


def patroni_cmd(hosts: Sequence[str], path: str) -> str:
    """*path* of the REST API, from the first of *hosts* that answers (Debian's configuration has it listen on the
    address of the machine alone, never on 127.0.0.1)."""
    urls = " ".join(f"http://{h}:{PATRONI_PORT}/{path}" for h in hosts)
    return f"for u in {urls}; do curl -sf -m 4 $u && break; done; true"


@dataclass(frozen=True)
class PatroniCluster:
    scope: str = ""
    leader: str = ""
    streaming: Tuple[str, ...] = ()        # the replicas that stream
    timeline: int = 0                      # of the leader


def _document(output):
    try:
        return json.loads(output or "")
    except ValueError:
        return None


def parse_patroni(output: Optional[str]) -> PatroniCluster:
    document = _document(output)
    if not isinstance(document, dict) or not isinstance(document.get("members"), list):
        return PatroniCluster()
    members = [m for m in document["members"] if isinstance(m, dict)]
    leader = next((m for m in members if m.get("role") == "leader" and m.get("state") == "running"), {})
    timeline = leader.get("timeline")
    return PatroniCluster(str(document.get("scope", "")), leader.get("name", ""),
                          tuple(m.get("name", "") for m in members
                                if m.get("role") in ("replica", "sync_standby") and m.get("state") == "streaming"),
                          timeline if isinstance(timeline, int) else 0)


def parse_patroni_history(output: Optional[str]) -> List[str]:
    """The members that took the lead by a failover or a switchover, oldest first."""
    document = _document(output)
    if not isinstance(document, list):
        return []
    return [str(e[4]) for e in document if isinstance(e, list) and len(e) >= 5]


# ---------------------------------------------------------------------------
# the connection probe
# ---------------------------------------------------------------------------

PROBE_PATH = "/usr/local/lib/sre/postgresql_probe.py"


def probe_source() -> str:
    return (Path(__file__).parent / "postgresql_probe.py").read_text()


def probe_cmd(host: str, port: int, database: str, user: str, password: str, clients: int) -> str:
    words = [host, str(port), database, user, password, str(clients)]
    return f"python3 {PROBE_PATH} {' '.join(shlex.quote(w) for w in words)} 2>&1; true"


def parse_probe(output: Optional[str]) -> dict:
    """``{"served": …, "backends": …, "errors": […]}``; {} when the probe said nothing."""
    document = _document((output or "").strip().splitlines()[-1] if (output or "").strip() else "")
    return document if isinstance(document, dict) else {}
