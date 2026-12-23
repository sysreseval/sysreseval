"""MariaDB helpers of the MariaDB lab (``lab/sre/_DRAFT_misc/mariadb.py``).

The servers run the image ``sysreseval/web13`` (init13 + MariaDB 11.8, mariadb-backup since 1.39) as
privileged init machines; the clients use the same image without systemd.  The SQL commands
themselves come from ``lib/web_hosting.py`` (:func:`web_hosting.sql_cmd`: statements one per line on
the standard input, ``-N -B``, the exit code after ``===RC``; :func:`web_hosting.sections_sql` /
:func:`web_hosting.parse_sections`: several queries in one command); this module adds:

- passwords accepted by ``simple_password_check``: :func:`strong_password`;
- option files: :data:`PRINT_DEFAULTS_CMD` (``my_print_defaults --mysqld``: what the server reads) →
  :func:`parse_print_defaults`, :func:`option_values`, :func:`option_true`, :func:`option_bytes`;
- variables: :func:`variables_sql` → :func:`parse_variables`;
- accounts: :data:`ACCOUNTS_SQL` → :func:`parse_accounts` (``mysql.global_priv``: plugin, empty
  authentication, locked accounts, roles); ``SHOW GRANTS``: :func:`parse_grants`;
- replication: :data:`REPLICA_STATUS_CMD` → :func:`parse_replica_status` (``SHOW REPLICA STATUS``
  printed vertically); :func:`heartbeat_write_cmd` / :func:`heartbeat_read_sql` (a nonce written on
  the primary, read on the replica);
- schema: :func:`columns_sql` → :func:`parse_columns`, :func:`indexes_sql` → :func:`parse_indexes`,
  :func:`foreign_keys_sql` → :func:`parse_foreign_keys`, :func:`checks_sql` → :func:`parse_checks`;
- performance: :func:`parse_explain` (the rows of ``EXPLAIN``);
- data: :func:`digest_sql` and its Python twin :func:`digest` (count and MD5 of the rows of a table);
- backups: :func:`backup_run_cmd` → :func:`parse_backup_run` (run a backup script, check the dump
  it wrote, its rotation, then remove what the run left), :func:`parse_mariabackup_checkpoints`;
- binary logs: :func:`binlog_event_cmd` → :func:`parse_binlog_event` (the time, GTID and position of
  the transaction holding a statement), :func:`parse_dump_position`;
- network clients with options (TLS): :func:`client_sql_cmd`.

Every command is one line (``exetests.py`` prints the command line before its output).
"""
import hashlib
import random
import re
import shlex
import string
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Sequence, Set, Tuple

from web_hosting import RC_SUFFIX, SqlResult, ini_bytes, split_rc, sql_str

# ---------------------------------------------------------------------------
# passwords
# ---------------------------------------------------------------------------

PASSWORD_SPECIALS = "-_.+"


def strong_password(length: int = 14, rng: Optional[random.Random] = None) -> str:
    """A password ``simple_password_check`` accepts with its defaults and a minimal length up to
    *length* (an upper case and a lower case letter, a digit, one of :data:`PASSWORD_SPECIALS`, no
    character a shell or SQL string would need to quote)."""
    rng = rng or random.SystemRandom()
    if length < 4:
        raise ValueError("a strong password needs at least 4 characters")
    chars = [rng.choice(string.ascii_uppercase), rng.choice(string.ascii_lowercase), rng.choice(string.digits),
             rng.choice(PASSWORD_SPECIALS)]
    chars += [rng.choice(string.ascii_letters + string.digits) for _ in range(length - 4)]
    rng.shuffle(chars)
    if chars[0] in PASSWORD_SPECIALS:          # never a leading '-' (an option for the client)
        i = next(i for i, c in enumerate(chars) if c not in PASSWORD_SPECIALS)
        chars[0], chars[i] = chars[i], chars[0]
    return "".join(chars)


# ---------------------------------------------------------------------------
# client commands
# ---------------------------------------------------------------------------


def client_sql_cmd(sql, user: str, password: str, host: str, options: Sequence[str] = (),
                   database: Optional[str] = None, timeout: int = 5) -> str:
    """``web_hosting.sql_cmd`` for a network client with extra client *options* (``--ssl-ca=...``,
    ``--ssl-verify-server-cert``, ``--skip-ssl``): statements one per line on the standard input,
    ``-N -B``, the exit code after ``===RC`` (``web_hosting.parse_sql``)."""
    statements = [sql] if isinstance(sql, str) else list(sql)
    parts = ['mariadb', '-N', '-B', f'--connect-timeout={int(timeout)}', *options, '-h', str(host), '-u', user,
             f'-p{password}']
    if database:
        parts.append(database)
    lines = ' '.join(shlex.quote(st.rstrip().rstrip(';') + ';') for st in statements)
    return f"printf '%s\\n' {lines} | " + ' '.join(shlex.quote(p) for p in parts) + ' 2>&1' + RC_SUFFIX


# ---------------------------------------------------------------------------
# option files and variables
# ---------------------------------------------------------------------------

# The options the server reads from its option files, one per line (``--name=value``): the groups
# [mysqld], [server], [mariadb], [mariadbd], [client-server], [galera] and their versioned forms.
PRINT_DEFAULTS_CMD = "my_print_defaults --mysqld 2>&1"


def option_name(raw: str) -> str:
    """``--Max-Connections`` → ``max_connections``; the ``loose-`` prefix dropped."""
    name = raw.strip().lstrip("-").lower().replace("-", "_")
    return name[len("loose_"):] if name.startswith("loose_") else name


def _option_lines(out: Optional[str]) -> Iterator[Tuple[str, Optional[str]]]:
    for line in (out or "").splitlines():
        line = line.strip()
        if line.startswith("--"):
            name, sep, value = line.partition("=")
            yield option_name(name), value.strip() if sep else None


def parse_print_defaults(out: Optional[str]) -> Dict[str, Optional[str]]:
    """``{option: value}`` of a :data:`PRINT_DEFAULTS_CMD` output (``None``: an option without value,
    such as ``--skip-name-resolve``); an option given twice keeps its last value, as the server does."""
    return dict(_option_lines(out))


def option_values(out: Optional[str], name: str) -> List[str]:
    """Every value the option *name* gets in a :data:`PRINT_DEFAULTS_CMD` output, in the order read: for an
    option whose lines add up (``plugin_load_add``)."""
    return [value for option, value in _option_lines(out) if option == name and value is not None]


def option_true(options: Dict[str, Optional[str]], name: str) -> bool:
    """Whether a boolean option is set on (``--x``, ``x=1``, ``x=ON``, ``x=true``)."""
    if name not in options:
        return False
    value = options[name]
    return value is None or value.strip().strip("'\"").lower() in ("1", "on", "true", "yes")


def option_bytes(options: Dict[str, Optional[str]], name: str) -> Optional[int]:
    """The size an option gives (``64M`` → 67108864), ``None`` when absent or unreadable."""
    value = options.get(name)
    return ini_bytes(value.strip().strip("'\"")) if value else None


def variables_sql(names: Sequence[str]) -> str:
    """The global variables *names* (``information_schema.GLOBAL_VARIABLES``), for :func:`parse_variables`."""
    wanted = ", ".join(sql_str(n.upper()) for n in names)
    return ("SELECT LOWER(VARIABLE_NAME), VARIABLE_VALUE FROM information_schema.GLOBAL_VARIABLES "
            f"WHERE VARIABLE_NAME IN ({wanted})")


def parse_variables(result: Optional[SqlResult]) -> Dict[str, str]:
    if result is None or result.errors:
        return {}
    return {row[0]: row[1] if len(row) > 1 else "" for row in result.rows if row}


def variable_on(variables: Dict[str, str], name: str) -> bool:
    return variables.get(name, "").upper() in ("ON", "1", "YES")


# ---------------------------------------------------------------------------
# accounts and grants
# ---------------------------------------------------------------------------

ACCOUNTS_SQL = ("SELECT user, host, IFNULL(JSON_VALUE(priv, '$.plugin'), ''), "
                "IFNULL(JSON_VALUE(priv, '$.authentication_string'), ''), "
                "IFNULL(JSON_VALUE(priv, '$.account_locked'), 'false'), IFNULL(JSON_VALUE(priv, '$.is_role'), 'false'), "
                "IFNULL(JSON_LENGTH(priv, '$.auth_or'), 0) FROM mysql.global_priv")
_PASSWORD_PLUGINS = ("", "mysql_native_password", "mysql_old_password")


@dataclass
class Account:
    """One row of :data:`ACCOUNTS_SQL`."""
    user: str
    host: str
    plugin: str = ""
    authentication: str = ""
    locked: bool = False
    is_role: bool = False
    alternatives: int = 0          # the methods of ``IDENTIFIED VIA a OR b`` (root: unix_socket)

    @property
    def without_authentication(self) -> bool:
        """An account anyone can log in to without a password (not a role, not locked)."""
        return (not self.is_role and not self.locked and self.plugin in _PASSWORD_PLUGINS
                and self.authentication == "" and self.alternatives == 0)


def _json_true(value: str) -> bool:
    """A JSON boolean as ``JSON_VALUE`` returns it: ``1`` for true (``true`` accepted too)."""
    return value.strip().lower() in ("1", "true")


def parse_accounts(result: Optional[SqlResult]) -> List[Account]:
    accounts = []
    for row in (result.rows if result is not None and not result.errors else []):
        if len(row) >= 7:
            alternatives = int(row[6]) if row[6].isdigit() else 0
            accounts.append(Account(row[0], row[1], row[2], row[3], _json_true(row[4]), _json_true(row[5]),
                                    alternatives))
    return accounts


_GRANT_PRIV_RE = re.compile(r"^GRANT (.+?) ON (\S+) TO ")
_GRANT_ROLE_RE = re.compile(r"^GRANT `([^`]+)` TO ")


@dataclass
class Grants:
    """The lines of ``SHOW GRANTS FOR x``: privileges per target (``*.*``, ``history.*``,
    ``history.orders``), the roles granted, *grantable*: a ``WITH GRANT OPTION``."""
    privileges: Dict[str, Set[str]] = field(default_factory=dict)
    roles: Set[str] = field(default_factory=set)
    grantable: bool = False
    exists: bool = False

    def real_privileges(self) -> Dict[str, Set[str]]:
        """The privileges but ``USAGE`` (an account without any privilege only has ``USAGE ON *.*``)."""
        return {t: p - {"USAGE"} for t, p in self.privileges.items() if p - {"USAGE"}}


def parse_grants(result: Optional[SqlResult]) -> Grants:
    grants = Grants()
    if result is None or result.errors:
        return grants
    for row in result.rows:
        line = row[0] if row else ""
        if not line.startswith(("GRANT ", "SET DEFAULT ROLE")):
            continue
        grants.exists = True
        grants.grantable |= "WITH GRANT OPTION" in line
        if m := _GRANT_ROLE_RE.match(line):
            grants.roles.add(m.group(1))
        elif m := _GRANT_PRIV_RE.match(line):
            target = m.group(2).replace("`", "")
            privileges = {p.strip().upper() for p in m.group(1).split(",") if p.strip()}
            if "ALL PRIVILEGES" in privileges:
                privileges = (privileges - {"ALL PRIVILEGES"}) | {"ALL"}
            grants.privileges.setdefault(target, set()).update(privileges)
    return grants


# ---------------------------------------------------------------------------
# replication
# ---------------------------------------------------------------------------

REPLICA_STATUS_CMD = "mariadb -E --connect-timeout=5 -e 'SHOW REPLICA STATUS' 2>&1" + RC_SUFFIX


@dataclass
class ReplicaStatus:
    """``SHOW REPLICA STATUS`` of a server: *fields* (empty: not a replica), *rc* (``None`` before
    the tests have run, not 0: the query failed)."""
    fields: Dict[str, str] = field(default_factory=dict)
    rc: Optional[int] = None

    def get(self, *names: str) -> str:
        for name in names:
            if name in self.fields:
                return self.fields[name]
        return ""

    @property
    def configured(self) -> bool:
        return bool(self.fields)

    @property
    def io_running(self) -> bool:
        return self.get("Slave_IO_Running", "Replica_IO_Running") == "Yes"

    @property
    def sql_running(self) -> bool:
        return self.get("Slave_SQL_Running", "Replica_SQL_Running") == "Yes"

    @property
    def using_gtid(self) -> str:
        return self.get("Using_Gtid")

    @property
    def source_host(self) -> str:
        return self.get("Master_Host", "Source_Host")


def parse_replica_status(out: Optional[str]) -> ReplicaStatus:
    text, rc = split_rc(out)
    status = ReplicaStatus(rc=rc)
    if rc != 0:
        return status
    for line in text.splitlines():
        if line.startswith("*****"):
            if status.fields:          # several connections (multi-source): the first one
                break
            continue
        key, sep, value = line.partition(":")
        if sep and key.strip() and " " not in key.strip():
            status.fields[key.strip()] = value.strip()
    return status


HEARTBEAT_DB = "heartbeat"


def heartbeat_write_cmd(database: str = HEARTBEAT_DB) -> str:
    """Write a nonce drawn by the shell (``sre<ns since 1970>``) in ``<database>.beats`` of the local
    server, as root through the unix socket, and print ``NONCE <nonce>`` (``web_hosting.parse_nonce``):
    the command keeps its text across the passes of ``grade()``."""
    if not re.fullmatch(r"[a-z_][a-z0-9_]*", database):
        raise ValueError(f"bad database name {database!r}")
    return (f"n=sre$(date +%s%N); printf '%s\\n' 'CREATE DATABASE IF NOT EXISTS {database};' "
            f"'CREATE TABLE IF NOT EXISTS {database}.beats (id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY, "
            "nonce VARCHAR(40) NOT NULL, written_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP);' "
            f"\"INSERT INTO {database}.beats (nonce) VALUES ('$n');\" "
            "| mariadb -N -B --connect-timeout=5 2>&1 && echo \"NONCE $n\"")


def heartbeat_read_sql(database: str = HEARTBEAT_DB, last: int = 20) -> str:
    return f"SELECT nonce FROM {database}.beats ORDER BY id DESC LIMIT {int(last)}"


# ---------------------------------------------------------------------------
# schema
# ---------------------------------------------------------------------------


def _in_list(values: Sequence[str]) -> str:
    return ", ".join(sql_str(v) for v in values)


def columns_sql(schema: str, tables: Sequence[str]) -> str:
    return ("SELECT TABLE_NAME, COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, IFNULL(COLUMN_DEFAULT, 'NULL'), EXTRA "
            f"FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = {sql_str(schema)} "
            f"AND TABLE_NAME IN ({_in_list(tables)}) ORDER BY TABLE_NAME, ORDINAL_POSITION")


@dataclass
class Column:
    type: str
    nullable: bool
    default: Optional[str]         # None: no default (NULL)
    extra: str = ""

    @property
    def base_type(self) -> str:
        """The type without the display width of the integer types (``int(10) unsigned`` → ``int unsigned``)."""
        return re.sub(r"^(tinyint|smallint|mediumint|int|bigint)\(\d+\)", r"\1", self.type.lower())


def parse_columns(result: Optional[SqlResult]) -> Dict[str, Dict[str, Column]]:
    tables: Dict[str, Dict[str, Column]] = {}
    for row in (result.rows if result is not None and not result.errors else []):
        if len(row) >= 6:
            default = None if row[4] == "NULL" else row[4]
            tables.setdefault(row[0], {})[row[1]] = Column(row[2], row[3] == "YES", default, row[5])
    return tables


def indexes_sql(schema: str, tables: Sequence[str]) -> str:
    return ("SELECT TABLE_NAME, INDEX_NAME, NON_UNIQUE, SEQ_IN_INDEX, COLUMN_NAME FROM information_schema.STATISTICS "
            f"WHERE TABLE_SCHEMA = {sql_str(schema)} AND TABLE_NAME IN ({_in_list(tables)}) "
            "ORDER BY TABLE_NAME, INDEX_NAME, SEQ_IN_INDEX")


@dataclass
class Index:
    table: str
    name: str
    unique: bool
    columns: List[str] = field(default_factory=list)


def parse_indexes(result: Optional[SqlResult]) -> Dict[Tuple[str, str], Index]:
    indexes: Dict[Tuple[str, str], Index] = {}
    for row in (result.rows if result is not None and not result.errors else []):
        if len(row) >= 5:
            index = indexes.setdefault((row[0], row[1]), Index(row[0], row[1], row[2] == "0"))
            index.columns.append(row[4])
    return indexes


def primary_key(indexes: Dict[Tuple[str, str], Index], table: str) -> List[str]:
    index = indexes.get((table, "PRIMARY"))
    return list(index.columns) if index else []


def foreign_keys_sql(schema: str) -> str:
    return ("SELECT k.TABLE_NAME, k.CONSTRAINT_NAME, k.COLUMN_NAME, k.REFERENCED_TABLE_NAME, k.REFERENCED_COLUMN_NAME, "
            "r.DELETE_RULE, r.UPDATE_RULE FROM information_schema.KEY_COLUMN_USAGE k "
            "JOIN information_schema.REFERENTIAL_CONSTRAINTS r ON r.CONSTRAINT_SCHEMA = k.CONSTRAINT_SCHEMA "
            "AND r.CONSTRAINT_NAME = k.CONSTRAINT_NAME AND r.TABLE_NAME = k.TABLE_NAME "
            f"WHERE k.CONSTRAINT_SCHEMA = {sql_str(schema)} AND k.REFERENCED_TABLE_NAME IS NOT NULL "
            "ORDER BY k.TABLE_NAME, k.CONSTRAINT_NAME, k.ORDINAL_POSITION")


@dataclass
class ForeignKey:
    table: str
    name: str
    columns: List[str]
    referenced_table: str
    referenced_columns: List[str]
    delete_rule: str
    update_rule: str

    def restricts_delete(self) -> bool:
        """``ON DELETE RESTRICT`` / ``NO ACTION`` (the default): both refuse to delete a referenced row."""
        return self.delete_rule.upper() in ("RESTRICT", "NO ACTION")


def parse_foreign_keys(result: Optional[SqlResult]) -> List[ForeignKey]:
    keys: Dict[Tuple[str, str], ForeignKey] = {}
    for row in (result.rows if result is not None and not result.errors else []):
        if len(row) >= 7:
            fk = keys.setdefault((row[0], row[1]), ForeignKey(row[0], row[1], [], row[3], [], row[5], row[6]))
            fk.columns.append(row[2])
            fk.referenced_columns.append(row[4])
    return list(keys.values())


def find_foreign_key(keys: Sequence[ForeignKey], table: str, columns: Sequence[str],
                     referenced_table: str) -> Optional[ForeignKey]:
    for fk in keys:
        if fk.table == table and fk.columns == list(columns) and fk.referenced_table == referenced_table:
            return fk
    return None


def checks_sql(schema: str) -> str:
    return ("SELECT TABLE_NAME, CONSTRAINT_NAME, CHECK_CLAUSE FROM information_schema.CHECK_CONSTRAINTS "
            f"WHERE CONSTRAINT_SCHEMA = {sql_str(schema)} ORDER BY TABLE_NAME, CONSTRAINT_NAME")


def parse_checks(result: Optional[SqlResult]) -> Dict[str, List[str]]:
    """``{table: [check clause]}``, each clause in lower case without backquotes and spaces."""
    checks: Dict[str, List[str]] = {}
    for row in (result.rows if result is not None and not result.errors else []):
        if len(row) >= 3:
            checks.setdefault(row[0], []).append(re.sub(r"[`\s]", "", row[2].lower()))
    return checks


# ---------------------------------------------------------------------------
# performance
# ---------------------------------------------------------------------------


@dataclass
class ExplainRow:
    table: str
    type: str
    possible_keys: str
    key: str
    rows: str
    extra: str

    @property
    def uses_index(self) -> bool:
        return self.key not in ("", "NULL") and self.type not in ("ALL", "")


def parse_explain(result: Optional[SqlResult]) -> List[ExplainRow]:
    """The rows of ``EXPLAIN`` (``-N -B``: id, select_type, table, type, possible_keys, key, key_len,
    ref, rows, Extra)."""
    rows = []
    for row in (result.rows if result is not None and not result.errors else []):
        if len(row) >= 10:
            rows.append(ExplainRow(row[2], row[3], row[4], row[5], row[8], row[9]))
    return rows


def explain_row(rows: Sequence[ExplainRow], table: str) -> Optional[ExplainRow]:
    return next((r for r in rows if r.table == table), None)


# ---------------------------------------------------------------------------
# data
# ---------------------------------------------------------------------------

GROUP_CONCAT_MAX_SQL = "SET SESSION group_concat_max_len = 67108864"


def digest_sql(table: str, columns: Sequence[str], where: str = "", order_by: str = "id") -> str:
    """The number of rows of *table* (``WHERE`` *where*) and the MD5 of their *columns* joined by
    ``:``, rows ordered by *order_by* and joined by ``,`` (:func:`digest` computes the same in Python;
    NULL values are left out by ``CONCAT_WS``: digest NOT NULL columns only).  Run after
    :data:`GROUP_CONCAT_MAX_SQL` in the same session."""
    cols = ", ".join(columns)
    condition = f" WHERE {where}" if where else ""
    return (f"SELECT COUNT(*), IFNULL(MD5(GROUP_CONCAT(CONCAT_WS(':', {cols}) ORDER BY {order_by} SEPARATOR ',')), '') "
            f"FROM {table}{condition}")


def digest(rows: Sequence[Sequence]) -> Tuple[int, str]:
    """(count, MD5) of rows already in the order of :func:`digest_sql`, their values as MariaDB prints
    them (decimals with their scale, dates ``YYYY-MM-DD HH:MM:SS``)."""
    if not rows:
        return 0, ""
    text = ",".join(":".join(str(v) for v in row) for row in rows)
    return len(rows), hashlib.md5(text.encode()).hexdigest()


def parse_digest(result: Optional[SqlResult]) -> Optional[Tuple[int, str]]:
    if result is None or result.errors or not result.rows or len(result.rows[0]) < 2:
        return None
    count, md5 = result.rows[0][0], result.rows[0][1]
    return (int(count), md5) if count.isdigit() else None


# ---------------------------------------------------------------------------
# backups
# ---------------------------------------------------------------------------


@dataclass
class BackupRun:
    """What :func:`backup_run_cmd` saw: the exit status of the script (``None``: not run, not
    executable), the new dump, whether gzip reads it, its ``-- Dump completed`` line, the tables and
    procedures it creates, the files checked afterwards (``{name: present}``)."""
    rc: Optional[int] = None
    new_file: str = ""
    gzip_ok: bool = False
    completed: bool = False
    tables: Set[str] = field(default_factory=set)
    procedures: Set[str] = field(default_factory=set)
    present: Dict[str, bool] = field(default_factory=dict)

    @property
    def valid_dump(self) -> bool:
        return bool(self.new_file) and self.gzip_ok and self.completed


def backup_run_cmd(script: str, directory: str, prefix: str, old_name: str, recent_name: str,
                   keep: Sequence[str] = (), timeout: int = 120) -> str:
    """Run the backup *script* in *directory* after planting two empty files named like dumps, one
    10 days old (*old_name*: the rotation must remove it) and one 2 days old (*recent_name*: it must
    stay); report the new file starting with *prefix* and ending in ``.sql.gz`` (gzip test, the
    ``-- Dump completed`` line, the ``CREATE TABLE`` and ``PROCEDURE`` names), whether the planted
    files and *keep* are still there; then remove the new files of the run and the planted files."""
    for name in (old_name, recent_name, prefix, *keep):
        if not re.fullmatch(r"[A-Za-z0-9_.+-]+", name):
            raise ValueError(f"unsupported file name {name!r}")
    d = shlex.quote(directory)
    s = shlex.quote(script)
    pattern = shlex.quote(f"^{re.escape(prefix)}.*\\.sql\\.gz$")
    dump_re = shlex.quote(r"^-- Dump completed|^CREATE TABLE `[^`]+`|PROCEDURE `[^`]+`")
    checked = " ".join(shlex.quote(n) for n in (old_name, recent_name, *keep))
    return (f"cd {d} 2>/dev/null || {{ echo NODIR; exit 0; }}; "
            f"touch -d '10 days ago' {old_name}; touch -d '2 days ago' {recent_name}; "
            "b=$(mktemp); a=$(mktemp); LC_ALL=C ls -1 > \"$b\"; "
            f"if [ -x {s} ]; then timeout {int(timeout)} {s} >/dev/null 2>&1; echo \"RC $?\"; else echo RC none; fi; "
            "cd " + d + " && LC_ALL=C ls -1 > \"$a\"; "
            f"new=$(LC_ALL=C comm -13 \"$b\" \"$a\" | grep -E {pattern} | tail -1); echo \"NEW $new\"; "
            "if [ -n \"$new\" ]; then gzip -t \"$new\" 2>/dev/null && echo GZIP ok; "
            f"zcat \"$new\" 2>/dev/null | grep -E -o {dump_re} | sort -u | sed 's/^/DUMP /'; fi; "
            f"for f in {checked}; do if [ -e \"$f\" ]; then echo \"PRESENT $f\"; else echo \"ABSENT $f\"; fi; done; "
            f"LC_ALL=C comm -13 \"$b\" \"$a\" | grep -E {pattern} | while read -r f; do rm -f \"./$f\"; done; "
            f"rm -f {shlex.quote(old_name)} {shlex.quote(recent_name)} \"$b\" \"$a\"")


def parse_backup_run(out: Optional[str]) -> BackupRun:
    run = BackupRun()
    for line in (out or "").splitlines():
        line = line.rstrip()
        if line.startswith("RC "):
            value = line[3:].strip()
            run.rc = int(value) if value.lstrip("-").isdigit() else None
        elif line.startswith("NEW "):
            run.new_file = line[4:].strip()
        elif line == "GZIP ok":
            run.gzip_ok = True
        elif line == "DUMP -- Dump completed":
            run.completed = True
        elif m := re.fullmatch(r"DUMP CREATE TABLE `([^`]+)`", line):
            run.tables.add(m.group(1))
        elif m := re.fullmatch(r"DUMP PROCEDURE `([^`]+)`", line):
            run.procedures.add(m.group(1))
        elif m := re.fullmatch(r"(PRESENT|ABSENT) (\S+)", line):
            run.present[m.group(2)] = m.group(1) == "PRESENT"
    return run


MARIABACKUP_CHECKPOINTS = "mariadb_backup_checkpoints"
MARIABACKUP_BINLOG_INFO = "mariadb_backup_binlog_info"
# mariabackup 11.8: backup_type = full-backuped after --backup, log-applied after --prepare
# (full-prepared on older versions)
PREPARED_BACKUP_TYPES = ("log-applied", "full-prepared")


def parse_mariabackup_checkpoints(out: Optional[str]) -> Dict[str, str]:
    """``{key: value}`` of a ``mariadb_backup_checkpoints`` file (``backup_type = log-applied``...)."""
    values = {}
    for line in (out or "").splitlines():
        key, sep, value = line.partition("=")
        if sep and re.fullmatch(r"[a-z_]+", key.strip()):
            values[key.strip()] = value.strip()
    return values


# ---------------------------------------------------------------------------
# binary logs
# ---------------------------------------------------------------------------


def binlog_event_cmd(binlog: str, statement_prefix: str) -> str:
    """Read *binlog* with ``mariadb-binlog`` and print ``EVENT <time> <gtid> <gtid position> <next gtid
    position>`` for the first transaction holding a statement starting with *statement_prefix*: the
    time of its GTID event (``H:MM:SS`` as mariadb-binlog prints it), its GTID (``0-3-57``), the position
    of that GTID event (``--stop-position`` there excludes the transaction) and the position of the next
    GTID event (where to resume after it; ``-`` when none).  *binlog* may hold a shell variable
    (``/var/lib/mysql/$f``): it is put between double quotes."""
    if not re.fullmatch(r"[A-Za-z0-9_./${}-]+", binlog):
        raise ValueError(f"unsupported binlog path {binlog!r}")
    if "'" in statement_prefix or "\\" in statement_prefix:
        raise ValueError("unsupported statement prefix")
    prefix = re.sub(r"([.*+?()\[\]{}|^$/])", r"\\\1", statement_prefix)
    awk = ("/^# at [0-9]+/ {at=$3} "
           "/^#[0-9]+ +[0-9:]+ server id [0-9]+ .*GTID [0-9]+-[0-9]+-[0-9]+/ "
           "{ if (found) { print \"EVENT \" t \" \" g \" \" gat \" \" at; done=1; exit } "
           "gtime=$2; gat=at; match($0, /GTID [0-9]+-[0-9]+-[0-9]+/); gid=substr($0, RSTART + 5, RLENGTH - 5) } "
           f"/^{prefix}/ {{ if (!found) {{ found=1; t=gtime; g=gid }} }} "
           "END { if (found && !done) print \"EVENT \" t \" \" g \" \" gat \" -\" }")
    return f'mariadb-binlog "{binlog}" 2>/dev/null | awk {shlex.quote(awk)}'


@dataclass
class BinlogEvent:
    time: str = ""                 # HH:MM:SS
    gtid: str = ""                 # domain-server-sequence
    position: Optional[int] = None
    next_position: Optional[int] = None


def normalize_time(text: str) -> str:
    """``9:5:3`` / ``09:05:03`` → ``09:05:03``; '' when unreadable."""
    m = re.fullmatch(r"\s*(\d{1,2}):(\d{1,2}):(\d{1,2})\s*", text or "")
    if not m:
        return ""
    h, mi, s = (int(g) for g in m.groups())
    return f"{h:02d}:{mi:02d}:{s:02d}" if h < 24 and mi < 60 and s < 60 else ""


def normalize_gtid(text: str) -> str:
    """`` 0-3-57 `` → ``0-3-57``; '' when it is not a GTID."""
    m = re.fullmatch(r"\s*(\d+)-(\d+)-(\d+)\s*", text or "")
    return "-".join(str(int(g)) for g in m.groups()) if m else ""


def parse_binlog_event(out: Optional[str]) -> BinlogEvent:
    for line in (out or "").splitlines():
        words = line.split()
        if len(words) >= 5 and words[0] == "EVENT":
            return BinlogEvent(normalize_time(words[1]), normalize_gtid(words[2]),
                               int(words[3]) if words[3].isdigit() else None,
                               int(words[4]) if words[4].isdigit() else None)
    return BinlogEvent()


_DUMP_POSITION_RE = re.compile(r"CHANGE MASTER TO MASTER_LOG_FILE='([^']+)', MASTER_LOG_POS=(\d+)")


def parse_dump_position(out: Optional[str]) -> Tuple[str, Optional[int]]:
    """(binlog file, position) of the ``CHANGE MASTER TO`` line ``mariadb-dump --master-data`` writes."""
    m = _DUMP_POSITION_RE.search(out or "")
    return (m.group(1), int(m.group(2))) if m else ("", None)
