"""The MariaDB lab (lab/sre/_DRAFT_misc/mariadb.py) without Docker: its data (the answers of part 4
checked again by SQLite on the same rows), the files `initial` writes (CSV export, slow query log,
warehouse history), its states, and the real outputs of three evaluations on s14 replayed through the
multi-pass grade() like run_tests() does (tests/mock_data/mariadb/: untouched, `final`, and a project
with wrong or other solutions).
"""
import csv
import datetime
import importlib.util
import io
import json
import re
import shutil
import sqlite3
import subprocess
import sys
from collections import Counter
from decimal import Decimal
from pathlib import Path

import pytest

from SRE import params

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

import mariadb as md  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'mariadb.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'mariadb'

POINTS = {'part1': 9, 'part2': 8, 'part3': 15, 'part4': 13, 'part5': 13, 'part6': 12, 'part7': 9, 'part8': 12,
          'part9': 9, 'bonus_tls': 4, 'bonus_pitr': 4}
BONUS_PARTS = ('bonus_tls', 'bonus_pitr')
# what the variants project of s14 did on top of `final`, and the elements it lost: shop@'%',
# max_connections by SET GLOBAL only, the accident replayed, db2 not read-only, db1 without the company
# certificate; and three other solutions that keep their points: cron instead of the timer, the plugin
# through INSTALL SONAME with a loose- option, CHECK (quantity >= 1)
VARIANT_LOSSES = {'db1_max_connections', 'shop_refused_elsewhere', 'shop_least_privilege', 'pitr_quantities',
                  'pitr_movements', 'replica_read_only', 'tls_verified', 'tls_required', 'pitr_complete'}


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('mariadb_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def data(lab):
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


def _running_name():
    return params.get_running_lab_name(lab_name=_LAB_PATH.name, instance_start_date=datetime.datetime(2000, 1, 1),
                                       username='check')


@pytest.fixture()
def ns(lab, data, tmp_pub_dir):
    return lab.NetScheme(data=data, running_lab_name=_running_name())


def _state_ops(ns, name):
    """{(step, machine): [ops]} registered by the state method *name*."""
    ns._ops, ns._host_ops = {}, {}
    ns.reset_state_results()
    ns._pending = {}
    getattr(ns, name)()
    ops = {}
    for step in sorted(ns._ops):
        for machine, op_list in ns._ops[step].items():
            ops.setdefault((step, machine), []).extend(op_list)
    return ops


def _cmds(ops, machine=None):
    return [str(op) for (s, m), op_list in ops.items() for op in op_list
            if (machine is None or m == machine) and isinstance(op, str)]


def _files(ops, machine=None):
    return {op.filename: op.content.decode() for (s, m), op_list in ops.items() for op in op_list
            if (machine is None or m == machine) and hasattr(op, 'filename')}


def _text(t, lang):
    return t.resolve(lang) if hasattr(t, 'resolve') else str(t)


def _simulate(lab, data, outputs, answers='final', fields=None):
    """Multi-pass grade() like run_tests(); *outputs*: (machine, command, step) → (stdout, code);
    *answers*: the state whose cheat answers fill the forms (None: no answer); *fields*: {field: value}
    that replace some of them."""
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    grade = lab.Grade(net_scheme=ns)
    grade._default_language = lab.default_language
    keys, step = None, 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        if keys is None:
            keys = current
            grade._answers = dict(grade.get_cheat_answers(answers) or {}) if answers else {}
            for q_hash, stored in grade._answers.items():        # a form's answers are stored as JSON
                form = json.loads(stored)
                grade._answers[q_hash] = json.dumps({k: (fields or {}).get(k, v) for k, v in form.items()})
        else:
            assert current == keys, "the registered tests changed between two passes"
        if step > grade.max_step:
            break
        for (m, s), cmds in grade.get_tests().items():
            if s == step:
                for key in list(cmds):
                    cmds[key] = outputs(m, key[0], s)
        step += 1
    return grade


def _grades(grade):
    return {str(e.title): (e.grade, e.max_grade) for e in grade.get_grade_list()}


def _totals(grade):
    elements = grade.get_grade_list()
    return (sum(e.grade for e in elements if not e.bonus), sum(e.grade for e in elements if e.bonus))


def _lost(grade):
    return {title for title, (got, best) in _grades(grade).items() if got != best}


def _nothing(machine, command, step):
    return '', 1


# ---------------------------------------------------------------------------
# data
# ---------------------------------------------------------------------------


class TestData:
    def test_passwords_satisfy_the_policy(self, data):
        assert set(data.passwords) == {'shop', 'analyst', 'auditor', 'repl', 'backup'}
        for pw in data.passwords.values():
            assert len(pw) >= 12 and re.search(r'[A-Z]', pw) and re.search(r'[a-z]', pw)
            assert re.search(r'[0-9]', pw) and re.search(r'[-_.+]', pw)

    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again.answers == data.answers and again.warehouse == data.warehouse

    def test_the_datasets_are_drawn_again_identically(self, lab, data):
        lab.history_shop.cache_clear()
        lab.make_warehouse.cache_clear()
        assert list(md.digest(data.history().orders)) == data.history_digest
        assert lab.warehouse_expected(data.stock_data()) == data.warehouse

    def test_gtid_of_the_accident(self, lab, data):
        w = data.stock_data()
        sql = lab.NetScheme.__new__(lab.NetScheme)
        sql.data = data
        files = sql.warehouse_sql()
        statements = [s for s in files['d0.sql'].split(';\n') if s.strip() and not s.startswith('USE ')]
        assert len(statements) == 6                    # what the GTID formula counts before the day
        assert files['day.sql'].count('COMMIT;') == len(w.day)
        assert data.warehouse['gtid'] == f"0-{lab.STOCK_SERVER_ID}-{6 + len(w.day) + 1}"

    def test_quantities_never_negative(self, data):
        w = data.stock_data()
        quantity = {it[0]: it[3] for it in w.items}
        for _, item, delta in w.day:
            quantity[item] += delta
            assert quantity[item] >= 0


def _sqlite(shop):
    db = sqlite3.connect(':memory:')
    db.executescript("CREATE TABLE authors (id, name, country); CREATE TABLE books (id, isbn, title, author_id, "
                     "price, stock, published); CREATE TABLE customers (id, email, name, city, created_at); "
                     "CREATE TABLE orders (id, customer_id, ordered_at, status); "
                     "CREATE TABLE order_items (id, order_id, book_id, quantity, unit_price);")
    db.executemany("INSERT INTO authors VALUES (?,?,?)", shop.authors)
    db.executemany("INSERT INTO books VALUES (?,?,?,?,?,?,?)", shop.books)
    db.executemany("INSERT INTO customers VALUES (?,?,?,?,?)", shop.customers)
    db.executemany("INSERT INTO orders VALUES (?,?,?,?)", shop.orders)
    db.executemany("INSERT INTO order_items VALUES (?,?,?,?,?)", shop.items)
    return db


class TestPart4AnswersBySqlite:
    """The answers of part 4 and the rows of the view, computed by SQLite on the rows the lab loads
    (money in cents)."""

    def test_answers(self, lab, data):
        db = _sqlite(data.history())
        month = f"{lab.YEAR}-{data.month:02d}"
        q_month = db.execute("SELECT COUNT(DISTINCT customer_id) FROM orders WHERE substr(ordered_at, 1, 7) = ?",
                             (month,)).fetchone()[0]
        best = db.execute("SELECT b.isbn, SUM(i.quantity) c FROM order_items i JOIN orders o ON o.id = i.order_id "
                          "JOIN books b ON b.id = i.book_id WHERE o.status IN ('paid', 'shipped') "
                          "GROUP BY b.id ORDER BY c DESC LIMIT 2").fetchall()
        city = db.execute("SELECT SUM(i.quantity * i.unit_price) FROM order_items i JOIN orders o ON o.id = i.order_id "
                          "JOIN customers c ON c.id = o.customer_id WHERE o.status = 'shipped' AND c.city = ?",
                          (data.city,)).fetchone()[0] or 0
        never = db.execute("SELECT COUNT(*) FROM customers c LEFT JOIN orders o ON o.customer_id = c.id "
                           "WHERE o.id IS NULL").fetchone()[0]
        author = db.execute("SELECT a.name, AVG(b.price) av FROM books b JOIN authors a ON a.id = b.author_id "
                            "GROUP BY a.id HAVING COUNT(*) >= 3 ORDER BY av DESC LIMIT 2").fetchall()
        assert best[0][1] > best[1][1] and author[0][1] > author[1][1]     # the maxima are not shared
        assert data.answers == {'q_month': str(q_month), 'q_isbn': best[0][0], 'q_city': lab.money(city),
                                'q_never': str(never), 'q_author': author[0][0]}

    def test_view(self, lab, data):
        db = _sqlite(data.history())
        rows = db.execute("SELECT a.name, SUM(i.quantity), SUM(i.quantity * i.unit_price) FROM order_items i "
                          "JOIN orders o ON o.id = i.order_id JOIN books b ON b.id = i.book_id "
                          "JOIN authors a ON a.id = b.author_id WHERE o.status IN ('paid', 'shipped') "
                          "GROUP BY a.id").fetchall()
        assert sorted(data.view_rows) == sorted([name, str(c), lab.money(r)] for name, c, r in rows)


# ---------------------------------------------------------------------------
# the files of `initial`
# ---------------------------------------------------------------------------


class TestInitial:
    def test_files(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        db1 = _files(ops, 'db1')
        assert {f"{lab.LIBRIS_DIR}/{t}.csv" for t in lab.LIBRIS_TABLES} <= set(db1)
        assert lab.SLOW_EXTRACT in db1 and f"{lab.SSL_DIR}/db1.key" in db1
        assert "bind-adress = 0.0.0.0" in _files(ops, 'db2')[f"{lab.CONF_DIR}/70-replica.cnf"]
        assert any('chown -R root:root /var/lib/mysql' in c for c in _cmds(ops, 'db2'))
        stock = _cmds(ops, 'stock')
        assert any('--master-data=2 --flush-logs' in c for c in stock)
        assert any('accident.sql' in c and 'FLUSH BINARY LOGS' in c for c in stock)
        assert all(_files(ops, m)['/etc/hosts'].count(lab.DOMAIN) == 5 for m in lab.MACHINES)

    def test_csv_export(self, lab, ns, data):
        files = ns.libris_files()
        shop = data.libris_data()
        books = list(csv.reader(io.StringIO(files['books.csv'])))
        assert books[0] == ['id', 'isbn', 'title', 'author_id', 'price', 'stock', 'published']
        assert len(books) - 1 == len(shop.books) == data.libris['counts'][1]
        assert any(row[2] == lab.EMOJI_TITLE for row in books)
        # the NULL dates (each of the 60 books has no date once in ten: one project in 550 has no such book)
        assert [row[6] == r'\N' for row in books[1:]] == [book[6] is None for book in shop.books]
        items = list(csv.reader(io.StringIO(files['order_items.csv'])))[1:]
        rows = sorted((int(a), int(b), int(c), d) for a, b, c, d in items)
        assert md.digest(rows) == tuple(data.libris['items'])
        assert data.libris['emoji_hex'] == lab.EMOJI_TITLE.encode().hex().upper()

    def test_slow_log(self, lab, ns, data):
        """The groups mariadb-dumpslow makes (numbers → N, strings → 'S'): the orders query has the
        largest total time and appears `slow_count` times."""
        text = ns.slow_log()
        totals, counts = Counter(), Counter()
        for block in text.split('# Time: ')[1:]:
            seconds = float(re.search(r'Query_time: ([0-9.]+)', block).group(1))
            query = block.strip().splitlines()[-1]
            shape = re.sub(r"'[^']*'", "'S'", re.sub(r'\b\d+\b', 'N', query))
            totals[shape] += seconds
            counts[shape] += 1
        first = max(totals, key=totals.get)
        assert first.startswith('SELECT id, ordered_at, status FROM orders') and counts[first] == data.slow_count
        assert len(counts) == 4

    def test_history_sql(self, ns, data):
        sql = ns.history_sql()
        assert sql.count('INSERT INTO order_items VALUES') >= len(data.history().items) // 400
        assert 'KEY' not in sql.split('INSERT', 1)[0].replace('PRIMARY KEY', '')    # no secondary index


# ---------------------------------------------------------------------------
# the states
# ---------------------------------------------------------------------------


SOLVE_MACHINES = {'solve_part1': {'db1'}, 'solve_part2': {'db1'}, 'solve_part3': {'db1'}, 'solve_part4': {'db1'},
                  'solve_part5': {'db1'}, 'solve_part6': {'stock'}, 'solve_part7': {'stock'},
                  'solve_part8': {'db1', 'db2'}, 'solve_part9': {'db1'}, 'solve_bonus_tls': {'db1'},
                  'solve_bonus_pitr': {'stock'}, 'final': {'db1', 'db2', 'stock'}}


class TestStates:
    @pytest.mark.parametrize('state', sorted(SOLVE_MACHINES))
    def test_machines(self, ns, state):
        assert {m for (_s, m) in _state_ops(ns, state)} == SOLVE_MACHINES[state]

    def test_only_parts_1_and_8_enable_mariadb(self, ns):
        for state in SOLVE_MACHINES:
            enables = [c for c in _cmds(_state_ops(ns, state)) if 'systemctl enable mariadb' in c]
            assert bool(enables) == (state in ('solve_part1', 'solve_part8', 'final')), state

    def test_replication_steps(self, ns):
        ops = _state_ops(ns, 'solve_part8')
        assert any('--flush-privileges' in c for c in _cmds({k: v for k, v in ops.items() if k == (3, 'db1')}))
        assert any('change-master.sql' in c for c in _cmds({k: v for k, v in ops.items() if k == (4, 'db2')}))

    @pytest.mark.skipif(shutil.which('bash') is None, reason='needs bash')
    def test_scripts_parse(self, lab):
        for complete in (False, True):
            done = subprocess.run(['sh', '-n'], input=lab.NetScheme.pitr_script(complete), text=True,
                                  capture_output=True)
            assert done.returncode == 0, done.stderr
        done = subprocess.run(['bash', '-n'], input=lab.NetScheme.sol_backup_script(), text=True, capture_output=True)
        assert done.returncode == 0, done.stderr

    def test_the_complete_recovery_resumes_after_the_accident(self, lab):
        assert '--start-position="$resume"' in lab.NetScheme.pitr_script(True)
        assert '--start-position="$resume"' not in lab.NetScheme.pitr_script(False)


# ---------------------------------------------------------------------------
# the grade
# ---------------------------------------------------------------------------


class TestGrade:
    def test_parts_and_points(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing, answers=None)
        parts = {}
        for e in grade.get_grade_list():
            parts.setdefault(str(e.grade_part), [0, set()])
            parts[str(e.grade_part)][0] += e.max_grade
            parts[str(e.grade_part)][1].add(bool(e.bonus))
        assert {p: v[0] for p, v in parts.items()} == POINTS
        assert all(v[1] == {p in BONUS_PARTS} for p, v in parts.items())
        assert _totals(grade) == (0, 0)

    def test_forms_have_their_cheat_answers(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing, answers=None)
        final = grade.get_cheat_answers('final')
        forms = [q for q in grade.get_questions_ordered() if getattr(q, 'fields', None)]
        assert len(forms) == 8 and all(q.question_hash in final for q in forms)

    def test_every_question_has_a_fixed_hash(self, lab):
        text = _LAB_PATH.read_text()
        calls = re.findall(r'self\.question_(?:form|dummy|text)\(', text)
        hashes = re.findall(r'hash="([0-9a-f]{16})"', text)
        assert len(calls) == len(hashes) == len(set(hashes)) == 12


# mariadb-binlog around the faulty transaction of a project (0-3-37, from 10677 to 10944)
DAY_BINLOG = """\
# at 10520
#261223 11:16:56 server id 3  end_log_pos 0 CRC32 0xda89e963  Query thread_id=8 exec_time=0 error_code=0 xid=0
SET TIMESTAMP=1798024616/*!*/;
UPDATE items SET quantity = quantity - 3 WHERE id = 30
/*!*/;
# at 10646
#261223 11:16:56 server id 3  end_log_pos 10677 CRC32 0xff018e15  Xid = 190
COMMIT/*!*/;
# at 10677
#261223 11:16:57 server id 3  end_log_pos 10719 CRC32 0x3d527daa  GTID 0-3-37 trans thread_id=9
/*M!100001 SET @@session.gtid_seq_no=37*//*!*/;
START TRANSACTION
/*!*/;
# at 10719
#261223 11:16:57 server id 3  end_log_pos 0 CRC32 0xf1973537  Query thread_id=9 exec_time=0 error_code=0 xid=0
SET TIMESTAMP=1798024617/*!*/;
UPDATE items SET quantity = 0
/*!*/;
# at 10820
#261223 11:16:57 server id 3  end_log_pos 0 CRC32 0x278af5af  Query thread_id=9 exec_time=0 error_code=0 xid=0
SET TIMESTAMP=1798024617/*!*/;
DELETE FROM movements
/*!*/;
# at 10913
#261223 11:16:57 server id 3  end_log_pos 10944 CRC32 0x75dea0f3  Xid = 195
COMMIT/*!*/;
# at 10944
#261223 11:16:59 server id 3  end_log_pos 10986 CRC32 0xf7d56639  GTID 0-3-38 trans thread_id=10
/*M!100001 SET @@session.gtid_seq_no=38*//*!*/;
START TRANSACTION
/*!*/;
# at 10986
#261223 11:16:59 server id 3  end_log_pos 0 CRC32 0x6ca9b453  Query thread_id=10 exec_time=0 error_code=0 xid=0
SET TIMESTAMP=1798024619/*!*/;
INSERT INTO items VALUES (52,'WH-9298','Shipping box large',24,1.48)
/*!*/;
"""


class TestTexts:
    @staticmethod
    def _questions(lab, data, lang):
        """{hash: description} as an instructor reads it (hints and solutions included)."""
        marker = Path(params.instructor_mode_marker_filename(_running_name()))
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()
        grade = _simulate(lab, data, _nothing, answers=None)
        return {q.question_hash: _text(q.description, lang) for q in grade.get_questions_ordered()}

    @staticmethod
    def _greps(text):
        """The options and the pattern of every `mariadb-binlog … | grep …` of *text*."""
        return re.findall(r"mariadb-binlog \S+ \| (grep [-A-Z0-9 ]+'DELETE FROM movements')", text)

    @staticmethod
    def _positions(command):
        """[(position, first words of the event)] of what *command* leaves of DAY_BINLOG."""
        out = subprocess.run(['sh', '-c', command], input=DAY_BINLOG, capture_output=True, text=True).stdout
        return re.findall(r'^# at (\d+)\n#.*?(GTID \S+|Query|Xid)', out, re.M)

    @pytest.mark.parametrize('lang', ['en', 'fr'])
    def test_the_commands_show_the_positions_of_the_recovery(self, lab, data, tmp_pub_dir, lang):
        """The solutions and the last hints of part 7 and of its bonus: the position to stop at, and the one to
        resume at, are in what their commands print."""
        questions = self._questions(lab, data, lang)
        part7, bonus = questions['242f92178aaccb46'], questions['dfec0a344838f438']
        assert self._greps(part7) == ["grep -B14 'DELETE FROM movements'"] * 2          # the hint, the solution
        assert len(self._greps(bonus)) == 2
        for command in self._greps(part7):
            assert self._positions(command)[0] == ('10677', 'GTID 0-3-37'), command
        for command in self._greps(bonus):
            assert self._positions(command)[-1] == ('10944', 'GTID 0-3-38'), command
        solution = self._greps(lab.NetScheme.sol_pitr_text(True))
        assert ('10677', 'GTID 0-3-37') in self._positions(solution[0])

    @pytest.mark.parametrize('lang, level, queries', [
        ('en', 'on `*.*`)', 'three of its four queries'), ('fr', 'sur `*.*`)', 'trois de ses quatre requêtes')])
    def test_statements_say_what_the_grader_wants(self, lab, data, tmp_pub_dir, lang, level, queries):
        """The level of the privileges of the dump account, the number of queries to look after."""
        questions = self._questions(lab, data, lang)
        assert level in questions['752e087f8940ef4e'].split('```')[0].split('2. ')[0]
        assert queries in questions['63990e2896ec24d6'].split('```')[0]


class TestReplay:
    """The outputs the grader read on s14 (tests/mock_data/mariadb/<kind>.json, extracted from the
    evaluation archives: {"data": the project's data_json, "outputs": {"<machine> <step>": {"<command>":
    [stdout, exit code]}}, "answers", "total"})."""

    @staticmethod
    def _replay(lab, kind):
        captured = json.loads((MOCK / f'{kind}.json').read_text())
        stored = json.loads(captured['data'])
        stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"   # the lab ran as `srelab`
        data = lab.Data.from_json(json.dumps(stored))

        def output(machine, command, step):
            out, code = captured['outputs'][f"{machine} {step}"][command]
            return out, code

        return data, output, captured

    def test_untouched(self, lab, tmp_pub_dir):
        data, output, captured = self._replay(lab, 'untouched')
        grade = _simulate(lab, data, output, answers=None)
        assert _totals(grade) == (0, 0) == tuple(captured['total'])

    def test_final(self, lab, tmp_pub_dir):
        data, output, captured = self._replay(lab, 'final')
        grade = _simulate(lab, data, output)
        assert _lost(grade) == set() and _totals(grade) == (100, 8) == tuple(captured['total'])

    def test_variants(self, lab, tmp_pub_dir):
        data, output, captured = self._replay(lab, 'variants')
        grade = _simulate(lab, data, output)
        assert _lost(grade) == VARIANT_LOSSES
        assert _totals(grade) == (88, 0) == tuple(captured['total'])

    @pytest.mark.parametrize('error, lost', [
        # a leftover '%' account (or one dropped since the last restart): 1045 or 1698, from the names
        ("ERROR 1698 (28000): Access denied for user 'shop'@'192.0.2.9'", set()),
        ("ERROR 1045 (28000): Access denied for user 'shop'@'192.0.2.9' (using password: YES)", set()),
        ("ERROR 2002 (HY000): Can't connect to server on '192.0.2.4' (115)", {'shop_refused_elsewhere'}),
    ])
    def test_the_refusals_of_the_server(self, lab, tmp_pub_dir, error, lost):
        data, output, _ = self._replay(lab, 'final')

        def changed(machine, command, step):
            out, code = output(machine, command, step)
            if machine == 'probe' and 'SELECT CURRENT_USER();' in command and ' -u shop ' in command:
                assert '1130 - Host' in out
                out = f"{error}\n\n===RC 1"
            return out, code

        assert _lost(_simulate(lab, data, changed)) == lost

    @pytest.mark.parametrize('lines, lost', [
        ('--plugin_load_add=simple_password_check\n--plugin_load_add=password_reuse_check\n', set()),
        ('--plugin_load_add=password_reuse_check\n--plugin_load_add=simple_password_check\n', set()),
        ('--plugin_load_add=password_reuse_check\n', {'db1_password_plugin'}),
    ])
    def test_two_password_plugins(self, lab, tmp_pub_dir, lines, lost):
        data, output, _ = self._replay(lab, 'final')
        line = '--plugin_load_add=simple_password_check\n'

        def changed(machine, command, step):
            out, code = output(machine, command, step)
            return (out.replace(line, lines) if machine == 'db1' else out), code

        assert _lost(_simulate(lab, data, changed)) == lost

    @pytest.mark.parametrize('name, lost', [
        ('mariadb_backup_binlog_info', set()), ('mariadb_backup_info', set()),
        ('mariadb_backup_checkpoints', {'answer_p6_file'}), ('backup-my.cnf', {'answer_p6_file'}),
    ])
    def test_both_files_that_hold_the_position(self, lab, tmp_pub_dir, name, lost):
        data, output, _ = self._replay(lab, 'final')
        assert name in lab.P6_CHOICES
        assert _lost(_simulate(lab, data, output, fields={'p6_file': name})) == lost

    def test_final_without_the_forms(self, lab, tmp_pub_dir):
        data, output, _ = self._replay(lab, 'final')
        grade = _simulate(lab, data, output, answers=None)
        assert {t for t in _lost(grade)} == {t for t in _grades(grade) if t.startswith('answer_')}
        assert _totals(grade) == (100 - 20, 8)
