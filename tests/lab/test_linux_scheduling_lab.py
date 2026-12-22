"""Offline tests of the scheduled tasks and logs lab (lab/sre/_DRAFT_misc/linux-scheduling.py): the data,
the reference files (crontab lines, timers, logrotate), the state operations, the grading contract, the
texts, and the replay of real evaluations.

The archives of tests/mock_data/linux-scheduling/lab/ were recorded on s12 (2026-11-29, init13 1.38 test
image with atd's rc links kept: without them `systemctl enable atd` aborts in update-rc.d): an untouched
project, each part alone (``solve_part1`` to ``solve_part5``, ``solve_bonus``) and the reference solution.
Facts measured there: ``systemctl show`` prints TimersMonotonic once per trigger; journald logs
``System Journal (...) is 8M, max 64M, ...`` when it starts; a crontab changed in the minute cron starts
was once not run in the next minute (the solution installs the tables first).  An alternative solution
(minute lists, a copied weekly script, ``at -t``, OnCalendar without seconds, OnBootSec, ``14 days``,
copytruncate, ``systemctl kill -s HUP``) got every machine-graded element.

The review of 2026-12-12 changed the grading only (no command): TestReviewedGrading proves each change on the
outputs of the final archive, and TestReplay replays live captures (tests/mock_data/linux-scheduling/
untouched.json, final.json), recorded again on x06 (2026-12-19, Podman) after the second review (texts, and
isc-dhcp-server masked at start: no failed unit; no grader command changed).
"""
import random
import re

import pytest

import linux_admin_helpers as h
from SRE.instructor_text import keep_fragments
import sysadmin  # noqa: E402  (lib/ is put on the path by the helpers)

FILE = 'linux-scheduling.py'
PARTS = {'part1': 9, 'part2': 6, 'part3': 11, 'part4': 9, 'part5': 6, 'bonus': 4}
TOTAL, BONUS = 41, 4
ZERO = {k: 0 for k in PARTS}


@pytest.fixture(scope='module')
def lab():
    return h.load_lab(FILE)


@pytest.fixture(scope='module')
def data(lab):
    random.seed(20261202)
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


class TestData:
    def test_draws(self, lab):
        for _ in range(50):
            d = lab.Data.generate()
            assert 60 % d.cleanup_every == 0  # */n gives evenly spaced minutes
            assert d.at_datetime() > lab.datetime.now()
            assert len({d.payment_code, d.warning_code, d.decoy_code}) == 3
            assert re.fullmatch(r'\d\d:\d\d', d.report_time)

    def test_json_round_trip(self, lab, data):
        assert type(data).from_json(data.to_json()).to_json() == data.to_json()

    def test_spans_and_sizes(self, lab):
        assert lab._seconds('2week') == lab._seconds('14d') == lab._seconds('14 days') == 14 * 86400
        assert lab._seconds('1month') == lab._seconds('1M') != lab._seconds('1m')
        assert lab._seconds('') is None and lab._seconds('2 fortnights') is None and lab._seconds('1week;') is None
        assert lab._bytes('64M') == lab._bytes('64MiB') == 64 * 1024 ** 2 and lab._bytes('1G') == 1024 ** 3
        assert lab._bytes('lots') is None

    def test_reference_files(self, lab, data):
        line = sysadmin.parse_crontab(f"*/{data.cleanup_every} * * * * root {lab.CLEANUP_TMP}", system=True)[0]
        assert line.values(0) == frozenset(range(0, 60, data.cleanup_every))
        assert f'OnCalendar=*-*-* {data.report_time}:00' in lab.report_timer(data)
        assert 'RandomizedDelaySec' in lab.report_timer(data, delay=True)
        assert 'RandomizedDelaySec' not in lab.report_timer(data)
        conf = lab.logrotate_conf(data, reload=True)
        assert f'rotate {data.rotate_count}' in conf and 'systemctl reload shopd' in conf
        assert 'postrotate' not in lab.logrotate_conf(data)


class TestStates:
    @pytest.mark.parametrize('state', ['initial', 'final', 'solve_part1', 'solve_part2', 'solve_part3', 'solve_part4',
                                       'solve_part5', 'solve_bonus'])
    def test_one_line_commands(self, lab, data, state, tmp_pub_dir):
        ops = h.state_ops(h.net_scheme(lab, FILE, data), state)
        assert ops and all('\n' not in c for c in h.commands(ops))

    def test_initial(self, lab, data, tmp_pub_dir):
        ops = h.state_ops(h.net_scheme(lab, FILE, data), 'initial')
        cron = h.commands(ops, None, 'cron')
        assert any('systemctl disable --now cron atd' in c for c in cron)
        assert any(lab.UNWANTED in c and '| at now + 3 days' in c for c in h.commands(ops, 2, 'cron'))
        logs = h.commands(ops, None, 'logs')
        assert any(c.count('systemctl start sync-job') == data.sync_runs for c in logs)
        assert any(data.decoy_code in c and data.disk_tag in c for c in logs)
        for m in lab.MACHINES:
            # isc-dhcp-server, failed again by the race of its sysv start, masked once systemd has booted and
            # its failure cleared: no failed unit, no degraded machine (as in linux-processes)
            step3 = h.commands(ops, 3, m)
            assert step3.index(lab.WAIT_FOR_SYSTEMD_CMD) < next(i for i, c in enumerate(step3) if 'mask' in c)
            assert any('systemctl mask isc-dhcp-server' in c and 'systemctl reset-failed isc-dhcp-server' in c
                       for c in step3)
            assert not any(re.search(r'reset-failed(;| *$)', c) for c in step3)

    def test_cron_tables_before_the_daemon(self, lab, data, tmp_pub_dir):
        cmds = h.commands(h.state_ops(h.net_scheme(lab, FILE, data), 'solve_part1'), 1, 'cron')
        start = next(i for i, c in enumerate(cmds) if 'systemctl enable --now cron' in c)
        assert all(i < start for i, c in enumerate(cmds) if 'crontab -u' in c)

    def test_final_waits_for_the_jobs(self, lab, data, tmp_pub_dir):
        assert 'sleep 65' in h.commands(h.state_ops(h.net_scheme(lab, FILE, data), 'final'), 2, 'cron')


class TestGrading:
    def test_untouched(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        assert h.totals(grade) == (0, TOTAL, 0) and h.max_by_part(grade) == PARTS

    def test_cheat_answers(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        grade = h.run(lab, FILE, data, grade.get_cheat_answers('final'), lambda m, c: None)
        assert {k: v for k, v in h.by_part(grade).items() if v} == {'part4': 5}

    def test_texts(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        ns = h.net_scheme(lab, FILE, data, instructor_mode=True)
        assert h.text_problems(grade, ns) == []
        assert h.questions_without_solution(grade) == []
        sections = [s.tag for s in h.resolve_informations(ns.informations)[1].sections('en')]
        assert sections == ['scheduling', 'cron', 'at', 'timers', 'journal', 'logrotate', 'ref']

    def test_question_texts(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None, instructor_mode=True)
        # the question and its solution, without the hints (they name the same command)
        shown = {str(q.question_hash): {lang: keep_fragments(h.text(q.description, lang), instructor=True, hints=0)
                                        for lang in ('en', 'fr')} for q in grade.get_questions_ordered()}
        # the timers may run up to a minute late (AccuracySec=, measured on x06)
        for lang in ('en', 'fr'):
            assert '(`AccuracySec=`, 1 minute' in shown['975f29d97c777bff'][lang]
        # logrotate -d on a machine where it never ran shows no rotation: -d -f does, in the question and its
        # solution
        rotate = shown['ea236acf0db3833d']
        assert rotate['en'].count(f'`logrotate -d -f {lab.LOGROTATE_SHOP}`') == 2
        assert rotate['fr'].count(f'`logrotate -d -f {lab.LOGROTATE_SHOP}`') == 2

    def test_no_solution_for_students(self, lab, data, tmp_pub_dir):
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        for q in grade.get_questions_ordered():
            shown = h.text(q.description)
            assert '**Solution.**' not in shown and data.payment_code not in shown and data.disk_tag not in shown

    def test_hashes(self):
        hashes = h.pinned_hashes(FILE)
        assert len(hashes) == 7 and len(set(hashes)) == 7 and all(len(x) == 16 for x in hashes)

    def test_identifiers_without_accents(self):
        assert [s for s in h.tr_free_strings(FILE) if any(ord(c) > 127 and c.isalpha() for c in s)] == []

    def test_strip_instructor(self, lab, data, tmp_pub_dir, tmp_path):
        from strip_instructor import strip_source
        result = strip_source((h.LAB_DIR / FILE).read_bytes())
        assert result.warnings == [] and b'instructor(' not in result.data
        assert result.calls and result.translations == result.calls  # the French solutions go too
        stripped = tmp_path / 'linux_scheduling_stripped.py'
        stripped.write_bytes(result.data)
        spec = h.importlib.util.spec_from_file_location('linux_scheduling_stripped', stripped)
        module = h.importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        assert h.totals(h.run(module, FILE, data, {}, lambda m, c: None, instructor_mode=True)) == (0, TOTAL, 0)


class TestRealEvaluations:
    """What running projects really answered (s12, 2026-11-29)."""

    def test_untouched(self, lab, tmp_pub_dir):
        assert h.totals(h.replay(lab, FILE, 'initial')[0]) == (0, TOTAL, 0)

    def test_final(self, lab, tmp_pub_dir):
        grade, _ = h.replay(lab, FILE, 'final')
        assert h.missing(grade) == [] and h.by_part(grade) == PARTS

    @pytest.mark.parametrize('part', ['part1', 'part2', 'part3', 'part4', 'part5'])
    def test_each_part_alone(self, lab, tmp_pub_dir, part):
        grade, _ = h.replay(lab, FILE, f'solve_{part}')
        assert h.by_part(grade) == dict(ZERO, **{part: PARTS[part]})

    def test_bonus_alone(self, lab, tmp_pub_dir):
        grade, _ = h.replay(lab, FILE, 'solve_bonus')
        assert h.by_part(grade) == dict(ZERO, part3=11, part5=6, bonus=4)

    @pytest.mark.parametrize('machine, needle, change, lost', [
        ('cron', 'crontab -l -u dbadmin', lambda r: (re.sub(r'\n(\d+) (\d+) \* \* \* /usr/local/bin/db-dump',
                                                            r'\n\1 \2 * * 1 /usr/local/bin/db-dump', r[0]), r[1]),
         {'user_crontab'}),
        ('cron', 'crontab -l -u dbadmin', lambda r: (r[0].replace(' root /usr/local/bin/cleanup-tmp',
                                                                  ' nobody /usr/local/bin/cleanup-tmp'), r[1]),
         {'cron_d'}),
        ('cron', 'crontab -l -u dbadmin', lambda r: (re.sub(r'===SRE-CMD age\n\d+ ', '===SRE-CMD age\n900 ', r[0]),
                                                     r[1]), {'every_minute'}),
        ('cron', 'atq;', lambda r: (r[0] + '===SRE-AT 99\nrm -rf /srv/cache\n', r[1]), {'unwanted_removed'}),
        ('timers', 'systemctl show report.timer', lambda r: (r[0].replace('Persistent=yes', 'Persistent=no'), r[1]),
         {'report_persistent'}),
        ('timers', 'systemctl start report.service', lambda r: (r[0].replace('===SRE-CMD-RC start 0',
                                                                             '===SRE-CMD-RC start 5'), r[1]),
         {'report_service'}),
        ('logs', 'cat-config', lambda r: (re.sub(r'max \d+M,', 'max 4.0G,', r[0]), r[1]), {'journal_restarted'}),
        ('logs', 'logrotate -f', lambda r: (r[0].replace('\t640\tshop\tadm\t0\t', '\t644\troot\troot\t0\t'), r[1]),
         {'rotate_works'}),
    ])
    def test_each_element_on_its_output(self, lab, tmp_pub_dir, machine, needle, change, lost):
        grade, _ = h.replay(lab, FILE, 'final', mutate=h.mutate_when(h.on(machine, needle), change))
        assert set(h.missing(grade)) == lost

    def test_weekly_needs_the_script(self, lab, tmp_pub_dir):
        def no_script(result):
            out = re.sub(r'/usr/local/bin/rotate-reports.sh\n#!/bin/sh\necho "rotate-reports: done"\n', '', result[0])
            return (out.replace('/etc/cron.weekly/rotate-reports\n', ''), result[1])
        grade, _ = h.replay(lab, FILE, 'final', mutate=h.mutate_when(h.on('cron', 'crontab -l -u dbadmin'), no_script))
        assert h.missing(grade) == ['weekly']


SCRIPT_CONTENT = '/usr/local/bin/rotate-reports.sh\n#!/bin/sh\necho "rotate-reports: done"\n'
MONITOR_LINE = '* * * * * date >> /var/log/heartbeat/monitor.log\n'


def _on_final(lab, machine, needle, change):
    grade, _ = h.replay(lab, FILE, 'final', mutate=h.mutate_when(h.on(machine, needle), change))
    return set(h.missing(grade))


def _text(change):
    """A change of the output only, the status kept."""
    return lambda result: (change(result[0]), result[1])


class TestReviewedGrading:
    """The grading as the review of 2026-12-12 left it, on the outputs of the final archive changed one at a
    time (the commands, hence the older archives, are those of before)."""

    def test_weekly_refuses_an_empty_script(self, lab, tmp_pub_dir):
        # an empty executable /etc/cron.weekly/rotate-reports: run-parts lists it, readlink -f gives its own path
        empty = _text(lambda out: out.replace(SCRIPT_CONTENT, '/etc/cron.weekly/rotate-reports\n'))
        assert _on_final(lab, 'cron', 'crontab -l -u dbadmin', empty) == {'weekly'}

    @pytest.mark.parametrize('replacement', [
        '/etc/cron.weekly/rotate-reports\n#!/bin/sh\n/usr/local/bin/rotate-reports.sh\n',   # a wrapper calling it
        '/etc/cron.weekly/rotate-reports\n#!/bin/sh\necho "rotate-reports: done"\n',       # a copy of it
    ])
    def test_weekly_accepts_a_wrapper_or_a_copy(self, lab, tmp_pub_dir, replacement):
        other = _text(lambda out: out.replace(SCRIPT_CONTENT, replacement))
        assert _on_final(lab, 'cron', 'crontab -l -u dbadmin', other) == set()

    def test_every_minute_needs_an_entry(self, lab, tmp_pub_dir):
        # the heartbeat written once by hand (fresh, by monitor) but no entry in any table
        manual = _text(lambda out: out.replace(MONITOR_LINE, 'no crontab for monitor\n'))
        assert _on_final(lab, 'cron', 'crontab -l -u dbadmin', manual) == {'every_minute'}
        hourly = _text(lambda out: out.replace(MONITOR_LINE, MONITOR_LINE.replace('* * * * *', '0 * * * *')))
        assert _on_final(lab, 'cron', 'crontab -l -u dbadmin', hourly) == {'every_minute'}

    def test_every_minute_in_cron_d_as_monitor(self, lab, tmp_pub_dir):
        def moved(out):
            out = out.replace(MONITOR_LINE, 'no crontab for monitor\n')
            return out.replace('===SRE-CMD crond\n',
                               '===SRE-CMD crond\n* * * * * monitor date >> /var/log/heartbeat/monitor.log\n')
        assert _on_final(lab, 'cron', 'crontab -l -u dbadmin', _text(moved)) == set()

    @pytest.mark.parametrize('fields', ['* 1 * *', '* * 6 *', '* * * 1'])
    def test_cron_d_checks_every_field(self, lab, tmp_pub_dir, fields):
        # only the 1st of the month, only in June, only on Mondays
        line = re.compile(r'^(\*/\d+) \* \* \* \* root /usr/local/bin/cleanup-tmp$', re.M)
        narrow = _text(lambda out: line.sub(rf'\1 {fields} root /usr/local/bin/cleanup-tmp', out))
        assert _on_final(lab, 'cron', 'crontab -l -u dbadmin', narrow) == {'cron_d'}

    def test_unwanted_removed_needs_atd(self, lab, tmp_pub_dir):
        # untouched, the unwanted job never queued (an `at` refused at start): atd stopped, nothing scores
        no_job = _text(lambda out: '')
        grade, _ = h.replay(lab, FILE, 'initial', mutate=h.mutate_when(h.on('cron', 'atq;'), no_job))
        assert h.totals(grade) == (0, TOTAL, 0)
        stopped = _text(lambda out: re.sub(r'(===SRE-UNIT atd.service\n(?:.*\n)*?)ActiveState=active',
                                           r'\1ActiveState=inactive', out))
        assert _on_final(lab, 'cron', 'systemctl show cron.service', stopped) == {'atd_running', 'unwanted_removed'}

    def test_the_timers_are_shown_before_the_cleaning_is_read(self, lab, data, tmp_pub_dir):
        # cleanup_ran allows N min + 30 s although a timer may run a minute late: the `systemctl show` of the
        # first test on timers makes PID 1 start an overdue timer before the stamp is read (x06, 2026-12-19)
        grade = h.run(lab, FILE, data, {}, lambda m, c: None)
        timers = [c for c, _ in grade.get_tests()[('timers', 1)]]
        assert "systemctl show 'report.timer'" in timers[0] or 'systemctl show report.timer' in timers[0]
        assert timers.index(next(c for c in timers if lab.CLEANUP_STAMP in c)) > 0

    def test_cleanup_timer_after_each_end(self, lab, tmp_pub_dir):
        inactive = _text(lambda out: out.replace('OnUnitActiveUSec=', 'OnUnitInactiveUSec='))
        assert _on_final(lab, 'timers', 'systemctl show report.timer', inactive) == set()
        boot = _text(lambda out: out.replace('OnUnitActiveUSec=', 'OnBootUSec='))
        assert _on_final(lab, 'timers', 'systemctl show report.timer', boot) == {'cleanup_timer'}

    @pytest.mark.parametrize('shown, lost', [
        ('max 16M,', set()),            # journald kept free space: below the limit asked
        ('max 79.9M,', set()),
        ('max 80.1M,', {'journal_restarted'}),
        ('max 705.1M,', {'journal_restarted'}),   # not restarted: the default limit of the boot
        ('', {'journal_restarted'}),
    ])
    def test_journal_restarted_at_or_below_the_limit(self, lab, tmp_pub_dir, shown, lost):
        assert h.replay(lab, FILE, 'final')[1].max_use == '80M'    # the drawn limit of the final archive
        changed = _text(lambda out: re.sub(r'max \d+M,', shown, out))
        assert _on_final(lab, 'logs', 'cat-config', changed) == lost

    def test_journal_max_parser(self, lab):
        assert lab._journal_max('System Journal (/var/log/journal/x) is 8M, max 80M, 72M free.') == 80 * 1024 ** 2
        assert lab._journal_max('is 8M, max 560.4M, 552.4M free.') == 560.4 * 1024 ** 2
        assert lab._journal_max('is 8M, max 4.0G, 3.9G free.') == 4 * 1024 ** 3
        assert lab._journal_max('') is None and lab._journal_max('max lots,') is None


FORM_ELEMENTS = {'answer_code', 'answer_tag', 'answer_runs'}


class TestReplay:
    """The live captures of the lab as the second review left it (x06, 2026-12-19, Podman, init13 1.38;
    live_review.py --mock-dir): tests/mock_data/linux-scheduling/<kind>.json, an untouched project and the
    state final."""

    def test_untouched(self, lab, tmp_pub_dir):
        grade, _, captured = h.replay_capture(lab, FILE, 'untouched')
        assert h.totals(grade) == (0, TOTAL, 0) and tuple(captured['total']) == (0, 0)

    def test_final(self, lab, tmp_pub_dir):
        grade, _, captured = h.replay_capture(lab, FILE, 'final')
        assert h.missing(grade) == [] and h.by_part(grade) == PARTS
        assert tuple(captured['total']) == (TOTAL, BONUS)

    def test_final_without_the_forms(self, lab, tmp_pub_dir):
        grade, _, _ = h.replay_capture(lab, FILE, 'final', answers=False)
        assert set(h.missing(grade)) == FORM_ELEMENTS
        assert h.totals(grade) == (TOTAL - 5, TOTAL, BONUS)
