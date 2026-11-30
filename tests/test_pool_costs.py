"""The costs of the labs (sreweb.portal.costs): what a project of each lab is counted for on a
host, learned from what the agents measure and from the weights the labs declare; the load of a
host in the same units; and the pool feeding and keeping them."""
import asyncio
import json
import logging
import time

import pytest

pytest.importorskip('aiohttp')

from dataclasses import replace  # noqa: E402

from test_pool_manager import FakeSession, up, view, TOKEN  # noqa: E402 (it puts src/ on the path)
from sreweb.config import HostConfig, PoolConfig, check_priority  # noqa: E402
from sreweb.identity import Identity, ROLE_INSTRUCTOR  # noqa: E402
from sreweb.portal.manager import PoolManager, free_slots, spare_capacity, wake_plan  # noqa: E402
from sreweb.portal import costs as C  # noqa: E402
from sreweb.portal.costs import (Cost, CostBook, HostLoad, Usage, host_capacity, host_load, quantile,  # noqa: E402
                                 lab_key, figure,
                                 SOURCE_MEASURED, SOURCE_DECLARED, SOURCE_DEFAULT, MIN_SAMPLES, MAX_SAMPLES)
from sreweb.portal.pool import (Pool, HostStatus, PoolError, usage_fields, status_from_json, MAX_USAGE,  # noqa: E402
                                PLACEMENT_NAMED, STATE_UP, STATE_OFF)

LAB = 'sre/dhcp.py'


def usage(name, lab=LAB, mem=100.0, cpu=0.1, containers=5, settled=True):
    return Usage(name=name, lab=lab, containers=containers, mem_mb=mem, cpu=cpu, settled=settled)


def book(**more):
    return CostBook(default=Cost(512.0, 0.2), unit=Cost(16.0, 0.01), **more)


def run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------------------------------------
# the book
# ---------------------------------------------------------------------------------------------

class TestHelpers:
    def test_quantile(self):
        assert quantile([7], 0.8) == 7
        assert quantile([10, 20], 0.5) == 15
        assert quantile([3, 1, 2], 0.8) == pytest.approx(2.6)        # between the two largest
        assert quantile(range(1, 11), 0.8) == pytest.approx(8.2)
        assert quantile([5, 5, 5, 900], 0.8) == pytest.approx(363.0)
        assert quantile([4, 8], 0) == 4 and quantile([4, 8], 1) == 8

    def test_lab_key(self):
        assert lab_key('sre@dhcp.py') == lab_key('sre/dhcp.py') == 'sre/dhcp.py'
        assert lab_key('s3@r306@tp') == 's3/r306/tp'

    @pytest.mark.parametrize('value, expected', [(3, 3.0), (2.5, 2.5), (0, 0.0), (-1, None), (True, None),
                                                 ('3', None), (None, None), (float('nan'), None),
                                                 (float('inf'), None), (1e9, None)])
    def test_figure(self, value, expected):
        assert figure(value) == expected


class TestCostOfALab:
    def test_default_for_a_lab_never_heard_of(self):
        b = book()
        assert b.resolve('never/seen.py') == (Cost(512.0, 0.2), SOURCE_DEFAULT)
        assert b.resolve(None) == (Cost(512.0, 0.2), SOURCE_DEFAULT) and b.cost('') == Cost(512.0, 0.2)
        assert b.labs == {}                                         # asking creates nothing

    def test_declared_weight(self):
        b = book()
        b.declare([{'name': LAB, 'kind': 'lab', 'weight': 15}, {'name': 'sre', 'kind': 'dir'},
                   {'name': 'sre/big.py', 'kind': 'lab', 'weight': 105.5}, {'name': 'sre/none.py', 'kind': 'lab'}])
        assert b.resolve(LAB) == (Cost(240.0, 0.15), SOURCE_DECLARED)
        assert b.cost('sre@dhcp.py') == Cost(240.0, 0.15)           # the name as a project carries it
        assert b.cost('sre/big.py') == Cost(1688.0, 1.055)
        assert b.resolve('sre/none.py')[1] == SOURCE_DEFAULT and 'sre/none.py' not in b.labs

    def test_a_list_without_weights_erases_nothing(self):
        """An older host, or a lab tree whose titles.json was not made again."""
        b = book()
        b.declare([{'name': LAB, 'kind': 'lab', 'weight': 15}])
        b.declare([{'name': LAB, 'kind': 'lab'}, {'name': LAB, 'kind': 'lab', 'weight': 'heavy'},
                   {'name': LAB, 'kind': 'lab', 'weight': -3}, 'junk', {'kind': 'lab', 'weight': 4},
                   {'name': '', 'weight': 4}, {'name': 7, 'weight': 4}])
        assert b.labs[LAB].weight == 15 and list(b.labs) == [LAB]
        b.declare([{'name': LAB, 'kind': 'lab', 'weight': 20}])     # a new weight replaces the old one
        assert b.cost(LAB) == Cost(320.0, 0.2)

    def test_measured_from_three_projects(self):
        b = book()
        b.declare([{'name': LAB, 'weight': 15}])                    # 240 MiB, 0.15 core declared
        b.observe([usage('p1', mem=100, cpu=0.05)], 10)
        # one project, then two: too few to trust alone, never below what they used
        assert b.resolve(LAB) == (Cost(240.0, 0.15), SOURCE_DECLARED)
        b.observe([usage('p2', mem=400, cpu=0.30)], 11)
        assert b.resolve(LAB) == (Cost(400.0, 0.30), SOURCE_DECLARED)
        b.observe([usage('p3', mem=200, cpu=0.10)], 12)
        assert len(b.labs[LAB].samples) == MIN_SAMPLES
        cost, source = b.resolve(LAB)
        assert source == SOURCE_MEASURED                            # the weight no longer counts
        assert cost == (pytest.approx(320.0), pytest.approx(0.22))  # the 80th percentile of each

    def test_measured_without_any_weight(self):
        b = book()
        b.observe([usage('p1', lab='x.py', mem=900, cpu=0.01)], 10)
        assert b.resolve('x.py') == (Cost(900.0, 0.2), SOURCE_DEFAULT)      # the default, raised
        b.observe([usage('p2', lab='x.py', mem=50, cpu=0.01), usage('p3', lab='x.py', mem=50, cpu=0.01)], 11)
        assert b.resolve('x.py')[1] == SOURCE_MEASURED

    def test_one_runaway_project_does_not_make_the_cost(self):
        b = book()
        rows = [usage(f'p{i}', mem=100, cpu=0.1) for i in range(9)] + [usage('mad', mem=9000, cpu=7.5)]
        b.observe(rows, 10)
        assert b.cost(LAB) == (pytest.approx(100.0), pytest.approx(0.1))

    def test_never_less_than_the_floor(self):
        b = book()
        b.declare([{'name': 'tiny.py', 'weight': 0}])
        assert b.cost('tiny.py') == C.MIN_COST
        b.observe([usage(f'p{i}', lab='idle.py', mem=0.5, cpu=0.0) for i in range(3)], 10)
        assert b.cost('idle.py') == C.MIN_COST
        assert CostBook(default=Cost(0, 0)).default == C.MIN_COST

    def test_only_settled_projects_with_figures_are_learned(self):
        b = book()
        b.observe([usage('starting', settled=False), usage('nomem', mem=None), usage('nocpu', cpu=None)], 10)
        assert b.labs == {} and not b.dirty

    def test_a_running_project_is_one_sample(self):
        """Seen at every poll: its memory the most it used, its processors the mean it tells now."""
        b = book()
        b.observe([usage('p1', mem=100, cpu=0.5, containers=4)], 10)
        b.observe([usage('p1', mem=300, cpu=0.2, containers=5)], 20)
        b.observe([usage('p1', mem=150, cpu=0.1, containers=5)], 30)
        assert b.labs[LAB].samples == {'p1': C.Sample(mem_mb=300, cpu=0.1, containers=5, at=30)}

    def test_the_last_projects_are_kept(self):
        b = book()
        for i in range(MAX_SAMPLES + 5):
            b.observe([usage(f'p{i}', mem=float(i))], 100 + i)
        samples = b.labs[LAB].samples
        assert len(samples) == MAX_SAMPLES and list(samples)[0] == 'p5' and list(samples)[-1] == f'p{MAX_SAMPLES + 4}'
        b.observe([usage('p5', mem=1.0)], 999)                      # measured again: the newest
        assert list(b.labs[LAB].samples)[-1] == 'p5'

    def test_the_labs_seen_last_are_kept(self, monkeypatch):
        monkeypatch.setattr(C, 'MAX_LABS', 3)
        b = book()
        for i, lab in enumerate(['a.py', 'b.py', 'c.py']):
            b.declare([{'name': lab, 'weight': 1}], at=10 + i)
        b.observe([usage('p', lab='a.py')], 50)                     # a.py seen again
        b.declare([{'name': 'd.py', 'weight': 1}], at=60)
        assert sorted(b.labs) == ['a.py', 'c.py', 'd.py']           # b.py, the one seen longest ago, went

    def test_dirty_only_when_something_changed(self):
        b = book()
        b.declare([{'name': LAB, 'weight': 15}])
        b.observe([usage('p1')], 10)
        assert b.dirty
        b.to_json(0)
        assert not b.dirty
        b.declare([{'name': LAB, 'weight': 15}])
        b.observe([usage('p1')], 20)                                # the same figures, a later poll
        assert not b.dirty
        b.observe([usage('p1', cpu=0.11)], 30)
        assert b.dirty

    def test_the_cost_follows_the_book(self):
        b = book()
        b.declare([{'name': LAB, 'weight': 10}])
        assert b.cost(LAB) == Cost(160.0, 0.1)
        b.declare([{'name': LAB, 'weight': 20}])
        assert b.cost(LAB) == Cost(320.0, 0.2)
        b.observe([usage(f'p{i}', mem=50, cpu=0.02) for i in range(3)], 10)
        assert b.cost(LAB) == (pytest.approx(50.0), pytest.approx(0.02))

    def test_measured_unit(self):
        b = book()
        assert b.measured_unit() is None
        b.declare([{'name': 'a.py', 'weight': 10}, {'name': 'b.py', 'weight': 30}, {'name': 'c.py', 'weight': 99}])
        b.observe([usage('a1', lab='a.py', mem=100, cpu=0.1), usage('a2', lab='a.py', mem=300, cpu=0.3),
                   usage('b1', lab='b.py', mem=1000, cpu=0.6), usage('x1', lab='noweight.py', mem=5000, cpu=5)], 10)
        # (200 + 1000) MiB and (0.2 + 0.6) core for 40 units of weight: the labs with both
        assert b.measured_unit() == (pytest.approx(30.0), pytest.approx(0.02))

    def test_rows(self):
        b = book()
        b.declare([{'name': 'b.py', 'weight': 4}, {'name': 'a.py', 'weight': 2.5}])
        b.observe([usage(f'p{i}', lab='b.py', mem=80, cpu=0.04, containers=4 + i) for i in range(3)], 10)
        b.observe([usage('q', lab='c.py', mem=20, cpu=0.01, containers=2)], 10)
        assert b.rows({'a.py': 'Lab A'}) == [
            {'lab': 'a.py', 'title': 'Lab A', 'weight': 2.5, 'containers': None, 'mem_mb': 40.0, 'cpu': 0.025,
             'samples': 0, 'source': 'declared'},
            {'lab': 'b.py', 'title': None, 'weight': 4, 'containers': 6, 'mem_mb': 80.0, 'cpu': 0.04,
             'samples': 3, 'source': 'measured'},
            {'lab': 'c.py', 'title': None, 'weight': None, 'containers': 2, 'mem_mb': 512.0, 'cpu': 0.2,
             'samples': 1, 'source': 'default'}]


class TestCostsFile:
    def filled(self):
        b = book()
        b.declare([{'name': LAB, 'weight': 15}, {'name': 'w.py', 'weight': 3}], at=1000)
        b.observe([usage('p1', mem=100.26, cpu=0.12345, containers=15), usage('p2', mem=120, cpu=0.2, containers=15),
                   usage('p3', mem=90, cpu=0.1, containers=15), usage('q1', lab='x@y.py', mem=7, cpu=0.5)], 2000)
        return b

    def test_round_trip(self):
        b = self.filled()
        data = json.loads(json.dumps(b.to_json(3000.4)))
        assert data['version'] == 1 and data['saved_at'] == 3000 and sorted(data['labs']) == [LAB, 'w.py', 'x@y.py']
        assert data['labs'][LAB] == {'weight': 15, 'seen': 2000, 'samples': [
            {'project': 'p1', 'mem_mb': 100.3, 'cpu': 0.1235, 'containers': 15, 'at': 2000},
            {'project': 'p2', 'mem_mb': 120.0, 'cpu': 0.2, 'containers': 15, 'at': 2000},
            {'project': 'p3', 'mem_mb': 90.0, 'cpu': 0.1, 'containers': 15, 'at': 2000}]}
        again = book()
        assert again.load(data) and not again.dirty
        assert again.resolve(LAB)[1] == SOURCE_MEASURED
        assert again.cost(LAB) == (pytest.approx(b.cost(LAB).mem_mb, abs=0.1), pytest.approx(b.cost(LAB).cpu, abs=1e-3))
        assert again.cost('w.py') == Cost(48.0, 0.03)
        assert list(again.labs[LAB].samples) == ['p1', 'p2', 'p3']  # their order: the one measured last at the end
        assert 'x/y.py' in again.labs                               # the key of a lab is its list name

    @pytest.mark.parametrize('data', [None, [], 'x', {}, {'version': 2, 'labs': {}}, {'version': 1},
                                      {'version': 1, 'labs': []}])
    def test_not_a_costs_file(self, data):
        b = book()
        assert b.load(data) is False and b.labs == {}

    def test_a_damaged_file_gives_what_it_can(self):
        b = book()
        assert b.load({'version': 1, 'labs': {
            'ok.py': {'weight': 4, 'samples': [{'project': 'p', 'mem_mb': 10, 'cpu': 0.1, 'containers': 2, 'at': 5},
                                              {'project': 'bad', 'mem_mb': 'x', 'cpu': 0.1},
                                              {'project': '', 'mem_mb': 1, 'cpu': 0.1}, 'junk',
                                              {'project': 'neg', 'mem_mb': -1, 'cpu': 0.1},
                                              {'project': 'nocount', 'mem_mb': 5, 'cpu': 0.2}]},
            'weightonly.py': {'weight': 9, 'samples': 'none'},
            'badweight.py': {'weight': True, 'samples': []},        # nothing left of it
            'notadict.py': 3, '': {'weight': 1}, 7: {'weight': 1}}})
        assert sorted(b.labs) == ['ok.py', 'weightonly.py']
        assert b.labs['ok.py'].samples == {'p': C.Sample(10.0, 0.1, 2, 5.0), 'nocount': C.Sample(5.0, 0.2, 0, 0.0)}
        assert b.cost('weightonly.py') == Cost(144.0, 0.09)


# ---------------------------------------------------------------------------------------------
# the load of a host
# ---------------------------------------------------------------------------------------------

class TestHostLoad:
    def load(self, **over):
        values = dict(cpus=8, mem_total_mb=16000, mem_available_mb=12000, cpu_busy=0.5, committed_cpu=2.0,
                      in_flight=[], reserve_mb=1000, cpu_target=0.75)
        values.update(over)
        return host_load(**values)

    def test_figures(self):
        load = self.load()
        assert load == HostLoad(mem_free_mb=11000.0, mem_capacity_mb=15000.0, cpu_used=2.0, cpu_capacity=6.0)
        assert load.fill == pytest.approx(1 / 3)                    # the processors: 2 of 6; the memory 4000 of 15000
        assert self.load(mem_available_mb=3000).fill == pytest.approx(1 - 2000 / 15000)

    def test_the_starts_in_flight_count(self):
        load = self.load(in_flight=[Cost(2000, 1.0), Cost(500, 0.5)])
        assert (load.mem_free_mb, load.cpu_used) == (8500.0, 3.5)

    def test_the_processors_the_host_really_burns(self):
        """What its projects are counted for, or what the host burns when that is more."""
        assert self.load(cpu_busy=5.0).cpu_used == 5.0
        assert self.load(cpu_busy=None).cpu_used == 2.0
        assert self.load(cpu_busy=5.0, in_flight=[Cost(1, 0.5)]).cpu_used == 5.5

    def test_fits(self):
        load = self.load()                                          # 11000 MiB free, 4 cores left
        assert load.fits(Cost(11000, 4.0)) and not load.fits(Cost(11001, 0.1)) and not load.fits(Cost(10, 4.01))

    def test_rooms(self):
        load = self.load()
        assert load.rooms(Cost(2000, 0.5)) == (5, 8)
        assert load.rooms(Cost(100, 3.0)) == (110, 1)
        assert self.load(committed_cpu=9.0).rooms(Cost(100, 1.0)) == (110, 0)       # over its processors: none, never less
        assert self.load(mem_available_mb=500).rooms(Cost(100, 1.0)) == (0, 4)      # below the reserve

    def test_over_its_capacity(self):
        assert self.load(committed_cpu=9.0).fill == pytest.approx(1.5)
        assert self.load(mem_available_mb=0).fill == pytest.approx(1.0)
        assert self.load(mem_available_mb=99999).fill == pytest.approx(1 / 3)       # more free than there is: no memory in use

    @pytest.mark.parametrize('over', [{'cpus': None}, {'cpus': 0}, {'mem_total_mb': None},
                                      {'mem_available_mb': None}])
    def test_none_without_the_size_of_the_host(self, over):
        assert self.load(**over) is None

    def test_a_reserve_larger_than_the_host(self):
        load = self.load(reserve_mb=99999)
        assert load.mem_free_mb == 0 and load.mem_capacity_mb == 1.0 and load.fill == 1.0

    def test_the_capacity_of_the_whole_host(self):
        """What a whole host holds for projects: its memory less the reserve, its processors by
        the share projects may use; nothing without its size."""
        size = dict(cpus=8, mem_total_mb=16000, reserve_mb=1000, cpu_target=0.75)
        assert host_capacity(**size) == Cost(15000.0, 6.0)
        assert host_capacity(**{**size, 'reserve_mb': 99999}) == Cost(0.0, 6.0)
        for over in ({'cpus': None}, {'cpus': 0}, {'mem_total_mb': None}, {'mem_total_mb': 0}):
            assert host_capacity(**{**size, **over}) is None
        # the load of the host is counted on it
        load = self.load()
        assert (load.mem_capacity_mb, load.cpu_capacity) == host_capacity(**size)

    def test_a_share_of_the_host(self):
        """``share`` (``[[hosts]] total_usable_capacity``): the host counts as a machine that
        share of its size, and what is in use there counts against it, whoever uses it."""
        assert self.load(share=1.0) == self.load()                  # the whole host: the figures of before
        load = self.load(share=0.5)                                 # 7500 of its 15000 MiB, 3 of its 6 cores
        assert load == HostLoad(mem_free_mb=3500.0, mem_capacity_mb=7500.0, cpu_used=2.0, cpu_capacity=3.0)
        assert load.fill == pytest.approx(2 / 3)                    # the processors: 2 of 3; the memory 4000 of 7500
        assert load.fits(Cost(3500, 1.0)) and not load.fits(Cost(3501, 0.1)) and not load.fits(Cost(10, 1.01))
        assert load.rooms(Cost(1000, 0.5)) == (3, 2)
        assert self.load(share=0.5, in_flight=[Cost(2000, 0.5)]).mem_free_mb == 1500.0
        # more in use than the share holds: full, and over it
        load = self.load(share=0.25)                                # 3750 MiB (4000 in use), 1.5 cores (2 counted)
        assert (load.mem_free_mb, load.mem_capacity_mb, load.cpu_capacity) == (0.0, 3750.0, 1.5)
        assert load.fill == pytest.approx(2.0 / 1.5) and load.rooms(Cost(100, 0.1)) == (0, 0)
        assert self.load(share=0.25, committed_cpu=0.0, cpu_busy=0.0).fill == pytest.approx(1.0)
        # a reserve larger than the host: nothing, at any share
        load = self.load(share=0.5, reserve_mb=99999)
        assert load.mem_free_mb == 0 and load.mem_capacity_mb == 1.0 and load.fill == 1.0


# ---------------------------------------------------------------------------------------------
# the pool feeds the book
# ---------------------------------------------------------------------------------------------

def measured(*rows, **over):
    """The status of an agent that tells its size and the usage of its projects."""
    return up(projects=len(rows), cpus=8, mem_total_mb=16000, mem_available_mb=12000, cpu_busy=0.5,
              usage=list(rows), **over)


def project(name, lab='sre@dhcp.py', mem=100.0, cpu=0.1, containers=5, settled=True):
    return {'name': name, 'lab': lab, 'containers': containers, 'mem_mb': mem, 'cpu': cpu, 'settled': settled}


class TestUsageCoercion:
    def test_rows(self):
        rows = usage_fields([project('p1'), project('p2', lab='s4@tp', mem=None, cpu=None, containers=None,
                                                    settled=False)], 8, 16000)
        assert rows == [Usage('p1', 'sre/dhcp.py', 5, 100.0, 0.1, True), Usage('p2', 's4/tp', None, None, None, False)]

    def test_a_hostile_agent(self):
        """No figure says more than the host has, nothing that is no number is one."""
        rows = usage_fields([project('big', mem=9e6, cpu=500), project('odd', mem='1', cpu=True, containers='x'),
                             project('neg', mem=-5, cpu=-1), project('nan', mem=float('nan'), cpu=float('inf')),
                             project('truthy', settled=1), project('big'),          # twice: the first
                             {'name': 'nolab'}, {'lab': 'x'}, {'name': '', 'lab': 'x'}, {'name': 5, 'lab': 'x'},
                             {'name': 'x' * 400, 'lab': 'x'}, {'name': 'y', 'lab': 'l' * 400}, 'junk', None],
                            8, 16000)
        assert [r.name for r in rows] == ['big', 'odd', 'neg', 'nan', 'truthy']
        assert (rows[0].mem_mb, rows[0].cpu) == (16000.0, 8.0)
        for row in rows[1:4]:
            assert (row.mem_mb, row.cpu) == (None, None)
        assert rows[1].containers is None and rows[4].settled is False
        assert usage_fields('x', 8, 16000) == [] and usage_fields(None, 8, 16000) == []
        assert len(usage_fields([project(f'p{i}') for i in range(MAX_USAGE + 20)], 8, 16000)) == MAX_USAGE

    def test_the_engine_of_a_row(self):
        """The engine that runs the project, when the agent names one of the engines; nothing
        else is kept (an older agent names none)."""
        rows = usage_fields([{**project('p1'), 'engine': 'podman'}, {**project('p2'), 'engine': 'kathara'},
                             project('p3'), {**project('p4'), 'engine': 'lxc'}, {**project('p5'), 'engine': ['podman']},
                             {**project('p6'), 'engine': None}], 8, 16000)
        assert [row.engine for row in rows] == ['podman', 'kathara', '', '', '', '']

    def test_without_the_size_of_the_host(self):
        row = usage_fields([project('p', mem=50000, cpu=64)], None, None)[0]
        assert (row.mem_mb, row.cpu) == (50000.0, 64.0)

    def test_status(self):
        st = status_from_json(measured(project('p1')))
        assert (st.cpus, st.mem_total_mb, st.cpu_busy) == (8, 16000, 0.5) and len(st.usage) == 1
        odd = status_from_json(up(cpus='8', mem_total_mb=-4, cpu_busy='busy', usage={'p': 1}))
        assert (odd.cpus, odd.mem_total_mb, odd.cpu_busy, odd.usage) == (None, None, None, [])
        assert status_from_json(up(cpus=4, cpu_busy=99)).cpu_busy == 4.0
        old = status_from_json(up())                                # an agent older than these figures
        assert (old.cpus, old.mem_total_mb, old.cpu_busy, old.usage) == (None, None, None, [])


class TestPoolLearns:
    def pool(self, tmp_path=None, **more):
        session = FakeSession()
        hosts = [HostConfig('a', 'http://a', TOKEN, 10), HostConfig('b', 'http://b', TOKEN, 10)]
        pool = Pool(hosts, session, weight_memory_mb=16.0, weight_cpu=0.01,
                    costs_file=str(tmp_path / 'pool-costs.json') if tmp_path else '', **more)
        return pool, session

    def test_the_statuses_feed_the_costs(self):
        pool, session = self.pool()
        session.answers = {'http://a': measured(project('p1', mem=100), project('p2', mem=200)),
                           'http://b': measured(project('p3', mem=300), project('q', lab='s4@tp', settled=False))}
        run(pool.refresh())
        assert pool.costs.resolve('sre/dhcp.py') == ((pytest.approx(260.0), pytest.approx(0.1)), SOURCE_MEASURED)
        assert 's4/tp' not in pool.costs.labs
        # the usage of the projects stays out of the rows of the Pool page
        rows = {row['name']: row for row in pool.summary()}
        assert 'usage' not in rows['a'] and (rows['a']['cpus'], rows['a']['mem_total_mb']) == (8, 16000)
        json.dumps(pool.summary())

    def test_the_lab_lists_declare_the_weights(self):
        from sreweb.identity import Identity
        pool, session = self.pool()
        session.answers = {'http://a': up(), 'http://b': up()}
        session.labs = {'http://a': [{'name': 'sre', 'kind': 'dir', 'weight': 99},
                                     {'name': 'sre/dhcp.py', 'kind': 'lab', 'weight': 15},
                                     {'name': 'sre/x.py', 'kind': 'lab', 'weight': 'heavy'},
                                     {'name': 'sre/y.py', 'kind': 'lab', 'weight': -1},
                                     {'name': 'sre/z.py', 'kind': 'lab'}, 'bare.py']}
        session.labs['http://b'] = session.labs['http://a']
        run(pool.refresh())
        labs = run(pool.labs(Identity(login='bob')))
        assert {lab['name']: lab.get('weight', '-') for lab in labs} == {
            'sre': '-', 'sre/dhcp.py': 15.0, 'sre/x.py': '-', 'sre/y.py': '-', 'sre/z.py': '-', 'bare.py': '-'}
        assert pool.costs.resolve('sre/dhcp.py') == (Cost(240.0, 0.15), SOURCE_DECLARED)
        assert list(pool.costs.labs) == ['sre/dhcp.py']

    def test_load_of_a_host(self):
        pool, session = self.pool(memory_reserve_mb=1000, cpu_target=0.5)
        pool.costs.declare([{'name': 'sre/dhcp.py', 'weight': 50}])            # 800 MiB, 0.5 core
        session.answers = {'http://a': measured(project('p1', settled=False), project('p2', settled=False)),
                           'http://b': up(projects=2)}                          # b: an older agent
        run(pool.refresh())
        assert pool.load_of('a') == HostLoad(mem_free_mb=11000.0, mem_capacity_mb=15000.0, cpu_used=1.0,
                                             cpu_capacity=4.0)
        assert pool.load_of('b') is None
        rows = {row['name']: row for row in pool.summary()}
        assert (rows['a']['cpu_used'], rows['a']['cpu_capacity'], rows['a']['fill']) == (1.0, 4.0, 0.267)
        assert (rows['b']['cpu_used'], rows['b']['cpu_capacity'], rows['b']['fill']) == (None, None, None)
        # what the whole host holds: its memory less the reserve, its processors by cpu_target
        assert (rows['a']['full_mem_capacity_mb'], rows['a']['full_cpu_capacity']) == (15000, 4.0)
        assert (rows['b']['full_mem_capacity_mb'], rows['b']['full_cpu_capacity']) == (None, None)
        assert pool.capacity_of('a') == Cost(15000.0, 4.0) and pool.capacity_of('b') is None
        # a start in flight counts for the cost of its lab until a status asked after its end
        host, reservation = pool.pick(lab='sre/dhcp.py')
        assert host.name == 'a' and reservation.cost == Cost(800.0, 0.5)
        load = pool.load_of('a')
        assert (load.mem_free_mb, load.cpu_used) == (10200.0, 1.5)
        Pool.release(reservation)
        # a lab the pool knows nothing of: the default; no lab given (an older caller): the default too
        assert pool.pick(lab='never/seen.py')[1].cost == pool.costs.default == pool.pick()[1].cost
        session.answers['http://a'] = None
        run(pool.refresh())
        assert pool.load_of('a') is None                                        # unreachable

    def test_the_default_cost_follows_project_memory_mb(self):
        assert self.pool()[0].costs.default == Cost(512.0, 0.2)
        assert self.pool(project_memory_mb=2048)[0].costs.default == Cost(2048.0, 0.2)

    def test_costs_view(self):
        pool, session = self.pool()
        pool.costs.declare([{'name': 'sre/dhcp.py', 'weight': 10}])
        pool.costs.observe([usage('p1', mem=300, cpu=0.2)], 5)
        view = pool.costs_view()
        assert view['default'] == {'mem_mb': 512.0, 'cpu': 0.2} and view['weight_unit'] == {'mem_mb': 16.0, 'cpu': 0.01}
        assert view['measured_unit'] == {'mem_mb': 30.0, 'cpu': 0.02}
        assert (view['memory_reserve_mb'], view['cpu_target'], view['file'], view['error']) == (1024, 0.7, '', '')
        assert [row['lab'] for row in view['labs']] == ['sre/dhcp.py'] and view['labs'][0]['samples'] == 1
        json.dumps(view)
        assert self.pool()[0].costs_view()['measured_unit'] is None

    def test_the_costs_file(self, tmp_path, monkeypatch, caplog):
        pool, session = self.pool(tmp_path)
        path = tmp_path / 'pool-costs.json'
        session.answers = {'http://a': measured(*(project(f'p{i}', mem=100 + i) for i in range(3))),
                           'http://b': up()}
        run(pool.refresh())
        assert json.loads(path.read_text())['labs']['sre/dhcp.py']['samples'][0]['project'] == 'p0'
        # at most one write per minute, whatever changes
        session.answers['http://a'] = measured(*(project(f'p{i}', mem=500 + i) for i in range(3)))
        before = path.read_text()
        run(pool.refresh())
        assert pool.costs.dirty and path.read_text() == before
        pool.save_costs(force=True)                                             # the stop of the portal
        assert not pool.costs.dirty and path.read_text() != before
        assert not (tmp_path / 'pool-costs.json.tmp').exists()
        # a restart finds them again
        again, _ = self.pool(tmp_path)
        assert again.costs.resolve('sre/dhcp.py') == ((pytest.approx(501.6), pytest.approx(0.1)), SOURCE_MEASURED)
        assert not again.costs.dirty
        # nothing changed: nothing written
        stamp = path.stat().st_mtime_ns
        again.save_costs(force=True)
        assert path.stat().st_mtime_ns == stamp

    def test_a_costs_file_that_cannot_be_read_or_written(self, tmp_path, caplog):
        path = tmp_path / 'pool-costs.json'
        for content in ('{not json', '[1, 2]', '{"version": 9, "labs": {}}'):
            path.write_text(content)
            with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
                pool, _ = self.pool(tmp_path)
            assert pool.costs.labs == {} and 'learned again' in caplog.text      # a cache: started empty
            caplog.clear()
        # a write that fails is said once, kept in the view, and tried again
        pool.costs.observe([usage('p1')], 5)
        pool.costs_file = str(tmp_path / 'pool-costs.json' / 'below-a-file' / 'x.json')
        with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
            pool.save_costs(force=True)
            pool.save_costs(force=True)
        assert caplog.text.count('NOT saved') == 1 and pool.costs_error and pool.costs.dirty
        assert pool.costs_view()['error'] == pool.costs_error
        pool.costs_file = str(tmp_path / 'elsewhere.json')
        with caplog.at_level(logging.INFO, logger='sreweb.portal'):
            pool.save_costs(force=True)
        assert pool.costs_error == '' and 'saved again' in caplog.text
        assert json.loads((tmp_path / 'elsewhere.json').read_text())['labs']

    def test_no_file_without_a_path(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        pool, session = self.pool()
        pool.costs.observe([usage('p1')], 5)
        pool.save_costs(force=True)
        assert list(tmp_path.iterdir()) == [] and pool.costs.dirty

    def test_the_file_beside_the_state_file(self):
        from sreweb.portal.defaults import costs_file_beside
        assert costs_file_beside('/var/lib/sre-web/pool.json') == '/var/lib/sre-web/pool-costs.json'
        assert costs_file_beside('') == ''


# ---------------------------------------------------------------------------------------------
# [pool] capacity = "resources": the placement and the elastic pool on memory and processors
# ---------------------------------------------------------------------------------------------

HEAVY, LIGHT = 'sre/heavy.py', 'sre/light.py'      # declared 100 and 5: 1600 MiB + 1 core, 80 MiB + 0.05 core


def host(projects=(), *, available=12000, busy=0.0, cpus=8, total=16000, **more):
    """The status of a host of 8 processors and 16 GiB that runs *projects* (lab names): with the
    pool of ``resources()`` it has 4 cores for its projects and 15000 MiB less the reserve."""
    rows = [Usage(name=f'p{i}-{lab}', lab=lab, containers=3, mem_mb=None, cpu=None, settled=False)
            for i, lab in enumerate(projects)]
    return HostStatus(reachable=True, projects=len(rows), cpus=cpus, mem_total_mb=total, mem_available_mb=available,
                      cpu_busy=busy, usage=rows, **more)


def resources(names=('a', 'b'), *, capacity='resources', max_projects=25, **more):
    """A pool of hosts judged by their memory and processors (1000 MiB kept free, half of the
    processors for the projects), that knows a heavy and a light lab."""
    from sreweb.config import HostConfig as Host
    pool = Pool([Host(name, f'http://{name}', TOKEN, max_projects) for name in names], session=None,
                capacity=capacity, memory_reserve_mb=1000, cpu_target=0.5, weight_memory_mb=16.0, weight_cpu=0.01,
                **more)
    pool.costs.declare([{'name': HEAVY, 'weight': 100}, {'name': LIGHT, 'weight': 5}])
    return pool


class TestResourcesPlacement:
    def test_a_heavy_lab_fills_a_host_sooner(self):
        """Three heavy projects load a host more than ten light ones: the count says the reverse."""
        statuses = {'a': host([HEAVY] * 3, available=7200), 'b': host([LIGHT] * 10, available=11200)}
        pool = resources()
        pool.status.update(statuses)
        assert pool._fill(pool.hosts['a']) == pytest.approx(0.75)           # its processors: 3 of 4 cores
        assert pool._fill(pool.hosts['b']) == pytest.approx(0.32)           # its memory: 4800 of 15000 MiB
        assert pool.pick(lab=HEAVY)[0].name == 'b'
        counted = resources(capacity='projects')
        counted.status.update({'a': host([HEAVY] * 3, available=7200), 'b': host([LIGHT] * 10, available=11200)})
        assert counted._fill(counted.hosts['a']) == 3 / 25 and counted.pick(lab=HEAVY)[0].name == 'a'

    def test_room_for_the_cost_of_the_lab(self):
        pool = resources(['a'])
        pool.status['a'] = host([HEAVY] * 3 + [LIGHT] * 10)                 # 3.5 of its 4 cores counted
        with pytest.raises(PoolError) as e:
            pool.pick(lab=HEAVY)
        assert e.value.status == 503 and 'no host' in e.value.message
        assert pool.pick(lab=LIGHT)[0].name == 'a'                          # a light one still fits
        pool = resources(['a'])
        pool.status['a'] = host([LIGHT], available=1500)                    # 500 MiB above the reserve
        with pytest.raises(PoolError):
            pool.pick(lab=HEAVY)
        assert pool.pick(lab=LIGHT)[0].name == 'a'

    def test_the_starts_in_flight_hold_their_cost(self):
        """A burst: every start counts for the cost of its lab at once, before any container shows."""
        pool = resources(['a'])
        pool.status['a'] = host()
        picked = [pool.pick(lab=HEAVY) for _ in range(4)]                   # four cores for the projects
        assert pool.load_of('a').cpu_used == 4.0 and pool.load_of('a').mem_free_mb == 11000 - 4 * 1600
        for lab in (HEAVY, LIGHT):
            with pytest.raises(PoolError):
                pool.pick(lab=lab)
        # the starts are over, a status asked afterwards tells the four projects: still no room
        for _, reservation in picked:
            Pool.release(reservation)
        assert pool._consume('a', time.monotonic()) == 0
        pool.status['a'] = host([HEAVY] * 4, available=5600)
        with pytest.raises(PoolError):
            pool.pick(lab=LIGHT)
        pool.status['a'] = host([HEAVY] * 3, available=7200)                # one of them closed
        assert pool.pick(lab=HEAVY)[0].name == 'a'

    def test_a_host_without_project_always_takes_one(self):
        """A lab larger than every host still starts, and an empty host is not loaded by the
        memory its system uses: the order of the priorities tells the empty hosts apart."""
        pool = resources()
        pool.costs.declare([{'name': 'sre/huge.py', 'weight': 100000}])    # 1600 GiB, 1000 cores
        pool.status.update({'a': host(available=3000), 'b': host(available=14000)})
        assert pool._fill(pool.hosts['a']) == pool._fill(pool.hosts['b']) == 0.0
        pool.set_priority('b', check_priority('0:-1', 'priority'))
        assert pool.pick(lab='sre/huge.py')[0].name == 'b'
        assert pool.pick(lab='sre/huge.py')[0].name == 'a'                  # b has a start in flight: no longer empty
        with pytest.raises(PoolError):
            pool.pick(lab='sre/huge.py')

    def test_the_usable_share_of_a_host(self):
        """``total_usable_capacity``: a host counts as a machine that share of its size.  At the
        same load it is the fuller one, it refuses what the whole host takes, and it still takes
        a project when it has none."""
        pool = resources()
        pool.set_total_usable_capacity('a', 50)
        pool.status.update({'a': host([HEAVY]), 'b': host([HEAVY])})        # the same load on both
        assert pool.load_of('a') == HostLoad(mem_free_mb=3500.0, mem_capacity_mb=7500.0, cpu_used=1.0,
                                             cpu_capacity=2.0)
        assert pool.load_of('b') == HostLoad(mem_free_mb=11000.0, mem_capacity_mb=15000.0, cpu_used=1.0,
                                             cpu_capacity=4.0)
        assert pool._fill(pool.hosts['a']) == pytest.approx(4000 / 7500)    # its memory: 4000 of 7500 MiB
        assert pool._fill(pool.hosts['b']) == pytest.approx(4000 / 15000)
        assert pool.pick(lab=HEAVY)[0].name == 'b'
        rows = {row['name']: row for row in pool.summary()}
        assert (rows['a']['total_usable_capacity'], rows['a']['cpu_capacity']) == (50, 2.0)
        assert (rows['b']['total_usable_capacity'], rows['b']['cpu_capacity']) == (100, 4.0)
        # the capacity of the whole host does not move with its share; the configured share is told
        for name in ('a', 'b'):
            assert (rows[name]['full_mem_capacity_mb'], rows[name]['full_cpu_capacity']) == (15000, 4.0)
            assert (rows[name]['total_usable_capacity_configured'], rows[name]['priority_configured']) == (100, '0:0')
        # its processors: two heavy projects are the two cores of half the host
        whole, half = resources(['a']), resources(['a'])
        half.set_total_usable_capacity('a', 50)
        for one in (whole, half):
            one.status['a'] = host([HEAVY] * 2, available=8800)
        assert whole.pick(lab=HEAVY)[0].name == 'a'
        for lab in (HEAVY, LIGHT):
            with pytest.raises(PoolError) as e:
                half.pick(lab=lab)
            assert e.value.status == 503
        # its memory: 500 MiB of its 7500 left, where the whole host has 8000
        whole, half = resources(['a']), resources(['a'])
        half.set_total_usable_capacity('a', 50)
        for one in (whole, half):
            one.status['a'] = host([LIGHT], available=9000)
        assert whole.pick(lab=HEAVY)[0].name == 'a'
        with pytest.raises(PoolError):
            half.pick(lab=HEAVY)
        assert half.pick(lab=LIGHT)[0].name == 'a'                          # a light one still fits
        # a host without project always takes one, whatever its share
        empty = resources(['a'])
        empty.set_total_usable_capacity('a', 1)
        empty.status['a'] = host(available=3000)
        assert empty._fill(empty.hosts['a']) == 0.0 and empty._rooms('a') == (1, 1)
        assert empty.pick(lab=HEAVY)[0].name == 'a'

    def test_the_usable_share_of_the_configuration(self):
        """The share of ``[[hosts]]`` is the one of the host until it is set by hand."""
        from sreweb.config import HostConfig as Host
        pool = Pool([Host('a', 'http://a', TOKEN, 25, total_usable_capacity=25)], session=None,
                    capacity='resources', memory_reserve_mb=1000, cpu_target=0.5)
        pool.status['a'] = host()
        assert (pool.load_of('a').mem_capacity_mb, pool.load_of('a').cpu_capacity) == (3750.0, 1.0)
        pool.set_total_usable_capacity('a', 100)
        assert (pool.load_of('a').mem_capacity_mb, pool.load_of('a').cpu_capacity) == (15000.0, 4.0)
        assert pool.hosts['a'].total_usable_capacity == 25                  # the configuration is not touched

    def test_the_usable_share_counts_for_nothing_in_projects_mode(self):
        """``capacity = "projects"``: a host holds its ``max_projects``, whatever its share."""
        counted, shared = resources(['a'], capacity='projects'), resources(['a'], capacity='projects')
        shared.set_total_usable_capacity('a', 1)
        for pool in (counted, shared):
            pool.status['a'] = host([HEAVY] * 4, available=5600)
            assert pool._fill(pool.hosts['a']) == 4 / 25 and pool._has_room(pool.hosts['a'])
            assert pool.memory_room('a') is None and pool.cpu_room('a') is None
            assert pool.pick(lab=HEAVY)[0].name == 'a'

    def test_the_processors_the_host_really_burns(self):
        """A runaway container, the Docker daemon: more than its projects are counted for."""
        pool = resources(['a'])
        pool.status['a'] = host([LIGHT], busy=3.99)
        assert pool._fill(pool.hosts['a']) == pytest.approx(3.99 / 4)
        with pytest.raises(PoolError):
            pool.pick(lab=LIGHT)
        pool.status['a'] = host([LIGHT], busy=0.2)
        assert pool.pick(lab=LIGHT)[0].name == 'a'

    def test_max_projects_stays_a_ceiling(self):
        pool = resources(['a'], max_projects=2)
        pool.status['a'] = host([LIGHT] * 2)
        with pytest.raises(PoolError):
            pool.pick(lab=LIGHT)

    def test_an_older_agent_is_judged_by_its_projects(self):
        """A host whose agent does not tell its size: the count rule, project_memory_mb included."""
        pool = resources(project_memory_mb=1000)
        pool.status['a'] = host([HEAVY] * 3, available=7200)
        pool.status['b'] = HostStatus(reachable=True, projects=10, mem_available_mb=2500)
        assert pool._resources('b') is None and pool._fill(pool.hosts['b']) == 10 / 25
        assert pool.memory_room('b') == 2 and pool.cpu_room('b') is None
        assert pool.pick(lab=HEAVY)[0].name == 'b'                          # 0.4 against 0.75
        pool.status['b'] = HostStatus(reachable=True, projects=10, mem_available_mb=900)
        assert pool.memory_room('b') == 0 and pool.pick(lab=HEAVY)[0].name == 'a'

    def test_a_host_named_by_an_instructor(self):
        prof = Identity(login='prof', role=ROLE_INSTRUCTOR)
        pool = resources(['a'])
        pool.status['a'] = host([HEAVY] * 3 + [LIGHT] * 10)
        with pytest.raises(PoolError) as e:
            pool.pick(prof, host='a', lab=HEAVY)
        assert e.value.status == 503 and e.value.message == 'the host a has not enough free processor time'
        assert pool.pick(prof, host='a', lab=LIGHT)[1].placement == PLACEMENT_NAMED
        pool.status['a'] = host([LIGHT], available=1500)
        with pytest.raises(PoolError) as e:
            pool.pick(prof, host='a', lab=HEAVY)
        assert e.value.status == 503 and e.value.message == 'the host a has not enough free memory'
        pool.status['a'] = host(available=1500)                             # empty: it takes it
        assert pool.pick(prof, host='a', lab=HEAVY)[0].name == 'a'

    def test_rooms_in_reference_projects(self):
        """The room of a host is counted in projects like those running: the mean cost of the
        labs of the projects of the hosts the students use (the default without any)."""
        pool = resources(['a', 'b', 'c'])
        assert pool.reference_cost() == pool.costs.default == Cost(512.0, 0.2)
        pool.status.update({'a': host([HEAVY] * 3, available=7200), 'b': host([LIGHT] * 10, available=11200),
                            'c': host()})
        reference = pool.reference_cost()
        assert reference == (pytest.approx((3 * 1600 + 10 * 80) / 13), pytest.approx(3.5 / 13))
        assert (pool.memory_room('a'), pool.cpu_room('a')) == (14, 3)       # 6200 MiB, 1 core left
        assert (pool.memory_room('b'), pool.cpu_room('b')) == (23, 13)      # 10200 MiB, 3.5 cores left
        assert (pool.memory_room('c'), pool.cpu_room('c')) == (25, 14)
        rows = {row['name']: row for row in pool.summary()}
        assert (rows['a']['memory_room'], rows['a']['cpu_room'], rows['a']['fill']) == (14, 3, 0.75)
        # a host without project has room for one, whatever the reference
        pool.status['c'] = host(available=900)
        assert (pool.memory_room('c'), pool.cpu_room('c')) == (1, 14)
        # the projects of a host reserved for the instructors are no part of the reference
        reserved = resources(['a'])
        reserved.hosts['a'] = replace(reserved.hosts['a'], instructors_only=True)
        reserved.status['a'] = host([HEAVY] * 3)
        assert reserved.reference_cost() == reserved.costs.default

    def test_no_room_counted_in_projects_mode(self):
        pool = resources(capacity='projects')
        pool.status.update({'a': host([HEAVY] * 3), 'b': host()})
        assert pool.cpu_room('a') is None and pool.memory_room('a') is None and pool._resources('a') is None
        rows = {row['name']: row for row in pool.summary()}
        assert rows['a']['cpu_room'] is None and rows['a']['cpu_used'] == 3.0   # shown, not used

    def test_the_lab_list_is_asked_from_the_least_filled_host(self):
        pool = resources()
        pool.status.update({'a': host([HEAVY] * 3, available=7200), 'b': host([LIGHT] * 10, available=11200)})
        assert [h.name for h in pool._labs_hosts(Identity(login='bob'))] == ['b', 'a']


class TestResourcesElasticPool:
    def test_free_slots(self):
        assert free_slots(view('a', STATE_UP, projects=2, max_projects=10, memory_room=5, cpu_room=3)) == 3
        assert free_slots(view('a', STATE_UP, projects=2, max_projects=10, memory_room=1, cpu_room=3)) == 1
        assert free_slots(view('a', STATE_UP, projects=9, max_projects=10, memory_room=5, cpu_room=3)) == 1
        assert free_slots(view('a', STATE_UP, projects=2, max_projects=10, cpu_room=0)) == 0
        assert free_slots(view('a', STATE_UP, projects=2, max_projects=10)) == 8           # nothing counted but the projects

    def test_cpu_room_in_the_spare_capacity(self):
        """A host whose processors hold no more project is no spare capacity: the next one is woken."""
        cfg = PoolConfig(spare_projects=3, min_hosts_up=0)
        hosts = [view('a', STATE_UP, projects=4, max_projects=25, memory_room=8, cpu_room=0),
                 view('b', STATE_OFF, max_projects=25)]
        assert spare_capacity(hosts) == 0 and wake_plan(hosts, cfg, 1000.0, True, 0.0) == ['b']
        hosts[0] = view('a', STATE_UP, projects=4, max_projects=25, memory_room=8, cpu_room=3)
        assert spare_capacity(hosts) == 3 and wake_plan(hosts, cfg, 1000.0, True, 0.0) == []

    def test_views_and_status_of_the_manager(self):
        pool = resources(['a', 'b'])
        pool.status.update({'a': host([HEAVY] * 4, available=5600), 'b': host([LIGHT] * 2, available=11840)})
        manager = PoolManager(pool, PoolConfig(spare_projects=0, min_hosts_up=0))
        views = {v.name: v for v in manager.views()}
        reference = pool.reference_cost()                                   # (4 × 1600 + 2 × 80) / 6 MiB, 4.1 / 6 core
        assert reference == (pytest.approx(6560 / 6), pytest.approx(4.1 / 6))
        assert (views['a'].memory_room, views['a'].cpu_room) == (4, 0)      # its four cores are counted
        assert (views['b'].memory_room, views['b'].cpu_room) == (9, 5)
        assert free_slots(views['a']) == 0 and free_slots(views['b']) == 5
        status = manager.status()
        assert status['capacity'] == 'resources' and status['cpu_full'] == ['a'] and status['memory_full'] == []
        assert status['reference'] == {'mem_mb': 1093.3, 'cpu': 0.683} and status['spare_projects'] == 5
        json.dumps(status)

    def test_the_usable_share_in_the_spare_capacity(self):
        """A host whose projects may fill half of it has fewer free slots: the elastic pool
        counts the room of the share."""
        pool = resources(['a', 'b'])
        pool.status.update({'a': host([HEAVY], available=10400), 'b': host([HEAVY], available=10400)})
        manager = PoolManager(pool, PoolConfig(spare_projects=0, min_hosts_up=0))
        assert pool.reference_cost() == Cost(1600.0, 1.0)
        assert {v.name: (v.memory_room, v.cpu_room) for v in manager.views()} == {'a': (5, 3), 'b': (5, 3)}
        assert manager.status()['spare_projects'] == 6
        pool.set_total_usable_capacity('a', 50)                             # 1900 MiB and one core left there
        views = {v.name: v for v in manager.views()}
        assert (views['a'].memory_room, views['a'].cpu_room) == (1, 1)
        assert (views['b'].memory_room, views['b'].cpu_room) == (5, 3)
        assert free_slots(views['a']) == 1 and manager.status()['spare_projects'] == 4

    def test_projects_mode_tells_no_room(self):
        pool = resources(capacity='projects')
        pool.status.update({'a': host([HEAVY] * 4, available=5600), 'b': host()})
        manager = PoolManager(pool, PoolConfig(spare_projects=0, min_hosts_up=0))
        assert {v.name: (v.memory_room, v.cpu_room) for v in manager.views()} == {'a': (None, None), 'b': (None, None)}
        status = manager.status()
        assert (status['capacity'], status['cpu_full'], status['spare_projects']) == ('projects', [], 21 + 25)


# ---------------------------------------------------------------------------------------------
# the cost of a lab per container engine
# ---------------------------------------------------------------------------------------------

def ran(name, engine, **more):
    """The usage row of a settled project *engine* runs."""
    return usage(name, **more)._replace(engine=engine)


def two_engines(b=None, *, podman=3):
    """A book that measured the lab with both engines: three Docker projects around 100 MiB and
    0.1 core, *podman* Podman ones around 3000 MiB and 0.5 core."""
    b = b or book()
    b.declare([{'name': LAB, 'weight': 5}])
    b.observe([ran(f'k{i}', 'kathara', mem=100 + i, cpu=0.1) for i in range(3)]
              + [ran(f'p{i}', 'podman', mem=3000 + i, cpu=0.5) for i in range(podman)], 1000)
    return b


KATHARA_COST, PODMAN_COST = Cost(101.6, 0.1), Cost(3001.6, 0.5)      # the 0.8 quantile of three projects each


class TestCostPerEngine:
    """A project does not cost the same with Docker and with Podman: the cost of a lab is kept
    per engine, measured on the projects of that engine once three of them ran."""

    def test_each_engine_has_its_own_cost(self):
        b = two_engines()
        assert b.resolve(LAB, 'kathara') == (pytest.approx(KATHARA_COST), SOURCE_MEASURED)
        assert b.resolve(LAB, 'podman') == (pytest.approx(PODMAN_COST), SOURCE_MEASURED)
        # the lab, every engine together: the figure of before, which leans towards the dearer engine
        assert b.resolve(LAB) == (pytest.approx(Cost(3001.0, 0.5)), SOURCE_MEASURED)
        assert b.cost(LAB, '') == b.cost(LAB) == b.cost(LAB, None)

    def test_too_few_projects_with_an_engine_is_the_cost_of_the_lab(self):
        b = two_engines(podman=2)
        assert b.cost(LAB, 'kathara') == pytest.approx(KATHARA_COST)
        assert b.cost(LAB, 'podman') == b.cost(LAB)                  # five samples together
        b.observe([ran('p9', 'podman', mem=3009, cpu=0.5)], 1100)   # the third one
        assert b.cost(LAB, 'podman') != b.cost(LAB)
        assert b.cost(LAB, 'podman').mem_mb == pytest.approx(3005.8)

    def test_a_pool_with_one_engine_has_the_costs_it_always_had(self):
        b = book()
        b.observe([ran(f'k{i}', 'kathara', mem=100 + 10 * i, cpu=0.1) for i in range(5)], 1000)
        assert b.resolve(LAB, 'kathara') == b.resolve(LAB) and b.resolve(LAB)[1] == SOURCE_MEASURED
        assert b.cost(LAB, 'podman') == b.cost(LAB)                  # an engine never seen: the lab

    def test_samples_that_name_no_engine_count_for_the_lab_alone(self):
        """An older agent, a costs file of before."""
        b = book()
        b.observe([usage(f'o{i}', mem=500 + i, cpu=0.2) for i in range(3)], 1000)
        b.observe([ran(f'k{i}', 'kathara', mem=100 + i, cpu=0.1) for i in range(2)], 1100)
        assert b.cost(LAB, 'kathara') == b.cost(LAB) and b.cost(LAB).mem_mb > 400
        b.observe([ran('k2', 'kathara', mem=102, cpu=0.1)], 1200)
        assert b.cost(LAB, 'kathara') == pytest.approx(KATHARA_COST)

    def test_a_lab_never_seen_and_a_declared_one(self):
        b = book()
        assert b.resolve('other.py', 'podman') == (Cost(512.0, 0.2), SOURCE_DEFAULT)
        b.declare([{'name': 'other.py', 'weight': 10}])
        assert b.resolve('other.py', 'podman') == (Cost(160.0, 0.1), SOURCE_DECLARED)
        assert b.resolve(None, 'podman') == (Cost(512.0, 0.2), SOURCE_DEFAULT)

    def test_the_many_projects_of_one_engine_do_not_push_out_the_few_of_the_other(self):
        b = book()
        b.observe([ran(f'p{i}', 'podman', mem=3000 + i, cpu=0.5) for i in range(3)], 1000)
        b.observe([ran(f'k{i}', 'kathara', mem=100, cpu=0.1) for i in range(MAX_SAMPLES + 25)], 1100)
        record = b.labs[LAB]
        assert len(record.of('kathara')) == MAX_SAMPLES and len(record.of('podman')) == 3
        assert 'k0' not in record.samples and f'k{MAX_SAMPLES + 24}' in record.samples
        assert b.cost(LAB, 'podman') == pytest.approx(PODMAN_COST)

    def test_a_weight_or_a_sample_changes_the_cost_of_every_engine(self):
        """What was resolved is forgotten for the lab, whatever the engine."""
        b = two_engines()
        before = b.cost(LAB, 'kathara')
        b.observe([ran('k9', 'kathara', mem=900, cpu=0.1)], 1100)
        assert b.cost(LAB, 'kathara') != before
        b = two_engines(podman=0)
        b.observe([ran('k0', 'kathara', mem=1, cpu=0.01)], 1100)      # nothing new: the most it was seen using stays
        assert b.cost(LAB, 'kathara') == pytest.approx(KATHARA_COST)

    def test_the_rows(self):
        """The row of the lab as before, then one per engine it was measured with."""
        b = two_engines(podman=2)
        b.declare([{'name': 'w.py', 'weight': 3}])
        rows = b.rows({LAB: 'DHCP'})
        assert [(row['lab'], row.get('engine')) for row in rows] == [
            (LAB, None), (LAB, 'kathara'), (LAB, 'podman'), ('w.py', None)]
        lab, kathara, podman, declared = rows
        assert (lab['samples'], lab['source'], lab['weight'], lab['title']) == (5, SOURCE_MEASURED, 5, 'DHCP')
        assert (kathara['samples'], kathara['source'], kathara['mem_mb'], kathara['cpu']) == (3, SOURCE_MEASURED, 101.6, 0.1)
        # too few with Podman yet: the cost of the lab, and the row says so
        assert (podman['samples'], podman['source'], podman['mem_mb']) == (2, C.SOURCE_LAB, lab['mem_mb'])
        assert (declared['samples'], declared['source']) == (0, SOURCE_DECLARED)

    def test_no_row_per_engine_on_a_pool_with_one_engine(self):
        b = book()
        b.observe([ran(f'k{i}', 'kathara', mem=100 + i, cpu=0.1) for i in range(3)], 1000)
        assert [(row['lab'], 'engine' in row) for row in b.rows()] == [(LAB, False)]
        assert b.engines() == ['kathara'] and two_engines().engines() == ['kathara', 'podman']

    def test_the_file_keeps_the_engine_of_each_sample(self):
        b = two_engines()
        data = json.loads(json.dumps(b.to_json(2000)))
        assert data['version'] == 1
        assert [sample.get('engine') for sample in data['labs'][LAB]['samples']] == ['kathara'] * 3 + ['podman'] * 3
        again = book()
        assert again.load(data)
        assert again.cost(LAB, 'kathara') == pytest.approx(KATHARA_COST, abs=0.1)
        assert again.cost(LAB, 'podman') == pytest.approx(PODMAN_COST, abs=0.1)

    def test_a_file_of_before_and_a_damaged_one(self):
        """Samples without engine count for the lab; an engine that is no name is none."""
        b = book()
        assert b.load({'version': 1, 'labs': {LAB: {'weight': 5, 'samples': [
            {'project': 'old1', 'mem_mb': 200, 'cpu': 0.1, 'containers': 5, 'at': 1},
            {'project': 'odd1', 'mem_mb': 200, 'cpu': 0.1, 'engine': 5},
            {'project': 'odd2', 'mem_mb': 200, 'cpu': 0.1, 'engine': 'x' * 40},
            {'project': 'odd3', 'mem_mb': 200, 'cpu': 0.1, 'engine': '../etc'},
            {'project': 'odd4', 'mem_mb': 200, 'cpu': 0.1, 'engine': '-rf'},
            {'project': 'new1', 'mem_mb': 100, 'cpu': 0.1, 'engine': 'kathara'},
            {'project': 'new2', 'mem_mb': 100, 'cpu': 0.1, 'engine': 'kathara-kvm'}]}}})
        assert [sample.engine for sample in b.labs[LAB].samples.values()] == ['', '', '', '', '', 'kathara', 'kathara-kvm']
        assert b.cost(LAB, 'kathara') == b.cost(LAB)

    def test_every_engine_of_the_pool_has_a_name_the_file_keeps(self):
        from sreweb.identity import CONTAINER_ENGINES
        assert all(C.is_engine_name(name) for name in CONTAINER_ENGINES)
        assert not any(C.is_engine_name(value) for value in ('', '-x', 'a b', 'a/b', 'x' * 33, None, 5, ['podman']))


def engine_host(engines, rows=(), *, available=3000, **more):
    """The status of a host of 8 processors and 16 GiB that allows *engines* and runs the
    projects *rows* (``(name, engine)`` of the lab): 2000 MiB left for projects by default."""
    usage_rows = [Usage(name=name, lab=LAB, containers=3, mem_mb=None, cpu=None, settled=False, engine=engine)
                  for name, engine in rows]
    return HostStatus(reachable=True, projects=len(usage_rows), cpus=8, mem_total_mb=16000, mem_available_mb=available,
                      cpu_busy=0.0, usage=usage_rows, engines=list(engines), default_engine=engines[0] if engines else '',
                      **more)


class TestPlacementPerEngine:
    """With ``capacity = "resources"`` each host is judged by what the lab costs with the engine
    the project would run with there."""

    @staticmethod
    def pool(**statuses):
        pool = resources(tuple(statuses))
        two_engines(pool.costs)
        pool.status.update(statuses)
        return pool

    def test_each_host_is_judged_by_the_cost_with_its_own_engine(self):
        """2000 MiB left on each host: room for the lab with Docker (100 MiB), not with Podman
        (3000 MiB).  With one cost for the lab, the one of before, neither host had room."""
        pool = self.pool(d=engine_host(['kathara'], [('d0', 'kathara')]), p=engine_host(['podman'], [('p0', 'podman')]))
        host, reservation = pool.pick(lab=LAB)
        assert host.name == 'd' and reservation.cost == pytest.approx(KATHARA_COST)
        assert not pool.load_of('d').fits(pool.costs.cost(LAB))
        with pytest.raises(PoolError) as e:
            self.pool(p=engine_host(['podman'], [('p0', 'podman')])).pick(lab=LAB)
        assert e.value.status == 503 and 'no host available' in e.value.message

    def test_the_engine_an_instructor_asks_for(self):
        prof = Identity(login='prof', role=ROLE_INSTRUCTOR)
        pool = self.pool(b=engine_host(['podman', 'kathara'], [('b0', 'podman')]))
        with pytest.raises(PoolError):                          # the host would run it with Podman: no room
            pool.pick(prof, lab=LAB)
        host, reservation = pool.pick(prof, lab=LAB, engine='kathara')
        assert host.name == 'b' and reservation.cost == pytest.approx(KATHARA_COST)
        # a host named: judged the same way
        pool = self.pool(b=engine_host(['podman', 'kathara'], [('b0', 'podman')]))
        with pytest.raises(PoolError) as e:
            pool.pick(prof, host='b', lab=LAB)
        assert 'not enough free memory' in e.value.message
        assert pool.pick(prof, host='b', lab=LAB, engine='kathara')[0].name == 'b'

    def test_a_lab_that_accepts_one_engine_on_a_host_whose_default_is_the_other(self):
        pool = self.pool(b=engine_host(['podman', 'kathara'], [('b0', 'podman')]))
        pool._lab_engines[LAB] = ('kathara',)
        assert pool._engine_on('b', ('kathara',), None) == 'kathara' and pool._engine_on('b', None, None) == 'podman'
        host, reservation = pool.pick(lab=LAB)
        assert host.name == 'b' and reservation.cost == pytest.approx(KATHARA_COST)

    def test_a_host_that_tells_no_engine_is_judged_by_the_cost_of_the_lab(self):
        """An older agent."""
        pool = self.pool(o=engine_host([], [], available=12000))
        assert pool._engine_on('o', None, None) is None
        assert pool.pick(lab=LAB)[1].cost == pool.costs.cost(LAB)

    def test_the_load_of_a_host_counts_each_project_with_its_engine(self):
        rows = [('k0', 'kathara'), ('k1', 'kathara'), ('p0', 'podman'), ('p1', 'podman'), ('o0', '')]
        pool = self.pool(b=engine_host(['podman', 'kathara'], rows, available=12000))
        # two at 0.1 core, two at 0.5, and one whose engine is not told: the cost of the lab (0.5)
        assert pool.load_of('b').cpu_used == pytest.approx(2 * 0.1 + 2 * 0.5 + 0.5)

    def test_the_reference_project_is_the_mean_of_what_runs(self):
        pool = self.pool(b=engine_host(['podman', 'kathara'], [('k0', 'kathara'), ('p0', 'podman')], available=12000))
        assert pool.reference_cost() == pytest.approx(Cost((101.6 + 3001.6) / 2, 0.3))

    def test_counting_projects_is_unchanged(self):
        """The default mode: the costs are learned per engine and decide nothing."""
        pool = resources(('d', 'p'), capacity='projects')
        two_engines(pool.costs)
        pool.status.update(d=engine_host(['kathara'], [('d0', 'kathara')]), p=engine_host(['podman']))
        assert pool.pick(lab=LAB)[0].name == 'p'                # the emptier host, whatever the lab costs there


# ---------------------------------------------------------------------------------------------
# the virtual machine of a host (the kathara-kvm engine)
# ---------------------------------------------------------------------------------------------

KVM = 'kathara-kvm'
NFS = 'sre/nfs.py'                      # a lab Podman cannot run: measured at 600 MiB and 0.2 core in the machine
NFS_COST = Cost(601.6, 0.2)


class TestVirtualMachineFigures:
    """The memory of a host its virtual machine may still take, and what the machine has left."""

    def test_the_hold_of_a_guest_that_gives_memory_back(self):
        """What the machine holds is in the available memory of the host already: only the
        file cache its guest may fill again is set aside."""
        assert C.vm_hold(4000, 900.0, False, cache_mb=500) == 500.0
        assert C.vm_hold(4000, 900.0, True, cache_mb=500, reserve_mb=1000) == 500.0
        # never more than what the machine has left to take
        assert C.vm_hold(4000, 3800.0, False, cache_mb=500) == 200.0
        assert C.vm_hold(4000, 4100.0, False, cache_mb=500) == 0.0
        # down with a project being started in it: what the guest takes for itself, and its cache
        assert C.vm_hold(4000, None, True, cache_mb=500, reserve_mb=1000) == 1500.0
        assert C.vm_hold(1200, None, True, cache_mb=500, reserve_mb=1000) == 1200.0     # a small machine: all of it
        assert C.vm_hold(4000, None, False, cache_mb=500, reserve_mb=1000) == 0.0
        assert C.vm_hold(None, None, True, cache_mb=500, reserve_mb=1000) == 0.0

    @pytest.mark.parametrize('cache', [None, 0])
    def test_a_guest_that_keeps_its_cache_holds_everything(self, cache):
        """No cache told (an agent older than the key) or 0: the rule of before."""
        assert C.vm_hold(4000, 900.0, False, cache_mb=cache, reserve_mb=1000) == 3100.0
        assert C.vm_hold(4000, None, True, cache_mb=cache, reserve_mb=1000) == 4000.0
        assert C.vm_hold(4000, None, False, cache_mb=cache, reserve_mb=1000) == 0.0

    def test_the_hold(self):
        # running: the rest of what it may take, whatever its projects use now
        assert C.vm_hold(4000, 900.0, False) == 3100.0 and C.vm_hold(4000, 900.0, True) == 3100.0
        assert C.vm_hold(4000, 4100.0, False) == 0.0            # QEMU's own memory above the ceiling
        # down: all of it once a project is being started there, nothing otherwise
        assert C.vm_hold(4000, None, True) == 4000.0 and C.vm_hold(4000, None, False) == 0.0
        # a host without such a machine
        assert C.vm_hold(None, None, True) == 0.0 and C.vm_hold(0, 500.0, True) == 0.0

    def test_what_the_machine_has_left(self):
        assert C.vm_free(4000, 500, 1200.0, 600.0) == 1700.0
        assert C.vm_free(2000, 500, 1800.0, 0.0) == -300.0      # over it: said as it is
        assert C.vm_free(None, 500, 0.0, 0.0) is None and C.vm_free(0, 500, 0.0, 0.0) is None

    def test_the_hold_is_not_free_memory_of_the_host(self):
        values = dict(cpus=8, mem_total_mb=16000, mem_available_mb=12000, cpu_busy=0.5, committed_cpu=2.0,
                      in_flight=[], reserve_mb=1000, cpu_target=0.75)
        plain, held = host_load(**values), host_load(**values, hold_mb=3100.0)
        assert (plain.mem_free_mb, held.mem_free_mb) == (11000.0, 7900.0)
        assert held.mem_capacity_mb == plain.mem_capacity_mb and held.cpu_used == plain.cpu_used
        assert held.fill > plain.fill
        assert host_load(**values, hold_mb=20000.0).mem_free_mb == 0.0

    def test_the_status_of_an_agent(self):
        base = {'cpus': 8, 'mem_total_mb': 16000, 'mem_available_mb': 12000}
        st = status_from_json({**base, 'vm_mem_mb': 4096, 'vm_used_mb': 950.5})
        assert (st.vm_mem_mb, st.vm_used_mb) == (4096, 950.5)
        st = status_from_json({**base, 'vm_mem_mb': 4096, 'vm_used_mb': None})      # the machine is down
        assert (st.vm_mem_mb, st.vm_used_mb) == (4096, None)
        st = status_from_json(base)                                                # no machine, or an older agent
        assert (st.vm_mem_mb, st.vm_used_mb) == (None, None)
        # the file cache its guest keeps before giving memory back to the host
        st = status_from_json({**base, 'vm_mem_mb': 4096, 'vm_used_mb': 950.5, 'vm_cache_mb': 512})
        assert (st.vm_mem_mb, st.vm_used_mb, st.vm_cache_mb) == (4096, 950.5, 512)
        assert status_from_json({**base, 'vm_mem_mb': 4096, 'vm_cache_mb': 0}).vm_cache_mb is None      # it keeps it all
        assert status_from_json({**base, 'vm_mem_mb': 4096}).vm_cache_mb is None                        # an older agent

    @pytest.mark.parametrize('told, kept', [
        ({'vm_mem_mb': 4096, 'vm_cache_mb': 10 ** 9}, 4096),                    # never more than the machine
        ({'vm_mem_mb': 10 ** 9, 'vm_cache_mb': 10 ** 9}, 16000),                # ... which is never more than the host
        ({'vm_mem_mb': 4096, 'vm_cache_mb': -512}, None),
        ({'vm_mem_mb': 4096, 'vm_cache_mb': '512'}, None),
        ({'vm_mem_mb': 4096, 'vm_cache_mb': True}, None),
        ({'vm_mem_mb': 4096, 'vm_cache_mb': float('nan')}, None),
        ({'vm_mem_mb': 4096, 'vm_cache_mb': [512]}, None),
        ({'vm_cache_mb': 512}, None),                                           # no machine: no cache
        ({'vm_mem_mb': 0, 'vm_cache_mb': 512}, None),
    ])
    def test_the_cache_a_broken_or_hostile_agent_sends(self, told, kept):
        """A figure that is none: the guest is taken to keep its cache, the cautious side (the
        machine then counts for all it may take)."""
        st = status_from_json({'cpus': 8, 'mem_total_mb': 16000, 'mem_available_mb': 12000, **told})
        assert st.vm_cache_mb == kept

    @pytest.mark.parametrize('told, kept', [
        ({'vm_mem_mb': 10 ** 9, 'vm_used_mb': 50000}, (16000, 16000.0)),        # never more than the host
        ({'vm_mem_mb': 4096, 'vm_used_mb': 10 ** 12}, (4096, None)),            # no figure at all
        ({'vm_mem_mb': '4096', 'vm_used_mb': 900}, (None, None)),               # no machine: nothing is held
        ({'vm_mem_mb': True, 'vm_used_mb': 900}, (None, None)),
        ({'vm_mem_mb': 0, 'vm_used_mb': 900}, (None, None)),
        ({'vm_mem_mb': -4096}, (None, None)),
        ({'vm_mem_mb': 4096, 'vm_used_mb': 'much'}, (4096, None)),
        ({'vm_mem_mb': 4096, 'vm_used_mb': -5}, (4096, None)),
        ({'vm_mem_mb': 4096, 'vm_used_mb': float('nan')}, (4096, None)),
        ({'vm_used_mb': 900}, (None, None)),
    ])
    def test_figures_a_broken_or_hostile_agent_sends(self, told, kept):
        st = status_from_json({'cpus': 8, 'mem_total_mb': 16000, 'mem_available_mb': 12000, **told})
        assert (st.vm_mem_mb, st.vm_used_mb) == kept


def vm_host(rows=(), *, available=12000, vm_mem=4000, vm_used=None, **more):
    """The status of a host of 8 processors and 16 GiB whose projects run with Podman or, for the
    labs Podman cannot run, in a virtual machine that may take *vm_mem* MiB and holds *vm_used*
    of the host now (``None``: it is down).  *rows*: ``(name, engine, lab)`` of its projects."""
    usage_rows = [Usage(name=name, lab=lab, containers=3, mem_mb=None, cpu=None, settled=False, engine=engine)
                  for name, engine, lab in rows]
    return HostStatus(reachable=True, projects=len(usage_rows), cpus=8, mem_total_mb=16000, mem_available_mb=available,
                      cpu_busy=0.0, usage=usage_rows, engines=['podman', KVM], default_engine='podman',
                      vm_mem_mb=vm_mem, vm_used_mb=vm_used, **more)


class TestVirtualMachinePlacement:
    """With ``capacity = "resources"``, on a host that runs some labs in a virtual machine whose
    guest keeps its file cache (`vm_cache_mb` not told, or 0): the machine counts on the host
    for all the memory it may take, as long as it runs or is being started; its projects are
    counted in it, and no more is placed there than it holds."""

    PODMAN_ROW = ('p0', 'podman', LIGHT)

    @staticmethod
    def pool(names=('a',), **statuses):
        """1000 MiB kept free on a host, half of its processors for the projects, 500 MiB of a
        virtual machine for its guest; the lab of the machine measured there (``NFS_COST``) and
        only accepted by that engine among those of the hosts."""
        pool = resources(tuple(statuses) or names, vm_memory_reserve_mb=500)
        pool.costs.declare([{'name': NFS, 'weight': 20}])
        pool.costs.observe([ran(f'v{i}', KVM, lab=NFS, mem=600 + i, cpu=0.2) for i in range(3)], 1000)
        pool._lab_engines[NFS] = ('kathara', KVM)
        pool.status.update(statuses)
        assert pool.costs.cost(NFS, KVM) == pytest.approx(NFS_COST)
        return pool

    # -- what the machine costs its host ---------------------------------------------------------

    def test_a_running_machine_counts_for_all_it_may_take(self):
        pool = self.pool(a=vm_host([('v0', KVM, NFS)], vm_used=900.0), b=vm_host([self.PODMAN_ROW], vm_mem=None))
        assert pool.vm_hold_of('a') == 3100.0 and pool.vm_hold_of('b') == 0.0
        # 12000 available, 1000 kept free: 11000 without a machine, 3100 less with one
        assert (pool.load_of('a').mem_free_mb, pool.load_of('b').mem_free_mb) == (7900.0, 11000.0)

    def test_a_machine_that_is_down_counts_for_nothing(self):
        pool = self.pool(a=vm_host([self.PODMAN_ROW]))
        assert pool.vm_hold_of('a') == 0.0 and pool.load_of('a').mem_free_mb == 11000.0
        assert not pool.vm_held('a')

    def test_the_projects_of_the_machine_still_take_processors_of_the_host(self):
        pool = self.pool(a=vm_host([('v0', KVM, NFS), ('v1', KVM, NFS), self.PODMAN_ROW], vm_used=1500.0))
        assert pool.load_of('a').cpu_used == pytest.approx(0.2 + 0.2 + 0.05)

    # -- a project that would run in the machine -------------------------------------------------

    def test_the_project_that_starts_the_machine_needs_all_of_it_on_the_host(self):
        """The machine is down: the lab itself is 600 MiB, and the host must have the 4000 the
        machine may end up taking."""
        pool = self.pool(a=vm_host([self.PODMAN_ROW], available=4900))         # 3900 left: not enough
        with pytest.raises(PoolError) as e:
            pool.pick(lab=NFS)
        # as any lab without room: nothing of engines nor of a machine is said to a student
        assert e.value.status == 503 and e.value.message == 'no host available for a new project'
        assert pool.pick(lab=LIGHT)[0].name == 'a'                              # a project of Podman fits
        pool = self.pool(a=vm_host([self.PODMAN_ROW], available=5100))         # 4100 left
        host, reservation = pool.pick(lab=NFS)
        assert host.name == 'a' and (reservation.engine, reservation.cost) == (KVM, pytest.approx(NFS_COST))

    def test_while_it_starts_the_whole_machine_is_held_once(self):
        """The start in flight: the machine is counted on the host (all of it, the lab itself
        being inside), and the next project of Podman sees it."""
        pool = self.pool(a=vm_host([self.PODMAN_ROW], available=5100))
        pool.pick(lab=NFS)
        assert pool.vm_held('a') and pool.vm_hold_of('a') == 4000.0
        assert pool.load_of('a').mem_free_mb == pytest.approx(100.0)            # 5100 - 1000 - 4000, not - 600 more
        assert pool.load_of('a').cpu_used == pytest.approx(0.05 + 0.2)
        assert pool.vm_free_of('a') == pytest.approx(4000 - 500 - 601.6)
        assert pool.pick(lab=LIGHT)[0].name == 'a'                              # 80 MiB: it fits in the 100 left
        with pytest.raises(PoolError):
            pool.pick(lab=LIGHT)                                                # 20 left
        # a second project of the machine needs nothing more of the host
        assert pool.pick(lab=NFS)[1].engine == KVM
        assert pool.vm_hold_of('a') == 4000.0 and pool.vm_free_of('a') == pytest.approx(4000 - 500 - 2 * 601.6)

    def test_in_a_machine_that_runs_a_project_costs_the_host_no_memory(self):
        """The host has 50 MiB left once the rest of the machine is set aside: a project of
        Podman does not fit, one more project in the machine does (it has 2300 MiB left)."""
        pool = self.pool(a=vm_host([('v0', KVM, NFS), self.PODMAN_ROW], available=3550, vm_used=1500.0))
        assert pool.load_of('a').mem_free_mb == pytest.approx(50.0)
        with pytest.raises(PoolError):
            pool.pick(lab=LIGHT)
        host, reservation = pool.pick(lab=NFS)
        assert host.name == 'a' and reservation.engine == KVM
        assert pool.load_of('a').mem_free_mb == pytest.approx(50.0)             # the start in flight took none of it

    def test_the_processors_of_the_host_are_still_needed(self):
        prof = Identity(login='prof', role=ROLE_INSTRUCTOR)
        rows = [('v0', KVM, NFS)] + [(f'h{i}', 'podman', HEAVY) for i in range(4)]     # 4.2 of the 4 cores
        pool = self.pool(a=vm_host(rows, vm_used=1500.0))
        with pytest.raises(PoolError) as e:
            pool.pick(prof, host='a', lab=NFS)
        assert e.value.message == 'the host a has not enough free processor time'

    # -- a machine that is full -------------------------------------------------------------------

    def test_a_machine_that_is_full_takes_no_more(self):
        """2000 MiB, 500 of them the guest's: two projects of 600 hold, not a third, whatever
        the memory of the host.  The lab goes to a host whose machine has room."""
        two = [('v0', KVM, NFS), ('v1', KVM, NFS)]
        pool = self.pool(a=vm_host(two, vm_mem=2000, vm_used=1400.0))
        assert pool.vm_free_of('a') == pytest.approx(1500 - 2 * 601.6) and pool.load_of('a').mem_free_mb > 10000
        with pytest.raises(PoolError) as e:
            pool.pick(lab=NFS)
        assert e.value.status == 503 and e.value.message == 'no host available for a new project'
        assert pool.pick(lab=LIGHT)[0].name == 'a'                              # the host itself has room
        pool = self.pool(a=vm_host(two, vm_mem=2000, vm_used=1400.0),
                         b=vm_host([('v2', KVM, NFS), self.PODMAN_ROW, ('p1', 'podman', LIGHT)], vm_mem=2000,
                                   vm_used=900.0))
        assert pool.pick(lab=NFS)[0].name == 'b'                                # the fuller host, whose machine has room

    def test_an_instructor_who_names_the_host_is_told(self):
        prof = Identity(login='prof', role=ROLE_INSTRUCTOR)
        pool = self.pool(a=vm_host([('v0', KVM, NFS), ('v1', KVM, NFS)], vm_mem=2000, vm_used=1400.0))
        with pytest.raises(PoolError) as e:
            pool.pick(prof, host='a', lab=NFS)
        assert e.value.status == 503 and e.value.message == 'the virtual machine of the host a is full'
        assert pool.pick(prof, host='a', lab=LIGHT)[1].placement == PLACEMENT_NAMED

    def test_the_starts_in_flight_count_in_the_machine(self):
        pool = self.pool(a=vm_host([self.PODMAN_ROW], vm_mem=2000))
        assert pool.pick(lab=NFS)[0].name == 'a' and pool.pick(lab=NFS)[0].name == 'a'
        assert pool.vm_free_of('a') == pytest.approx(1500 - 2 * 601.6)
        with pytest.raises(PoolError):
            pool.pick(lab=NFS)
        assert pool.vm_hold_of('a') == 2000.0                                   # held once, for the three

    def test_a_machine_without_project_always_takes_one(self):
        """A lab larger than what the machine has: it still starts somewhere, as a lab larger
        than every host does."""
        pool = self.pool(a=vm_host([self.PODMAN_ROW], vm_mem=1000))             # 500 for projects, the lab is 600
        assert pool.vm_free_of('a') == 500.0
        assert pool.pick(lab=NFS)[0].name == 'a'
        with pytest.raises(PoolError):
            pool.pick(lab=NFS)

    def test_a_host_without_project_always_takes_one(self):
        pool = self.pool(a=vm_host(available=1500))                             # 500 left, the machine may take 4000
        assert pool.pick(lab=NFS)[0].name == 'a'

    # -- what does not change ---------------------------------------------------------------------

    def test_a_project_of_another_engine_is_judged_as_before(self):
        """Podman on the host of a machine that is down: its memory and its processors, nothing
        of the machine."""
        pool = self.pool(a=vm_host([self.PODMAN_ROW], available=1070))
        assert pool.load_of('a').mem_free_mb == 70.0
        with pytest.raises(PoolError):
            pool.pick(lab=LIGHT)
        pool = self.pool(a=vm_host([self.PODMAN_ROW], available=1090))
        host, reservation = pool.pick(lab=LIGHT)
        assert (reservation.engine, reservation.cost) == ('podman', Cost(80.0, 0.05))
        assert pool.load_of('a').mem_free_mb == 10.0                            # its start in flight: 80 of the host

    def test_an_agent_that_tells_of_no_machine(self):
        """Older than the figures of the machine: the lab is counted in the memory of the host,
        as every lab was."""
        pool = self.pool(a=vm_host([self.PODMAN_ROW], available=1500, vm_mem=None))
        assert pool.vm_free_of('a') is None and pool.vm_room('a') is None
        with pytest.raises(PoolError):
            pool.pick(lab=NFS)                                                  # 500 left, the lab is 600
        pool = self.pool(a=vm_host([self.PODMAN_ROW], available=1700, vm_mem=None))
        assert pool.pick(lab=NFS)[1].engine == KVM
        assert pool.load_of('a').mem_free_mb == pytest.approx(700 - 601.6)

    def test_counting_projects_is_unchanged(self):
        """The default mode: a machine that is full decides nothing, and no room is told."""
        pool = resources(('a',), capacity='projects', vm_memory_reserve_mb=500)
        pool._lab_engines[NFS] = ('kathara', KVM)
        pool.status['a'] = vm_host([('v0', KVM, NFS)] * 1 + [('v1', KVM, NFS), ('v2', KVM, NFS)], vm_mem=1000,
                                   vm_used=900.0, available=1100)
        assert pool.pick(lab=NFS)[0].name == 'a'
        assert pool.vm_room('a') is None and pool._resources('a') is None

    # -- what is shown ----------------------------------------------------------------------------

    def test_the_room_of_a_machine(self):
        """Counted in projects like those running in the machines of the pool (the default cost
        without any), one at least for a machine without project."""
        pool = self.pool(a=vm_host([('v0', KVM, NFS)], vm_used=900.0), b=vm_host([self.PODMAN_ROW]),
                         c=vm_host([self.PODMAN_ROW], vm_mem=None))
        assert pool.vm_reference_cost() == pytest.approx(NFS_COST)
        assert (pool.vm_room('a'), pool.vm_room('b'), pool.vm_room('c')) == (4, 5, None)   # 2898 and 3500 MiB by 601.6
        empty = self.pool(a=vm_host([self.PODMAN_ROW], vm_mem=600))
        assert empty.vm_reference_cost() == empty.costs.default and empty.vm_room('a') == 1

    def test_the_rows_of_the_pool_and_the_status_of_the_manager(self):
        pool = self.pool(a=vm_host([('v0', KVM, NFS), ('v1', KVM, NFS)], vm_mem=2000, vm_used=1400.0),
                         b=vm_host([('v2', KVM, NFS)], vm_used=900.0), c=vm_host([self.PODMAN_ROW], vm_mem=None))
        rows = {row['name']: row for row in pool.summary()}
        assert [(rows[n]['vm_mem_mb'], rows[n]['vm_used_mb'], rows[n]['vm_free_mb'], rows[n]['vm_room']) for n in 'abc'] \
            == [(2000, 1400.0, 297, 0), (4000, 900.0, 2898, 4), (None, None, None, None)]
        status = PoolManager(pool, PoolConfig(spare_projects=0, min_hosts_up=0)).status()
        assert status['vm_full'] == ['a'] and status['vm_memory_reserve_mb'] == 500
        json.dumps(status), json.dumps(pool.summary())


class TestVirtualMachineThatGivesMemoryBack:
    """With ``capacity = "resources"``, a virtual machine whose guest gives back the memory it
    no longer uses (`vm_cache_mb`: the file cache it keeps): the machine counts on its host for
    what it holds plus that cache, and one more project in it takes its own memory of the host.
    What the machine itself holds for projects is counted as for any machine."""

    PODMAN_ROW = TestVirtualMachinePlacement.PODMAN_ROW
    CACHE = 400

    @staticmethod
    def pool(**statuses):
        """As ``TestVirtualMachinePlacement.pool``: 1000 MiB kept free on a host, 500 MiB of a
        machine for its guest, the lab of the machine measured at 601.6 MiB."""
        return TestVirtualMachinePlacement.pool(**statuses)

    def host(self, rows=(), **more):
        return vm_host(rows, vm_cache_mb=self.CACHE, **more)

    # -- what the machine costs its host ---------------------------------------------------------

    def test_a_running_machine_counts_for_what_it_holds(self):
        """12000 available (what the machine holds is not in it), 1000 kept free: 400 less for
        the cache the guest may fill again, where the machine of a guest that keeps its cache
        takes 3100 more."""
        pool = self.pool(a=self.host([('v0', KVM, NFS)], vm_used=900.0), b=vm_host([('v0', KVM, NFS)], vm_used=900.0))
        assert (pool.vm_hold_of('a'), pool.vm_hold_of('b')) == (400.0, 3100.0)
        assert (pool.load_of('a').mem_free_mb, pool.load_of('b').mem_free_mb) == (10600.0, 7900.0)

    def test_never_more_than_the_machine_may_still_take(self):
        pool = self.pool(a=self.host([('v0', KVM, NFS)], vm_mem=2000, vm_used=1900.0))
        assert pool.vm_hold_of('a') == 100.0

    def test_a_machine_that_is_down_counts_for_nothing(self):
        pool = self.pool(a=self.host([self.PODMAN_ROW]))
        assert pool.vm_hold_of('a') == 0.0 and pool.load_of('a').mem_free_mb == 11000.0

    # -- a project that would run in the machine -------------------------------------------------

    def test_the_project_that_starts_the_machine_needs_the_guest_and_itself(self):
        """The machine is down: the host must have the 500 MiB the guest takes for itself, its
        400 of cache and the 601.6 of the lab, not the 4000 the machine may take at most."""
        pool = self.pool(a=self.host([self.PODMAN_ROW], available=2500))            # 1500 left: not enough
        assert pool.vm_takes_of_the_host('a', 601.6) == pytest.approx(1501.6)
        with pytest.raises(PoolError) as e:
            pool.pick(lab=NFS)
        assert e.value.status == 503 and e.value.message == 'no host available for a new project'
        pool = self.pool(a=self.host([self.PODMAN_ROW], available=2510))            # 1510 left
        host, reservation = pool.pick(lab=NFS)
        assert host.name == 'a' and (reservation.engine, reservation.cost) == (KVM, pytest.approx(NFS_COST))
        # a guest that keeps its cache needs the whole machine there
        with pytest.raises(PoolError):
            self.pool(a=vm_host([self.PODMAN_ROW], available=2510)).pick(lab=NFS)

    def test_never_more_than_the_machine(self):
        """A machine of 1000 MiB cannot take 1501.6 of its host."""
        pool = self.pool(a=self.host([self.PODMAN_ROW], vm_mem=1000))
        assert pool.vm_takes_of_the_host('a', 601.6) == 1000.0

    def test_while_it_starts_the_guest_and_the_project_are_counted(self):
        pool = self.pool(a=self.host([self.PODMAN_ROW], available=2600))
        pool.pick(lab=NFS)
        assert pool.vm_held('a') and pool.vm_hold_of('a') == 900.0                   # the guest and its cache
        assert pool.load_of('a').mem_free_mb == pytest.approx(2600 - 1000 - 900 - 601.6)    # 98.4
        assert pool.pick(lab=LIGHT)[0].name == 'a'                                  # 80 MiB: it fits
        with pytest.raises(PoolError):
            pool.pick(lab=LIGHT)                                                    # 18.4 left
        # a second project of the machine: the guest is counted already, its own memory is not there
        assert pool.vm_takes_of_the_host('a', 601.6) == pytest.approx(601.6)
        with pytest.raises(PoolError):
            pool.pick(lab=NFS)

    def test_one_more_project_in_a_running_machine_takes_memory_of_the_host(self):
        """The machine has room for it (2898 MiB), the host must have it too: the machine
        grows by what the project uses."""
        pool = self.pool(a=self.host([('v0', KVM, NFS), self.PODMAN_ROW], available=1900, vm_used=1500.0))
        assert pool.load_of('a').mem_free_mb == pytest.approx(500.0)                # 1900 - 1000 - the cache
        assert pool.vm_free_of('a') == pytest.approx(4000 - 500 - 601.6)
        with pytest.raises(PoolError):
            pool.pick(lab=NFS)                                                      # 601.6 of the host
        assert pool.pick(lab=LIGHT)[0].name == 'a'
        pool = self.pool(a=self.host([('v0', KVM, NFS), self.PODMAN_ROW], available=2110, vm_used=1500.0))
        host, reservation = pool.pick(lab=NFS)
        assert host.name == 'a' and reservation.engine == KVM
        assert pool.load_of('a').mem_free_mb == pytest.approx(710 - 601.6)          # its start in flight counts

    def test_an_instructor_who_names_the_host_is_told_which_is_short(self):
        prof = Identity(login='prof', role=ROLE_INSTRUCTOR)
        pool = self.pool(a=self.host([('v0', KVM, NFS), self.PODMAN_ROW], available=1900, vm_used=1500.0))
        with pytest.raises(PoolError) as e:
            pool.pick(prof, host='a', lab=NFS)
        assert e.value.status == 503 and e.value.message == 'the host a has not enough free memory'

    # -- what does not change with the cache -----------------------------------------------------

    def test_a_machine_that_is_full_takes_no_more(self):
        """What the machine has left is counted as before: 2000 MiB, 500 of them the guest's,
        two projects of 600 hold and not a third, whatever the memory of the host."""
        prof = Identity(login='prof', role=ROLE_INSTRUCTOR)
        pool = self.pool(a=self.host([('v0', KVM, NFS), ('v1', KVM, NFS)], vm_mem=2000, vm_used=1400.0))
        assert pool.vm_free_of('a') == pytest.approx(1500 - 2 * 601.6) and pool.load_of('a').mem_free_mb > 10000
        with pytest.raises(PoolError) as e:
            pool.pick(prof, host='a', lab=NFS)
        assert e.value.message == 'the virtual machine of the host a is full'
        assert pool.vm_room('a') == 0

    def test_a_machine_without_project_always_takes_one(self):
        pool = self.pool(a=self.host([self.PODMAN_ROW], vm_mem=1000))               # 500 for projects, the lab is 600
        assert pool.pick(lab=NFS)[0].name == 'a'

    def test_a_host_without_project_always_takes_one(self):
        pool = self.pool(a=self.host(available=1200))                               # 200 left
        assert pool.pick(lab=NFS)[0].name == 'a'

    def test_the_processors_are_counted_as_before(self):
        pool = self.pool(a=self.host([('v0', KVM, NFS), ('v1', KVM, NFS), self.PODMAN_ROW], vm_used=1500.0))
        assert pool.load_of('a').cpu_used == pytest.approx(0.2 + 0.2 + 0.05)

    def test_counting_projects_is_unchanged(self):
        pool = resources(('a',), capacity='projects', vm_memory_reserve_mb=500)
        pool._lab_engines[NFS] = ('kathara', KVM)
        pool.status['a'] = self.host([('v0', KVM, NFS), ('v1', KVM, NFS), ('v2', KVM, NFS)], vm_mem=1000,
                                     vm_used=900.0, available=1100)
        assert pool.pick(lab=NFS)[0].name == 'a'
        assert pool.vm_room('a') is None and pool._resources('a') is None

    def test_the_rows_of_the_pool(self):
        pool = self.pool(a=self.host([('v0', KVM, NFS)], vm_used=900.0), b=vm_host([('v2', KVM, NFS)], vm_used=900.0))
        rows = {row['name']: row for row in pool.summary()}
        assert (rows['a']['vm_cache_mb'], rows['b']['vm_cache_mb']) == (400, None)
        assert rows['a']['vm_free_mb'] == rows['b']['vm_free_mb'] == 2898
        assert rows['a']['fill'] < rows['b']['fill']                # the host of the machine that gives back is less full
        json.dumps(pool.summary())


class TestAnEngineWhoseContainersCostMore:
    """In the virtual machine of the kathara-kvm engine a container costs its guest 9 MiB more
    than it holds.  The agent adds it to what it measures there; the book adds it to the cost of
    a lab for that engine as long as that cost comes from anything else: a declared weight, the
    projects of another engine.  Else the first class of a lab in the machine is counted too
    low."""
    VM = 'kathara-kvm'

    @staticmethod
    def book():
        return book(overhead={'kathara-kvm': 9.0})

    def test_a_declared_weight(self):
        """One machine weighs 1 at least: the weight bounds the containers."""
        b = self.book()
        b.declare([{'name': LAB, 'weight': 6}, {'name': 'sre/half.py', 'weight': 2.5}])
        assert b.resolve(LAB) == (Cost(96.0, 0.06), SOURCE_DECLARED)
        assert b.resolve(LAB, self.VM) == (Cost(96.0 + 6 * 9.0, 0.06), SOURCE_DECLARED)
        assert b.cost(LAB, 'podman') == Cost(96.0, 0.06)
        assert b.cost('sre/half.py', self.VM).mem_mb == pytest.approx(2.5 * 16 + 3 * 9.0)

    def test_measured_with_another_engine(self):
        """Three Podman projects of five containers: what they held, plus 9 MiB a container."""
        b = self.book()
        b.observe([ran(f'p{i}', 'podman', mem=100 + i, cpu=0.1, containers=5) for i in range(3)], 1000)
        assert b.cost(LAB, 'podman').mem_mb == pytest.approx(101.6)
        assert b.resolve(LAB, self.VM) == (pytest.approx(Cost(101.6 + 45.0, 0.1)), SOURCE_MEASURED)
        assert b.cost(LAB).mem_mb == pytest.approx(101.6)              # the lab, no engine named: as measured

    def test_measured_with_that_engine_nothing_is_added(self):
        """The agent counted it already."""
        b = self.book()
        b.declare([{'name': LAB, 'weight': 6}])
        b.observe([ran(f'v{i}', self.VM, mem=145 + i, cpu=0.1, containers=5) for i in range(3)], 1000)
        assert b.resolve(LAB, self.VM) == (pytest.approx(Cost(146.6, 0.1)), SOURCE_MEASURED)

    def test_one_project_measured_there_is_a_floor(self):
        """Too few to trust alone: the declared weight with its containers, never below what the
        project of the machine used (its own containers are in its figure)."""
        b = self.book()
        b.declare([{'name': LAB, 'weight': 6}])
        b.observe([ran('v0', self.VM, mem=300, cpu=0.1, containers=5)], 1000)
        assert b.cost(LAB, self.VM).mem_mb == 300.0
        b.observe([ran('v0', self.VM, mem=120, cpu=0.1, containers=5)], 1100)
        assert b.cost(LAB, self.VM).mem_mb == pytest.approx(300.0)     # a project keeps its maximum

    def test_both_engines_together_while_too_few_in_the_machine(self):
        """Two Podman projects and one of the machine: three samples, the Podman ones raised."""
        b = self.book()
        b.observe([ran('p0', 'podman', mem=100, cpu=0.1, containers=5), ran('p1', 'podman', mem=100, cpu=0.1, containers=5),
                   ran('v0', self.VM, mem=150, cpu=0.1, containers=5)], 1000)
        assert b.cost(LAB, self.VM).mem_mb == pytest.approx(148.0)     # 145, 145, 150: the 0.8 quantile
        assert b.cost(LAB, 'podman').mem_mb == pytest.approx(130.0)    # 100, 100, 150 as they are

    def test_a_lab_never_heard_of(self):
        assert self.book().resolve('sre/unknown.py', self.VM) == (Cost(512.0, 0.2), SOURCE_DEFAULT)

    def test_a_book_without_such_an_engine_is_unchanged(self):
        b = book()
        b.declare([{'name': LAB, 'weight': 6}])
        assert b.overhead == {} and b.cost(LAB, self.VM) == b.cost(LAB) == Cost(96.0, 0.06)

    def test_the_pool_counts_it_for_the_virtual_machine(self):
        """The first project of a lab nobody ran in the machine: its weight, and 9 MiB for each
        of the containers it may have."""
        from sreweb.agent.usage import VM_CONTAINER_OVERHEAD_MB
        pool = resources(('a',))
        assert VM_CONTAINER_OVERHEAD_MB == 9.0 and pool.costs.overhead == {'kathara-kvm': 9.0}
        pool.costs.declare([{'name': 'sre/new.py', 'weight': 6}])
        pool._lab_engines['sre/new.py'] = ('kathara', 'kathara-kvm')
        pool.status['a'] = vm_host([('p0', 'podman', LIGHT)], vm_cache_mb=400)
        host, reservation = pool.pick(lab='sre/new.py')
        assert (reservation.engine, reservation.cost) == ('kathara-kvm', Cost(6 * 16.0 + 6 * 9.0, 0.06))
        assert pool.vm_free_of('a') == pytest.approx(4000 - 1024 - 150.0)
