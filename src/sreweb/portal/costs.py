"""What a project of each lab costs a host, in memory and in processors: the figure the placement
sets aside for one more project of that lab (``Pool.pick`` with ``[pool] capacity =
"resources"``), and the load of a host counted in the same units.

The cost of a lab comes, in this order, from:

* what its projects really used (**measured**): the agents measure their running projects
  (``agent/usage.py``) and the book keeps, per lab, what its last ``MAX_SAMPLES`` projects used;
  from ``MIN_SAMPLES`` projects on, the cost is the ``QUANTILE`` of them (most projects of the
  lab need no more).  **Per container engine**: a project does not cost the same with Docker
  and with Podman, so each sample says which engine ran its project, and the cost of a lab on
  an engine is measured on the projects of that engine once ``MIN_SAMPLES`` of them ran;
  until then it is the cost of the lab, every engine together;
* the weight the lab declares (**declared**): ``sre make-titles`` stores it and the lab list
  carries it; one unit of weight stands for ``CostBook.unit`` (``[pool] weight_memory_mb`` /
  ``weight_cpu``).  With one or two projects measured, the larger of this and of what they used;
* a **default**, for a lab without weight that was never seen.

Pure: no aiohttp, no clock of its own (the callers give the time), like the plans of
``manager.py``."""
import math
from dataclasses import dataclass, field
from typing import NamedTuple


class Cost(NamedTuple):
    """What one project sets aside on a host."""
    mem_mb: float       # memory, MiB
    cpu: float          # processors, cores used on average


class Usage(NamedTuple):
    """One entry of the ``usage`` of a host status (``agent/usage.py``), coerced by the pool."""
    name: str                   # the running lab name of the project
    lab: str                    # its lab, in the form of the lab list (``lab_key``)
    containers: int | None      # None: not measured
    mem_mb: float | None
    cpu: float | None           # the mean since the project settled (None: not yet)
    settled: bool
    engine: str = ''            # the container engine that runs it ('': the agent does not tell)


class Sample(NamedTuple):
    """What one project of a lab used, as last measured."""
    mem_mb: float       # the most it was seen using
    cpu: float          # its mean since it settled
    containers: int
    at: float           # wall-clock time of the measure
    engine: str = ''    # the container engine that ran the project ('': not known)


SOURCE_MEASURED = 'measured'
SOURCE_DECLARED = 'declared'
SOURCE_DEFAULT = 'default'
#: The source of the row of one engine of a lab (``CostBook.rows``) while too few projects ran
#: with that engine: its cost is the one of the lab.
SOURCE_LAB = 'lab'

MIN_SAMPLES = 3         # the projects of a lab measured before their figures alone make its cost
MAX_SAMPLES = 40        # the projects kept per lab and engine: the last ones measured
QUANTILE = 0.8          # the cost of a measured lab: this share of its projects need no more
MAX_LABS = 1000         # the labs kept: the ones seen last (a debug project started by path is a lab of its own)
DEFAULT_MEMORY_MB = 512.0   # a lab without weight, never measured (``[pool] project_memory_mb`` when it is set)
DEFAULT_CPU = 0.2
#: The least a project costs: a cost of nothing would let a host take any number of them.
MIN_COST = Cost(16.0, 0.01)
#: The most a figure may say (a weight, a memory in MiB, a number of cores): beyond, it is no figure.
MAX_FIGURE = 1e7

#: The costs file (beside the state file of the pool): a cache, nothing set by hand.
COSTS_VERSION = 1
KEY_VERSION = 'version'
KEY_SAVED_AT = 'saved_at'
KEY_LABS = 'labs'
LAB_WEIGHT = 'weight'
LAB_SEEN = 'seen'
LAB_SAMPLES = 'samples'
SAMPLE_PROJECT = 'project'
SAMPLE_MEM = 'mem_mb'
SAMPLE_CPU = 'cpu'
SAMPLE_CONTAINERS = 'containers'
SAMPLE_AT = 'at'
SAMPLE_ENGINE = 'engine'
MAX_NAME = 300          # the longest lab or project name kept
MAX_ENGINE_NAME = 32    # the longest engine name kept (the pool only passes the names it knows)
MAX_ENGINES_IN_A_FILE = 4   # the samples read from a file per lab: MAX_SAMPLES times this at most


def is_engine_name(value) -> bool:
    """Whether *value*, read from the file of the book, has the shape of the name of a
    container engine: a word of letters, digits, `_` and `-` (`kathara-kvm`)."""
    return (isinstance(value, str) and 0 < len(value) <= MAX_ENGINE_NAME
            and value.replace('-', '_').isidentifier() and not value.startswith('-'))


def lab_key(name: str) -> str:
    """A lab name in the form of the lab list (``sre/dhcp.py``), from that form or from the one
    of a project (``sre@dhcp.py``): the key of a lab in the book."""
    return name.replace('@', '/')


def figure(value) -> float | None:
    """A finite number from 0 to ``MAX_FIGURE`` that is not a bool, else ``None``."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value) or value < 0 or value > MAX_FIGURE:
        return None
    return float(value)


def quantile(values, q: float) -> float:
    """The *q* quantile of *values* (not empty), interpolated between the two nearest ones."""
    ordered = sorted(values)
    position = q * (len(ordered) - 1)
    low = math.floor(position)
    high = min(low + 1, len(ordered) - 1)
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def at_least(cost: Cost, floor: Cost = MIN_COST) -> Cost:
    return Cost(max(cost.mem_mb, floor.mem_mb), max(cost.cpu, floor.cpu))


@dataclass
class LabRecord:
    """What the book knows of one lab."""
    weight: float | None = None                     # the weight it declares (None: none known)
    #: project name -> Sample, the one measured last at the end; of every engine together
    samples: dict = field(default_factory=dict)
    seen: float = 0.0                               # wall-clock time it was last declared or measured

    def of(self, engine: str) -> list:
        """The samples of the projects *engine* ran."""
        return [sample for sample in self.samples.values() if sample.engine == engine]


class CostBook:
    """The costs of the labs of a pool.  *default*: the cost of a lab without weight and never
    measured; *unit*: what one unit of weight stands for."""

    def __init__(self, *, default: Cost = Cost(DEFAULT_MEMORY_MB, DEFAULT_CPU), unit: Cost = Cost(5.0, 0.001),
                 overhead: dict | None = None):
        self.default = at_least(default)
        self.unit = unit
        #: ``{engine: MiB}``: what one container costs with that engine beyond what it holds
        #: itself (the virtual machine of the kathara-kvm engine: a helper process of Docker per
        #: container, which the agent adds to what it measures there).  Added here to the cost
        #: of a lab for that engine while it comes from anything else than projects that
        #: engine ran: the projects of another engine, or the declared weight.
        self.overhead = dict(overhead or {})
        self.labs: dict[str, LabRecord] = {}
        #: Something changed since the last ``to_json()``: the pool saves the file again.
        self.dirty = False
        self._resolved: dict[tuple, tuple] = {}     # (lab, engine) -> (Cost, source), until the lab changes

    # -- what feeds the book --------------------------------------------------------------------

    def _record(self, lab: str, at: float) -> LabRecord:
        record = self.labs.get(lab)
        if record is None:
            if len(self.labs) >= MAX_LABS:
                oldest = min(self.labs, key=lambda name: self.labs[name].seen)
                del self.labs[oldest]
                self._forget(oldest)
            record = self.labs[lab] = LabRecord()
        record.seen = max(record.seen, at)
        return record

    def _forget(self, lab: str):
        """The costs resolved for *lab*, whatever the engine, are to be computed again."""
        for key in [key for key in self._resolved if key[0] == lab]:
            del self._resolved[key]

    def declare(self, entries, at: float = 0.0):
        """The weights of a lab list (the ``lab`` entries of ``Pool.labs`` that have a
        ``weight``).  A list without weights (an older host, a lab tree whose ``titles.json``
        was not made again) erases nothing."""
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get('name'), str) or not entry['name']:
                continue
            weight = figure(entry.get(LAB_WEIGHT))
            if weight is None or len(entry['name']) > MAX_NAME:
                continue
            lab = lab_key(entry['name'])
            record = self._record(lab, at)
            if record.weight != weight:
                record.weight = weight
                self.dirty = True
                self._forget(lab)

    def observe(self, usage, at: float):
        """The ``usage`` of one host status (``Usage`` entries): every settled project with its
        figures is the newest sample of its lab — its memory the most it was seen using, its
        processors the mean it tells, and the engine that runs it.  At most ``MAX_SAMPLES`` are
        kept per engine: the many projects of one engine never push out the few of another."""
        for row in usage:
            if not row.settled or row.mem_mb is None or row.cpu is None:
                continue
            record = self._record(row.lab, at)
            known = record.samples.pop(row.name, None)
            sample = Sample(mem_mb=max(row.mem_mb, known.mem_mb) if known else row.mem_mb, cpu=row.cpu,
                            containers=row.containers or 0, at=at, engine=row.engine)
            record.samples[row.name] = sample           # the one measured last at the end
            same = [name for name, other in record.samples.items() if other.engine == sample.engine]
            for name in same[:max(0, len(same) - MAX_SAMPLES)]:
                del record.samples[name]
            if known is None or (known[:3], known.engine) != (sample[:3], sample.engine):
                self.dirty = True
                self._forget(row.lab)

    # -- what the book answers ------------------------------------------------------------------

    def resolve(self, lab: str | None, engine: str | None = None) -> tuple:
        """``(Cost, source)`` of one more project of *lab* (``None``, or a lab the book never
        heard of: the default) run by *engine*: measured on the projects of that engine once
        ``MIN_SAMPLES`` of them were, else (and without *engine*) the cost of the lab, every
        engine together."""
        if not lab:
            return self.default, SOURCE_DEFAULT
        lab = lab_key(lab)
        key = (lab, engine or '')
        found = self._resolved.get(key)
        if found is None:
            found = self._resolved[key] = self._resolve(self.labs.get(lab), engine or '')
        return found

    def _resolve(self, record: LabRecord | None, engine: str = '') -> tuple:
        if record is None:
            return self.default, SOURCE_DEFAULT
        if engine:
            own = record.of(engine)
            if len(own) >= MIN_SAMPLES:
                return at_least(Cost(quantile([s.mem_mb for s in own], QUANTILE),
                                     quantile([s.cpu for s in own], QUANTILE))), SOURCE_MEASURED
        samples = list(record.samples.values())     # too few with that engine: the lab as a whole
        # with an engine whose containers cost more than they hold, what was not measured with
        # it lacks that: added per container of a project another engine ran, and to a
        # declared weight for as many containers as the lab may have (a machine weighs 1 at
        # least: too much rather than too little, until three projects are measured)
        extra = self.overhead.get(engine, 0.0) if engine else 0.0

        def memory(sample: Sample) -> float:
            return sample.mem_mb + (extra * (sample.containers or 0) if sample.engine != engine else 0.0)
        if len(samples) >= MIN_SAMPLES:
            return at_least(Cost(quantile([memory(s) for s in samples], QUANTILE),
                                 quantile([s.cpu for s in samples], QUANTILE))), SOURCE_MEASURED
        if record.weight is not None:
            cost, source = Cost(record.weight * self.unit.mem_mb + extra * math.ceil(record.weight),
                                record.weight * self.unit.cpu), SOURCE_DECLARED
        else:
            cost, source = self.default, SOURCE_DEFAULT
        if samples:     # too few to trust alone: never below what they used
            cost = Cost(max(cost.mem_mb, max(memory(s) for s in samples)), max(cost.cpu, max(s.cpu for s in samples)))
        return at_least(cost), source

    def cost(self, lab: str | None, engine: str | None = None) -> Cost:
        return self.resolve(lab, engine)[0]

    def engines(self) -> list:
        """The engines the book has samples of, by name."""
        return sorted({sample.engine for record in self.labs.values() for sample in record.samples.values()
                       if sample.engine})

    def measured_unit(self) -> Cost | None:
        """What one unit of weight really stood for on this pool: over the labs that declare a
        weight and were measured, the sum of what a project of each used on average, by the sum
        of their weights.  A hint to set ``[pool] weight_memory_mb`` / ``weight_cpu`` with:
        nothing here feeds it back."""
        memory = processors = weights = 0.0
        for record in self.labs.values():
            if not record.weight or not record.samples:
                continue
            samples = record.samples.values()
            memory += sum(s.mem_mb for s in samples) / len(samples)
            processors += sum(s.cpu for s in samples) / len(samples)
            weights += record.weight
        return Cost(memory / weights, processors / weights) if weights else None

    def rows(self, titles: dict | None = None) -> list:
        """One row per lab of the book, by name: its declared weight, the containers its projects
        had (the most seen), its cost and where that comes from, the projects measured: the lab,
        every engine together.  Once the book has samples of two engines, each lab is followed by
        one row per engine it was measured with, which names it (``engine``): the projects
        measured with that engine and what one more would be counted for there (the source
        ``measured``, or ``lab`` while fewer than ``MIN_SAMPLES`` ran with it: the cost is then
        the one of the lab).  A pool with one engine has the rows it always had."""
        titles = titles or {}
        per_engine = len(self.engines()) > 1
        rows = []
        for lab in sorted(self.labs):
            record = self.labs[lab]
            cost, source = self.resolve(lab)
            rows.append({'lab': lab, 'title': titles.get(lab), 'weight': record.weight,
                         'containers': max((s.containers for s in record.samples.values()), default=None),
                         'mem_mb': round(cost.mem_mb, 1), 'cpu': round(cost.cpu, 3),
                         'samples': len(record.samples), 'source': source})
            if not per_engine:
                continue
            for engine in sorted({sample.engine for sample in record.samples.values() if sample.engine}):
                own = record.of(engine)
                cost = self.cost(lab, engine)
                rows.append({'lab': lab, 'engine': engine, 'title': titles.get(lab), 'weight': record.weight,
                             'containers': max(s.containers for s in own),
                             'mem_mb': round(cost.mem_mb, 1), 'cpu': round(cost.cpu, 3), 'samples': len(own),
                             'source': SOURCE_MEASURED if len(own) >= MIN_SAMPLES else SOURCE_LAB})
        return rows

    # -- the file -------------------------------------------------------------------------------

    def to_json(self, saved_at: float) -> dict:
        """The content of the costs file; the book is clean afterwards."""
        self.dirty = False
        return {KEY_VERSION: COSTS_VERSION, KEY_SAVED_AT: round(saved_at), KEY_LABS: {
            lab: {LAB_WEIGHT: record.weight, LAB_SEEN: round(record.seen), LAB_SAMPLES: [
                {SAMPLE_PROJECT: name, SAMPLE_MEM: round(s.mem_mb, 1), SAMPLE_CPU: round(s.cpu, 4),
                 SAMPLE_CONTAINERS: s.containers, SAMPLE_AT: round(s.at),
                 **({SAMPLE_ENGINE: s.engine} if s.engine else {})} for name, s in record.samples.items()]}
            for lab, record in self.labs.items()}}

    def load(self, data) -> bool:
        """Fill the book from the content of a costs file, whatever is not what ``to_json()``
        writes being left out (a file edited by hand, another version); false when *data* is no
        costs file at all (nothing is taken)."""
        if not isinstance(data, dict) or data.get(KEY_VERSION) != COSTS_VERSION or not isinstance(data.get(KEY_LABS), dict):
            return False
        for lab, entry in data[KEY_LABS].items():
            if not isinstance(lab, str) or not lab or len(lab) > MAX_NAME or not isinstance(entry, dict) \
                    or len(self.labs) >= MAX_LABS:
                continue
            record = LabRecord(weight=figure(entry.get(LAB_WEIGHT)), seen=figure(entry.get(LAB_SEEN)) or 0.0)
            samples = entry.get(LAB_SAMPLES)
            # a file holds at most MAX_SAMPLES per engine: those of a known engine, and those without
            for item in (samples if isinstance(samples, list) else [])[-MAX_SAMPLES * MAX_ENGINES_IN_A_FILE:]:
                if not isinstance(item, dict):
                    continue
                name, memory, processors = item.get(SAMPLE_PROJECT), figure(item.get(SAMPLE_MEM)), figure(item.get(SAMPLE_CPU))
                if not isinstance(name, str) or not name or len(name) > MAX_NAME or memory is None or processors is None:
                    continue
                engine = item.get(SAMPLE_ENGINE)    # none in a file of before: the sample counts for the lab alone
                engine = engine if is_engine_name(engine) else ''
                record.samples[name] = Sample(memory, processors, int(figure(item.get(SAMPLE_CONTAINERS)) or 0),
                                              figure(item.get(SAMPLE_AT)) or 0.0, engine)
            if record.weight is not None or record.samples:
                self.labs[lab_key(lab)] = record
        self._resolved.clear()
        self.dirty = False
        return True


class HostLoad(NamedTuple):
    """The load of a host in the units of the costs."""
    mem_free_mb: float      # what new projects may take: MemAvailable less the reserve and the starts in flight
    mem_capacity_mb: float  # its memory less the reserve
    cpu_used: float         # the cores its projects and the starts in flight are counted for
    cpu_capacity: float     # its processors by the share projects may use (``cpu_target``)

    def fits(self, cost: Cost) -> bool:
        """Whether one more project of that cost holds."""
        return self.mem_free_mb >= cost.mem_mb and self.cpu_used + cost.cpu <= self.cpu_capacity

    @property
    def fill(self) -> float:
        """How full the host is: the larger of its memory in use and of its processors counted,
        each as a share of its capacity (above 1 when it is over it)."""
        memory = 1.0 - min(self.mem_free_mb, self.mem_capacity_mb) / self.mem_capacity_mb
        return max(memory, self.cpu_used / self.cpu_capacity)

    def rooms(self, reference: Cost) -> tuple:
        """``(by its memory, by its processors)``: how many more projects of the cost
        *reference* the host holds."""
        return (int(self.mem_free_mb // reference.mem_mb),
                max(0, int((self.cpu_capacity - self.cpu_used) // reference.cpu)))


def host_capacity(*, cpus, mem_total_mb, reserve_mb: float, cpu_target: float) -> Cost | None:
    """What a whole host holds for projects, from the size its agent tells: its memory less
    the reserve, and its processors by the share projects may use (``cpu_target``) — the
    figures its ``total_usable_capacity`` is a percentage of.  ``None`` when the agent does
    not tell the size of its host."""
    if not cpus or not mem_total_mb:
        return None
    return Cost(max(0.0, mem_total_mb - reserve_mb), cpus * cpu_target)


def vm_hold(vm_mem_mb, vm_used_mb, starting: bool, cache_mb=None, reserve_mb: float = 0.0) -> float:
    """The memory of a host the virtual machine of its kathara-kvm engine may still take
    without one more project, in MiB: not free for anything else.  Nothing for a machine that is
    down, nor on a host without one (*vm_mem_mb*, the most it may take, ``None`` or 0).

    A machine whose guest gives memory back (*cache_mb*: the file cache it keeps, the rest going
    back to the host) holds what its projects and its system use, plus that cache.  While it
    runs (*vm_used_mb*: what it holds now, already missing from the available memory of the
    host), the cache it may fill again, never more than what it has left to take; while it is
    down and a project is being started in it (*starting*), what the guest takes for itself
    (*reserve_mb*) and its cache — the project counts apart, like any project being started.

    A machine whose guest keeps its cache (*cache_mb* ``None`` or 0, an agent older than the
    key) counts for the whole memory it may take as long as it runs, whatever its projects use:
    the cache ends up filling it, and the host only gets that back when the machine stops.  So
    the rest of that memory while it runs, the whole of it while it is being started."""
    if not vm_mem_mb:
        return 0.0
    if not cache_mb:
        if vm_used_mb is not None:
            return max(0.0, vm_mem_mb - vm_used_mb)
        return float(vm_mem_mb) if starting else 0.0
    if vm_used_mb is not None:
        return min(float(cache_mb), max(0.0, vm_mem_mb - vm_used_mb))
    return min(float(vm_mem_mb), reserve_mb + cache_mb) if starting else 0.0


def vm_free(vm_mem_mb, reserve_mb: float, committed_mb: float, in_flight_mb: float) -> float | None:
    """The memory left in the virtual machine of a host for one more project, in MiB: the most
    it may take less what the guest itself needs (*reserve_mb*: its kernel, its Docker daemon,
    what its machines must leave it), less what its projects are counted for (*committed_mb*:
    the sum of the costs of their labs with this engine — the agent adds to what their
    containers hold what each container costs the guest outside it — and not a reading of the
    guest, which the host cannot make) and the projects being started there (*in_flight_mb*).
    Below zero when the machine is over it; ``None`` on a host without such a machine."""
    if not vm_mem_mb:
        return None
    return vm_mem_mb - reserve_mb - committed_mb - in_flight_mb


def host_load(*, cpus, mem_total_mb, mem_available_mb, cpu_busy, committed_cpu: float, in_flight,
              reserve_mb: float, cpu_target: float, share: float = 1.0, hold_mb: float = 0.0) -> HostLoad | None:
    """The load of a host from its status: *cpus*, *mem_total_mb*, *mem_available_mb* and
    *cpu_busy* as its agent tells them, *committed_cpu* the sum of the costs of the labs of its
    projects, *in_flight* the costs of the projects being started there (their containers may
    not show in the readings yet).  The memory is the one the host really has left (it sees
    everything running there); the processors are what its projects are counted for, or what the
    host really burns when that is more (the Docker daemon, a runaway container).  *share*
    (``[[hosts]] total_usable_capacity`` as a fraction, 1 = the whole host): the host counts as
    a machine that share of its size — its memory less the reserve and its processors by
    ``cpu_target`` are both multiplied by it, and what is in use there counts against that,
    whoever uses it.  *hold_mb* (``vm_hold``): the memory the virtual machine of the host may
    still take without one more project, which is not free for anything else.  ``None`` when the agent
    does not tell the size of its host (older than these figures, unreachable): the host is
    judged by its number of projects."""
    whole = host_capacity(cpus=cpus, mem_total_mb=mem_total_mb, reserve_mb=reserve_mb, cpu_target=cpu_target)
    if whole is None or mem_available_mb is None:
        return None
    full = whole.mem_mb
    capacity = max(1.0, full * share)
    free = max(0.0, mem_available_mb - reserve_mb - full * (1.0 - share) - sum(c.mem_mb for c in in_flight) - hold_mb)
    used = max(committed_cpu, cpu_busy or 0.0) + sum(c.cpu for c in in_flight)
    return HostLoad(mem_free_mb=free, mem_capacity_mb=capacity, cpu_used=used,
                    cpu_capacity=max(MIN_COST.cpu, whole.cpu * share))
