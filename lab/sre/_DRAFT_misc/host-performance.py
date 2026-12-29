"""Host performance: which resource is short, who takes it, since when, and how to bound it.

Six machines without a network, one per part.  Each one is a small Debian 13 with a **kernel of its own** (User Mode Linux,
``lib/uml.py``, image ``storage13``): an ordinary machine reads the ``/proc`` of the host it runs on, so ``vmstat`` or ``free``
would show the load of the other students there, and it could neither swap nor bound a disk.  The students work in that guest,
as root, and may reboot it.

- ``triage``: three cases started on demand; in each, one service among five starves the others of one resource: processor,
  memory or disk (part 1);
- ``memory``: a timer that empties the page cache every minute, a service killed by the kernel because of another one, a swap
  area and ``vm.swappiness`` (part 2); a swap area kept compressed in memory (bonus);
- ``disk``: a service that writes little and waits for a slow disk, beside one that writes much to a fast one (part 3); a
  script that tells the resources under pressure and its timer (bonus);
- ``limits``: a shop and three noisy services to bound with systemd: processor, memory, writes (part 4); the same with two
  slices (bonus);
- ``history``: the records of sysstat for three past days, with one incident to find, then the collection (part 5);
- ``tickets``: three complaints, one cause each, drawn among five (part 6).

Points: part 1 = 15, part 2 = 20, part 3 = 16, part 4 = 18, part 5 = 14, part 6 = 18 (101), bonuses 6 (pressure), 4 (slices)
and 4 (compressed swap).

**The load is on demand**: the command ``load`` of a machine starts it, for ten minutes at most, so that a host with many
projects has nothing to do for them at rest.  **No grade needs it, and none depends on a measure**: the grading reads causes
found (typed) and settings, those in effect and those of the next boot.  The slow disks are slow by device-mapper's ``delay``:
whatever the host is, and nearly nothing is written on it.

Each instance draws (rule 16) the names of the services, of the disks and of the jobs, the order of the cases, the numbers of
processes, the priorities of the swap areas, every value to configure, the days, the time and the author of the incident of
part 5, the three tickets and their order.  Typed answers: the causes of parts 1, 2, 3 and 5.  No menu.

The states ``restart_part1`` to ``restart_part6``, which the students may apply, give one machine back as it was at the start.
``final`` (and one ``solve_...`` state per part and per bonus) applies the reference solution; every question ends with its
solution, shown to the instructor only.

Written in English first.
"""

import datetime
import random
import re
import secrets
from dataclasses import dataclass
from typing import Dict, List

import host_perf as perf
import uml
from program_check import cases_passed, check_cmd, parse_runs
from SRE import params
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from sysadmin import marked_cmd, norm, parse_marked, same

default_language = "en"
tr = make_tr(default_language)

title = tr("Why is this host slow? Processor, memory, disks, limits and history")
lab_version = "1.0"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 300
eval_before_exit = True
allow_save_restore = True
allow_user_states = True              # only "Start part N again" (restart_partN)

IMAGE = sre_docker_image("storage13")
MACHINES = ("triage", "memory", "disk", "limits", "history", "tickets")
# the disks of each machine: the letter of /dev/ubd<letter> and the size in MiB (files with holes)
DISKS = {
    "triage": {"b": 300, "c": 300, "d": 300},
    "memory": {"b": 300},
    "disk": {"b": 200, "c": 200},
    "limits": {"b": 200},
    "history": {"b": 100, "c": 100},
    "tickets": {"b": 200, "c": 300},
}
CPU, MEMORY, DISK = "cpu", "memory", "disk"
RESOURCES = (CPU, MEMORY, DISK)

# The names of the course (webapp, nightly, archive...) are in none of these lists, nor are words of the course
SERVICE_NAMES = (
    "indexer", "thumbnailer", "invoicer", "harvester", "geocoder", "translator", "resizer", "syncer", "crawler", "renderer",
    "scorer", "auditor", "importer", "tagger", "matcher", "classifier", "watermarker", "transcoder", "subtitler",
    "normalizer", "deduplicator", "forecaster", "estimator", "recommender", "spellchecker", "linkchecker", "anonymizer",
    "labeler", "splitter", "converter", "validator", "dispatcher", "enricher", "tokenizer", "summarizer", "ranker", "pricer",
    "stocktaker", "reconciler", "digester", "packager", "geotagger", "typesetter", "bookbinder", "ticketer")
DISK_NAMES = ("attic", "depot", "cellar", "harbor", "barn", "silo", "loft", "shed", "pantry", "quarry", "hangar", "annex",
              "locker", "granary")
JOB_NAMES = ("backup-mail", "backup-web", "purge-logs", "index-photos", "export-orders", "sync-mirror", "scan-files",
             "pack-videos", "rebuild-search", "compute-stats", "load-prices", "check-links", "merge-maps", "convert-scans")
CLEANER_NAMES = ("memory-boost", "free-ram", "ram-cleaner", "clean-memory", "memory-tuner")

EVENTS = "events"                        # the directory of the service of part 3
SHOP = "shop"
SHOP_DATA = "/srv/data"
CUSTOMERS = 40                          # the workers the shop of the ticket "tasks" needs
VICTIM_MB, CULPRIT_MB = 75, 95          # with 192 MiB for the machine, the kernel kills the larger one: the victim
HOLD_MB, CACHE_MB = 160, 170            # more than the machine has; all its programs then fit in one swap area
SWAP_MB = 240
JOB_LOG = "/var/log/jobs.log"
ALERT = "/usr/local/bin/pressure-alert"
PRESSURE_FILES = tuple(f"/proc/pressure/{name}" for name in ("cpu", "io", "memory"))
COLLECT, SYSSTAT = "sysstat-collect.timer", "sysstat.service"
INTERVALS = (3, 4, 6)                   # below ten, and wrong once the ten minutes of the package are added
MIB = perf.MIB

# the faults of part 6
QUOTA, CACHE, SYNC, FORKS, TASKS = "quota", "cache", "sync", "forks", "tasks"
FAULTS = (QUOTA, CACHE, SYNC, FORKS, TASKS)
GOOD_CACHE_MB, MAX_CACHE_MB = 32, 64
GOOD_INTERVAL, MIN_INTERVAL = 30, 5
LEFT_QUOTA = 10                         # percent
LEFT_TASKS = 12


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(kw_only=True, slots=True)
class Data(Data0):
    seed: str
    # part 1
    cases: List[str]                    # the resource that is short in case 1, 2, 3
    guilty: Dict[str, str]              # resource -> service
    case_services: Dict[str, List[str]]     # resource -> the services of its case
    spinning: int                       # processes that want the processor
    waiting: int                        # processes that wait for the disk
    triage_disks: List[str]             # the names of /dev/ubdb, /dev/ubdc, /dev/ubdd
    triage_delays: List[int]
    triage_priorities: List[int]        # of their swap areas
    triage_busy: int                    # the index of the disk of the case "disk"
    # part 2
    cleaner: str
    victim: str
    culprit: str
    memory_quiet: List[str]
    oom_adjust: int
    culprit_mb: int
    swappiness: int
    zram_mb: int
    # part 3
    disk_names: List[str]               # the names of /dev/ubdb, /dev/ubdc
    slow: int                           # the index of the slow one
    disk_delay: int
    writer: str
    copier: str
    disk_quiet: List[str]
    flush: int                          # seconds
    alert_threshold: int                # percent
    alert_minutes: int
    # part 4
    spinner: str
    reader: str
    saver: str
    quota: int                          # percent
    reader_mb: int
    write_mb: int                       # MB per second
    front_weight: int
    batch_weight: int
    batch_mb: int
    # part 5
    days: List[str]
    bad_day: int
    bad_start: int                      # minutes after midnight, a multiple of 10
    bad_minutes: int
    bad_disk: int                       # 1 = ubdb, 2 = ubdc
    bad_waiting: int
    peak_day: int                       # the processor busy, on another day
    peak_start: int
    jobs: List[str]                     # the first one is the cause
    collect_minutes: int
    # part 6
    tickets: List[str]                  # the faults of tickets 1, 2, 3
    ticket_services: Dict[str, str]     # fault -> service, for the five of them
    ticket_quiet: List[str]
    store_disk: str
    swap_disk: str
    ticket_delay: int

    @classmethod
    def generate(cls, today: datetime.date | None = None):
        rnd = random.SystemRandom()
        names = rnd.sample(SERVICE_NAMES, 31)
        take = lambda count: [names.pop() for _ in range(count)]
        disks = rnd.sample(DISK_NAMES, 7)
        guilty = dict(zip(RESOURCES, take(3)))
        shared = take(2)
        case_services = {}
        for resource in RESOURCES:
            case_services[resource] = rnd.sample([guilty[resource], *take(2), *shared], 5)
        spinning, waiting = rnd.sample(range(3, 8), 2)
        bad_day, peak_day = rnd.sample(range(3), 2)
        today = today or datetime.datetime.now(datetime.timezone.utc).date()
        return cls(
            seed=secrets.token_hex(8),
            cases=rnd.sample(RESOURCES, 3), guilty=guilty, case_services=case_services, spinning=spinning, waiting=waiting,
            triage_disks=disks[:3], triage_delays=[rnd.randrange(55, 81) for _ in range(3)],
            triage_priorities=rnd.sample((5, 10, 20), 3), triage_busy=rnd.randrange(3),
            cleaner=rnd.choice(CLEANER_NAMES), victim=take(1)[0], culprit=take(1)[0], memory_quiet=take(2),
            oom_adjust=rnd.choice((-600, -700, -800, -900)), culprit_mb=rnd.choice((60, 70, 80, 90)),
            swappiness=rnd.choice((10, 15, 25, 30)), zram_mb=rnd.choice((48, 64, 80, 96)),
            disk_names=disks[3:5], slow=rnd.randrange(2), disk_delay=rnd.randrange(60, 81), writer=take(1)[0],
            copier=take(1)[0], disk_quiet=take(3), flush=rnd.randrange(2, 7),
            alert_threshold=rnd.choice((20, 25, 30, 35, 40)), alert_minutes=rnd.choice((2, 3, 4, 5, 6)),
            spinner=take(1)[0], reader=take(1)[0], saver=take(1)[0], quota=rnd.choice((10, 15, 20, 25, 30)),
            reader_mb=rnd.choice((24, 32, 40, 48)), write_mb=rnd.randrange(1, 5),
            front_weight=rnd.choice((300, 400, 500)), batch_weight=rnd.choice((20, 30, 50)),
            batch_mb=rnd.choice((90, 100, 110, 120)),
            days=[(today - datetime.timedelta(days=back)).isoformat() for back in (3, 2, 1)],
            bad_day=bad_day, bad_start=10 * rnd.randrange(54, 97), bad_minutes=rnd.choice((40, 50, 60, 70)),
            bad_disk=rnd.randrange(1, 3), bad_waiting=rnd.randrange(4, 9), peak_day=peak_day,
            peak_start=10 * rnd.randrange(60, 97),
            jobs=rnd.sample(JOB_NAMES, 6), collect_minutes=rnd.choice(INTERVALS),
            tickets=rnd.sample(FAULTS, 3), ticket_services=dict(zip(FAULTS, take(5))), ticket_quiet=take(3),
            store_disk=disks[5], swap_disk=disks[6], ticket_delay=rnd.randrange(55, 81))

    # ----- part 1
    @property
    def swap_area(self) -> int:
        """The index of the disk whose swap area is used first."""
        return self.triage_priorities.index(max(self.triage_priorities))

    def case_of(self, resource: str) -> int:
        return self.cases.index(resource) + 1

    # ----- part 3
    @property
    def slow_name(self) -> str:
        return self.disk_names[self.slow]

    @property
    def fast_name(self) -> str:
        return self.disk_names[1 - self.slow]

    @property
    def new_directory(self) -> str:
        """Without the name of the service, which the students have to find."""
        return f"/srv/{self.fast_name}/{EVENTS}"

    # ----- part 5
    @property
    def bad_disk_name(self) -> str:
        return "ubdb" if self.bad_disk == 1 else "ubdc"


def clock(minutes: int, seconds: int = 0) -> str:
    return f"{minutes // 60:02d}:{minutes % 60:02d}:{seconds:02d}"


# ---------------------------------------------------------------------------
# The machines as they are given
# ---------------------------------------------------------------------------


def quiet(d, name: str, while_load: bool = False) -> dict:
    """A service without trouble, a little different from the others."""
    rnd = random.Random(f"{d.seed}/{name}")
    spec = {"work": "quiet", "cpu": rnd.choice((0.01, 0.02, 0.04)), "kb": rnd.choice((4, 16, 64)), "every": rnd.choice((1.0, 1.5, 2.0))}
    return {**spec, "while_load": True} if while_load else spec


ACCOUNTING = uml.write_file("/etc/sysctl.d/50-accounting.conf",
                            "# the time each process waits for the disks (iotop, pidstat -d)\nkernel.task_delayacct = 1\n") \
    + "sysctl -q -p /etc/sysctl.d/50-accounting.conf\n"


def given_triage(d) -> str:
    disks = {name: (f"/dev/ubd{letter}", delay) for name, letter, delay in zip(d.triage_disks, "bcd", d.triage_delays)}
    script = ACCOUNTING + "".join(perf.format_script(disk, swap_mb=SWAP_MB) for disk, _ in disks.values())
    script += perf.slow_disks_script(disks, {name: ("defaults", priority)
                                             for name, priority in zip(d.triage_disks, d.triage_priorities)})
    plan = {name: quiet(d, name, while_load=True) for names in d.case_services.values() for name in names}
    plan[d.guilty[CPU]] = {"work": "spin", "processes": d.spinning, "while_load": True}
    plan[d.guilty[MEMORY]] = {"work": "hold", "mb": HOLD_MB}
    plan[d.guilty[DISK]] = {"work": "read_disk", "device": f"/dev/mapper/{d.triage_disks[d.triage_busy]}",
                            "processes": d.waiting, "kb": 64, "room_mb": 250}
    units = {name: perf.service_unit(name, [f"RuntimeMaxSec={perf.LOAD_MINUTES * 60}"], restart="no") for name in plan}
    groups = {f"case{number}": d.case_services[resource] for number, resource in enumerate(d.cases, 1)}
    return script + perf.services_script(plan, units, load=perf.load_command(groups, start_units=True))


def oom_script(d) -> str:
    """The culprit runs until the kernel has killed the victim (once, but for a machine that would have more memory)."""
    return (f"for i in 1 2 3; do\n    systemctl restart {d.victim}\n    sleep 1\n    systemctl start {d.culprit} || true\n"
            f"    journalctl -k --no-pager | grep -q 'Killed process .*({d.victim})' && break\ndone\n")


def given_memory(d) -> str:
    cleaner = ("[Unit]\nDescription=Keep the memory of this machine free\n\n"
               f"[Service]\nType=oneshot\nExecStart=/usr/local/sbin/{d.cleaner}\n")
    timer = (f"[Unit]\nDescription=Run {d.cleaner} every minute\n\n[Timer]\nOnCalendar=*:*:00\nAccuracySec=1s\n\n"
             "[Install]\nWantedBy=timers.target\n")
    plan = {d.victim: {"work": "keep", "mb": VICTIM_MB}, d.culprit: {"work": "grow", "mb": CULPRIT_MB},
            **{name: quiet(d, name) for name in d.memory_quiet}}
    units = {name: perf.service_unit(name) for name in d.memory_quiet}
    units[d.victim] = perf.service_unit(d.victim, ["RestartSec=15"])
    units[d.culprit] = (f"[Unit]\nDescription=Service {d.culprit}, started by hand once a month\n\n"
                        f"[Service]\nType=oneshot\nExecStart=/usr/local/bin/{d.culprit}\n")
    return (ACCOUNTING + "mkdir -p /var/log/journal\nsystemd-tmpfiles --create --prefix /var/log/journal\njournalctl --flush\n"
            + perf.services_script(plan, units, enabled=(d.victim, *d.memory_quiet))
            + oom_script(d)
            + uml.write_file(f"/usr/local/sbin/{d.cleaner}",
                             "#!/bin/sh\n# gives the memory back: free showed almost nothing free\nsync\n"
                             "echo 3 > /proc/sys/vm/drop_caches\n", 0o755)
            + uml.write_file(f"/etc/systemd/system/{d.cleaner}.service", cleaner)
            + uml.write_file(f"/etc/systemd/system/{d.cleaner}.timer", timer)
            + f"systemctl daemon-reload\nsystemctl enable -q --now {d.cleaner}.timer\n")


def quiet_settings(d, name: str) -> str:
    """The file of a service without trouble: the services to find are not the only ones that have one."""
    return f"# settings of {name}, read when it starts\n\n# seconds between two rounds\nevery = {quiet(d, name)['every']}\n"


def writer_settings(d, directory: str, flush: int) -> str:
    return (f"# settings of {d.writer}, read when it starts\n\n# where the events are recorded (made when it is missing)\n"
            f"directory = {directory}\n\n# seconds between two flushes to the disk; 0: each event is flushed by itself\n"
            f"flush = {flush}\n")


def given_disk(d) -> str:
    disks = {name: (f"/dev/ubd{letter}", d.disk_delay if index == d.slow else 0)
             for index, (name, letter) in enumerate(zip(d.disk_names, "bc"))}
    plan = {d.writer: {"work": "journal"}, d.copier: {"work": "copy", "directory": f"/srv/{d.fast_name}/{d.copier}", "mb_per_s": 2},
            **{name: quiet(d, name) for name in d.disk_quiet}}
    return (ACCOUNTING + "".join(perf.format_script(disk) for disk, _ in disks.values()) + perf.slow_disks_script(disks)
            + perf.services_script(plan, {name: perf.service_unit(name) for name in plan},
                                   {d.writer: writer_settings(d, f"/srv/{d.slow_name}/{EVENTS}", 0),
                                    d.copier: f"# settings of {d.copier}, read when it starts\n\n# where the copies are written\n"
                                              f"directory = {plan[d.copier]['directory']}\n",
                                    **{name: quiet_settings(d, name) for name in d.disk_quiet}},
                                   perf.load_command({"rush": sorted(plan)}), enabled=plan))


def given_limits(d) -> str:
    plan = {SHOP: {"work": "report", "cpu": 0.5}, d.spinner: {"work": "spin", "processes": 2},
            d.reader: {"work": "scan", "mb": 400}, d.saver: {"work": "copy", "directory": f"{SHOP_DATA}/{d.saver}", "mb_per_s": 20}}
    return (ACCOUNTING + perf.format_script("/dev/ubdb")
            + f"mkdir -p {SHOP_DATA}\necho '/dev/ubdb {SHOP_DATA} ext4 defaults 0 2' >> /etc/fstab\nsystemctl daemon-reload\n"
            + f"mount {SHOP_DATA}\n"
            + perf.services_script(plan, {name: perf.service_unit(name) for name in plan},
                                   load=perf.load_command({"rush": sorted(plan)}), enabled=plan))


def job_lines(d) -> List[str]:
    """The log of the jobs: the cause starts with the incident, and nothing else does."""
    cause, night, peak, before, during, after = d.jobs
    rnd = random.Random(f"{d.seed}/jobs")
    runs = []
    for day in range(3):
        runs.append((day, night, 120, 38))
        if day != d.bad_day:
            runs += [(day, cause, rnd.randrange(7, 9) * 60 + rnd.randrange(5, 50), 2), (day, before, rnd.randrange(20, 22) * 60, 6)]
    runs += [(d.peak_day, peak, d.peak_start, 38), (d.bad_day, peak, 60 * 6 + 12, 3)]
    runs += [(d.bad_day, before, d.bad_start - 68, 45), (d.bad_day, cause, d.bad_start, d.bad_minutes - 2),
             (d.bad_day, during, d.bad_start + 24, 9), (d.bad_day, after, d.bad_start + d.bad_minutes + 13, 21)]
    lines = []
    for day, name, start, length in runs:
        lines.append(f"{d.days[day]} {clock(start, rnd.randrange(5, 55))} {name} started")
        lines.append(f"{d.days[day]} {clock(start + length, rnd.randrange(5, 55))} {name} finished, status 0")
    return sorted(lines)


def records_spec(d) -> dict:
    events = [{"day": day, "start": 120, "minutes": 40, "kind": "copy", "disk": 3 - d.bad_disk} for day in range(3)]
    events.append({"day": d.bad_day, "start": d.bad_start, "minutes": d.bad_minutes, "kind": "disk", "disk": d.bad_disk,
                   "waiting": d.bad_waiting})
    events.append({"day": d.peak_day, "start": d.peak_start, "minutes": 40, "kind": "cpu", "waiting": 4})
    return {"host": "history", "release": "6.12.0-sre", "seed": d.seed, "interval": 600, "memory_kb": 172536, "days": d.days,
            "disks": [[98, 0], [98, 16], [98, 32]], "events": events}


def given_history(d) -> str:
    return perf.records_script(records_spec(d)) + uml.write_file(JOB_LOG, "\n".join(job_lines(d)) + "\n")


def cache_settings(d, size: int) -> str:
    return (f"# settings of {d.ticket_services[CACHE]}, read when it starts\n\n"
            f"# memory kept for the answers already computed, in MiB ({GOOD_CACHE_MB} is enough for ten thousand customers)\n"
            f"cache_mb = {size}\n")


def interval_settings(d, seconds: int) -> str:
    return (f"# settings of {d.ticket_services[FORKS]}, read when it starts\n\n"
            f"# seconds between two checks ({GOOD_INTERVAL} by default)\ninterval = {seconds}\n")


def ticket_groups(d) -> Dict[str, List[str]]:
    rnd = random.Random(f"{d.seed}/groups")
    return {f"ticket{number}": rnd.sample([d.ticket_services[fault], *d.ticket_quiet], 4)
            for number, fault in enumerate(d.tickets, 1)}


def given_tickets(d) -> str:
    disks = {d.store_disk: ("/dev/ubdb", d.ticket_delay), d.swap_disk: ("/dev/ubdc", d.ticket_delay)}
    s = d.ticket_services
    plan = {s[QUOTA]: {"work": "report", "cpu": 1}, s[CACHE]: {"work": "cache"},
            s[SYNC]: {"work": "store", "directory": f"/srv/{d.store_disk}/{s[SYNC]}", "files": CUSTOMERS},
            s[FORKS]: {"work": "watch"}, s[TASKS]: {"work": "pool", "workers": CUSTOMERS},
            **{name: quiet(d, name) for name in d.ticket_quiet}}
    units = {name: perf.service_unit(name) for name in plan}
    if TASKS in d.tickets:
        units[s[TASKS]] = perf.service_unit(s[TASKS], [f"TasksMax={LEFT_TASKS}"])
    script = (ACCOUNTING + perf.format_script("/dev/ubdb") + perf.format_script("/dev/ubdc", swap_mb=SWAP_MB)
              + perf.slow_disks_script(disks, {d.store_disk: ("defaults,sync" if SYNC in d.tickets else "defaults", None),
                                               d.swap_disk: ("defaults", 5)}))
    if QUOTA in d.tickets:
        script += uml.write_file(f"/etc/systemd/system/{s[QUOTA]}.service.d/50-test.conf",
                                 f"# load test of the spring: to be removed afterwards\n[Service]\nCPUQuota={LEFT_QUOTA}%\n")
    settings = {s[CACHE]: cache_settings(d, CACHE_MB if CACHE in d.tickets else GOOD_CACHE_MB),
                s[FORKS]: interval_settings(d, 0 if FORKS in d.tickets else GOOD_INTERVAL),
                **{name: quiet_settings(d, name) for name in d.ticket_quiet}}
    return script + perf.services_script(plan, units, settings, perf.load_command(ticket_groups(d)), enabled=plan)


GIVEN = {"triage": given_triage, "memory": given_memory, "disk": given_disk, "limits": given_limits,
         "history": given_history, "tickets": given_tickets}


# ---------------------------------------------------------------------------
# The solutions
# ---------------------------------------------------------------------------


def drop_in(unit: str, name: str, lines: str, section: str = "Service") -> str:
    return uml.write_file(f"/etc/systemd/system/{unit}.d/{name}.conf", f"[{section}]\n{lines}\n")


def solve_memory(d) -> str:
    return (f"systemctl disable -q --now {d.cleaner}.timer\n"
            + drop_in(f"{d.victim}.service", "oom", f"OOMScoreAdjust={d.oom_adjust}")
            + drop_in(f"{d.culprit}.service", "memory", f"MemoryMax={d.culprit_mb}M")
            + f"systemctl daemon-reload\nsystemctl restart {d.victim}\n"
            + "mkswap -q /dev/ubdb\ngrep -q ^/dev/ubdb /etc/fstab || echo '/dev/ubdb none swap sw 0 0' >> /etc/fstab\n"
            + "systemctl daemon-reload\nswapon -a\n"
            + uml.write_file("/etc/sysctl.d/90-swappiness.conf", f"vm.swappiness = {d.swappiness}\n")
            + "sysctl -q -p /etc/sysctl.d/90-swappiness.conf\n")


def solve_disk(d) -> str:
    return (uml.write_file(f"/etc/{d.writer}.conf", writer_settings(d, d.new_directory, d.flush))
            + f"systemctl restart {d.writer}\n")


def solve_limits(d) -> str:
    return (drop_in(f"{d.spinner}.service", "limits", f"CPUQuota={d.quota}%")
            + drop_in(f"{d.reader}.service", "limits", f"MemoryMax={d.reader_mb}M")
            + drop_in(f"{d.saver}.service", "limits", f"IOWriteBandwidthMax={SHOP_DATA} {d.write_mb}M")
            + f"systemctl daemon-reload\nsystemctl restart {d.spinner} {d.reader} {d.saver}\n")


def solve_history(d) -> str:
    return (drop_in(COLLECT, "interval", f"OnCalendar=\nOnCalendar=*:0/{d.collect_minutes}", "Timer")
            + f"systemctl daemon-reload\nsystemctl enable -q --now {SYSSTAT}\nsystemctl restart {COLLECT}\n")


def solve_ticket(d, fault: str) -> str:
    service = d.ticket_services[fault]
    if fault == QUOTA:
        return (f"rm -f /etc/systemd/system/{service}.service.d/50-test.conf\nsystemctl daemon-reload\n"
                f"systemctl restart {service}\n")
    if fault == CACHE:
        return uml.write_file(f"/etc/{service}.conf", cache_settings(d, GOOD_CACHE_MB)) + f"systemctl restart {service}\n"
    if fault == SYNC:
        return (f"sed -i 's/defaults,sync/defaults/' /etc/fstab\nsystemctl daemon-reload\n"
                f"mount -o remount,async /srv/{d.store_disk}\n")
    if fault == FORKS:
        return uml.write_file(f"/etc/{service}.conf", interval_settings(d, GOOD_INTERVAL)) + f"systemctl restart {service}\n"
    return (f"sed -i '/^TasksMax=/d' /etc/systemd/system/{service}.service\nsystemctl daemon-reload\n"
            f"systemctl restart {service}\n")


def alert_units(d) -> Dict[str, str]:
    return {
        "pressure-alert.service": "[Unit]\nDescription=Which resource is under pressure\n\n[Service]\nType=oneshot\n"
                                  f"ExecStart={ALERT} {d.alert_threshold} {' '.join(PRESSURE_FILES)}\n",
        "pressure-alert.timer": f"[Unit]\nDescription=Look at the pressure\n\n[Timer]\nOnCalendar=*:0/{d.alert_minutes}\n\n"
                                "[Install]\nWantedBy=timers.target\n",
    }


def solve_pressure(d) -> str:
    return (uml.write_file(ALERT, perf.alert_script(), 0o755)
            + "".join(uml.write_file(f"/etc/systemd/system/{name}", text) for name, text in alert_units(d).items())
            + "systemctl daemon-reload\nsystemctl enable -q --now pressure-alert.timer\n")


def slice_units(d) -> Dict[str, str]:
    return {"front.slice": f"[Slice]\nCPUWeight={d.front_weight}\n",
            "batch.slice": f"[Slice]\nCPUWeight={d.batch_weight}\nMemoryMax={d.batch_mb}M\n"}


def solve_slices(d) -> str:
    noisy = (d.spinner, d.reader, d.saver)
    return ("".join(uml.write_file(f"/etc/systemd/system/{name}", text) for name, text in slice_units(d).items())
            + drop_in(f"{SHOP}.service", "slice", "Slice=front.slice")
            + "".join(drop_in(f"{name}.service", "slice", "Slice=batch.slice") for name in noisy)
            + f"systemctl daemon-reload\nsystemctl restart {SHOP} {' '.join(noisy)}\n")


def zram_script(d) -> str:
    return (f"#!/bin/sh\nset -e\nmodprobe zram\nzramctl --size {d.zram_mb}M /dev/zram0\nmkswap /dev/zram0\n"
            "swapon -p 100 /dev/zram0\n")


ZRAM_UNIT = """[Unit]
Description=A swap area compressed in memory

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/zram-swap

[Install]
WantedBy=multi-user.target
"""


def solve_zram(d) -> str:
    return (uml.write_file("/usr/local/sbin/zram-swap", zram_script(d), 0o755)
            + uml.write_file("/etc/systemd/system/zram-swap.service", ZRAM_UNIT)
            + "systemctl daemon-reload\nsystemctl enable -q --now zram-swap\n")


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _network_specs = {}
    _topology = {}
    _machine_specs = {
        "triage": {**uml.GUEST_MACHINE, "image": IMAGE, "color": "lightyellow"},
        "memory": {**uml.GUEST_MACHINE, "image": IMAGE, "color": "lightblue"},
        "disk": {**uml.GUEST_MACHINE, "image": IMAGE, "color": "lightgreen"},
        "limits": {**uml.GUEST_MACHINE, "image": IMAGE, "color": "lightsalmon"},
        "history": {**uml.GUEST_MACHINE, "image": IMAGE, "color": "lightgray"},
        "tickets": {**uml.GUEST_MACHINE, "image": IMAGE, "color": "pink"},
    }

    def __init__(self, data: Data, *args, **kwargs):
        super().__init__(data, *args, **kwargs)
        self.informations = (
            tr("""
# Why is this host slow?

"The server is slow" is a complaint, not a fault. A host is slow because **one resource is short** (the processor, the memory,
a disk), and most of the time because one program takes it. This course gives an order for the search, the tool that answers
each question, and the means to bound a program so that it does not harm the others.
""")
            + info_toc()
            + info_subtitle(tr("Three questions, in this order"), tag="method")
            + tr("""

1. **Which resource is short?** Look at the whole host first: `vmstat 1`, `free -m`, `iostat -x 1`.
2. **Who takes it?** Then only, look at the processes: `top`, `pidstat`, `ps`.
3. **Since when?** The records of the past: `sar`, `journalctl`.

Starting with the second question is the usual mistake: the first program of the list of `top` is not always the guilty one. A
program that waits for a slow disk uses no processor at all, and is not seen there.

For each resource, there is a figure that says "it is used" and another one that says "**it is short**: somebody waits for it".
The second one matters. A processor used at 100 % by one calculation, with nobody waiting, is a processor well used.

| resource | is used | is short | who |
|----------|---------|----------|-----|
| processor | `us` + `sy` of `vmstat` | `r` larger than the number of processors | `top`, `pidstat -u 1` |
| memory | `used` of `free` | `si` and `so` of `vmstat` stay above 0, or processes are killed | `pidstat -r 1`, `ps --sort=-rss` |
| disk | `%util` of `iostat -x` | `b` of `vmstat`, `await` and `aqu-sz` of `iostat -x` | `pidstat -d 1`, `iotop -o` |

Change **one thing at a time**, and measure again after it.
""")
            + info_subtitle(tr("The whole host: uptime and vmstat"), tag="vmstat")
            + tr("""

`uptime` gives the **load average** over 1, 5 and 15 minutes: the mean number of processes that run, want the processor, **or
wait for a disk**. Compare it with the number of processors (`nproc`). The three figures tell whether it goes up or down. A high
load does not say which resource is short: a load of 8 with an idle processor means eight processes blocked on a disk.

`vmstat 1` prints one line per second. **The first line is the mean since the boot**: skip it.

```
procs -----------memory---------- ---swap-- -----io---- -system-- -------cpu-------
 r  b   swpd   free   buff  cache   si   so    bi    bo   in   cs us sy id wa st gu
 9  0      0  82512   3288  40988    0    0     0     0  115  138 98  2  0  0  0  0
```

| column | meaning |
|--------|---------|
| `r` | processes that run or **want the processor** |
| `b` | processes **blocked**, most often on a disk |
| `si`, `so` | KiB per second read from the swap area, and written to it |
| `bi`, `bo` | KiB per second read from the disks, and written to them |
| `cs` | switches from one process to another, per second |
| `us`, `sy` | time spent in the programs, and in the kernel for them |
| `id`, `wa` | idle time; `wa`: idle **while a process waits for a disk** |

How to read it:

- `r` high, `us` near 100, `b` at 0: the processor is short.
- `b` high, `wa` high, `si` and `so` at 0: a disk is short.
- `si` **and** `so` high for a while: the memory is short. The disk is then busy too, but it is a consequence.
- the processor at 100 % (`us` + `sy`), `cs` far above its usual value, and no program of `top` to account for it: thousands of small
  processes, started one after another.
""")
            + info_subtitle(tr("Who? top, pidstat and ps"), tag="who")
            + tr("""

`pidstat` (package `sysstat`) shows the processes that did something during each interval, one resource at a time:

```
pidstat -u 2 1          # processor: %usr, %system, %wait (time spent waiting for its turn)
pidstat -r 2 1          # memory: RSS (what it has in memory), majflt/s (pages read again from a disk)
pidstat -d 2 1          # disks: kB_rd/s, kB_wr/s, iodelay (time spent waiting for a disk)
```

`2 1` is one report over two seconds. Other views:

```
top -o %MEM                                     # sorted by memory; key P: by processor
iotop -o                                        # the processes that use the disks now
ps -eo pid,stat,comm,rss --sort=-rss | head     # the largest ones in memory
ps -eo stat,pid,comm | grep '^D'                # blocked on a disk: state D
systemctl status PID                            # the service a process belongs to
systemd-cgtop                                   # the same figures per service
```

- A service may have several processes: count them (`pidstat`, `ps -C NAME`, `systemctl status NAME`). The first one often does
  nothing but wait for the others.
- **Kilobytes per second are not the load of a disk.** A disk does one request after another: ten small writes, each one waited
  for, may hold it longer than one large copy.
- A process that lives for some milliseconds is never in a list taken every second. `ps`, run several times, shows its parent;
  so does the number of the last process: `cat /proc/loadavg` twice (the last figure).

On a host of the real world there are finer tools (`perf`, `bpftrace`); they are not on these machines.
""")
            + info_subtitle(tr("Memory: free, the page cache"), tag="cache")
            + tr("""

```
               total        used        free      shared  buff/cache   available
Mem:            1968         412         103           4        1453        1408
```

**Free memory is wasted memory.** Linux keeps in memory what it has read from the disks: this is the **page cache**
(`buff/cache`). The next read of the same file does not touch the disk. When a program asks for memory, the kernel gives it
those pages at once. So `free` near zero is normal, and the column to read is **`available`**: what the programs can still get
without swapping.

`echo 3 > /proc/sys/vm/drop_caches` empties that cache. It is a tool for measures (to time a program "with a cold cache"), not a
repair: `free` goes up, `available` does not change, and everything must be read from the disks again.

A command run at regular times is a line of `cron` or a **timer** of systemd:

```
systemctl list-timers                   # when each timer runs, and what it starts
systemctl cat NAME.timer NAME.service   # their text
systemctl disable --now NAME.timer      # stop it now, and do not start it at the next boot
```
""")
            + info_subtitle(tr("Swap, and the OOM killer"), tag="oom")
            + tr("""

**Swap.** When the memory is short, the kernel writes pages that are not used to a **swap area**, a partition or a file. Some
swap used is not a fault: pages of the start of a program that nobody reads again are better there. The fault is the traffic
(`si`, `so`): pages that go and come back all the time.

```
mkswap /dev/sdb1                                # prepare the area (once)
swapon /dev/sdb1                                # use it now
swapon --show                                   # size, used, priority of each area
echo '/dev/sdb1 none swap sw 0 0' >> /etc/fstab # use it at each boot; proof: swapoff -a, then swapon -a
```

With several areas, the kernel fills **the one with the highest priority** first (`swapon -p 50`, or the option `pri=50` in
`/etc/fstab`). `vm.swappiness` (0 to 200, 60 by default) says how early it swaps rather than give up page cache: lower for
a server whose programs must answer fast.

```
sysctl vm.swappiness                            # the value now
echo 'vm.swappiness = 5' > /etc/sysctl.d/90-swap.conf
sysctl -p /etc/sysctl.d/90-swap.conf            # apply the file now; it is read at each boot
```

On Debian 13 `/etc/sysctl.conf` is not read any more at boot: use a file of `/etc/sysctl.d/` whose name ends with `.conf`.

**The OOM killer.** When there is neither memory nor swap left, the kernel **kills a process** (*out of memory*). It chooses the
one with the highest *score*: in short, **the largest one**, not the one that asked for too much. The victim is often a database
that did nothing wrong. The kernel says what it saw in its log:

```
journalctl -k -g 'oom|Out of memory'            # which process asked, which one was killed
journalctl -k | less                            # also the table of all the processes at that moment
```

In the table, `rss` is in pages of 4 KiB: 25000 is about 100 MB. The log of the service says `status=9/KILL`, and
`systemctl show -p Result NAME` says `oom-kill`.

The score of a service is adjusted in its unit, from -1000 (never killed) to 1000 (the first one):

```
[Service]
OOMScoreAdjust=-300
```

The process gets it when it **starts**; `cat /proc/PID/oom_score_adj` shows the value it has. To protect the victim is half of
the work: bound the program that takes the memory too (section @@ref:limits@@), else the next victim is another service.
""")
            + info_subtitle(tr("Disks: iostat, waiting, flushing"), tag="disks")
            + tr("""

```
iostat -xN 1 3          # three reports; the first one is the mean since the boot; -N: the names of /dev/mapper
```

| column | meaning |
|--------|---------|
| `r/s`, `w/s` | requests per second |
| `rkB/s`, `wkB/s` | KiB per second |
| `r_await`, `w_await` | how long a request takes, in milliseconds, its time in the queue included |
| `aqu-sz` | requests in the queue, on average |
| `%util` | share of the time during which the disk had something to do |

An SSD answers in less than 1 ms, a hard disk in some 10 ms, a network volume in more when it is overloaded. With 50 ms per
request and one request at a time, a program gets **20 requests per second**, whatever its processor. A disk may lie on another
one (LVM, RAID, `/dev/mapper`): both are in the list; `lsblk` shows which one is on which.

**Writes.** A program that writes a file gives its data to the kernel and goes on: they are in the page cache, and go to the disk
some seconds later, many at once. A program that wants to be sure asks for a **flush** (`fsync`), and waits for the disk. A
database does it for each transaction, a log rarely needs it for each line: one flush every 30 seconds costs one request, one
flush per line costs one request per line. The bound is what may be lost when the power goes.

The mount option **`sync`** makes every write of a file system wait for the disk, for every program. `findmnt` shows the options
in use; `/etc/fstab` holds those of the next boot; `mount -o remount,async /srv/files` changes a mounted file system.

So, when a disk is short: use another disk, or make fewer requests.
""")
            + info_subtitle(tr("Bounding a service with systemd"), tag="limits")
            + tr("""

Each service runs in a **control group** of the kernel (*cgroup*), which counts what it uses and can bound it:

| line of `[Service]` | effect when the bound is reached |
|---------------------|----------------------------------|
| `CPUQuota=50%` | the service waits for the next tenth of a second (100 % = one whole processor) |
| `MemoryMax=200M` | its own page cache is given back, then it swaps, then **one of its processes is killed** |
| `IOWriteBandwidthMax=/srv/files 10M` | its writes wait; a path stands for the disk that holds it; `10M` = 10 million bytes per second |
| `IOReadBandwidthMax=`, `IOWriteIOPSMax=` | the same for reads, and for requests per second |
| `TasksMax=100` | no new process nor thread: `Resource temporarily unavailable` |

The files a service reads count in **its** memory: with `MemoryMax`, a program that reads a very large file no longer pushes the
files of the others out of the page cache.

**Where to write it.** Not in the unit of a package (`/usr/lib/systemd/system/`), which an update replaces, but in a *drop-in*:

```
systemctl edit webapp                   # opens /etc/systemd/system/webapp.service.d/override.conf
```

with the title of the section in it:

```
[Service]
CPUQuota=50%
```

`systemctl edit` tells systemd to read the files again; a file written with an editor needs `systemctl daemon-reload`. **Then restart the
service**: until that, `systemctl show` gives the new limit while the running service keeps the old one.

Another way, in one command, for good, and applied at once to the running service:

```
systemctl set-property webapp CPUQuota=50% MemoryMax=200M       # with --runtime: until the next boot only
```

**Check** what systemd knows, and what the kernel applies (the last line: the only one that tells what is in effect):

```
systemctl show webapp -p CPUQuotaPerSecUSec -p MemoryMax -p IOWriteBandwidthMax -p TasksMax
systemctl cat webapp                                    # the unit and all its drop-ins, with their paths
cat /sys/fs/cgroup/system.slice/webapp.service/cpu.max  # 50000 100000 = 50 ms every 100 ms
```

`500ms` in `CPUQuotaPerSecUSec` is 50 %. `cpu.stat` in the same directory counts the times the service was held back
(`nr_throttled`): an old limit that everybody forgot shows there. **A service slow on an idle host is a service that is
bounded.** An empty line (`CPUQuota=`) in a later drop-in takes a limit away.
""")
            + info_subtitle(tr("Sharing: slices and weights"), tag="slices")
            + tr("""

A quota is lost when the host is idle: a service bound to 50 % never has more, even alone. A **weight** counts only when several
services want the processor at the same time: each one gets its share in proportion (100 by default).

A **slice** is a control group that holds services. Its limits are those of the whole group:

```
# /etc/systemd/system/office.slice
[Slice]
CPUWeight=200
MemoryMax=1G
```

A service joins it with `Slice=office.slice` in its section `[Service]`, when it is **started again**. `systemd-cgls` draws the
tree, `systemctl status office.slice` lists its services. A service without that line is in `system.slice`, whose weight is 100.

With the weights 200 and 100, two slices that both want the processor get two thirds and one third; one alone gets everything.
""")
            + info_subtitle(tr("Since when? sar and the records"), tag="sar")
            + tr("""

The package `sysstat` can write the figures of the host in a file, every ten minutes: `/var/log/sysstat/saDD`, `DD` being the day
of the month. `sar` reads them, days later:

```
sar -u -f /var/log/sysstat/sa07                                 # processor: %user, %system, %iowait, %idle
sar -q -f /var/log/sysstat/sa07 -s 08:00:00 -e 18:00:00         # runq-sz (want the processor), ldavg, blocked
sar -d -f /var/log/sysstat/sa07                                 # each disk: await, %util
sar -r -f ... ; sar -W -f ... ; sar -b -f ...                   # memory; pages swapped; requests
```

**A line is the mean of the interval that ends at the time it shows**: `09:20:00` speaks of 09:10 to 09:20. A slowdown of one
minute is lost in such a mean. Read `-q` first: it says at once when somebody waited, and for what; then the other options
around that time, then the logs of the same time.

On Debian the collection is **off** once the package is installed. The service `sysstat` starts the timers that do the work:
`sysstat-collect.timer` takes one measure each time. To enable that timer alone is not enough: it is started at boot by the
service, not by itself.

```
systemctl enable --now sysstat
systemctl list-timers 'sysstat*'
```

(The line `ENABLED="false"` of `/etc/default/sysstat` is for hosts without systemd: it changes nothing here.)

A timer is changed by a drop-in too. The times of `OnCalendar` **add up**, so an empty line must first forget those of the
package:

```
# systemctl edit sysstat-collect.timer
[Timer]
OnCalendar=
OnCalendar=*:0/30
```

`*:0/30`: at minute 0, then every 30 minutes. `systemd-analyze calendar '*:0/30'` says when that is.
""")
            + info_subtitle(tr("Going further: the pressure figures"), tag="pressure")
            + tr("""

The kernel measures directly how much the programs wait (*PSI*, pressure stall information):

```
$ cat /proc/pressure/io
some avg10=42.17 avg60=18.35 avg300=4.50 total=13950211
full avg10=40.02 avg60=17.11 avg300=4.21 total=12810733
```

- `some`: the share of the time, in percent, during which **at least one** process waited for that resource; `full`: during which
  **all** of them did;
- `avg10`, `avg60`, `avg300`: the means over the last 10, 60 and 300 seconds;
- the same three files (`cpu`, `io`, `memory`) exist for each service: `cpu.pressure`, `io.pressure` and `memory.pressure` in
  its directory of `/sys/fs/cgroup`.

One figure, the same scale for the three resources, whatever the number of processors or the kind of disk: this is what a
monitoring system should watch. A script that ends with a status other than 0 marks its service as *failed*
(`systemctl --failed`), which such a system sees.
""")
            + info_subtitle(tr("Going further: a compressed swap area"), tag="zram")
            + tr("""

The module `zram` makes a disk that is **in memory, compressed**: `/dev/zram0`. A swap area on it holds two to three times the
memory it takes, and answers a thousand times faster than a hard disk. Small machines and phones use it.

```
modprobe zram                           # gives /dev/zram0
zramctl --size 1G /dev/zram0            # the size of what it can hold, before compression
mkswap /dev/zram0
swapon -p 50 /dev/zram0                 # above the areas on disks, which have a negative priority by default
zramctl                                 # DATA: what is in it; COMPR: what it takes
```

It is empty at each boot, and must be made again: a line of `/etc/fstab` is not enough. A service of the type `oneshot`, with
`RemainAfterExit=yes`, that runs these commands from a script does it.
""")
            + info_subtitle(tr("The commands in short"), tag="summary")
            + tr("""

| to know | command |
|---------|---------|
| which resource is short | `vmstat 1`, `cat /proc/pressure/*` |
| who uses the processor, the memory, the disks | `pidstat -u 2 1`, `pidstat -r 2 1`, `pidstat -d 2 1` |
| who is blocked | `ps -eo stat,pid,comm`, state `D` |
| how the disks answer | `iostat -xN 1 3` |
| what the programs can still get | `free -m`, column `available` |
| which swap areas are used | `swapon --show` |
| who was killed, and why | `journalctl -k -g oom` |
| which limits a service has | `systemctl show NAME`, `systemctl cat NAME` |
| to bound a service for good | `systemctl edit NAME`, `systemctl set-property NAME ...` |
| what happened three days ago | `sar -q -f /var/log/sysstat/saDD` |
""")
        )

    # -- states ------------------------------------------------------------------

    def _start(self, machine: str, fresh: bool = False):
        """One machine as it is at the beginning of the lab; *fresh*: it was used, its disks and its system are thrown away."""
        uml.start_guest(self, machine, disks=DISKS[machine], fresh=fresh)
        uml.guest_script(self, machine, GIVEN[machine](self.data))

    @sre_state(user_allowed=False)
    def initial(self):
        for machine in MACHINES:
            self._start(machine)

    # a machine comes back as after a reboot: what was set for good is there, the load is over
    def save(self):
        for machine in MACHINES:
            uml.save_guest(self, machine)

    def restore(self):
        for machine in MACHINES:
            uml.restore_guest(self, machine)

    @sre_state(user_allowed=True, description=tr("Start part 1 again: the machine triage as at the beginning."))
    def restart_part1(self):
        self._start("triage", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start part 2 again: the machine memory as at the beginning."))
    def restart_part2(self):
        self._start("memory", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start part 3 again: the machine disk as at the beginning."))
    def restart_part3(self):
        self._start("disk", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start part 4 again: the machine limits as at the beginning."))
    def restart_part4(self):
        self._start("limits", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start part 5 again: the machine history as at the beginning."))
    def restart_part5(self):
        self._start("history", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start part 6 again: the machine tickets as at the beginning."))
    def restart_part6(self):
        self._start("tickets", fresh=True)

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the typed answers only)."))
    def solve_part1(self):
        pass

    @sre_state(user_allowed=False, description=tr("Part 2: solution (the timer, the two services, the swap area; answers typed)."))
    def solve_part2(self):
        uml.guest_script(self, "memory", solve_memory(self.data))

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the settings of the service; answers typed)."))
    def solve_part3(self):
        uml.guest_script(self, "disk", solve_disk(self.data))

    @sre_state(user_allowed=False, description=tr("Part 4: solution (the three limits)."))
    def solve_part4(self):
        uml.guest_script(self, "limits", solve_limits(self.data))

    @sre_state(user_allowed=False, description=tr("Part 5: solution (the collection; answers typed)."))
    def solve_part5(self):
        uml.guest_script(self, "history", solve_history(self.data))

    @sre_state(user_allowed=False, description=tr("Part 6: solution (three repairs)."))
    def solve_part6(self):
        d = self.data
        uml.guest_script(self, "tickets", "".join(solve_ticket(d, fault) for fault in d.tickets))

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the script and its timer)."))
    def solve_bonus_pressure(self):
        uml.guest_script(self, "disk", solve_pressure(self.data))

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the two slices)."))
    def solve_bonus_slices(self):
        uml.guest_script(self, "limits", solve_slices(self.data))

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the compressed swap area)."))
    def solve_bonus_zram(self):
        uml.guest_script(self, "memory", solve_zram(self.data))

    @sre_state(user_allowed=False, description=tr("Reference solution: every part and every bonus, answers typed."))
    def final(self):
        d = self.data
        uml.guest_script(self, "memory", solve_memory(d) + solve_zram(d))
        uml.guest_script(self, "disk", solve_disk(d) + solve_pressure(d))
        uml.guest_script(self, "limits", solve_limits(d) + solve_slices(d))
        uml.guest_script(self, "history", solve_history(d))
        uml.guest_script(self, "tickets", "".join(solve_ticket(d, fault) for fault in d.tickets))


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------

BOOT_ZRAM_CMD = (
    # what an enabled service of this machine, or the files read at boot, say about the compressed area
    "for u in $(systemctl list-unit-files --type=service --state=enabled --no-legend | awk '{print $1}'); do "
    "f=$(systemctl show -P FragmentPath $u); case $f in /etc/systemd/system/*) grep -hsE 'zram|swapon' $f; "
    "for s in $(sed -n 's/^Exec[A-Za-z]*=[-@+!:]*//p' $f); do case $s in /usr/local/bin/*|/usr/local/sbin/*|/root/*|/opt/*|/etc/*) "
    "[ -L $s ] || grep -hsE 'zram|swapon' $s;; esac; done;; esac; done; "
    "grep -hs zram /etc/modules-load.d/*.conf /etc/modules /etc/udev/rules.d/*.rules /etc/fstab; true")


def minutes_of(typed: str) -> int | None:
    """``14:30``, ``14h30``, ``14:30:00`` in minutes after midnight."""
    match = re.fullmatch(r"(\d{1,2})\s*[:hH.]\s*(\d{2})(?::\d{2})?", norm(typed))
    return int(match[1]) * 60 + int(match[2]) if match else None


def same_day(typed: str, day: str) -> bool:
    """The date, also as ``sar`` (month/day/year) and as the French (day/month/year) write it, or the day of the month."""
    value = norm(typed)
    year, month, number = day.split("-")
    written = {day, *(f"{first}/{second}/{end}" for first, second in ((month, number), (number, month)) for end in (year, year[2:]))}
    return value in written or (value.isdigit() and int(value) == int(number))


def same_service(typed: str, name: str) -> bool:
    return same(typed, name) or same(typed, f"{name}.service")


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme=net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def _element(self, name, points, part, ok, description, bonus=False):
        self.add_grade_element(title=no_tr(name), max_grade=points, grade_part=part, grade=points * int(bool(ok)),
                               description=description, bonus=bonus, scope=params.BOTH_EVAL_SCOPE)

    def _read(self, machine: str, units, commands: Dict[str, str]):
        """The units and the outputs of the other commands of a machine, in one test."""
        every = dict(commands)
        for unit in units:
            every.update(perf.unit_cmds(unit))
        found = parse_marked(self.test(machine, uml.guest_cmd(marked_cmd(every)), timeout=uml.TEST_TIMEOUT, allow_error=True)[0])
        return {unit: perf.Unit.from_marked(found, unit) for unit in units}, {key: found.get(key, ("", None))[0] for key in commands}

    def grade(self):
        d = self.get_data()

        # ---------------------------------------------------------------------
        # what the machines show (every test registered on every pass)
        # ---------------------------------------------------------------------
        timer = f"{d.cleaner}.timer"
        memory, memory_out = self._read("memory", (timer, f"{d.victim}.service", f"{d.culprit}.service"), {
            "swaps": "cat /proc/swaps", "fstab": perf.fstab_cmd(), "swappiness": "cat /proc/sys/vm/swappiness",
            "sysctl": perf.SYSCTL_CMD, "zram": "cat /sys/block/zram0/disksize", "zram_boot": BOOT_ZRAM_CMD,
        })
        disk, disk_out = self._read("disk", (f"{d.writer}.service", "pressure-alert.timer", "pressure-alert.service"), {
            "settings": f"cat /etc/{d.writer}.conf", "running": f"cat /run/{d.writer}/settings",
        })
        alert_files, alert_cases = perf.alert_cases(ALERT, d.seed)
        alert_runs = parse_runs(self.test("disk", uml.guest_cmd(check_cmd(alert_files, alert_cases)), step=1,
                                          timeout=uml.TEST_TIMEOUT, allow_error=True)[0])
        limits, _ = self._read("limits", (*(f"{name}.service" for name in (SHOP, d.spinner, d.reader, d.saver)),
                                          "front.slice", "batch.slice"), {})
        history, _ = self._read("history", (COLLECT, SYSSTAT), {})
        s = d.ticket_services
        tickets, tickets_out = self._read("tickets", [f"{s[fault]}.service" for fault in FAULTS], {
            "fstab": perf.fstab_cmd(), "mount": f"findmnt -n -o OPTIONS /srv/{d.store_disk}",
            **{f"settings.{fault}": f"cat /etc/{s[fault]}.conf" for fault in (CACHE, FORKS)},
            **{f"running.{fault}": f"cat /run/{s[fault]}/settings" for fault in (CACHE, FORKS, TASKS)},
        })

        # ---------------------------------------------------------------------
        self.question_dummy(
            title=tr("A slow host: this session"),
            hash="6b1ada341db49de4",
            description=tr("""
Read the **Informations** tab first: it is the course of this lab. Then open a terminal on the machine of the part you want
to do; you work as **root**. The parts are **independent**, in any order.

| part | machine | what is there |
|------|---------|---------------|
| 1 | `triage` | three cases to start; each one lacks one resource |
| 2 | `memory` | the page cache, a service killed by the kernel, a disk `/dev/ubdb` for swap |
| 3 | `disk` | two disks, `/srv/{disk1}` and `/srv/{disk2}`, and five services |
| 4 | `limits` | a shop and three noisy services |
| 5 | `history` | the records of three past days |
| 6 | `tickets` | three complaints |

- Each machine is a small server with a kernel of its own, **one processor** and some 170 MB of memory. Its clock is in UTC.
- Nothing is slow at rest. The command **`load`** puts a machine under load, for **ten minutes at most**: `load` alone shows
  what it takes, `load status` says what runs, `load stop` ends it. Stop a load that you do not need any more. A machine
  that lacks memory answers slowly, that is the point: open a **second terminal** before.
- Every service has a unit in `/etc/systemd/system/`, a log (`journalctl -u NAME`) and, for some of them, settings in
  `/etc/NAME.conf`.
- Here the disks are named `/dev/ubdb`, `/dev/ubdc`..., not `/dev/sdb`; `/dev/ubda` is the disk of the system.
- What you configure must be there **after a reboot**. You may `reboot` a machine (about ten seconds, the terminal comes
  back by itself).
- The states *Start part N again* give one machine back as it was at the beginning; what you did on it is lost.

The evaluation reads your answers and the settings of the machines, those in effect and those of the next boot. It needs no
load, and measures nothing.
""").format(disk1=d.disk_names[0], disk2=d.disk_names[1])
            + instructor(tr("""
**For the instructor.** Each question ends with its solution, computed for the values of this project. The state `final`
applies every part and every bonus; `solve_part1` to `solve_part6`, `solve_bonus_pressure`, `solve_bonus_slices` and
`solve_bonus_zram` do one at a time (that of part 1 has only typed answers). The machines are User Mode Linux guests (a Linux
kernel that is an ordinary process of the container): *Connect* opens a terminal in the guest. A project at rest costs the host
its memory only; a load costs one processor per machine, for ten minutes at most. The slow disks are slow by construction
(device-mapper), whatever the host is. The tickets of part 6 are drawn among five; here: {tickets}.
""").format(tickets=", ".join(d.tickets))),
        )

        # =====================================================================
        # Part 1
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 - Which resource, and who takes it"))
        busy = d.triage_disks[d.triage_busy]
        area = d.triage_disks[d.swap_area]
        q1 = self.question_form(
            section=self.section(0),
            title=tr("Three cases"),
            hash="dddb2b166d6178a5",
            description=tr("""
Sections @@ref:method@@ to @@ref:who@@. On `triage`, the commands `load case1`, `load case2` and `load case3` start one case each
(a case ends the one before). In each case five services run, and **one of them** starves the others of one resource. The three
cases lack three different resources: the processor, the memory, a disk.

The machine has three data disks, mounted on `/srv/{disk1}`, `/srv/{disk2}` and `/srv/{disk3}`; each one also holds a swap file.

For each case, find the resource first (`vmstat 1`), then the service, and answer below, **by resource**. Leave a case running
while you look at it, and end with `load stop`.

**The case that lacks the processor.**

- the service that takes it: @@{{cpu_service:[a-z0-9.-]+}}@@
- how many processes of this service want the processor at the same time: @@{{cpu_count:[0-9]+}}@@

**The case that lacks memory.**

- the service that takes it: @@{{memory_service:[a-z0-9.-]+}}@@
- the swap area that the kernel uses (its path): @@{{memory_area:[a-z0-9/.-]+}}@@

**The case that lacks a disk.**

- the service that takes it: @@{{disk_service:[a-z0-9.-]+}}@@
- the disk (its name, or the directory where it is mounted): @@{{disk_name:[a-z0-9/.-]+}}@@
- how many processes wait for this disk at the same time: @@{{disk_count:[0-9]+}}@@
""").format(disk1=d.triage_disks[0], disk2=d.triage_disks[1], disk3=d.triage_disks[2])
            + hint(tr("""
**Hint 1.** The four lines "How to read it" of section @@ref:vmstat@@ tell the three cases apart. Section @@ref:who@@ then has one
command per resource. For the swap areas: section @@ref:oom@@.
"""))
            + hint(tr("""
**Hint 2.**

- `vmstat 1 5`: skip the first line. A case with `b` high is not always the one of the disk: look at `si` and `so`.
- Processor: `pidstat -u 2 1`. The same name comes several times: count the lines that have a large `%usr`. The first process
  of the service, which waits for the others, does not count.
- Memory: `pidstat -r 2 1` (columns `majflt/s`, `RSS`), and `swapon --show` for the area whose `USED` goes up.
- Disk: `iostat -xN 1 3` for the disk (its name is that of its directory), `pidstat -d 2 1` for the service, and the column `b`
  of `vmstat` for the number of processes.
"""), level=2)
            + hint(tr("""
**Hint 3.** In the order of the form:

```
pidstat -u 2 1
pidstat -r 2 1; swapon --show
iostat -xN 1 3; ps -eo stat,comm | grep '^D' | sort | uniq -c
```

Each of the three lines during its own case. The swap area used first is the one with the highest number in the column `PRIO`.
"""), level=3)
            + instructor(tr("""
**Solution.** The cases of this project: case {cpu} lacks the processor, case {memory} the memory, case {disk} a disk.

- Processor (`load case{cpu}`): `vmstat 1` shows `r` at {spinning} and `us` near 100. `pidstat -u 2 1` shows {spinning} processes
  of **`{cpu_service}`** that share the processor: **{spinning}**.
- Memory (`load case{memory}`): `si` and `so` never stop. `pidstat -r 2 1` shows the page faults of **`{memory_service}`**, and
  `swapon --show` the area in use, the one with the highest priority: **`/srv/{area}/swapfile`**. The disk `{area}` is busy too:
  a consequence.
- Disk (`load case{disk}`): `b` at {waiting}, `wa` near 100, `si` and `so` at 0. `iostat -xN 1 3` shows `{busy}` at 100 %:
  **`{busy}`**. `pidstat -d 2 1` shows **`{disk_service}`**, and `ps -eo stat,comm | grep '^D'` its **{waiting}** processes.
""").format(cpu=d.case_of(CPU), memory=d.case_of(MEMORY), disk=d.case_of(DISK), spinning=d.spinning, waiting=d.waiting,
            cpu_service=d.guilty[CPU], memory_service=d.guilty[MEMORY], disk_service=d.guilty[DISK], area=area, busy=busy)),
            cheat_answers={"final": {"cpu_service": d.guilty[CPU], "cpu_count": str(d.spinning), "memory_service": d.guilty[MEMORY],
                                     "memory_area": f"/srv/{area}/swapfile", "disk_service": d.guilty[DISK], "disk_name": busy,
                                     "disk_count": str(d.waiting)},
                           "solve_part1": {"cpu_service": d.guilty[CPU], "cpu_count": str(d.spinning), "memory_service": d.guilty[MEMORY],
                                           "memory_area": f"/srv/{area}/swapfile", "disk_service": d.guilty[DISK], "disk_name": busy,
                                           "disk_count": str(d.waiting)}},
        )
        names = [perf.disk_names(name, f"/dev/ubd{letter}", index)
                 for index, (name, letter) in enumerate(zip(d.triage_disks, "bcd"))]
        self._element("cpu_service", 3, part1, same_service(q1.get("cpu_service"), d.guilty[CPU]),
                      tr("the service that takes the processor"))
        self._element("cpu_count", 2, part1, same(q1.get("cpu_count"), d.spinning), tr("the number of processes that want it"))
        self._element("memory_service", 3, part1, same_service(q1.get("memory_service"), d.guilty[MEMORY]),
                      tr("the service that takes the memory"))
        self._element("memory_area", 2, part1, any(same(q1.get("memory_area"), name, path=True)
                                                   for name in {f"/srv/{area}/swapfile", *names[d.swap_area]}),
                      tr("the swap area used"))
        self._element("disk_service", 3, part1, same_service(q1.get("disk_service"), d.guilty[DISK]),
                      tr("the service that takes the disk"))
        self._element("disk_name", 1, part1, any(same(q1.get("disk_name"), name, path=True) for name in names[d.triage_busy]),
                      tr("the disk that is short"))
        self._element("disk_count", 1, part1, same(q1.get("disk_count"), d.waiting), tr("the number of processes that wait for it"))

        # =====================================================================
        # Part 2
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 - Memory: the cache, the OOM killer, swap"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Free memory"),
            hash="96b57d27856eb842",
            description=tr("""
Section @@ref:cache@@. On `memory`, a colleague saw that `free` showed almost nothing in the column `free`, and "repaired" that.
Since then the files are read from the disk again and again.

Run `free -m`, then `cat /usr/bin/* > /dev/null`, then `free -m` several times during one minute: something empties the page cache
**every minute**. Find it, stop it, and make sure that it does not start again at the next boot.
""")
            + hint(tr("""
**Hint 1.** Section @@ref:cache@@: what runs at regular times on a machine with systemd, and how to turn it off.
"""))
            + hint(tr("""
**Hint 2.**

- `systemctl list-timers` shows the last run (`LAST`) and the next one (`NEXT`) of each timer: look for the one that runs every
  minute. `systemctl cat` shows what it starts.
- To stop the **service** is not enough: the timer starts it again one minute later.
- `systemctl stop` lasts until the next boot; `systemctl disable` alone does not stop what runs.
"""), level=2)
            + hint(tr("""
**Hint 3.**

```
systemctl disable --now {cleaner}.timer
```
""").format(cleaner=d.cleaner), level=3)
            + instructor(tr("""
**Solution.** `systemctl list-timers` shows `{cleaner}.timer`, which starts `{cleaner}.service` every minute; its script
`/usr/local/sbin/{cleaner}` writes in `/proc/sys/vm/drop_caches`.

```
systemctl disable --now {cleaner}.timer
```

The column `available` was never low: the page cache is given back as soon as a program needs it. Its files may be removed as
well; the evaluation wants the timer neither active nor enabled.
""").format(cleaner=d.cleaner)),
        )
        cleaner = memory[timer]
        seen = "LoadState" in cleaner.show
        self._element("cleaner_stopped", 2, part2, seen and cleaner.show.get("ActiveState") == "inactive",
                      tr("nothing empties the page cache any more"))
        self._element("cleaner_disabled", 2, part2, seen and not cleaner.show.get("UnitFileState", "").startswith("enabled"),
                      tr("nor will it after a reboot"))

        victim, culprit = memory[f"{d.victim}.service"], memory[f"{d.culprit}.service"]
        q2 = self.question_form(
            section=self.section(0),
            title=tr("Killed by the kernel"),
            hash="4525dc577b2a122f",
            description=tr("""
Sections @@ref:oom@@ and @@ref:limits@@. When this machine was started, a service was **killed by the kernel**: the memory was full.
systemd started it again some seconds later, and today nothing shows. Another program had taken the memory; it is a service of
this machine too, started by hand once a month.

**Find both in the log of the kernel.**

- the service that was killed: @@{{victim:[a-z0-9.-]+}}@@
- the service that had taken the memory: @@{{culprit:[a-z0-9.-]+}}@@

**Then make sure that it does not happen again**, for good:

1. the service that was killed must be among the last ones the kernel would choose: an OOM score adjustment of **{adjust}**,
   which its process has now;
2. the service that takes the memory must never have more than **{limit} MiB** (`{limit}M`).
""").format(adjust=d.oom_adjust, limit=d.culprit_mb)
            + hint(tr("""
**Hint 1.** Section @@ref:oom@@ has the command that reads the log of the kernel, and the setting for the first service; section
@@ref:limits@@ the bound for the second one and the two ways to write it.
"""))
            + hint(tr("""
**Hint 2.**

- `journalctl -k -g 'Killed process'` names the victim. After a reboot, the log of the boots before is still there:
  `journalctl -b all -g 'Killed process'` (then without `-k`, which means this boot only).
- For the other one: the table of processes some lines above (`journalctl -b all | grep -A 40 'Tasks state'`). Two programs have a
  large `rss`; one is the victim.
- The adjustment is given to a process when it starts: restart the service, then read `/proc/PID/oom_score_adj`.
- The second service does not run now: a limit set for it counts at its next start. You may start it to see what happens; its
  log then says it.
"""), level=2)
            + hint(tr("""
**Hint 3.** With `systemctl edit` on the first service:

```
[Service]
OOMScoreAdjust={adjust}
```

then `systemctl restart` of that service. On the second one:

```
[Service]
MemoryMax={limit}M
```
""").format(adjust=d.oom_adjust, limit=d.culprit_mb), level=3)
            + instructor(tr("""
**Solution.** `journalctl -b all -g 'Killed process'` shows `Out of memory: Killed process ... ({victim})`: the victim is
**`{victim}`**. In the table above that line, the other large process is **`{culprit}`**, which was growing; it was a little
smaller than the victim at that moment, and was spared.

```
mkdir -p /etc/systemd/system/{victim}.service.d /etc/systemd/system/{culprit}.service.d
printf '[Service]\\nOOMScoreAdjust={adjust}\\n' > /etc/systemd/system/{victim}.service.d/oom.conf
printf '[Service]\\nMemoryMax={limit}M\\n' > /etc/systemd/system/{culprit}.service.d/memory.conf
systemctl daemon-reload
systemctl restart {victim}
```

`systemctl start {culprit}` now ends with `Result=oom-kill` for itself (or finishes slowly, once there is a swap area), and
`{victim}` goes on. `systemctl set-property {culprit} MemoryMax={limit}M` does the second one too; `OOMScoreAdjust` cannot be
set that way.
""").format(victim=d.victim, culprit=d.culprit, adjust=d.oom_adjust, limit=d.culprit_mb)),
            cheat_answers={"final": {"victim": d.victim, "culprit": d.culprit},
                           "solve_part2": {"victim": d.victim, "culprit": d.culprit}},
        )
        self._element("victim", 2, part2, same_service(q2.get("victim"), d.victim), tr("the service that was killed"))
        self._element("culprit", 2, part2, same_service(q2.get("culprit"), d.culprit), tr("the service that had taken the memory"))
        self._element("protected", 3, part2, victim.active and victim.oom_adjust() == (d.oom_adjust, d.oom_adjust),
                      tr("the first one protected, now and after a reboot"))
        self._element("bounded", 3, part2, culprit.memory_max() == (d.culprit_mb * MIB, d.culprit_mb * MIB),
                      tr("the second one bounded, now and after a reboot"))

        self.question_dummy(
            section=self.section(0),
            title=tr("A swap area"),
            hash="a5c8660f7c6cc871",
            description=tr("""
Section @@ref:oom@@. `memory` has no swap at all. The disk `/dev/ubdb` is empty and is for that:

1. make it a swap area, used now and at each boot;
2. set `vm.swappiness` to **{swappiness}**, now and at each boot.
""").format(swappiness=d.swappiness)
            + hint(tr("""
**Hint 1.** The four commands of section @@ref:oom@@, on the whole disk `/dev/ubdb` (no partition is needed), then the file of
`/etc/sysctl.d/` that the same section shows.
"""))
            + hint(tr("""
**Hint 2.**

- To prove the line of `/etc/fstab`: `swapoff /dev/ubdb`, then `swapon -a`, then `swapon --show`.
- The type of the file system in that line is `swap`, and its mount point `none`.
- `sysctl -w` changes the value now and is lost at the reboot; a file of `/etc/sysctl.d/` is read at boot, and now with
  `sysctl -p FILE`. Its name must end with `.conf`.
"""), level=2)
            + hint(tr("""
**Hint 3.** In `/etc/fstab`:

```
/dev/ubdb none swap sw 0 0
```

and in `/etc/sysctl.d/90-swap.conf`:

```
vm.swappiness = {swappiness}
```

`mkswap /dev/ubdb` comes before the first one, `swapon -a` and `sysctl -p /etc/sysctl.d/90-swap.conf` after them.
""").format(swappiness=d.swappiness), level=3)
            + instructor(tr("""
**Solution.**

```
mkswap /dev/ubdb
echo '/dev/ubdb none swap sw 0 0' >> /etc/fstab
systemctl daemon-reload
swapon -a
echo 'vm.swappiness = {swappiness}' > /etc/sysctl.d/90-swap.conf
sysctl -p /etc/sysctl.d/90-swap.conf
```
""").format(swappiness=d.swappiness)),
        )
        swaps = {swap.name: swap for swap in perf.parse_swaps(memory_out["swaps"])}
        self._element("swap_now", 2, part2, "/dev/ubdb" in swaps, tr("the swap area in use"))
        self._element("swap_at_boot", 2, part2, any(device == "/dev/ubdb" and kind == "swap" and "noauto" not in options
                                                    for device, _, kind, options in perf.parse_fstab(memory_out["fstab"])),
                      tr("the swap area used at each boot"))
        self._element("swappiness", 2, part2, norm(memory_out["swappiness"]) == str(d.swappiness)
                      and perf.last_sysctl(memory_out["sysctl"], "vm.swappiness") == str(d.swappiness),
                      tr("vm.swappiness, now and at each boot"))

        # =====================================================================
        # Part 3
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 - A service that waits for its disk"))
        q3 = self.question_form(
            section=self.section(0),
            title=tr("Little data, much waiting"),
            hash="ba627d857808c9cf",
            description=tr("""
Sections @@ref:who@@ and @@ref:disks@@. `disk` has two data disks, on `/srv/{disk1}` and `/srv/{disk2}`, and five services. 200 events
arrive there per second, and one of the services must record each of them; under load it keeps only a few. `load rush` starts
the load.

- the disk that is short (its name, or its directory): @@{{disk:[a-z0-9/.-]+}}@@
- the service that waits for it: @@{{service:[a-z0-9.-]+}}@@

**Then correct the settings of that service**, in its file of `/etc`:

1. it must record in the directory **`{directory}`** (it makes it), on the other disk;
2. it must flush what it has written **every {flush} seconds**, no longer at each event: the owner of the data accepts to lose
   that much when the power goes.

The service must run with these settings. Its log says how many events it records per second.
""").format(disk1=d.disk_names[0], disk2=d.disk_names[1], directory=d.new_directory, flush=d.flush)
            + hint(tr("""
**Hint 1.** The columns of section @@ref:disks@@ tell which disk is short: the one whose requests wait, not the one that carries the
most data. The settings are explained in the file itself.
"""))
            + hint(tr("""
**Hint 2.**

- `iostat -xN 1 3`: compare `wkB/s`, `w_await` and `%util` of the two disks. Do not count the first report. `/dev/ubdb` and
  `/dev/ubdc` are the disks under the two names.
- `pidstat -d 2 1` shows two services that write. The one with the large `kB_wr/s` is not the one that waits: look at `iodelay`, or
  at the state `D` in `ps -eo stat,comm`. `jbd2/...` is not a service: it is the kernel, writing the journal of a file system.
- The settings are read when the service starts: `systemctl restart`, then `journalctl -u NAME -f` under load (one line every ten
  seconds).
"""), level=2)
            + hint(tr("""
**Hint 3.** In the file of the service (`/etc/NAME.conf`):

```
directory = {directory}
flush = {flush}
```

then `systemctl restart NAME`.
""").format(directory=d.new_directory, flush=d.flush), level=3)
            + instructor(tr("""
**Solution.** Under `load rush`, `iostat -xN 1 3` shows **`{slow}`** at 100 % with a `w_await` above {delay} ms for a few KiB per
second, while `{fast}` takes megabytes and answers at once. `pidstat -d 2 1` shows the large writes of `{copier}` and the small ones
of **`{writer}`**, the only service with an `iodelay` (`jbd2/dm-...` is the journal of the file system, a thread of the kernel).

```
sed -i -e 's#^directory = .*#directory = {directory}#' -e 's#^flush = .*#flush = {flush}#' /etc/{writer}.conf
systemctl restart {writer}
```

Each event cost one flush, and each flush several requests of {delay} ms: a few events per second, whatever the processor. The new
directory alone would do on this fast disk; the flush every {flush} seconds makes the service independent of the disk.
""").format(slow=d.slow_name, fast=d.fast_name, delay=d.disk_delay, copier=d.copier, writer=d.writer, directory=d.new_directory,
            flush=d.flush)),
            cheat_answers={"final": {"disk": d.slow_name, "service": d.writer},
                           "solve_part3": {"disk": d.slow_name, "service": d.writer}},
        )
        slow_names = perf.disk_names(d.slow_name, f"/dev/ubd{'bc'[d.slow]}", d.slow)
        writer = disk[f"{d.writer}.service"]
        settings, running = perf.parse_settings(disk_out["settings"]), perf.parse_settings(disk_out["running"])

        def set_and_running(key: str, value: str) -> bool:
            path = key == "directory"
            return writer.active and all(same(found.get(key), value, case=True, path=path) for found in (settings, running))

        self._element("disk", 3, part3, any(same(q3.get("disk"), name, path=True) for name in slow_names), tr("the disk that is short"))
        self._element("service", 3, part3, same_service(q3.get("service"), d.writer), tr("the service that waits for it"))
        self._element("directory", 5, part3, set_and_running("directory", d.new_directory), tr("the service records on the other disk"))
        self._element("flush", 5, part3, set_and_running("flush", str(d.flush)), tr("the service flushes at the interval asked"))

        # =====================================================================
        # Part 4
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 - Limits"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Three noisy neighbours"),
            hash="ddd46f0d2f2dd500",
            description=tr("""
Section @@ref:limits@@. `limits` runs a shop, the service `{shop}`, which computes a report in about half a second when it is alone.
Three other services share the machine; they are useful, may be slow, and must not harm the shop. Under `load rush`, read
`journalctl -u {shop} -f`: the same report takes two or three times as long.

Bound the three services, **now and for good** (a reboot must change nothing):

| service | what it does | limit |
|---------|--------------|-------|
| `{spinner}` | computes with several processes | **{quota} %** of the processor |
| `{reader}` | reads a very large file again and again | **{memory} MiB** of memory (`{memory}M`) |
| `{saver}` | copies large files to `{data}` | writes at **{rate} MB per second** at most (`{rate}M`) on the disk of `{data}` |

The three services must still run. Read the log of the shop again at the end.
""").format(shop=SHOP, spinner=d.spinner, reader=d.reader, saver=d.saver, quota=d.quota, memory=d.reader_mb, rate=d.write_mb,
            data=SHOP_DATA)
            + hint(tr("""
**Hint 1.** The table of section @@ref:limits@@ has the three lines, and the end of the section the two ways to write them for good.
"""))
            + hint(tr("""
**Hint 2.**

- With `systemctl edit`, the title `[Service]` comes first, and the lines between the two comments of the file only are kept.
- After a drop-in, `systemctl daemon-reload` is not enough: `systemctl show` gives the new limit, the running service keeps the old
  one. Restart the service.
- `systemctl set-property --runtime` is lost at the next boot. `systemctl cat NAME` shows where each line comes from: a path that
  starts with `/run` is not for good.
- `IOWriteBandwidthMax` takes two words, a path and a rate.
"""), level=2)
            + hint(tr("""
**Hint 3.** One line in the section `[Service]` of a drop-in of each service:

```
CPUQuota={quota}%
```

for `{spinner}`,

```
MemoryMax={memory}M
```

for `{reader}`, and for `{saver}`:

```
IOWriteBandwidthMax={data} {rate}M
```
""").format(spinner=d.spinner, reader=d.reader, saver=d.saver, quota=d.quota, memory=d.reader_mb, rate=d.write_mb, data=SHOP_DATA),
                   level=3)
            + instructor(tr("""
**Solution.** In three commands, applied at once and kept in `/etc/systemd/system.control/`:

```
systemctl set-property {spinner} CPUQuota={quota}%
systemctl set-property {reader} MemoryMax={memory}M
systemctl set-property {saver} 'IOWriteBandwidthMax={data} {rate}M'
```

or with `systemctl edit` and the same lines under `[Service]`. The kernel shows them in
`/sys/fs/cgroup/system.slice/{spinner}.service/cpu.max` and in `memory.max` and `io.max` of the two others. The reader is never killed:
the memory it uses is page cache, which it gives back. The shop does not get the whole processor back: `{reader}` still
computes; the bonus on the slices deals with that.
""").format(spinner=d.spinner, reader=d.reader, saver=d.saver, quota=d.quota, memory=d.reader_mb, rate=d.write_mb, data=SHOP_DATA)),
        )
        spinner, reader, saver = (limits[f"{name}.service"] for name in (d.spinner, d.reader, d.saver))
        quota_now, quota_later = spinner.cpu_quota()
        memory_now, memory_later = reader.memory_max()
        write_now, write_later = saver.write_max()
        rate = d.write_mb * 10 ** 6
        on_data = lambda found: any(path in (SHOP_DATA, "/dev/ubdb", "98:16") and rate <= value <= rate * 1.05 for path, value in found.items())
        self._element("cpu_now", 4, part4, spinner.active and quota_now == d.quota, tr("the first service bounded, in effect"))
        self._element("cpu_boot", 2, part4, quota_later == d.quota, tr("and after a reboot"))
        self._element("memory_now", 4, part4, reader.active and memory_now == d.reader_mb * MIB,
                      tr("the second service bounded, in effect"))
        self._element("memory_boot", 2, part4, memory_later == d.reader_mb * MIB, tr("and after a reboot"))
        self._element("write_now", 4, part4, saver.active and on_data(write_now), tr("the third service bounded, in effect"))
        self._element("write_boot", 2, part4, on_data(write_later), tr("and after a reboot"))

        # =====================================================================
        # Part 5
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 - What happened that day"))
        bad_day = d.days[d.bad_day]
        q5 = self.question_form(
            section=self.section(0),
            title=tr("One bad hour in three days"),
            hash="0e6412653bd95358",
            description=tr("""
Section @@ref:sar@@. The users of `history` complain: on one of the days {first}, {second} and {third}, during the working hours
(08:00 to 18:00), nothing answered for some time. Since then everything is fine. The records of these days are in
`/var/log/sysstat/`, one line every ten minutes, and the jobs of the machine have a log, `{log}`.

- the day of the slowdown (as in `{example}`, or the number of the day): @@{{day:[0-9/-]+}}@@
- when it began (`HH:MM`, within ten minutes): @@{{time:[0-9:hH.]+}}@@
- the disk that was short (its name in `sar`): @@{{disk:[a-z0-9/-]+}}@@
- the job that caused it: @@{{job:[a-z0-9-]+}}@@

A busy processor harms nobody when nobody waits long for it: look for the moment when processes were **blocked**.
""").format(first=d.days[0], second=d.days[1], third=d.days[2], log=JOB_LOG, example=d.days[0])
            + hint(tr("""
**Hint 1.** Section @@ref:sar@@: the command with `-q` for each of the three files, then `-d` for the right one. The log of the jobs has
one line when a job starts and one when it finishes.
"""))
            + hint(tr("""
**Hint 2.**

- `sar -q -f /var/log/sysstat/saDD -s 08:00:00 -e 18:00:00`: the last column, `blocked`, is at 0 all day but once.
- A high `runq-sz` with `blocked` at 0 is a calculation, not the slowdown the users speak of.
- A line speaks of the ten minutes **before** its time.
- `sar -d` shows each disk; another disk works hard every night, when nobody complains.
- The job looked for starts when the slowdown starts and ends with it. One that was over before, or that started in the middle, is
  not the cause.
"""), level=2)
            + hint(tr("""
**Hint 3.**

```
for f in /var/log/sysstat/sa??; do echo $f; sar -q -f $f -s 08:00:00 -e 18:00:00 | awk '$NF > 0'; done
```

shows the lines with blocked processes; then `sar -d -f FILE -s START -e END` around that time, and `grep` of the day in `{log}`.
""").format(log=JOB_LOG), level=3)
            + instructor(tr("""
**Solution.** `sar -q` shows blocked processes (about {waiting}) on **{day}** only, on the lines {first} to {last}: the slowdown began at
**{start}** and lasted {minutes} minutes. `sar -d -f /var/log/sysstat/sa{number}` shows **{disk}** at 100 % on these lines, with a long
`await`; the other disk is busy between 02:00 and 02:40 each night. In `{log}`, **{job}** started at {start} that day and finished
with the slowdown.

On {peak} from {peak_start} the processor was busy (`runq-sz` at 4): a decoy, nobody was blocked. Accepted: a start from ten minutes
before {start} to {latest}, `/dev/{disk}`, the date or the number of the day.
""").format(waiting=d.bad_waiting, day=bad_day, number=bad_day[-2:], first=clock(d.bad_start + 10), last=clock(d.bad_start + d.bad_minutes),
            start=clock(d.bad_start)[:5], latest=clock(d.bad_start + 20)[:5], minutes=d.bad_minutes, disk=d.bad_disk_name, log=JOB_LOG,
            job=d.jobs[0], peak=d.days[d.peak_day], peak_start=clock(d.peak_start)[:5])),
            cheat_answers={"final": {"day": bad_day, "time": clock(d.bad_start)[:5], "disk": d.bad_disk_name, "job": d.jobs[0]},
                           "solve_part5": {"day": bad_day, "time": clock(d.bad_start)[:5], "disk": d.bad_disk_name, "job": d.jobs[0]}},
        )
        typed = minutes_of(q5.get("time"))
        minor = 16 * d.bad_disk
        self._element("day", 2, part5, same_day(q5.get("day"), bad_day), tr("the day of the slowdown"))
        self._element("time", 3, part5, typed is not None and d.bad_start - 10 <= typed <= d.bad_start + 20, tr("when it began"))
        self._element("disk_then", 2, part5, any(same(q5.get("disk"), name) for name in (
            d.bad_disk_name, f"/dev/{d.bad_disk_name}", f"dev98-{minor}")), tr("the disk that was short"))
        self._element("job", 3, part5, same(q5.get("job"), d.jobs[0]), tr("the job that caused it"))

        self.question_dummy(
            section=self.section(0),
            title=tr("The next time"),
            hash="f083e01b77c77569",
            description=tr("""
Section @@ref:sar@@. Somebody has turned the collection off since. Turn it on again on `history`, now and at each boot, with one
measure every **{minutes} minutes** instead of ten: a short slowdown will show.
""").format(minutes=d.collect_minutes)
            + hint(tr("""
**Hint 1.** The end of section @@ref:sar@@: the timer that takes the measures, and how to change the times of a timer.
"""))
            + hint(tr("""
**Hint 2.**

- `systemctl enable --now` on the service `sysstat`: it brings its timers with it (`systemctl cat sysstat` shows the lines `Also=`). The
  timer enabled alone is not started at the next boot.
- `systemctl list-timers` shows the next run. When the measures come both every ten minutes and at your times, the empty line
  `OnCalendar=` is missing.
- `systemd-analyze calendar --iterations=4 '*:0/30'` shows the next four times of an expression.
"""), level=2)
            + hint(tr("""
**Hint 3.** `systemctl edit {timer}`:

```
[Timer]
OnCalendar=
OnCalendar=*:0/{minutes}
```

then `systemctl enable --now sysstat`.
""").format(timer=COLLECT, minutes=d.collect_minutes), level=3)
            + instructor(tr("""
**Solution.**

```
mkdir -p /etc/systemd/system/{timer}.d
printf '[Timer]\\nOnCalendar=\\nOnCalendar=*:0/{minutes}\\n' > /etc/systemd/system/{timer}.d/interval.conf
systemctl daemon-reload
systemctl enable --now sysstat
```

`systemctl list-timers` shows the next measure less than {minutes} minutes away. `{timer}` has `WantedBy=sysstat.service`: enabled alone, it
runs now (`--now`) and is not started at the next boot; no point then for the first element. The empty line `OnCalendar=` is the
other usual mistake.
""").format(timer=COLLECT, minutes=d.collect_minutes)),
        )
        collect = history[COLLECT]
        # who starts the timer at boot: the service of the package, when it is enabled itself, or a target
        starters = collect.show.get("WantedBy", "").split()
        started_at_boot = any(name.endswith(".target") for name in starters) or (SYSSTAT in starters and history[SYSSTAT].enabled)
        self._element("collection", 2, part5, collect.active and collect.enabled and started_at_boot,
                      tr("the collection on, now and at each boot"))
        self._element("interval", 2, part5, perf.timer_period(collect.show) == d.collect_minutes, tr("the interval between two measures"))

        # =====================================================================
        # Part 6
        # =====================================================================
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 - Three tickets"))
        self._tickets(d, part6, tickets, tickets_out)

        # =====================================================================
        # Bonuses
        # =====================================================================
        bonus = self.add_grade_part(no_tr("bonus_pressure"), tr("Bonus - An alert on the pressure"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: which resource is under pressure?"),
            hash="719235594a852594",
            description=tr("""
Section @@ref:pressure@@. On `disk`, write the program **`{alert}`** (a shell script, or any language of the machine):

```
pressure-alert THRESHOLD FILE...
```

Each `FILE` has the format of `/proc/pressure/*`. For each file, in the order given, whose `some avg10` is **greater** than
`THRESHOLD` (a whole number), it prints one line: the name of the file **without its directory**, a space, the value as it is in the
file. It exits with **1** when it has printed something, else with **0**.

```
$ pressure-alert 10 /proc/pressure/cpu /proc/pressure/io
io 42.17
$ echo $?
1
```

Then make it run **every {minutes} minutes**, at each boot too: `pressure-alert.timer` starts `pressure-alert.service`, which gives it the
threshold **{threshold}** and the three files of `/proc/pressure`. When a resource is short, the service is *failed* and its log says
which one.

The evaluation runs your program on other files than those of this machine.
""").format(alert=ALERT, minutes=d.alert_minutes, threshold=d.alert_threshold)
            + hint(tr("""
**Hint 1.** The format of the files is in section @@ref:pressure@@, and a timer in section @@ref:sar@@. Each file has two lines: one of them
only counts, and one of its values.
"""))
            + hint(tr("""
**Hint 2.**

- The values have decimals: `[ 9.50 -gt 10 ]` is an error in the shell, and as **texts** `9.50` is greater than `10`. `awk` compares
  numbers: `value + 0 > threshold + 0`.
- `split($2, part, "=")` cuts `avg10=42.17`; in `awk`, `FILENAME` is the file being read.
- A value equal to the threshold prints nothing.
- Try it on a file of your own: `printf 'some avg10=9.50 avg60=0.00 avg300=0.00 total=1\\n' > /tmp/io`.
- The program must be executable (`chmod +x`) and start with a line `#!`. The service is of the type `oneshot`; only the **timer** is
  enabled.
"""), level=2)
            + hint(tr("""
**Hint 3.** The body of the program:

```
#!/bin/sh
threshold=$1
shift
awk -v threshold="$threshold" '
    $1 == "some" {{ split($2, part, "=")
                   if (part[2] + 0 > threshold + 0) {{ name = FILENAME; sub(".*/", "", name); print name, part[2]; found = 1 }} }}
    END {{ exit found }}' "$@"
```

The two units need these lines, in the sections `[Service]` and `[Timer]`:

```
ExecStart={alert} {threshold} /proc/pressure/cpu /proc/pressure/io /proc/pressure/memory
OnCalendar=*:0/{minutes}
```

The service also has `Type=oneshot`, the timer a section `[Install]` with `WantedBy=timers.target`.
""").format(alert=ALERT, minutes=d.alert_minutes, threshold=d.alert_threshold), level=3)
            + instructor(tr("""
**Solution.** `{alert}` (mode 755):

```
{script}```

`/etc/systemd/system/pressure-alert.service`:

```
{service}```

`/etc/systemd/system/pressure-alert.timer`:

```
{timer}```

then `systemctl daemon-reload` and `systemctl enable --now pressure-alert.timer`. The hidden files hold a value below 10 with decimals, a
value equal to the threshold, and high values in `full`, `avg60` and `avg300`, which do not count.
""").format(alert=ALERT, script=perf.alert_script(), service=alert_units(d)["pressure-alert.service"],
            timer=alert_units(d)["pressure-alert.timer"])),
        )
        pressure_timer, pressure_service = disk["pressure-alert.timer"], disk["pressure-alert.service"]
        started = re.sub(r"['\"]", " ", " ".join(pressure_service.after_boot("ExecStart"))).split()
        three_files = set(PRESSURE_FILES) <= set(started) or "/proc/pressure/*" in started
        self._element("alert", 4, bonus, cases_passed(alert_runs, alert_cases) == len(alert_cases),
                      tr("the program, on files it does not know"), bonus=True)
        self._element("alert_timer", 2, bonus, pressure_timer.active and pressure_timer.enabled
                      and perf.timer_period(pressure_timer.show) == d.alert_minutes
                      and str(d.alert_threshold) in started and three_files,
                      tr("its service and its timer"), bonus=True)

        bonus = self.add_grade_part(no_tr("bonus_slices"), tr("Bonus - Shares"))
        noisy = (d.spinner, d.reader, d.saver)
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: two slices"),
            hash="4af86dcf5c49bc32",
            description=tr("""
Section @@ref:slices@@. On `limits`, give the shop its share of the processor whatever the others do, without holding them back when the
machine is idle:

| slice | services | settings |
|-------|----------|----------|
| `front.slice` | `{shop}` | processor weight **{front}** |
| `batch.slice` | `{one}`, `{two}`, `{three}` | processor weight **{batch}**, **{memory} MiB** of memory for all of them (`{memory}M`) |

The four services run in their slice, now and after a reboot. The limits of part 4, if you have set them, stay.
""").format(shop=SHOP, one=d.spinner, two=d.reader, three=d.saver, front=d.front_weight, batch=d.batch_weight, memory=d.batch_mb)
            + hint(tr("""
**Hint 1.** Section @@ref:slices@@ shows the file of a slice, and the line of a service that joins it.
"""))
            + hint(tr("""
**Hint 2.**

- The settings of a slice are in a section `[Slice]`, those of a service in `[Service]`.
- `systemctl daemon-reload`, then a **restart** of each service: a running service does not change its slice.
- `systemd-cgls` shows who is where; `systemctl show NAME -p Slice -p ControlGroup` too.
- `systemctl set-property` cannot change `Slice`: use a drop-in.
"""), level=2)
            + hint(tr("""
**Hint 3.** `/etc/systemd/system/batch.slice`:

```
[Slice]
CPUWeight={batch}
MemoryMax={memory}M
```

`/etc/systemd/system/front.slice` has the title and `CPUWeight={front}`. In a drop-in of `{shop}`, and with `batch.slice` in one of each of the
three others:

```
[Service]
Slice=front.slice
```
""").format(shop=SHOP, front=d.front_weight, batch=d.batch_weight, memory=d.batch_mb), level=3)
            + instructor(tr("""
**Solution.**

```
printf '[Slice]\\nCPUWeight={front}\\n' > /etc/systemd/system/front.slice
printf '[Slice]\\nCPUWeight={batch}\\nMemoryMax={memory}M\\n' > /etc/systemd/system/batch.slice
mkdir -p /etc/systemd/system/{shop}.service.d
printf '[Service]\\nSlice=front.slice\\n' > /etc/systemd/system/{shop}.service.d/slice.conf
for s in {one} {two} {three}; do
    mkdir -p /etc/systemd/system/$s.service.d
    printf '[Service]\\nSlice=batch.slice\\n' > /etc/systemd/system/$s.service.d/slice.conf
done
systemctl daemon-reload
systemctl restart {shop} {one} {two} {three}
```

Under `load rush`, the report of the shop takes nearly the time it takes alone: {front} against {batch}.
""").format(shop=SHOP, one=d.spinner, two=d.reader, three=d.saver, front=d.front_weight, batch=d.batch_weight, memory=d.batch_mb)),
        )

        def in_slice(name: str, group: str) -> bool:
            unit = limits[f"{name}.service"]
            return (unit.active and unit.show.get("ControlGroup", "").startswith(f"/{group}/")
                    and unit.after_boot("Slice")[-1:] == [group])

        front, batch = limits["front.slice"], limits["batch.slice"]
        self._element("shop_slice", 2, bonus, in_slice(SHOP, "front.slice") and front.kernel.get("cpu.weight") == str(d.front_weight)
                      and front.after_boot("CPUWeight")[-1:] == [str(d.front_weight)], tr("the shop in its slice, with its weight"), bonus=True)
        self._element("batch_slice", 2, bonus, all([in_slice(name, "batch.slice") for name in noisy])
                      and batch.kernel.get("cpu.weight") == str(d.batch_weight)
                      and batch.after_boot("CPUWeight")[-1:] == [str(d.batch_weight)]
                      and batch.memory_max() == (d.batch_mb * MIB, d.batch_mb * MIB),
                      tr("the three others in theirs, with its weight and its memory"), bonus=True)

        bonus = self.add_grade_part(no_tr("bonus_zram"), tr("Bonus - Swap in memory"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: a compressed swap area"),
            hash="70b8445fc47f5a14",
            description=tr("""
Section @@ref:zram@@. On `memory`, add a swap area of **{size} MiB** on `/dev/zram0`, preferred to every area on a disk (a priority above
theirs), used now and made again at each boot.
""").format(size=d.zram_mb)
            + hint(tr("""
**Hint 1.** The four commands of section @@ref:zram@@, then the paragraph after them for the boot.
"""))
            + hint(tr("""
**Hint 2.**

- `zramctl --size` fails with `Device or resource busy` when the area is in use: `swapoff /dev/zram0` first, then
  `zramctl --reset /dev/zram0`.
- `swapon --show` gives the priorities (`PRIO`); without `-p`, a new area comes after the others.
- A script run by a service must be executable and start with a line `#!`. `systemctl enable` the service, then `reboot` to prove it.
"""), level=2)
            + hint(tr("""
**Hint 3.** The script `/usr/local/sbin/zram-swap`:

```
#!/bin/sh
modprobe zram
zramctl --size {size}M /dev/zram0
mkswap /dev/zram0
swapon -p 100 /dev/zram0
```

and the section `[Service]` of `/etc/systemd/system/zram-swap.service`:

```
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/zram-swap
```

It also needs a section `[Install]` with `WantedBy=multi-user.target`, or it cannot be enabled.
""").format(size=d.zram_mb), level=3)
            + instructor(tr("""
**Solution.** `/usr/local/sbin/zram-swap` (mode 755):

```
{script}```

`/etc/systemd/system/zram-swap.service`:

```
{unit}```

then `systemctl daemon-reload` and `systemctl enable --now zram-swap`. A file of `/etc/modules-load.d/`, a rule of udev and a line of
`/etc/fstab` do it as well.
""").format(script=zram_script(d), unit=ZRAM_UNIT)),
        )
        zram = swaps.get("/dev/zram0")
        at_boot = memory_out["zram_boot"]
        self._element("zram_now", 2, bonus, zram is not None and norm(memory_out["zram"]) == str(d.zram_mb * MIB)
                      and all(zram.priority > swap.priority for swap in swaps.values() if swap is not zram),
                      tr("the compressed area in use, before the disks"), bonus=True)
        self._element("zram_at_boot", 2, bonus, "zram" in at_boot and re.search(r"swapon|zram0\S*\s+\S+\s+swap\s", at_boot) is not None,
                      tr("the compressed area made at each boot"), bonus=True)

    # -- the tickets -------------------------------------------------------------

    def _ticket_repaired(self, d, fault: str, units, out) -> tuple[bool, bool]:
        """Whether the cause of a ticket is removed for good, and whether the service runs without it."""
        unit = units[f"{d.ticket_services[fault]}.service"]
        settings = perf.parse_settings(out.get(f"settings.{fault}"))
        running = perf.parse_settings(out.get(f"running.{fault}"))

        def number(found: Dict[str, str], key: str) -> float | None:
            value = found.get(key, "")
            return float(value) if re.fullmatch(r"\d+(\.\d+)?", value) else None

        if fault == QUOTA:
            now, later = unit.cpu_quota()
            return bool(unit.files) and (later is None or later >= 100), unit.active and (now is None or now >= 100)
        if fault == CACHE:
            size, used = number(settings, "cache_mb"), number(running, "cache_mb")
            return size is not None and 1 <= size <= MAX_CACHE_MB, unit.active and used is not None and 1 <= used <= MAX_CACHE_MB
        if fault == SYNC:
            lines = [options for _, point, _, options in perf.parse_fstab(out["fstab"]) if point == f"/srv/{d.store_disk}"]
            now = norm(out["mount"]).split(",")
            return (len(lines) == 1 and "sync" not in lines[0] and "noauto" not in lines[0],
                    unit.active and "rw" in now and "sync" not in now)
        if fault == FORKS:
            pause, used = number(settings, "interval"), number(running, "interval")
            return pause is not None and pause >= MIN_INTERVAL, unit.active and used is not None and used >= MIN_INTERVAL
        later = unit.after_boot("TasksMax")[-1:]
        enough = not later or later[0] == "infinity" or later[0].endswith("%") or (later[0].isdigit() and int(later[0]) > CUSTOMERS)
        return bool(unit.files) and enough, unit.active and number(running, "workers") == CUSTOMERS

    def _tickets(self, d, part, units, out):
        s = d.ticket_services
        complaints = {
            QUOTA: tr("""
"The reports of `{service}` need one second of computing. Each one takes ten seconds, even when the machine has nothing else to do."
The log of the service gives both figures.
""").format(service=s[QUOTA]),
            CACHE: tr("""
"The whole machine crawls: a simple `ls` takes seconds, and the disk works all the time, although no service writes much."
"""),
            SYNC: tr("""
"`{service}` saves {count} small files at a time in `/srv/{disk}`. It was immediate; it now takes many seconds, since the disk was mounted
again last week." The log of the service gives the time.
""").format(service=s[SYNC], count=CUSTOMERS, disk=d.store_disk),
            FORKS: tr("""
"The processor is at 100 %, and `top` shows no program that uses it: a few percent here and there."
"""),
            TASKS: tr("""
"`{service}` sends customers away, with {count} of them only, while the processor, the memory and the disks are idle."
""").format(service=s[TASKS], count=CUSTOMERS),
        }
        first = {
            QUOTA: tr("""
**Hint 1.** A service that is slow on an idle host is held back: the end of section @@ref:limits@@.
"""),
            CACHE: tr("""
**Hint 1.** Read `vmstat 1` as in section @@ref:vmstat@@: is the disk the cause, or a consequence?
"""),
            SYNC: tr("""
**Hint 1.** The paragraph on writes of section @@ref:disks@@. The service itself asks for no flush.
"""),
            FORKS: tr("""
**Hint 1.** The last of the four lines "How to read it" of section @@ref:vmstat@@, and the end of the list of section @@ref:who@@.
"""),
            TASKS: tr("""
**Hint 1.** The log of the service, at its start, has a message that is in the table of section @@ref:limits@@.
"""),
        }
        second = {
            QUOTA: tr("""
**Hint 2.** `systemctl cat {service}` shows the unit **and its drop-ins**; `systemctl show {service} -p CPUQuotaPerSecUSec` what is in effect. A
drop-in is a file: remove it, or add a later one with an empty value; then `systemctl daemon-reload`, and restart the service.
""").format(service=s[QUOTA]),
            CACHE: tr("""
**Hint 2.** `si` and `so` are high: the memory is short. `pidstat -r 2 1` shows which service has the most page faults (`majflt/s`). Then read
its settings in `/etc`, and compare the size it asks for with `free -m`. They are read when the service starts.
"""),
            SYNC: tr("""
**Hint 2.** `findmnt /srv/{disk}` shows the options in use: one of them makes each write wait. Two places to correct: `/etc/fstab` for the
next boot, and the mounted file system. The remount must name the opposite option: `async`.
""").format(disk=d.store_disk),
            FORKS: tr("""
**Hint 2.** `cs` is far higher in `vmstat 1` than after `load stop`, and the last figure of `/proc/loadavg` runs: processes are
started one after another. `ps -ef --forest`, several times, shows under which service. Its settings in `/etc` have a number of seconds.
"""),
            TASKS: tr("""
**Hint 2.** `journalctl -u {service}` says how many workers it could start, and why not the others. `systemctl show {service} -p TasksMax -p
TasksCurrent` gives the bound, `systemctl cat {service}` the file it comes from. {count} workers and the program itself must fit.
""").format(service=s[TASKS], count=CUSTOMERS),
        }
        third = {
            QUOTA: tr("""
**Hint 3.**

```
rm /etc/systemd/system/{service}.service.d/50-test.conf
systemctl daemon-reload
systemctl restart {service}
```
""").format(service=s[QUOTA]),
            CACHE: tr("""
**Hint 3.** In `/etc/{service}.conf`:

```
cache_mb = {size}
```

then `systemctl restart {service}`.
""").format(service=s[CACHE], size=GOOD_CACHE_MB),
            SYNC: tr("""
**Hint 3.** Without `sync`, the line of `/etc/fstab` is:

```
/dev/mapper/{disk} /srv/{disk} ext4 defaults 0 0
```

then `mount -o remount,async /srv/{disk}`.
""").format(disk=d.store_disk),
            FORKS: tr("""
**Hint 3.** In `/etc/{service}.conf`:

```
interval = {pause}
```

then `systemctl restart {service}`.
""").format(service=s[FORKS], pause=GOOD_INTERVAL),
            TASKS: tr("""
**Hint 3.** With `systemctl edit {service}`:

```
[Service]
TasksMax=100
```

then `systemctl restart {service}`.
""").format(service=s[TASKS]),
        }
        solutions = {
            QUOTA: instructor(tr("""
**Solution.** `systemctl cat {service}` shows a drop-in left by a test, `50-test.conf`, with `CPUQuota={quota}%`: one second of computing takes
ten.

```
rm /etc/systemd/system/{service}.service.d/50-test.conf
systemctl daemon-reload
systemctl restart {service}
```
""").format(service=s[QUOTA], quota=LEFT_QUOTA)),
            CACHE: instructor(tr("""
**Solution.** `si` and `so` are high: the memory is short, and the disk busy because of it. `pidstat -r 2 1` shows `{service}`, whose cache
({size} MiB, `/etc/{service}.conf`) is larger than what the machine can give.

```
sed -i 's/^cache_mb = .*/cache_mb = {good}/' /etc/{service}.conf
systemctl restart {service}
```

Accepted: up to {most} MiB.
""").format(service=s[CACHE], size=CACHE_MB, good=GOOD_CACHE_MB, most=MAX_CACHE_MB)),
            SYNC: instructor(tr("""
**Solution.** `/srv/{disk}` is mounted with `sync`: each small file waits several times for a disk that needs {delay} ms per request.

```
sed -i 's/defaults,sync/defaults/' /etc/fstab
systemctl daemon-reload
mount -o remount,async /srv/{disk}
```
""").format(disk=d.store_disk, delay=d.ticket_delay)),
            FORKS: instructor(tr("""
**Solution.** `{service}` starts a check of some milliseconds without any pause (`interval = 0`): no process lives long enough to be seen.

```
sed -i 's/^interval = .*/interval = {pause}/' /etc/{service}.conf
systemctl restart {service}
```

Accepted: {least} seconds or more.
""").format(service=s[FORKS], pause=GOOD_INTERVAL, least=MIN_INTERVAL)),
            TASKS: instructor(tr("""
**Solution.** The log says `Resource temporarily unavailable`: the unit of `{service}` has `TasksMax={left}`, for {count} workers.

```
sed -i '/^TasksMax=/d' /etc/systemd/system/{service}.service
systemctl daemon-reload
systemctl restart {service}
```

Accepted: any bound above {count}.
""").format(service=s[TASKS], left=LEFT_TASKS, count=CUSTOMERS)),
        }
        for number, (fault, value) in enumerate(zip(d.tickets, ("e3fbfbed1df13513", "6d96cbf72443066e", "b39dfe3b1b493b28")), 1):
            self.question_dummy(
                section=self.section(0),
                title=tr("Ticket {number}").format(number=number),
                hash=value,
                description=tr("""
On `tickets`, `load ticket{number}` shows what this complaint speaks of:
""").format(number=number) + complaints[fault] + tr("""
Find the cause, remove it **for good**, and leave the service running without it. The three tickets have three different causes.
""") + hint(first[fault]) + hint(second[fault], level=2) + hint(third[fault], level=3) + solutions[fault],
            )
            repaired, running = self._ticket_repaired(d, fault, units, out)
            self._element(f"ticket{number}_cause", 3, part, repaired, tr("ticket {number}: the cause removed for good").format(number=number))
            self._element(f"ticket{number}_running", 3, part, running,
                          tr("ticket {number}: the service runs without it").format(number=number))


_TRANSLATIONS = {}
