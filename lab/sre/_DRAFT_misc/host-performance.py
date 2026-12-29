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

Written in English first, its French in ``_TRANSLATIONS['fr']``.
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

title = tr("Why is this host slow? Processor, memory, disks, limits and history",
           fr="Pourquoi cet hôte est-il lent ? Processeur, mémoire, disques, limites et historique")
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
- A process that lives for some milliseconds is never in a list taken every second. `ps`, run several times, shows its parent.
  The number of the last process created gives these starts away too: `cat /proc/loadavg` twice (the last figure).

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

    @sre_state(user_allowed=True, description=tr("Start part 1 again: the machine triage as at the beginning.",
                                                 fr="Recommencer la partie 1 : la machine triage comme au début."))
    def restart_part1(self):
        self._start("triage", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start part 2 again: the machine memory as at the beginning.",
                                                 fr="Recommencer la partie 2 : la machine memory comme au début."))
    def restart_part2(self):
        self._start("memory", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start part 3 again: the machine disk as at the beginning.",
                                                 fr="Recommencer la partie 3 : la machine disk comme au début."))
    def restart_part3(self):
        self._start("disk", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start part 4 again: the machine limits as at the beginning.",
                                                 fr="Recommencer la partie 4 : la machine limits comme au début."))
    def restart_part4(self):
        self._start("limits", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start part 5 again: the machine history as at the beginning.",
                                                 fr="Recommencer la partie 5 : la machine history comme au début."))
    def restart_part5(self):
        self._start("history", fresh=True)

    @sre_state(user_allowed=True, description=tr("Start part 6 again: the machine tickets as at the beginning.",
                                                 fr="Recommencer la partie 6 : la machine tickets comme au début."))
    def restart_part6(self):
        self._start("tickets", fresh=True)

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the typed answers only).",
                                                  fr="Partie 1 : solution (les réponses saisies seulement)."))
    def solve_part1(self):
        pass

    @sre_state(user_allowed=False, description=tr("Part 2: solution (the timer, the two services, the swap area; answers typed).",
                                                  fr="Partie 2 : solution (le timer, les deux services, la zone de swap ; réponses saisies)."))
    def solve_part2(self):
        uml.guest_script(self, "memory", solve_memory(self.data))

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the settings of the service; answers typed).",
                                                  fr="Partie 3 : solution (les réglages du service ; réponses saisies)."))
    def solve_part3(self):
        uml.guest_script(self, "disk", solve_disk(self.data))

    @sre_state(user_allowed=False, description=tr("Part 4: solution (the three limits).",
                                                  fr="Partie 4 : solution (les trois limites)."))
    def solve_part4(self):
        uml.guest_script(self, "limits", solve_limits(self.data))

    @sre_state(user_allowed=False, description=tr("Part 5: solution (the collection; answers typed).",
                                                  fr="Partie 5 : solution (la collecte ; réponses saisies)."))
    def solve_part5(self):
        uml.guest_script(self, "history", solve_history(self.data))

    @sre_state(user_allowed=False, description=tr("Part 6: solution (three repairs).",
                                                  fr="Partie 6 : solution (trois réparations)."))
    def solve_part6(self):
        d = self.data
        uml.guest_script(self, "tickets", "".join(solve_ticket(d, fault) for fault in d.tickets))

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the script and its timer).",
                                                  fr="Bonus : solution (le script et son timer)."))
    def solve_bonus_pressure(self):
        uml.guest_script(self, "disk", solve_pressure(self.data))

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the two slices).",
                                                  fr="Bonus : solution (les deux slices)."))
    def solve_bonus_slices(self):
        uml.guest_script(self, "limits", solve_slices(self.data))

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the compressed swap area).",
                                                  fr="Bonus : solution (la zone de swap compressée)."))
    def solve_bonus_zram(self):
        uml.guest_script(self, "memory", solve_zram(self.data))

    @sre_state(user_allowed=False, description=tr("Reference solution: every part and every bonus, answers typed.",
                                                  fr="Solution de référence : toutes les parties et tous les bonus, réponses saisies."))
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

- `sar -q -f /var/log/sysstat/saDD -s 08:00:00 -e 18:00:00`: the last column, `blocked`, is at 0 all day, except for a while.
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


_TRANSLATIONS = {'fr': {
    "Why is this host slow? Processor, memory, disks, limits and history": "Pourquoi cet hôte est-il lent ? Processeur, mémoire, disques, limites et historique",
    """
# Why is this host slow?

"The server is slow" is a complaint, not a fault. A host is slow because **one resource is short** (the processor, the memory,
a disk), and most of the time because one program takes it. This course gives an order for the search, the tool that answers
each question, and the means to bound a program so that it does not harm the others.
""": """
# Pourquoi cet hôte est-il lent ?

« Le serveur est lent » est une plainte, pas une panne. Un hôte est lent parce qu'**une ressource manque** (le processeur, la
mémoire, un disque), et le plus souvent parce qu'un programme la prend. Ce cours donne un ordre pour la recherche, l'outil qui
répond à chaque question, et les moyens de limiter un programme pour qu'il ne gêne pas les autres.
""",
    "Three questions, in this order": "Trois questions, dans cet ordre",
    """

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
""": """

1. **Quelle ressource manque ?** Regardez d'abord l'hôte entier : `vmstat 1`, `free -m`, `iostat -x 1`.
2. **Qui la prend ?** Ensuite seulement, regardez les processus : `top`, `pidstat`, `ps`.
3. **Depuis quand ?** Les relevés du passé : `sar`, `journalctl`.

Commencer par la deuxième question est l'erreur habituelle : le premier programme de la liste de `top` n'est pas toujours le
coupable. Un programme qui attend un disque lent n'utilise pas du tout le processeur, et ne se voit pas dans cette liste.

Pour chaque ressource, un chiffre dit « elle est utilisée » et un autre « **elle manque** : quelqu'un l'attend ». C'est le second
qui compte. Un processeur utilisé à 100 % par un seul calcul, sans que personne n'attende, est un processeur bien utilisé.

| ressource | est utilisée | manque | qui |
|-----------|--------------|--------|-----|
| processeur | `us` + `sy` de `vmstat` | `r` supérieur au nombre de processeurs | `top`, `pidstat -u 1` |
| mémoire | `used` de `free` | `si` et `so` de `vmstat` restent au-dessus de 0, ou des processus sont tués | `pidstat -r 1`, `ps --sort=-rss` |
| disque | `%util` de `iostat -x` | `b` de `vmstat`, `await` et `aqu-sz` de `iostat -x` | `pidstat -d 1`, `iotop -o` |

Changez **une seule chose à la fois**, et mesurez à nouveau ensuite.
""",
    "The whole host: uptime and vmstat": "L'hôte entier : uptime et vmstat",
    """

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
""": """

`uptime` donne la **charge moyenne** (*load average*) sur 1, 5 et 15 minutes : le nombre moyen de processus qui s'exécutent, qui
veulent le processeur **ou qui attendent un disque**. Comparez-la au nombre de processeurs (`nproc`). Les trois chiffres disent si
elle monte ou descend. Une charge élevée ne dit pas quelle ressource manque : une charge de 8 avec un processeur inactif, ce sont
huit processus bloqués sur un disque.

`vmstat 1` affiche une ligne par seconde. **La première ligne est la moyenne depuis le démarrage** : ignorez-la.

```
procs -----------memory---------- ---swap-- -----io---- -system-- -------cpu-------
 r  b   swpd   free   buff  cache   si   so    bi    bo   in   cs us sy id wa st gu
 9  0      0  82512   3288  40988    0    0     0     0  115  138 98  2  0  0  0  0
```

| colonne | signification |
|---------|---------------|
| `r` | processus qui s'exécutent ou **qui veulent le processeur** |
| `b` | processus **bloqués**, le plus souvent sur un disque |
| `si`, `so` | Kio par seconde lus depuis la zone de swap, et écrits dans cette zone |
| `bi`, `bo` | Kio par seconde lus sur les disques, et écrits sur ces disques |
| `cs` | passages d'un processus à un autre, par seconde |
| `us`, `sy` | temps passé dans les programmes, et dans le noyau pour leur compte |
| `id`, `wa` | temps d'inactivité ; `wa` : inactivité **pendant qu'un processus attend un disque** |

Comment lire ces colonnes :

- `r` élevé, `us` proche de 100, `b` à 0 : le processeur manque.
- `b` élevé, `wa` élevé, `si` et `so` à 0 : un disque est saturé.
- `si` **et** `so` élevés pendant un moment : la mémoire manque. Le disque est alors occupé lui aussi, mais c'est une conséquence.
- le processeur à 100 % (`us` + `sy`), `cs` très au-dessus de sa valeur habituelle, et aucun programme de `top` pour l'expliquer :
  des milliers de petits processus, lancés l'un après l'autre.
""",
    "Who? top, pidstat and ps": "Qui ? top, pidstat et ps",
    """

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
- A process that lives for some milliseconds is never in a list taken every second. `ps`, run several times, shows its parent.
  The number of the last process created gives these starts away too: `cat /proc/loadavg` twice (the last figure).

On a host of the real world there are finer tools (`perf`, `bpftrace`); they are not on these machines.
""": """

`pidstat` (paquet `sysstat`) montre les processus qui ont fait quelque chose pendant chaque intervalle, une ressource à la fois :

```
pidstat -u 2 1          # processeur : %usr, %system, %wait (temps passé à attendre son tour)
pidstat -r 2 1          # mémoire : RSS (ce qu'il a en mémoire), majflt/s (pages relues sur un disque)
pidstat -d 2 1          # disques : kB_rd/s, kB_wr/s, iodelay (temps passé à attendre un disque)
```

`2 1` demande un seul rapport, sur deux secondes. Autres vues :

```
top -o %MEM                                     # trié par mémoire ; touche P : par processeur
iotop -o                                        # les processus qui utilisent les disques maintenant
ps -eo pid,stat,comm,rss --sort=-rss | head     # les plus gros en mémoire
ps -eo stat,pid,comm | grep '^D'                # bloqués sur un disque : état D
systemctl status PID                            # le service auquel appartient un processus
systemd-cgtop                                   # les mêmes chiffres par service
```

- Un service peut avoir plusieurs processus : comptez-les (`pidstat`, `ps -C NOM`, `systemctl status NOM`). Souvent, le premier ne
  fait rien d'autre qu'attendre les autres.
- **Les kilo-octets par seconde ne mesurent pas la charge d'un disque.** Un disque traite une requête après l'autre : dix petites
  écritures, chacune attendue, peuvent l'occuper plus longtemps qu'une seule grande copie.
- Un processus qui vit quelques millisecondes n'est jamais dans une liste faite toutes les secondes. `ps`, lancé plusieurs fois,
  montre son parent. Le numéro du dernier processus créé trahit lui aussi ces lancements : `cat /proc/loadavg` deux fois (le
  dernier nombre).

Sur un hôte réel, il existe des outils plus fins (`perf`, `bpftrace`) ; ils ne sont pas sur ces machines.
""",
    "Memory: free, the page cache": "La mémoire : free, le cache de pages",
    """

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
""": """

```
               total        used        free      shared  buff/cache   available
Mem:            1968         412         103           4        1453        1408
```

**La mémoire libre est de la mémoire gaspillée.** Linux garde en mémoire ce qu'il a lu sur les disques : c'est le **cache de
pages** (*page cache*, `buff/cache`). La lecture suivante du même fichier ne touche pas au disque. Quand un programme demande de la
mémoire, le noyau lui donne ces pages aussitôt. Un `free` proche de zéro est donc normal, et la colonne à lire est
**`available`** : ce que les programmes peuvent encore obtenir sans recourir au swap.

`echo 3 > /proc/sys/vm/drop_caches` vide ce cache. C'est un outil de mesure (pour chronométrer un programme « à cache froid »), pas
une réparation : `free` monte, `available` ne change pas, et tout doit être relu sur les disques.

Une commande exécutée à intervalles réguliers est une ligne de `cron` ou un **timer** de systemd :

```
systemctl list-timers                   # quand chaque timer se déclenche, et ce qu'il démarre
systemctl cat NOM.timer NOM.service     # leur texte
systemctl disable --now NOM.timer       # l'arrêter maintenant, et ne plus le lancer au prochain démarrage
```
""",
    "Swap, and the OOM killer": "Le swap, et l'OOM killer",
    """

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
""": """

**Le swap.** Quand la mémoire manque, le noyau écrit des pages inutilisées dans une **zone de swap**, une partition ou un fichier.
Un peu de swap utilisé n'est pas une panne : les pages du démarrage d'un programme, que personne ne relit, y sont mieux. Ce qui est
anormal, c'est le trafic (`si`, `so`) : des pages qui partent et reviennent sans cesse.

```
mkswap /dev/sdb1                                # préparer la zone (une seule fois)
swapon /dev/sdb1                                # l'utiliser maintenant
swapon --show                                   # taille, occupation, priorité de chaque zone
echo '/dev/sdb1 none swap sw 0 0' >> /etc/fstab # l'utiliser à chaque démarrage ; preuve : swapoff -a, puis swapon -a
```

Avec plusieurs zones, le noyau remplit d'abord **celle qui a la priorité la plus élevée** (`swapon -p 50`, ou l'option `pri=50`
dans `/etc/fstab`). `vm.swappiness` (de 0 à 200, 60 par défaut) dit dans quelle mesure il recourt au swap plutôt que de libérer du
cache de pages : plus bas pour un serveur dont les programmes doivent répondre vite.

```
sysctl vm.swappiness                            # la valeur actuelle
echo 'vm.swappiness = 5' > /etc/sysctl.d/90-swap.conf
sysctl -p /etc/sysctl.d/90-swap.conf            # appliquer le fichier maintenant ; il est lu à chaque démarrage
```

Sous Debian 13, `/etc/sysctl.conf` n'est plus lu au démarrage : utilisez un fichier de `/etc/sysctl.d/` dont le nom se termine par
`.conf`.

**L'OOM killer.** Quand il ne reste ni mémoire ni swap, le noyau **tue un processus** (*out of memory*). Il choisit celui dont le
*score* est le plus élevé : en bref, **le plus gros**, et non celui qui a trop demandé. La victime est souvent une base de données
qui n'a rien fait de mal. Le noyau écrit dans son journal ce qu'il a vu :

```
journalctl -k -g 'oom|Out of memory'            # quel processus demandait, lequel a été tué
journalctl -k | less                            # et aussi le tableau de tous les processus à ce moment-là
```

Dans le tableau, `rss` est en pages de 4 Kio : 25000 fait environ 100 Mo. Le journal du service dit `status=9/KILL`, et
`systemctl show -p Result NOM` dit `oom-kill`.

Le score d'un service s'ajuste dans son unité, de -1000 (jamais tué) à 1000 (le premier) :

```
[Service]
OOMScoreAdjust=-300
```

Le processus le reçoit quand il **démarre** ; `cat /proc/PID/oom_score_adj` montre la valeur qu'il a. Protéger la victime n'est que
la moitié du travail : limitez aussi le programme qui prend la mémoire (section @@ref:limits@@), sinon la prochaine victime sera un
autre service.
""",
    "Disks: iostat, waiting, flushing": "Les disques : iostat, l'attente, le vidage",
    """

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
""": """

```
iostat -xN 1 3          # trois rapports ; le premier est la moyenne depuis le démarrage ; -N : les noms de /dev/mapper
```

| colonne | signification |
|---------|---------------|
| `r/s`, `w/s` | requêtes par seconde |
| `rkB/s`, `wkB/s` | Kio par seconde |
| `r_await`, `w_await` | durée d'une requête, en millisecondes, son temps dans la file d'attente compris |
| `aqu-sz` | requêtes dans la file d'attente, en moyenne |
| `%util` | part du temps pendant laquelle le disque avait quelque chose à faire |

Un SSD répond en moins de 1 ms, un disque dur en une dizaine de millisecondes, un volume réseau en davantage quand il est
surchargé. À 50 ms par requête et une requête à la fois, un programme obtient **20 requêtes par seconde**, quel que soit son
processeur. Un disque peut reposer sur un autre (LVM, RAID, `/dev/mapper`) : les deux sont dans la liste ; `lsblk` montre lequel
repose sur lequel.

**Les écritures.** Un programme qui écrit un fichier donne ses données au noyau et continue : elles sont dans le cache de pages, et
partent vers le disque quelques secondes plus tard, par lots. Un programme qui veut être sûr demande un **vidage** (*flush*,
`fsync`), et attend le disque. Une base de données le fait pour chaque transaction, un journal en a rarement besoin à chaque ligne :
un vidage toutes les 30 secondes coûte une requête, un vidage par ligne coûte une requête par ligne. La limite, c'est ce qui peut
être perdu en cas de coupure de courant.

L'option de montage **`sync`** fait attendre le disque à chaque écriture d'un système de fichiers, pour tous les programmes.
`findmnt` montre les options en vigueur ; `/etc/fstab` contient celles du prochain démarrage ; `mount -o remount,async /srv/files`
modifie un système de fichiers monté.

Donc, quand un disque est saturé : utilisez un autre disque, ou faites moins de requêtes.
""",
    "Bounding a service with systemd": "Limiter un service avec systemd",
    """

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
""": """

Chaque service s'exécute dans un **groupe de contrôle** du noyau (*cgroup*), qui compte ce qu'il utilise et peut le limiter :

| ligne de `[Service]` | effet quand la limite est atteinte |
|----------------------|------------------------------------|
| `CPUQuota=50%` | le service attend le dixième de seconde suivant (100 % = un processeur entier) |
| `MemoryMax=200M` | son propre cache de pages est libéré, puis il recourt au swap, puis **un de ses processus est tué** |
| `IOWriteBandwidthMax=/srv/files 10M` | ses écritures attendent ; un chemin désigne le disque qui le contient ; `10M` = 10 millions d'octets par seconde |
| `IOReadBandwidthMax=`, `IOWriteIOPSMax=` | la même chose pour les lectures, et pour les requêtes par seconde |
| `TasksMax=100` | plus aucun nouveau processus ni thread : `Resource temporarily unavailable` |

Les fichiers que lit un service comptent dans **sa** mémoire : avec `MemoryMax`, un programme qui lit un très gros fichier ne chasse
plus les fichiers des autres du cache de pages.

**Où l'écrire.** Pas dans l'unité d'un paquet (`/usr/lib/systemd/system/`), qu'une mise à jour remplace, mais dans un *drop-in* :

```
systemctl edit webapp                   # ouvre /etc/systemd/system/webapp.service.d/override.conf
```

avec dedans le titre de la section :

```
[Service]
CPUQuota=50%
```

`systemctl edit` dit à systemd de relire les fichiers ; un fichier écrit avec un éditeur demande `systemctl daemon-reload`.
**Redémarrez ensuite le service** : d'ici là, `systemctl show` donne la nouvelle limite alors que le service en cours d'exécution
garde l'ancienne.

Une autre façon de faire, en une commande, pour de bon, et appliquée aussitôt au service en cours d'exécution :

```
systemctl set-property webapp CPUQuota=50% MemoryMax=200M       # avec --runtime : jusqu'au prochain démarrage seulement
```

**Vérifiez** ce que systemd sait, et ce que le noyau applique (la dernière ligne : la seule qui dise ce qui est en vigueur) :

```
systemctl show webapp -p CPUQuotaPerSecUSec -p MemoryMax -p IOWriteBandwidthMax -p TasksMax
systemctl cat webapp                                    # l'unité et tous ses drop-ins, avec leurs chemins
cat /sys/fs/cgroup/system.slice/webapp.service/cpu.max  # 50000 100000 = 50 ms toutes les 100 ms
```

`500ms` dans `CPUQuotaPerSecUSec` signifie 50 %. `cpu.stat`, dans le même répertoire, compte les fois où le service a été freiné
(`nr_throttled`) : une vieille limite que tout le monde a oubliée se voit là. **Un service lent sur un hôte inactif est un service
limité.** Une ligne vide (`CPUQuota=`) dans un drop-in lu plus tard supprime une limite.
""",
    "Sharing: slices and weights": "Partager : slices et poids",
    """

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
""": """

Un quota est du gaspillage quand l'hôte est inactif : un service limité à 50 % n'a jamais plus, même seul. Un **poids** ne compte
que lorsque plusieurs services veulent le processeur en même temps : chacun reçoit sa part en proportion (100 par défaut).

Une **slice** est un groupe de contrôle qui contient des services. Ses limites sont celles du groupe entier :

```
# /etc/systemd/system/office.slice
[Slice]
CPUWeight=200
MemoryMax=1G
```

Un service la rejoint avec `Slice=office.slice` dans sa section `[Service]`, quand il est **redémarré**. `systemd-cgls` dessine
l'arbre, `systemctl status office.slice` liste ses services. Un service sans cette ligne est dans `system.slice`, dont le poids est
100.

Avec les poids 200 et 100, deux slices qui veulent toutes deux le processeur en obtiennent deux tiers et un tiers ; si une seule le
veut, elle l'a tout entier.
""",
    "Since when? sar and the records": "Depuis quand ? sar et les relevés",
    """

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
""": """

Le paquet `sysstat` peut écrire les chiffres de l'hôte dans un fichier, toutes les dix minutes : `/var/log/sysstat/saJJ`, `JJ` étant
le jour du mois. `sar` les lit, des jours plus tard :

```
sar -u -f /var/log/sysstat/sa07                                 # processeur : %user, %system, %iowait, %idle
sar -q -f /var/log/sysstat/sa07 -s 08:00:00 -e 18:00:00         # runq-sz (veulent le processeur), ldavg, blocked
sar -d -f /var/log/sysstat/sa07                                 # chaque disque : await, %util
sar -r -f ... ; sar -W -f ... ; sar -b -f ...                   # mémoire ; pages échangées avec le swap ; requêtes
```

**Une ligne est la moyenne de l'intervalle qui se termine à l'heure affichée** : `09:20:00` parle de 09:10 à 09:20. Un
ralentissement d'une minute se perd dans une telle moyenne. Lisez d'abord `-q` : il dit tout de suite quand quelqu'un a attendu, et
quoi ; ensuite les autres options autour de cette heure, puis les journaux de la même heure.

Sous Debian, la collecte est **désactivée** après l'installation du paquet. Le service `sysstat` démarre les timers qui font le
travail : `sysstat-collect.timer` prend une mesure à chaque fois. Activer ce timer seul ne suffit pas : c'est le service qui le
démarre avec la machine, il ne démarre pas de lui-même.

```
systemctl enable --now sysstat
systemctl list-timers 'sysstat*'
```

(La ligne `ENABLED="false"` de `/etc/default/sysstat` est pour les hôtes sans systemd : elle ne change rien ici.)

Un timer se modifie aussi par un drop-in. Les horaires de `OnCalendar` **s'ajoutent** : une ligne vide doit donc d'abord effacer
ceux du paquet :

```
# systemctl edit sysstat-collect.timer
[Timer]
OnCalendar=
OnCalendar=*:0/30
```

`*:0/30` : à la minute 0, puis toutes les 30 minutes. `systemd-analyze calendar '*:0/30'` dit quand cela tombe.
""",
    "Going further: the pressure figures": "Pour aller plus loin : les chiffres de pression",
    """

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
""": """

Le noyau mesure directement combien les programmes attendent (*PSI*, *pressure stall information*) :

```
$ cat /proc/pressure/io
some avg10=42.17 avg60=18.35 avg300=4.50 total=13950211
full avg10=40.02 avg60=17.11 avg300=4.21 total=12810733
```

- `some` : la part du temps, en pourcentage, pendant laquelle **au moins un** processus attendait cette ressource ; `full` : pendant
  laquelle **tous** l'attendaient ;
- `avg10`, `avg60`, `avg300` : les moyennes sur les 10, 60 et 300 dernières secondes ;
- les trois mêmes fichiers (`cpu`, `io`, `memory`) existent pour chaque service : `cpu.pressure`, `io.pressure` et `memory.pressure`
  dans son répertoire de `/sys/fs/cgroup`.

Un seul chiffre, la même échelle pour les trois ressources, quels que soient le nombre de processeurs et le type de disque : c'est
ce qu'un système de supervision devrait surveiller. Un script qui se termine avec un code de retour autre que 0 fait passer son
service à l'état *failed* (`systemctl --failed`), ce qu'un tel système voit.
""",
    "Going further: a compressed swap area": "Pour aller plus loin : une zone de swap compressée",
    """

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
""": """

Le module `zram` crée un disque qui est **en mémoire, compressé** : `/dev/zram0`. Une zone de swap placée dessus contient deux à
trois fois la mémoire qu'elle prend, et répond mille fois plus vite qu'un disque dur. Les petites machines et les téléphones s'en
servent.

```
modprobe zram                           # donne /dev/zram0
zramctl --size 1G /dev/zram0            # la taille de ce qu'il peut contenir, avant compression
mkswap /dev/zram0
swapon -p 50 /dev/zram0                 # au-dessus des zones sur disque, dont la priorité est négative par défaut
zramctl                                 # DATA : ce qu'il contient ; COMPR : ce qu'il prend
```

Il est vide à chaque démarrage, et doit être refait : une ligne de `/etc/fstab` ne suffit pas. Un service de type `oneshot`, avec
`RemainAfterExit=yes`, qui exécute ces commandes depuis un script, s'en charge.
""",
    "The commands in short": "Les commandes en bref",
    """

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
""": """

| pour savoir | commande |
|-------------|----------|
| quelle ressource manque | `vmstat 1`, `cat /proc/pressure/*` |
| qui utilise le processeur, la mémoire, les disques | `pidstat -u 2 1`, `pidstat -r 2 1`, `pidstat -d 2 1` |
| qui est bloqué | `ps -eo stat,pid,comm`, état `D` |
| comment répondent les disques | `iostat -xN 1 3` |
| ce que les programmes peuvent encore obtenir | `free -m`, colonne `available` |
| quelles zones de swap sont utilisées | `swapon --show` |
| qui a été tué, et pourquoi | `journalctl -k -g oom` |
| quelles limites a un service | `systemctl show NOM`, `systemctl cat NOM` |
| pour limiter un service pour de bon | `systemctl edit NOM`, `systemctl set-property NOM ...` |
| ce qui s'est passé il y a trois jours | `sar -q -f /var/log/sysstat/saJJ` |
""",
    "Start part 1 again: the machine triage as at the beginning.": "Recommencer la partie 1 : la machine triage comme au début.",
    "Start part 2 again: the machine memory as at the beginning.": "Recommencer la partie 2 : la machine memory comme au début.",
    "Start part 3 again: the machine disk as at the beginning.": "Recommencer la partie 3 : la machine disk comme au début.",
    "Start part 4 again: the machine limits as at the beginning.": "Recommencer la partie 4 : la machine limits comme au début.",
    "Start part 5 again: the machine history as at the beginning.": "Recommencer la partie 5 : la machine history comme au début.",
    "Start part 6 again: the machine tickets as at the beginning.": "Recommencer la partie 6 : la machine tickets comme au début.",
    "Part 1: solution (the typed answers only).": "Partie 1 : solution (les réponses saisies seulement).",
    "Part 2: solution (the timer, the two services, the swap area; answers typed).": "Partie 2 : solution (le timer, les deux services, la zone de swap ; réponses saisies).",
    "Part 3: solution (the settings of the service; answers typed).": "Partie 3 : solution (les réglages du service ; réponses saisies).",
    "Part 4: solution (the three limits).": "Partie 4 : solution (les trois limites).",
    "Part 5: solution (the collection; answers typed).": "Partie 5 : solution (la collecte ; réponses saisies).",
    "Part 6: solution (three repairs).": "Partie 6 : solution (trois réparations).",
    "Bonus: solution (the script and its timer).": "Bonus : solution (le script et son timer).",
    "Bonus: solution (the two slices).": "Bonus : solution (les deux slices).",
    "Bonus: solution (the compressed swap area).": "Bonus : solution (la zone de swap compressée).",
    "Reference solution: every part and every bonus, answers typed.": "Solution de référence : toutes les parties et tous les bonus, réponses saisies.",
    "A slow host: this session": "Un hôte lent : cette séance",
    """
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
""": """
Lisez d'abord l'onglet **Informations** : c'est le cours de ce TP. Ouvrez ensuite un terminal sur la machine de la partie que vous
voulez faire ; vous y travaillez en tant que **root**. Les parties sont **indépendantes**, dans l'ordre que vous voulez.

| partie | machine | ce qui s'y trouve |
|--------|---------|-------------------|
| 1 | `triage` | trois cas à lancer ; dans chacun, une ressource manque |
| 2 | `memory` | le cache de pages, un service tué par le noyau, un disque `/dev/ubdb` pour le swap |
| 3 | `disk` | deux disques, `/srv/{disk1}` et `/srv/{disk2}`, et cinq services |
| 4 | `limits` | une boutique et trois services bruyants |
| 5 | `history` | les relevés de trois jours passés |
| 6 | `tickets` | trois plaintes |

- Chaque machine est un petit serveur avec son propre noyau, **un seul processeur** et environ 170 Mo de mémoire. Son horloge est en
  UTC.
- Rien n'est lent au repos. La commande **`load`** met une machine en charge, pendant **dix minutes au plus** : `load` seul montre
  ce qu'elle accepte, `load status` dit ce qui tourne, `load stop` y met fin. Arrêtez une charge dont vous n'avez plus besoin. Une
  machine qui manque de mémoire répond lentement, c'est le but : ouvrez un **second terminal** avant.
- Chaque service a une unité dans `/etc/systemd/system/`, un journal (`journalctl -u NOM`) et, pour certains, des réglages dans
  `/etc/NOM.conf`.
- Ici les disques s'appellent `/dev/ubdb`, `/dev/ubdc`..., et non `/dev/sdb` ; `/dev/ubda` est le disque du système.
- Ce que vous configurez doit être encore là **après un redémarrage**. Vous pouvez redémarrer une machine avec `reboot` (une dizaine
  de secondes, le terminal revient tout seul).
- Les états *Recommencer la partie N* remettent une machine comme elle était au début ; ce que vous y avez fait est perdu.

L'évaluation lit vos réponses et les réglages des machines, ceux qui sont en vigueur et ceux du prochain démarrage. Elle n'a besoin
d'aucune charge, et ne mesure rien.
""",
    """
**For the instructor.** Each question ends with its solution, computed for the values of this project. The state `final`
applies every part and every bonus; `solve_part1` to `solve_part6`, `solve_bonus_pressure`, `solve_bonus_slices` and
`solve_bonus_zram` do one at a time (that of part 1 has only typed answers). The machines are User Mode Linux guests (a Linux
kernel that is an ordinary process of the container): *Connect* opens a terminal in the guest. A project at rest costs the host
its memory only; a load costs one processor per machine, for ten minutes at most. The slow disks are slow by construction
(device-mapper), whatever the host is. The tickets of part 6 are drawn among five; here: {tickets}.
""": """
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée avec les valeurs de ce projet. L'état `final` applique
toutes les parties et tous les bonus ; `solve_part1` à `solve_part6`, `solve_bonus_pressure`, `solve_bonus_slices` et
`solve_bonus_zram` en font un à la fois (celui de la partie 1 n'a que des réponses saisies). Les machines sont des systèmes invités
User Mode Linux (un noyau Linux qui est un processus ordinaire du conteneur) : *Connecter* ouvre un terminal dans le système invité.
Un projet au repos ne coûte à l'hôte que sa mémoire ; une charge coûte un processeur par machine, pendant dix minutes au plus. Les
disques lents le sont par construction (device-mapper), quel que soit l'hôte. Les tickets de la partie 6 sont tirés au sort parmi
cinq ; ici : {tickets}.
""",
    "Part 1 - Which resource, and who takes it": "Partie 1 - Quelle ressource, et qui la prend",
    "Three cases": "Trois cas",
    """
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
""": """
Sections @@ref:method@@ à @@ref:who@@. Sur `triage`, les commandes `load case1`, `load case2` et `load case3` lancent chacune un cas
(un cas met fin au précédent). Dans chaque cas, cinq services s'exécutent, et **l'un d'eux** prive les autres d'une ressource. D'un
cas à l'autre, ce n'est pas la même ressource qui manque : le processeur, la mémoire, un disque.

La machine a trois disques de données, montés sur `/srv/{disk1}`, `/srv/{disk2}` et `/srv/{disk3}` ; chacun contient aussi un
fichier de swap.

Pour chaque cas, trouvez d'abord la ressource (`vmstat 1`), puis le service, et répondez ci-dessous, **par ressource**. Laissez un
cas tourner pendant que vous l'examinez, et terminez par `load stop`.

**Le cas où le processeur manque.**

- le service qui le prend : @@{{cpu_service:[a-z0-9.-]+}}@@
- combien de processus de ce service veulent le processeur en même temps : @@{{cpu_count:[0-9]+}}@@

**Le cas où la mémoire manque.**

- le service qui la prend : @@{{memory_service:[a-z0-9.-]+}}@@
- la zone de swap que le noyau utilise (son chemin) : @@{{memory_area:[a-z0-9/.-]+}}@@

**Le cas où un disque est saturé.**

- le service qui le prend : @@{{disk_service:[a-z0-9.-]+}}@@
- le disque (son nom, ou le répertoire où il est monté) : @@{{disk_name:[a-z0-9/.-]+}}@@
- combien de processus attendent ce disque en même temps : @@{{disk_count:[0-9]+}}@@
""",
    """
**Hint 1.** The four lines "How to read it" of section @@ref:vmstat@@ tell the three cases apart. Section @@ref:who@@ then has one
command per resource. For the swap areas: section @@ref:oom@@.
""": """
**Indice 1.** Les quatre lignes « Comment lire ces colonnes » de la section @@ref:vmstat@@ distinguent les trois cas. La section
@@ref:who@@ donne ensuite une commande par ressource. Pour les zones de swap : section @@ref:oom@@.
""",
    """
**Hint 2.**

- `vmstat 1 5`: skip the first line. A case with `b` high is not always the one of the disk: look at `si` and `so`.
- Processor: `pidstat -u 2 1`. The same name comes several times: count the lines that have a large `%usr`. The first process
  of the service, which waits for the others, does not count.
- Memory: `pidstat -r 2 1` (columns `majflt/s`, `RSS`), and `swapon --show` for the area whose `USED` goes up.
- Disk: `iostat -xN 1 3` for the disk (its name is that of its directory), `pidstat -d 2 1` for the service, and the column `b`
  of `vmstat` for the number of processes.
""": """
**Indice 2.**

- `vmstat 1 5` : ignorez la première ligne. Un cas où `b` est élevé n'est pas toujours celui du disque : regardez `si` et `so`.
- Processeur : `pidstat -u 2 1`. Le même nom revient plusieurs fois : comptez les lignes qui ont un grand `%usr`. Le premier
  processus du service, qui attend les autres, ne compte pas.
- Mémoire : `pidstat -r 2 1` (colonnes `majflt/s`, `RSS`), et `swapon --show` pour la zone dont `USED` augmente.
- Disque : `iostat -xN 1 3` pour le disque (son nom est celui de son répertoire), `pidstat -d 2 1` pour le service, et la colonne
  `b` de `vmstat` pour le nombre de processus.
""",
    """
**Hint 3.** In the order of the form:

```
pidstat -u 2 1
pidstat -r 2 1; swapon --show
iostat -xN 1 3; ps -eo stat,comm | grep '^D' | sort | uniq -c
```

Each of the three lines during its own case. The swap area used first is the one with the highest number in the column `PRIO`.
""": """
**Indice 3.** Dans l'ordre du formulaire :

```
pidstat -u 2 1
pidstat -r 2 1; swapon --show
iostat -xN 1 3; ps -eo stat,comm | grep '^D' | sort | uniq -c
```

Chacune des trois lignes pendant son propre cas. La zone de swap utilisée en premier est celle dont le nombre est le plus élevé dans
la colonne `PRIO`.
""",
    """
**Solution.** The cases of this project: case {cpu} lacks the processor, case {memory} the memory, case {disk} a disk.

- Processor (`load case{cpu}`): `vmstat 1` shows `r` at {spinning} and `us` near 100. `pidstat -u 2 1` shows {spinning} processes
  of **`{cpu_service}`** that share the processor: **{spinning}**.
- Memory (`load case{memory}`): `si` and `so` never stop. `pidstat -r 2 1` shows the page faults of **`{memory_service}`**, and
  `swapon --show` the area in use, the one with the highest priority: **`/srv/{area}/swapfile`**. The disk `{area}` is busy too:
  a consequence.
- Disk (`load case{disk}`): `b` at {waiting}, `wa` near 100, `si` and `so` at 0. `iostat -xN 1 3` shows `{busy}` at 100 %:
  **`{busy}`**. `pidstat -d 2 1` shows **`{disk_service}`**, and `ps -eo stat,comm | grep '^D'` its **{waiting}** processes.
""": """
**Solution.** Les cas de ce projet : dans le cas {cpu}, c'est le processeur qui manque ; dans le cas {memory}, la mémoire ; dans le
cas {disk}, un disque est saturé.

- Processeur (`load case{cpu}`) : `vmstat 1` montre `r` à {spinning} et `us` proche de 100. `pidstat -u 2 1` montre {spinning}
  processus de **`{cpu_service}`** qui se partagent le processeur : **{spinning}**.
- Mémoire (`load case{memory}`) : `si` et `so` ne s'arrêtent jamais. `pidstat -r 2 1` montre les défauts de page de
  **`{memory_service}`**, et `swapon --show` la zone utilisée, celle qui a la priorité la plus élevée :
  **`/srv/{area}/swapfile`**. Le disque `{area}` est occupé lui aussi : une conséquence.
- Disque (`load case{disk}`) : `b` à {waiting}, `wa` proche de 100, `si` et `so` à 0. `iostat -xN 1 3` montre `{busy}` à 100 % :
  **`{busy}`**. `pidstat -d 2 1` montre **`{disk_service}`**, et `ps -eo stat,comm | grep '^D'` ses **{waiting}** processus.
""",
    "the service that takes the processor": "le service qui prend le processeur",
    "the number of processes that want it": "le nombre de processus qui le veulent",
    "the service that takes the memory": "le service qui prend la mémoire",
    "the swap area used": "la zone de swap utilisée",
    "the service that takes the disk": "le service qui prend le disque",
    "the disk that is short": "le disque saturé",
    "the number of processes that wait for it": "le nombre de processus qui l'attendent",
    "Part 2 - Memory: the cache, the OOM killer, swap": "Partie 2 - La mémoire : le cache, l'OOM killer, le swap",
    "Free memory": "La mémoire libre",
    """
Section @@ref:cache@@. On `memory`, a colleague saw that `free` showed almost nothing in the column `free`, and "repaired" that.
Since then the files are read from the disk again and again.

Run `free -m`, then `cat /usr/bin/* > /dev/null`, then `free -m` several times during one minute: something empties the page cache
**every minute**. Find it, stop it, and make sure that it does not start again at the next boot.
""": """
Section @@ref:cache@@. Sur `memory`, un collègue a vu que `free` ne montrait presque rien dans la colonne `free`, et a « réparé »
cela. Depuis, les fichiers sont sans cesse relus sur le disque.

Lancez `free -m`, puis `cat /usr/bin/* > /dev/null`, puis `free -m` plusieurs fois pendant une minute : quelque chose vide le cache
de pages **toutes les minutes**. Trouvez-le, arrêtez-le, et faites en sorte qu'il ne reparte pas au prochain démarrage.
""",
    """
**Hint 1.** Section @@ref:cache@@: what runs at regular times on a machine with systemd, and how to turn it off.
""": """
**Indice 1.** Section @@ref:cache@@ : ce qui s'exécute à intervalles réguliers sur une machine avec systemd, et comment le
désactiver.
""",
    """
**Hint 2.**

- `systemctl list-timers` shows the last run (`LAST`) and the next one (`NEXT`) of each timer: look for the one that runs every
  minute. `systemctl cat` shows what it starts.
- To stop the **service** is not enough: the timer starts it again one minute later.
- `systemctl stop` lasts until the next boot; `systemctl disable` alone does not stop what runs.
""": """
**Indice 2.**

- `systemctl list-timers` montre la dernière exécution (`LAST`) et la prochaine (`NEXT`) de chaque timer : cherchez celui qui se
  déclenche toutes les minutes. `systemctl cat` montre ce qu'il démarre.
- Arrêter le **service** ne suffit pas : le timer le redémarre une minute plus tard.
- `systemctl stop` tient jusqu'au prochain démarrage ; `systemctl disable` seul n'arrête pas ce qui tourne.
""",
    """
**Hint 3.**

```
systemctl disable --now {cleaner}.timer
```
""": """
**Indice 3.**

```
systemctl disable --now {cleaner}.timer
```
""",
    """
**Solution.** `systemctl list-timers` shows `{cleaner}.timer`, which starts `{cleaner}.service` every minute; its script
`/usr/local/sbin/{cleaner}` writes in `/proc/sys/vm/drop_caches`.

```
systemctl disable --now {cleaner}.timer
```

The column `available` was never low: the page cache is given back as soon as a program needs it. Its files may be removed as
well; the evaluation wants the timer neither active nor enabled.
""": """
**Solution.** `systemctl list-timers` montre `{cleaner}.timer`, qui démarre `{cleaner}.service` toutes les minutes ; son script
`/usr/local/sbin/{cleaner}` écrit dans `/proc/sys/vm/drop_caches`.

```
systemctl disable --now {cleaner}.timer
```

La colonne `available` n'a jamais été basse : le cache de pages est libéré dès qu'un programme en a besoin. On peut aussi supprimer
les fichiers du timer ; l'évaluation veut qu'il ne soit ni actif ni activé.
""",
    "nothing empties the page cache any more": "plus rien ne vide le cache de pages",
    "nor will it after a reboot": "et rien ne le videra après un redémarrage",
    "Killed by the kernel": "Tué par le noyau",
    """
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
""": """
Sections @@ref:oom@@ et @@ref:limits@@. Au démarrage de cette machine, un service a été **tué par le noyau** : la mémoire était
pleine. systemd l'a redémarré quelques secondes plus tard, et aujourd'hui rien ne se voit. Un autre programme avait pris la
mémoire ; c'est aussi un service de cette machine, lancé à la main une fois par mois.

**Trouvez les deux dans le journal du noyau.**

- le service qui a été tué : @@{{victim:[a-z0-9.-]+}}@@
- le service qui avait pris la mémoire : @@{{culprit:[a-z0-9.-]+}}@@

**Faites ensuite en sorte que cela ne se reproduise pas**, pour de bon :

1. le service qui a été tué doit être parmi les derniers que le noyau choisirait : un ajustement de score OOM de **{adjust}**, que
   son processus a dès maintenant ;
2. le service qui prend la mémoire ne doit jamais avoir plus de **{limit} Mio** (`{limit}M`).
""",
    """
**Hint 1.** Section @@ref:oom@@ has the command that reads the log of the kernel, and the setting for the first service; section
@@ref:limits@@ the bound for the second one and the two ways to write it.
""": """
**Indice 1.** La section @@ref:oom@@ donne la commande qui lit le journal du noyau, et le réglage du premier service ; la section
@@ref:limits@@, la limite du second et les deux façons de l'écrire.
""",
    """
**Hint 2.**

- `journalctl -k -g 'Killed process'` names the victim. After a reboot, the log of the boots before is still there:
  `journalctl -b all -g 'Killed process'` (then without `-k`, which means this boot only).
- For the other one: the table of processes some lines above (`journalctl -b all | grep -A 40 'Tasks state'`). Two programs have a
  large `rss`; one is the victim.
- The adjustment is given to a process when it starts: restart the service, then read `/proc/PID/oom_score_adj`.
- The second service does not run now: a limit set for it counts at its next start. You may start it to see what happens; its
  log then says it.
""": """
**Indice 2.**

- `journalctl -k -g 'Killed process'` nomme la victime. Après un redémarrage, le journal des démarrages précédents est toujours là :
  `journalctl -b all -g 'Killed process'` (alors sans `-k`, qui signifie le démarrage actuel seulement).
- Pour l'autre : le tableau des processus, quelques lignes plus haut (`journalctl -b all | grep -A 40 'Tasks state'`). Deux
  programmes ont un grand `rss` ; l'un est la victime.
- L'ajustement est donné à un processus quand il démarre : redémarrez le service, puis lisez `/proc/PID/oom_score_adj`.
- Le second service ne tourne pas en ce moment : une limite fixée pour lui compte à son prochain démarrage. Vous pouvez le démarrer
  pour voir ce qui se passe ; son journal le dit alors.
""",
    """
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
""": """
**Indice 3.** Avec `systemctl edit` sur le premier service :

```
[Service]
OOMScoreAdjust={adjust}
```

puis `systemctl restart` de ce service. Sur le second :

```
[Service]
MemoryMax={limit}M
```
""",
    """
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
""": """
**Solution.** `journalctl -b all -g 'Killed process'` montre `Out of memory: Killed process ... ({victim})` : la victime est
**`{victim}`**. Dans le tableau au-dessus de cette ligne, l'autre gros processus est **`{culprit}`**, qui grossissait ; il était un
peu plus petit que la victime à ce moment-là, et a été épargné.

```
mkdir -p /etc/systemd/system/{victim}.service.d /etc/systemd/system/{culprit}.service.d
printf '[Service]\\nOOMScoreAdjust={adjust}\\n' > /etc/systemd/system/{victim}.service.d/oom.conf
printf '[Service]\\nMemoryMax={limit}M\\n' > /etc/systemd/system/{culprit}.service.d/memory.conf
systemctl daemon-reload
systemctl restart {victim}
```

`systemctl start {culprit}` se termine maintenant par `Result=oom-kill` pour lui-même (ou finit lentement, une fois qu'il y a une
zone de swap), et `{victim}` continue. `systemctl set-property {culprit} MemoryMax={limit}M` fait aussi le second réglage ;
`OOMScoreAdjust` ne peut pas être fixé de cette façon.
""",
    "the service that was killed": "le service qui a été tué",
    "the service that had taken the memory": "le service qui avait pris la mémoire",
    "the first one protected, now and after a reboot": "le premier protégé, maintenant et après un redémarrage",
    "the second one bounded, now and after a reboot": "le second limité, maintenant et après un redémarrage",
    "A swap area": "Une zone de swap",
    """
Section @@ref:oom@@. `memory` has no swap at all. The disk `/dev/ubdb` is empty and is for that:

1. make it a swap area, used now and at each boot;
2. set `vm.swappiness` to **{swappiness}**, now and at each boot.
""": """
Section @@ref:oom@@. `memory` n'a pas de swap du tout. Le disque `/dev/ubdb` est vide et prévu pour cela :

1. faites-en une zone de swap, utilisée maintenant et à chaque démarrage ;
2. réglez `vm.swappiness` à **{swappiness}**, maintenant et à chaque démarrage.
""",
    """
**Hint 1.** The four commands of section @@ref:oom@@, on the whole disk `/dev/ubdb` (no partition is needed), then the file of
`/etc/sysctl.d/` that the same section shows.
""": """
**Indice 1.** Les quatre commandes de la section @@ref:oom@@, sur le disque `/dev/ubdb` entier (aucune partition n'est nécessaire),
puis le fichier de `/etc/sysctl.d/` que montre la même section.
""",
    """
**Hint 2.**

- To prove the line of `/etc/fstab`: `swapoff /dev/ubdb`, then `swapon -a`, then `swapon --show`.
- The type of the file system in that line is `swap`, and its mount point `none`.
- `sysctl -w` changes the value now and is lost at the reboot; a file of `/etc/sysctl.d/` is read at boot, and now with
  `sysctl -p FILE`. Its name must end with `.conf`.
""": """
**Indice 2.**

- Pour vérifier la ligne de `/etc/fstab` : `swapoff /dev/ubdb`, puis `swapon -a`, puis `swapon --show`.
- Le type du système de fichiers dans cette ligne est `swap`, et son point de montage `none`.
- `sysctl -w` change la valeur maintenant, et elle est perdue au redémarrage ; un fichier de `/etc/sysctl.d/` est lu au démarrage, et
  maintenant avec `sysctl -p FICHIER`. Son nom doit se terminer par `.conf`.
""",
    """
**Hint 3.** In `/etc/fstab`:

```
/dev/ubdb none swap sw 0 0
```

and in `/etc/sysctl.d/90-swap.conf`:

```
vm.swappiness = {swappiness}
```

`mkswap /dev/ubdb` comes before the first one, `swapon -a` and `sysctl -p /etc/sysctl.d/90-swap.conf` after them.
""": """
**Indice 3.** Dans `/etc/fstab` :

```
/dev/ubdb none swap sw 0 0
```

et dans `/etc/sysctl.d/90-swap.conf` :

```
vm.swappiness = {swappiness}
```

`mkswap /dev/ubdb` vient avant la première de ces lignes, `swapon -a` et `sysctl -p /etc/sysctl.d/90-swap.conf` après les deux.
""",
    """
**Solution.**

```
mkswap /dev/ubdb
echo '/dev/ubdb none swap sw 0 0' >> /etc/fstab
systemctl daemon-reload
swapon -a
echo 'vm.swappiness = {swappiness}' > /etc/sysctl.d/90-swap.conf
sysctl -p /etc/sysctl.d/90-swap.conf
```
""": """
**Solution.** Sur `memory` :

```
mkswap /dev/ubdb
echo '/dev/ubdb none swap sw 0 0' >> /etc/fstab
systemctl daemon-reload
swapon -a
echo 'vm.swappiness = {swappiness}' > /etc/sysctl.d/90-swap.conf
sysctl -p /etc/sysctl.d/90-swap.conf
```
""",
    "the swap area in use": "la zone de swap en service",
    "the swap area used at each boot": "la zone de swap utilisée à chaque démarrage",
    "vm.swappiness, now and at each boot": "vm.swappiness, maintenant et à chaque démarrage",
    "Part 3 - A service that waits for its disk": "Partie 3 - Un service qui attend son disque",
    "Little data, much waiting": "Peu de données, beaucoup d'attente",
    """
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
""": """
Sections @@ref:who@@ et @@ref:disks@@. `disk` a deux disques de données, sur `/srv/{disk1}` et `/srv/{disk2}`, et cinq services.
200 événements y arrivent par seconde, et l'un des services doit les enregistrer tous ; sous charge, il n'en garde que
quelques-uns. `load rush` lance la charge.

- le disque saturé (son nom, ou son répertoire) : @@{{disk:[a-z0-9/.-]+}}@@
- le service qui l'attend : @@{{service:[a-z0-9.-]+}}@@

**Corrigez ensuite les réglages de ce service**, dans son fichier de `/etc` :

1. il doit enregistrer dans le répertoire **`{directory}`** (il le crée), sur l'autre disque ;
2. il doit, **toutes les {flush} secondes** et non plus à chaque événement, vider sur le disque ce qu'il a écrit : le propriétaire
   des données accepte d'en perdre autant en cas de coupure de courant.

Le service doit tourner avec ces réglages. Son journal dit combien d'événements il enregistre par seconde.
""",
    """
**Hint 1.** The columns of section @@ref:disks@@ tell which disk is short: the one whose requests wait, not the one that carries the
most data. The settings are explained in the file itself.
""": """
**Indice 1.** Les colonnes de la section @@ref:disks@@ disent quel disque est saturé : celui dont les requêtes attendent, pas celui
qui transporte le plus de données. Les réglages sont expliqués dans le fichier lui-même.
""",
    """
**Hint 2.**

- `iostat -xN 1 3`: compare `wkB/s`, `w_await` and `%util` of the two disks. Do not count the first report. `/dev/ubdb` and
  `/dev/ubdc` are the disks under the two names.
- `pidstat -d 2 1` shows two services that write. The one with the large `kB_wr/s` is not the one that waits: look at `iodelay`, or
  at the state `D` in `ps -eo stat,comm`. `jbd2/...` is not a service: it is the kernel, writing the journal of a file system.
- The settings are read when the service starts: `systemctl restart`, then `journalctl -u NAME -f` under load (one line every ten
  seconds).
""": """
**Indice 2.**

- `iostat -xN 1 3` : comparez `wkB/s`, `w_await` et `%util` des deux disques. Ne tenez pas compte du premier rapport. `/dev/ubdb` et
  `/dev/ubdc` sont les disques qui se trouvent sous les deux noms.
- `pidstat -d 2 1` montre deux services qui écrivent. Celui qui a le grand `kB_wr/s` n'est pas celui qui attend : regardez `iodelay`,
  ou l'état `D` dans `ps -eo stat,comm`. `jbd2/...` n'est pas un service : c'est le noyau, qui écrit le journal d'un système de
  fichiers.
- Les réglages sont lus au démarrage du service : `systemctl restart`, puis `journalctl -u NOM -f` sous charge (une ligne toutes les
  dix secondes).
""",
    """
**Hint 3.** In the file of the service (`/etc/NAME.conf`):

```
directory = {directory}
flush = {flush}
```

then `systemctl restart NAME`.
""": """
**Indice 3.** Dans le fichier du service (`/etc/NOM.conf`) :

```
directory = {directory}
flush = {flush}
```

puis `systemctl restart NOM`.
""",
    """
**Solution.** Under `load rush`, `iostat -xN 1 3` shows **`{slow}`** at 100 % with a `w_await` above {delay} ms for a few KiB per
second, while `{fast}` takes megabytes and answers at once. `pidstat -d 2 1` shows the large writes of `{copier}` and the small ones
of **`{writer}`**, the only service with an `iodelay` (`jbd2/dm-...` is the journal of the file system, a thread of the kernel).

```
sed -i -e 's#^directory = .*#directory = {directory}#' -e 's#^flush = .*#flush = {flush}#' /etc/{writer}.conf
systemctl restart {writer}
```

Each event cost one flush, and each flush several requests of {delay} ms: a few events per second, whatever the processor. The new
directory alone would do on this fast disk; the flush every {flush} seconds makes the service independent of the disk.
""": """
**Solution.** Sous `load rush`, `iostat -xN 1 3` montre **`{slow}`** à 100 % avec un `w_await` supérieur à {delay} ms pour quelques
Kio par seconde, alors que `{fast}` reçoit des mégaoctets et répond aussitôt. `pidstat -d 2 1` montre les grandes écritures de
`{copier}` et les petites de **`{writer}`**, le seul service qui ait un `iodelay` (`jbd2/dm-...` est le journal du système de
fichiers, un thread du noyau).

```
sed -i -e 's#^directory = .*#directory = {directory}#' -e 's#^flush = .*#flush = {flush}#' /etc/{writer}.conf
systemctl restart {writer}
```

Chaque événement coûtait un vidage, et chaque vidage plusieurs requêtes de {delay} ms : quelques événements par seconde, quel que
soit le processeur. Le nouveau répertoire suffirait à lui seul sur ce disque rapide ; le vidage toutes les {flush} secondes rend le
service indépendant du disque.
""",
    "the service that waits for it": "le service qui l'attend",
    "the service records on the other disk": "le service enregistre sur l'autre disque",
    "the service flushes at the interval asked": "le service vide ses écritures à l'intervalle demandé",
    "Part 4 - Limits": "Partie 4 - Les limites",
    "Three noisy neighbours": "Trois voisins bruyants",
    """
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
""": """
Section @@ref:limits@@. `limits` fait tourner une boutique, le service `{shop}`, qui calcule un rapport en une demi-seconde environ
quand il est seul. Trois autres services partagent la machine ; ils sont utiles, peuvent être lents, et ne doivent pas gêner la
boutique. Sous `load rush`, lisez `journalctl -u {shop} -f` : le même rapport prend deux ou trois fois plus de temps.

Limitez les trois services, **maintenant et pour de bon** (un redémarrage ne doit rien changer) :

| service | ce qu'il fait | limite |
|---------|---------------|--------|
| `{spinner}` | calcule avec plusieurs processus | **{quota} %** du processeur |
| `{reader}` | lit en boucle un très gros fichier | **{memory} Mio** de mémoire (`{memory}M`) |
| `{saver}` | copie de gros fichiers vers `{data}` | écrit à **{rate} Mo par seconde** au plus (`{rate}M`) sur le disque de `{data}` |

Les trois services doivent toujours tourner. À la fin, relisez le journal de la boutique.
""",
    """
**Hint 1.** The table of section @@ref:limits@@ has the three lines, and the end of the section the two ways to write them for good.
""": """
**Indice 1.** Le tableau de la section @@ref:limits@@ contient les trois lignes, et la fin de la section les deux façons de les
écrire pour de bon.
""",
    """
**Hint 2.**

- With `systemctl edit`, the title `[Service]` comes first, and the lines between the two comments of the file only are kept.
- After a drop-in, `systemctl daemon-reload` is not enough: `systemctl show` gives the new limit, the running service keeps the old
  one. Restart the service.
- `systemctl set-property --runtime` is lost at the next boot. `systemctl cat NAME` shows where each line comes from: a path that
  starts with `/run` is not for good.
- `IOWriteBandwidthMax` takes two words, a path and a rate.
""": """
**Indice 2.**

- Avec `systemctl edit`, le titre `[Service]` vient en premier, et seules les lignes placées entre les deux commentaires du fichier
  sont conservées.
- Après un drop-in, `systemctl daemon-reload` ne suffit pas : `systemctl show` donne la nouvelle limite, le service en cours
  d'exécution garde l'ancienne. Redémarrez le service.
- `systemctl set-property --runtime` est perdu au prochain démarrage. `systemctl cat NOM` montre d'où vient chaque ligne : un chemin
  qui commence par `/run` n'est pas là pour de bon.
- `IOWriteBandwidthMax` prend deux mots, un chemin et un débit.
""",
    """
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
""": """
**Indice 3.** Une ligne dans la section `[Service]` d'un drop-in de chaque service :

```
CPUQuota={quota}%
```

pour `{spinner}`,

```
MemoryMax={memory}M
```

pour `{reader}`, et pour `{saver}` :

```
IOWriteBandwidthMax={data} {rate}M
```
""",
    """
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
""": """
**Solution.** En trois commandes, appliquées aussitôt et conservées dans `/etc/systemd/system.control/` :

```
systemctl set-property {spinner} CPUQuota={quota}%
systemctl set-property {reader} MemoryMax={memory}M
systemctl set-property {saver} 'IOWriteBandwidthMax={data} {rate}M'
```

ou avec `systemctl edit` et les mêmes lignes sous `[Service]`. Le noyau les montre dans
`/sys/fs/cgroup/system.slice/{spinner}.service/cpu.max` et dans les fichiers `memory.max` et `io.max` des deux autres. Le service
qui lit n'est jamais tué : la mémoire qu'il utilise est du cache de pages, qu'il rend. La boutique ne récupère pas tout le processeur :
`{reader}` calcule encore ; le bonus sur les slices s'en occupe.
""",
    "the first service bounded, in effect": "la limite du premier service, en vigueur",
    "and after a reboot": "et après un redémarrage",
    "the second service bounded, in effect": "la limite du deuxième service, en vigueur",
    "the third service bounded, in effect": "la limite du troisième service, en vigueur",
    "Part 5 - What happened that day": "Partie 5 - Que s'est-il passé ce jour-là ?",
    "One bad hour in three days": "Une mauvaise heure en trois jours",
    """
Section @@ref:sar@@. The users of `history` complain: on one of the days {first}, {second} and {third}, during the working hours
(08:00 to 18:00), nothing answered for some time. Since then everything is fine. The records of these days are in
`/var/log/sysstat/`, one line every ten minutes, and the jobs of the machine have a log, `{log}`.

- the day of the slowdown (as in `{example}`, or the number of the day): @@{{day:[0-9/-]+}}@@
- when it began (`HH:MM`, within ten minutes): @@{{time:[0-9:hH.]+}}@@
- the disk that was short (its name in `sar`): @@{{disk:[a-z0-9/-]+}}@@
- the job that caused it: @@{{job:[a-z0-9-]+}}@@

A busy processor harms nobody when nobody waits long for it: look for the moment when processes were **blocked**.
""": """
Section @@ref:sar@@. Les utilisateurs de `history` se plaignent : l'un de ces trois jours, {first}, {second} ou {third}, pendant les
heures de travail (de 08:00 à 18:00), plus rien n'a répondu pendant un certain temps. Depuis, tout va bien. Les relevés de ces jours sont dans
`/var/log/sysstat/`, une ligne toutes les dix minutes, et les tâches de la machine ont un journal, `{log}`.

- le jour du ralentissement (comme dans `{example}`, ou le numéro du jour) : @@{{day:[0-9/-]+}}@@
- quand il a commencé (`HH:MM`, à dix minutes près) : @@{{time:[0-9:hH.]+}}@@
- le disque saturé (son nom dans `sar`) : @@{{disk:[a-z0-9/-]+}}@@
- la tâche qui l'a causé : @@{{job:[a-z0-9-]+}}@@

Un processeur occupé ne gêne personne quand personne ne l'attend longtemps : cherchez le moment où des processus étaient
**bloqués**.
""",
    """
**Hint 1.** Section @@ref:sar@@: the command with `-q` for each of the three files, then `-d` for the right one. The log of the jobs has
one line when a job starts and one when it finishes.
""": """
**Indice 1.** Section @@ref:sar@@ : la commande avec `-q` pour chacun des trois fichiers, puis `-d` pour le bon. Le journal des tâches
a une ligne quand une tâche démarre et une quand elle se termine.
""",
    """
**Hint 2.**

- `sar -q -f /var/log/sysstat/saDD -s 08:00:00 -e 18:00:00`: the last column, `blocked`, is at 0 all day, except for a while.
- A high `runq-sz` with `blocked` at 0 is a calculation, not the slowdown the users speak of.
- A line speaks of the ten minutes **before** its time.
- `sar -d` shows each disk; another disk works hard every night, when nobody complains.
- The job looked for starts when the slowdown starts and ends with it. One that was over before, or that started in the middle, is
  not the cause.
""": """
**Indice 2.**

- `sar -q -f /var/log/sysstat/saJJ -s 08:00:00 -e 18:00:00` : la dernière colonne, `blocked`, est à 0 toute la journée, sauf à un
  moment.
- Un `runq-sz` élevé avec `blocked` à 0 est un calcul, pas le ralentissement dont parlent les utilisateurs.
- Une ligne parle des dix minutes **avant** son heure.
- `sar -d` montre chaque disque ; un autre disque est très sollicité chaque nuit, quand personne ne se plaint.
- La tâche cherchée démarre quand le ralentissement commence et se termine avec lui. Une tâche déjà terminée avant, ou qui a démarré
  au milieu, n'est pas la cause.
""",
    """
**Hint 3.**

```
for f in /var/log/sysstat/sa??; do echo $f; sar -q -f $f -s 08:00:00 -e 18:00:00 | awk '$NF > 0'; done
```

shows the lines with blocked processes; then `sar -d -f FILE -s START -e END` around that time, and `grep` of the day in `{log}`.
""": """
**Indice 3.** La boucle suivante

```
for f in /var/log/sysstat/sa??; do echo $f; sar -q -f $f -s 08:00:00 -e 18:00:00 | awk '$NF > 0'; done
```

montre les lignes avec des processus bloqués ; ensuite `sar -d -f FICHIER -s DÉBUT -e FIN` autour de cette heure, et un `grep` du
jour dans `{log}`.
""",
    """
**Solution.** `sar -q` shows blocked processes (about {waiting}) on **{day}** only, on the lines {first} to {last}: the slowdown began at
**{start}** and lasted {minutes} minutes. `sar -d -f /var/log/sysstat/sa{number}` shows **{disk}** at 100 % on these lines, with a long
`await`; the other disk is busy between 02:00 and 02:40 each night. In `{log}`, **{job}** started at {start} that day and finished
with the slowdown.

On {peak} from {peak_start} the processor was busy (`runq-sz` at 4): a decoy, nobody was blocked. Accepted: a start from ten minutes
before {start} to {latest}, `/dev/{disk}`, the date or the number of the day.
""": """
**Solution.** `sar -q` montre des processus bloqués (environ {waiting}) le **{day}** seulement, sur les lignes de {first} à {last} : le
ralentissement a commencé à **{start}** et a duré {minutes} minutes. `sar -d -f /var/log/sysstat/sa{number}` montre **{disk}** à
100 % sur ces lignes, avec un long `await` ; l'autre disque est occupé entre 02:00 et 02:40 chaque nuit. Dans `{log}`, la tâche
**{job}** a démarré à {start} ce jour-là et s'est terminée avec le ralentissement.

Le {peak}, à partir de {peak_start}, le processeur était occupé (`runq-sz` à 4) : un leurre, personne n'était bloqué. Accepté : un
début compris entre dix minutes avant {start} et {latest}, `/dev/{disk}`, la date ou le numéro du jour.
""",
    "the day of the slowdown": "le jour du ralentissement",
    "when it began": "quand il a commencé",
    "the disk that was short": "le disque qui était saturé",
    "the job that caused it": "la tâche qui l'a causé",
    "The next time": "La prochaine fois",
    """
Section @@ref:sar@@. Somebody has turned the collection off since. Turn it on again on `history`, now and at each boot, with one
measure every **{minutes} minutes** instead of ten: a short slowdown will show.
""": """
Section @@ref:sar@@. Depuis, quelqu'un a désactivé la collecte. Réactivez-la sur `history`, maintenant et à chaque démarrage, avec une
mesure toutes les **{minutes} minutes** au lieu de dix : un court ralentissement se verra.
""",
    """
**Hint 1.** The end of section @@ref:sar@@: the timer that takes the measures, and how to change the times of a timer.
""": """
**Indice 1.** La fin de la section @@ref:sar@@ : le timer qui prend les mesures, et comment modifier les horaires d'un timer.
""",
    """
**Hint 2.**

- `systemctl enable --now` on the service `sysstat`: it brings its timers with it (`systemctl cat sysstat` shows the lines `Also=`). The
  timer enabled alone is not started at the next boot.
- `systemctl list-timers` shows the next run. When the measures come both every ten minutes and at your times, the empty line
  `OnCalendar=` is missing.
- `systemd-analyze calendar --iterations=4 '*:0/30'` shows the next four times of an expression.
""": """
**Indice 2.**

- `systemctl enable --now` sur le service `sysstat` : il entraîne ses timers avec lui (`systemctl cat sysstat` montre les lignes
  `Also=`). Le timer activé seul n'est pas lancé au prochain démarrage.
- `systemctl list-timers` montre la prochaine exécution. Quand les mesures arrivent à la fois toutes les dix minutes et à vos
  horaires, la ligne vide `OnCalendar=` manque.
- `systemd-analyze calendar --iterations=4 '*:0/30'` montre les quatre prochaines échéances d'une expression.
""",
    """
**Hint 3.** `systemctl edit {timer}`:

```
[Timer]
OnCalendar=
OnCalendar=*:0/{minutes}
```

then `systemctl enable --now sysstat`.
""": """
**Indice 3.** `systemctl edit {timer}` :

```
[Timer]
OnCalendar=
OnCalendar=*:0/{minutes}
```

puis `systemctl enable --now sysstat`.
""",
    """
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
""": """
**Solution.** Sur `history` :

```
mkdir -p /etc/systemd/system/{timer}.d
printf '[Timer]\\nOnCalendar=\\nOnCalendar=*:0/{minutes}\\n' > /etc/systemd/system/{timer}.d/interval.conf
systemctl daemon-reload
systemctl enable --now sysstat
```

`systemctl list-timers` montre la prochaine mesure dans moins de {minutes} minutes. `{timer}` a `WantedBy=sysstat.service` : activé
seul, il tourne maintenant (`--now`) et n'est pas lancé au prochain démarrage ; pas de point alors pour le premier élément. La
ligne vide `OnCalendar=` oubliée est l'autre erreur habituelle.
""",
    "the collection on, now and at each boot": "la collecte active, maintenant et à chaque démarrage",
    "the interval between two measures": "l'intervalle entre deux mesures",
    "Part 6 - Three tickets": "Partie 6 - Trois tickets",
    "Bonus - An alert on the pressure": "Bonus - Une alerte sur la pression",
    "Bonus: which resource is under pressure?": "Bonus : quelle ressource est sous pression ?",
    """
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
""": """
Section @@ref:pressure@@. Sur `disk`, écrivez le programme **`{alert}`** (un script shell, ou n'importe quel langage de la
machine) :

```
pressure-alert SEUIL FICHIER...
```

Chaque `FICHIER` a le format de `/proc/pressure/*`. Pour chaque fichier, dans l'ordre donné, dont le `some avg10` est **supérieur** à
`SEUIL` (un nombre entier), il affiche une ligne : le nom du fichier **sans son répertoire**, une espace, la valeur telle qu'elle est
dans le fichier. Il se termine avec le code de retour **1** quand il a affiché quelque chose, sinon avec **0**.

```
$ pressure-alert 10 /proc/pressure/cpu /proc/pressure/io
io 42.17
$ echo $?
1
```

Faites-le ensuite exécuter **toutes les {minutes} minutes**, à chaque démarrage aussi : `pressure-alert.timer` démarre
`pressure-alert.service`, qui lui donne le seuil **{threshold}** et les trois fichiers de `/proc/pressure`. Quand une ressource
manque, le service est à l'état *failed* et son journal dit laquelle.

L'évaluation exécute votre programme sur d'autres fichiers que ceux de cette machine.
""",
    """
**Hint 1.** The format of the files is in section @@ref:pressure@@, and a timer in section @@ref:sar@@. Each file has two lines: one of them
only counts, and one of its values.
""": """
**Indice 1.** Le format des fichiers est dans la section @@ref:pressure@@, et un timer dans la section @@ref:sar@@. Chaque fichier a
deux lignes : une seule des deux compte, et une seule de ses valeurs.
""",
    """
**Hint 2.**

- The values have decimals: `[ 9.50 -gt 10 ]` is an error in the shell, and as **texts** `9.50` is greater than `10`. `awk` compares
  numbers: `value + 0 > threshold + 0`.
- `split($2, part, "=")` cuts `avg10=42.17`; in `awk`, `FILENAME` is the file being read.
- A value equal to the threshold prints nothing.
- Try it on a file of your own: `printf 'some avg10=9.50 avg60=0.00 avg300=0.00 total=1\\n' > /tmp/io`.
- The program must be executable (`chmod +x`) and start with a line `#!`. The service is of the type `oneshot`; only the **timer** is
  enabled.
""": """
**Indice 2.**

- Les valeurs ont des décimales : `[ 9.50 -gt 10 ]` est une erreur dans le shell, et en tant que **textes**, `9.50` est supérieur à
  `10`. `awk` compare des nombres : `value + 0 > threshold + 0`.
- `split($2, part, "=")` découpe `avg10=42.17` ; dans `awk`, `FILENAME` est le fichier en cours de lecture.
- Une valeur égale au seuil n'affiche rien.
- Essayez-le sur un fichier à vous : `printf 'some avg10=9.50 avg60=0.00 avg300=0.00 total=1\\n' > /tmp/io`.
- Le programme doit être exécutable (`chmod +x`) et commencer par une ligne `#!`. Le service est de type `oneshot` ; seul le
  **timer** est activé.
""",
    """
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
""": """
**Indice 3.** Le corps du programme :

```
#!/bin/sh
threshold=$1
shift
awk -v threshold="$threshold" '
    $1 == "some" {{ split($2, part, "=")
                   if (part[2] + 0 > threshold + 0) {{ name = FILENAME; sub(".*/", "", name); print name, part[2]; found = 1 }} }}
    END {{ exit found }}' "$@"
```

Les deux unités ont besoin de ces lignes, dans les sections `[Service]` et `[Timer]` :

```
ExecStart={alert} {threshold} /proc/pressure/cpu /proc/pressure/io /proc/pressure/memory
OnCalendar=*:0/{minutes}
```

Le service a aussi `Type=oneshot`, et le timer une section `[Install]` avec `WantedBy=timers.target`.
""",
    """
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
""": """
**Solution.** `{alert}` (mode 755) :

```
{script}```

`/etc/systemd/system/pressure-alert.service` :

```
{service}```

`/etc/systemd/system/pressure-alert.timer` :

```
{timer}```

puis `systemctl daemon-reload` et `systemctl enable --now pressure-alert.timer`. Les fichiers cachés contiennent une valeur
inférieure à 10 avec des décimales, une valeur égale au seuil, et des valeurs élevées dans `full`, `avg60` et `avg300`, qui ne
comptent pas.
""",
    "the program, on files it does not know": "le programme, sur des fichiers qu'il ne connaît pas",
    "its service and its timer": "son service et son timer",
    "Bonus - Shares": "Bonus - Le partage",
    "Bonus: two slices": "Bonus : deux slices",
    """
Section @@ref:slices@@. On `limits`, give the shop its share of the processor whatever the others do, without holding them back when the
machine is idle:

| slice | services | settings |
|-------|----------|----------|
| `front.slice` | `{shop}` | processor weight **{front}** |
| `batch.slice` | `{one}`, `{two}`, `{three}` | processor weight **{batch}**, **{memory} MiB** of memory for all of them (`{memory}M`) |

The four services run in their slice, now and after a reboot. The limits of part 4, if you have set them, stay.
""": """
Section @@ref:slices@@. Sur `limits`, donnez à la boutique sa part du processeur quoi que fassent les autres, sans les freiner quand
la machine est inactive :

| slice | services | réglages |
|-------|----------|----------|
| `front.slice` | `{shop}` | poids **{front}** pour le processeur |
| `batch.slice` | `{one}`, `{two}`, `{three}` | poids **{batch}** pour le processeur, **{memory} Mio** de mémoire pour eux tous (`{memory}M`) |

Les quatre services s'exécutent dans leur slice, maintenant et après un redémarrage. Les limites de la partie 4, si vous les avez
fixées, restent.
""",
    """
**Hint 1.** Section @@ref:slices@@ shows the file of a slice, and the line of a service that joins it.
""": """
**Indice 1.** La section @@ref:slices@@ montre le fichier d'une slice, et la ligne d'un service qui la rejoint.
""",
    """
**Hint 2.**

- The settings of a slice are in a section `[Slice]`, those of a service in `[Service]`.
- `systemctl daemon-reload`, then a **restart** of each service: a running service does not change its slice.
- `systemd-cgls` shows who is where; `systemctl show NAME -p Slice -p ControlGroup` too.
- `systemctl set-property` cannot change `Slice`: use a drop-in.
""": """
**Indice 2.**

- Les réglages d'une slice sont dans une section `[Slice]`, ceux d'un service dans `[Service]`.
- `systemctl daemon-reload`, puis un **redémarrage** de chaque service : un service en cours d'exécution ne change pas de slice.
- `systemd-cgls` montre qui est où ; `systemctl show NOM -p Slice -p ControlGroup` aussi.
- `systemctl set-property` ne peut pas modifier `Slice` : utilisez un drop-in.
""",
    """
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
""": """
**Indice 3.** `/etc/systemd/system/batch.slice` :

```
[Slice]
CPUWeight={batch}
MemoryMax={memory}M
```

`/etc/systemd/system/front.slice` a le même titre et `CPUWeight={front}`. Dans un drop-in de `{shop}`, et avec `batch.slice` dans un
drop-in de chacun des trois autres :

```
[Service]
Slice=front.slice
```
""",
    """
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
""": """
**Solution.** Sur `limits` :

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

Sous `load rush`, le rapport de la boutique prend presque le même temps que lorsqu'elle est seule : {front} contre {batch}.
""",
    "the shop in its slice, with its weight": "la boutique dans sa slice, avec son poids",
    "the three others in theirs, with its weight and its memory": "les trois autres dans la leur, avec son poids et sa mémoire",
    "Bonus - Swap in memory": "Bonus - Du swap en mémoire",
    "Bonus: a compressed swap area": "Bonus : une zone de swap compressée",
    """
Section @@ref:zram@@. On `memory`, add a swap area of **{size} MiB** on `/dev/zram0`, preferred to every area on a disk (a priority above
theirs), used now and made again at each boot.
""": """
Section @@ref:zram@@. Sur `memory`, ajoutez une zone de swap de **{size} Mio** sur `/dev/zram0`, préférée à toute zone sur disque (une
priorité supérieure à la leur), utilisée maintenant et refaite à chaque démarrage.
""",
    """
**Hint 1.** The four commands of section @@ref:zram@@, then the paragraph after them for the boot.
""": """
**Indice 1.** Les quatre commandes de la section @@ref:zram@@, puis le paragraphe qui les suit pour le démarrage.
""",
    """
**Hint 2.**

- `zramctl --size` fails with `Device or resource busy` when the area is in use: `swapoff /dev/zram0` first, then
  `zramctl --reset /dev/zram0`.
- `swapon --show` gives the priorities (`PRIO`); without `-p`, a new area comes after the others.
- A script run by a service must be executable and start with a line `#!`. `systemctl enable` the service, then `reboot` to prove it.
""": """
**Indice 2.**

- `zramctl --size` échoue avec `Device or resource busy` quand la zone est utilisée : d'abord `swapoff /dev/zram0`, puis
  `zramctl --reset /dev/zram0`.
- `swapon --show` donne les priorités (`PRIO`) ; sans `-p`, une nouvelle zone vient après les autres.
- Un script exécuté par un service doit être exécutable et commencer par une ligne `#!`. Activez le service avec `systemctl enable`,
  puis `reboot` pour vérifier.
""",
    """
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
""": """
**Indice 3.** Le script `/usr/local/sbin/zram-swap` :

```
#!/bin/sh
modprobe zram
zramctl --size {size}M /dev/zram0
mkswap /dev/zram0
swapon -p 100 /dev/zram0
```

et la section `[Service]` de `/etc/systemd/system/zram-swap.service` :

```
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/zram-swap
```

Il lui faut aussi une section `[Install]` avec `WantedBy=multi-user.target`, sans quoi il ne peut pas être activé.
""",
    """
**Solution.** `/usr/local/sbin/zram-swap` (mode 755):

```
{script}```

`/etc/systemd/system/zram-swap.service`:

```
{unit}```

then `systemctl daemon-reload` and `systemctl enable --now zram-swap`. A file of `/etc/modules-load.d/`, a rule of udev and a line of
`/etc/fstab` do it as well.
""": """
**Solution.** `/usr/local/sbin/zram-swap` (mode 755) :

```
{script}```

`/etc/systemd/system/zram-swap.service` :

```
{unit}```

puis `systemctl daemon-reload` et `systemctl enable --now zram-swap`. Un fichier de `/etc/modules-load.d/`, une règle udev et une
ligne de `/etc/fstab` conviennent aussi.
""",
    "the compressed area in use, before the disks": "la zone compressée en service, avant les disques",
    "the compressed area made at each boot": "la zone compressée refaite à chaque démarrage",
    """
"The reports of `{service}` need one second of computing. Each one takes ten seconds, even when the machine has nothing else to do."
The log of the service gives both figures.
""": """
« Les rapports de `{service}` demandent une seconde de calcul. Chacun prend dix secondes, même quand la machine n'a rien d'autre à
faire. » Le journal du service donne les deux chiffres.
""",
    """
"The whole machine crawls: a simple `ls` takes seconds, and the disk works all the time, although no service writes much."
""": """
« Toute la machine se traîne : un simple `ls` prend des secondes, et le disque travaille tout le temps, alors qu'aucun service
n'écrit beaucoup. »
""",
    """
"`{service}` saves {count} small files at a time in `/srv/{disk}`. It was immediate; it now takes many seconds, since the disk was mounted
again last week." The log of the service gives the time.
""": """
« `{service}` enregistre {count} petits fichiers à la fois dans `/srv/{disk}`. C'était immédiat ; cela prend maintenant de longues
secondes, depuis que le disque a été remonté la semaine dernière. » Le journal du service donne la durée.
""",
    """
"The processor is at 100 %, and `top` shows no program that uses it: a few percent here and there."
""": """
« Le processeur est à 100 %, et `top` ne montre aucun programme qui l'utilise : quelques pour cent ici et là. »
""",
    """
"`{service}` sends customers away, with {count} of them only, while the processor, the memory and the disks are idle."
""": """
« `{service}` refuse des clients, alors qu'ils ne sont que {count}, et que le processeur, la mémoire et les disques sont
inactifs. »
""",
    """
**Hint 1.** A service that is slow on an idle host is held back: the end of section @@ref:limits@@.
""": """
**Indice 1.** Un service lent sur un hôte inactif est freiné : la fin de la section @@ref:limits@@.
""",
    """
**Hint 1.** Read `vmstat 1` as in section @@ref:vmstat@@: is the disk the cause, or a consequence?
""": """
**Indice 1.** Lisez `vmstat 1` comme dans la section @@ref:vmstat@@ : le disque est-il la cause, ou une conséquence ?
""",
    """
**Hint 1.** The paragraph on writes of section @@ref:disks@@. The service itself asks for no flush.
""": """
**Indice 1.** Le paragraphe sur les écritures de la section @@ref:disks@@. Le service lui-même ne demande aucun vidage.
""",
    """
**Hint 1.** The last of the four lines "How to read it" of section @@ref:vmstat@@, and the end of the list of section @@ref:who@@.
""": """
**Indice 1.** La dernière des quatre lignes « Comment lire ces colonnes » de la section @@ref:vmstat@@, et la fin de la liste de la
section @@ref:who@@.
""",
    """
**Hint 1.** The log of the service, at its start, has a message that is in the table of section @@ref:limits@@.
""": """
**Indice 1.** Le journal du service, à son démarrage, contient un message qui est dans le tableau de la section @@ref:limits@@.
""",
    """
**Hint 2.** `systemctl cat {service}` shows the unit **and its drop-ins**; `systemctl show {service} -p CPUQuotaPerSecUSec` what is in effect. A
drop-in is a file: remove it, or add a later one with an empty value; then `systemctl daemon-reload`, and restart the service.
""": """
**Indice 2.** `systemctl cat {service}` montre l'unité **et ses drop-ins** ; `systemctl show {service} -p CPUQuotaPerSecUSec`, ce qui
est en vigueur. Un drop-in est un fichier : supprimez-le, ou ajoutez-en un, lu plus tard, avec une valeur vide ; ensuite
`systemctl daemon-reload`, et redémarrez le service.
""",
    """
**Hint 2.** `si` and `so` are high: the memory is short. `pidstat -r 2 1` shows which service has the most page faults (`majflt/s`). Then read
its settings in `/etc`, and compare the size it asks for with `free -m`. They are read when the service starts.
""": """
**Indice 2.** `si` et `so` sont élevés : la mémoire manque. `pidstat -r 2 1` montre quel service a le plus de défauts de page
(`majflt/s`). Lisez ensuite ses réglages dans `/etc`, et comparez la taille qu'il demande avec `free -m`. Ils sont lus au démarrage
du service.
""",
    """
**Hint 2.** `findmnt /srv/{disk}` shows the options in use: one of them makes each write wait. Two places to correct: `/etc/fstab` for the
next boot, and the mounted file system. The remount must name the opposite option: `async`.
""": """
**Indice 2.** `findmnt /srv/{disk}` montre les options en vigueur : l'une d'elles fait attendre chaque écriture. Deux endroits à
corriger : `/etc/fstab` pour le prochain démarrage, et le système de fichiers monté. En le remontant, il faut nommer l'option
contraire : `async`.
""",
    """
**Hint 2.** `cs` is far higher in `vmstat 1` than after `load stop`, and the last figure of `/proc/loadavg` runs: processes are
started one after another. `ps -ef --forest`, several times, shows under which service. Its settings in `/etc` have a number of seconds.
""": """
**Indice 2.** `cs` est bien plus élevé dans `vmstat 1` qu'après `load stop`, et le dernier nombre de `/proc/loadavg` défile : des
processus sont lancés l'un après l'autre. `ps -ef --forest`, plusieurs fois, montre sous quel service. Ses réglages dans `/etc`
contiennent un nombre de secondes.
""",
    """
**Hint 2.** `journalctl -u {service}` says how many workers it could start, and why not the others. `systemctl show {service} -p TasksMax -p
TasksCurrent` gives the bound, `systemctl cat {service}` the file it comes from. {count} workers and the program itself must fit.
""": """
**Indice 2.** `journalctl -u {service}` dit combien de workers il a pu lancer, et pourquoi pas les autres.
`systemctl show {service} -p TasksMax -p TasksCurrent` donne la limite, `systemctl cat {service}` le fichier d'où elle vient. Les
{count} workers et le programme lui-même doivent y tenir.
""",
    """
**Hint 3.**

```
rm /etc/systemd/system/{service}.service.d/50-test.conf
systemctl daemon-reload
systemctl restart {service}
```
""": """
**Indice 3.**

```
rm /etc/systemd/system/{service}.service.d/50-test.conf
systemctl daemon-reload
systemctl restart {service}
```
""",
    """
**Hint 3.** In `/etc/{service}.conf`:

```
cache_mb = {size}
```

then `systemctl restart {service}`.
""": """
**Indice 3.** Dans `/etc/{service}.conf` :

```
cache_mb = {size}
```

puis `systemctl restart {service}`.
""",
    """
**Hint 3.** Without `sync`, the line of `/etc/fstab` is:

```
/dev/mapper/{disk} /srv/{disk} ext4 defaults 0 0
```

then `mount -o remount,async /srv/{disk}`.
""": """
**Indice 3.** Sans `sync`, la ligne de `/etc/fstab` est :

```
/dev/mapper/{disk} /srv/{disk} ext4 defaults 0 0
```

puis `mount -o remount,async /srv/{disk}`.
""",
    """
**Hint 3.** In `/etc/{service}.conf`:

```
interval = {pause}
```

then `systemctl restart {service}`.
""": """
**Indice 3.** Dans `/etc/{service}.conf` :

```
interval = {pause}
```

puis `systemctl restart {service}`.
""",
    """
**Hint 3.** With `systemctl edit {service}`:

```
[Service]
TasksMax=100
```

then `systemctl restart {service}`.
""": """
**Indice 3.** Avec `systemctl edit {service}` :

```
[Service]
TasksMax=100
```

puis `systemctl restart {service}`.
""",
    """
**Solution.** `systemctl cat {service}` shows a drop-in left by a test, `50-test.conf`, with `CPUQuota={quota}%`: one second of computing takes
ten.

```
rm /etc/systemd/system/{service}.service.d/50-test.conf
systemctl daemon-reload
systemctl restart {service}
```
""": """
**Solution.** `systemctl cat {service}` montre un drop-in laissé par un test, `50-test.conf`, avec `CPUQuota={quota}%` : une seconde
de calcul en prend dix.

```
rm /etc/systemd/system/{service}.service.d/50-test.conf
systemctl daemon-reload
systemctl restart {service}
```
""",
    """
**Solution.** `si` and `so` are high: the memory is short, and the disk busy because of it. `pidstat -r 2 1` shows `{service}`, whose cache
({size} MiB, `/etc/{service}.conf`) is larger than what the machine can give.

```
sed -i 's/^cache_mb = .*/cache_mb = {good}/' /etc/{service}.conf
systemctl restart {service}
```

Accepted: up to {most} MiB.
""": """
**Solution.** `si` et `so` sont élevés : la mémoire manque, et le disque est occupé à cause de cela. `pidstat -r 2 1` montre
`{service}`, dont le cache ({size} Mio, `/etc/{service}.conf`) est plus grand que ce que la machine peut donner.

```
sed -i 's/^cache_mb = .*/cache_mb = {good}/' /etc/{service}.conf
systemctl restart {service}
```

Accepté : jusqu'à {most} Mio.
""",
    """
**Solution.** `/srv/{disk}` is mounted with `sync`: each small file waits several times for a disk that needs {delay} ms per request.

```
sed -i 's/defaults,sync/defaults/' /etc/fstab
systemctl daemon-reload
mount -o remount,async /srv/{disk}
```
""": """
**Solution.** `/srv/{disk}` est monté avec `sync` : chaque petit fichier attend plusieurs fois un disque qui met {delay} ms par
requête.

```
sed -i 's/defaults,sync/defaults/' /etc/fstab
systemctl daemon-reload
mount -o remount,async /srv/{disk}
```
""",
    """
**Solution.** `{service}` starts a check of some milliseconds without any pause (`interval = 0`): no process lives long enough to be seen.

```
sed -i 's/^interval = .*/interval = {pause}/' /etc/{service}.conf
systemctl restart {service}
```

Accepted: {least} seconds or more.
""": """
**Solution.** `{service}` lance sans aucune pause (`interval = 0`) une vérification de quelques millisecondes : aucun processus ne vit
assez longtemps pour être vu.

```
sed -i 's/^interval = .*/interval = {pause}/' /etc/{service}.conf
systemctl restart {service}
```

Accepté : {least} secondes ou plus.
""",
    """
**Solution.** The log says `Resource temporarily unavailable`: the unit of `{service}` has `TasksMax={left}`, for {count} workers.

```
sed -i '/^TasksMax=/d' /etc/systemd/system/{service}.service
systemctl daemon-reload
systemctl restart {service}
```

Accepted: any bound above {count}.
""": """
**Solution.** Le journal dit `Resource temporarily unavailable` : l'unité de `{service}` a `TasksMax={left}`, pour {count} workers.

```
sed -i '/^TasksMax=/d' /etc/systemd/system/{service}.service
systemctl daemon-reload
systemctl restart {service}
```

Accepté : toute limite supérieure à {count}.
""",
    "Ticket {number}": "Ticket n° {number}",
    """
On `tickets`, `load ticket{number}` shows what this complaint speaks of:
""": """
Sur `tickets`, `load ticket{number}` montre ce dont parle cette plainte :
""",
    """
Find the cause, remove it **for good**, and leave the service running without it. The three tickets have three different causes.
""": """
Trouvez la cause, supprimez-la **pour de bon**, et laissez le service tourner sans elle. Les trois tickets ont trois causes
différentes.
""",
    "ticket {number}: the cause removed for good": "ticket n° {number} : la cause supprimée pour de bon",
    "ticket {number}: the service runs without it": "ticket n° {number} : le service tourne sans elle",
}}
