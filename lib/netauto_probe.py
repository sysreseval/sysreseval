#!/usr/bin/env python3
"""The grader's tool of the network automation lab (``lab/sre/_DRAFT_misc/network-automation.py``).

Usage: netauto_probe.py PLAN                  (a JSON file written by the lab: ``netauto.make_plan()``)

It runs on a hidden control machine beside hidden FRR routers that no student sees.  ``grade()`` copies there the
programs of the student (``netauto.PROGRAMS_CMD`` / ``install_programs_cmd()``), then runs this tool once.  Each program
is run on routers put back to a known state just before, with an inventory of its own: other names, other addresses,
another number of neighbours.  The programs that share no router run at the same time.

It prints one JSON object, ``{program: facts}``: what the program printed, how it ended, and what the routers were like
before and after.  **Never a verdict**: ``netauto.Report`` draws it.  A step of the tool itself that fails leaves its
reason in ``errors``.  A program that is still the skeleton (it raises ``NotImplementedError``) is run once only.
"""
import contextlib
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time

import yaml

STUDENT = "/root/student"                       # the programs as copied from the student's control machine
RUNS = "/root/runs"                             # the inventories, configurations and repositories of the runs
RELOAD = "/usr/lib/frr/frr-reload.py"
RESET = "/usr/local/sbin/lab-reset"
BASELINE = "/etc/frr/baseline.conf"
SSH = ["ssh", "-i", "/root/.ssh/deploy", "-o", "BatchMode=yes", "-o", "ConnectTimeout=3", "-o", "LogLevel=ERROR",
       "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
KEPT = 2500                                     # characters kept of what a program prints
HEADER = ("", "Building configuration...", "Current configuration:")


# ---------------------------------------------------------------------------
# the hidden routers
# ---------------------------------------------------------------------------


class Router:
    """One hidden router, reached with the account of the programs."""

    def __init__(self, entry):
        self.entry, self.name, self.address = entry, entry["name"], entry["address"]

    def sh(self, command, timeout=15, stdin=""):
        """``(status, output)`` of a command run as root; the status is None when the router does not answer."""
        try:
            done = subprocess.run([*SSH, f"deploy@{self.address}", "sudo sh -c " + shlex.quote(command)], input=stdin,
                                  capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return None, ""
        return (None if done.returncode == 255 else done.returncode), done.stdout

    def configure(self, *lines):
        """Lines typed by hand in the command line of the router: in the running configuration, not saved."""
        return self.sh("vtysh " + " ".join("-c " + shlex.quote(line) for line in ("configure terminal", *lines)))[0]

    def running(self):
        """The lines of the running configuration, None when the router does not answer."""
        status, out = self.sh("vtysh -c 'show running-config'")
        return None if status != 0 else [line.rstrip() for line in out.splitlines() if line.strip() not in HEADER]

    def saved(self):
        """The lines of ``/etc/frr/frr.conf``."""
        return [line.rstrip() for line in self.sh("cat /etc/frr/frr.conf")[1].splitlines()]

    def peers(self):
        """``{address: state}`` of the BGP neighbours."""
        status, out = self.sh("vtysh -c 'show bgp ipv4 unicast summary json'")
        with contextlib.suppress(ValueError, AttributeError):
            return {address: peer.get("state") for address, peer in json.loads(out or "{}").get("peers", {}).items()}
        return {}

    def up(self):
        return sorted(address for address, state in self.peers().items() if state == "Established")

    def differences(self, text):
        """What ``frr-reload.py --test`` prints for a file: ``[]`` when the router runs exactly that."""
        status, out = self.sh(f"cat > /root/expected.conf; {RELOAD} --test /root/expected.conf 2>/dev/null", stdin=text)
        found = [line for line in out.splitlines() if line.strip()]
        return None if status is None else found + ["error"] * bool(status)

    def reset(self):
        return self.sh(RESET, timeout=20)[0]

    def give(self, text):
        """The router runs exactly this configuration, whatever a program did to it."""
        return self.sh(f"cat > /root/given.conf; {RELOAD} --reload /root/given.conf >/dev/null 2>&1", stdin=text)[0]

    def log_size(self):
        with contextlib.suppress(ValueError):
            return int(self.sh("wc -c < /var/log/frr/frr.log")[1])
        return 0

    def events(self, size):
        """The changes of the sessions since the log had that size: ``[time, neighbour, "Up" or "Down"]``."""
        out = self.sh(f"tail -c +{size + 1} /var/log/frr/frr.log | grep ADJCHANGE")[1]
        return [list(found) for found in
                re.findall(r"^\S+ (\S+) BGP: .*neighbor ([0-9.]+)\S* in vrf \S+ (Up|Down)", out, re.M)]


def until(condition, seconds, pause=0.3):
    """Waits until *condition()* holds: whether it did."""
    end = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > end:
            return False
        time.sleep(pause)
    return True


def together(calls):
    """Runs ``{key: function}`` at the same time: ``{key: result}``.  An exception becomes ``{"errors": [...]}``."""
    results = {}

    def one(key, call):
        try:
            results[key] = call()
        except Exception as error:  # noqa: BLE001 - one program must never cost the facts of the others
            results[key] = {"errors": [f"{type(error).__name__}: {error}"]}

    threads = [threading.Thread(target=one, args=item) for item in calls.items()]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return results


def settled(routers, seconds=15):
    """Waits until every session of the baseline of *routers* is up: whether it is."""
    return all(together({r.name: lambda r=r: until(lambda: len(r.up()) >= r.entry["sessions"], seconds)
                         for r in routers}).values())


def reset(routers):
    """The routers back to their baseline, their sessions up."""
    together({r.name: r.reset for r in routers})
    return settled(routers)


# ---------------------------------------------------------------------------
# the programs
# ---------------------------------------------------------------------------


def program(name, *arguments, directory=STUDENT, limit=30):
    """One run of a program, in a process group of its own: how it ended (``status`` None: it did not within its time)
    and what it printed."""
    started = time.monotonic()
    process = subprocess.Popen([sys.executable, os.path.join(directory, name), *arguments], cwd=directory,
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                               errors="replace", start_new_session=True)
    try:
        out, err = process.communicate(timeout=limit)
        status = process.returncode
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
        out, err = process.communicate()
        status = None
    return {"status": status, "seconds": round(time.monotonic() - started, 1), "out": out[:KEPT], "err": err[-KEPT:]}


def go_on(result):
    """Whether the next runs of a program can tell more: False for a skeleton as it was given, a file that is not there,
    a program that did not end."""
    return (result["status"] is not None and "NotImplementedError" not in result["err"]
            and "can't open file" not in result["err"])


class Runs:
    """The directory of the files given to one program."""

    def __init__(self, name):
        self.directory = os.path.join(RUNS, name)
        os.makedirs(self.directory)

    def path(self, name):
        return os.path.join(self.directory, name)

    def inventory(self, name, content):
        with open(self.path(name), "w") as file:
            yaml.safe_dump(content, file, sort_keys=False)
        return self.path(name)

    def text(self, name, content):
        with open(self.path(name), "w") as file:
            file.write(content)
        return self.path(name)

    def configurations(self, name, texts):
        """A directory with one ``<router>.conf`` per router."""
        os.makedirs(self.path(name))
        for router, text in texts.items():
            self.text(os.path.join(name, f"{router}.conf"), text)
        return self.path(name)


# -- the first group of routers: programs that read, or put back ------------------------------------------------


def run_neighbors(s, routers):
    """``neighbors.py INVENTORY``, where ``fleet.py`` does not exist: an inventory with faults, one without."""
    runs = Runs("neighbors")
    alone = runs.path("programs")
    shutil.copytree(STUDENT, alone, ignore=shutil.ignore_patterns("fleet.py", "__pycache__"))
    reset(routers.values())
    shut = routers[s["shut"]["router"]]
    shut.configure(f"router bgp {shut.entry['asn']}", f"neighbor {s['shut']['neighbor']} shutdown")
    until(lambda: s["shut"]["neighbor"] not in shut.up(), 5)
    facts = {"faults": program("neighbors.py", runs.inventory("site.yml", s["inventory"]), directory=alone)}
    if go_on(facts["faults"]):
        facts["clean"] = program("neighbors.py", runs.inventory("quiet.yml", s["clean"]), directory=alone)
    return facts


def run_drift(s, routers):
    """``drift.py INVENTORY DIRECTORY [--fix]``: two routers changed by hand, one as it should be, one silent."""
    runs = Runs("drift")
    site, directory = runs.inventory("site.yml", s["inventory"]), runs.configurations("intended", s["intended"])

    def by_hand():
        reset(routers.values())
        for name, lines in s["by_hand"].items():
            routers[name].configure(*lines)
        return {name: router.running() for name, router in routers.items()}

    before = by_hand()
    facts = {"look": program("drift.py", site, directory)}
    if not go_on(facts["look"]):
        return facts
    facts["left_alone"] = {name: router.running() == before[name] for name, router in routers.items()}
    if not all(facts["left_alone"].values()):       # a program that repairs without being asked: --fix has work again
        by_hand()
    facts["fix"] = program("drift.py", site, directory, "--fix")
    facts["differences"] = {name: router.differences(s["intended"][name]) for name, router in routers.items()}
    return facts


def run_backup(s, routers):
    """``backup.py INVENTORY REPOSITORY``: a first save, nothing new, then one router changed and one silent."""
    runs = Runs("backup")
    repository = runs.path("repository")
    subprocess.run(["git", "init", "-q", "-b", "main", repository], check=True)

    def git(*arguments):
        return subprocess.run(["git", "-C", repository, *arguments], capture_output=True, text=True).stdout

    def state():
        texts = {name: git("show", f"HEAD:{name}.conf").splitlines() for name in routers}
        return {"commits": len(git("rev-list", "HEAD").split()), "files": git("ls-tree", "--name-only", "HEAD").split(),
                "last": git("show", "--name-only", "--format=", "HEAD").split(),
                "complete": {name: all(line in text for line in (f"hostname {name}", f"router bgp {r.entry['asn']}"))
                             for (name, r), text in zip(routers.items(), texts.values())},
                "marked": [name for name, text in texts.items() if any(s["marker"] in line for line in text)]}

    reset(routers.values())
    site = runs.inventory("site.yml", s["inventory"])
    facts = {"first": program("backup.py", site, repository)}
    if not go_on(facts["first"]):
        return facts
    facts["after_first"] = state()
    facts["second"] = program("backup.py", site, repository)
    facts["after_second"] = state()
    routers[s["changed"]].configure(*s["lines"])
    facts["third"] = program("backup.py", runs.inventory("silent.yml", s["silent"]), repository)
    facts["after_third"] = state()
    return facts


def run_survey(s, routers):
    """``survey.py INVENTORY``: many entries, a login that takes two seconds, one silent router."""
    runs = Runs("survey")
    shut = routers[s["shut"]["router"]]
    reset(routers.values())
    shut.configure(f"router bgp {shut.entry['asn']}", f"neighbor {s['shut']['neighbor']} shutdown")
    until(lambda: s["shut"]["neighbor"] not in shut.up(), 5)
    for router in routers.values():
        router.sh(f"echo 'sleep {s['pause']}' > /etc/ssh/sshrc")
    try:
        return {"run": program("survey.py", runs.inventory("site.yml", s["inventory"]), limit=s["limit"] + 23)}
    finally:
        together({r.name: lambda r=r: r.sh("rm -f /etc/ssh/sshrc") for r in routers.values()})


def readers(plan):
    """The programs that share the first group of routers, one after the other."""
    results = {}
    for name, call in (("neighbors", run_neighbors), ("drift", run_drift), ("backup", run_backup),
                       ("survey", run_survey)):
        routers = {entry["name"]: Router(entry) for entry in plan["readers"]}
        results.update(together({name: lambda: call(plan[name], routers)}))
    return results


# -- the second group: a change on one router --------------------------------------------------------------------


def run_change(s, entries):
    """``change.py INVENTORY ROUTER FILE``: five files, one after the other, on one router.  One of its neighbours is
    down before the program starts (the baseline of that neighbour closes the session: :func:`run_confirmed` works on it
    at the same time), and its running configuration holds a line that was never saved."""
    runs = Runs("change")
    target = next(Router(entry) for entry in entries if entry["name"] == s["router"])
    reset([target])
    site, facts, right = runs.inventory("site.yml", s["inventory"]), {}, None
    for name in s["order"]:
        if name != "good" and (right is None or target.running() != right):     # what a right program leaves behind
            target.give(s["files"]["good"])
            if right is not None and name != "lost":
                target.configure(*s["unsaved"])
        if name == "lost":
            target.configure(*s["unsaved"])
        if name != "good":
            right = target.running()
        until(lambda: s["peer"] in target.up(), 12)
        before, size = target.running(), target.log_size()
        result = program("change.py", site, s["router"], runs.text(f"{name}.conf", s["files"][name]))
        after, saved = target.running(), target.saved()
        facts[name] = {"run": result, "as_before": after == before, "up": s["peer"] in target.up(),
                       "running": [line for line in s["marks"][name] if any(line in x for x in after or [])],
                       "saved": [line for line in s["marks"][name] if any(line in x for x in saved)],
                       "events": [event for event in target.events(size) if event[1] == s["peer"]]}
        if not go_on(result):
            break
    return facts


def run_confirmed(s, entries):
    """``confirmed.py INVENTORY ROUTER FILE``: a change that is confirmed, then a change that cuts the way to the
    router."""
    runs = Runs("confirmed")
    site = runs.inventory("site.yml", s["inventory"])
    router = next(Router(entry) for entry in entries if entry["name"] == s["router"])

    def one(kind):
        file = runs.text(f"{kind}.conf", s[kind]["file"])
        router.reset()
        before = router.running()
        # whatever the program does, the router is back for the next evaluation
        router.sh(f"setsid -f sh -c 'sleep {s['delay'] + 25}; {RESET}' >/dev/null 2>&1 < /dev/null")
        started, over, lost = time.monotonic(), threading.Event(), []

        def watch():                            # was the router really cut off, for a moment at least?
            while not over.is_set():
                if subprocess.run(["ping", "-c1", "-W1", router.address], capture_output=True).returncode:
                    lost.append(1)
                over.wait(0.5)

        watcher = threading.Thread(target=watch)
        watcher.start()
        try:
            facts = {"run": program("confirmed.py", site, router.name, file, limit=45)}
        finally:
            over.set()
            watcher.join()
        facts["cut_off"] = len(lost) > 1
        if not go_on(facts["run"]):
            return facts
        if kind == "good":                      # still there once the delay of the return has passed
            time.sleep(max(0.0, started + s["delay"] + 4 - time.monotonic()))
        else:
            until(lambda: router.sh("true", timeout=4)[0] == 0, max(1.0, started + s["delay"] + 9 - time.monotonic()))
            time.sleep(1.5)                     # the end of the reload that brings it back
        after = router.running()
        facts.update(answers=after is not None, as_before=after is not None and after == before,
                     running=[line for line in s[kind]["marks"] if any(line in x for x in after or [])])
        return facts

    good = one("good")
    return {"good": good, "cut": one("cut")} if go_on(good["run"]) else {"good": good}


# -- the third group: a change on every router --------------------------------------------------------------------


def run_rollout(s, entries):
    """``rollout.py INVENTORY DIRECTORY``: a site with a silent router, a release whose second file is wrong, then the
    corrected release."""
    runs = Runs("rollout")
    routers = {entry["name"]: Router(entry) for entry in entries}
    good, wrong = runs.configurations("good", s["good"]), runs.configurations("wrong", s["wrong"])
    site = runs.inventory("site.yml", s["inventory"])

    def look(before, sizes):
        def one(router):
            after = router.running()
            return {"as_before": after == before[router.name],
                    "new": any(s["marks"][router.name] in x for x in after or []),
                    "events": router.events(sizes[router.name])}
        return together({name: lambda router=router: one(router) for name, router in routers.items()})

    def start():
        return (together({name: router.running for name, router in routers.items()}),
                together({name: router.log_size for name, router in routers.items()}))

    reset(routers.values())
    state, facts = start(), {}
    facts["silent"] = {"run": program("rollout.py", runs.inventory("silent.yml", s["silent"]), good, limit=50)}
    if not go_on(facts["silent"]["run"]):
        return facts
    facts["silent"]["routers"] = look(*state)
    if not all(router["as_before"] for router in facts["silent"]["routers"].values()):
        reset(routers.values())
        state = start()
    facts["wrong"] = {"run": program("rollout.py", site, wrong, limit=50)}
    facts["wrong"]["routers"] = look(*state)
    if not go_on(facts["wrong"]["run"]):
        return facts
    settled(routers.values(), 12)
    state = start()
    facts["again"] = {"run": program("rollout.py", site, good, limit=50)}
    facts["again"]["routers"] = look(*state)
    return facts


# -- on the control machine alone ----------------------------------------------------------------------------------


def run_render(s, _entries=None):
    """``render.py INVENTORY DIRECTORY``: an inventory, then the same with a value missing."""
    runs, facts = Runs("render"), {}
    for name in ("full", "broken"):
        directory = runs.path(f"{name}-out")
        os.makedirs(directory)
        result = program("render.py", runs.inventory(f"{name}.yml", s[name]), directory)
        files, checks = {}, {}
        for file in sorted(os.listdir(directory))[:20]:
            path = os.path.join(directory, file)
            if os.path.isfile(path):
                with open(path, errors="replace") as opened:
                    files[file] = opened.read(6000)
                checks[file] = subprocess.run(["vtysh", "-C", "-f", path], capture_output=True).returncode
        facts[name] = {"run": result, "files": files, "syntax": checks}
        if not go_on(result):
            break
    return facts


def main(argv):
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[1]) as file:
        plan = json.load(file)
    shutil.rmtree(RUNS, ignore_errors=True)
    os.makedirs(RUNS)
    os.makedirs(STUDENT, exist_ok=True)
    started = time.monotonic()
    results = together({
        "readers": lambda: readers(plan),
        "change": lambda: run_change(plan["change"], plan["changed"]),
        "confirmed": lambda: run_confirmed(plan["confirmed"], plan["changed"]),
        "rollout": lambda: run_rollout(plan["rollout"], plan["rolled"]),
        "render": lambda: run_render(plan["render"])})
    results.update(results.pop("readers"))
    results["seconds"] = round(time.monotonic() - started, 1)
    print(json.dumps(results, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
