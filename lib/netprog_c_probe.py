#!/usr/bin/env python3
"""The partner of the programs of the lab of sockets in C (``lab/sre/_DRAFT_misc/sockets-c.py``).

Usage: netprog_c_probe.py judge PLAN DIRECTORY   (the evaluation: builds and runs the programs of DIRECTORY)
       netprog_c_probe.py hub PLAN               (the machine ``hub`` of the lab)

The scenes, the servers and the facts are those of ``netprog_probe.py``, which must be in the same directory.  What C
adds here:

- **two builds of each source**, by the unprivileged account, for a limited time: an ordinary one for every check of
  the behaviour; one with the checkers of the compiler (AddressSanitizer, UndefinedBehaviorSanitizer) for the checks
  named ``..._memory``, whose partner sends lines without an end, false sizes and datagrams that fill a buffer.  Their
  facts have a ``report`` when a checker stopped the program;
- **a control**: the checkers may be unable to start on a machine (the layout of its memory).  A right program is run
  with them first; when it fails, the ordinary build takes their place, so that a machine never costs a point;
- a client that leaves without reading its answers (SIGPIPE), and many clients for a server that may open few files.

The checks keep the names of the Python programs: ``calc.py`` is the program built from ``calc.c``, ``calc.py:check``
its build with the checkers, ``calc.py:few`` the ordinary one with few descriptors.
"""
import concurrent.futures
import contextlib
import functools
import os
import re
import signal
import subprocess
import sys
import tempfile
import time

import netprog_probe
from netprog_probe import (Clerk, Customer, Documents, Listener, Member, NotServing, Program, SCENES, Target, _account,
                           _digest, _frames, _lines, _people, _said, first_line, frame, shown, until_gone)

COMPILER = "gcc"
FLAGS = ("-std=gnu17", "-g", "-O1", "-Wall", "-Wextra", "-Wno-unused-parameter", "-pthread")
CHECKERS = ("-fsanitize=address,undefined", "-fno-sanitize-recover=undefined")
LIBRARIES = ("-Wl,--as-needed", "-lssl", "-lcrypto", "-lm")
BUILD_SECONDS = 30
STATUS = 86                                     # the exit status of a program that a checker stopped
FEW = 24                                        # descriptors of the program in the check calc_many
# the sizes written in the programs of the lab
FETCH_LINE, CALC_LINE, NAME, ROOM_LINE, DATAGRAM, DONE = 200, 100, 40, 1000, 1400, 100
PLAIN = ("fetch", "calc", "room", "digest", "ask", "stock", "loop", "tls_server", "tls_client", "repair/upload",
         "repair/status", "repair/sensors")
CHECKED = ("fetch", "calc", "room", "digest", "ask", "stock")

WAYS = {                                        # how to run a program: what a shell does before it becomes the program
    "": "", "few": f"ulimit -n {FEW}",
    "check": f"export ASAN_OPTIONS=detect_leaks=0:exitcode={STATUS} UBSAN_OPTIONS=exitcode={STATUS}",
}

CONTROL = """#include <pthread.h>
#include <stdlib.h>
#include <string.h>
static void *work(void *text) { return strcat(text, "b"); }
int main(void)
{
    pthread_t thread;
    char *text = calloc(3, 1);
    text[0] = 'a';
    pthread_create(&thread, NULL, work, text);
    pthread_join(thread, NULL);
    int wrong = strcmp(text, "ab");
    free(text);
    return wrong;
}
"""


# ---------------------------------------------------------------------------
# the scenes that Python programs do not need
# ---------------------------------------------------------------------------


def _put_out(peer):
    """Whether the server ends the connection of a client that breaks the rules (a reset is an end too)."""
    peer.everything()
    return peer.over


def calc_together(target, plan):
    """A client that does not wait: three lines and a half in one sending, then the rest."""
    lines = _lines(plan, 4, 14)
    with target.peer("hurried") as peer:
        peer.send(("\n".join(lines[:3]) + "\n" + lines[3][:3]).encode())
        got = [peer.line() for _ in lines[:3]]
        peer.send(lines[3][3:])
        return {"asked": lines, "got": [*got, peer.line()]}


def calc_pipe(target, plan):
    """While a first client is served, a second one sends five lines and leaves without reading.  Then an ordinary
    one."""
    lines = _lines(plan, 2, 10)
    with target.peer("first") as first, target.peer("hurried") as hurried:
        got = [first.ask(lines[0])]
        hurried.send("\n".join(_lines(plan, 5, 11)))
        hurried.close()
        time.sleep(0.1)
        first.close()
    time.sleep(0.2)
    with target.peer("ordinary") as peer:
        got.append(peer.ask(lines[1]))
    return {"asked": lines, "got": got}


def calc_many(target, plan):
    """Sixty clients, one after the other: a third of them leave at once, a third in the middle of a line."""
    quiet, lines, got = Target(target.host, target.port), _lines(plan, 20, 12), []
    for line in lines:
        with quiet.peer() as hasty:
            hasty.close()
        with quiet.peer() as hesitant:
            hesitant.send(line[:4].encode())
            hesitant.close()
        with quiet.peer() as client:
            got.append(client.ask(line))
        if got[-1] is None:
            break
    target.tell(f"{3 * len(lines)} clients came one after the other, {len(lines)} of them with a line: "
                f"{sum(answer is not None for answer in got)} answers")
    return {"asked": lines, "got": got}


def calc_long(target, plan):
    """A line that never ends; then a line as long as the protocol allows, and an ordinary one."""
    lines = _lines(plan, 2, 13)
    with target.peer("endless") as endless:
        endless.send(b"7" * 5000)
        closed = _put_out(endless)
    with target.peer("longest") as longest:
        word, a, b = lines[0].split()
        got = [longest.ask(f"{word} {a}{' ' * (CALC_LINE - 3 - len(word + a + b))}{b}"), longest.ask(lines[1])]
    return {"closed": closed, "asked": lines, "got": got}


def longest_talk():
    """The longest name and the longest message of the room."""
    return "n" * (NAME - 2), "m" * (ROOM_LINE - 2)


def room_again(target, plan):
    """A member leaves, two others arrive, and one of them gets the number of the socket that was closed (accept()
    takes its number before it waits: the second one).  Then two messages: how the two new members receive them."""
    ana, bob = _people(target, "ana", "bob")
    with ana, bob:
        with Member(target, "dan", [ana]):
            pass
        ana.line()
        time.sleep(0.1)                         # its socket is closed by now, or a wrong program is not seen
        with Member(target, "eve", [ana]) as eve, Member(target, "fay", [ana]) as fay:
            for text in ("one", "two"):
                ana.send(text)
            return {"got": [[_said(member, plan), _said(member, plan)] for member in (eve, fay)]}


def room_long(target, plan):
    """A name that never ends; a member with the longest name and the longest message, then a message without end."""
    name, message = longest_talk()
    ana, bob = _people(target, "ana", "bob")
    with ana, bob:
        with target.peer("endless") as endless:
            endless.send(b"x" * 5000)
            closed = [_put_out(endless)]
        with Member(target, name, [ana]) as guest:
            guest.say = lambda text: target.tell(f"guest: {text}")
            guest.send(message)
            got = [_said(ana, plan), _said(bob, plan)]
            guest.send(b"y" * 5000)
            closed.append(_put_out(guest))
        ana.send("still here?")
        return {"closed": closed, "got": got, "after": _said(bob, plan)}


def awkward_payloads(plan):
    """The payloads of :func:`digest_awkward`: an empty one, one as large as allowed, a short one."""
    limit = plan["digest"]["limit"]
    return [b"", bytes(range(1, 251)) * (limit // 250) + b"z" * (limit % 250), b"end"]


def digest_awkward(target, plan):
    """Three sizes above the limit, among them the largest one that a header can hold.  Then an empty payload, one of
    exactly the limit and a short one, each on a connection of its own."""
    refused = []
    for size in (0xFFFFFFFF, 0x80000000, plan["digest"]["limit"] + 1):
        with target.peer("greedy") as peer:
            peer.send(frame(plan, "ask", size=size), quiet=True)
            peer.say(f"sent a header that announces {size} bytes")
            refused += _frames(peer, plan, 1)
    return {"refused": refused, "got": [answer for payload in awkward_payloads(plan)
                                        for answer in _digest(target, plan, "client", frame(plan, "ask", payload))]}


def stock_awkward(target, plan):
    """An empty datagram, one that is no request, one as long as allowed; then more requests than the server remembers,
    and a last one twice."""
    item = sorted(plan["udp"]["stock"])[0]
    with Customer(target, plan) as client:
        for data in (b"", b"7" * DATAGRAM):
            client.socket.sendto(data, client.address)
            client.say(f"sent {shown(data)}")
        got = [client.ask(401, "x" * (DATAGRAM - len(f"401 {plan['udp']['verb']} ")))]
        say, client.say, many = client.say, lambda text: None, 0
        while got[0] is not None and many < DONE + 50 and client.ask(500 + many, "unicorn") == "none":
            many += 1
        client.say = say
        client.say(f"sent {DONE + 50} other requests: {many} answers")
        return {"got": got, "many": many, "last": [client.ask(900, item), client.ask(900, item)]}


C_SCENES = {**SCENES, "calc": (*SCENES["calc"], calc_together, calc_pipe, calc_many, calc_long),
            "room": (*SCENES["room"], room_again, room_long), "digest": (*SCENES["digest"], digest_awkward),
            "stock": (*SCENES["stock"], stock_awkward)}


SHORT = b"tides\n" * 20                         # the document of the mode "extra"


class AwkwardDocuments(Documents):
    """The document server, with four documents more, whose answers break the rules of the protocol: ``endless.txt``
    (a first line without an end), ``negative.txt`` and ``huge.txt`` (false sizes), ``extra.txt`` (right, but more
    bytes follow the document)."""

    def talk(self, connection, address):
        ok = self.p["ok"].encode()
        answers = {"endless.txt": b"A" * 5000, "negative.txt": ok + b" -5\n" + b"B" * 100,
                   "huge.txt": ok + b" 99999999999999999999\n" + b"C" * 100,
                   "extra.txt": ok + b" %d\n" % len(SHORT) + SHORT + b"D" * 300}
        connection.settimeout(10)
        request = connection.recv(4096, netprog_probe.socket.MSG_PEEK).decode("utf-8", "replace").split()
        if len(request) != 2 or request[0] != self.p["get"] or request[1] not in answers:
            return super().talk(connection, address)
        self.requests.append(first_line(connection).decode("utf-8", "backslashreplace"))
        connection.sendall(answers[request[1]])
        until_gone(connection, self.stay)


# ---------------------------------------------------------------------------
# judge
# ---------------------------------------------------------------------------


def fault(text):
    """What a checker said, in one line, with the place in the source; ``""`` when it said nothing."""
    found = re.search(r"(?:ERROR: (\w+Sanitizer: .*)|(\S+: runtime error: .*))$", text, re.M)
    if not found:
        return ""
    said = found[1] or found[2]
    place = re.search(r"\bin (\w+) \S*?([\w-]+\.c:\d+)", text[found.end():]) if found[1] else None
    return (said + (f" -- in {place[1]}(), {place[2]}" if place else ""))[:300]


def unusable(text):
    """Whether the checkers themselves could not start: nothing to do with the program."""
    return "Shadow memory range interleaves" in text or "process memory map" in text or \
        "ReserveShadowMemoryRange failed" in text


class Judge(netprog_probe.Judge):
    def __init__(self, plan, directory):
        super().__init__(plan, directory)
        self.built, self.messages, self.checkers = {}, {}, False
        self.service = plan["service"]["file"].removesuffix(".py")

    # -- building -------------------------------------------------------------------------------------------------

    def compile(self, source, target, *flags):
        """One build: whether it worked, and what the compiler said."""
        command = [COMPILER, *FLAGS, *flags, source, "-o", target, *(LIBRARIES if sys.platform != "darwin" else ())]
        environment = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/tmp", "LANG": "C.UTF-8"}
        with tempfile.TemporaryFile() as said:
            process = subprocess.Popen(["/bin/sh", "-c", 'ulimit -t 20; ulimit -f 40000; exec "$0" "$@"', *command],
                                       stdin=subprocess.DEVNULL, stdout=said, stderr=said, start_new_session=True,
                                       cwd=os.path.dirname(source), env=environment, **_account())
            try:
                status = process.wait(BUILD_SECONDS)
            except subprocess.TimeoutExpired:
                status = None
            finally:
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.killpg(process.pid, signal.SIGKILL)
                process.wait()
            said.seek(0)
            return status == 0, said.read(20000).decode("utf-8", "backslashreplace")

    def build(self, directory, names=None):
        """Builds the sources that are there, in ``bin`` of *directory*, and tries the checkers."""
        account, programs = _account(), os.path.join(directory, "bin")
        os.mkdir(programs)
        for path in (directory, programs):
            os.chmod(path, 0o755)
        if account:                             # the compiler writes under the account of the programs
            os.chown(programs, account["user"], account["group"])
        control = os.path.join(directory, "control.c")
        with open(control, "w") as file:
            file.write(CONTROL)
        os.chmod(control, 0o644)
        jobs = {("control", "check"): control}
        for name in (*PLAIN, self.service):
            source = self.path(f"{name}.c")
            if os.path.isfile(source) and (names is None or name in names):
                jobs[name, ""] = source
                if name in CHECKED:
                    jobs[name, "check"] = source

        def one(job):
            (name, way), source = job
            target = os.path.join(programs, name.replace("/", "_") + ("-check" if way else ""))
            done, said = self.compile(source, target, *(CHECKERS if way else ()))
            if done:
                self.built[name, way] = target
                for how in (("check",) if way else ("", "few")):
                    with open(self.start(name, how, target), "w") as file:
                        file.write(f'ulimit -c 0; ulimit -f 40000\n{WAYS[how]}\nexec {target} "$@"\n')
            if not way:
                self.messages[name] = {"built": done, "said": said[:1200]}

        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            list(pool.map(one, jobs.items()))
        if account:                             # from now on the programs can only be run
            os.chown(programs, 0, 0)
        self.checkers = ("control", "check") in self.built and all(self._control() for _ in range(3))

    @staticmethod
    def start(name, way, target):
        """The script that starts a program that was built."""
        return os.path.join(os.path.dirname(os.path.dirname(target)), f"{name.replace('/', '_')}-{way or 'plain'}.sh")

    def _control(self):
        with self.program("control.py:check") as program:
            facts = program.ended(10)
            return facts["status"] == 0 and not facts["err"]

    # -- running --------------------------------------------------------------------------------------------------

    def _named(self, name):
        """``calc.py:few``: the program ``calc``, and how to run it."""
        name, _, way = name.partition(":")
        return name.removesuffix(".py"), way

    def there(self, name):
        name, way = self._named(name)
        if name != "control" and not os.path.isfile(self.path(f"{name}.c")):
            raise NotServing(f"no file {name}.c")
        if (name, "check" if way == "check" else "") not in self.built:
            raise NotServing(f"{name}.c cannot be built")

    def program(self, name, *arguments):
        self.there(name)
        name, way = self._named(name)
        target = self.built[name, "check" if way == "check" else ""]
        return Program(self.start(name, way, target), *arguments, interpreter="/bin/sh")

    def noted(self, name, program, facts):
        if name.endswith(":check"):
            program.err.seek(0)
            said = program.err.read(200000).decode("utf-8", "backslashreplace")
            facts["report"], facts["unusable"] = fault(said), unusable(said)
        return facts

    def memory(self, play):
        """A check run with the checkers, *play(way)*; with the ordinary build when they cannot start here."""
        if self.checkers:
            try:
                facts = play(":check")
                if not any(one.get("unusable") for one in (facts, *facts.values()) if isinstance(one, dict)):
                    return facts
            except NotServing as error:
                if not unusable(str(error)):
                    raise
        return play("")

    def fetch_memory(self, way):
        """``fetch`` with answers that break the rules: ``{document: facts}``."""
        facts = {}
        with Listener(AwkwardDocuments(self.plan, {}, {}).talk) as listener:
            for name in ("endless", "negative", "huge", "extra"):
                facts[name] = self.client(f"fetch.py{way}", "127.0.0.1", listener.port, f"{name}.txt", limit=8)
        return facts

    def ask_memory(self, way):
        """``ask`` twice: an answer as long as allowed; a short one, after an empty datagram and a long one that is no
        answer."""
        p, facts = self.plan["udp"], {}
        for name, first in (("longest", ()), ("short", ("", "8" * DATAGRAM))):
            value = lambda number: "v" * (DATAGRAM - len(number) - 1) if name == "longest" else "42"  # noqa: B023, E731

            def rule(_count, number, _item, reply):
                for text in (*first, f"{number} {value(number)}"):  # noqa: B023
                    reply(text)

            with Clerk(self.plan, rule) as clerk:
                facts[name] = self.client(f"ask.py{way}", "127.0.0.1", clerk.port, "lamps",
                                          limit=p["tries"] * p["delay"] + 5)
                number = clerk.seen[0][2].split(" ")[0] if clerk.seen else ""
            facts[name]["value"] = value(number)
        return facts

    def checks(self):
        found = super().checks()
        found["calc_together"] = functools.partial(self.scene, "calc.py", calc_together)
        found["room_again"] = functools.partial(self.scene, "room.py", room_again)
        found["calc_pipe"] = functools.partial(self.scene, "calc.py", calc_pipe)
        found["calc_many"] = functools.partial(self.scene, "calc.py:few", calc_many)
        for check, program, play, udp in (("calc_memory", "calc.py", calc_long, False),
                                          ("room_memory", "room.py", room_long, False),
                                          ("digest_memory", "digest.py", digest_awkward, False),
                                          ("stock_memory", "stock.py", stock_awkward, True)):
            found[check] = functools.partial(
                self.memory, lambda way, program=program, play=play, udp=udp: self.scene(program + way, play, udp=udp))
        found["fetch_memory"] = functools.partial(self.memory, self.fetch_memory)
        found["ask_memory"] = functools.partial(self.memory, self.ask_memory)
        return found

    def run(self, only=None, workers=12, names=None):
        with tempfile.TemporaryDirectory() as directory:
            started = time.monotonic()
            self.build(directory, names)
            facts = {"build": {"checkers": self.checkers, "seconds": round(time.monotonic() - started, 1),
                               "programs": self.messages}}
            return {**facts, **super().run(only, workers)}


def hub(plan):
    netprog_probe.hub(plan, AwkwardDocuments, C_SCENES)


if __name__ == "__main__":
    sys.exit(netprog_probe.main(sys.argv, Judge, hub))
