#!/usr/bin/env python3
"""The grader's AMQP client of the RabbitMQ lab (``lab/sre/_DRAFT_misc/rabbitmq.py``).

Usage: rabbitmq_probe.py SPECIFICATION       (a JSON object in base64: ``{part: {its settings}}``)

Copied by the ``initial`` state to the hidden machine ``probe`` (every part but one) and to ``worker`` (the part
``jobs``, which runs the student's programs), and run there by ``grade()`` through ``lib/rabbitmq.py``
(``probe_cmd()`` / ``parse_probe()``).  The parts asked for run at the same time, one thread each.  It prints one
JSON object, ``{part: facts}``: what the brokers answered, never a judgement.  A step that fails leaves its fact out
and its reason in ``errors``.

Every message it sends carries a mark of its own, drawn at each run: the messages of the students stay in their
queues (they come back marked *redelivered*), except in the virtual host of the part ``failures``, whose queues are
emptied.
"""
import base64
import contextlib
import http.client
import json
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import pika
from pika.exceptions import AMQPError, ChannelClosedByBroker, ConnectionClosedByBroker, NackError, UnroutableError

TIMEOUT = 5
OK, REFUSED, ABSENT = "ok", "refused", "absent"      # the outcomes of :func:`outcome`; anything else: "failed"
MAX_MESSAGES = 20000                                 # read in one queue


# ---------------------------------------------------------------------------
# talking to a broker
# ---------------------------------------------------------------------------


@contextlib.contextmanager
def broker(host, vhost, account, context=None, port=None, name=None):
    """A connection, closed at the end.  *account*: ``[user, password]``, or None to sign in by certificate."""
    credentials = pika.PlainCredentials(*account) if account else pika.credentials.ExternalCredentials()
    parameters = pika.ConnectionParameters(
        host=host, port=port or (5671 if context else 5672), virtual_host=vhost, credentials=credentials,
        connection_attempts=1, socket_timeout=TIMEOUT, stack_timeout=2 * TIMEOUT, blocked_connection_timeout=TIMEOUT,
        ssl_options=pika.SSLOptions(context, name or host) if context else None)
    connection = pika.BlockingConnection(parameters)
    try:
        yield connection
    finally:
        with contextlib.suppress(Exception):
            connection.close()


def reason(error):
    """The words of the broker in an exception of pika, else its name."""
    for _ in range(4):
        text = str(error)
        if text:
            return text
        inner = error.args[0] if error.args and isinstance(error.args[0], Exception) else None
        if inner is None:
            break
        error = inner
    return type(error).__name__


def code_of(error):
    """The reply code of the broker (403, 404, 530...) in *error* or in one it holds, else None."""
    for _ in range(4):
        if isinstance(error, (ChannelClosedByBroker, ConnectionClosedByBroker)):
            return error.reply_code
        inner = error.args[0] if getattr(error, "args", None) and isinstance(error.args[0], Exception) else None
        if inner is None:
            break
        error = inner
    return None


def outcome(action):
    """Runs *action*: ``ok``, ``refused`` (the account may not), ``absent`` (no such object) or ``failed: ...``."""
    try:
        action()
        return OK
    except (AMQPError, OSError) as error:
        code = code_of(error)
        text = reason(error)
        if code in (403, 530) or "ACCESS_REFUSED" in text or "NOT_ALLOWED" in text:
            return REFUSED
        return ABSENT if code == 404 else f"failed: {text[:200]}"


def publish(connection, exchange, key, body, mandatory=False, headers=None):
    """Sends a persistent message and waits for the confirm of the broker."""
    channel = connection.channel()
    channel.confirm_delivery()
    channel.basic_publish(exchange, key, body if isinstance(body, bytes) else body.encode(),
                          pika.BasicProperties(delivery_mode=2, headers=headers), mandatory=mandatory)
    channel.close()


def take(connection, queue, wanted):
    """The messages of *queue* that *wanted(body)* accepts, removed: ``[(method, properties, body)]``.  The others
    go back to the queue."""
    channel = connection.channel()
    found = []
    for _ in range(MAX_MESSAGES):
        method, properties, body = channel.basic_get(queue)
        if method is None:
            break
        if wanted(body):
            channel.basic_ack(method.delivery_tag)
            found.append((method, properties, body))
    channel.close()                                   # what is not acknowledged goes back
    return found


def wait_for(connection, queue, wanted, seconds, pause=0.15):
    """:func:`take`, again until something is found or *seconds* have passed."""
    end = time.monotonic() + seconds
    while True:
        found = take(connection, queue, wanted)
        if found or time.monotonic() > end:
            return found
        connection.sleep(pause)


def count(connection, queue):
    """``(messages ready, consumers)`` of a queue."""
    channel = connection.channel()
    answer = channel.queue_declare(queue, passive=True).method
    channel.close()
    return answer.message_count, answer.consumer_count


def api(host, account, path, context=None, port=None):
    """``(status, document)`` of the management API; ``(None, None)`` when nobody answers."""
    port = port or (15671 if context else 15672)
    request = urllib.request.Request(f"{'https' if context else 'http'}://{host}:{port}/api/{path}")
    request.add_header("Authorization", "Basic " + base64.b64encode(":".join(account).encode()).decode())
    handlers = [urllib.request.ProxyHandler({})] + ([urllib.request.HTTPSHandler(context=context)] if context else [])
    try:
        with urllib.request.build_opener(*handlers).open(request, timeout=TIMEOUT) as reply:
            return reply.status, json.loads(reply.read() or b"null")
    except urllib.error.HTTPError as error:
        return error.code, None
    except (OSError, ValueError, http.client.HTTPException):
        return None, None


def port_open(host, port):
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT):
            return True
    except OSError:
        return False


def new_mark():
    return f"eval-{os.urandom(8).hex()}"


def quoted(name):
    return urllib.parse.quote(name, safe="")


def policies_of(host, account, vhost):
    """The policies of a virtual host (None: unknown).  Not what the API says of each queue: for a quorum queue it
    keeps the policy of before for several seconds."""
    document = api(host, account, f"policies/{quoted(vhost)}")[1]
    if not isinstance(document, list):
        return None
    return [{k: p.get(k) for k in ("name", "pattern", "definition", "priority", "apply-to")} for p in document]


class Facts(dict):
    """The facts of a part, and the steps that failed."""

    def step(self, name, action):
        """Keeps what *action* returns under *name*; its error under ``errors``."""
        try:
            self[name] = action()
        except (AMQPError, OSError, ValueError, KeyError, TypeError) as error:
            self.setdefault("errors", {})[name] = reason(error)[:300]
        return self.get(name)


def together(actions):
    """Runs the functions of ``{name: function}`` at the same time: ``{name: result}``."""
    results = {}

    def run(name, action):
        try:
            results[name] = action()
        except Exception as error:                    # one part never hides the others
            results[name] = {"errors": {"part": f"{type(error).__name__}: {reason(error)[:300]}"}}

    threads = [threading.Thread(target=run, args=item) for item in actions.items()]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return {name: results[name] for name in actions}


# ---------------------------------------------------------------------------
# part 1: accounts and permissions
# ---------------------------------------------------------------------------


def part_broker(s):
    facts, mark = Facts(), new_mark()
    host, vhost, queue = s["host"], s["vhost"], s["queue"]
    for who in ("admin", "monitor", "producer", "consumer"):
        facts[f"{who}_pages"] = {path: api(host, s[who], path)[0] for path in ("overview", "users")}
    users = api(host, s["admin"], "users")[1]
    if isinstance(users, list):
        facts["tags"] = {u.get("name"): u.get("tags") for u in users}

    def declares(account):
        def action():
            with broker(host, vhost, account) as connection:
                channel = connection.channel()
                channel.queue_declare(mark, durable=True)
                channel.queue_delete(mark)
        return action

    def sends(account, exchange, key):
        def action():
            with broker(host, vhost, account) as connection:
                publish(connection, exchange, key, mark, mandatory=exchange == s["exchange"])
        return action

    def reads(account):
        def action():
            with broker(host, vhost, account) as connection:
                take(connection, queue, lambda body: False)
        return action

    def path():
        sends(s["producer"], s["exchange"], s["key"])()
        with broker(host, vhost, s["consumer"]) as connection:
            return len(wait_for(connection, queue, lambda body: body == mark.encode(), 2))

    facts.step("received", path)
    facts["admin_declares"] = outcome(declares(s["admin"]))
    facts["monitor_declares"] = outcome(declares(s["monitor"]))
    facts["producer_declares"] = outcome(declares(s["producer"]))
    facts["producer_reads"] = outcome(reads(s["producer"]))
    facts["producer_elsewhere"] = outcome(sends(s["producer"], "", queue))
    facts["consumer_declares"] = outcome(declares(s["consumer"]))
    facts["consumer_sends"] = outcome(sends(s["consumer"], s["exchange"], s["key"]))
    if facts["producer_elsewhere"] == OK:             # it should not have: the message is taken back
        facts.step("taken_back", lambda: clean(s, mark))
    return facts


def clean(s, mark):
    with broker(s["host"], s["vhost"], s["admin"]) as connection:
        return len(take(connection, s["queue"], lambda body: body == mark.encode()))


# ---------------------------------------------------------------------------
# part 2: which queues receive a message
# ---------------------------------------------------------------------------


def part_routing(s):
    facts, mark = Facts(), new_mark()
    host, vhost, account = s["host"], s["vhost"], s["account"]
    sent = [(s["exchange"], key) for key in s["keys"]] + [(s["fanout"], "")]

    def send_all():
        done = []
        with broker(host, vhost, account) as connection:
            for exchange, key in sent:
                done.append(outcome(lambda: publish(connection, exchange, key, f"{mark} {exchange} {key}")))
        return done

    def receive(queue):
        with broker(host, vhost, account) as connection:
            return sorted(body.decode().split(" ", 1)[1].strip()
                          for _, _, body in take(connection, queue, lambda body: body.startswith(mark.encode())))

    facts.step("sent", send_all)
    time.sleep(0.4)
    facts["received"] = received = Facts()
    for queue in s["queues"]:
        received.step(queue, lambda: receive(queue))
    for kind, key in (("exchanges", "exchanges"), ("queues", "queues")):
        document = api(host, account, f"{kind}/{quoted(vhost)}")[1]
        if isinstance(document, list):
            facts[key] = {o.get("name"): {"type": o.get("type"), "durable": o.get("durable"),
                                          "arguments": o.get("arguments")} for o in document if o.get("name")}
    return facts


# ---------------------------------------------------------------------------
# part 3: the student's programs (on the machine where they are)
# ---------------------------------------------------------------------------


class Programs:
    """Runs the student's programs, one process group each."""

    def __init__(self, directory):
        self.directory, self.running = directory, []

    def start(self, program, *arguments):
        process = subprocess.Popen([sys.executable, os.path.join(self.directory, program), *arguments],
                                   cwd=self.directory, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, start_new_session=True)
        self.running.append(process)
        return process

    def status(self, program, *arguments):
        """The exit status of a program that should end by itself, None when it does not."""
        process = self.start(program, *arguments)
        try:
            return process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            self.stop(process)
            return None

    @staticmethod
    def stop(process, how=signal.SIGKILL):
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, how)
        process.wait()

    def stop_all(self):
        for process in self.running:
            if process.poll() is None:
                self.stop(process)


def until(condition, seconds, pause=0.1):
    """Waits until *condition()* holds: whether it did."""
    end = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > end:
            return False
        time.sleep(pause)
    return True


def check_submit(s, programs, directory):
    """``submit.py QUEUE FILE``: a job stored, one for a queue that does not exist, one for a queue that is full."""
    facts, mark = Facts(), new_mark()
    job = json.dumps({"id": mark, "source": "/nowhere"}).encode()
    file = os.path.join(directory, "submitted.json")
    with open(file, "wb") as f:
        f.write(job)
    good, full = f"{mark}-submit", f"{s['full']}-{mark}"
    with broker(s["host"], s["vhost"], s["account"]) as connection:
        channel = connection.channel()
        try:
            channel.queue_declare(good, durable=True)
            channel.queue_declare(full, durable=True)
            statuses = together({"accepted": lambda: programs.status("submit.py", good, file),
                                 "nowhere": lambda: programs.status("submit.py", f"{mark}-nowhere", file),
                                 "full": lambda: programs.status("submit.py", full, file)})
            facts.update(statuses)
            stored = take(connection, good, lambda body: True)
            facts["stored"] = [body == job for _, _, body in stored]
            facts["persistent"] = [properties.delivery_mode == 2 for _, properties, _ in stored]
        finally:
            for queue in (good, full, f"{mark}-nowhere"):
                with contextlib.suppress(AMQPError):
                    connection.channel().queue_delete(queue)
    return facts


def check_worker(s, programs, directory):
    """``worker.py QUEUE DIRECTORY``: a job, then a worker killed in the middle of another, bad jobs, the end."""
    facts, mark = Facts(), new_mark()
    queue, results = f"{mark}-worker", os.path.join(directory, "results")
    os.mkdir(results)
    text = "one two three\nfour five\n"
    expected = "2 lines, 5 words"

    def source(name):
        return os.path.join(directory, f"{name}.txt")

    def write(name):
        with open(source(name) + ".new", "w") as f:
            f.write(text)
        os.rename(source(name) + ".new", source(name))

    def done(name):
        with contextlib.suppress(OSError):
            with open(os.path.join(results, f"{name}.txt")) as f:
                return expected in f.read()
        return False

    with broker(s["host"], s["vhost"], s["account"]) as connection:
        def send(name):
            publish(connection, "", queue, json.dumps({"id": name, "source": source(name)}))

        def consumers(number):
            def condition():
                with contextlib.suppress(AMQPError):
                    return count(connection, queue)[1] >= number
                return False
            return condition

        try:
            first = programs.start("worker.py", queue, results)
            until(lambda: consumers(1)() or first.poll() is not None, 8)
            facts["started"] = consumers(1)()
            if not facts["started"]:
                return facts
            document = api(s["host"], s["account"], f"queues/{quoted(s['vhost'])}/{quoted(queue)}")[1] or {}
            facts["durable"] = document.get("durable")
            for name in ("simple", "second", "third", "after"):
                write(name)
            send("simple")
            facts["simple"] = until(lambda: done("simple"), 5)
            # the first worker waits for the source of "long"; two short jobs behind it
            for name in ("long", "second", "third"):
                send(name)
            time.sleep(1)
            facts["waiting"] = count(connection, queue)[0]
            second = programs.start("worker.py", queue, results)
            until(consumers(2), 8)
            facts["shared"] = until(lambda: done("second") and done("third"), 4)
            programs.stop(first)
            until(lambda: count(connection, queue)[1] <= 1, 4)
            write("long")
            facts["redone"] = until(lambda: done("long"), 5)
            for body in (f"{mark} is not a job", json.dumps({"id": mark})):
                publish(connection, "", queue, body)
            send("after")
            facts["after"] = until(lambda: done("after"), 5)
            facts["alive"] = second.poll() is None
            programs.stop(second)
            until(lambda: count(connection, queue)[1] == 0, 4)
            left = [body.decode() for _, _, body in take(connection, queue, lambda body: True)]
            facts["left"] = {"bad": sum(mark in body and directory not in body for body in left),
                             "good": sum(directory in body for body in left)}
            facts["rejected"] = len(wait_for(connection, s["rejected"], lambda body: mark.encode() in body, 1))
        finally:
            with contextlib.suppress(AMQPError):
                connection.channel().queue_delete(queue)
    return facts


def part_jobs(s):
    directory = tempfile.mkdtemp(prefix="jobs-")
    programs = Programs(s["directory"])
    try:
        return together({"submit": lambda: check_submit(s, programs, directory),
                         "worker": lambda: check_worker(s, programs, directory)})
    finally:
        programs.stop_all()
        shutil.rmtree(directory, ignore_errors=True)


# ---------------------------------------------------------------------------
# part 4: messages that fail
# ---------------------------------------------------------------------------


def part_failures(s):
    host, vhost, account, mark = s["host"], s["vhost"], s["account"], new_mark()

    def mine(body):
        return body.startswith(mark.encode())

    def fresh(connection, *queues):
        channel = connection.channel()
        for queue in queues:
            channel.queue_purge(queue)
        channel.close()

    def limit():
        """How many times a message is delivered when each delivery fails, and where it goes."""
        with broker(host, vhost, account) as connection:
            queue, dead = s["limit"]["queue"], s["limit"]["dead"]
            fresh(connection, queue, dead)
            publish(connection, "", queue, mark)
            channel, deliveries = connection.channel(), 0
            while deliveries < s["limit"]["most"]:
                method, _, body = channel.basic_get(queue)
                if method is None:
                    connection.sleep(0.3)
                    method, _, body = channel.basic_get(queue)
                    if method is None:
                        break
                deliveries += 1
                channel.basic_nack(method.delivery_tag, requeue=True)
                connection.sleep(0.05)
            channel.close()
            facts = {"deliveries": deliveries, "dead": len(wait_for(connection, dead, mine, 1))}
            fresh(connection, queue)
            return facts

    def expiry():
        with broker(host, vhost, account) as connection:
            queue, dead, seconds = s["expiry"]["queue"], s["expiry"]["dead"], s["expiry"]["seconds"]
            fresh(connection, queue, dead)
            start = time.monotonic()
            publish(connection, "", queue, mark)
            found = wait_for(connection, dead, mine, seconds + 2, pause=0.1)
            facts = {"after": round(time.monotonic() - start, 1) if found else None}
            fresh(connection, queue)
            return facts

    def retry():
        with broker(host, vhost, account) as connection:
            queue, seconds, back = s["retry"]["queue"], s["retry"]["seconds"], []
            fresh(connection, queue, s["retry"]["wait"])
            publish(connection, "", queue, mark)
            for _ in range(2):
                channel = connection.channel()
                method, _, _ = channel.basic_get(queue)
                if method is None:
                    break
                start = time.monotonic()
                channel.basic_reject(method.delivery_tag, requeue=False)
                while count(connection, queue)[0] == 0 and time.monotonic() - start < seconds + 2:
                    connection.sleep(0.1)
                arrived = count(connection, queue)[0] > 0
                back.append(round(time.monotonic() - start, 1) if arrived else None)
                channel.close()
                if not arrived:
                    break
            fresh(connection, queue, s["retry"]["wait"])
            return {"back": back}

    def full(setting):
        def action():
            """What a queue keeps and refuses when it gets more than its limit."""
            with broker(host, vhost, account) as connection:
                queue, answers = s[setting]["queue"], []
                fresh(connection, queue)
                channel = connection.channel()
                channel.confirm_delivery()
                for number in range(s[setting]["send"]):
                    try:
                        channel.basic_publish("", queue, f"{mark} {number}".encode(),
                                              pika.BasicProperties(delivery_mode=2))
                        answers.append("confirmed")
                    except NackError:
                        answers.append("refused")
                channel.close()
                connection.sleep(0.2)
                kept = [int(body.split()[-1]) for _, _, body in take(connection, queue, mine)]
                fresh(connection, queue)
                return {"answers": answers, "kept": kept}
        return action

    facts = together({"limit": limit, "expiry": expiry, "retry": retry, "newest": full("newest"),
                      "refusing": full("refusing")})
    facts["policies"] = policies_of(host, account, vhost)
    return facts


# ---------------------------------------------------------------------------
# part 5: TLS
# ---------------------------------------------------------------------------


def tls_context(ca, certificate=None):
    context = ssl.create_default_context(cafile=ca)
    if certificate:
        context.load_cert_chain(f"{certificate}.crt", f"{certificate}.key")
    return context


def part_tls(s):
    facts, mark = Facts(), new_mark()
    host, vhost, name, directory = s["host"], s["vhost"], s["name"], s["directory"]
    ca = os.path.join(directory, "ca.crt")

    def sign_in(certificate, account, action=None):
        def run():
            context = tls_context(ca, os.path.join(directory, certificate) if certificate else None)
            with broker(host, vhost, account, context=context, name=name) as connection:
                connection.channel().close()
                if action:
                    action(connection)
        return run

    def declares(connection):
        connection.channel().queue_declare(mark, durable=True)

    facts["person"] = outcome(sign_in("person", s["account"]))
    facts["no_certificate"] = outcome(sign_in(None, s["account"]))
    facts["stranger_person"] = outcome(sign_in("stranger", s["account"]))
    facts["machine"] = outcome(sign_in("machine", None))
    facts["machine_sends"] = outcome(sign_in("machine", None, lambda c: publish(c, "", s["queue"], mark, True)))
    facts["machine_declares"] = outcome(sign_in("machine", None, declares))
    facts["machine_reads"] = outcome(sign_in("machine", None, lambda c: take(c, s["queue"], lambda body: False)))
    facts["stranger_machine"] = outcome(sign_in("stranger", None))
    facts["unknown_machine"] = outcome(sign_in("unknown", None))
    if facts["person"] == OK:
        context = tls_context(ca, os.path.join(directory, "person"))

        def tidy():
            with broker(host, vhost, s["account"], context=context, name=name) as connection:
                with contextlib.suppress(AMQPError):
                    connection.channel().queue_delete(mark)
                return len(take(connection, s["queue"], lambda body: body == mark.encode()))
        facts.step("tidy", tidy)
    facts["ports"] = {str(port): port_open(host, port) for port in (5671, 5672, 15671, 15672)}
    context = tls_context(ca)                         # as a browser: no certificate
    status, document = api(name, s["account"], "whoami", context=context)
    facts["https"] = {"status": status, "user": (document or {}).get("name")}
    path = f"users/{quoted(s['machine'])}"            # by HTTPS, else in clear: another point of the part says which
    document = api(name, s["account"], path, context=context)[1] or api(name, s["account"], path)[1]
    if isinstance(document, dict) and "password_hash" in document:
        facts["machine_password"] = bool(document["password_hash"])
    return facts


# ---------------------------------------------------------------------------
# part 6: one queue on several nodes
# ---------------------------------------------------------------------------


def part_cluster(s):
    facts, mark = Facts(), new_mark()

    def send():
        with broker(s["write"], s["vhost"], s["account"]) as connection:
            publish(connection, "", s["queue"], mark, mandatory=True)
        return True

    def receive():
        with broker(s["read"], s["vhost"], s["account"]) as connection:
            return len(wait_for(connection, s["queue"], lambda body: body == mark.encode(), 2))

    if facts.step("sent", send):
        facts.step("received", receive)
    return facts


# ---------------------------------------------------------------------------
# part 7: the tickets
# ---------------------------------------------------------------------------


def ticket_orders(s):
    """The shop sends an order."""
    facts, mark = Facts(), new_mark()

    def send():
        with broker(s["host"], s["vhost"], s["app"]) as connection:
            publish(connection, "", s["queue"], json.dumps({"id": mark}), mandatory=True)
        return True

    def stored():
        with broker(s["host"], s["vhost"], s["operator"]) as connection:
            return len(take(connection, s["queue"], lambda body: mark.encode() in body))

    facts.step("accepted", send)
    facts.step("stored", stored)
    facts["policies"] = policies_of(s["host"], s["operator"], s["vhost"])
    return facts


def _work(s, facts, mark):
    """A document put in ``input``, awaited in ``output``."""
    def action():
        with broker(s["host"], s["vhost"], s["operator"]) as connection:
            publish(connection, "", s["input"], json.dumps({"id": mark}), mandatory=True)
            found = len(wait_for(connection, s["output"], lambda body: mark.encode() in body, 6))
            if not found:                             # nobody took it: it does not stay for the next evaluation
                with contextlib.suppress(AMQPError):
                    take(connection, s["input"], lambda body: mark.encode() in body)
            return found
    facts.step("done", action)


def ticket_access(s):
    """The application that is refused; then what its account must still not do."""
    facts, mark = Facts(), new_mark()
    _work(s, facts, mark)

    def as_app(action):
        def run():
            with broker(s["host"], s["vhost"], s["app"]) as connection:
                action(connection)
        return run

    facts["signs_in"] = outcome(as_app(lambda c: c.channel().close()))
    facts["declares"] = outcome(as_app(lambda c: c.channel().queue_declare(mark, durable=True)))
    facts["reads_other"] = outcome(as_app(lambda c: take(c, s["other"], lambda body: False)))
    facts["pages"] = api(s["host"], s["app"], "overview")[0]
    if facts["declares"] == OK:
        def tidy():
            with broker(s["host"], s["vhost"], s["operator"]) as connection:
                connection.channel().queue_delete(mark)
            return True
        facts.step("tidy", tidy)
    return facts


def ticket_lost(s):
    """One message per key: which ones reach the queue and stay there."""
    facts, mark = Facts(), new_mark()

    def arrivals():
        with broker(s["host"], s["vhost"], s["operator"]) as connection:
            for key in s["keys"]:
                publish(connection, s["exchange"], key, json.dumps({"id": mark, "key": key}))
            connection.sleep(1)
            return sorted(json.loads(body)["key"] for _, _, body in take(
                connection, s["queue"], lambda body: mark.encode() in body))

    facts.step("arrived", arrivals)
    facts["policies"] = policies_of(s["host"], s["operator"], s["vhost"])
    return facts


def ticket_stuck(s):
    """A task done; the tasks that were waiting, done too."""
    facts, mark = Facts(), new_mark()
    _work(s, facts, mark)

    def finished():
        names = []
        with broker(s["host"], s["vhost"], s["operator"]) as connection:
            channel = connection.channel()
            for _ in range(MAX_MESSAGES):
                method, _, body = channel.basic_get(s["output"])
                if method is None:
                    break
                with contextlib.suppress(ValueError, AttributeError):
                    names.append(str(json.loads(body).get("id")))
            channel.close()
        return sorted(set(names) & set(s["tasks"]))

    facts.step("finished", finished)
    return facts


def part_tickets(s):
    return together({name: (lambda function=function, name=name: function(s[name])) for name, function in (
        ("orders", ticket_orders), ("access", ticket_access), ("lost", ticket_lost), ("stuck", ticket_stuck))})


# ---------------------------------------------------------------------------
# bonus: a shovel
# ---------------------------------------------------------------------------


def part_shovel(s):
    facts, mark = Facts(), new_mark()
    near, far = s["source"], s["destination"]

    def forward():
        with broker(near["host"], near["vhost"], near["account"]) as connection:
            publish(connection, "", near["queue"], mark, mandatory=True)
            with broker(far["host"], far["vhost"], far["account"]) as other:
                arrived = len(wait_for(other, far["queue"], lambda body: body == mark.encode(), 7))
            left = len(take(connection, near["queue"], lambda body: body == mark.encode()))
        return {"arrived": arrived, "left": left}

    facts.step("forward", forward)
    shovels = api(near["host"], near["account"], f"shovels/{quoted(near['vhost'])}")[1]
    parameters = api(near["host"], near["account"], f"parameters/shovel/{quoted(near['vhost'])}")[1]
    queue = api(near["host"], near["account"], f"queues/{quoted(near['vhost'])}/{quoted(near['queue'])}")[1]
    facts["shovels"] = [{k: o.get(k) for k in ("name", "state", "type", "src_queue", "dest_queue")}
                        for o in shovels or [] if isinstance(o, dict)]
    facts["parameters"] = [{k: v for k, v in (o.get("value") or {}).items() if not k.endswith("uri")}
                           for o in parameters or [] if isinstance(o, dict)]
    facts["durable"] = (queue or {}).get("durable")
    return facts


PARTS = {"broker": part_broker, "routing": part_routing, "jobs": part_jobs, "failures": part_failures,
         "tls": part_tls, "cluster": part_cluster, "tickets": part_tickets, "shovel": part_shovel}


def main(argv):
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    specification = json.loads(base64.b64decode(argv[1]))
    unknown = set(specification) - set(PARTS)
    if unknown:
        print(f"unknown parts: {', '.join(sorted(unknown))}", file=sys.stderr)
        return 2
    print(json.dumps(together({name: (lambda name=name: PARTS[name](specification[name])) for name in specification}),
                     sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
