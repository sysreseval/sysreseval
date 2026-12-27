#!/usr/bin/env python3
"""The small company applications of the RabbitMQ lab (``lab/sre/_DRAFT_misc/rabbitmq.py``, part 7).

Usage: rabbitmq_app.py CONFIGURATION       (an INI file, one section ``[app]``)

Copied to the machines of the tickets by the ``initial`` state and run by the unit ``lab-app@NAME``.  Every
application writes what happens to it on its standard output, one line per event: it is what the students read
with ``journalctl -u lab-app@NAME``.  The ``role`` says what it does:

- ``send``: a numbered message every ``every`` seconds to ``exchange`` with ``routing_key``, waiting for the
  confirm of the broker; a message that is refused is sent again, never skipped;
- ``work``: takes the messages of ``queue`` one at a time, puts the same document in ``output``, then acknowledges.
  A message that is no JSON object stops the program (systemd starts it again): the bug of a ticket;
- ``hold``: takes the messages of ``queue`` and never acknowledges them: the forgotten program of a ticket;
- ``fill``: publishes the messages of the JSON file ``messages`` (``[[exchange, routing key, text]]``), then ends: what
  is in the queues when the project starts.

The settings: ``host``, ``port`` (5672), ``vhost``, ``user``, ``password``, then those of the role.  The connection
has the name of the file, without its suffix.
"""
import configparser
import json
import pathlib
import sys
import time

import pika
from pika.exceptions import AMQPError, ConnectionBlockedTimeout, NackError

RETRY = 2                 # seconds between two attempts
BLOCKED_TIMEOUT = 5       # seconds a send may stay blocked before the program says so


def say(text: str) -> None:
    print(text, flush=True)


def reason(error: Exception) -> str:
    """The text of the broker in an exception of pika, else the name of the exception."""
    for _ in range(4):
        text = str(error)
        if text:
            return text
        inner = error.args[0] if error.args and isinstance(error.args[0], Exception) else None
        if inner is None:
            break
        error = inner
    return type(error).__name__


def read_settings(path: str) -> dict:
    parser = configparser.ConfigParser(interpolation=None)
    with open(path) as f:
        parser.read_file(f)
    return {"name": pathlib.Path(path).stem, **parser["app"]}


def connect(settings: dict) -> pika.BlockingConnection:
    return pika.BlockingConnection(pika.ConnectionParameters(
        host=settings["host"], port=int(settings.get("port", 5672)), virtual_host=settings["vhost"],
        credentials=pika.PlainCredentials(settings["user"], settings["password"]),
        connection_attempts=1, socket_timeout=5, blocked_connection_timeout=BLOCKED_TIMEOUT,
        client_properties={"connection_name": settings["name"]}))


def send(settings: dict, connection: pika.BlockingConnection, state: dict) -> None:
    what = settings.get("what", "message")
    channel = connection.channel()
    channel.confirm_delivery()
    every = float(settings.get("every", 2))
    while True:
        number = state.setdefault("next", 1)
        body = json.dumps({"id": f"{what}-{number}", "sent_at": round(time.time(), 1)})
        try:
            channel.basic_publish(settings.get("exchange", ""), settings["routing_key"], body.encode(),
                                  pika.BasicProperties(delivery_mode=2, content_type="application/json"))
        except NackError:
            say(f"{what} {number}: refused by the broker (basic.nack), it will be sent again")
            connection.sleep(RETRY)
            continue
        say(f"{what} {number}: confirmed by the broker")
        state["next"] = number + 1
        connection.sleep(every)


def work(settings: dict, connection: pika.BlockingConnection) -> None:
    channel = connection.channel()
    channel.basic_qos(prefetch_count=1)
    say(f"waiting for the messages of {settings['queue']}")
    for method, properties, body in channel.consume(settings["queue"]):
        document = json.loads(body)
        channel.basic_publish("", settings["output"], json.dumps(document).encode(),
                              pika.BasicProperties(delivery_mode=2, content_type="application/json"))
        channel.basic_ack(method.delivery_tag)
        say(f"{document.get('id')}: done")


def hold(settings: dict, connection: pika.BlockingConnection) -> None:
    channel = connection.channel()
    say(f"collecting the messages of {settings['queue']}")
    for _ in channel.consume(settings["queue"]):
        pass


def fill(settings: dict, connection: pika.BlockingConnection) -> None:
    channel = connection.channel()
    channel.confirm_delivery()
    for exchange, key, text in json.loads(pathlib.Path(settings["messages"]).read_text()):
        channel.basic_publish(exchange, key, text.encode(), pika.BasicProperties(delivery_mode=2), mandatory=True)


def main(argv) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    settings = read_settings(argv[1])
    if settings["role"] == "fill":
        fill(settings, connect(settings))
        return 0
    state: dict = {}
    while True:
        try:
            connection = connect(settings)
            say(f"connected to {settings['host']}, virtual host {settings['vhost']}, as {settings['user']}")
            role = settings["role"]
            if role == "send":
                send(settings, connection, state)
            elif role == "work":
                work(settings, connection)
            elif role == "hold":
                hold(settings, connection)
            else:
                say(f"unknown role: {role}")
                return 2
        except ConnectionBlockedTimeout:
            say(f"{settings.get('what', 'message')} {state.get('next', 1)}: no answer, the broker has blocked this "
                f"connection for {BLOCKED_TIMEOUT} seconds; it will be sent again")
        except (AMQPError, OSError) as error:
            say(f"error: {reason(error)}")
        time.sleep(RETRY)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
