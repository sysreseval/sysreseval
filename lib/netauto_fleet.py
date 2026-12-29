"""fleet: the transport of your programs. It reaches the routers of an inventory over SSH, and nothing more.

    from fleet import CommandFailed, Unreachable, inventory, put, run

    site = inventory("fabric.yml")                     # the file, as Python dictionaries and lists
    for router in site["routers"]:
        print(router["name"], run(router, "uptime"))   # what the command prints, run as root on the router

The account is `deploy`, its key /root/.ssh/deploy. Nothing to change in this file.
"""
import shlex
import subprocess

import yaml

ACCOUNT = "deploy"
SSH = ["ssh", "-i", "/root/.ssh/deploy", "-o", "BatchMode=yes", "-o", "ConnectTimeout=4", "-o", "LogLevel=ERROR",
       "-o", "StrictHostKeyChecking=accept-new"]


class Unreachable(Exception):
    """The router does not answer, or the command did not end within its time."""


class CommandFailed(Exception):
    """The command ran and ended with a status other than 0: `.status`, and `.output` = all it printed."""

    def __init__(self, router, command, status, output):
        super().__init__(f"{router['name']}: status {status} from: {command}\n{output}".rstrip())
        self.status, self.output = status, output


def inventory(path):
    """The content of a YAML file."""
    with open(path) as file:
        return yaml.safe_load(file)


def run(router, command, timeout=30, stdin=""):
    """Run a shell command as root on a router and return its standard output.

    Raises Unreachable (no connection, or not finished after `timeout` seconds) or CommandFailed."""
    line = [*SSH, f"{ACCOUNT}@{router['address']}", "sudo sh -c " + shlex.quote(command)]
    try:
        done = subprocess.run(line, input=stdin, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise Unreachable(f"{router['name']}: no end after {timeout} s: {command}") from None
    if done.returncode == 255:
        raise Unreachable(f"{router['name']}: {done.stderr.strip()}")
    if done.returncode != 0:
        raise CommandFailed(router, command, done.returncode, done.stdout + done.stderr)
    return done.stdout


def put(router, path, text):
    """Write a text file on a router (owner root)."""
    run(router, "cat > " + shlex.quote(path), stdin=text)
