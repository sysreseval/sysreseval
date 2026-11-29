#!/usr/bin/env python3
"""Ask the management console of a switch, from where its socket is.

With the kathara-kvm engine the switches of a project run in the virtual machine, and their
management sockets are files of that machine: the host cannot open them.  The engine runs this
program in a container of the virtual machine that has the directory of the switches mounted
(``python3 -I -c <this text> SOCKET COMMAND...``), and reads what the switch answered::

    kvm_console.py SOCKET COMMAND [COMMAND...]

prints a JSON list with the reply of the switch to each command, as it came (the engine parses
it with ``vde_console``, like the replies of a switch of the host).  Status 3, and one line on
the error output, when the console is not reached or stops answering.

A program of its own, standard library only: nothing of SRE is in that container.  The checks
of a command (the ones never passed to a switch) are made by the engine before it comes here.
"""
import json
import socket
import sys

PROMPT = b"\nvde$ "         # what ends everything the switch sends (vde_console._PROMPT)
TIMEOUT = 5.0               # seconds
UNREACHED = 3


def read(connection) -> str:
    """What the switch sends up to its next prompt."""
    data = b""
    while not data.endswith(PROMPT):
        chunk = connection.recv(4096)
        if not chunk:
            raise OSError("the switch closed its console")
        data += chunk
    return data[:-len(PROMPT)].decode('utf-8', errors='replace')


def ask(path: str, commands: list) -> list:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(TIMEOUT)
        connection.connect(path)
        read(connection)        # the banner of the switch
        replies = []
        for command in commands:
            connection.sendall(command.encode('utf-8') + b"\n")
            replies.append(read(connection))
        return replies


def main(argv) -> int:
    if len(argv) < 3:
        print("usage: kvm_console.py SOCKET COMMAND [COMMAND...]", file=sys.stderr)
        return 2
    try:
        replies = ask(argv[1], argv[2:])
    except OSError as e:
        print(f"{argv[1]}: {e.strerror or e}", file=sys.stderr)
        return UNREACHED
    print(json.dumps(replies))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
