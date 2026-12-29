#!/usr/bin/python3 -I
"""The small web service of the lab host-security.py: a program that works, and that trusts what it is sent.

Run by its unit as ``/usr/local/bin/NAME /etc/NAME.conf``, under an account of its own.  It has no protection against three
well-known mistakes, on purpose: an AppArmor profile is there to contain them.

    GET  /                          the page index.html of the directory "pages"
    GET  /document?name=F           a document of the directory "documents"
    GET  /summary?of=F              what the helper program says of a document (through a shell)
    GET  /note?name=F               a note of the directory "notes"
    POST /note?name=F               the body is added to that note

A refusal of the system gives 403, a missing file 404, a helper that fails 500 with what it printed.  Each request is a line
of the file "log"; when that file cannot be written, the service goes on and says so on its standard error.
"""
import configparser
import os
import socketserver
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qsl, urlsplit

LIMIT = 65536


class Handler(BaseHTTPRequestHandler):
    server_version = "demo"
    sys_version = ""
    timeout = 10

    def answer(self, status, body):
        self.note_request(status)               # first: who has the answer finds the line in the log
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def note_request(self, status):
        line = f"{time.strftime('%Y-%m-%dT%H:%M:%S')} {self.command} {self.path} {status}\n"
        try:
            with open(self.server.settings["log"], "a") as log:
                log.write(line)
        except OSError as e:
            print(f"the log: {e}", file=sys.stderr, flush=True)

    def log_message(self, *args):
        pass

    def serve(self, body=None):
        settings = self.server.settings
        url = urlsplit(self.path)
        given = dict(parse_qsl(url.query))
        try:
            if url.path == "/" and body is None:
                self.answer(200, read(settings["pages"], "index.html"))
            elif url.path == "/document" and body is None:
                self.answer(200, read(settings["documents"], given["name"]))
            elif url.path == "/note" and body is None:
                self.answer(200, read(settings["notes"], given["name"]))
            elif url.path == "/note":
                with open(os.path.join(settings["notes"], given["name"]), "ab") as note:
                    note.write(body)
                self.answer(200, f"{len(body)} bytes added\n".encode())
            elif url.path == "/summary" and body is None:
                command = f"{settings['helper']} {settings['documents']}/{given['of']}"
                done = subprocess.run(command, shell=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT, timeout=8)
                self.answer(500 if done.returncode else 200, done.stdout)
            else:
                self.answer(404, b"no such page\n")
        except PermissionError as e:
            self.answer(403, f"{e}\n".encode())
        except FileNotFoundError as e:
            self.answer(404, f"{e}\n".encode())
        except KeyError as e:
            self.answer(400, f"missing: {e}\n".encode())
        except (OSError, subprocess.TimeoutExpired) as e:
            self.answer(500, f"{e}\n".encode())

    def do_GET(self):
        self.serve()

    def do_POST(self):
        self.serve(self.rfile.read(min(int(self.headers.get("Content-Length") or 0), LIMIT)))


def read(directory, name):
    with open(os.path.join(directory, name), "rb") as f:
        return f.read(LIMIT)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main(path):
    config = configparser.ConfigParser(interpolation=None)
    with open(path) as f:
        config.read_file(f)
    settings = dict(config["service"])
    with Server((settings["address"], int(settings["port"])), Handler) as server:
        server.settings = settings
        server.serve_forever()


if __name__ == "__main__":
    main(sys.argv[1])
