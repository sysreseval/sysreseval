"""Many clients of a PostgreSQL server (or of a pooler) at the same time.

``postgresql_probe.py HOST PORT DATABASE USER PASSWORD CLIENTS`` opens CLIENTS connections, keeps them all open,
has each run two short transactions at the same moment as the others, and prints one JSON line: ``served`` (the
clients whose two transactions succeeded while every client was still connected), ``backends`` (how many different
server processes served them: with a pooler in transaction mode, the size of its pool at most), ``errors`` (the
different messages, shortened).

No client leaves before the last one is served: a pooler in session mode, which gives a server connection back when
its client disconnects, then serves as many clients as its pool holds and no more.
"""
import json
import sys
import threading

import psycopg2

QUERY = "SELECT pg_backend_pid(), pg_sleep(0.05)"
PATIENCE = 6  # seconds a served client stays for the others


def main(argv):
    host, port, database, user, password, clients = argv[0], int(argv[1]), argv[2], argv[3], argv[4], int(argv[5])
    lock, together = threading.Lock(), threading.Barrier(clients)
    everyone = threading.Barrier(clients)
    served, backends, errors = [], set(), set()

    def client(number):
        connection, pids = None, set()
        try:
            connection = psycopg2.connect(host=host, port=port, dbname=database, user=user, password=password,
                                          connect_timeout=6)
        except psycopg2.Error as error:
            with lock:
                errors.add(str(error).strip()[:160])
        try:
            together.wait(timeout=15)
            if connection is None:
                return
            for _ in range(2):
                with connection, connection.cursor() as cursor:
                    cursor.execute(QUERY)
                    pids.add(cursor.fetchone()[0])
            if everyone.broken:                # the others have begun to leave
                return
            with lock:
                served.append(number)
                backends.update(pids)
            everyone.wait(timeout=PATIENCE)
        except (psycopg2.Error, threading.BrokenBarrierError) as error:
            with lock:
                errors.add((str(error).strip() or type(error).__name__)[:160])
        finally:
            if connection is not None:
                connection.close()

    threads = [threading.Thread(target=client, args=(n,), daemon=True) for n in range(clients)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    with lock:
        print(json.dumps({"served": len(served), "backends": len(backends), "errors": sorted(errors)[:5]}))


if __name__ == "__main__":
    main(sys.argv[1:])
