"""Sockets: clients and servers in C (TCP, UDP, threads, framing, a service, faults to find).

What the lab teaches: the socket interface as C gives it.  A stream has no messages, a peer is slow, silent, or leaves in
the middle, and in C the program also answers for its buffers, its return values, its descriptors and its signals.  The
subjects and the protocols are those of ``sockets.py`` (Python); a student may do one lab without the other.

Machines, all on one switch: ``dev`` (cdev13), where the students write their programs, in ``/root/sockets-c``; ``hub``
(base13, no terminal), given: the servers that the clients of the students call, and ``try-server``, which plays difficult
clients against their servers; ``prod`` (cdev13 with a real systemd), where a program becomes a service.  Hidden:
``judge`` (cdev13), where the evaluation builds copies of the sources and runs them.

Parts: 1 ``fetch.c``, a client of a text protocol, 16 - 2 ``calc.c``, a server for one client at a time, 20 -
3 ``room.c``, a chat room, threads, 22 - 4 ``digest.c``, binary messages, 21 - 5 ``ask.c`` and ``stock.c``, UDP with lost
datagrams, 20 - 6 a given program made a service, 16 - 7 three given programs with one fault each, 15 = 130.
Bonuses: ``tls`` +6 (OpenSSL), ``loop`` +6 (200 clients, one thread), ``activation`` +4 (the port held by systemd).

Grading: by what the programs do in front of a partner that cuts its messages, stops reading and disappears
(``lib/netprog_c_probe.py``, run once per evaluation on ``judge``; it prints facts, ``netprog_c.Report`` reads them).  Any
way of writing a program is accepted, warnings of the compiler are not counted.  Each source is built twice: an ordinary
build decides the behaviour; a build with AddressSanitizer and UndefinedBehaviorSanitizer meets lines without an end,
false sizes and full buffers, for the elements ``..._memory``: right answers *and* no report, so that a skeleton gets
nothing.  Where the checkers cannot start, the ordinary build decides these elements too.

Independence: a skeleton holds the protocol, the parsing, the printing and the names of the steps, never the solution of
another part (``room.c`` does not get the line reader that ``calc.c`` asks for); what works at the start (part 6, the
tickets) is the smallest server of the course.

States: ``initial``; ``solve_part1`` ... ``solve_part7``, ``solve_bonus_tls``, ``solve_bonus_loop``,
``solve_bonus_activation``, each the solution of its part alone; ``final``, all of them.  ``save`` / ``restore`` keep
the programs, the account and the units.  No form: every point is something that a program or a service does.

Written in English first (``_TRANSLATIONS`` is empty); identifiers and the files of the machines in English.
"""
import re
from dataclasses import dataclass, field

import netprog
import netprog_c
from SRE.lib_sre import (Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle,
                         info_toc)
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_ipv4s
from state_helpers import WAIT_FOR_SYSTEMD_CMD

default_language = "en"
tr = make_tr(default_language)

title = tr("Sockets: clients and servers in C (TCP, UDP, threads, framing, service)")
lab_version = "1.0"

allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 60
eval_interval_without_exam_mode = 300
eval_before_exit = True
allow_save_restore = True
# the export replays `initial`: it would give away the faults of part 7 and the tool of the evaluation
export_kathara_project = False

COMPILER = sre_docker_image("cdev13")
MACHINES = ("dev", "hub", "prod", "judge")
VISIBLE = ("dev", "hub", "prod")

DIRECTORY = netprog_c.DIRECTORY
GIVEN = f"{DIRECTORY}/given"                            # the files as they were at the start
PROD_GIVEN = "/root/given"
JUDGE_TIMEOUT = 100                                     # an evaluation takes less than 20 s; programs that hang, more

# ---------------------------------------------------------------------------
# The programs: what the students receive, and the solutions
# ---------------------------------------------------------------------------
# QQnameQQ: a word, a number or some lines drawn for the project (fill()); PART(name): a piece shared by several programs

_TO_WRITE = r'''#define TO_WRITE(step) do { fprintf(stderr, "still to write: %s\n", step); exit(99); } while (0)
'''
_SEND_ALL = r'''/* Sends all these bytes: 0, or -1 when the connection is gone. */
int send_all(int sock, const void *data, size_t size)
{
    const char *next = data;
    while (size > 0) {
        ssize_t sent = send(sock, next, size, 0);       /* it may take only a part of them */
        if (sent < 0)
            return -1;
        next += sent;
        size -= sent;
    }
    return 0;
}
'''

SKELETONS = {
    "fetch.c": r'''/* fetch HOST PORT [NAME]: a document of a server, or the list of its documents.

   The client sends one line. What the server answers:
   - to "QQgetQQ NAME": "QQokQQ N", a newline, then the N bytes of the document; the connection stays open.
     Or, when it refuses: "QQnoQQ", the reason, a newline.
   - to "QQlistQQ": one name per line, then it closes the connection.
   A first line has fewer than LINE_SIZE bytes, its newline included. A document has at most MAX_SIZE bytes.

   Exit status: 0; 3 the server refuses; 4 no server, or silent for 2 seconds, or an answer that is not whole or
   breaks these rules. A document is printed whole, or not at all. */
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define SILENCE 2                       /* seconds without receiving anything */
#define LINE_SIZE 200
#define MAX_SIZE 10000000

enum { REFUSED = 3, BROKEN = 4 };

''' + _TO_WRITE + '\n' + _SEND_ALL + r'''
/* Says on the standard error what went wrong; gives the exit status. */
int broken(const char *what)
{
    fprintf(stderr, "fetch: %s\n", what);
    return BROKEN;
}

/* Reads a first line that has a NUL in place of its newline. 0: *size is the number, as the server wrote it;
   REFUSED: the reason has been printed; BROKEN: this is no answer. */
int parse(const char *line, long *size)
{
    if (strncmp(line, "QQnoQQ ", strlen("QQnoQQ ")) == 0) {
        fprintf(stderr, "fetch: %s\n", line + strlen("QQnoQQ "));
        return REFUSED;
    }
    if (strncmp(line, "QQokQQ ", strlen("QQokQQ ")) != 0)
        return broken("not an answer of this protocol");
    *size = strtol(line + strlen("QQokQQ "), NULL, 10);
    return 0;
}

/* A socket connected to this server, which gives up after SILENCE seconds; -1 when there is none. */
int connect_to(const char *host, const char *port)
{
    TO_WRITE("step 1: getaddrinfo(), socket(), the time-outs, connect()");
}

/* Asks for one document and prints it: the exit status. */
int document(int server, const char *name)
{
    TO_WRITE("step 2: send the request, read the first line, then exactly N bytes");
}

/* Asks for the list and prints it: the exit status. */
int names(int server)
{
    TO_WRITE("step 3: read until the server closes");
}

int main(int argc, char *argv[])
{
    if (argc < 3 || argc > 4) {
        fprintf(stderr, "usage: fetch HOST PORT [NAME]\n");
        return 2;
    }
    int server = connect_to(argv[1], argv[2]);
    if (server < 0)
        return broken("no connection to this server");
    int status = argc == 4 ? document(server, argv[3]) : names(server);
    close(server);
    return status;
}
''',
    "calc.c": r'''/* calc PORT: a server that computes, for one client at a time.

   A client sends a line, for example "QQexampleQQ"; the server answers "QQexample_answerQQ" and a newline. The client may
   then send another line, and so on until it leaves. Then comes the turn of the next client.
   A line has fewer than LINE_SIZE bytes, its newline included. A client that sends more than that without a
   newline is put out: the server closes its connection.

   Exit status 4 when the port cannot be used. */
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define LINE_SIZE 100

''' + _TO_WRITE + '\n' + _SEND_ALL + r'''
/* The answer to one line, with its newline, in answer (LINE_SIZE bytes). The line has a NUL in place of
   its newline. */
void compute(const char *line, char *answer)
{
    char word[16], more;
    long a = 0, b = 0, result;
    if (sscanf(line, "%15s %9ld %9ld %c", word, &a, &b, &more) != 3)
        word[0] = '\0';
QQoperationsQQ
    else {
        snprintf(answer, LINE_SIZE, "QQresultQQ ?\n");
        return;
    }
    snprintf(answer, LINE_SIZE, "QQresultQQ %ld\n", result);
}

/* A socket that listens on this port, on every address of the machine; -1 and errno when that fails. */
int listen_on(const char *port)
{
    TO_WRITE("step 1: socket(), bind(), listen()");
}

/* The conversation with one client, until it leaves. */
void serve(int client)
{
    TO_WRITE("step 2: a line, an answer, the next line...");
}

int main(int argc, char *argv[])
{
    if (argc != 2) {
        fprintf(stderr, "usage: calc PORT\n");
        return 2;
    }
    TO_WRITE("step 3: one client after the other, whatever the last one did; step 4: a port in use");
}
''',
    "room.c": r'''/* room PORT: a room where people talk.

   The first line of a client is a name, each other line a message.
   - a message goes to all the others, not to its author:  QQsaysQQ
   - when somebody arrives, all the others receive:        QQcameQQ
   - when somebody leaves, all the others receive:         QQleftQQ
   A name has fewer than NAME_SIZE bytes, a message fewer than LINE_SIZE bytes, their newline included. A client that
   sends more than that without a newline is put out. */
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define NAME_SIZE 40
#define LINE_SIZE 1000
#define MAX_MEMBERS 100

''' + _TO_WRITE + r'''
struct member {
    int here;                           /* 0: this place is free */
    int sock;
    char name[NAME_SIZE];
};

struct member members[MAX_MEMBERS];     /* shared by all the threads */
pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;   /* held by the thread that uses members */

/* Gives a free place to a new member; NULL when the room is full. The caller holds the lock. */
struct member *take_place(int sock, const char *name)
{
    for (struct member *one = members; one < members + MAX_MEMBERS; one++)
        if (!one->here) {
            one->here = 1;
            one->sock = sock;
            snprintf(one->name, NAME_SIZE, "%s", name);
            return one;
        }
    return NULL;
}

/* Sends a text to every member but its author (NULL: to every member). */
void tell(const char *text, const struct member *author)
{
    TO_WRITE("step 3: a member that no longer reads must not block the others");
}

/* The life of one client, in a thread of its own. */
void *life(void *argument)
{
    TO_WRITE("step 2: the name, the messages, the end");
}

int main(int argc, char *argv[])
{
    if (argc != 2) {
        fprintf(stderr, "usage: room PORT\n");
        return 2;
    }
    TO_WRITE("step 1: listen, accept a client, start its thread, accept the next one");
}
''',
    "digest.c": r'''/* digest PORT: a server that computes the QQhashQQ digest of what it receives.

   Every message, in both directions, is a header and then a payload. The header, in network byte order, without any
   space between its fields:
QQheaderQQ
   A client sends messages of kind ASK; each one is answered by a message of kind ANSWER, whose payload is the digest.
   A size above LIMIT is answered by a message of kind ERROR without payload, and the connection is closed at once. */
#include <netinet/in.h>
#include <openssl/evp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define HEADER_SIZE QQheader_sizeQQ
#define LIMIT QQlimitQQ                    /* bytes */

enum { ASK = QQaskQQ, ANSWER = QQanswerQQ, ERROR = QQerrorQQ };

''' + _TO_WRITE + '\n' + _SEND_ALL + r'''
/* Writes the digest of a payload in result (EVP_MAX_MD_SIZE bytes at most): its size. */
unsigned digest(const void *payload, size_t size, unsigned char *result)
{
    unsigned length = 0;
    EVP_Digest(payload, size, result, &length, EVP_QQhashQQ(), NULL);
    return length;
}

/* Receives exactly this number of bytes: 0, or -1 when the client leaves before. */
int receive(int client, void *data, size_t size)
{
    TO_WRITE("step 1: as many recv() as it takes");
}

/* Sends one message: 0, or -1 when the client is gone. */
int send_message(int client, int kind, const void *payload, uint32_t size)
{
    TO_WRITE("step 2: a header, then the payload");
}

/* The messages of one client, until it leaves. */
void serve(int client)
{
    TO_WRITE("step 3: a header, a payload, an answer, the next header...");
}

int main(int argc, char *argv[])
{
    if (argc != 2) {
        fprintf(stderr, "usage: digest PORT\n");
        return 2;
    }
    TO_WRITE("step 4: one client after the other");
}
''',
    "ask.c": r'''/* ask HOST PORT ITEM: takes one ITEM from a stock kept by a UDP server, prints how many are left.

   Request:  "NUMBER QQverbQQ ITEM"      NUMBER: chosen by the client, another one for each run
   Answer:   "NUMBER LEFT"           the same NUMBER; LEFT: what to print
   Without an answer after DELAY milliseconds, the same request is sent again; TRIES requests in all.
   A datagram has at most MAX_DATAGRAM bytes; no NUL ends it.

   Exit status 4 without any answer. */
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define DELAY QQdelayQQ
#define TRIES QQtriesQQ
#define MAX_DATAGRAM 1400

''' + _TO_WRITE + r'''
/* The time in milliseconds, on a clock that nobody sets. */
long long now(void)
{
    struct timespec time;
    clock_gettime(CLOCK_MONOTONIC, &time);
    return time.tv_sec * 1000LL + time.tv_nsec / 1000000;
}

/* A number for a new request. */
unsigned new_number(void)
{
    return 1 + arc4random_uniform(999999999);
}

/* What follows this number in an answer that a NUL ends; NULL when the answer begins with something else. */
char *after_number(char *answer, unsigned number)
{
    char *end;
    unsigned long found = strtoul(answer, &end, 10);
    return end != answer && *end == ' ' && found == number ? end + 1 : NULL;
}

/* A UDP socket tied to this server; -1 when the name is unknown. */
int connect_to(const char *host, const char *port)
{
    TO_WRITE("step 1: getaddrinfo(), socket(), connect()");
}

/* Asks until the right answer comes and prints it: 0, or -1 without any answer. */
int ask(int server, const char *item)
{
    TO_WRITE("step 1: one request, one answer; step 2: send again; step 3: refuse other answers");
}

int main(int argc, char *argv[])
{
    if (argc != 4) {
        fprintf(stderr, "usage: ask HOST PORT ITEM\n");
        return 2;
    }
    int server = connect_to(argv[1], argv[2]);
    if (server < 0 || ask(server, argv[3]) < 0) {
        fprintf(stderr, "ask: no answer from %s port %s\n", argv[1], argv[2]);
        return 4;
    }
    return 0;
}
''',
    "stock.c": r'''/* stock PORT: the UDP server of ask.c (see there for the request and the answer).

   A request that comes again (same client, same number) receives the same answer again, and takes nothing more.
   The server remembers the last MAX_DONE requests. */
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define MAX_DATAGRAM 1400
#define LEFT_SIZE 12
#define MAX_DONE 100

''' + _TO_WRITE + r'''
struct thing {
    const char *name;
    int left;
} stock[] = {QQstockQQ};

struct done {                           /* a request, and what was answered */
    struct sockaddr_in client;
    unsigned number;
    char left[LEFT_SIZE];
} done[MAX_DONE];

/* Takes one item from the stock; writes what is left, as text, in left (LEFT_SIZE bytes). Called twice, it
   takes two. */
void take(const char *item, char *left)
{
    for (size_t i = 0; i < sizeof stock / sizeof stock[0]; i++)
        if (strcmp(stock[i].name, item) == 0 && stock[i].left > 0) {
            snprintf(left, LEFT_SIZE, "%d", --stock[i].left);
            return;
        }
    snprintf(left, LEFT_SIZE, "none");
}

/* Reads a request that a NUL ends: 1, its number and its item (MAX_DATAGRAM bytes); 0 when it is not one. */
int parse(const char *request, unsigned *number, char *item)
{
    return sscanf(request, "%9u QQverbQQ %1399s", number, item) == 2;
}

int main(int argc, char *argv[])
{
    if (argc != 2) {
        fprintf(stderr, "usage: stock PORT\n");
        return 2;
    }
    TO_WRITE("step 4: receive, take, answer; step 5: remember what was answered");
}
''',
    "loop.c": r'''/* loop PORT: a server for hundreds of clients, without a thread for each of them.

   A client sends lines; "3 pear" is answered by "pear pear pear" and a newline. An answer may be very long.
   A line has fewer than LINE_SIZE bytes, its newline included. */
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define LINE_SIZE 2000
#define MAX_CLIENTS 500

''' + _TO_WRITE + r'''
/* The answer to a line that has a NUL in place of its newline: *size bytes, its newline included, to
   free(). */
char *answer(const char *line, size_t *size)
{
    char *word;
    long number = strtol(line, &word, 10);
    if (word == line || *word != ' ' || number < 1 || number > 100000) {
        *size = 2;
        return strdup("?\n");
    }
    size_t length = strlen(++word) + 1;
    char *text = malloc(number * length + 1);
    if (text == NULL)
        exit(1);
    for (long i = 0; i < number; i++)
        sprintf(text + i * length, "%s ", word);
    text[number * length - 1] = '\n';
    *size = number * length;
    return text;
}

int main(int argc, char *argv[])
{
    if (argc != 2) {
        fprintf(stderr, "usage: loop PORT\n");
        return 2;
    }
    TO_WRITE("one loop that waits for all the sockets at the same time");
}
''',
    "tls_server.c": r'''/* tls_server PORT CERTIFICATE KEY: receives one line over TLS from each client, sends the answer() to it.

   A line has fewer than LINE_SIZE bytes, its newline included. */
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define LINE_SIZE 1000

''' + _TO_WRITE + r'''
/* The answer to a line that has a NUL in place of its newline, with its newline, in text (LINE_SIZE + 20
   bytes). */
void answer(const char *line, char *text)
{
    text += sprintf(text, "QQechoQQ ");
    for (size_t i = strlen(line); i > 0; i--)
        *text++ = line[i - 1];
    strcpy(text, "\n");
}

int main(int argc, char *argv[])
{
    if (argc != 4) {
        fprintf(stderr, "usage: tls_server PORT CERTIFICATE KEY\n");
        return 2;
    }
    TO_WRITE("one client after the other; a TLS session that fails must not stop the server");
}
''',
    "tls_client.c": r'''/* tls_client HOST PORT AUTHORITY TEXT: sends one line over TLS, prints the answer.

   AUTHORITY: the file with the certificate of the authority to trust.
   Exit status 4 when the server cannot be reached or cannot be trusted; nothing is sent to it then. */
#include <netdb.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

''' + _TO_WRITE + r'''
/* Sends the text and prints the answer: 0, or -1 when the server cannot be reached or trusted. */
int ask(const char *host, const char *port, const char *authority, const char *text)
{
    TO_WRITE("connect, open the TLS session, send a line, receive a line");
}

int main(int argc, char *argv[])
{
    if (argc != 5) {
        fprintf(stderr, "usage: tls_client HOST PORT AUTHORITY TEXT\n");
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    if (ask(argv[1], argv[2], argv[3], argv[4]) < 0) {
        ERR_print_errors_fp(stderr);
        fprintf(stderr, "tls_client: no safe answer from %s port %s\n", argv[1], argv[2]);
        return 4;
    }
    return 0;
}
''',
}

MAKEFILE = r'''# make fetch          builds the program fetch from fetch.c; the same for the others, make repair/upload included
# make fetch-check    builds fetch-check: the same program, which stops at the first fault of memory and says where
# make all            builds all the programs of this directory
# make clean          removes what was built
CC = gcc
CFLAGS = -std=gnu17 -g -O1 -Wall -Wextra -Wno-unused-parameter -pthread
CHECK = -fsanitize=address,undefined -fno-sanitize-recover=undefined
LDLIBS = -Wl,--as-needed -lssl -lcrypto

PROGRAMS = $(basename $(wildcard *.c))

all: $(PROGRAMS)

%: %.c
	$(CC) $(CFLAGS) $< -o $@ $(LDLIBS)

%-check: %.c
	$(CC) $(CFLAGS) $(CHECK) $< -o $@ $(LDLIBS)

clean:
	rm -f $(PROGRAMS) $(PROGRAMS:=-check) $(basename $(wildcard repair/*.c)) *.o

.PHONY: all clean
'''

_FUNCTION = re.compile(r"(?:^/\*(?:(?!\*/).)*\*/\n)?^[a-z][\w \*]*?\b(\w+)\([^;{}]*\)\n\{\n.*?^\}\n", re.M | re.S)


def functions_of(source: str) -> dict:
    """``{name: text}``: the functions of a C program, each with the comment above it."""
    return {found[1]: found[0] for found in _FUNCTION.finditer(source)}


def unfinished(source: str) -> list:
    """The names of the functions a skeleton leaves to write, in their order."""
    return [name for name, text in functions_of(source).items() if "TO_WRITE(" in text]


def _solution(name: str, *texts: str) -> str:
    """The skeleton of a program with these functions in place of those it leaves to write; the new ones come first."""
    source, new = SKELETONS[name], "\n".join(texts)
    known, written, todo = functions_of(source), functions_of(new), unfinished(source)
    if missing := set(todo) - set(written):
        raise ValueError(f"{name}: {missing} not written")
    for function in todo:
        new = new.replace(written[function], "")
    added = re.sub(r"\n{3,}", "\n\n", new).strip("\n")
    for number, function in enumerate(todo):
        text = f"{added}\n\n{written[function]}" if added and not number else written[function]
        source = source.replace(known[function], text)
    return source.replace(_TO_WRITE + "\n", "")


_LISTEN = r'''/* A socket that listens on this port, on every address of the machine; -1 and errno when that fails. */
int listen_on(const char *port)
{
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_port = htons(atoi(port)),
                                  .sin_addr.s_addr = htonl(INADDR_ANY)};
    int yes = 1, server = socket(AF_INET, SOCK_STREAM, 0);
    if (server < 0)
        return -1;
    setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    if (bind(server, (struct sockaddr *)&address, sizeof address) < 0
        || listen(server, SOMAXCONN) < 0) {
        close(server);
        return -1;
    }
    return server;
}
'''

FETCH = (r'''/* A socket connected to this server, which gives up after SILENCE seconds; -1 when there is none. */
int connect_to(const char *host, const char *port)
{
    struct addrinfo wanted = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM}, *found;
    struct timeval silence = {.tv_sec = SILENCE};
    int sock = -1;
    if (getaddrinfo(host, port, &wanted, &found) != 0)
        return -1;
    for (struct addrinfo *one = found; one != NULL && sock < 0; one = one->ai_next) {
        sock = socket(one->ai_family, one->ai_socktype, one->ai_protocol);
        if (sock < 0)
            continue;
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &silence, sizeof silence);
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &silence, sizeof silence);
        if (connect(sock, one->ai_addr, one->ai_addrlen) < 0) {
            close(sock);
            sock = -1;
        }
    }
    freeaddrinfo(found);
    return sock;
}
''', r'''/* Asks for one document and prints it: the exit status. */
int document(int server, const char *name)
{
    char line[LINE_SIZE], *end = NULL;
    long used = 0, size;
    int length = snprintf(line, sizeof line, "QQgetQQ %s\n", name);
    if (length >= LINE_SIZE || send_all(server, line, length) < 0)
        return broken("the request cannot be sent");

    while (end == NULL) {                       /* the first line: it may come in several pieces */
        ssize_t n = used < LINE_SIZE ? recv(server, line + used, LINE_SIZE - used, 0) : 0;
        if (n <= 0)
            return broken("no whole first line");
        used += n;
        end = memchr(line, '\n', used);
    }
    *end = '\0';
    int status = parse(line, &size);
    if (status != 0)
        return status;
    if (size < 0 || size > MAX_SIZE)
        return broken("a size that cannot be true");

    char *data = malloc(size + 1);
    if (data == NULL)
        return broken("not enough memory");
    long got = used - (end + 1 - line);         /* the beginning of the document may be there already */
    if (got > size)
        got = size;
    memcpy(data, end + 1, got);
    while (got < size) {
        ssize_t n = recv(server, data + got, size - got, 0);
        if (n <= 0) {
            free(data);
            return broken("the document is not whole");
        }
        got += n;
    }
    fwrite(data, 1, size, stdout);
    free(data);
    return 0;
}
''', r'''/* Asks for the list and prints it: the exit status. */
int names(int server)
{
    char data[4096];
    ssize_t n;
    if (send_all(server, "QQlistQQ\n", strlen("QQlistQQ\n")) < 0)
        return broken("the request cannot be sent");
    while ((n = recv(server, data, sizeof data, 0)) > 0)
        fwrite(data, 1, n, stdout);
    return n == 0 ? 0 : broken("the list is not whole");
}
''')

CALC = (_LISTEN, r'''/* The conversation with one client, until it leaves. */
void serve(int client)
{
    char data[LINE_SIZE], answer[LINE_SIZE], *end;
    size_t used = 0;
    while (used < sizeof data) {                /* a full buffer without a newline: the line is too long */
        ssize_t n = recv(client, data + used, sizeof data - used, 0);
        if (n <= 0)
            return;
        used += n;
        while ((end = memchr(data, '\n', used)) != NULL) {
            *end = '\0';
            compute(data, answer);
            if (send_all(client, answer, strlen(answer)) < 0)
                return;
            used -= end + 1 - data;             /* what follows the line goes to the beginning */
            memmove(data, end + 1, used);
        }
    }
}
''', r'''int main(int argc, char *argv[])
{
    if (argc != 2) {
        fprintf(stderr, "usage: calc PORT\n");
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);                   /* a client that is gone: send() fails, the program goes on */
    int server = listen_on(argv[1]);
    if (server < 0) {
        fprintf(stderr, "calc: port %s: %s\n", argv[1], strerror(errno));
        return 4;
    }
    while (1) {
        int client = accept(server, NULL, NULL);
        if (client < 0)
            continue;
        serve(client);
        close(client);
    }
}
''')

ROOM = (r'''/* Sends a text to every member but its author (NULL: to every member). */
void tell(const char *text, const struct member *author)
{
    ssize_t size = strlen(text);
    pthread_mutex_lock(&lock);
    for (struct member *one = members; one < members + MAX_MEMBERS; one++)
        if (one->here && one != author && send(one->sock, text, size, MSG_DONTWAIT) != size)
            shutdown(one->sock, SHUT_RDWR);     /* gone, or far behind: its own thread stops waiting */
    pthread_mutex_unlock(&lock);
}
''', r'''/* The next line of a client, a NUL in place of its newline: 0 when it left, or when the line is too long. */
int next_line(FILE *client, char *line, int size)
{
    char *end = fgets(line, size, client) != NULL ? strchr(line, '\n') : NULL;
    if (end == NULL)
        return 0;
    *end = '\0';
    return 1;
}
''', r'''/* The life of one client, in a thread of its own. */
void *life(void *argument)
{
    FILE *client = argument;
    struct member *me = NULL;
    char name[NAME_SIZE], line[LINE_SIZE], text[NAME_SIZE + LINE_SIZE + 20];
    if (next_line(client, name, sizeof name)) {
        pthread_mutex_lock(&lock);
        me = take_place(fileno(client), name);
        pthread_mutex_unlock(&lock);
    }
    if (me != NULL) {
        snprintf(text, sizeof text, "QQcame_formatQQ\n", name);
        tell(text, me);
        while (next_line(client, line, sizeof line)) {
            snprintf(text, sizeof text, "QQsays_formatQQ\n", name, line);
            tell(text, me);
        }
        pthread_mutex_lock(&lock);
        me->here = 0;                           /* before the socket is closed: nobody writes to it any more */
        pthread_mutex_unlock(&lock);
        snprintf(text, sizeof text, "QQleft_formatQQ\n", name);
        tell(text, NULL);
    }
    fclose(client);                             /* closes the socket too */
    return NULL;
}
''', _LISTEN, r'''int main(int argc, char *argv[])
{
    if (argc != 2) {
        fprintf(stderr, "usage: room PORT\n");
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    int server = listen_on(argv[1]);
    if (server < 0) {
        perror("room");
        return 4;
    }
    while (1) {
        int sock = accept(server, NULL, NULL);
        if (sock < 0)
            continue;
        FILE *client = fdopen(sock, "r");
        pthread_t thread;
        if (client == NULL)
            close(sock);
        else if (pthread_create(&thread, NULL, life, client) != 0)
            fclose(client);
        else
            pthread_detach(thread);
    }
}
''')

DIGEST = (r'''/* Receives exactly this number of bytes: 0, or -1 when the client leaves before. */
int receive(int client, void *data, size_t size)
{
    char *next = data;
    while (size > 0) {
        ssize_t n = recv(client, next, size, 0);
        if (n <= 0)
            return -1;
        next += n;
        size -= n;
    }
    return 0;
}
''', r'''/* Sends one message: 0, or -1 when the client is gone. */
int send_message(int client, int kind, const void *payload, uint32_t size)
{
    unsigned char header[HEADER_SIZE];
QQwrite_headerQQ
    if (send_all(client, header, sizeof header) < 0)
        return -1;
    return send_all(client, payload, size);
}
''', r'''/* The messages of one client, until it leaves. */
void serve(int client)
{
    static unsigned char payload[LIMIT];
    unsigned char header[HEADER_SIZE], result[EVP_MAX_MD_SIZE];
    uint32_t size;
    while (receive(client, header, sizeof header) == 0) {
        memcpy(&size, header + QQsize_atQQ, sizeof size);
        size = ntohl(size);
        if (size > LIMIT) {
            send_message(client, ERROR, "", 0);
            return;
        }
        if (receive(client, payload, size) < 0)
            return;
        if (send_message(client, ANSWER, result, digest(payload, size, result)) < 0)
            return;
    }
}
''', _LISTEN, r'''int main(int argc, char *argv[])
{
    if (argc != 2) {
        fprintf(stderr, "usage: digest PORT\n");
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    int server = listen_on(argv[1]);
    if (server < 0) {
        perror("digest");
        return 4;
    }
    while (1) {
        int client = accept(server, NULL, NULL);
        if (client < 0)
            continue;
        serve(client);
        close(client);
    }
}
''')

ASK = (r'''/* A UDP socket tied to this server; -1 when the name is unknown. */
int connect_to(const char *host, const char *port)
{
    struct addrinfo wanted = {.ai_family = AF_INET, .ai_socktype = SOCK_DGRAM}, *found;
    if (getaddrinfo(host, port, &wanted, &found) != 0)
        return -1;
    int sock = socket(found->ai_family, found->ai_socktype, found->ai_protocol);
    if (sock >= 0 && connect(sock, found->ai_addr, found->ai_addrlen) < 0) {
        close(sock);
        sock = -1;
    }
    freeaddrinfo(found);
    return sock;
}
''', r'''/* Asks until the right answer comes and prints it: 0, or -1 without any answer. */
int ask(int server, const char *item)
{
    char request[MAX_DATAGRAM], answer[MAX_DATAGRAM + 1];       /* one byte more, for the NUL */
    unsigned number = new_number();
    int size = snprintf(request, sizeof request, "%u QQverbQQ %s", number, item);
    if (size >= MAX_DATAGRAM)
        return -1;
    for (int i = 0; i < TRIES; i++) {
        long long end = now() + DELAY, left;
        send(server, request, size, 0);
        while ((left = end - now()) > 0) {
            struct pollfd wanted = {.fd = server, .events = POLLIN};
            if (poll(&wanted, 1, left) <= 0)
                continue;
            ssize_t n = recv(server, answer, MAX_DATAGRAM, 0);
            if (n < 0)
                continue;
            answer[n] = '\0';
            char *text = after_number(answer, number);
            if (text != NULL) {
                printf("%s\n", text);
                return 0;
            }
        }
    }
    return -1;
}
''')

STOCK = (r'''/* A UDP socket on this port; -1 when that is impossible. */
int bind_to(const char *port)
{
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_port = htons(atoi(port)),
                                  .sin_addr.s_addr = htonl(INADDR_ANY)};
    int server = socket(AF_INET, SOCK_DGRAM, 0);
    if (server >= 0 && bind(server, (struct sockaddr *)&address, sizeof address) < 0) {
        close(server);
        return -1;
    }
    return server;
}
''', r'''/* What was answered to this request; NULL when it is a new one. */
struct done *find(const struct sockaddr_in *client, unsigned number)
{
    for (struct done *one = done; one < done + MAX_DONE; one++)
        if (one->number == number && one->client.sin_port == client->sin_port
            && one->client.sin_addr.s_addr == client->sin_addr.s_addr)
            return one;
    return NULL;
}
''', r'''int main(int argc, char *argv[])
{
    if (argc != 2) {
        fprintf(stderr, "usage: stock PORT\n");
        return 2;
    }
    int server = bind_to(argv[1]), next = 0;
    if (server < 0) {
        perror("stock");
        return 4;
    }
    while (1) {
        char data[MAX_DATAGRAM + 1], item[MAX_DATAGRAM];        /* one byte more, for the NUL */
        struct sockaddr_in client;
        socklen_t length = sizeof client;
        unsigned number;
        ssize_t n = recvfrom(server, data, MAX_DATAGRAM, 0, (struct sockaddr *)&client, &length);
        if (n < 0)
            continue;
        data[n] = '\0';
        if (!parse(data, &number, item))
            continue;
        struct done *one = find(&client, number);
        if (one == NULL) {
            one = &done[next];
            next = (next + 1) % MAX_DONE;       /* the oldest one gives its place */
            one->client = client;
            one->number = number;
            take(item, one->left);
        }
        n = snprintf(data, sizeof data, "%u %s", number, one->left);
        sendto(server, data, n, 0, (struct sockaddr *)&client, length);
    }
}
''')

LOOP = (r'''struct client {
    char in[LINE_SIZE];                 /* received, and not a whole line yet */
    size_t used;
    char *out;                          /* to send: size bytes, the first ones of which are sent */
    size_t size, sent;
} clients[MAX_CLIENTS + 1];

struct pollfd watched[MAX_CLIENTS + 1]; /* watched[0]: the one that listens; watched[i]: that of clients[i] */
''', _LISTEN, r'''/* Adds the answer to a line to what must be sent to a client. */
void prepare(struct client *one, const char *line)
{
    size_t size;
    char *text = answer(line, &size);
    one->out = realloc(one->out, one->size + size);
    if (one->out == NULL)
        exit(1);
    memcpy(one->out + one->size, text, size);
    one->size += size;
    free(text);
}
''', r'''/* Does what is possible now with one client: 0 when it is gone. */
int serve(int sock, struct client *one, int events)
{
    if (events & (POLLIN | POLLHUP | POLLERR)) {
        ssize_t n = recv(sock, one->in + one->used, LINE_SIZE - one->used, 0);
        char *end;
        if (n <= 0)
            return 0;
        one->used += n;
        while ((end = memchr(one->in, '\n', one->used)) != NULL) {
            *end = '\0';
            prepare(one, one->in);
            one->used -= end + 1 - one->in;
            memmove(one->in, end + 1, one->used);
        }
        if (one->used == LINE_SIZE)
            return 0;
    }
    if (one->sent < one->size) {                /* as much as fits, the rest at another turn */
        ssize_t n = send(sock, one->out + one->sent, one->size - one->sent, 0);
        if (n < 0 && errno != EAGAIN)
            return 0;
        if (n > 0)
            one->sent += n;
        if (one->sent == one->size)
            one->sent = one->size = 0;
    }
    return 1;
}
''', r'''int main(int argc, char *argv[])
{
    if (argc != 2) {
        fprintf(stderr, "usage: loop PORT\n");
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    int count = 1, server = listen_on(argv[1]);
    if (server < 0) {
        perror("loop");
        return 4;
    }
    watched[0] = (struct pollfd){.fd = server, .events = POLLIN};
    while (1) {
        poll(watched, count, -1);
        for (int i = count - 1; i > 0; i--) {
            if (watched[i].revents == 0)
                continue;
            if (serve(watched[i].fd, &clients[i], watched[i].revents)) {
                watched[i].events = clients[i].size > 0 ? POLLIN | POLLOUT : POLLIN;
                continue;
            }
            close(watched[i].fd);
            free(clients[i].out);
            count--;                            /* the last one takes the place of the one that is gone */
            watched[i] = watched[count];
            clients[i] = clients[count];
        }
        if (watched[0].revents != 0 && count <= MAX_CLIENTS) {
            int sock = accept(server, NULL, NULL);
            if (sock < 0)
                continue;
            fcntl(sock, F_SETFL, O_NONBLOCK);
            watched[count] = (struct pollfd){.fd = sock, .events = POLLIN};
            memset(&clients[count], 0, sizeof clients[count]);
            count++;
        }
    }
}
''')

TLS_SERVER = (_LISTEN, r'''/* One line, one answer, over a TLS session that is open. */
void serve(SSL *safe)
{
    char line[LINE_SIZE], text[LINE_SIZE + 20];
    int n = SSL_read(safe, line, sizeof line - 1);
    if (n <= 0)
        return;
    line[n] = '\0';
    line[strcspn(line, "\r\n")] = '\0';
    answer(line, text);
    SSL_write(safe, text, strlen(text));
    SSL_shutdown(safe);
}
''', r'''int main(int argc, char *argv[])
{
    if (argc != 4) {
        fprintf(stderr, "usage: tls_server PORT CERTIFICATE KEY\n");
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    SSL_CTX *context = SSL_CTX_new(TLS_server_method());
    if (SSL_CTX_use_certificate_chain_file(context, argv[2]) != 1
        || SSL_CTX_use_PrivateKey_file(context, argv[3], SSL_FILETYPE_PEM) != 1) {
        ERR_print_errors_fp(stderr);
        return 4;
    }
    int server = listen_on(argv[1]);
    if (server < 0) {
        perror("tls_server");
        return 4;
    }
    while (1) {
        int client = accept(server, NULL, NULL);
        if (client < 0)
            continue;
        SSL *safe = SSL_new(context);
        SSL_set_fd(safe, client);
        if (SSL_accept(safe) == 1)              /* the whole handshake */
            serve(safe);
        ERR_print_errors_fp(stderr);            /* what went wrong with this client, if anything did */
        SSL_free(safe);
        close(client);
    }
}
''')

TLS_CLIENT = (r'''/* A socket connected to this server, which gives up after 5 seconds; -1 when there is none. */
int connect_to(const char *host, const char *port)
{
    struct addrinfo wanted = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM}, *found;
    struct timeval silence = {.tv_sec = 5};
    int sock = -1;
    if (getaddrinfo(host, port, &wanted, &found) != 0)
        return -1;
    for (struct addrinfo *one = found; one != NULL && sock < 0; one = one->ai_next) {
        sock = socket(one->ai_family, one->ai_socktype, one->ai_protocol);
        if (sock < 0)
            continue;
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &silence, sizeof silence);
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &silence, sizeof silence);
        if (connect(sock, one->ai_addr, one->ai_addrlen) < 0) {
            close(sock);
            sock = -1;
        }
    }
    freeaddrinfo(found);
    return sock;
}
''', r'''/* Sends the text and prints the answer: 0, or -1 when the server cannot be reached or trusted. */
int ask(const char *host, const char *port, const char *authority, const char *text)
{
    char line[1000];
    int n = -1, size = snprintf(line, sizeof line, "%s\n", text), sock = connect_to(host, port);
    if (sock < 0 || size >= (int)sizeof line)
        return -1;
    SSL_CTX *context = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_verify(context, SSL_VERIFY_PEER, NULL);         /* a certificate that is not right: no session */
    if (SSL_CTX_load_verify_locations(context, authority, NULL) != 1)
        return -1;
    SSL *safe = SSL_new(context);
    SSL_set_fd(safe, sock);
    SSL_set1_host(safe, host);                                  /* the name that the certificate must have */
    if (SSL_connect(safe) == 1 && SSL_write(safe, line, size) > 0)
        n = SSL_read(safe, line, sizeof line);
    if (n > 0)
        fwrite(line, 1, n, stdout);
    SSL_free(safe);
    SSL_CTX_free(context);
    close(sock);
    return n > 0 ? 0 : -1;
}
''')

_PARTS = {"fetch.c": FETCH, "calc.c": CALC, "room.c": ROOM, "digest.c": DIGEST, "ask.c": ASK, "stock.c": STOCK,
          "loop.c": LOOP, "tls_server.c": TLS_SERVER, "tls_client.c": TLS_CLIENT}
SOLUTIONS = {name: _solution(name, *texts) for name, texts in _PARTS.items()}
PARTS = {"part1": ("fetch.c",), "part2": ("calc.c",), "part3": ("room.c",), "part4": ("digest.c",),
         "part5": ("ask.c", "stock.c"), "bonus_tls": ("tls_server.c", "tls_client.c"), "bonus_loop": ("loop.c",)}

# -- the programs of prod: they work, but not as a service ---------------------------------------------------------

SERVICE = r'''/* QQserviceQQ PORT: sends a report to each client, one after the other; a report takes some time. */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define LINES QQlinesQQ
#define PAUSE QQpauseQQ                    /* microseconds */

''' + _LISTEN + r'''
void report(int client, const struct sockaddr_in *address)
{
    char name[100];
    ssize_t n = recv(client, name, sizeof name - 1, 0);
    name[n > 0 ? n : 0] = '\0';
    name[strcspn(name, "\r\n")] = '\0';
    for (int number = 1; number <= LINES; number++) {
        usleep(PAUSE);
        dprintf(client, "%s %d/%d\n", name, number, LINES);
    }
    printf("report sent to %s %d\n", inet_ntoa(address->sin_addr), ntohs(address->sin_port));
}

int main(int argc, char *argv[])
{
    int server = argc == 2 ? listen_on(argv[1]) : -1;
    if (server < 0) {
        fprintf(stderr, "QQserviceQQ: cannot listen; usage: QQserviceQQ PORT\n");
        return 4;
    }
    while (1) {
        struct sockaddr_in address;
        socklen_t length = sizeof address;
        int client = accept(server, (struct sockaddr *)&address, &length);
        if (client < 0)
            continue;
        report(client, &address);
        close(client);
    }
}
'''

SERVICE_CHANGES = (r'''int server = -1;                        /* the socket that listens */

/* SIGTERM: no new client. close() is one of the few functions that a handler may call. */
void stop(int number)
{
    close(server);
}
''', r'''int main(int argc, char *argv[])
{
    struct sigaction action = {.sa_handler = stop};
    server = argc == 2 ? listen_on(argv[1]) : -1;
    if (server < 0) {
        fprintf(stderr, "QQserviceQQ: cannot listen; usage: QQserviceQQ PORT\n");
        return 4;
    }
    sigaction(SIGTERM, &action, NULL);
    while (1) {
        struct sockaddr_in address;
        socklen_t length = sizeof address;
        int client = accept(server, (struct sockaddr *)&address, &length);
        if (client < 0)                         /* the socket was closed by the signal */
            return 0;
        report(client, &address);
        close(client);
    }
}
''')
_PRINTED = "ntohs(address->sin_port));\n"
SERVICE_SOLUTION = (SERVICE.replace(functions_of(SERVICE)["main"], "\n".join(SERVICE_CHANGES))
                    .replace(_PRINTED, _PRINTED + "    fflush(stdout);\n"))
SERVICE_UNIT = '''[Unit]
Description=The reports of QQserviceQQ

[Service]
ExecStart=/opt/QQserviceQQ/QQserviceQQ QQservice_portQQ
User=QQaccountQQ
Restart=on-failure

[Install]
WantedBy=multi-user.target
'''

ACTIVATED = r'''/* QQactivatedQQ PORT: sends one line to each client. */
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define TEXT "QQtextQQ\n"

''' + _LISTEN + r'''
int main(int argc, char *argv[])
{
    int server = argc == 2 ? listen_on(argv[1]) : -1;
    if (server < 0) {
        fprintf(stderr, "QQactivatedQQ: cannot listen; usage: QQactivatedQQ PORT\n");
        return 4;
    }
    while (1) {
        int client = accept(server, NULL, NULL);
        if (client < 0)
            continue;
        send(client, TEXT, strlen(TEXT), 0);
        close(client);
    }
}
'''
ACTIVATED_CHANGE = (
    "    int server = argc == 2 ? listen_on(argv[1]) : -1;\n",
    r'''    const char *given = getenv("LISTEN_FDS");
    int server = -1;
    if (given != NULL && atoi(given) == 1)
        server = 3;                             /* opened by systemd, already listening */
    else if (argc == 2)
        server = listen_on(argv[1]);
''')
ACTIVATED_SOLUTION = ACTIVATED.replace(*ACTIVATED_CHANGE)
SOCKET_UNIT = '''[Unit]
Description=The port of QQactivatedQQ

[Socket]
ListenStream=QQactivated_portQQ

[Install]
WantedBy=sockets.target
'''
ACTIVATED_UNIT = '''[Unit]
Description=One line of QQactivatedQQ

[Service]
ExecStart=/opt/QQactivatedQQ/QQactivatedQQ
'''

# -- the programs to repair: right, then the change that makes each fault ------------------------------------------

REPAIRED = {
    "upload": r'''/* upload HOST PORT FILE: sends a file, prints what the server says of it.

   The server reads until the end of what the client sends, then answers "received N" (N: the number of bytes). */
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

''' + _SEND_ALL + r'''
/* A socket connected to this server, which gives up after 3 seconds; -1 when there is none. */
int connect_to(const char *host, const char *port)
{
    struct addrinfo wanted = {.ai_family = AF_INET, .ai_socktype = SOCK_STREAM}, *found;
    struct timeval silence = {.tv_sec = 3};
    if (getaddrinfo(host, port, &wanted, &found) != 0)
        return -1;
    int sock = socket(found->ai_family, found->ai_socktype, found->ai_protocol);
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &silence, sizeof silence);
    if (connect(sock, found->ai_addr, found->ai_addrlen) < 0) {
        close(sock);
        sock = -1;
    }
    freeaddrinfo(found);
    return sock;
}

int main(int argc, char *argv[])
{
    static char block[4096];
    size_t size;
    FILE *file = argc == 4 ? fopen(argv[3], "rb") : NULL;
    int server = file != NULL ? connect_to(argv[1], argv[2]) : -1;
    if (server < 0) {
        fprintf(stderr, "upload: no file or no server; usage: upload HOST PORT FILE\n");
        return 4;
    }
    while ((size = fread(block, 1, sizeof block, file)) > 0)
        if (send_all(server, block, size) < 0) {
            perror("upload");
            return 4;
        }
    shutdown(server, SHUT_WR);
    ssize_t n = recv(server, block, sizeof block, 0);
    if (n <= 0) {
        fprintf(stderr, "upload: the server says nothing\n");
        return 4;
    }
    fwrite(block, 1, n, stdout);
    return 0;
}
''',
    "status": r'''/* status PORT: tells the monitoring how this machine is.

   A client sends nothing: it connects, and reads until the server closes the connection. */
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

/* The state of the machine, in three lines. */
void tell(int client)
{
    char name[100] = "?";
    double load = 0;
    gethostname(name, sizeof name - 1);
    getloadavg(&load, 1);
    dprintf(client, "host %s\nload %.2f\nprocessors %ld\n", name, load, sysconf(_SC_NPROCESSORS_ONLN));
}

int main(int argc, char *argv[])
{
    int yes = 1, server = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_ANY)};
    if (argc != 2) {
        fprintf(stderr, "usage: status PORT\n");
        return 2;
    }
    address.sin_port = htons(atoi(argv[1]));
    setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    if (bind(server, (struct sockaddr *)&address, sizeof address) < 0
        || listen(server, SOMAXCONN) < 0) {
        perror("status");
        return 4;
    }
    while (1) {
        int client = accept(server, NULL, NULL);
        if (client < 0)
            continue;
        tell(client);
        close(client);
    }
}
''',
    "sensors": r'''/* sensors PORT: collects the measures of sensors, over UDP.

   A sensor sends its name and its measures in one datagram, "roof 12 15 11"; it receives its name, the number of
   measures and their sum, "roof 3 38". A datagram holds up to 1400 bytes. */
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* The answer to a message that a NUL ends, in reply (size bytes). */
void answer(char *text, char *reply, size_t size)
{
    char *name = strtok(text, " "), *word;
    long number = 0, sum = 0;
    while (name != NULL && (word = strtok(NULL, " ")) != NULL) {
        number++;
        sum += atoi(word);
    }
    snprintf(reply, size, "%s %ld %ld", name != NULL ? name : "?", number, sum);
}

int main(int argc, char *argv[])
{
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_ANY)};
    struct sockaddr_in sensor = {0};
    int server = socket(AF_INET, SOCK_DGRAM, 0);
    static char text[1400 + 1];
    char reply[1500];
    if (argc != 2) {
        fprintf(stderr, "usage: sensors PORT\n");
        return 2;
    }
    address.sin_port = htons(atoi(argv[1]));
    if (bind(server, (struct sockaddr *)&address, sizeof address) < 0) {
        perror("sensors");
        return 4;
    }
    while (1) {
        socklen_t length = sizeof sensor;
        ssize_t n = recvfrom(server, text, sizeof text - 1, 0, (struct sockaddr *)&sensor, &length);
        if (n < 0)
            continue;
        text[n] = '\0';
        answer(text, reply, sizeof reply);
        sendto(server, reply, strlen(reply), 0, (struct sockaddr *)&sensor, length);
    }
}
''',
}
FAULTS = {                                      # {program: {fault: (right text, wrong text)}}
    "upload": {"text": ("send_all(server, block, size)", "send_all(server, block, strlen(block))"),
               "block": ("send_all(server, block, size)", "send_all(server, block, sizeof block)"),
               "end": ("    shutdown(server, SHUT_WR);\n", "")},
    "status": {"order": ("htons(atoi(argv[1]))", "atoi(argv[1])"),
               "open": ("        close(client);\n", ""),
               "wait": ("        tell(client);\n",
                        "        char request[100];\n        recv(client, request, sizeof request, 0);\n"
                        "        tell(client);\n")},
    "sensors": {"length": ("socklen_t length = sizeof sensor;", "socklen_t length = 0;"),
                "old": ("        text[n] = '\\0';\n", ""),
                "short": ("text[1400 + 1]", "text[140 + 1]")},
}


def broken(program: str, fault: str) -> str:
    """A program to repair, with one of its faults."""
    right, wrong = FAULTS[program][fault]
    source = REPAIRED[program]
    if source.count(right) != 1:
        raise ValueError(f"{program}: {right!r} is there {source.count(right)} times")
    return source.replace(right, wrong)


_OPERATIONS = {"add": "a + b", "sub": "a - b", "mul": "a * b", "max": "a > b ? a : b", "min": "a < b ? a : b"}
_LAYOUT = {"!BI": (1, 0, 1), "!HI": (2, 0, 2), "!IB": (1, 4, 0), "!IH": (2, 4, 0)}     # (size of kind, its place, that of size)


def words(plan: dict) -> dict:
    """What the marks of the programs and of the texts stand for in this project."""
    p, room, digest, udp = (plan[key] for key in ("fetch", "room", "digest", "udp"))
    word = next(iter(plan["calc"]["words"].values()))
    example = f"{word} 6 7"
    kind_size, kind_at, size_at = _LAYOUT[digest["layout"]]
    lines = {"kind": f"   - kind: {kind_size} byte{'s' if kind_size > 1 else ''}",
             "size": "   - size of the payload in bytes: 4 bytes"}
    write = (f"    header[{kind_at}] = kind;" if kind_size == 1 else
             f"    uint16_t network_kind = htons(kind);\n    memcpy(header + {kind_at}, &network_kind, 2);")
    write += f"\n    uint32_t network_size = htonl(size);\n    memcpy(header + {size_at}, &network_size, 4);"
    return {
        "get": p["get"], "list": p["list"], "ok": p["ok"], "no": p["no"],
        "example": example, "example_answer": netprog.calc_answer(plan, example), "result": plan["calc"]["reply"],
        "operations": "\n".join(
            f'    {"else " if number else ""}if (strcmp(word, "{word}") == 0)\n        result = {_OPERATIONS[name]};'
            for number, (name, word) in enumerate(plan["calc"]["words"].items())),
        "says": room["says"].format(name="NAME", text="MESSAGE"), "came": f"{room['mark']} NAME {room['came']}",
        "left": f"{room['mark']} NAME {room['left']}", "says_format": room["says"].format(name="%s", text="%s"),
        "came_format": f"{room['mark']} %s {room['came']}", "left_format": f"{room['mark']} %s {room['left']}",
        "header": "\n".join(lines[name] for name in digest["fields"]), "header_size": kind_size + 4,
        "write_header": write, "size_at": size_at,
        "hash": digest["hash"], "limit": digest["limit"], "ask": digest["ask"], "answer": digest["answer"],
        "error": digest["error"], "verb": udp["verb"], "delay": round(udp["delay"] * 1000), "tries": udp["tries"],
        "stock": ", ".join(f'{{"{item}", {left}}}' for item, left in udp["stock"].items()),
        "echo": plan["tls"]["reply"],
        "service": plan["service"]["name"], "service_port": plan["service"]["port"],
        "account": plan["service"]["account"], "lines": plan["service"]["lines"],
        "pause": round(plan["service"]["pause"] * 1000000),
        "activated": plan["activation"]["name"], "activated_port": plan["activation"]["port"],
        "text": netprog.activation_text(plan),
    }


def fill(plan: dict, text: str) -> str:
    """A program, or a piece of one, with the words of the project."""
    known = words(plan)
    return re.sub(r"QQ([a-z_]+?)QQ", lambda found: str(known[found[1]]), text)

# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    network: str = ""
    addresses: dict = field(default_factory=dict)       # {machine: address}
    plan: dict = field(default_factory=dict)            # the protocols, ports, delays and faults (netprog_c.make_plan)

    @classmethod
    def generate(cls):
        network = random_ipv4networks(24, from_private_network=True)[0]
        data = cls(network=str(network))
        data.addresses = {m: str(a.ip) for m, a in zip(MACHINES, random_ipv4s(network, len(MACHINES)))}
        data.plan = netprog_c.make_plan(data.addresses["judge"], data.addresses["prod"])
        data.plan["tls"].update(netprog.make_tls())
        return data

    @property
    def service(self) -> str:
        """The name of the service of part 6."""
        return self.plan["service"]["name"]

    @property
    def activated(self) -> str:
        """The name of the service of the bonus ``activation``."""
        return self.plan["activation"]["name"]


def given_programs(d: Data) -> dict:
    """``{path under DIRECTORY: text}``: what the students find on ``dev``."""
    return {"Makefile": MAKEFILE, **{name: fill(d.plan, text) for name, text in SKELETONS.items()},
            **{f"repair/{name}.c": broken(name, d.plan["repair"][name]) for name in REPAIRED}}


def _code(text: str, language: str = "") -> str:
    """A block of code, outside the texts to translate; the indentation of its first line is kept."""
    body = text.strip("\n")
    return no_tr(f"\n```{language}\n{body}\n```\n")


def build_cmd(name: str) -> str:
    """How the program of a service is built on ``prod``."""
    return f"gcc -Wall -o /opt/{name}/{name} /opt/{name}/{name}.c"


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "dev": {"image": COMPILER, "color": "lightblue", "weight": 6},
        "hub": {"image": sre_docker_image("base13"), "color": "lightyellow", "weight": 5, "allow_connection": False},
        "prod": {"image": COMPILER, "privileged": True, "entrypoint": "/sbin/init", "color": "lightgreen", "weight": 12},
        "judge": {"image": COMPILER, "hidden": True, "allow_connection": False, "weight": 22},   # 88 MB in an evaluation
    }
    _network_specs = {"lan": {"mode": "switch", "color": "lightyellow"}}
    _topology = {"lan": {m: 0 for m in MACHINES}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = self._informations()

    # -- the course ----------------------------------------------------------------------------

    def _informations(self):
        return (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("What a socket is"), tag="socket")
            + tr(r"""
A **socket** is the end of a conversation inside a program. The kernel does the work of TCP, UDP and IP; the program
gets a **file descriptor**, a small number, on which it writes and reads bytes, much like a file.

```
   program A                                       program B
   descriptor 3  <---- 192.0.2.1:40312  TCP  192.0.2.2:5000 ---->  descriptor 4
```

A socket is created with a family and a type, `int sock = socket(AF_INET, SOCK_STREAM, 0);`:

| in C | meaning |
|---|---|
| `AF_INET`, `AF_INET6` | IPv4, IPv6 |
| `SOCK_STREAM` | TCP: a **stream** of bytes, in order, nothing lost |
| `SOCK_DGRAM` | UDP: separate **datagrams**, each one may be lost, doubled or late |

**An address** is a structure, `struct sockaddr_in` for IPv4:

```c
struct sockaddr_in address = {0};
address.sin_family = AF_INET;
address.sin_port = htons(5000);
address.sin_addr.s_addr = htonl(INADDR_ANY);
```

- The port and the address are written **in network byte order**: the big end of the number first. A PC stores its
  numbers the other way round. `htons()` (*host to network, short*) turns a number of 2 bytes, `htonl()` one of 4 bytes;
  `ntohs()` and `ntohl()` do the reverse. Without `htons()`, the port 5000 becomes 34835, and nobody complains.
- `INADDR_ANY` means *every address of this machine* and is used by servers.
- The functions take a `struct sockaddr *`, for any family: the pointer needs a cast, and the size goes with it,
  `(struct sockaddr *)&address, sizeof address`.

A TCP connection is known by four values: the address and the port of each side. This is why a server can talk to a
thousand clients on its single port.

**Everything has a result.** The functions of this course return `-1` when they fail, and put the reason in `errno`.
`perror("bind")` prints it in words, `strerror(errno)` gives it as a text. In C, an error that you do not look at is an
error that nobody sees: the program goes on with a descriptor of -1. The manual says which errors exist: `man 2 connect`,
`man 3 getaddrinfo`, `man 7 tcp`.
""")
            + info_subtitle(tr("Compiling, and finding faults of memory"), tag="build")
            + tr(r"""
```
gcc -Wall -Wextra -g -O1 clock.c -o clock
```

`-Wall -Wextra` ask for the warnings. Read each one: in C, a warning is often a fault. `-g` keeps the numbers of the
lines for the tools below.

An array of 100 bytes has room for 100 bytes, and C does not check it. The 101st one goes over whatever comes after the
array. The program may seem right, print nonsense, stop ten functions later, or obey the person who sent this byte. A
**network program receives its bytes from strangers**: each size that comes from the network, each line without an end is
a question asked to your buffers.

- `recv(sock, buffer, size, 0)` never writes more than `size` bytes. The size is what is **left** in the buffer, not
  its whole size when it already holds something.
- `recv()` puts **no NUL** at the end. `strlen()`, `strchr()`, `printf("%s")` look for one, further and further. Put it
  there yourself, and keep one byte of the array for it: `char text[1000 + 1]`, `recv(..., 1000, 0)`, `text[n] = '\0'`.
  Or use the functions that take a length: `memchr()`, `memcpy()`, `fwrite()`.
- `snprintf(text, sizeof text, ...)` writes at most `sizeof text` bytes, its NUL included. `sprintf()` does not count.

**The compiler can check it for you.** With `-fsanitize=address,undefined`, it adds a test around each access. The
program is slower, and stops at the first fault with a report:

```
==4711==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7f1023800028 ...
WRITE of size 1 at 0x7f1023800028 thread T0
    #0 0x564f976fc583 in read_name /root/clock.c:25
    #1 0x564f976fc6a1 in main /root/clock.c:61
```

The first line names the fault, the first line with a number tells where it is: `clock.c`, line 25. The checkers see
only what happens in this run: they need somebody who sends the wrong bytes.

| tool | use |
|---|---|
| the checkers of the compiler | a write or a read outside an array, a memory used after `free()`, a pointer that is not aligned |
| `valgrind ./clock 5000` | the ordinary program (not the one with the checkers), slowly: also values that were never set |
| `gdb --args ./clock 5000` | `run`, Ctrl-C or a crash, then `bt`: where the program is, and who called whom |
""")
            + info_subtitle(tr("A TCP client"), tag="client")
            + tr(r"""
```c
struct addrinfo wanted = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM}, *found;

if (getaddrinfo("clock.example", "5000", &wanted, &found) != 0)
    return -1;                                          /* an unknown name */
int sock = socket(found->ai_family, found->ai_socktype, found->ai_protocol);
if (connect(sock, found->ai_addr, found->ai_addrlen) < 0) {
    perror("connect");
    return -1;
}
freeaddrinfo(found);

send(sock, "time?\n", 6, 0);
char data[4096];
ssize_t n = recv(sock, data, sizeof data, 0);
```

- `getaddrinfo()` turns a name and a port, both as text, into addresses ready to use, IPv4 or IPv6. It gives a **list**
  (`found->ai_next`): a careful client tries each of them. `gai_strerror()` explains its errors, not `errno`.
- `send()` may take **only a part** of the bytes and returns how many: the rest is for you to send, in a loop.
- `recv()` waits until something is there, then returns the number of bytes received: **at least 1 and at most the size
  given**. `0`: the other side has closed. `-1`: an error.
- `close(sock)` ends the conversation and gives the descriptor back.

**A time-out.** Nothing above gives up by itself. Two options of the socket, set **before** `connect()`, do it for each
operation:

```c
struct timeval limit = {.tv_sec = 5};
setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit);        /* recv() */
setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof limit);        /* send() and connect() */
```

After five seconds *without anything*, the call returns -1. The limit holds for each call, not for the whole
conversation.
""")
            + info_subtitle(tr("TCP carries bytes, not messages"), tag="stream")
            + tr(r"""
This is the most common fault of network programs. TCP keeps the order of the bytes and forgets how they were sent:

```
  sender:    send("one\n")   send("two\n")   send("three\n")
  receiver:  recv() -> "on"   recv() -> "e\ntwo\nth"   recv() -> "ree\n"
```

On one machine, with short messages, a `recv()` often returns exactly what a `send()` sent. The program seems right, and
breaks on a real network, or with a longer message. So the two programs need a rule that says **where a message ends**:

| rule | how to read |
|---|---|
| a mark, often the end of the line | read until the mark is there; what comes after it belongs to the next message |
| a length, sent first | read exactly this number of bytes |
| the end of the connection | read until `recv()` returns 0 |

`recv()` returns 0 in one case only: the other side closed its half of the connection, and nothing will ever come again.
It is not an empty message. A loop that forgets this case turns for ever, at full speed.

The usual shape keeps what was received and not used yet, and how many bytes that is:

```c
char data[200];
size_t used = 0;
char *space = NULL;

while (space == NULL) {
    if (used == sizeof data)
        return -1;                                      /* full, and still no space: too long */
    ssize_t n = recv(sock, data + used, sizeof data - used, 0);
    if (n <= 0)
        return -1;                                      /* closed before the end of the word, or an error */
    used += n;
    space = memchr(data, ' ', used);
}
```

The word goes from `data` to `space`. What lies between `space + 1` and `data + used` must not be thrown away: it is the
beginning of what follows. `memmove(data, space + 1, rest)` brings it to the beginning of the array (`memcpy()` is not
allowed when the two places overlap).

**The C library can do it for lines.** `FILE *file = fdopen(sock, "r")` makes a file of the socket, with a buffer of its
own, and `fgets(line, sizeof line, file)` reads one line: at most `sizeof line - 1` bytes and a NUL. If there is no `'\n'`
in the result, the line was longer, or the connection ended. From then on, everything is read through `file`, since its
buffer may hold bytes that `recv()` will not see, and `fclose(file)` closes the socket too.

**Closing one half.** A client that sends until the end, then waits for an answer, cannot close its socket: it would not
receive the answer. `shutdown(sock, SHUT_WR)` says "I have sent everything" and leaves the other direction open.
""")
            + info_subtitle(tr("A TCP server"), tag="server")
            + tr(r"""
```c
int server = socket(AF_INET, SOCK_STREAM, 0);
bind(server, (struct sockaddr *)&address, sizeof address);      /* the port, section 1 */
listen(server, SOMAXCONN);
while (1) {
    int client = accept(server, NULL, NULL);
    send(client, "hello\n", 6, 0);
    close(client);
}
```

(The results must be checked; they are left out here.)

There are two kinds of sockets here. `server` **listens**: no byte ever goes through it. Each `accept()` waits for a
client and returns a **new descriptor**, connected to that one client. The two last arguments receive the address of the
client, when they are not `NULL`.

This server deals with **one client at a time**. The connections of the others are not refused: the kernel accepts them
and keeps them in a queue until the next `accept()`. They wait.

A server must live longer than its clients:

- an error with *one* client ends the conversation with this client, never the program;
- **each descriptor is closed**, whatever happened to the client. A program may have 1024 of them open, often. One that
  forgets a single `close()` works all day; at the 1021st client, `accept()` returns -1, *Too many open files*, and
  nobody is served any more. `ls /proc/PID/fd` shows the descriptors of a program;
- `exit()` in a function that serves one client ends the server for everybody.
""")
            + info_subtitle(tr("The port of a server"), tag="port")
            + tr(r"""
**The address.** `INADDR_ANY` receives the clients that come by any address of the machine. `INADDR_LOOPBACK`,
127.0.0.1, receives those of the same machine only; the others get *Connection refused*, and every test made on the
machine itself succeeds.

**A port in use.** Two programs cannot listen on the same port: the second `bind()` returns -1, and `errno` is
`EADDRINUSE`, *Address already in use*. A program that does not look at the result goes on, and `listen()` takes **any
free port**: it runs, and nobody finds it. Ports below 1024 are for root.

**The minute after.** Stop a server that had clients, start it again: the same error may come, though no program listens
any more. The side that closes a connection first keeps it in the state `TIME-WAIT` for 60 seconds, in case a late
packet comes, and this old connection holds the port. `ss -tan` shows it. For a server it is of no use, and one option
set **before** `bind()` allows the port to be taken again:

```c
int yes = 1;
setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
```

The old connection must have been made with the option too: after you add the line, the first restart may still fail.
The option never allows two programs to listen at the same time.
""")
            + info_subtitle(tr("When the other side misbehaves"), tag="errors")
            + tr(r"""
A program on a network talks to programs written by others, over cables that people unplug. What a TCP program sees:

| what happened | what your program gets |
|---|---|
| nobody listens on this port | `connect()`: -1, `ECONNREFUSED`, at once |
| the machine does not answer at all | `connect()`: -1; after your time-out `EINPROGRESS`; without one, an error after 3 s to 2 min |
| the other side closed, or its program ended | `recv()`: 0 |
| the same, with bytes that it had not read | `recv()`: -1, `ECONNRESET` |
| you write to a connection that is gone | often the first `send()` succeeds; the second one: `SIGPIPE`, or -1, `EPIPE` |
| the other side is there and says nothing | nothing: `recv()` waits, for ever without a time-out; with one: -1, `EAGAIN` |

**SIGPIPE.** Writing to a connection that is gone sends a signal to the program, and this signal **kills it**, without a
message: the shell alone says `Broken pipe`, or gives the status 141 (128 + 13, the number of the signal). It made sense
for `ls | head`; for a server it means that one impatient client stops the service for all. One line at the beginning of
`main()` is enough:

```c
signal(SIGPIPE, SIG_IGN);
```

`send()` then returns -1 with `EPIPE`, like any other error. The flag `MSG_NOSIGNAL` does the same for one `send()`.

**The exit status.** Other programs call yours. `return 0` from `main()`, or `exit(0)`, says that all went well, another
number says what went wrong; error messages go to the *standard error*, `fprintf(stderr, ...)`, so that they never mix
with the result.
""")
            + info_subtitle(tr("Several clients at the same time"), tag="threads")
            + tr(r"""
While `recv()` waits for one client, the program does nothing else. The simplest way out is one **thread** per client:
each one has its own conversation, and waits alone. Compile with `-pthread`.

```c
void *talk(void *argument)
{
    struct guest *guest = argument;
    ...
    return NULL;
}

pthread_t thread;
if (pthread_create(&thread, NULL, talk, guest) == 0)
    pthread_detach(thread);                             /* nobody will wait for its end */
```

`accept()` must be alone in the main loop: whatever waits there makes everybody wait.

A thread receives **one pointer**. What it points to must live longer than the call: the address of a variable of the
loop, `&client`, is the same for all the threads, and its value changes with the next `accept()`. Give each thread its
own memory (`malloc()`, or a `FILE *` from `fdopen()`), which the thread gives back at its end.

Threads share the global variables. When one changes a table while another goes through it, the result is anything. A
**mutex** is held by one thread at a time:

```c
pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

pthread_mutex_lock(&lock);
guests[free_place] = guest;
pthread_mutex_unlock(&lock);
```

Hold it for a short time: all the other threads wait for it. Every way out of the function must release it. A thread
that takes it twice waits for itself, for ever.

**The numbers of descriptors come back.** After `close(5)`, the number 5 is given to a later client. A table that still
says "5 is Ann" then sends the letters of Ann to somebody else. So a client leaves the shared table **first**, under the
lock, and its socket is closed after that.
""")
            + info_subtitle(tr("Somebody who does not read"), tag="slow")
            + tr(r"""
Bytes sent wait in two places: the send buffer of your kernel and the receive buffer of the other one. When a program
stops reading, both fill up, after some megabytes at most, and from then on `send()` **waits**. The thread that sends is
stuck, and everybody who waits for it too, in particular if it holds a lock.

What a server can do for a client that does not read:

- not wait: `send(sock, text, size, MSG_DONTWAIT)` returns at once. It takes what fits, and returns this number; -1 with
  `EAGAIN` when nothing fits;
- wait a little: the option `SO_SNDTIMEO`. `recv()` on the same socket is not concerned;
- give each client a list of messages and a second thread that sends them.

Then comes a choice: keep the client and lose messages, or put it out. A client that has fallen far behind is usually
put out. `shutdown(sock, SHUT_RDWR)` ends the conversation from any thread: the `recv()` that waits in another thread
returns 0. A `close()` does not wake it up, and gives the number back while that thread still uses it.
""")
            + info_subtitle(tr("Binary messages"), tag="binary")
            + tr(r"""
Text protocols are easy to read, binary ones easy to cut: a **header** of a fixed size says what follows and how long it
is.

```
  +--------+--------+--------------------------+
  | type   | length |  payload, "length" bytes |
  +--------+--------+--------------------------+
```

It is tempting to send a `struct` as it is. Two reasons not to:

- **the order of the bytes** of a number: `htons()` / `htonl()` before sending, `ntohs()` / `ntohl()` after receiving;
- **the padding**: the compiler leaves empty bytes between the fields, so that each number starts at a multiple of its
  size. `struct { uint8_t type; uint32_t length; }` takes 8 bytes, not 5.

An array of bytes and `memcpy()` give exactly the form that the protocol asks for. The types `uint8_t`, `uint16_t` and
`uint32_t` of `<stdint.h>` have a known size. Here, a type of 2 bytes, then a length of 2 bytes:

```c
unsigned char header[4];
uint16_t type = htons(3), length = htons(700);
memcpy(header, &type, 2);
memcpy(header + 2, &length, 2);

memcpy(&length, header + 2, 2);                         /* the way back */
length = ntohs(length);
```

`*(uint16_t *)(header + 1)` reads a number at an address where the processor may refuse to read one. It works on a PC,
the language does not allow it, and the checkers of the compiler report it (*misaligned address*). `memcpy()` is right
everywhere, and just as fast.

**A length that comes from the network** may be a lie. Two traps:

- a program that reserves or fills the size announced can be stopped, or taken over, by one message of a few bytes. A
  protocol sets a limit, and the server checks it **before** it reads the payload;
- a length above 2147483647 becomes **negative** in an `int`, and passes the test `length > LIMIT` as a small number.
  Keep a `uint32_t` in a `uint32_t`.

A payload may hold any byte, a newline or a zero, and may be empty: only its length says where it ends. `strlen()` and
`strcpy()` stop at the first zero: they have nothing to do here.
""")
            + info_subtitle(tr("UDP: datagrams"), tag="udp")
            + tr(r"""
No connection, no stream: each `sendto()` is one datagram, and each `recvfrom()` returns one, whole, with the address of
its sender.

```c
int server = socket(AF_INET, SOCK_DGRAM, 0);
bind(server, (struct sockaddr *)&address, sizeof address);      /* no listen(), no accept() */
while (1) {
    char text[1400 + 1];
    struct sockaddr_in client;
    socklen_t length = sizeof client;
    ssize_t n = recvfrom(server, text, 1400, 0, (struct sockaddr *)&client, &length);
    if (n < 0)
        continue;
    text[n] = '\0';
    sendto(server, text, n, 0, (struct sockaddr *)&client, length);
}
```

- `length` works in **both directions**: before the call, the room that there is for the address; after it, the size of
  the address. It must be set again before each call. With 0, the address of the sender is not written at all.
- `recvfrom()` with a size of 10 for a datagram of 100 bytes gives 10 bytes, and **the 90 others are lost**. Give the
  largest size of the protocol; about 1400 bytes go through any usual network in one packet.
- The result `0` is an **empty datagram**, not the end of anything: there is no end in UDP.
- The array still holds the last datagram: without `text[n] = '\0'`, a short one is followed by the rest of a long one.
- One socket serves all the clients: `client` says to whom the answer goes, port included.
- `connect(sock, ...)` sends nothing. It fixes the other side: `send()` and `recv()` can be used, and datagrams that come
  from **anybody else** are thrown away by the kernel. Good for a client, wrong for a server.

**A datagram can be lost**, the question or the answer, and nobody says so. The client waits for some time and asks
again. Two problems follow:

- *the answer is late*, or comes from an earlier question. So each request carries a number, copied in the answer, and
  the client drops the answers with another number. Then it goes on waiting, for **the time that was left**;
- *the answer was lost, not the question*: the server receives the same request twice. For "what time is it?", no
  matter. For "take ten euros from my account", it must not be done twice: the server remembers which requests it has
  done, **by client and number**, and sends the same answer again.

The client must send the *same* number when it asks again: with a new one, the server sees a new request.

**Waiting for a given time.** `poll()` waits for something to read on a socket, for a number of milliseconds at most:

```c
struct pollfd wanted = {.fd = sock, .events = POLLIN};
int ready = poll(&wanted, 1, 250);                      /* 1: there is something; 0: nothing came; -1: an error */
```
""")
            + info_subtitle(tr("Looking at a program from outside"), tag="look")
            + tr(r"""
A network program that "does not work" is doing something: look before you change it.

| command | what it shows |
|---|---|
| `ss -tlnp`, `ss -ulnp` | the ports that listen, TCP and UDP: on which address, which program |
| `ss -tnp` | the connections; `Recv-Q`: bytes the program has not read, `Send-Q`: bytes the other side has not taken |
| `nc HOST PORT` | a client by hand: what you type is sent line by line; `nc -u` for UDP, `nc -l PORT` for a server |
| `strace -f -e trace=network ./PROGRAM ...` | every call to the kernel about sockets, its bytes and its result |
| `tcpdump -n -i any -A port 5000` | the packets: who sent what, and who ended the connection |

In the output of `strace`, a line without a result is where the program waits, and an error has its name:

```
bind(3, {sa_family=AF_INET, sin_port=htons(5000), sin_addr=inet_addr("0.0.0.0")}, 16) = -1 EADDRINUSE (Address already in use)
recvfrom(4,
```

Then compare with what the program *should* do at this point: who must speak now? Who must close? The answer is in the
protocol, not in the code.
""")
            + info_subtitle(tr("From a program to a service"), tag="service")
            + tr(r"""
A server started in a terminal dies with it. **systemd** starts it at boot, watches it and keeps what it prints. A unit,
`/etc/systemd/system/clock.service`:

```
[Unit]
Description=The time for everybody

[Service]
ExecStart=/opt/clock/clock 5002
User=clock

[Install]
WantedBy=multi-user.target
```

`systemctl daemon-reload` reads the units again after a change, `systemctl enable --now clock` starts the service now
and at each boot, `systemctl status clock` says how it is. After a change of the *source*, compile, then
`systemctl restart clock`: the program that runs is still the former one.

**An account of its own.** Without `User=`, the service runs as root, and a fault in it opens the whole machine. A
system account is enough: `useradd --system --no-create-home --shell /usr/sbin/nologin clock`.

**The journal.** What the program prints goes to the journal: `journalctl -u clock`, with `-f` to follow it. In a
terminal the C library writes each line at once; into a pipe or the journal it keeps the text until there are some
kilobytes. The lines appear hours later, and those that were kept are lost when a signal ends the program.
`fflush(stdout)` after a `printf()` sends what is waiting; `setvbuf(stdout, NULL, _IOLBF, 0)`, once at the beginning of
`main()`, asks for whole lines, always. The standard error is never kept.

**The end.** `systemctl stop` sends the signal **SIGTERM** and waits up to 90 seconds before it kills. By default
SIGTERM ends a program where it stands, in the middle of a sentence. A program can ask for a function of its own
instead:

```c
void stop(int number)
{
    ...
}

struct sigaction action = {.sa_handler = stop};
sigaction(SIGTERM, &action, NULL);
```

The kernel calls it between two instructions, **anywhere**: in the middle of a `printf()` or a `malloc()`. So the
function may do very little: set a variable of the type `volatile sig_atomic_t`, or call one of the functions of
`man 7 signal-safety`, among them `write()`, `close()`, `shutdown()` and `_exit()`; not `printf()`, not `exit()`.

A call that was waiting, such as `accept()` or `recv()`, is **interrupted**: it returns -1 with `errno` set to `EINTR`.
With the flag `SA_RESTART` in `sa_flags`, or a function installed by `signal()`, it goes on waiting instead, as if
nothing had happened. A sleep (`sleep()`, `usleep()`) always ends early.

One gap remains with a variable alone: the signal may come just *before* `accept()` begins to wait. The variable is set,
and nobody looks at it until the next client. A function that closes the listening socket has no gap: `accept()` fails,
before or after.

**A crash.** `Restart=on-failure` starts the program again when it ended with an error or was killed by another signal
than those of a normal stop.
""")
            + info_subtitle(tr("TLS"), tag="tls")
            + tr(r"""
TLS is a layer over a connected TCP socket. The library **OpenSSL** has a **context** (`SSL_CTX`) for the settings, one
for the whole program, and an object (`SSL`) for each connection. Link with `-lssl -lcrypto`.

```c
SSL_CTX *context = SSL_CTX_new(TLS_client_method());
SSL_CTX_set_verify(context, SSL_VERIFY_PEER, NULL);
SSL_CTX_load_verify_locations(context, "authority.pem", NULL);

SSL *safe = SSL_new(context);
SSL_set_fd(safe, sock);                                 /* a socket that is connected */
SSL_set1_host(safe, "clock.example");
if (SSL_connect(safe) != 1)
    ERR_print_errors_fp(stderr);
```

`SSL_connect()` does the whole handshake. The client must know two things before it says anything: the certificate is
signed by an authority it trusts, and it was made for the name it wanted. **OpenSSL checks neither unless it is told
to.** `SSL_VERIFY_PEER` makes the handshake fail when the certificate is wrong; without it, a client accepts anybody.
`SSL_set1_host()` gives the name; without it, any certificate of the authority will do, that of a thief included.
An encryption with an unknown person is worth nothing.

A server shows a certificate and has its private key:

```c
SSL_CTX *context = SSL_CTX_new(TLS_server_method());
SSL_CTX_use_certificate_chain_file(context, "server.pem");
SSL_CTX_use_PrivateKey_file(context, "server.key", SSL_FILETYPE_PEM);
```

then, for each client, `SSL_new()`, `SSL_set_fd()` and `SSL_accept()`: the handshake, with a client that may speak no
TLS, refuse the certificate or leave. All these functions return 1 when they succeed.

`SSL_write(safe, data, size)` and `SSL_read(safe, data, size)` take the place of `send()` and `recv()`; a result of 0 or
less means that the conversation is over. The bytes inside TLS are a stream like any other. `SSL_shutdown()` says
goodbye, `SSL_free()` gives the memory back, and the socket is still for you to close.
""")
            + info_subtitle(tr("One loop for all the clients"), tag="loop")
            + tr(r"""
Thousands of threads that wait cost memory. The kernel can wait for many sockets at once and say **which ones are
ready**. `poll()` takes an array:

```c
struct pollfd watched[100];                             /* watched[0].fd is the socket that listens */
int count = 1;

while (1) {
    poll(watched, count, -1);                           /* until something happens, -1: for ever */
    for (int i = 0; i < count; i++)
        if (watched[i].revents != 0)
            ...                                         /* POLLIN: something to read, POLLOUT: room to send */
}
```

A listening socket is ready to read when a client waits for `accept()`. A connection that has ended or failed is ready
too: `POLLHUP`, `POLLERR`, and `recv()` tells which. `events` says what you wait for, `revents` what the kernel found.

The rule is that **nothing else may wait**: the sockets are set to non-blocking mode, a `recv()` is done only when
`poll()` says so, and each client has its own buffer, since its line may come in three pieces while others are served.

```c
fcntl(sock, F_SETFL, O_NONBLOCK);
```

Sending needs the same care: `send()` takes what fits. The rest stays in a second buffer of this client, and `POLLOUT` is
added to its `events`, as long as there is something to send. A socket with free space is always ready to write: asked
for without need, the loop turns at full speed. On a non-blocking socket, -1 with `EAGAIN` is no error: "not now".

For tens of thousands of clients, `epoll` (`man 7 epoll`) does the same without giving the whole array at each turn.

A long computation, or a `sleep()`, stops everybody: there is one thread.
""")
            + info_subtitle(tr("A port held by systemd"), tag="activation")
            + tr(r"""
systemd can listen in place of the program and start it when the first client comes: **socket activation**. The machine
starts faster, a program that is seldom used takes no memory, and a restart loses no client: they wait in the queue of a
socket that was never closed.

There are two units with the same name. `clock.socket` holds the port and is the one to enable:

```
[Socket]
ListenStream=5002

[Install]
WantedBy=sockets.target
```

`clock.service` is an ordinary service, without an `[Install]` section: the socket starts it. The program does not
create a socket: it inherits one that already listens, as the **descriptor 3** (0, 1 and 2 are the standard input,
output and error). The variable of the environment `LISTEN_FDS` holds the number of sockets that systemd gives:

```c
const char *given = getenv("LISTEN_FDS");               /* NULL when the program is started by hand */
```

Then `accept(3, NULL, NULL)` is the first call. If the program still calls `bind()` on the same port, the port is in use:
by systemd.
""")
        )

    # -- the states ------------------------------------------------------------------------------

    def _start_network(self):
        """The addresses, the names, the servers of ``hub``."""
        d = self.data
        names = "".join(f"{d.addresses[m]} {m}\n" for m in VISIBLE)
        for m in MACHINES:
            self.cmd(m, f"ip addr replace {d.addresses[m]}/24 dev eth0")
            self.file(m, "/etc/hosts", f"127.0.0.1 localhost\n{names}")

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        self._start_network()
        for m in ("hub", "judge"):
            for path, text in netprog_c.probe_files().items():
                self.file(m, path, text, permissions=0o700)
            self.file(m, netprog.PLAN_PATH, netprog.plan_text(d.plan), permissions=0o600)
        self.cmd("judge", netprog_c.ACCOUNT_CMD)
        self.cmd("hub", netprog_c.START_HUB_CMD, step=2)
        for m in ("dev", "prod"):
            self.file(m, netprog.TRY_PATH, netprog.try_server_script(d.plan), permissions=0o755)

        self.cmd("dev", f"mkdir -p {DIRECTORY}/repair {DIRECTORY}/tls {DIRECTORY}/samples {GIVEN}/repair")
        for path, text in given_programs(d).items():
            for directory in (DIRECTORY, GIVEN):
                self.file("dev", f"{directory}/{path}", text)
        tls = d.plan["tls"]
        for name, text, mode in (("authority.pem", tls["authorities"]["lab"], 0o644),
                                 ("dev.pem", tls["certificates"]["dev"], 0o644),
                                 ("dev.key", tls["certificates"]["dev_key"], 0o600)):
            self.file("dev", f"{DIRECTORY}/tls/{name}", text, permissions=mode)
        self.cmd("dev", f"cd {DIRECTORY}/samples && seq 1 20 > numbers.txt && head -c 5000000 /dev/urandom > photo.bin")

        self.cmd("prod", f"mkdir -p {PROD_GIVEN}")
        for name, text in ((d.service, SERVICE), (d.activated, ACTIVATED)):
            for directory in (f"/opt/{name}", PROD_GIVEN):
                self.file("prod", f"{directory}/{name}.c", fill(d.plan, text))
            self.cmd("prod", build_cmd(name), step=2, timeout=60)

    @sre_state(user_allowed=False)
    def restore(self):
        """The addresses and the servers of ``hub``; the units of the students, which the boot of the machine read
        before their files were back."""
        d = self.data
        self._start_network()
        self.cmd("hub", netprog_c.START_HUB_CMD, step=2)
        self.cmd("prod", WAIT_FOR_SYSTEMD_CMD, step=2, timeout=60)
        self.cmd("prod", f"systemctl daemon-reload; for unit in {d.service}.service {d.activated}.socket; do "
                         'if systemctl is-enabled --quiet "$unit"; then systemctl restart "$unit"; fi; done; true',
                 step=3, timeout=60, allow_error=True)

    # one helper per part, used by its solve_ state and by final

    def _programs(self, *names):
        for name in names:
            self.file("dev", f"{DIRECTORY}/{name}", fill(self.data.plan, SOLUTIONS[name]))

    def _solve_part1(self):
        self._programs(*PARTS["part1"])

    def _solve_part2(self):
        self._programs(*PARTS["part2"])

    def _solve_part3(self):
        self._programs(*PARTS["part3"])

    def _solve_part4(self):
        self._programs(*PARTS["part4"])

    def _solve_part5(self):
        self._programs(*PARTS["part5"])

    def _solve_part6(self):
        d = self.data
        self.file("prod", f"/opt/{d.service}/{d.service}.c", fill(d.plan, SERVICE_SOLUTION))
        self.file("prod", f"/etc/systemd/system/{d.service}.service", fill(d.plan, SERVICE_UNIT))
        account = d.plan["service"]["account"]
        self.cmd("prod", f"id {account} >/dev/null 2>&1 || {account_cmd(d)}")
        self.cmd("prod", f"rm -f /opt/{d.service}/{d.service} && {build_cmd(d.service)}", timeout=60)
        self.cmd("prod", WAIT_FOR_SYSTEMD_CMD, timeout=60)
        self.cmd("prod", f"systemctl daemon-reload && systemctl enable {d.service} && systemctl restart {d.service}",
                 step=2, timeout=60)

    def _solve_part7(self):
        for name, text in REPAIRED.items():
            self.file("dev", f"{DIRECTORY}/repair/{name}.c", text)

    def _solve_bonus_tls(self):
        self._programs(*PARTS["bonus_tls"])

    def _solve_bonus_loop(self):
        self._programs(*PARTS["bonus_loop"])

    def _solve_bonus_activation(self):
        d = self.data
        self.file("prod", f"/opt/{d.activated}/{d.activated}.c", fill(d.plan, ACTIVATED_SOLUTION))
        self.file("prod", f"/etc/systemd/system/{d.activated}.socket", fill(d.plan, SOCKET_UNIT))
        self.file("prod", f"/etc/systemd/system/{d.activated}.service", fill(d.plan, ACTIVATED_UNIT))
        self.cmd("prod", f"rm -f /opt/{d.activated}/{d.activated} && {build_cmd(d.activated)}", timeout=60)
        self.cmd("prod", WAIT_FOR_SYSTEMD_CMD, timeout=60)
        self.cmd("prod", f"systemctl daemon-reload && systemctl stop {d.activated}.service && "
                         f"systemctl enable {d.activated}.socket && systemctl restart {d.activated}.socket",
                 step=3, timeout=60)

    @sre_state(user_allowed=False, description=tr("Part 1: solution (fetch.c)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Part 2: solution (calc.c)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (room.c)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (digest.c)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (ask.c, stock.c)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Part 6: solution (the service of prod)"))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Part 7: solution (the three programs repaired)"))
    def solve_part7(self):
        self._solve_part7()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (tls_server.c, tls_client.c)"))
    def solve_bonus_tls(self):
        self._solve_bonus_tls()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (loop.c)"))
    def solve_bonus_loop(self):
        self._solve_bonus_loop()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (a port held by systemd)"))
    def solve_bonus_activation(self):
        self._solve_bonus_activation()

    @sre_state(user_allowed=False, description=tr("Every part and every bonus."))
    def final(self):
        """Every grade element at its maximum, bonuses included."""
        self._solve_part1()
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_part6()
        self._solve_part7()
        self._solve_bonus_tls()
        self._solve_bonus_loop()
        self._solve_bonus_activation()


def account_cmd(d: Data) -> str:
    return f"useradd --system --no-create-home --shell /usr/sbin/nologin {d.plan['service']['account']}"


# ---------------------------------------------------------------------------
# The tickets of part 7
# ---------------------------------------------------------------------------


def ticket(d: Data, program: str):
    """``(what the user of the program says, what a look from outside shows, where the fault is)`` for the fault that
    this project drew."""
    return {
        "upload": {
            "text": lambda: (
                tr("*\"The list of numbers arrives. Of the photo, five million bytes, the server receives a few hundred "
                   "thousand, and the program is happy with it.\"*"),
                tr("Compare the size of `samples/photo.bin` with the number that the server gives, then look in `strace "
                   "-f -e trace=network` at the third argument of each `sendto()`: how many bytes did the program want "
                   "to send? Section @@ref:binary@@ says what a photo may hold."),
                tr("`strlen()` counts the bytes up to the first zero. A photo is full of zeros, and a block without any "
                   "makes `strlen()` read beyond the array. `fread()` returned the right number: `size`.")),
            "block": lambda: (
                tr("*\"Whatever I send, the server receives more than the file holds. At the end of my list of numbers, "
                   "there is rubbish.\"*"),
                tr("Compare the size of `samples/numbers.txt` with the number that the server gives: is this number a "
                   "familiar one? In `strace -f -e trace=network`, look at the third argument of the last `sendto()`."),
                tr("The program sends the whole array each time. The last block of a file is almost never full: the rest "
                   "of the array holds what was there before. `fread()` returned the right number: `size`.")),
            "end": lambda: (
                tr("*\"It never works. The program waits three seconds and says that the server says nothing, whatever "
                   "the file. The people of the server say that they got everything and were waiting for the rest.\"*"),
                tr("With `strace -f -e trace=network`, look at the last call before the message: the program waits for "
                   "the answer. The server waits too: for what? The protocol is at the top of the file. Section "
                   "@@ref:stream@@ ends with this very case."),
                tr("The server reads until the end of what the client sends, and the client never says that it has "
                   "finished. `shutdown(server, SHUT_WR)` says so, and leaves the other direction open for the "
                   "answer.")),
        },
        "status": {
            "order": lambda: (
                tr("*\"The program runs, it reports no error, and nobody can connect to it, not even from the same "
                   "machine: connection refused.\"*"),
                tr("`ss -tlnp` on `dev` shows the port on which the program listens. Is it the one you gave? Section "
                   "@@ref:socket@@ has an example of such a number."),
                tr("The port of a `struct sockaddr_in` is written in network byte order. Without `htons()`, the two "
                   "bytes are exchanged, and the server listens on another port.")),
            "open": lambda: (
                tr("*\"The three lines come, then the monitoring goes on waiting and never shows them. After a day, the "
                   "program does not answer at all any more.\"*"),
                tr("`nc localhost PORT` shows the lines and does not end. `ls -l /proc/PID/fd` shows one more line after "
                   "each client. Who must end the connection? The top of the file says how a client knows that it has "
                   "read everything."),
                tr("The program never closes the socket of a client. The client reads until the end, which does not come, "
                   "and the program will run out of descriptors. `close(client)` after the lines.")),
            "wait": lambda: (
                tr("*\"The monitoring connects, and nothing comes. Yet when I try with `nc` and press Enter, the lines "
                   "are there.\"*"),
                tr("Run the program with `strace -f -e trace=network` and connect without typing anything: the last line "
                   "has no result, the program waits there. What does the protocol say of what a client sends?"),
                tr("The program waits for a request before it answers, and a client of this protocol sends nothing. The "
                   "`recv()` has no place here.")),
        },
        "sensors": {
            "length": lambda: (
                tr("*\"No sensor ever gets an answer. The program receives the measures, `tcpdump` shows them coming in, "
                   "and nothing goes out.\"*"),
                tr("In `strace -f -e trace=network`, compare the line `recvfrom` with one of a program that works: is "
                   "the address of the sender there? Then the result of `sendto`. Section @@ref:udp@@ says what "
                   "`recvfrom()` does with its last argument."),
                tr("`length` tells `recvfrom()` how much room there is for the address of the sender. With 0, nothing is "
                   "written, and the answer goes to an address full of zeros, which the kernel refuses. The program does "
                   "not look at the result of `sendto()`.")),
            "old": lambda: (
                tr("*\"With one sensor all is well. With two, the numbers of measures and the sums are sometimes too "
                   "large, always for the one that has little to say.\"*"),
                tr("Send a long line with `nc -u`, then a short one from a second `nc -u`: which numbers are added to the "
                   "short one? Section @@ref:udp@@ says what the array holds after a short datagram."),
                tr("`recvfrom()` puts no NUL after what it received. After a long datagram, the array still holds its "
                   "end, and a shorter one is read together with it. `text[n] = '\\0'` ends the text where the datagram "
                   "ends.")),
            "short": lambda: (
                tr("*\"`roof` is right. `cellar`, which sends a long list of measures, always gets a number of measures "
                   "that is too small, and a wrong sum.\"*"),
                tr("Send a long datagram and look at the `recvfrom` line of `strace -f -e trace=network`: compare the "
                   "number of bytes returned with what `tcpdump` says was sent. Section @@ref:udp@@ says what becomes of "
                   "the end."),
                tr("The array is smaller than the largest datagram of the protocol, and `recvfrom()` is called with its "
                   "size: the rest of the datagram is lost.")),
        },
    }[program][d.plan["repair"][program]]()


def repair_lines(d: Data, program: str):
    """The lines to change in a program to repair, as they are and as they must be; the line above, to find them."""
    now = broken(program, d.plan["repair"][program]).split("\n")
    right = REPAIRED[program].split("\n")
    first = next(n for n, pair in enumerate(zip(now, right)) if pair[0] != pair[1])
    last = next(n for n, pair in enumerate(zip(reversed(now), reversed(right))) if pair[0] != pair[1])
    last = min(last, len(now) - first, len(right) - first)      # a line added or removed beside one that looks the same
    return (tr("\nThese lines of the program:\n") + _code("\n".join(now[first - 1:len(now) - last]), "c")
            + tr("\nmust become:\n") + _code("\n".join(right[first - 1:len(right) - last]), "c"))

# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


class Grade(Grade0):
    def _elements(self, part, report, elements, bonus=False):
        """The grade elements of a part: ``(name of the verdict, its program, points, description)``.  The description
        of an element whose program could not be built says so."""
        for name, programs, points, description in elements:
            failed = [program for program in programs.split() if report.said(program)]
            if failed:
                description += tr(" (the evaluation could not build {program}: compile it to see why)").format(
                    program=f"{failed[0]}.c")
            self.add_grade_element(title=no_tr(name), max_grade=points, grade_part=part, bonus=bonus,
                                   grade=points * int(getattr(report, name)()), description=description)

    def grade(self):
        d = self.get_data()
        self.section_fmt = [("R", 1), ("N", 2)]             # II. for a part with one question, V.1. and V.2. for two
        hub, udp, service, activation = (d.plan[key] for key in ("hub", "udp", "service", "activation"))
        known = words(d.plan)

        def functions(*texts):
            """Pieces of a program, with the words of this project."""
            return _code(fill(d.plan, "\n".join(texts)), "c")

        # -- every test first (no short circuit: the commands are the same on every pass) --
        # step 1: the sources are read; step 2: they are written on judge, built and run there; step 3: the journal
        programs = netprog.programs_archive(self.test("dev", netprog_c.sources_cmd(), allow_error=True, timeout=20)[0])
        served = netprog.programs_archive(self.test("prod", netprog_c.sources_cmd(f"/opt/{service['name']}", 1),
                                                    allow_error=True, timeout=20)[0])
        units = self.test("prod", netprog.units_cmd(d.plan), allow_error=True)[0]
        document = ""
        if programs and served:                 # known from the second pass on: a command registered before would run
            self.test("judge", netprog.install_programs_cmd(programs), step=2, allow_error=True, timeout=20)
            self.test("judge", netprog.install_programs_cmd(served, "service"), step=2, allow_error=True, timeout=20)
            document = self.test("judge", netprog_c.JUDGE_CMD, step=2, allow_error=True, timeout=JUDGE_TIMEOUT)[0]
        journal = self.test("prod", netprog.journal_cmd(d.plan), step=3, allow_error=True)[0]
        report = netprog_c.Report(netprog.parse_judge(document), d.plan, units, journal)

        # -- the session -------------------------------------------------------------------------
        self.question_dummy(
            title=tr("Sockets in C: this session"),
            hash="2cd759fb5e22e6e6",
            description=tr("""
**The machines** are on one network, `{network}`.

| machine | address | role |
|---|---|---|
| `dev` | {dev} | you write and try your programs here, in `{directory}` |
| `hub` | {hub} | given, no terminal: servers for your clients, and difficult clients for your servers |
| `prod` | {prod} | where a program becomes a service (part 6 and one bonus) |

**In `{directory}` on `dev`**:

| file | content |
|---|---|
| `fetch.c`, `calc.c`, `room.c`, `digest.c`, `ask.c`, `stock.c` | the programs to complete (parts 1 to 5) |
| `repair/` | three programs that somebody else wrote, with one fault each (part 7) |
| `loop.c`, `tls_server.c`, `tls_client.c`, `tls/` | for two of the bonuses |
| `Makefile` | how to build them |
| `samples/` | a text and a large file to send |
| `given/` | all the sources as they were at the start, in case you need one again |

Each source says at its top what the program must do: **this text is the protocol**, and the other side follows it to
the letter. What has nothing to do with the network is written. `TO_WRITE("...")` marks a function that is yours; the
program says so and stops there. You may change everything, and add functions; each program stays in its one file and
keeps its name and its arguments. `nano`, `vim`, `tmux`, `gdb`, `valgrind` and the pages of the manual (`man 2 recv`)
are installed.

**How to build.** In `{directory}`:

| command | what it builds |
|---|---|
| `make fetch` | the program `fetch` (the same for the others: `make calc`, `make repair/upload`) |
| `make fetch-check` | `fetch-check`, the same program with the checkers of section @@ref:build@@: it stops at the first fault of memory and gives the line |

**How to try a server.** Start it in a terminal of `dev`, on any free port, for example `./calc 9000`, and open a
second terminal. `nc localhost 9000` is a client by hand (Ctrl-C to leave). Then ask `hub` for its difficult clients:

```
try-server calc 9000
```

It tells what each client sends and receives, and **does not say whether it is right**: compare with the protocol. The
kinds are `calc`, `room`, `digest`, `stock`, `status`, `sensors`, `loop`, `tls`; on `prod`, `service` and `activation`.
Play them against the program with the checkers too, `./calc-check 9000`.

**What the evaluation does.** It copies the `*.c` files of `{directory}` and of `repair/` to a machine that you do not
see, builds each one as the `Makefile` does, and runs it against partners that cut their messages, stop reading or leave
without a word. It looks at what goes over the network, what the program prints and its exit status, never at how it is
written; warnings cost nothing. In each of the parts 1 to 5, one line of the marks is about **memory**: the partner sends
what breaks the rules, a line without an end, a false size, to the program built with the checkers. The answers must be
right, and the checkers must have nothing to say. It takes about ten seconds.

The parts are independent: do them in any order; a part done gives all its points.
""").format(network=d.network, directory=DIRECTORY, **{m: d.addresses[m] for m in VISIBLE})
            + instructor(tr("""
**For the instructor.** `final` applies every part and every bonus (130 + 16); `solve_part1` to `solve_part7` and the
three `solve_bonus_…` states apply one part each. Every question ends with its solution.

The programs are built and run on the hidden machine `judge` ({judge}). `sre cat --tests` on an archive shows the JSON
document of facts that the tool printed there: what the compiler said of a program that it refused, what each program
answered, printed and returned, its last error messages, and the report of the checkers with the line of the source.
`build.checkers` is `false` on a host where the checkers cannot start: the marks about memory are then decided with the
ordinary programs. The words of the protocols, the header, the limits, the delays, the ports, the names of the services
and the three faults are drawn for each project: a program of a neighbour does not answer in the right words.

The faults of part 7 here: `upload.c` *{upload}*, `status.c` *{status}*, `sensors.c` *{sensors}*.
""").format(judge=d.addresses["judge"], **d.plan["repair"])),
        )

        # -- part 1 ----------------------------------------------------------------------------
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 — A client of a text protocol"))
        self.question_dummy(
            section=self.section(0),
            title=tr("fetch.c: a document, whole or not at all"),
            hash="9413f04788f11065",
            description=tr("""
Sections @@ref:client@@, @@ref:stream@@ and @@ref:errors@@. The document server of `hub` is on port **{port}**. Read the
top of `fetch.c`, then talk to the server by hand: `nc hub {port}`, and type

```
{list}
```

then, in another `nc`, `{get} tides.txt`. Look at the end: one of the two answers closes the connection, the other does
not.

1. Write `connect_to()`: a connected socket, with its time-outs.
2. Write `document()`. The first line and the first bytes of the document may come together, or the line may come in two
   pieces. `parse()`, which is given, understands the line once it is whole.
3. Write `names()`.
4. A refusal, a server that is silent, an answer that stops too early: the program prints **nothing** on its standard
   output, one line on the standard error, and ends with the status asked for.
5. Do not believe the server: a first line without an end, a size that is negative or enormous (above `MAX_SIZE`) are
   answers that break the rules.

| command | what must happen |
|---|---|
| `./fetch hub {port}` | the list |
| `./fetch hub {port} tides.txt` | 288 lines, status 0, at once (`echo $?` shows the status) |
| `./fetch hub {port} photo.bin > /tmp/photo` | a file of 30000 bytes |
| `./fetch hub {port} broken.bin > /tmp/broken` | status 4 and an empty file: the server leaves in the middle |
| `./fetch hub {port} mute.txt` | status 4 after 2 seconds |
| `./fetch hub {port} nothing.txt` | the reason of the refusal, status 3 |
| `./fetch hub 1` | nobody listens there: status 4 |
| `./fetch-check hub {port} endless.txt`, then `negative.txt` and `huge.txt` | status 4, no report of the checkers |
| `./fetch-check hub {port} extra.txt` | 20 lines: what the server sends after them is not a part of the document |
""").format(port=hub["documents"], list=d.plan["fetch"]["list"], get=d.plan["fetch"]["get"])
            + hint(tr("""
**Hint 1.** Section @@ref:client@@ has a complete small client and the time-outs, section @@ref:stream@@ the loop that
reads until a mark and keeps the rest, section @@ref:build@@ what to watch in a buffer.
"""))
            + hint(tr("""
**Hint 2.**

- Do not wait for the end of the connection when you read a document: the server keeps it open, and your program would
  end with a time-out after having received everything. Count the bytes.
- `memchr(line, '\\n', used)` finds the newline among the bytes received, and needs no NUL. Put `'\\0'` in its place
  before `parse()`. What follows it, `used - (end + 1 - line)` bytes, is the beginning of the document.
- The document has a buffer of its own: `malloc()` once the size is known **and checked**. Copy the beginning there,
  never more than the size, then `recv()` until all is there. A result of 0 or less before that: the document is cut.
- For the list, the result 0 is the normal end, and -1 is not.
- `fwrite(data, 1, size, stdout)` writes bytes. `printf("%s")` stops at the first zero, and a photo is not a text.
"""), level=2)
            + hint(tr("""
**Hint 3.** The functions of `fetch.c`:
""") + functions(*FETCH), level=3)
            + instructor(tr("""
**Solution.** The functions of `fetch.c` (the rest is the file that was given):
""") + functions(*FETCH) + tr("""
The evaluation sends a document in seven pieces, the first one of three bytes, over more than two seconds: the time-out
counts the silence, not the whole transfer. Then it keeps the connection open. `strtol()` gives the largest `long` for a
number that is too long: kept in an `int`, it becomes -1, or passes for a small size.
""")),
        )
        self._elements(part1, report, (
            ("fetch_document", "fetch", 4, tr("a document that comes in pieces is written whole, byte for byte, without "
                                              "waiting for the end of the connection")),
            ("fetch_list", "fetch", 3, tr("the list is read until the server closes")),
            ("fetch_refused", "fetch", 2, tr("a refusal: the reason on the standard error, nothing else, status 3")),
            ("fetch_cut", "fetch", 3, tr("an answer that stops before its end, or a server that leaves without a word: "
                                         "nothing printed, status 4")),
            ("fetch_silent", "fetch", 2, tr("a silent server is given up after 2 seconds, an absent one at once: status "
                                            "4")),
            ("fetch_memory", "fetch", 2, tr("memory: a line without an end, a negative size, an enormous one are refused;"
                                            " bytes after the document are left out")),
        ))

        # -- part 2 ----------------------------------------------------------------------------
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 — A server that stays up"))
        self.question_dummy(
            section=self.section(0),
            title=tr("calc.c: one client after the other"),
            hash="c7838d7ec24d1f23",
            description=tr("""
Sections @@ref:server@@, @@ref:port@@ and @@ref:errors@@. `calc PORT` computes: to `{example}` it answers `{answer}`.
`compute()` is given: it takes a line without its newline and writes the whole answer.

1. Write `listen_on()`, then a `main()` that accepts one client. Try it with `nc localhost 9000`.
2. Write `serve()`: a client may send many lines on one connection. One `recv()` may hold half a line, or three lines.
   A line that does not fit in `LINE_SIZE` bytes ends the conversation.
3. After a client, the next one, for ever; also when the client did not say goodbye. `try-server calc 9000` sends you
   clients that leave in the middle of a line, with a reset of the connection, or without reading their answers, and
   sixty others one after the other.
4. Stop your server with Ctrl-C **while a client is connected** (an `nc` that waits), and start it again at once on the
   same port: it must start.
5. Start a second one on the same port while the first one runs: one line on the standard error that names the port,
   status 4.
6. A server runs for months. `ulimit -n 24`, in a terminal, allows 24 descriptors to the programs started there: your
   server must not need more, however many clients have come.
""").format(example=known["example"], answer=known["example_answer"])
            + hint(tr("""
**Hint 1.** Section @@ref:server@@ has the loop of a server and what becomes of its descriptors, section @@ref:port@@
explains the points 4 and 5, section @@ref:errors@@ what a client that leaves badly does to your program, SIGPIPE
included.
"""))
            + hint(tr("""
**Hint 2.**

- `serve()` has two loops: the outer one receives, the inner one takes the whole lines out of what was received. What is
  left after the last newline goes to the beginning of the buffer (`memmove()`) and waits for the next `recv()`.
- `recv(client, data + used, sizeof data - used, 0)`: when the buffer is full, the size is 0, and `recv()` returns 0.
- A program that disappears without a word when a client leaves was killed by SIGPIPE: `echo $?` gives 141.
- A failed `recv()` or `send()` ends `serve()`, not the program. `close(client)` belongs in `main()`, after `serve()`:
  one place, whatever the way out was.
- Point 4: `Address already in use` though `ss -tlnp` shows nobody: `ss -tan` shows old connections in `TIME-WAIT`. The
  option goes before `bind()`, and the server you stop must have had it as well.
- Point 5: `listen_on()` returns -1, `strerror(errno)` gives the reason. Another call in between may change `errno`.
"""), level=2)
            + hint(tr("""
**Hint 3.** The functions of `calc.c`:
""") + functions(*CALC), level=3)
            + instructor(tr("""
**Solution.** The functions of `calc.c`:
""") + functions(*CALC) + tr("""
`fdopen()` and `fgets()` do as well as the buffer, as long as `fclose()` is called for each client. A thread per client
is accepted too. The evaluation calls the server by an address other than 127.0.0.1.
""")),
        )
        self._elements(part2, report, (
            ("calc_remote", "calc", 4, tr("a client of another machine gets the right answers to several lines, however "
                                          "they are cut")),
            ("calc_next", "calc", 3, tr("the next clients are served after one that left in the middle of a line")),
            ("calc_reset", "calc", 3, tr("the server goes on after a client that resets the connection, or leaves without "
                                         "reading its answers")),
            ("calc_restart", "calc", 3, tr("stopped and started again at once on the same port")),
            ("calc_busy", "calc", 3, tr("a port in use: one message that names it, status 4")),
            ("calc_memory", "calc", 2, tr("memory: a client whose line has no end is put out, the next one is served")),
            ("calc_descriptors", "calc", 2, tr("the descriptors are given back: many clients, one after the other, for a "
                                               "program that may have 24 of them")),
        ))

        # -- part 3 ----------------------------------------------------------------------------
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 — Many clients at the same time"))
        self.question_dummy(
            section=self.section(0),
            title=tr("room.c: a chat room"),
            hash="5e916f1777e7afc6",
            description=tr("""
Sections @@ref:threads@@ and @@ref:slow@@. `room PORT` is a room where people talk; the top of the file has the exact
form of the lines. One member writes, all the others read, and nobody waits for anybody. The table `members`, its lock
and `take_place()` are given.

1. Write `main()`: one thread per client.
2. Write `life()`: the name first, then the messages; at the end, whatever its cause, the member leaves the table. A
   name that never comes must not stop the others: a client may connect and say nothing.
3. Write `tell()`. Try with three `nc localhost 9000`.
4. Now a member that is there but **no longer reads**: its computer sleeps. The messages for it pile up, then `send()`
   waits, and the whole room with it. Make sure that the others go on talking without a delay; the one that does not
   read may be put out.
5. A name of `NAME_SIZE` bytes or more, a message of `LINE_SIZE` bytes or more: this client is put out, the others hear
   nothing of its line.
6. `try-server room 9000` plays all this: forty members, one that leaves without a goodbye, one that stops reading,
   members that come after others have left.
""")
            + hint(tr("""
**Hint 1.** Section @@ref:threads@@: one thread per client, what it receives, the lock, the numbers that come back.
Section @@ref:slow@@: why `send()` waits, and three ways not to wait. Section @@ref:stream@@: the C library can read lines.
"""))
            + hint(tr("""
**Hint 2.**

- Nothing but `accept()` and the start of the thread in the main loop: a `recv()` of the name there would let one silent
  client close the door.
- `fdopen(sock, "r")` in `main()` gives a `FILE *`: it is what the thread needs, one pointer that belongs to this client
  alone. `fgets(line, LINE_SIZE, client)`, then `strchr(line, '\\n')`: without a newline, the line is too long or the
  client has left.
- `tell()` goes through `members` while other threads change it: take the lock there, and around each change. A thread
  that holds the lock must not call `tell()`: it would wait for itself.
- To leave: `here = 0` under the lock, tell the others, and only then `fclose()`. In another order, the number of the
  socket already belongs to a new client while the table still has it.
- To see point 4 by hand: `nc localhost 9000`, a name, then Ctrl-Z. `ss -tn` shows its `Recv-Q` and your `Send-Q` grow.
- `send(sock, text, size, MSG_DONTWAIT)` returns another number than `size` when not everything fits: this member is
  lost. `shutdown(sock, SHUT_RDWR)` makes its own thread wake up, and this thread does the usual goodbye.
"""), level=2)
            + hint(tr("""
**Hint 3.** The functions of `room.c`:
""") + functions(*ROOM), level=3)
            + instructor(tr("""
**Solution.** The functions of `room.c`:
""") + functions(*ROOM) + tr("""
Other good ways: a time-out for sending only (`SO_SNDTIMEO`), as long as the room is not stopped for more than a second;
a list of messages and a second thread per member; `poll()` and a single thread. The member that does not read gets some
megabytes before `send()` waits: a test with a few lines shows nothing.
""")),
        )
        self._elements(part3, report, (
            ("room_relay", "room", 5, tr("a message goes to all the others, in the right form, and not to its author")),
            ("room_silent", "room", 4, tr("a client that says nothing, not even its name, stops nobody")),
            ("room_moves", "room", 4, tr("arrivals and departures are told once, also after a reset; those who come later "
                                         "receive each message once")),
            ("room_crowd", "room", 3, tr("forty members: a message reaches all of them")),
            ("room_stuck", "room", 4, tr("a member that no longer reads does not stop the messages of the others")),
            ("room_memory", "room", 2, tr("memory: the longest name and message pass whole, longer ones put their author "
                                          "out")),
        ))

        # -- part 4 ----------------------------------------------------------------------------
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 — Binary messages"))
        self.question_dummy(
            section=self.section(0),
            title=tr("digest.c: a header, then a payload"),
            hash="ebb6c3b44a2575ef",
            description=tr("""
Section @@ref:binary@@. A client of `digest PORT` sends messages; each one is answered by the {hash} digest of its
payload. The top of the file describes the header; `digest()`, which computes, is given.

1. Write `receive()`: exactly `size` bytes, or -1. The rest of the program depends on it.
2. Write `send_message()`: a header, then the payload.
3. Write `serve()`: a header, its payload, an answer; then the next message on the same connection. A payload may be
   empty, and may hold any byte. A size above {limit} bytes: the answer is a message of kind `ERROR` with an empty
   payload, then the server closes the connection **without reading the payload**.
4. Write `main()`: a client that leaves in the middle of a message must not stop the server.

`nc` is of no use here. `try-server digest 9000` sends messages whole, cut in the middle of the header, stuck together,
empty and large, with false sizes, and prints what comes back in hexadecimal. `printf 'abc' | {hash}sum` gives the digest
to compare with.
""").format(hash=d.plan["digest"]["hash"], limit=d.plan["digest"]["limit"])
            + hint(tr("""
**Hint 1.** Section @@ref:binary@@: the header in an array of bytes, the order of the bytes, and what a false size does.
Section @@ref:stream@@: read exactly a number of bytes.
"""))
            + hint(tr("""
**Hint 2.**

- `recv()` returns *at most* what you ask for: ask each time for what is still missing. The header can be cut as well as
  the payload.
- Never read more than you need: with exact sizes, the beginning of the next message stays in the kernel until you ask
  for it.
- `receive()` with a size of 0 must return 0 without calling `recv()`: a loop `while (size > 0)` does it.
- `unsigned char header[HEADER_SIZE]`, and one `memcpy()` per field, at its place in the order of the file. `htons()` for
  a field of 2 bytes, `htonl()` for one of 4 bytes, nothing for one byte.
- The size is a `uint32_t`, compared with `LIMIT` **after** `ntohl()` and before any `receive()` of the payload. In an
  `int`, 4294967295 is -1.
- The digest holds zeros: its size is what `digest()` returned, never `strlen()`.
"""), level=2)
            + hint(tr("""
**Hint 3.** The functions of `digest.c`:
""") + functions(*DIGEST), level=3)
            + instructor(tr("""
**Solution.** The functions of `digest.c`:
""") + functions(*DIGEST) + tr("""
The false sizes of the evaluation are the limit plus one, 2147483648 and 4294967295.
""")),
        )
        self._elements(part4, report, (
            ("digest_one", "digest", 3, tr("one message, one answer: right header, right digest")),
            ("digest_cut", "digest", 4, tr("messages cut anywhere, also in the middle of the header")),
            ("digest_together", "digest", 4, tr("several messages that arrive together all get their answer")),
            ("digest_sizes", "digest", 3, tr("an empty payload, every byte from 0 to 255, a large payload")),
            ("digest_left", "digest", 2, tr("the server goes on after a client that left in the middle of a message")),
            ("digest_limit", "digest", 2, tr("a size above the limit: an error message, the connection closed, the next "
                                             "client served")),
            ("digest_memory", "digest", 3, tr("memory: false sizes are refused, an empty payload and one of exactly the "
                                              "limit get their digest")),
        ))

        # -- part 5 ----------------------------------------------------------------------------
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 — UDP: what is lost and what comes twice"))
        self.increment_section_counter(0)
        self.question_dummy(
            section=self.section(1),
            title=tr("ask.c: a client that asks again"),
            hash="02b603d179dc7d47",
            description=tr("""
Section @@ref:udp@@. `ask HOST PORT ITEM` takes one item from a stock. `hub` has four UDP servers:

| port | behaviour |
|---|---|
| {stock} | answers at once |
| {deaf} | answers the {tries}th request only: the others were "lost" |
| {mixed} | sends first an answer to another request, then one that comes from another port, then the right one |
| {mute} | never answers |

`now()`, `new_number()` and `after_number()`, which reads an answer, are given.

1. Write `connect_to()`, and `ask()` with one request and one answer. Try it: `./ask hub {stock} {item}`.
2. No answer after {delay} ms: send **the same request** again, from the same socket; {tries} requests in all. After the
   last one, wait {delay} ms again, then give up (-1; `main()` turns it into the status 4).
3. An answer that is not for this request, or that does not come from this server, is dropped. The program then waits
   for the rest of the delay, no more and no less.
4. An answer may have `MAX_DATAGRAM` bytes, and a datagram may be empty: neither is a reason to read outside of a buffer.

`tcpdump -n -i any -A udp` in a second terminal shows the datagrams that leave and arrive.
""").format(delay=known["delay"], tries=udp["tries"], item=next(iter(udp["stock"])),
            **{name: hub[name] for name in ("stock", "deaf", "mixed", "mute")})
            + hint(tr("""
**Hint 1.** Section @@ref:udp@@: what `connect()` does for a client, why a request has a number, `poll()` and the time
that is left.
"""))
            + hint(tr("""
**Hint 2.**

- Choose the number once, before the loop. A new number for each attempt makes a new request, and the server would take
  several items.
- Two loops: the outer one counts the requests, the inner one receives until the delay is over. `now() + DELAY`, computed
  when the request is sent, is the end of the wait.
- `poll(&wanted, 1, end - now())` waits for what is left of the delay. With `DELAY` again after each wrong answer,
  somebody who sends you rubbish makes you wait for ever.
- `after_number()` wants a text that a NUL ends: `answer[n] = '\\0'`, in an array of `MAX_DATAGRAM + 1` bytes. When `n` is
  -1, there is nothing to end: look at it first.
- With `connect()`, an address where nobody listens makes `recv()` return -1 with `ECONNREFUSED`. The next request may
  have more luck.
"""), level=2)
            + hint(tr("""
**Hint 3.** The functions of `ask.c`:
""") + functions(*ASK), level=3)
            + instructor(tr("""
**Solution.** The functions of `ask.c`:
""") + functions(*ASK) + tr("""
`SO_RCVTIMEO`, set again before each `recv()` with the time that is left, does the same as `poll()`. Without `connect()`,
`recvfrom()` gives the sender of each datagram, to compare with the address of the server.
""")),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("stock.c: a server that takes once"),
            hash="d44ba68f25df8bd5",
            description=tr("""
The other side: `stock PORT` keeps the stock. `parse()`, which reads a request, and `take()` are given; each call of
`take()` takes one item, and the text it writes is what follows the number in the answer.

1. Write the loop: receive, take, answer. A datagram that is not a request is ignored.
2. A request that comes a second time was already done; its answer was lost. Send the same answer again and take
   nothing. Two different clients may well choose the same number. The table `done` is for that; it has `MAX_DONE`
   places, and the server must go on when they are all taken.

Try it with your own `ask`, with `nc -u localhost 9000`, and with `try-server stock 9000`, which also sends an empty
datagram, one of `MAX_DATAGRAM` bytes, and more requests than the table has places.
""")
            + hint(tr("""
**Hint 1.** Section @@ref:udp@@: the small server, its remarks, and what a server must remember.
"""))
            + hint(tr("""
**Hint 2.**

- One socket and one loop are enough for all the clients: `recvfrom()` gives the address to which `sendto()` answers.
  `length` is set again before each call.
- `parse()` wants a text that a NUL ends: receive at most `MAX_DATAGRAM` bytes in an array that has one more.
- To find a request again, compare three things: the address (`sin_addr.s_addr`), the port (`sin_port`) and the number.
  The number alone is not enough.
- `next = (next + 1) % MAX_DONE`: after the last place, the first one again, whose request is the oldest.
"""), level=2)
            + hint(tr("""
**Hint 3.** The functions of `stock.c`:
""") + functions(*STOCK), level=3)
            + instructor(tr("""
**Solution.** The functions of `stock.c`:
""") + functions(*STOCK) + tr("""
A request that comes again after more than `MAX_DONE` others takes a second item: a real server chooses the size of its
table by the time during which a client may still ask.
""")),
        )
        self._elements(part5, report, (
            ("ask_answer", "ask", 2, tr("ask: one request, the answer printed")),
            ("ask_again", "ask", 4, tr("ask: the same request again after the delay, until the answer comes")),
            ("ask_foreign", "ask", 2, tr("ask: an answer to another request, or from somebody else, is dropped")),
            ("ask_gives_up", "ask", 2, tr("ask: the right number of requests, then status 4 and nothing printed")),
            ("stock_answers", "stock", 2, tr("stock: each request takes one item, an unknown item gets its answer")),
            ("stock_once", "stock", 4, tr("stock: a request that comes again gets the same answer and takes nothing")),
            ("stock_two", "stock", 2, tr("stock: the same number from two clients makes two requests")),
            ("udp_memory", "ask stock", 2, tr("memory, both programs: an empty datagram, one of the largest size, a short "
                                              "one after a long one, more requests than the table holds")),
        ))

        # -- part 6 ----------------------------------------------------------------------------
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 — From a program to a service"))
        self.question_dummy(
            section=self.section(0),
            title=tr("{service}.c becomes a service").format(service=d.service),
            hash="eb7a4ce252c46cfb",
            description=tr("""
Section @@ref:service@@. On `prod`, `/opt/{service}/{service} PORT` works, and its source is beside it: it sends a report
of {lines} lines to each client, one after the other, and a report takes {seconds} ms. Try it in a terminal, with
`nc localhost {port}` in another one (type a name). It is not fit for service yet.

1. Create the system account `{account}`, then a unit `{service}.service` that runs the program on port **{port}** under
   this account. The service is active, and starts with the machine.
2. Whatever ends the program with an error, it comes back by itself.
3. The line `report sent to ...` must be in the journal **as soon as** the report is sent: `journalctl -u {service} -f`.
4. Change the source: on **SIGTERM** the program finishes the report it is sending, if there is one, then ends with
   status 0. With nobody there, it ends at once. Try it with `systemctl restart {service}` during a report: the client
   gets its last line.

`{build}` builds the program again; the service runs the new one after a `restart`.

`try-server service {port}`, on `prod`, asks for a report from another machine. Leave the source and the program at their
places, with the port as the argument: the evaluation builds a copy of the source to send it signals. It also asks your
service for one report: one more line in your journal at each evaluation.
""").format(service=d.service, account=service["account"], port=service["port"], lines=service["lines"],
            seconds=round(service["seconds"] * 1000), build=build_cmd(d.service))
            + hint(tr("""
**Hint 1.** Section @@ref:service@@ has a complete unit, the command that creates an account, the two ways to have the
lines at once, and what becomes of `accept()` when a signal comes.
"""))
            + hint(tr("""
**Hint 2.**

- `systemctl status {service}` and `journalctl -u {service}` say why a service does not start. After a change of the
  unit: `systemctl daemon-reload`, then `systemctl restart {service}`. After a change of the source: build, then
  `restart`.
- `enabled` and `active` are two things: `enable --now` does both.
- `Restart=` has the values `on-failure` and `always`, among others.
- The signal can come at two moments. *During a report*: the function must return normally, so that the report goes on.
  *While `accept()` waits*: with `sigaction()` and no `SA_RESTART`, `accept()` returns -1. The given loop takes it for a
  passing error, and goes on: this is the time to return 0.
- A function that closes the listening socket works at every moment: the client being served has another socket, and the
  next `accept()` fails. The descriptor must then be a global variable.
- To try without systemd: `./{service} 9000`, and from another terminal `kill PID`; `echo $?` in the first one.
""").format(service=d.service), level=2)
            + hint(tr("""
**Hint 3.** The account:
""") + _code(account_cmd(d)) + tr("""
The unit `/etc/systemd/system/{service}.service`:
""").format(service=d.service) + _code(fill(d.plan, SERVICE_UNIT)) + tr("""
In the source, `fflush(stdout);` after the `printf()` of `report()`, and these functions in place of `main()`:
""") + functions(*SERVICE_CHANGES), level=3)
            + instructor(tr("""
**Solution.** On `prod`:
""") + _code(account_cmd(d)) + tr("""
`/etc/systemd/system/{service}.service`:
""").format(service=d.service) + _code(fill(d.plan, SERVICE_UNIT)) + tr("""
In `/opt/{service}/{service}.c`: `fflush(stdout);` after the `printf()` of `report()`; and in place of `main()`:
""").format(service=d.service) + functions(*SERVICE_CHANGES) + tr("""
Then:
""") + _code(f"{build_cmd(d.service)}\nsystemctl daemon-reload\nsystemctl enable --now {d.service}") + tr("""
`setvbuf(stdout, NULL, _IOLBF, 0)` at the beginning of `main()` is as good as `fflush()`. A function that only sets a
variable of the type `volatile sig_atomic_t`, looked at after each `accept()`, is accepted; section @@ref:service@@ tells
the gap that it leaves.
""")),
        )
        name = f"service/{d.service}"
        self._elements(part6, report, (
            ("service_active", "", 4, tr("the service is active and enabled, and sends its report on the right port")),
            ("service_account", "", 3, tr("it runs under its own account")),
            ("service_stops_busy", name, 2, tr("SIGTERM during a report: the report is finished, then status 0")),
            ("service_stops_idle", name, 2, tr("SIGTERM while nobody is there: status 0, at once")),
            ("service_journal", "", 3, tr("the line of a report is in the journal as soon as it is sent")),
            ("service_crash", "", 2, tr("the unit starts the program again after a crash")),
        ))

        # -- part 7 ----------------------------------------------------------------------------
        part7 = self.add_grade_part(no_tr("part7"), tr("Part 7 — Three programs to repair"))
        self.increment_section_counter(0)
        says, look, cause = ticket(d, "upload")
        self.question_dummy(
            section=self.section(1),
            title=tr("Ticket 1: repair/upload.c"),
            hash="1c5232c4f6990408",
            description=tr("""
Section @@ref:look@@. The three programs of `repair/` were written by somebody who has left. The protocol, at the top of
each file, is right; the code has **one fault**. Look at the program from outside first, then change as little as you
can. `make repair/upload` builds it.

`upload HOST PORT FILE` sends a file to a server, which says how many bytes it received. `hub` has such a server on
port **{port}**. The user writes:

""").format(port=hub["upload"]) + says + tr("""

Try it with `samples/numbers.txt` and `samples/photo.bin`: both must arrive whole, and the program must print the answer
of the server.
""")
            + hint(tr("""
**Hint 1.** Sections @@ref:client@@ and @@ref:stream@@; section @@ref:look@@ for the tools. `strace` shows what the
program asks the kernel to do, whatever its code says. `ls -l samples` gives the sizes.
"""))
            + hint(tr("""
**Hint 2.** """) + look + no_tr("\n"), level=2)
            + hint(tr("""
**Hint 3.** """) + cause + no_tr("\n") + repair_lines(d, "upload"), level=3)
            + instructor(tr("""
**Solution.** """) + cause + no_tr("\n") + repair_lines(d, "upload")),
        )
        says, look, cause = ticket(d, "status")
        self.question_dummy(
            section=self.section(1),
            title=tr("Ticket 2: repair/status.c"),
            hash="989fd77e441e7345",
            description=tr("""
`status PORT` runs on every machine and tells the monitoring how it is. The user writes:

""") + says + tr("""

Start it on `dev`, then `try-server status 9000` plays the monitoring from `hub`: it connects, sends nothing, and reads
until the end, twice.
""")
            + hint(tr("""
**Hint 1.** Sections @@ref:server@@ and @@ref:port@@. Compare what you see with `ss`, with `nc` from `dev`, with
`try-server`, and what the top of the file says of a client.
"""))
            + hint(tr("""
**Hint 2.** """) + look + no_tr("\n"), level=2)
            + hint(tr("""
**Hint 3.** """) + cause + no_tr("\n") + repair_lines(d, "status"), level=3)
            + instructor(tr("""
**Solution.** """) + cause + no_tr("\n") + repair_lines(d, "status")),
        )
        says, look, cause = ticket(d, "sensors")
        self.question_dummy(
            section=self.section(1),
            title=tr("Ticket 3: repair/sensors.c"),
            hash="75348eca35e00502",
            description=tr("""
`sensors PORT` receives the measures of sensors over UDP. The user writes:

""") + says + tr("""

Start it on `dev`; `try-server sensors 9000` plays two sensors from `hub`, `roof` and `cellar`. By hand:
`nc -u localhost 9000`, then `roof 12 15 11`.
""")
            + hint(tr("""
**Hint 1.** Section @@ref:udp@@, the remarks after the small server.
"""))
            + hint(tr("""
**Hint 2.** """) + look + no_tr("\n"), level=2)
            + hint(tr("""
**Hint 3.** """) + cause + no_tr("\n") + repair_lines(d, "sensors"), level=3)
            + instructor(tr("""
**Solution.** """) + cause + no_tr("\n") + repair_lines(d, "sensors")),
        )
        self._elements(part7, report, (
            ("upload", "repair/upload", 5, tr("upload sends a small and a large file whole, and prints the answer of the "
                                              "server")),
            ("status", "repair/status", 5, tr("status gives its three lines to clients of another machine, then closes")),
            ("sensors", "repair/sensors", 5, tr("sensors answers every sensor, also for a long list of measures")),
        ))

        # -- bonus: tls ------------------------------------------------------------------------
        bonus_tls = self.add_grade_part(no_tr("bonus_tls"), tr("Bonus — The same over TLS"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: tls_server.c and tls_client.c"),
            hash="7469799abbb52dbe",
            description=tr("""
Section @@ref:tls@@. In `tls/`: `authority.pem`, the certificate of an authority; `dev.pem` and `dev.key`, a certificate
for the name `dev`, signed by this authority, and its private key.

1. `tls_server PORT CERTIFICATE KEY`: one line in, one line out, over TLS, for one client after the other. A client
   that speaks no TLS or refuses the certificate must not stop the server:
   `./tls_server 9000 tls/dev.pem tls/dev.key`, then `try-server tls 9000`.
2. `tls_client HOST PORT AUTHORITY TEXT`: sends a line, prints the answer. It must refuse a server that it cannot
   trust, and send it nothing.

| command | what must happen |
|---|---|
| `./tls_client hub {right} tls/authority.pem hello` | the answer |
| `./tls_client hub {name} tls/authority.pem hello` | the certificate is for another name: status 4 |
| `./tls_client hub {stranger} tls/authority.pem hello` | signed by an unknown authority: status 4 |
""").format(right=hub["tls"], name=hub["tls_name"], stranger=hub["tls_stranger"])
            + hint(tr("""
**Hint 1.** Section @@ref:tls@@ has both contexts, the two things that a client must ask for, and where the handshake
happens on each side.
"""))
            + hint(tr("""
**Hint 2.**

- The client: `SSL_CTX_set_verify()` with `SSL_VERIFY_PEER`, the file of the authority, and `SSL_set1_host()` before
  `SSL_connect()`. Forget one of them, and one of the two wrong servers gets your line.
- The server: one context for all the clients, one `SSL` for each. When `SSL_accept()` does not return 1, print the
  reason (`ERR_print_errors_fp(stderr)`), then `SSL_free()`, `close()`, and the next client.
- `SIGPIPE` is there with TLS too.
- `SSL_read()` puts no NUL either, and a line may end with a newline: `line[strcspn(line, "\\n")] = '\\0'` removes it.
- `openssl s_client -connect localhost:9000 -CAfile tls/authority.pem` is a client by hand,
  `openssl x509 -in tls/dev.pem -noout -text` shows a certificate.
"""), level=2)
            + hint(tr("""
**Hint 3.** The functions of `tls_server.c`:
""") + functions(*TLS_SERVER) + tr("""
The functions of `tls_client.c`:
""") + functions(*TLS_CLIENT), level=3)
            + instructor(tr("""
**Solution.** The functions of `tls_server.c`:
""") + functions(*TLS_SERVER) + tr("""
The functions of `tls_client.c`:
""") + functions(*TLS_CLIENT) + tr("""
A client that connects and says nothing would still stop this server: a time-out on `client` before `SSL_accept()`, or
a thread per client, is the next step.
""")),
        )
        self._elements(bonus_tls, report, (
            ("tls_server", "tls_server", 2, tr("the server answers over TLS with its certificate")),
            ("tls_failed", "tls_server", 2, tr("the server goes on after sessions that fail")),
            ("tls_client", "tls_client", 2, tr("the client accepts the right server only, and sends nothing to the "
                                               "others")),
        ), bonus=True)

        # -- bonus: loop -----------------------------------------------------------------------
        bonus_loop = self.add_grade_part(no_tr("bonus_loop"), tr("Bonus — One thread for two hundred clients"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: loop.c: one loop"),
            hash="1ab612f7aeb5e1a7",
            description=tr("""
Section @@ref:loop@@. `loop PORT` answers lines, for two hundred clients connected at the same time, **without a
thread or a process for each of them** (up to eight threads are accepted). `answer()` is given.

1. Use `poll()`, or `epoll`.
2. A line may come in pieces, with other clients served in between.
3. A client may ask for an answer of several megabytes and read it much later. The others do not wait, and the answer is
   whole in the end.

`try-server loop 9000` plays these clients. `ps -o nlwp,rss -C loop` shows the number of threads of your program, and
its memory.
""")
            + hint(tr("""
**Hint 1.** Section @@ref:loop@@ has the beginning of the loop with `poll()`, and the rule for `POLLOUT`.
"""))
            + hint(tr("""
**Hint 2.**

- Give each client a structure with two buffers. Received: the whole lines are taken out, the rest goes to the
  beginning. To send: `answer()` gives the text and its size, `send()` returns how much went; keep the rest.
- Two arrays with the same numbers are enough: `watched[i]` for `poll()`, `clients[i]` for the buffers. When a client
  leaves, the last one takes its place in both; go through them from the last to the first.
- `fcntl(sock, F_SETFL, O_NONBLOCK)` on each new socket. -1 with `EAGAIN` is no error.
- `events` is `POLLIN`, and `POLLIN | POLLOUT` only while something remains to be sent.
"""), level=2)
            + hint(tr("""
**Hint 3.** The declarations and the functions of `loop.c`:
""") + functions(*LOOP), level=3)
            + instructor(tr("""
**Solution.** The declarations and the functions of `loop.c`:
""") + functions(*LOOP)),
        )
        self._elements(bonus_loop, report, (
            ("loop_crowd", "loop", 3, tr("two hundred clients at the same time, with eight threads at most")),
            ("loop_cut", "loop", 1, tr("a line in two pieces, another client served in between")),
            ("loop_lazy", "loop", 2, tr("a very long answer read late: the others do not wait, the answer is whole")),
        ), bonus=True)

        # -- bonus: activation -------------------------------------------------------------------
        bonus_activation = self.add_grade_part(no_tr("bonus_activation"), tr("Bonus — A port held by systemd"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: {name}: started by its first client").format(name=d.activated),
            hash="e7159b320ad76c2c",
            description=tr("""
Section @@ref:activation@@. On `prod`, `/opt/{name}/{name} PORT` sends one line to each client; its source is beside it.
It is seldom used: it must not run until somebody comes.

1. Write `{name}.socket` for the port **{port}**: active, and enabled for the next boot.
2. Write `{name}.service`, which the socket starts. It is not enabled itself.
3. Change the source: the program takes the socket that systemd gives. `{build}` builds it.

`systemctl list-sockets` shows who holds the port, `try-server activation {port}` on `prod` is the client that wakes the
program up. To see it again: `systemctl stop {name}.service`.
""").format(name=d.activated, port=activation["port"], build=build_cmd(d.activated))
            + hint(tr("""
**Hint 1.** Section @@ref:activation@@ has the `.socket` unit, and the number of the socket that the program inherits.
Section @@ref:service@@ has the form of a `.service` unit.
"""))
            + hint(tr("""
**Hint 2.**

- Two files with the same name, `.socket` and `.service`: this is how systemd knows what to start. `daemon-reload`, then
  `systemctl enable --now {name}.socket`.
- `cannot listen` in `journalctl -u {name}`: the program still calls `bind()` on a port that systemd holds. The socket it
  gets is bound and listens already: `accept(3, ...)` is the first call.
- When the service fails several times in a row, systemd gives up and closes the socket: after your correction,
  `systemctl reset-failed {name}.service`, then `systemctl restart {name}.socket`.
""").format(name=d.activated), level=2)
            + hint(tr("""
**Hint 3.** `/etc/systemd/system/{name}.socket`:
""").format(name=d.activated) + _code(fill(d.plan, SOCKET_UNIT)) + tr("""
`/etc/systemd/system/{name}.service`:
""").format(name=d.activated) + _code(fill(d.plan, ACTIVATED_UNIT)) + tr("""
In `main()`, in place of the line that calls `listen_on()`:
""") + functions(ACTIVATED_CHANGE[1]), level=3)
            + instructor(tr("""
**Solution.** `/etc/systemd/system/{name}.socket`:
""").format(name=d.activated) + _code(fill(d.plan, SOCKET_UNIT)) + tr("""
`/etc/systemd/system/{name}.service`:
""").format(name=d.activated) + _code(fill(d.plan, ACTIVATED_UNIT)) + tr("""
In `main()`, in place of the line that calls `listen_on()`:
""") + functions(ACTIVATED_CHANGE[1]) + tr("""
Then:
""") + _code(f"{build_cmd(d.activated)}\nsystemctl daemon-reload\nsystemctl enable --now {d.activated}.socket")),
        )
        self._elements(bonus_activation, report, (
            ("activation_socket", "", 2, tr("systemd holds the port, at the next boot too, and the program is not "
                                            "started by itself")),
            ("activation_reply", "", 2, tr("a client gets its line")),
        ), bonus=True)


# ---------------------------------------------------------------------------
# Translations: English is the source
# ---------------------------------------------------------------------------

_TRANSLATIONS = {}
