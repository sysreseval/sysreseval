"""Programs for the tests of the lab of sockets in C (tests/test_netprog_c.py, tests/lab/test_sockets_c_lab.py).

As tests/socket_programs.py for the Python lab.  ``MISTAKES``: the classic mistakes, each one a change of a right program
of the lab, with the grade elements it loses (and no other).  ``OTHERS``: right programs written in another way, which
lose nothing.  The words between ``QQ`` are those of the project (``fill()`` of the lab).  The key ``service`` is the
program of part 6.
"""
import sys
from pathlib import Path

ELEMENTS = {                                    # {program: the verdicts it decides}
    'fetch.c': ('fetch_document', 'fetch_list', 'fetch_refused', 'fetch_cut', 'fetch_silent', 'fetch_memory'),
    'calc.c': ('calc_remote', 'calc_next', 'calc_reset', 'calc_restart', 'calc_busy', 'calc_memory',
               'calc_descriptors'),
    'room.c': ('room_relay', 'room_silent', 'room_moves', 'room_crowd', 'room_stuck', 'room_memory'),
    'digest.c': ('digest_one', 'digest_cut', 'digest_together', 'digest_sizes', 'digest_left', 'digest_limit',
                 'digest_memory'),
    'ask.c': ('ask_answer', 'ask_again', 'ask_foreign', 'ask_gives_up', 'ask_memory'),
    'stock.c': ('stock_answers', 'stock_once', 'stock_two', 'stock_memory'),
    'service': ('service_stops_busy', 'service_stops_idle'),
    'loop.c': ('loop_crowd', 'loop_cut', 'loop_lazy'),
    'tls_server.c': ('tls_server', 'tls_failed'),
    'tls_client.c': ('tls_client',),
}
REPAIRS = ('upload', 'status', 'sensors')       # the programs of part 7, one element each
CHECKS = {                                      # {program: the beginnings of its checks in the tool}, when not its name
    'service': ('service_',), 'tls_server.c': ('tls_basic', 'tls_failed'), 'tls_client.c': ('tls_client',),
}
# macOS ignores MSG_DONTWAIT when it sends, and has no second address of the machine itself: not measured there
NOT_ON_MACOS = {'room_stuck'} if sys.platform == 'darwin' else set()
# Cases that macOS does not show: no epoll; an IPv6 server and an IPv4 one may listen on the same port; shutdown() does
# not wake up a server that waits in accept(); a program is ended by SIGPIPE later; the addresses that its
# gethostbyname() gives are not aligned, which the checkers report
NOT_ON_MACOS_LABELS = {
    'this machine only', 'epoll', 'a file made of the socket', 'a process per client', 'recv byte by byte',
    'shutdown in the handler', 'SIGPIPE ends the server', 'a time-out of the socket, and the address compared',
} if sys.platform == 'darwin' else set()

_ALL = {name: set(elements) for name, elements in ELEMENTS.items()}
_SIGPIPE = '    signal(SIGPIPE, SIG_IGN);\n'
_BYTES = '''    while (size > 0) {
        ssize_t n = recv(client, next, size, 0);
        if (n <= 0)
            return -1;
        next += n;
        size -= n;
    }
    return 0;
'''

# {program: {mistake: (the elements it loses, (right text, wrong text)...)}}
MISTAKES = {
    'fetch.c': {
        'one recv for the document': (
            {'fetch_cut', 'fetch_document'},
            ('while (got < size) {', 'if (got < size) {'),
        ),
        'the document read until the close': (
            {'fetch_cut', 'fetch_document', 'fetch_memory'},
            ('    while (got < size) {\n'
             '        ssize_t n = recv(server, data + got, size - got, 0);\n'
             '        if (n <= 0) {\n'
             '            free(data);\n'
             '            return broken("the document is not whole");\n'
             '        }\n'
             '        got += n;\n'
             '    }\n'
             '    fwrite(data, 1, size, stdout);\n',
             '    fwrite(data, 1, got, stdout);\n'
             '    ssize_t n;\n'
             '    while ((n = recv(server, data, size, 0)) > 0)\n'
             '        fwrite(data, 1, n, stdout);\n'
             '    if (n < 0)\n'
             '        return BROKEN;\n'),
        ),
        'the first line in one recv': (
            {'fetch_document'},
            ('        end = memchr(line, \'\\n\', used);\n',
             '        end = memchr(line, \'\\n\', used);\n'
             '        if (end == NULL)\n'
             '            return broken("no newline");\n'),
        ),
        'no time-out': (
            {'fetch_silent'},
            ('        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &silence, sizeof silence);\n', ''),
        ),
        'a document taken for text': (
            {'fetch_document'},
            ('    fwrite(data, 1, size, stdout);\n    free(data);\n',
             '    data[size] = \'\\0\';\n    printf("%s", data);\n    free(data);\n'),
        ),
        'the end is not noticed': (
            {'fetch_cut'},
            ('        if (n <= 0) {\n            free(data);\n', '        if (n < 0) {\n            free(data);\n'),
        ),
        'the list in one recv': (
            {'fetch_list'},
            ('    while ((n = recv(server, data, sizeof data, 0)) > 0)\n        fwrite(data, 1, n, stdout);\n'
             '    return n == 0 ? 0',
             '    if ((n = recv(server, data, sizeof data, 0)) > 0)\n        fwrite(data, 1, n, stdout);\n'
             '    return n > 0 ? 0'),
        ),
        'a refusal is any failure': (
            {'fetch_refused'},
            ('    if (status != 0)\n        return status;\n', '    if (status != 0)\n        return BROKEN;\n'),
        ),
        'the size is not checked': (
            {'fetch_memory'},
            ('    if (size < 0 || size > MAX_SIZE)\n        return broken("a size that cannot be true");\n', ''),
        ),
        'a false size, above alone': (
            {'fetch_memory'},
            ('if (size < 0 || size > MAX_SIZE)', 'if (size > MAX_SIZE)'),
        ),
        'more bytes than the size': (
            {'fetch_memory'},
            ('    if (got > size)\n        got = size;\n', ''),
        ),
        'a NUL after a full buffer': (
            {'fetch_memory'},
            ('        end = memchr(line, \'\\n\', used);\n',
             '        line[used] = \'\\0\';\n        end = strchr(line, \'\\n\');\n'),
        ),
        'a first line without a limit': (
            {'fetch_memory'},
            ('used < LINE_SIZE ? recv(server, line + used, LINE_SIZE - used, 0) : 0;',
             'recv(server, line + used, 1, 0);'),
        ),
        'only part of a document before an error': (
            {'fetch_cut'},
            ('            free(data);\n            return broken("the document is not whole");\n',
             '            fwrite(data, 1, got, stdout);\n            return broken("the document is not whole");\n'),
        ),
    },
    'calc.c': {
        'this machine only': (
            {'calc_remote'},
            ('htonl(INADDR_ANY)', 'htonl(INADDR_LOOPBACK)'),
        ),
        'one client and no more': (
            {'calc_next', 'calc_reset', 'calc_memory', 'calc_descriptors'},
            ('        close(client);\n    }\n}', '        close(client);\n        return 0;\n    }\n}'),
        ),
        'one line per client': (
            {'calc_remote', 'calc_memory'},
            ('            if (send_all(client, answer, strlen(answer)) < 0)\n                return;\n',
             '            send_all(client, answer, strlen(answer));\n            return;\n'),
        ),
        'one recv, one line': (
            {'calc_remote'},
            ('            used -= end + 1 - data;             /* what follows the line goes to the beginning */\n'
             '            memmove(data, end + 1, used);\n',
             '            used = 0;\n'),
        ),
        'a reset ends the server': (
            {'calc_reset'},
            ('        if (n <= 0)\n            return;\n',
             '        if (n < 0) {\n            perror("recv");\n            exit(1);\n        }\n'
             '        if (n == 0)\n            return;\n'),
        ),
        'SIGPIPE ends the server': (
            {'calc_reset'},
            ('    signal(SIGPIPE, SIG_IGN);                   '
             '/* a client that is gone: send() fails, the program goes on */\n', ''),
        ),
        'the port is not free at once': (
            {'calc_restart'},
            ('    setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);\n', '    (void)yes;\n'),
        ),
        'a port in use, another status': (
            {'calc_busy'},
            ('strerror(errno));\n        return 4;\n', 'strerror(errno));\n        return 1;\n'),
        ),
        'bind is not checked': (
            {'calc_busy'},
            ('    if (bind(server, (struct sockaddr *)&address, sizeof address) < 0\n'
             '        || listen(server, SOMAXCONN) < 0) {',
             '    bind(server, (struct sockaddr *)&address, sizeof address);\n'
             '    if (listen(server, SOMAXCONN) < 0) {'),
        ),
        'the sockets stay open': (
            {'calc_descriptors', 'calc_memory'},
            ('        serve(client);\n        close(client);\n', '        serve(client);\n'),
        ),
        'recv may write after the end': (
            {'calc_memory'},
            ('    while (used < sizeof data) { ', '    while (1) { '),
            ('recv(client, data + used, sizeof data - used, 0)', 'recv(client, data + used, sizeof data, 0)'),
        ),
        'a NUL after a full buffer': (
            {'calc_memory'},
            ('        used += n;\n        while ((end = memchr(data, \'\\n\', used)) != NULL) {',
             '        used += n;\n        data[used] = \'\\0\';\n        while ((end = strchr(data, \'\\n\')) != NULL) {'),
            ('memmove(data, end + 1, used);', 'memmove(data, end + 1, used + 1);'),
        ),
        'a line too long is forgotten': (
            {'calc_memory'},
            ('        ssize_t n = recv(client, data + used,',
             '        if (used == sizeof data - 1)\n            used = 0;\n'
             '        ssize_t n = recv(client, data + used,'),
            ('sizeof data - used, 0)', 'sizeof data - 1 - used, 0)'),
        ),
    },
    'room.c': {
        'its author too': (
            {'room_relay'},
            ('one->here && one != author &&', 'one->here &&'),
        ),
        'the name read before the thread': (
            {'room_silent'},
            ('        FILE *client = fdopen(sock, "r");\n',
             '        char first;\n        recv(sock, &first, 1, MSG_PEEK);\n        FILE *client = fdopen(sock, "r");\n'),
        ),
        'send blocks': (
            {'room_stuck'},
            ('MSG_DONTWAIT', '0'),
        ),
        'no farewell': (
            {'room_moves'},
            ('        snprintf(text, sizeof text, "QQleft_formatQQ\\n", name);\n        tell(text, NULL);\n', ''),
        ),
        'a member that is gone stays in the table': (
            {'room_moves'},
            ('        me->here = 0;                           '
             '/* before the socket is closed: nobody writes to it any more */\n', ''),
        ),
        'one after the other': (
            _ALL['room.c'],
            ('        else if (pthread_create(&thread, NULL, life, client) != 0)\n            fclose(client);\n'
             '        else\n            pthread_detach(thread);\n',
             '        else\n            life(client);\n        (void)thread;\n'),
        ),
        'a line longer than the buffer goes on': (
            {'room_memory'},
            ('    char *end = fgets(line, size, client) != NULL ? strchr(line, \'\\n\') : NULL;\n'
             '    if (end == NULL)\n        return 0;\n    *end = \'\\0\';\n    return 1;\n',
             '    if (fgets(line, size, client) == NULL)\n        return 0;\n'
             '    line[strcspn(line, "\\n")] = \'\\0\';\n    return 1;\n'),
        ),
        'the text is longer than its buffer': (
            {'room_memory'},
            ('text[NAME_SIZE + LINE_SIZE + 20]', 'text[LINE_SIZE]'),
            ('snprintf(text, sizeof text, "QQsays_formatQQ\\n"', 'sprintf(text, "QQsays_formatQQ\\n"'),
        ),
        'the text is cut': (
            {'room_memory'},
            ('text[NAME_SIZE + LINE_SIZE + 20]', 'text[LINE_SIZE]'),
        ),
        'a name without a limit': (
            {'room_memory'},
            ('next_line(client, name, sizeof name)', 'next_line(client, name, LINE_SIZE)'),
        ),
    },
    'digest.c': {
        'one recv': (
            {'digest_cut', 'digest_memory', 'digest_sizes'},
            (_BYTES, '    return size > 0 && recv(client, next, size, 0) <= 0 ? -1 : 0;\n'),
        ),
        'one message per connection': (
            {'digest_together'},
            ('digest(payload, size, result)) < 0)\n            return;\n',
             'digest(payload, size, result)) < 0)\n            return;\n        break;\n'),
        ),
        'the end is not noticed': (
            {'digest_left', 'digest_memory', 'digest_sizes'},
            ('        if (n <= 0)\n            return -1;\n        next', '        if (n < 0)\n            return -1;\n        next'),
        ),
        'no limit': (
            {'digest_limit', 'digest_memory'},
            ('if (size > LIMIT) {', 'if (0) {'),
        ),
        'over the limit, not closed': (
            {'digest_limit'},
            ('            send_message(client, ERROR, "", 0);\n            return;\n',
             '            send_message(client, ERROR, "", 0);\n            continue;\n'),
        ),
        'a size with a sign': (
            {'digest_memory'},
            ('if (size > LIMIT) {', 'if ((int)size > LIMIT) {'),
        ),
        'an empty payload is an end': (
            {'digest_memory', 'digest_sizes'},
            ('        if (receive(client, payload, size) < 0)\n            return;\n',
             '        if (recv(client, payload, size, MSG_WAITALL) <= 0)\n            return;\n'),
        ),
        'the buffer is one byte short': (
            {'digest_memory'},
            ('payload[LIMIT];', 'payload[LIMIT - 1];'),
        ),
        'the bytes of this machine': (
            _ALL['digest.c'],
            ('        size = ntohl(size);\n', ''),
        ),
        'a structure and its padding': (
            _ALL['digest.c'],
            ('#define HEADER_SIZE QQheader_sizeQQ\n', '#define HEADER_SIZE 8\n'),
        ),
    },
    'ask.c': {
        'one request': (
            {'ask_again', 'ask_gives_up'},
            ('i < TRIES;', 'i < 1;'),
        ),
        'another number each time': (
            {'ask_again'},
            ('        send(server, request, size, 0);\n',
             '        number = new_number();\n'
             '        size = snprintf(request, sizeof request, "%u QQverbQQ %s", number, item);\n'
             '        send(server, request, size, 0);\n'),
        ),
        'any answer': (
            {'ask_foreign', 'ask_memory'},
            ('char *text = after_number(answer, number);',
             'char *text = strchr(answer, \' \');\n            text = text != NULL ? text + 1 : answer;'),
        ),
        'for ever': (
            {'ask_gives_up'},
            ('i < TRIES;', '1;'),
        ),
        'too fast': (
            {'ask_again'},
            ('now() + DELAY,', 'now() + DELAY / 4,'),
        ),
        'no NUL at the end': (
            {'ask_memory'},
            ('            answer[n] = \'\\0\';\n', ''),
            ('    char request[MAX_DATAGRAM], answer[MAX_DATAGRAM + 1];       ',
             '    char request[MAX_DATAGRAM];\n    static char answer[MAX_DATAGRAM + 1];       '),
        ),
        'no room for the NUL': (
            {'ask_memory'},
            ('answer[MAX_DATAGRAM + 1]; ', 'answer[MAX_DATAGRAM]; '),
        ),
        'a buffer for short answers': (
            {'ask_memory'},
            ('answer[MAX_DATAGRAM + 1]; ', 'answer[200]; '),
            ('recv(server, answer, MAX_DATAGRAM, 0)', 'recv(server, answer, sizeof answer - 1, 0)'),
        ),
    },
    'stock.c': {
        'nothing remembered': (
            {'stock_memory', 'stock_once'},
            ('struct done *one = find(&client, number);', 'struct done *one = NULL;'),
        ),
        'the number alone': (
            {'stock_two'},
            (' && one->client.sin_port == client->sin_port\n'
             '            && one->client.sin_addr.s_addr == client->sin_addr.s_addr', ''),
        ),
        'no room for the NUL': (
            {'stock_memory'},
            ('data[MAX_DATAGRAM + 1]', 'data[MAX_DATAGRAM]'),
            ('n = snprintf(data, sizeof data,', 'n = snprintf(data, MAX_DATAGRAM,'),
        ),
        'an empty datagram taken for an end': (
            {'stock_memory'},
            ('        if (n < 0)\n            continue;\n', '        if (n <= 0)\n            return 0;\n'),
        ),
        'the table is never full': (
            {'stock_memory'},
            ('next = (next + 1) % MAX_DONE; ', 'next++; '),
        ),
    },
    'service': {
        'no signal handler': (
            {'service_stops_busy', 'service_stops_idle'},
            ('    sigaction(SIGTERM, &action, NULL);\n', '    (void)action;\n'),
        ),
        'it ends in the middle': (
            {'service_stops_busy'},
            ('void stop(int number)\n{\n    close(server);\n', 'void stop(int number)\n{\n    _exit(0);\n'),
        ),
        'it waits for one more client': (
            {'service_stops_idle'},
            ('void stop(int number)\n{\n    close(server);\n',
             'volatile sig_atomic_t over;\nvoid stop(int number)\n{\n    over = 1;\n'),
            ('{.sa_handler = stop}', '{.sa_handler = stop, .sa_flags = SA_RESTART}'),
            ('        report(client, &address);\n        close(client);\n',
             '        report(client, &address);\n        close(client);\n        if (over)\n            return 0;\n'),
        ),
    },
    'loop.c': {
        'blocked by one client': (
            {'loop_lazy'},
            ('            fcntl(sock, F_SETFL, O_NONBLOCK);\n', ''),
        ),
        'one recv, one line': (
            {'loop_cut'},
            ('        while ((end = memchr(one->in, \'\\n\', one->used)) != NULL) {\n            *end = \'\\0\';\n',
             '        while (one->used > 0) {\n            end = memchr(one->in, \'\\n\', one->used);\n'
             '            if (end == NULL)\n                end = one->in + one->used - 1;\n'
             '            *end = \'\\0\';\n'),
        ),
    },
    'tls_server.c': {
        'a session that fails': (
            {'tls_failed'},
            ('            serve(safe);\n', '            serve(safe);\n        else\n            return 1;\n'),
        ),
    },
    'tls_client.c': {
        'any name': (
            {'tls_client'},
            ('    SSL_set1_host(safe, host);                                  '
             '/* the name that the certificate must have */\n', ''),
        ),
        'any authority': (
            {'tls_client'},
            ('    SSL_CTX_set_verify(context, SSL_VERIFY_PEER, NULL);         '
             '/* a certificate that is not right: no session */\n', ''),
        ),
    },
}

_NET = '''#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
'''
_SERVER = _NET + '''int server_on(char *port, int type)
{
    struct sockaddr_in6 a = {0};
    int s = socket(AF_INET6, type, 0), yes = 1, no = 0;
    a.sin6_family = AF_INET6;
    a.sin6_port = htons(atoi(port));
    a.sin6_addr = in6addr_any;
    setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &no, sizeof no);
    if (type == SOCK_STREAM)
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    if (bind(s, (void *)&a, sizeof a) || (type == SOCK_STREAM && listen(s, 300))) {
        fprintf(stderr, "cannot use port %s\\n", port);
        exit(4);
    }
    return s;
}
'''
_COMPUTE = '''int compute(char *line, char *answer)
{
    char word[16];
    long a = 0, b = 0, result;
    if (sscanf(line, "%15s %9ld %9ld", word, &a, &b) != 3)
        return -1;
QQoperationsQQ
    else
        return -1;
    return sprintf(answer, "QQresultQQ %ld\\n", result);
}
'''
OTHERS = {
    'fetch.c': {'a file made of the socket': _NET + '''int main(int argc, char **argv)
{
    struct addrinfo *found, hints = {.ai_socktype = SOCK_STREAM};
    struct timeval t = {2, 0};
    char line[200], *data;
    size_t size, n;
    if (argc < 3 || getaddrinfo(argv[1], argv[2], &hints, &found)) return 4;
    int s = socket(found->ai_family, SOCK_STREAM, 0);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &t, sizeof t);
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &t, sizeof t);
    if (connect(s, found->ai_addr, found->ai_addrlen)) { perror("connect"); return 4; }
    FILE *f = fdopen(s, "r");
    if (argc == 3) {
        write(s, "QQlistQQ\\n", strlen("QQlistQQ\\n"));
        while (fgets(line, sizeof line, f)) fputs(line, stdout);
        return ferror(f) ? 4 : 0;
    }
    dprintf(s, "QQgetQQ %s\\n", argv[3]);
    if (!fgets(line, sizeof line, f) || !strchr(line, '\\n')) return 4;
    if (!strncmp(line, "QQnoQQ ", strlen("QQnoQQ "))) { fputs(line, stderr); return 3; }
    if (strncmp(line, "QQokQQ ", strlen("QQokQQ "))) return 4;
    errno = 0;
    size = strtoul(line + strlen("QQokQQ "), NULL, 10);
    if (errno || size > 10000000 || !(data = malloc(size + 1))) return 4;
    n = fread(data, 1, size, f);
    if (n < size) return 4;
    fwrite(data, 1, size, stdout);
    return 0;
}
'''},
    'calc.c': {'a file made of the socket': _SERVER + _COMPUTE + '''int main(int argc, char **argv)
{
    char line[100], answer[100];
    int c, s = server_on(argv[1], SOCK_STREAM);
    signal(SIGPIPE, SIG_IGN);
    while ((c = accept(s, NULL, NULL)) >= 0 || 1) {
        FILE *f = fdopen(c, "r");
        while (f && fgets(line, sizeof line, f) && strchr(line, '\\n') && compute(line, answer) > 0)
            if (send(c, answer, strlen(answer), MSG_NOSIGNAL) < 0) break;
        if (f) fclose(f);
    }
}
''', 'a process per client': _SERVER + _COMPUTE + '''int main(int argc, char **argv)
{
    char line[100], answer[100];
    int s = server_on(argv[1], SOCK_STREAM);
    signal(SIGCHLD, SIG_IGN);
    while (1) {
        int c = accept(s, NULL, NULL);
        if (c < 0) continue;
        if (fork() == 0) {
            FILE *f = fdopen(c, "r");
            close(s);
            while (fgets(line, sizeof line, f) && strchr(line, '\\n') && compute(line, answer) > 0)
                write(c, answer, strlen(answer));
            _exit(0);
        }
        close(c);
    }
}
''', 'recv byte by byte': _SERVER + _COMPUTE + '''int main(int argc, char **argv)
{
    int s = server_on(argv[1], SOCK_STREAM);
    while (1) {
        char line[100] = "", answer[100], byte;
        size_t n = 0;
        int c = accept(s, NULL, NULL);
        if (c < 0) continue;
        while (recv(c, &byte, 1, 0) == 1 && n < sizeof line - 1) {
            line[n++] = byte;
            if (byte != '\\n') continue;
            if (compute(line, answer) < 0 || send(c, answer, strlen(answer), MSG_NOSIGNAL) < 0) break;
            memset(line, 0, sizeof line);
            n = 0;
        }
        close(c);
    }
}
'''},
    'room.c': {'a time-out to send, a list of members': _SERVER + '''struct one { int s; char name[40]; struct one *next; } *all;
pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
void tell(struct one *but, char *text)
{
    for (struct one *o = all; o; o = o->next)
        if (o != but) {
            size_t size = strlen(text), done = 0;
            while (done < size) {
                ssize_t n = send(o->s, text + done, size - done, MSG_NOSIGNAL);
                if (n < 0) { shutdown(o->s, SHUT_RDWR); break; }
                done += n;
            }
        }
}
int line_of(int s, char *line, size_t size)
{
    size_t n = 0;
    while (n < size && recv(s, line + n, 1, 0) == 1)
        if (line[n++] == '\\n') { line[n - 1] = 0; return 1; }
    return 0;
}
void *life(void *p)
{
    struct one *me = p;
    char line[1000], text[1100];
    if (line_of(me->s, me->name, sizeof me->name)) {
        pthread_mutex_lock(&m);
        sprintf(text, "QQcame_formatQQ\\n", me->name); tell(NULL, text);
        me->next = all; all = me;
        pthread_mutex_unlock(&m);
        while (line_of(me->s, line, sizeof line)) {
            sprintf(text, "QQsays_formatQQ\\n", me->name, line);
            pthread_mutex_lock(&m); tell(me, text); pthread_mutex_unlock(&m);
        }
        pthread_mutex_lock(&m);
        for (struct one **o = &all; *o; o = &(*o)->next)
            if (*o == me) { *o = me->next; break; }
        sprintf(text, "QQleft_formatQQ\\n", me->name); tell(NULL, text);
        pthread_mutex_unlock(&m);
    }
    close(me->s); free(me);
    return NULL;
}
int main(int argc, char **argv)
{
    int s = server_on(argv[1], SOCK_STREAM);
    while (1) {
        struct one *o = calloc(1, sizeof *o);
        struct timeval t = {1, 0};
        pthread_t id;
        o->s = accept(s, NULL, NULL);
        setsockopt(o->s, SOL_SOCKET, SO_SNDTIMEO, &t, sizeof t);
        pthread_create(&id, NULL, life, o);
        pthread_detach(id);
    }
}
'''},
    'digest.c': {'a packed structure, a thread per client': _SERVER + '''#include <openssl/evp.h>
QQpackedQQ
void *serve(void *p)
{
    int c = (int)(intptr_t)p;
    struct head h;
    unsigned char result[64];
    unsigned n;
    while (recv(c, &h, sizeof h, MSG_WAITALL) == sizeof h) {
        size_t size = ntohl(h.size);
        if (size > QQlimitQQ) {
            h.kind = QQnet_errorQQ; h.size = 0;
            send(c, &h, sizeof h, MSG_NOSIGNAL);
            break;
        }
        char *data = malloc(size + 1);
        if (size && recv(c, data, size, MSG_WAITALL) != (ssize_t)size) { free(data); break; }
        EVP_Digest(data, size, result, &n, EVP_QQhashQQ(), NULL);
        free(data);
        h.kind = QQnet_answerQQ; h.size = htonl(n);
        send(c, &h, sizeof h, MSG_NOSIGNAL); send(c, result, n, MSG_NOSIGNAL);
    }
    close(c);
    return NULL;
}
int main(int argc, char **argv)
{
    int s = server_on(argv[1], SOCK_STREAM);
    while (1) {
        pthread_t id;
        pthread_create(&id, NULL, serve, (void *)(intptr_t)accept(s, NULL, NULL));
        pthread_detach(id);
    }
}
'''},
    'ask.c': {'a time-out of the socket, and the address compared': _NET + '''int main(int argc, char **argv)
{
    char request[1400], answer[1401], mine[20], *space;
    struct hostent *host = gethostbyname(argv[1]);
    struct sockaddr_in to = {0}, from;
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (!host) return 4;
    to.sin_family = AF_INET; to.sin_port = htons(atoi(argv[2]));
    memcpy(&to.sin_addr, host->h_addr_list[0], 4);
    sprintf(mine, "%d", (int)getpid());
    int size = snprintf(request, sizeof request, "%s QQverbQQ %s", mine, argv[3]);
    for (int i = 0; i < QQtriesQQ; i++) {
        struct timespec a, b;
        sendto(s, request, size, 0, (void *)&to, sizeof to);
        clock_gettime(CLOCK_MONOTONIC, &a);
        while (1) {
            clock_gettime(CLOCK_MONOTONIC, &b);
            long left = QQdelayQQ - (b.tv_sec - a.tv_sec) * 1000 - (b.tv_nsec - a.tv_nsec) / 1000000;
            if (left <= 0) break;
            struct timeval t = {left / 1000, left % 1000 * 1000 + 1};
            socklen_t length = sizeof from;
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &t, sizeof t);
            ssize_t n = recvfrom(s, answer, 1400, 0, (void *)&from, &length);
            if (n < 0 || from.sin_port != to.sin_port || from.sin_addr.s_addr != to.sin_addr.s_addr) continue;
            answer[n] = 0;
            if (!(space = strchr(answer, ' '))) continue;
            *space = 0;
            if (!strcmp(answer, mine)) { puts(space + 1); return 0; }
        }
    }
    fputs("no answer\\n", stderr);
    return 4;
}
'''},
    'stock.c': {'every answer kept, in a list': _SERVER + '''struct item { char *name; int left; } stock[] = {QQstockQQ};
struct old { struct sockaddr_in6 who; unsigned long number; char text[40]; struct old *next; } *olds;
int main(int argc, char **argv)
{
    int s = server_on(argv[1], SOCK_DGRAM);
    char data[2000], *item;
    while (1) {
        struct sockaddr_in6 who = {0};
        socklen_t length = sizeof who;
        struct old *o;
        ssize_t n = recvfrom(s, data, sizeof data - 1, 0, (void *)&who, &length);
        data[n < 0 ? 0 : n] = 0;
        unsigned long number = strtoul(data, &item, 10);
        if (strncmp(item, " QQverbQQ ", strlen(" QQverbQQ "))) continue;
        item += strlen(" QQverbQQ ");
        for (o = olds; o; o = o->next)
            if (o->number == number && !memcmp(&o->who, &who, sizeof who)) break;
        if (!o) {
            o = calloc(1, sizeof *o);
            o->who = who; o->number = number; o->next = olds; olds = o;
            sprintf(o->text, "%lu none", number);
            for (size_t i = 0; i < sizeof stock / sizeof *stock; i++)
                if (!strcmp(stock[i].name, item) && stock[i].left)
                    sprintf(o->text, "%lu %d", number, --stock[i].left);
        }
        sendto(s, o->text, strlen(o->text), 0, (void *)&who, length);
    }
}
'''},
}
THREADS_LOOP = _SERVER + '''void *serve(void *p)
{
    FILE *in = fdopen((int)(intptr_t)p, "r"), *out = fdopen(dup((int)(intptr_t)p), "w");
    char line[2000], word[2000];
    int number;
    while (fgets(line, sizeof line, in) && sscanf(line, "%d %1999s", &number, word) == 2) {
        for (int i = 0; i < number; i++) fprintf(out, i ? " %s" : "%s", word);
        putc('\\n', out);
        fflush(out);
    }
    fclose(in); fclose(out);
    return NULL;
}
int main(int argc, char **argv)
{
    int s = server_on(argv[1], SOCK_STREAM);
    signal(SIGPIPE, SIG_IGN);
    while (1) {
        pthread_t id;
        pthread_create(&id, NULL, serve, (void *)(intptr_t)accept(s, NULL, NULL));
        pthread_detach(id);
    }
}
'''


def _changed(text, *changes):
    for right, wrong in changes:
        assert text.count(right) == 1, (text.count(right), right)
        text = text.replace(right, wrong)
    return text


def _others(lab):
    """The right programs made from the solutions of the lab by a change."""
    flag = ('void stop(int number)\n{\n    close(server);\n', 'volatile sig_atomic_t over;\nvoid stop(int number)\n{\n    over = 1;\n')
    after = ('        report(client, &address);\n        close(client);\n',
             '        report(client, &address);\n        close(client);\n        if (over)\n            return 0;\n')
    gone = ('        if (client < 0)                         /* the socket was closed by the signal */\n            return 0;\n',
            '        if (over)\n            return 0;\n        if (client < 0)\n            continue;\n')
    epoll = _changed(
        lab.SOLUTIONS['loop.c'],
        ('#include <poll.h>\n', '#include <poll.h>\n#include <sys/epoll.h>\n'),
        ('        poll(watched, count, -1);\n',
         '        struct epoll_event event = {.events = EPOLLIN};\n        int all = epoll_create1(0);\n'
         '        for (int i = 0; i < count; i++) {\n'
         '            event.events = watched[i].events;\n            event.data.fd = i;\n'
         '            epoll_ctl(all, EPOLL_CTL_ADD, watched[i].fd, &event);\n            watched[i].revents = 0;\n'
         '        }\n        epoll_wait(all, &event, 1, -1);\n        close(all);\n'
         '        watched[event.data.fd].revents = event.events;\n'))
    return {
        'service': {
            'a flag': _changed(lab.SERVICE_SOLUTION, flag, after, gone),
            'shutdown in the handler': _changed(lab.SERVICE_SOLUTION, (flag[0], flag[0].replace('close(server)', 'shutdown(server, SHUT_RDWR)'))),
            'setvbuf': _changed(lab.SERVICE_SOLUTION, ('    fflush(stdout);\n', ''),
                                ('    sigaction(SIGTERM,', '    setvbuf(stdout, NULL, _IOLBF, 0);\n    sigaction(SIGTERM,')),
        },
        'calc.c': {'MSG_NOSIGNAL': _changed(
            lab.SOLUTIONS['calc.c'], ('send(sock, next, size, 0)', 'send(sock, next, size, MSG_NOSIGNAL)'),
            ('    signal(SIGPIPE, SIG_IGN);                   /* a client that is gone: send() fails, the program goes on */\n', ''))},
        'loop.c': {'epoll': epoll},
        'digest.c': {'the bytes one by one': _changed(
            lab.SOLUTIONS['digest.c'],
            ('        memcpy(&size, header + QQsize_atQQ, sizeof size);\n        size = ntohl(size);\n',
             '        unsigned char *at = header + QQsize_atQQ;\n'
             '        size = (uint32_t)at[0] << 24 | at[1] << 16 | at[2] << 8 | at[3];\n'))},
    }


def right_program(lab, name):
    return lab.SERVICE_SOLUTION if name == 'service' else lab.SOLUTIONS[name]


def cases(lab):
    """``[(program, label, text, the elements lost)]``: every mistake, then every other way."""
    made = [(name, label, _changed(right_program(lab, name), *changes), lost)
            for name, found in MISTAKES.items() for label, (lost, *changes) in found.items()]
    made.append(('loop.c', 'a thread per client', THREADS_LOOP, {'loop_crowd'}))
    for some in (OTHERS, _others(lab)):
        made += [(name, label, text, set()) for name, found in some.items() for label, text in found.items()]
    for name in REPAIRS:
        made += [(name, fault, lab.broken(name, fault), {name}) for fault in lab.FAULTS[name]]
    return [case for case in made if case[1] not in NOT_ON_MACOS_LABELS]


def rounds(lab):
    """The cases put together, one per program in each round: a program decides its own elements alone, so that a round
    tells as much as an evaluation per case.  ``[{program: (label, text, lost)}]``."""
    queues = {}
    for name, label, text, lost in cases(lab):
        queues.setdefault(name, []).append((label, text, lost))
    return [{name: queue[k] for name, queue in queues.items() if k < len(queue)}
            for k in range(max(map(len, queues.values())))]


def checks_of(programs, known):
    """The checks of the tool that run these programs; *known*: the names of all of them."""
    starts = tuple(start for name in programs for start in CHECKS.get(name, (name.removesuffix('.c'),)))
    return {check for check in known if check.startswith(starts)}


def built_of(plan, programs):
    """The names of the programs that the tool has to build for them."""
    service = plan['service']['file'].removesuffix('.py')
    return {f'repair/{name}' if name in REPAIRS else service if name == 'service' else name.removesuffix('.c')
            for name in programs}


def filled(lab, plan, text):
    """``fill()`` of the lab, with the marks of the programs of this module."""
    digest = plan['digest']
    kind = 'uint8_t' if 'B' in digest['layout'] else 'uint16_t'
    fields = {'kind': f'{kind} kind;', 'size': 'uint32_t size;'}
    for name in ('answer', 'error'):
        text = text.replace(f'QQnet_{name}QQ', str(digest[name]) if kind == 'uint8_t' else f'htons({digest[name]})')
    packed = ' '.join(fields[name] for name in digest['fields'])
    return lab.fill(plan, text.replace('QQpackedQQ', f'struct head {{ {packed} }} __attribute__((packed));'))


def write_programs(lab, plan, directory, changed=None):
    """The right programs of the lab in *directory*, as the evaluation puts them there, but those of *changed*
    (``{program: text}``)."""
    changed, directory = changed or {}, Path(directory)
    for sub in ('repair', 'service'):
        (directory / sub).mkdir(parents=True, exist_ok=True)
    for name in lab.SOLUTIONS:
        (directory / name).write_text(filled(lab, plan, changed.get(name, lab.SOLUTIONS[name])))
    for name in REPAIRS:
        (directory / 'repair' / f'{name}.c').write_text(changed.get(name, lab.REPAIRED[name]))
    service = directory / plan['service']['file'].replace('.py', '.c')
    service.write_text(lab.fill(plan, changed.get('service', lab.SERVICE_SOLUTION)))
